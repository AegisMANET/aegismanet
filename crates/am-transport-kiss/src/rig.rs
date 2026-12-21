//! Rig read-back before transmitting: with a `[drivers.config.rig]` table, the driver
//! asks the radio's control program (Hamlib `rigctld` or FLRig, see `am-rig`) where the
//! dial is before it keys up, and drops the frame if the radio is not where the
//! configuration says, is in another mode, or would put the signal outside the
//! declared segments. A radio that cannot be read is never transmitted through.
//!
//! ```toml
//! [drivers.config]
//! frequency_hz = 144_800_000
//! [drivers.config.rig]
//! kind = "rigctld"              # or "flrig"
//! address = "127.0.0.1:4532"    # FLRig: 127.0.0.1:12345
//! modes = ["FM", "PKTFM"]       # optional
//! signal_hz = [-8000, 8000]     # occupied signal around the dial (FM, 16 kHz)
//! allowed = [{ low_hz = 144_794_000, high_hz = 144_990_000 }]
//! tune = true                   # set the dial to frequency_hz on start
//! ```
//!
//! **Working slots** (issue 36): `slots_hz` lists dial frequencies the router may move
//! an exchange with one neighbour to; `frequency_hz` is then the calling channel. The
//! driver retunes on the router's command, only once the radio has stopped
//! transmitting (it waits out the frames it gave the TNC, then reads the PTT back),
//! checks the new dial, and checks it again before every transmission as above. Each
//! slot must lie inside `allowed` when that is given.
//!
//! ```toml
//! # A Yaesu FTdx10 through rigctld (Hamlib model 1042), USB data on 20 m:
//! # rigctld -m 1042 -r /dev/cu.SLAB_USBtoUART -s 38400
//! frequency_hz = 14_105_000
//! [drivers.config.rig]
//! kind = "rigctld"
//! address = "127.0.0.1:4532"
//! modes = ["PKTUSB", "USB-D"]
//! signal_hz = [300, 2700]
//! allowed = [{ low_hz = 14_101_000, high_hz = 14_112_000 }]
//! slots_hz = [14_107_000, 14_109_000]
//! ```

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use am_host::caps::FrequencyRange;
use am_rig::{check_dial, DialPlan, Flrig, Rig, Rigctld, Segment};
use serde::Deserialize;

/// Which control program.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RigKind {
    /// Hamlib `rigctld` (text over TCP).
    Rigctld,
    /// FLRig (XML-RPC over HTTP).
    Flrig,
}

/// `[drivers.config.rig]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RigConfig {
    /// Control program.
    pub kind: RigKind,
    /// Its address, `host:port`.
    pub address: String,
    /// How far the dial may be from `frequency_hz` (rigs round to their tuning step).
    #[serde(default = "default_tolerance")]
    pub tolerance_hz: u64,
    /// Mode names the link accepts (any case). Empty: any mode.
    #[serde(default)]
    pub modes: Vec<String>,
    /// Occupied signal as offsets from the dial, Hz.
    #[serde(default)]
    pub signal_hz: [i64; 2],
    /// Segments the signal must stay inside. Empty: the dial and mode are checked, but
    /// not a band plan (until regional tables exist in the policy).
    #[serde(default)]
    pub allowed: Vec<FrequencyRange>,
    /// A good read-back is trusted this long before the next one, seconds.
    #[serde(default = "default_recheck")]
    pub recheck_s: u64,
    /// Tune the radio to `frequency_hz` when the link starts.
    #[serde(default)]
    pub tune: bool,
    /// Seconds to wait for the control program.
    #[serde(default = "default_timeout")]
    pub timeout_s: u64,
    /// Working slots: dial frequencies besides the calling channel (`frequency_hz`),
    /// at most 15. Empty: one shared channel.
    #[serde(default)]
    pub slots_hz: Vec<u64>,
    /// Pause after a retune before transmitting, ms (relays, synthesiser settling).
    #[serde(default = "default_settle")]
    pub settle_ms: u64,
}

const fn default_tolerance() -> u64 {
    100
}
const fn default_recheck() -> u64 {
    5
}
const fn default_timeout() -> u64 {
    2
}
const fn default_settle() -> u64 {
    100
}

/// Most working slots.
pub const MAX_SLOTS: usize = 15;

/// Extra wait before a retune where the PTT state cannot be read.
pub const PTT_UNKNOWN_MARGIN: Duration = Duration::from_millis(1500);

impl RigConfig {
    /// Check the slots: at most [`MAX_SLOTS`], none equal to the calling channel, and
    /// each inside `allowed` when that is given.
    ///
    /// # Errors
    /// What is wrong, for the operator.
    pub fn check_slots(&self, calling_hz: u64) -> Result<(), String> {
        if self.slots_hz.len() > MAX_SLOTS {
            return Err(format!("at most {MAX_SLOTS} slots_hz"));
        }
        let [lo, hi] = self.signal_hz;
        for &hz in &self.slots_hz {
            if hz == calling_hz {
                return Err(format!("slot {hz} Hz is the calling channel"));
            }
            let (a, b) = (hz.saturating_add_signed(lo), hz.saturating_add_signed(hi));
            if !self.allowed.is_empty()
                && !self.allowed.iter().any(|r| r.low_hz <= a && b <= r.high_hz)
            {
                return Err(format!("slot {hz} Hz puts the signal outside `allowed`"));
            }
        }
        Ok(())
    }
}

type Shared = Arc<Mutex<Option<Box<dyn Rig + Send>>>>;

/// Checks the rig before transmissions.
pub struct RigGuard {
    cfg: RigConfig,
    dial_hz: u64,
    rig: Shared,
    good_until: Option<Instant>,
}

impl std::fmt::Debug for RigGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RigGuard")
            .field("cfg", &self.cfg)
            .field("dial_hz", &self.dial_hz)
            .finish_non_exhaustive()
    }
}

impl RigGuard {
    /// A guard for a link tuned to `dial_hz`.
    #[must_use]
    pub fn new(cfg: RigConfig, dial_hz: u64) -> Self {
        Self {
            cfg,
            dial_hz,
            rig: Arc::new(Mutex::new(None)),
            good_until: None,
        }
    }

    fn plan(&self, read_hz: u64) -> DialPlan {
        let [lo, hi] = self.cfg.signal_hz;
        let allowed = if self.cfg.allowed.is_empty() {
            // No band plan given: accept wherever the signal falls around the dial.
            vec![Segment {
                low_hz: read_hz.saturating_add_signed(lo),
                high_hz: read_hz.saturating_add_signed(hi),
            }]
        } else {
            self.cfg
                .allowed
                .iter()
                .map(|r| Segment {
                    low_hz: r.low_hz,
                    high_hz: r.high_hz,
                })
                .collect()
        };
        DialPlan {
            dial_hz: self.dial_hz,
            tolerance_hz: self.cfg.tolerance_hz,
            signal_hz: (lo, hi),
            modes: self.cfg.modes.clone(),
            allowed,
        }
    }

    /// Run `f` on the rig in a blocking task, connecting first if needed. Drops the
    /// connection after a failure so the next call reconnects.
    async fn with_rig<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut dyn Rig) -> Result<T, String> + Send + 'static,
    ) -> Result<T, String> {
        let shared = self.rig.clone();
        let (kind, addr) = (self.cfg.kind, self.cfg.address.clone());
        let timeout = Duration::from_secs(self.cfg.timeout_s.max(1));
        tokio::task::spawn_blocking(move || {
            let mut slot = shared.lock().map_err(|_| "rig lock poisoned".to_string())?;
            if slot.is_none() {
                let rig: Box<dyn Rig + Send> = match kind {
                    RigKind::Rigctld => Box::new(
                        Rigctld::connect(addr.as_str(), timeout).map_err(|e| e.to_string())?,
                    ),
                    RigKind::Flrig => {
                        Box::new(Flrig::new(addr.as_str(), timeout).map_err(|e| e.to_string())?)
                    }
                };
                *slot = Some(rig);
            }
            let rig = slot.as_mut().expect("connected above");
            let r = f(rig.as_mut());
            if r.is_err() {
                *slot = None;
            }
            r
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// Tune the rig to the link's frequency (`tune = true`).
    ///
    /// # Errors
    /// The rig could not be reached or refused.
    pub async fn tune(&self) -> Result<(), String> {
        let hz = self.dial_hz;
        self.with_rig(move |r| r.set_frequency(hz).map_err(|e| e.to_string()))
            .await
    }

    /// The dial frequency of `slot` (0: the calling channel), if there is one.
    #[must_use]
    pub fn slot_hz(&self, calling_hz: u64, slot: u8) -> Option<u64> {
        match slot {
            0 => Some(calling_hz),
            s => self.cfg.slots_hz.get(usize::from(s) - 1).copied(),
        }
    }

    /// Pause after a retune.
    #[must_use]
    pub fn settle(&self) -> Duration {
        Duration::from_millis(self.cfg.settle_ms)
    }

    /// Wait until the transmitter is unkeyed (at most 30 s), so a retune never lands
    /// mid-transmission. Where the PTT cannot be read the state is unknown, so the
    /// guard waits [`PTT_UNKNOWN_MARGIN`] more (the caller has already waited out the
    /// estimated airtime of what the TNC was given) instead of retuning at once
    /// (issue 70).
    pub async fn wait_unkeyed(&self) {
        let until = Instant::now() + Duration::from_secs(30);
        while Instant::now() < until {
            match self.with_rig(|r| r.ptt().map_err(|e| e.to_string())).await {
                Ok(true) => tokio::time::sleep(Duration::from_millis(100)).await,
                Ok(false) => return,
                Err(_) => {
                    tokio::time::sleep(PTT_UNKNOWN_MARGIN).await;
                    return;
                }
            }
        }
    }

    /// Retune to `hz` and make it the frequency later read-backs are checked against.
    ///
    /// # Errors
    /// The rig could not be reached or refused.
    pub async fn retune(&mut self, hz: u64) -> Result<(), String> {
        self.good_until = None;
        self.dial_hz = hz;
        self.with_rig(move |r| r.set_frequency(hz).map_err(|e| e.to_string()))
            .await
    }

    /// Whether to tune on start.
    #[must_use]
    pub fn wants_tune(&self) -> bool {
        self.cfg.tune
    }

    /// May the link transmit now? A good read-back is reused for `recheck_s`.
    ///
    /// # Errors
    /// Why not, for the operator.
    pub async fn clear_to_send(&mut self) -> Result<(), String> {
        if self.good_until.is_some_and(|t| Instant::now() < t) {
            return Ok(());
        }
        self.good_until = None;
        let read = self
            .with_rig(|r| r.frequency().map_err(|e| e.to_string()))
            .await
            .map_err(|e| format!("rig could not be read back: {e}"))?;
        let plan = self.plan(read);
        self.with_rig(move |r| check_dial(r, &plan).map_err(|e| e.to_string()))
            .await?;
        self.good_until = Some(Instant::now() + Duration::from_secs(self.cfg.recheck_s));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults() {
        let c: RigConfig =
            toml::from_str("kind = \"rigctld\"\naddress = \"127.0.0.1:4532\"\n").unwrap();
        assert_eq!(c.kind, RigKind::Rigctld);
        assert_eq!((c.tolerance_hz, c.recheck_s, c.tune), (100, 5, false));
        let g = RigGuard::new(c, 144_800_000);
        let p = g.plan(144_800_050);
        assert_eq!(p.allowed[0].low_hz, 144_800_050);
        assert!(toml::from_str::<RigConfig>("kind = \"omnirig\"\naddress = \"x\"\n").is_err());
    }

    #[test]
    fn slots_must_fit_the_segments() {
        let c: RigConfig = toml::from_str(
            "kind = \"rigctld\"\naddress = \"x\"\nsignal_hz = [300, 2700]\n\
             allowed = [{ low_hz = 14_101_000, high_hz = 14_112_000 }]\n\
             slots_hz = [14_107_000, 14_109_000]\n",
        )
        .unwrap();
        assert!(c.check_slots(14_105_000).is_ok());
        assert!(c.check_slots(14_107_000).is_err());
        let mut out = c.clone();
        out.slots_hz.push(14_110_000);
        assert!(out.check_slots(14_105_000).unwrap_err().contains("outside"));
        let g = RigGuard::new(c, 14_105_000);
        assert_eq!(g.slot_hz(14_105_000, 0), Some(14_105_000));
        assert_eq!(g.slot_hz(14_105_000, 2), Some(14_109_000));
        assert_eq!(g.slot_hz(14_105_000, 3), None);
    }
}
