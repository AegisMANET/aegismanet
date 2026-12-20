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
}
