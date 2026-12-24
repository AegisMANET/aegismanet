//! The `kiss` driver.

use std::time::Duration;

use am_host::caps::{
    Attestation, CarrierClass, Certification, Direction, InterfaceKind, LinkCapabilities, Tuning,
};
use am_host::driver::{
    parse_config, Driver, DriverContext, DriverState, FrameMeta, LinkControl, TxOutcome,
};
use am_host::frequencies::{RadioSegments, RadioType};
use am_host::HostError;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::ax25::{self, Address};
use crate::kiss;

/// How the host reaches the TNC.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum LinkConfig {
    /// KISS over TCP: Direwolf, network TNCs, radios with a network KISS port.
    Tcp {
        /// `host:port`.
        address: String,
    },
    /// KISS over a serial port: USB CDC (handhelds with built-in TNCs, the reference
    /// node), a UART, or a Bluetooth serial port the OS has paired.
    Serial {
        /// Device path (`/dev/ttyUSB0`, `/dev/cu.usbmodem1101`, `COM4`).
        path: String,
        /// Baud rate (ignored by USB CDC devices).
        #[serde(default = "default_baud")]
        baud: u32,
    },
    /// KISS over a BLE serial service (for example a Mobilinkd TNC or a radio's BLE
    /// KISS port). Needs the BLE central backend in `am-host-iface`.
    Ble {
        /// Device address or name.
        device: String,
    },
}

const fn default_baud() -> u32 {
    9600
}

/// What is on the other end.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum RadioProfile {
    /// A ham radio behind a TNC: amateur carrier, AX.25 UI framing.
    AmateurTnc,
    /// An AegisMANET reference node in radio-modem role: licence-free, raw frames.
    ReferenceNode,
}

/// How far past the estimated end of its frames the transmitter may stay keyed
/// before the watchdog counts it as stuck.
const PTT_OVERRUN: Duration = Duration::from_secs(10);

/// Default key-up allowance per frame, ms.
pub const DEFAULT_KEYUP_MS: u64 = 500;

/// `kiss` driver configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KissConfig {
    /// Byte path to the TNC.
    pub link: LinkConfig,
    /// Radio profile.
    pub profile: RadioProfile,
    /// Station callsign (`CALL` or `CALL-SSID`) for AX.25 source addresses. Optional:
    /// the link identifies with the operator's callsign from amateur mode (with `ssid`).
    /// If given, its base must be the operator's home callsign, or the link does not
    /// transmit (issue 75).
    #[serde(default)]
    pub callsign: Option<String>,
    /// AX.25 SSID (0-15) added to the operator's callsign when `callsign` is not given.
    #[serde(default)]
    pub ssid: Option<u8>,
    /// KISS port number on multi-port TNCs.
    #[serde(default)]
    pub port: u8,
    /// Declared air bit rate. Frames are handed to the TNC no faster than this (with
    /// `keyup_ms` per frame), so that they wait in the node's priority queue and not in
    /// the TNC. Unset: 1200 bit/s is assumed for pacing.
    #[serde(default)]
    pub bitrate_bps: Option<u64>,
    /// Time the TNC takes to key up the transmitter for each frame (its TXDELAY plus
    /// margin), for pacing. Default 500 ms.
    #[serde(default)]
    pub keyup_ms: Option<u64>,
    /// Declared largest payload per frame (defaults: 240 amateur, 255 reference node).
    #[serde(default)]
    pub mtu: Option<usize>,
    /// Declared frequency in Hz. The link transmits only if it is in a range that the
    /// mode profile's frequency table has switched on, or in the rig's own `allowed`.
    #[serde(default)]
    pub frequency_hz: Option<u64>,
    /// Without rig control: the occupied signal as offsets from `frequency_hz`, so that
    /// the whole signal is checked against the frequency table. With rig control, the
    /// rig's own `signal_hz` is used.
    #[serde(default)]
    pub signal_hz: [i64; 2],
    /// What kind of radio this is, for the web UI's Frequencies page.
    #[serde(default)]
    #[allow(dead_code)] // read from the configuration by the UI
    pub radio_type: Option<RadioType>,
    /// The most of any hour this station may transmit, in permille, where the operator
    /// knows a limit for the band. On a licence-free link in 863-870 MHz the band's own
    /// limit applies anyway; this can only tighten it.
    #[serde(default)]
    pub duty_cycle_permille: Option<u16>,
    /// Rig control: read the radio back before transmitting (see [`crate::rig`]).
    /// Needs `frequency_hz`.
    #[serde(default)]
    pub rig: Option<crate::rig::RigConfig>,
}

/// The `kiss` driver.
#[derive(Debug)]
pub struct KissDriver {
    cfg: KissConfig,
    callsign: Option<Address>,
}

impl KissDriver {
    /// Build from config.
    ///
    /// # Errors
    /// Bad configuration or callsign.
    pub fn from_config(t: &toml::Table) -> Result<Box<dyn Driver>, HostError> {
        let cfg: KissConfig = parse_config(t)?;
        if cfg.rig.is_some() && cfg.frequency_hz.is_none() {
            return Err(HostError::Config(
                "rig control needs frequency_hz: the frequency the radio should be on".into(),
            ));
        }
        if let (Some(r), Some(hz)) = (&cfg.rig, cfg.frequency_hz) {
            r.check_slots(hz)
                .map_err(|e| HostError::Config(format!("rig: {e}")))?;
        }
        if cfg.ssid.is_some_and(|s| s > 15) {
            return Err(HostError::Config("ssid must be 0-15".into()));
        }
        let callsign = match &cfg.callsign {
            Some(c) => Some(
                Address::parse(c)
                    .ok_or_else(|| HostError::Config(format!("bad callsign '{c}'")))?,
            ),
            None => None,
        };
        Ok(Box::new(Self { cfg, callsign }))
    }

    /// Working slots the rig configuration offers.
    fn slot_count(&self) -> u8 {
        self.cfg
            .rig
            .as_ref()
            .map_or(0, |r| u8::try_from(r.slots_hz.len()).unwrap_or(0))
    }

    /// The capabilities this configuration reports.
    #[must_use]
    pub fn caps(&self) -> LinkCapabilities {
        // The calling channel first, then each working slot in order, so that the router
        // can tell whether a neighbour's slot numbers name the same frequencies (issue
        // 70).
        let point = |f: u64| am_host::caps::FrequencyRange {
            low_hz: f,
            high_hz: f,
        };
        let freqs = self
            .cfg
            .frequency_hz
            .map(|f| {
                std::iter::once(f)
                    .chain(self.cfg.rig.iter().flat_map(|r| r.slots_hz.iter().copied()))
                    .map(point)
                    .collect()
            })
            .unwrap_or_default();
        let segments = self.cfg.rig.as_ref().map_or_else(
            || RadioSegments {
                signal_hz: self.cfg.signal_hz,
                ..RadioSegments::default()
            },
            crate::rig::RigConfig::segments,
        );
        match self.cfg.profile {
            RadioProfile::AmateurTnc => LinkCapabilities {
                interface: InterfaceKind::AttachedRadio,
                carrier: CarrierClass::Amateur,
                direction: Direction::HalfDuplex,
                tuning: if self.cfg.rig.is_some() {
                    Tuning::Software
                } else {
                    Tuning::Operator
                },
                frequencies: freqs,
                mtu: self.cfg.mtu.unwrap_or(256 - 16),
                bitrate_bps: self.cfg.bitrate_bps.or(Some(1200)),
                certification: Certification::Amateur,
                // Every frame carries a callsign in its AX.25 source address: the
                // operator's, or the configured one when it is the operator's (issue 75).
                station_id: true,
                attestation: Attestation::Declared,
                leaf: false,
                slots: self.slot_count(),
                duty_cycle_permille: self.cfg.duty_cycle_permille,
                segments,
            },
            RadioProfile::ReferenceNode => LinkCapabilities {
                interface: InterfaceKind::AttachedRadio,
                carrier: CarrierClass::LicenceFree,
                direction: Direction::HalfDuplex,
                tuning: Tuning::Software,
                frequencies: freqs,
                mtu: self.cfg.mtu.unwrap_or(255),
                bitrate_bps: self.cfg.bitrate_bps,
                certification: Certification::Certified,
                station_id: false,
                attestation: Attestation::Declared,
                leaf: false,
                slots: self.slot_count(),
                // The band's limit where the frequency is known and the table covers it,
                // tightened (never loosened) by the configuration.
                duty_cycle_permille: match (
                    self.cfg
                        .frequency_hz
                        .and_then(am_host::caps::srd_duty_cycle_permille),
                    self.cfg.duty_cycle_permille,
                ) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                },
                segments,
            },
        }
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

async fn open(link: &LinkConfig) -> Result<Box<dyn Stream>, HostError> {
    match link {
        LinkConfig::Tcp { address } => {
            let s = tokio::net::TcpStream::connect(address).await?;
            s.set_nodelay(true)?;
            Ok(Box::new(s))
        }
        #[cfg(feature = "serial")]
        LinkConfig::Serial { path, baud } => {
            use tokio_serial::SerialPortBuilderExt as _;
            let s = tokio_serial::new(path, *baud)
                .open_native_async()
                .map_err(|e| HostError::Io(e.into()))?;
            Ok(Box::new(s))
        }
        #[cfg(not(feature = "serial"))]
        LinkConfig::Serial { .. } => Err(HostError::Unsupported(
            "built without the `serial` feature".into(),
        )),
        LinkConfig::Ble { .. } => Err(HostError::Unsupported(
            "KISS over BLE needs the BLE central backend (not implemented yet)".into(),
        )),
    }
}

fn describe(link: &LinkConfig) -> String {
    match link {
        LinkConfig::Tcp { address } => format!("tcp {address}"),
        LinkConfig::Serial { path, baud } => format!("serial {path} @ {baud}"),
        LinkConfig::Ble { device } => format!("ble {device}"),
    }
}

impl Driver for KissDriver {
    fn start(self: Box<Self>, ctx: DriverContext) -> Result<(), HostError> {
        if matches!(self.cfg.link, LinkConfig::Ble { .. })
            || (cfg!(not(feature = "serial")) && matches!(self.cfg.link, LinkConfig::Serial { .. }))
        {
            // Fail fast for paths this build cannot open at all.
            return Err(HostError::Unsupported(match self.cfg.link {
                LinkConfig::Ble { .. } => {
                    "KISS over BLE needs the BLE central backend (not implemented yet)".into()
                }
                _ => "built without the `serial` feature".into(),
            }));
        }
        let caps = self.caps();
        tokio::spawn(async move {
            let mut backoff = Duration::from_secs(1);
            let name = describe(&self.cfg.link);
            loop {
                let stream = tokio::select! {
                    () = ctx.cancel.cancelled() => return,
                    s = open(&self.cfg.link) => s,
                };
                match stream {
                    Ok(s) => {
                        backoff = Duration::from_secs(1);
                        // Without rig control the configured frequency is only a label
                        // (issue 76).
                        let unverified = if self.cfg.rig.is_none()
                            && self.cfg.profile == RadioProfile::AmateurTnc
                        {
                            "; frequency not verified (no rig control)"
                        } else {
                            ""
                        };
                        ctx.sink
                            .status(
                                DriverState::Running,
                                format!("{name}, {:?}{unverified}", self.cfg.profile),
                            )
                            .await;
                        self.run(s, &ctx, caps.clone()).await;
                        if ctx.cancel.is_cancelled() {
                            return;
                        }
                        ctx.sink
                            .status(
                                DriverState::Starting,
                                format!("{name}: disconnected, retrying"),
                            )
                            .await;
                    }
                    Err(e) => {
                        ctx.sink
                            .status(
                                DriverState::Starting,
                                format!("{name}: {e}; retrying in {}s", backoff.as_secs()),
                            )
                            .await
                    }
                }
                tokio::select! {
                    () = ctx.cancel.cancelled() => return,
                    () = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        });
        Ok(())
    }
}

/// Sleep until `t`, or forever without one (for a `select!` arm that is off).
async fn sleep_until_opt(t: Option<tokio::time::Instant>) {
    match t {
        Some(t) => tokio::time::sleep_until(t).await,
        None => std::future::pending().await,
    }
}

impl KissDriver {
    /// The AX.25 source address to send with, and the full callsign when the address
    /// cannot carry it (portable forms such as `EA/W1ABC`), from the operator's callsign
    /// in amateur mode (issue 75).
    ///
    /// # Errors
    /// Why the link may not transmit: no operator callsign, a configured callsign that
    /// is not the operator's, or one that does not fit AX.25.
    fn on_air_call(&self, operator: Option<&str>) -> Result<(Address, Option<String>), String> {
        use am_host::station_id::{home_call, matches_operator};
        let Some(op) = operator.filter(|c| !c.is_empty()) else {
            return Err("amateur mode is off: no operator callsign".into());
        };
        let src = match &self.callsign {
            Some(c) if !matches_operator(&c.call, op) => {
                return Err(format!(
                    "driver callsign {c} is not the operator's callsign {op}"
                ));
            }
            Some(c) => c.clone(),
            None => {
                let home = home_call(op);
                let with_ssid = match self.cfg.ssid.filter(|s| *s > 0) {
                    Some(s) => format!("{home}-{s}"),
                    None => home.to_string(),
                };
                Address::parse(&with_ssid)
                    .ok_or_else(|| format!("callsign {op} does not fit an AX.25 address"))?
            }
        };
        let full = (!src.call.eq_ignore_ascii_case(op)).then(|| op.to_ascii_uppercase());
        Ok((src, full))
    }

    async fn run(&self, s: Box<dyn Stream>, ctx: &DriverContext, caps: LinkCapabilities) {
        let (mut rd, mut wr) = tokio::io::split(s);
        // One frame at a time: the node keeps the rest in its priority queue (issue 63).
        let (tx, mut out) = mpsc::channel::<Vec<u8>>(1);
        let can_tx = caps.direction.can_tx();
        let mtu = caps.mtu;
        let mut guard = self
            .cfg
            .rig
            .clone()
            .zip(self.cfg.frequency_hz)
            .map(|(r, hz)| {
                crate::rig::RigGuard::new(r, hz, self.cfg.profile == RadioProfile::AmateurTnc)
            });
        // Transmit watchdog (issue 76): a PTT read once a second; `keyed_since` is when
        // the transmitter was first seen keyed in the current run of reads, `stuck`
        // stops the link transmitting once the watchdog has had to unkey it.
        let watchdog = guard.as_ref().and_then(crate::rig::RigGuard::watchdog);
        let mut ptt_tick = tokio::time::interval(Duration::from_secs(1));
        ptt_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut keyed_since: Option<tokio::time::Instant> = None;
        let mut stuck = false;
        // Station identification (issue 75): the operator's callsign, and plain-text ID
        // frames where the AX.25 address cannot carry it in full.
        let op_call = ctx.operator.clone();
        let mut ids = am_host::station_id::IdTimer::new();
        let mut call_refused: Option<String> = None;
        if let Some(g) = guard.as_ref().filter(|g| g.wants_tune()) {
            if let Err(e) = g.tune().await {
                tracing::warn!(error = %e, "could not tune the rig");
            }
        }
        let mut refused = false;
        let (ctl_tx, mut ctl) = mpsc::channel::<LinkControl>(8);
        let control = (caps.slots > 0 && guard.is_some()).then_some(ctl_tx);
        let bitrate = caps.bitrate_bps.unwrap_or(1200).max(1);
        let keyup = Duration::from_millis(self.cfg.keyup_ms.unwrap_or(DEFAULT_KEYUP_MS));
        // Every frame taken is reported as sent or dropped, so the router's counters and
        // the radio log show what went on air (issue 71).
        let id = ctx.sink.up_confirming("radio", caps, tx, control).await;
        // Where the radio is: the calling channel, or the slot it was retuned to.
        let mut on_hz = self.cfg.frequency_hz;
        let mut dec = kiss::Decoder::new(mtu + 32);
        let mut buf = vec![0u8; 4096];
        // Frames taken from the runtime, a retune waiting for its turn, and when the
        // TNC should be done sending what it was given.
        let mut taken: u64 = 0;
        let mut pending: Option<(u8, u64)> = None;
        let mut on_air_until = tokio::time::Instant::now();
        loop {
            if let Some((slot, _)) = pending.filter(|p| taken >= p.1) {
                pending = None;
                if let (Some(g), Some(calling)) = (guard.as_mut(), self.cfg.frequency_hz) {
                    if let Some(hz) = g.slot_hz(calling, slot) {
                        // Never retune mid-transmission: wait out what the TNC was
                        // given, then for the PTT to drop.
                        tokio::time::sleep_until(on_air_until).await;
                        g.wait_unkeyed().await;
                        match g.retune(hz).await {
                            Ok(()) => {
                                tracing::debug!(slot, hz, "retuned");
                                on_hz = Some(hz);
                                ctx.sink.tuned(&id, slot, None).await;
                            }
                            Err(e) => {
                                // The router gives the slot up (issue 70).
                                tracing::warn!(slot, hz, error = %e, "could not retune");
                                ctx.sink.tuned(&id, slot, Some(e)).await;
                            }
                        }
                        tokio::time::sleep(g.settle()).await;
                    }
                }
            }
            let take = pending.is_none_or(|p| taken < p.1);
            // Hand the TNC the next frame only when it is about to finish the last, so
            // that it never holds more than about two.
            let next_at = on_air_until.checked_sub(keyup).unwrap_or(on_air_until);
            let paced = tokio::time::Instant::now() >= next_at;
            tokio::select! {
                biased;
                () = ctx.cancel.cancelled() => break,
                Some(LinkControl::Tune { slot, after_frames }) = ctl.recv() => {
                    pending = Some((slot, after_frames));
                }
                () = tokio::time::sleep_until(next_at), if take && !paced => {}
                () = sleep_until_opt(ids.due_at()), if ids.due_at().is_some() && !stuck => {
                    // The exchange went quiet: identify in full once.
                    let call = self.on_air_call(op_call.borrow().callsign.as_deref());
                    if let Ok((src, Some(full))) = call {
                        let bytes = kiss::encode(self.cfg.port, &ax25::encode_id(&src, &full));
                        if wr.write_all(&bytes).await.is_err() {
                            break;
                        }
                        let air = Duration::from_millis(bytes.len() as u64 * 8 * 1000 / bitrate) + keyup;
                        on_air_until = on_air_until.max(tokio::time::Instant::now()) + air;
                    }
                    ids.note_id(tokio::time::Instant::now());
                }
                _ = ptt_tick.tick(), if watchdog.is_some() && !stuck => {
                    let (Some(g), Some(max)) = (guard.as_ref(), watchdog) else { continue };
                    let now = tokio::time::Instant::now();
                    match g.keyed().await {
                        Ok(true) => {
                            let since = *keyed_since.get_or_insert(now);
                            let overrun = now > on_air_until + PTT_OVERRUN;
                            if (overrun && now - since > PTT_OVERRUN) || now - since > max {
                                let r = g.unkey().await;
                                stuck = true;
                                let msg = format!(
                                    "transmitter stuck keyed for {} s: {}; not transmitting until the driver restarts",
                                    (now - since).as_secs(),
                                    match &r {
                                        Ok(()) => "unkeyed by the watchdog".to_string(),
                                        Err(e) => format!("could not unkey it ({e})"),
                                    }
                                );
                                tracing::error!("{msg}");
                                ctx.sink.status(DriverState::Failed, msg).await;
                            }
                        }
                        Ok(false) => keyed_since = None,
                        Err(_) => {}
                    }
                }
                Some(frame) = out.recv(), if take && paced => {
                    taken += 1;
                    if stuck {
                        ctx.sink.tx_done(&id, TxOutcome::dropped("transmit watchdog tripped")).await;
                        continue;
                    }
                    if !can_tx {
                        ctx.sink.tx_done(&id, TxOutcome::dropped("receive-only link")).await;
                        continue;
                    }
                    if frame.len() > mtu {
                        ctx.sink.tx_done(&id, TxOutcome::dropped("larger than the MTU")).await;
                        continue;
                    }
                    if let Some(g) = guard.as_mut() {
                        // Attended or unattended operation, each with its own ranges
                        // (issue 73), as they are now.
                        {
                            let op = op_call.borrow();
                            g.set_operation(op.attended, &op.ranges);
                        }
                        match g.clear_to_send().await {
                            Ok(()) if refused => {
                                refused = false;
                                ctx.sink.status(DriverState::Running, "rig back on frequency".to_string()).await;
                            }
                            Ok(()) => {}
                            Err(e) => {
                                // Tell the operator once per episode, not per frame.
                                if !refused {
                                    tracing::warn!(reason = %e, "not transmitting");
                                    ctx.sink.status(DriverState::Running, format!("not transmitting: {e}")).await;
                                }
                                refused = true;
                                ctx.sink.tx_done(&id, TxOutcome::dropped(format!("rig check: {e}"))).await;
                                continue;
                            }
                        }
                    }
                    let payload = match self.cfg.profile {
                        RadioProfile::AmateurTnc => {
                            let call = self.on_air_call(op_call.borrow().callsign.as_deref());
                            let (src, full) = match call {
                                Ok(c) => {
                                    if call_refused.take().is_some() {
                                        ctx.sink.status(DriverState::Running, "callsign matches the operator's".to_string()).await;
                                    }
                                    c
                                }
                                Err(reason) => {
                                    if call_refused.as_deref() != Some(reason.as_str()) {
                                        tracing::warn!(%reason, "not transmitting");
                                        ctx.sink.status(DriverState::Running, format!("not transmitting: {reason}")).await;
                                        call_refused = Some(reason.clone());
                                    }
                                    ctx.sink.tx_done(&id, TxOutcome::dropped(reason)).await;
                                    continue;
                                }
                            };
                            let now = tokio::time::Instant::now();
                            if let Some(full) = full.as_deref().filter(|_| ids.due_before_tx(now)) {
                                let bytes = kiss::encode(self.cfg.port, &ax25::encode_id(&src, full));
                                if wr.write_all(&bytes).await.is_err() {
                                    ctx.sink.tx_done(&id, TxOutcome::dropped("TNC connection lost")).await;
                                    break;
                                }
                                let air = Duration::from_millis(bytes.len() as u64 * 8 * 1000 / bitrate) + keyup;
                                on_air_until = on_air_until.max(now) + air;
                                ids.note_id(now);
                            }
                            if full.is_some() {
                                ids.note_tx(now);
                            }
                            ax25::encode_ui(&src, &frame)
                        }
                        RadioProfile::ReferenceNode => frame,
                    };
                    let bytes = kiss::encode(self.cfg.port, &payload);
                    if wr.write_all(&bytes).await.is_err() {
                        ctx.sink.tx_done(&id, TxOutcome::dropped("TNC connection lost")).await;
                        break;
                    }
                    ctx.sink.tx_done(&id, TxOutcome::sent(on_hz)).await;
                    // Airtime of this frame plus its key-up.
                    let air = Duration::from_millis(bytes.len() as u64 * 8 * 1000 / bitrate) + keyup;
                    on_air_until = on_air_until.max(tokio::time::Instant::now()) + air;
                }
                n = rd.read(&mut buf) => {
                    let n = match n {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    for (cmd, data) in dec.feed(&buf[..n]) {
                        if cmd != kiss::data_cmd(self.cfg.port) {
                            continue;
                        }
                        // Someone else held the channel for this frame: what we gave
                        // the TNC and it has not sent yet waited that long too.
                        let now = tokio::time::Instant::now();
                        if on_air_until > now {
                            on_air_until += Duration::from_millis((data.len() as u64 + 2) * 8 * 1000 / bitrate) + keyup;
                        }
                        let (info, meta) = match self.cfg.profile {
                            RadioProfile::AmateurTnc => match ax25::decode_ui(&data) {
                                Some((src, info)) => (
                                    info.to_vec(),
                                    FrameMeta {
                                        callsign: Some(src.to_string()),
                                        ..FrameMeta::default()
                                    },
                                ),
                                None => continue,
                            },
                            RadioProfile::ReferenceNode => (data, FrameMeta::default()),
                        };
                        ctx.sink.frame_with(&id, info, meta).await;
                    }
                }
            }
        }
        ctx.sink.down(&id).await;
    }
}
