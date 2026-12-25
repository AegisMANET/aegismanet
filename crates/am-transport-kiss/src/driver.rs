//! The `kiss` driver.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use am_host::audio::AudioConfig;
use am_host::caps::{
    Attestation, CarrierClass, Certification, Direction, InterfaceKind, LinkCapabilities, Tuning,
};
use am_host::config::DriverConfig;
use am_host::driver::{
    parse_config, Driver, DriverContext, DriverState, FrameMeta, LinkControl, TxOutcome,
};
use am_host::frequencies::{RadioSegments, RadioType};
use am_host::registry::RadioLink;
use am_host::HostError;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::ax25::{self, Address};
use crate::kiss;
use crate::program::{self, Program};
use crate::tnc::{self, Software, TncConfig, TncType};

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
    /// The pseudo terminal of the Direwolf this driver starts. Unlike its network port,
    /// only this computer can reach it. Not on Windows.
    Pty,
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
    /// What kind of TNC it is, and how to start a software one (see [`crate::tnc`]).
    #[serde(default)]
    pub tnc: Option<TncConfig>,
    /// Obsolete: the link always identifies with the operator's callsign from amateur mode
    /// (issue 75). Accepted from earlier configurations, where only its SSID still counts,
    /// if `ssid` is not given.
    #[serde(default)]
    pub callsign: Option<String>,
    /// AX.25 SSID (0-15) added to the operator's callsign.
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

/// The local name of the driver's one link.
const LINK: &str = "radio";

/// The radio that a configuration can put on the air (see
/// [`am_host::registry::RadioCheck`]). Not the node's own Direwolf without a sound card,
/// which cannot run, or without push-to-talk, which only listens. A startup command or
/// settings file of the operator's own is taken to transmit, since the node cannot tell.
#[must_use]
pub fn radio_link(
    state_dir: &Path,
    d: &DriverConfig,
    sound: Option<&AudioConfig>,
) -> Option<RadioLink> {
    let driver = KissDriver::parse(&d.config).ok()?;
    if let Some(t) = &driver.cfg.tnc {
        if t.kind == TncType::Direwolf {
            let settings = Software::Direwolf.settings(&tnc::folder(state_dir, &d.name));
            let command = t.command.as_deref().map(tnc::split).transpose().ok()?;
            let named = command.is_none_or(|c| c.iter().any(|a| Path::new(a) == settings));
            let text = std::fs::read_to_string(&settings).ok();
            let edited = text.as_deref().is_some_and(|t| !tnc::is_ours(t));
            if named && !edited {
                sound?;
                if t.ptt.is_none() && !text.as_deref().is_some_and(tnc::has_own_ptt) {
                    return None;
                }
            }
        }
    }
    Some(RadioLink {
        link: format!("{}/{LINK}", d.name),
        caps: driver.caps(),
    })
}

/// The `kiss` driver.
#[derive(Debug)]
pub struct KissDriver {
    cfg: KissConfig,
}

impl KissDriver {
    /// Build from config.
    ///
    /// # Errors
    /// Bad configuration.
    pub fn from_config(t: &toml::Table) -> Result<Box<dyn Driver>, HostError> {
        Ok(Box::new(Self::parse(t)?))
    }

    fn parse(t: &toml::Table) -> Result<Self, HostError> {
        let mut cfg: KissConfig = parse_config(t)?;
        if cfg.rig.is_some() && cfg.frequency_hz.is_none() {
            return Err(HostError::Config(
                "rig control needs frequency_hz: the frequency the radio should be on".into(),
            ));
        }
        if let (Some(r), Some(hz)) = (&cfg.rig, cfg.frequency_hz) {
            r.check_slots(hz)
                .map_err(|e| HostError::Config(format!("rig: {e}")))?;
        }
        let software = cfg.tnc.as_ref().and_then(|t| t.kind.software());
        if let Some(c) = cfg.tnc.as_ref().and_then(|t| t.command.as_ref()) {
            tnc::split(c).map_err(HostError::Config)?;
        }
        match (&cfg.link, software) {
            (LinkConfig::Pty, Some(Software::Direwolf)) if tnc::PTY => {}
            (LinkConfig::Pty, _) => {
                return Err(HostError::Config(
                    "a pty link needs tnc type direwolf, and not Windows".into(),
                ))
            }
            (LinkConfig::Tcp { .. }, _) | (_, None) => {}
            (_, Some(s)) => {
                return Err(HostError::Config(format!(
                    "the link to {} must be tcp{}",
                    s.title(),
                    if tnc::PTY && s == Software::Direwolf {
                        " or pty"
                    } else {
                        ""
                    }
                )))
            }
        }
        if cfg.ssid.is_some_and(|s| s > 15) {
            return Err(HostError::Config("ssid must be 0-15".into()));
        }
        if let Some(c) = &cfg.callsign {
            tracing::warn!(
                "the kiss driver's callsign '{c}' is no longer used: the link sends the \
                 operator's; set only ssid here"
            );
            let ssid = Address::parse(c).map(|a| a.ssid);
            cfg.ssid = cfg.ssid.or(ssid);
        }
        Ok(Self { cfg })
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
                // operator's (issue 75).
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
        LinkConfig::Pty => Err(HostError::Unsupported(
            "the pseudo terminal is known only once Direwolf runs".into(),
        )),
        LinkConfig::Ble { .. } => Err(HostError::Unsupported(
            "KISS over BLE needs the BLE central backend (not implemented yet)".into(),
        )),
    }
}

/// [`open`], giving up soon.
async fn open_soon(link: &LinkConfig) -> Result<Box<dyn Stream>, HostError> {
    tokio::time::timeout(Duration::from_millis(500), open(link))
        .await
        .map_err(|_| HostError::Io(std::io::ErrorKind::TimedOut.into()))?
}

/// Why a software TNC's session ended.
enum End {
    /// The driver must stop.
    Stop,
    /// The operator chose another sound card.
    OtherCard,
    /// Something went wrong.
    Failed(String),
}

/// The sound card a software TNC runs on, and changes to that choice.
struct Card {
    all: tokio::sync::watch::Receiver<BTreeMap<String, AudioConfig>>,
    driver: String,
    now: Option<AudioConfig>,
}

impl Card {
    fn new(ctx: &DriverContext) -> Self {
        Self {
            all: ctx.sound.clone(),
            driver: ctx.sink.instance().to_string(),
            now: None,
        }
    }

    fn current(&mut self) -> Option<AudioConfig> {
        self.all.borrow_and_update().get(&self.driver).cloned()
    }

    /// Wait until another card is chosen than the one in `now`.
    async fn changed(&mut self) {
        let id = |a: &Option<AudioConfig>| a.as_ref().map(|a| (a.input.clone(), a.name.clone()));
        while id(&self.current()) == id(&self.now) {
            if self.all.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

/// Open a pseudo terminal. Its reads and writes run on the blocking pool, through a file
/// each: a pending read would hold up the writes of a shared one. The read ends when the
/// program behind the terminal does.
///
/// The terminal must carry bytes as they are. Direwolf sees to that before anyone opens it,
/// but macOS refuses that until then, and opens it in line mode: it waits for whole lines,
/// changes some bytes, and sends every received packet back to Direwolf as an echo.
#[cfg(unix)]
async fn open_pty(path: &std::path::Path) -> std::io::Result<Box<dyn Stream>> {
    use rustix::termios::{tcgetattr, tcsetattr, OptionalActions};
    use std::os::unix::fs::OpenOptionsExt;
    let path = path.to_path_buf();
    let open = move || {
        // Never let it become the node's controlling terminal.
        let flags = i32::try_from(rustix::fs::OFlags::NOCTTY.bits()).unwrap_or(0);
        let mut how = std::fs::OpenOptions::new();
        how.custom_flags(flags);
        let rd = how.clone().read(true).open(&path)?;
        let mut mode = tcgetattr(&rd)?;
        mode.make_raw();
        // This also drops what came in before, which may be damaged.
        tcsetattr(&rd, OptionalActions::Flush, &mode)?;
        std::io::Result::Ok((rd, how.write(true).open(&path)?))
    };
    let (rd, wr) = tokio::task::spawn_blocking(open)
        .await
        .map_err(std::io::Error::other)??;
    Ok(Box::new(tokio::io::join(
        tokio::fs::File::from_std(rd),
        tokio::fs::File::from_std(wr),
    )))
}

#[cfg(not(unix))]
async fn open_pty(_: &std::path::Path) -> std::io::Result<Box<dyn Stream>> {
    Err(std::io::ErrorKind::Unsupported.into())
}

fn describe(link: &LinkConfig) -> String {
    match link {
        LinkConfig::Tcp { address } => format!("tcp {address}"),
        LinkConfig::Serial { path, baud } => format!("serial {path} @ {baud}"),
        LinkConfig::Pty => "pseudo terminal".into(),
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
        if let Some(what) = self.cfg.tnc.as_ref().and_then(|t| t.kind.software()) {
            tokio::spawn(async move { self.run_software(what, ctx, caps).await });
            return Ok(());
        }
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
                        ctx.sink
                            .status(DriverState::Running, self.running(&name))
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
    /// The status detail of a running link.
    fn running(&self, name: &str) -> String {
        // Without rig control the configured frequency is only a label (issue 76).
        let unverified = if self.cfg.rig.is_none() && self.cfg.profile == RadioProfile::AmateurTnc {
            "; frequency not verified (no rig control)"
        } else {
            ""
        };
        format!("{name}, {:?}{unverified}", self.cfg.profile)
    }

    /// Run a software TNC and the link through it, starting both again when the program
    /// ends or the operator chooses another sound card.
    async fn run_software(&self, what: Software, ctx: DriverContext, caps: LinkCapabilities) {
        let folder = tnc::folder(&ctx.state_dir, ctx.sink.instance());
        let turn = program::turn(&folder);
        let _turn = tokio::select! {
            () = ctx.cancel.cancelled() => return,
            t = turn.lock() => t,
        };
        let mut card = Card::new(&ctx);
        let mut backoff = Duration::from_secs(1);
        let (mut said, mut noted) = (String::new(), None);
        loop {
            card.now = card.current();
            let started = tokio::time::Instant::now();
            let end = match self.launch(what, &ctx, &card, &mut noted).await {
                Ok(mut p) => {
                    let end = self.session(what, &ctx, &caps, &mut p, &mut card).await;
                    p.stop().await;
                    end
                }
                Err(e) => End::Failed(e),
            };
            match end {
                End::Stop => return,
                End::OtherCard => continue,
                End::Failed(why) => {
                    if started.elapsed() > Duration::from_secs(60) {
                        backoff = Duration::from_secs(1);
                    }
                    if why != said {
                        tracing::warn!(driver = ctx.sink.instance(), reason = %why, "software TNC");
                        said.clone_from(&why);
                    }
                    let detail = format!("{why}; trying again in {} s", backoff.as_secs());
                    ctx.sink.status(DriverState::Failed, detail).await;
                }
            }
            tokio::select! {
                () = ctx.cancel.cancelled() => return,
                () = card.changed() => {}
                () = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }

    /// Start the program.
    async fn launch(
        &self,
        what: Software,
        ctx: &DriverContext,
        card: &Card,
        noted: &mut Option<String>,
    ) -> Result<Program, String> {
        let title = what.title();
        let name = ctx.sink.instance();
        let call = ctx.operator.borrow().callsign.clone();
        let call = self.on_air_call(call.as_deref()).ok();
        let call = call.map(|(address, _)| address.to_string());
        let launch = program::prepare(
            what,
            &self.cfg,
            &ctx.state_dir,
            name,
            card.now.as_ref(),
            call.as_deref(),
        )?;
        if let LinkConfig::Tcp { address } = &self.cfg.link {
            if open_soon(&self.cfg.link).await.is_ok() {
                return Err(format!(
                    "another program already answers at {address}. Stop it, or set the TNC type \
                     to Manual to use it"
                ));
            }
        }
        if *noted != launch.note {
            if let Some(n) = &launch.note {
                ctx.sink.output(title, n.clone()).await;
            }
            noted.clone_from(&launch.note);
        }
        let status = ctx
            .sink
            .status(DriverState::Starting, format!("starting {title}"));
        status.await;
        launch.start(&ctx.sink).await
    }

    /// Connect to a started program and run the link until something ends it.
    async fn session(
        &self,
        what: Software,
        ctx: &DriverContext,
        caps: &LinkCapabilities,
        p: &mut Program,
        card: &mut Card,
    ) -> End {
        let stream = tokio::select! {
            () = ctx.cancel.cancelled() => return End::Stop,
            () = card.changed() => return End::OtherCard,
            s = self.connect(what, ctx, p) => match s {
                Ok(s) => s,
                Err(e) => return End::Failed(e),
            },
        };
        let detail = format!(
            "{} is running, {}",
            what.title(),
            self.running(&describe(&self.cfg.link))
        );
        ctx.sink.status(DriverState::Running, detail).await;
        let mut link = ctx.clone();
        link.cancel = ctx.cancel.child_token();
        let run = self.run(stream, &link, caps.clone());
        tokio::pin!(run);
        let end = tokio::select! {
            () = &mut run => None,
            why = p.ended() => Some(End::Failed(why)),
            () = card.changed() => Some(End::OtherCard),
        };
        if let Some(end) = end {
            // Let the link report itself down.
            link.cancel.cancel();
            run.await;
            return end;
        }
        if ctx.cancel.is_cancelled() {
            return End::Stop;
        }
        // The connection went first. Usually the program is ending, and says why.
        let why = tokio::time::timeout(Duration::from_secs(2), p.ended()).await;
        End::Failed(why.unwrap_or_else(|_| format!("{} closed the connection", what.title())))
    }

    /// Connect to a started program, for as long as that takes: Direwolf may be waiting
    /// for the operator to allow the microphone, and Graywolf to be set up.
    async fn connect(
        &self,
        what: Software,
        ctx: &DriverContext,
        p: &mut Program,
    ) -> Result<Box<dyn Stream>, String> {
        let title = what.title();
        let waiting = match &self.cfg.link {
            LinkConfig::Pty => format!(
                "{title} has started and is opening the sound card{}",
                if cfg!(target_os = "macos") {
                    ". If it stays like this, allow the microphone for the program that runs \
                     the node, in System Settings, Privacy & Security"
                } else {
                    ""
                }
            ),
            l => format!(
                "{title} has started; no KISS connection at {} yet",
                describe(l)
            ),
        };
        ctx.sink.status(DriverState::Starting, waiting).await;
        let pty = p.pty();
        let opened = async {
            if self.cfg.link == LinkConfig::Pty {
                let path = pty.await;
                return open_pty(&path)
                    .await
                    .map_err(|e| format!("cannot open {title}'s {}: {e}", path.display()));
            }
            loop {
                if let Ok(s) = open_soon(&self.cfg.link).await {
                    return Ok(s);
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        };
        tokio::select! {
            s = opened => s,
            why = p.ended() => Err(why),
        }
    }

    /// The AX.25 source address to send with, and the full callsign when the address
    /// cannot carry it (portable forms such as `EA/W1ABC`), from the operator's callsign
    /// in amateur mode (issue 75).
    ///
    /// # Errors
    /// Why the link may not transmit: no operator callsign, or one that does not fit
    /// AX.25.
    fn on_air_call(&self, operator: Option<&str>) -> Result<(Address, Option<String>), String> {
        use am_host::station_id::home_call;
        let Some(op) = operator.filter(|c| !c.is_empty()) else {
            return Err("amateur mode is off: no operator callsign".into());
        };
        let mut src = Address::parse(home_call(op))
            .ok_or_else(|| format!("callsign {op} does not fit an AX.25 address"))?;
        src.ssid = self.cfg.ssid.unwrap_or(0);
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
        // The callsign last identified with: a changed one is sent at once.
        let mut last_full: Option<String> = None;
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
        let id = ctx.sink.up_confirming(LINK, caps, tx, control).await;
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
                                        ctx.sink.status(DriverState::Running, "callsign set".to_string()).await;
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
                            if let Some(full) = full.as_deref().filter(|f| ids.due_before_tx(now) || last_full.as_deref() != Some(*f)) {
                                let bytes = kiss::encode(self.cfg.port, &ax25::encode_id(&src, full));
                                if wr.write_all(&bytes).await.is_err() {
                                    ctx.sink.tx_done(&id, TxOutcome::dropped("TNC connection lost")).await;
                                    break;
                                }
                                let air = Duration::from_millis(bytes.len() as u64 * 8 * 1000 / bitrate) + keyup;
                                on_air_until = on_air_until.max(now) + air;
                                ids.note_id(now);
                                last_full = Some(full.to_string());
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

#[cfg(all(test, unix))]
mod pty_tests {
    use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
    use std::io::{Read as _, Write as _};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// The terminal starts in line mode with echo, which is what macOS gives the node
    /// whatever Direwolf set before.
    #[tokio::test]
    async fn a_terminal_in_line_mode_carries_every_byte_and_no_echo() {
        let main = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("terminal");
        grantpt(&main).expect("grant");
        unlockpt(&main).expect("unlock");
        let path = ptsname(&main, Vec::new()).expect("name");
        let mut main = std::fs::File::from(main);
        let work = async {
            let path = std::path::PathBuf::from(path.into_string().expect("path"));
            let mut node = super::open_pty(&path).await.expect("open");
            let up: Vec<u8> = (0..=255).collect();
            let down: Vec<u8> = (0..=255).rev().collect();
            main.write_all(&up).expect("write");
            let mut got = vec![0; up.len()];
            node.read_exact(&mut got).await.expect("read");
            assert_eq!(got, up, "from the program");
            node.write_all(&down).await.expect("write");
            node.flush().await.expect("flush");
            // An echo of the first bytes would come before these.
            let got = tokio::task::spawn_blocking(move || {
                let mut got = vec![0; 256];
                main.read_exact(&mut got).map(|()| got)
            });
            assert_eq!(got.await.expect("join").expect("read"), down, "to it");
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), work)
            .await
            .expect("stuck in line mode");
    }
}
