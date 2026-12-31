//! `wifi-adhoc`: Wi-Fi with no access point, router or hotspot.
//!
//! The driver brings up a Wi-Fi segment, then runs the LAN driver's beacons and frames
//! on it (IPv6 link-local, so no DHCP is needed on the segment either). See
//! docs/design/link-drivers.md, "Ad-hoc Wi-Fi".
//!
//! Methods:
//!
//! - `ibss` (Linux): every node joins the same IBSS (802.11 ad hoc) network, same SSID
//!   and channel, through NetworkManager's `nmcli`. There is no leader, and partitions
//!   that come into range merge on their own. NetworkManager's polkit rules let the
//!   logged-in user do this without root. `nmcli` runs as a separate process.
//! - `manual`: the operator has already put the interface on an ad-hoc segment (`iw
//!   ibss join`, an 802.11s mesh, a vendor tool); the driver only runs the LAN layer
//!   on it and reports it as an ad-hoc segment.
//!
//! - `host-or-join` (Linux hosts and joins, macOS joins): every host uses the network
//!   name `ssid`; nodes join one if they find it, and otherwise elect a host with a
//!   back-off that favours mains power (see [`crate::election`]). Hosts that see each
//!   other merge. Phones and other devices can join by name alone.
//!
//! The driver never takes a Wi-Fi interface away from another network, which `lan` may be
//! using: it waits until the interface has been free for [`Timing::free_for`], and gives
//! way when the interface joins another network later. `manual` leaves the interface as
//! it is.
//!
//! The LAN layer here has its own UDP port ([`PORT`]), because two drivers that share a
//! port also share the frames that arrive on it.
//!
//! The segment is open (no Wi-Fi encryption): NetworkManager's IBSS support for WPA is
//! patchy across drivers. Bundles carry their own protection.

use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use am_host::caps::{
    Attestation, CarrierClass, Certification, Direction, FrequencyRange, InterfaceKind,
    LinkCapabilities, Tuning,
};
use am_host::driver::{parse_config, Driver, DriverContext, DriverState};
use am_host::HostError;
use serde::Deserialize;

use crate::election::{Elector, Power, Step};
use crate::lan::{LanConfig, LanDriver};
use crate::netif;
use crate::wifi_ctl::{self, NetworkUse, WifiControl};

/// How the segment is formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Method {
    /// Join an IBSS through NetworkManager (Linux).
    #[default]
    Ibss,
    /// Join a hosted network, or be elected to host it.
    HostOrJoin,
    /// The operator formed the segment; just use it.
    Manual,
}

/// `wifi-adhoc` configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdhocConfig {
    /// How the segment is formed.
    #[serde(default)]
    pub method: Method,
    /// Wi-Fi interface; default: the first Wi-Fi interface.
    #[serde(default)]
    pub interface: Option<String>,
    /// Network name every node joins.
    #[serde(default = "default_ssid")]
    pub ssid: String,
    /// Channel. Every node must use the same one; 1, 6 and 11 are the usual 2.4 GHz
    /// choices. Whether a channel may be used is the regulatory domain's (the OS's)
    /// call; the driver reports the channel's frequencies.
    #[serde(default = "default_channel")]
    pub channel: u8,
    /// Power source, for the host election (`host-or-join`).
    #[serde(default)]
    pub power: Power,
    /// Options for the LAN layer on the segment (port, beacon interval, ...); the
    /// interface is set by this driver.
    #[serde(default)]
    pub lan: toml::Table,
}

fn default_ssid() -> String {
    "aegismanet".into()
}
const fn default_channel() -> u8 {
    6
}

/// Default UDP port of the LAN layer; the LAN drivers use 4717.
pub const PORT: u16 = 4718;

/// NetworkManager connection profile the driver owns.
pub const NM_CONNECTION: &str = "aegismanet-adhoc";

/// The 20 MHz channel's frequency range, for 2.4 GHz and 5 GHz channel numbers.
#[must_use]
pub fn channel_range(channel: u8) -> Option<FrequencyRange> {
    let centre_mhz: u64 = match channel {
        1..=13 => 2407 + 5 * u64::from(channel),
        14 => 2484,
        32..=177 => 5000 + 5 * u64::from(channel),
        _ => return None,
    };
    Some(FrequencyRange {
        low_hz: (centre_mhz - 10) * 1_000_000,
        high_hz: (centre_mhz + 10) * 1_000_000,
    })
}

/// NetworkManager band for a channel.
const fn band(channel: u8) -> &'static str {
    if channel <= 14 {
        "bg"
    } else {
        "a"
    }
}

/// Capabilities of an ad-hoc segment: proximity (no infrastructure behind it), on the
/// channel's frequencies.
#[must_use]
pub fn adhoc_caps(channel: u8) -> LinkCapabilities {
    LinkCapabilities {
        interface: InterfaceKind::Wifi,
        carrier: CarrierClass::Proximity,
        direction: Direction::FullDuplex,
        tuning: Tuning::Software,
        frequencies: channel_range(channel).into_iter().collect(),
        mtu: 1200,
        bitrate_bps: None,
        certification: Certification::Certified,
        station_id: false,
        attestation: Attestation::Declared,
        leaf: false,
        slots: 0,
        duty_cycle_permille: None,
        segments: Default::default(),
    }
}

/// The `nmcli` commands that put `iface` on the IBSS, in order. The first may fail
/// (no old profile); the others must succeed.
#[must_use]
pub fn nmcli_join(cfg: &AdhocConfig, iface: &str) -> Vec<Vec<String>> {
    let v = |a: &[&str]| a.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    let channel = cfg.channel.to_string();
    vec![
        v(&["connection", "delete", "id", NM_CONNECTION]),
        v(&[
            "connection",
            "add",
            "type",
            "wifi",
            "con-name",
            NM_CONNECTION,
            "ifname",
            iface,
            "ssid",
            &cfg.ssid,
            "connection.autoconnect",
            "no",
            "802-11-wireless.mode",
            "adhoc",
            "802-11-wireless.band",
            band(cfg.channel),
            "802-11-wireless.channel",
            &channel,
            "ipv4.method",
            "link-local",
            "ipv6.method",
            "link-local",
        ]),
        v(&["connection", "up", "id", NM_CONNECTION]),
    ]
}

fn nmcli(args: &[String]) -> Result<(), String> {
    let out = Command::new("nmcli")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run nmcli (is NetworkManager installed?): {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// How long the driver waits before it acts.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    /// How long an interface must be off every network before it is taken. An interface
    /// that is only between networks (starting up, waking, roaming, an access point that
    /// restarts) gets time to connect.
    pub free_for: Duration,
    /// How often to look at what the interface is doing.
    pub check: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            free_for: Duration::from_secs(60),
            check: Duration::from_secs(10),
        }
    }
}

/// The `wifi-adhoc` driver.
#[derive(Debug)]
pub struct AdhocDriver {
    cfg: AdhocConfig,
}

impl AdhocDriver {
    /// Build from config.
    ///
    /// # Errors
    /// Bad configuration.
    pub fn from_config(t: &toml::Table) -> Result<Box<dyn Driver>, HostError> {
        let mut cfg: AdhocConfig = parse_config(t)?;
        if channel_range(cfg.channel).is_none() {
            return Err(HostError::Config(format!(
                "channel {} is not a 2.4 or 5 GHz Wi-Fi channel",
                cfg.channel
            )));
        }
        if cfg.lan.contains_key("interface") {
            return Err(HostError::Config(
                "set the interface on the wifi-adhoc driver, not in its lan table".into(),
            ));
        }
        own_port(&mut cfg);
        // Check the LAN options now, so a typo fails at configuration time.
        let _: LanConfig = parse_config(&cfg.lan)?;
        Ok(Box::new(Self { cfg }))
    }

    /// The Wi-Fi interfaces that may be used: the one configured, or all.
    fn interfaces(&self) -> Result<Vec<String>, HostError> {
        if let Some(i) = &self.cfg.interface {
            return Ok(vec![i.clone()]);
        }
        let all: Vec<_> = netif::all()
            .into_iter()
            .filter(|i| i.kind == InterfaceKind::Wifi)
            .map(|i| i.name)
            .collect();
        if all.is_empty() {
            return Err(HostError::NotFound("no Wi-Fi interface".into()));
        }
        Ok(all)
    }
}

/// Give the LAN layer its own port, unless the operator chose one.
fn own_port(cfg: &mut AdhocConfig) {
    cfg.lan
        .entry("port")
        .or_insert_with(|| i64::from(PORT).into());
}

/// The LAN layer on `iface`.
fn lan_on(cfg: &AdhocConfig, iface: &str) -> Result<LanDriver, HostError> {
    let mut lan: LanConfig = parse_config(&cfg.lan)?;
    lan.interface = Some(iface.to_string());
    Ok(LanDriver::on_segment(lan, adhoc_caps(cfg.channel)))
}

impl Driver for AdhocDriver {
    fn start(self: Box<Self>, ctx: DriverContext) -> Result<(), HostError> {
        if self.cfg.method == Method::Ibss && !cfg!(target_os = "linux") {
            return Err(HostError::Unsupported(
                "IBSS ad-hoc Wi-Fi is only available on Linux; use method = \"host-or-join\" or \"manual\"".into(),
            ));
        }
        let ifaces = self.interfaces()?;
        if self.cfg.method == Method::Manual {
            return Box::new(lan_on(&self.cfg, &ifaces[0])?).start(ctx);
        }
        let ctls: Option<Vec<Arc<dyn WifiControl>>> = ifaces
            .iter()
            .map(|i| wifi_ctl::for_interface(i).map(Into::into))
            .collect();
        let ctls = ctls.ok_or_else(|| {
            HostError::Unsupported(
                "joining or hosting Wi-Fi is not implemented on this platform yet".into(),
            )
        })?;
        tokio::spawn(run(self.cfg, ctls, ctx, Timing::default()));
        Ok(())
    }
}

/// Run the blocking Wi-Fi call `f` off the async runtime.
async fn blocking<T: Send + 'static>(
    ctl: &Arc<dyn WifiControl>,
    f: impl FnOnce(&dyn WifiControl) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let c = ctl.clone();
    tokio::task::spawn_blocking(move || f(&*c))
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
}

/// Why something was not done on the interface.
enum Refused {
    /// The interface is on another network.
    Taken(String),
    /// It was tried and failed, or the backend cannot tell what the interface is doing.
    Failed(String),
}

/// Do `f`, which takes over the interface, unless that is on another network.
async fn take<T: Send + 'static>(
    ctl: &Arc<dyn WifiControl>,
    f: impl FnOnce(&dyn WifiControl) -> Result<T, String> + Send + 'static,
) -> Result<T, Refused> {
    let done = blocking(ctl, move |c| {
        Ok(match c.network_use()? {
            NetworkUse::Other(what) => Err(Refused::Taken(what)),
            NetworkUse::Free | NetworkUse::Ours => f(c).map_err(Refused::Failed),
        })
    });
    done.await.unwrap_or_else(|e| Err(Refused::Failed(e)))
}

/// Sleep; false if the driver must stop.
async fn sleep(ctx: &DriverContext, d: Duration) -> bool {
    tokio::select! {
        () = ctx.cancel.cancelled() => false,
        () = tokio::time::sleep(d) => true,
    }
}

/// Wait until one of the interfaces has been free for long enough, and return it; `None`
/// if the driver must stop. `failed` is why the last attempt ended, for the operator.
async fn wait_free(
    ctls: &[Arc<dyn WifiControl>],
    ctx: &DriverContext,
    timing: Timing,
    failed: Option<String>,
) -> Option<Arc<dyn WifiControl>> {
    let mut free_since = vec![None; ctls.len()];
    let mut last = None;
    loop {
        let mut state = DriverState::Starting;
        let mut why = Vec::new();
        for (ctl, since) in ctls.iter().zip(&mut free_since) {
            let name = ctl.interface();
            match blocking(ctl, |c| c.network_use()).await {
                Ok(NetworkUse::Other(what)) => {
                    *since = None;
                    why.push(format!("{name} is {what}"));
                }
                Ok(NetworkUse::Free | NetworkUse::Ours) => {
                    let since = *since.get_or_insert_with(tokio::time::Instant::now);
                    if since.elapsed() >= timing.free_for {
                        return Some(ctl.clone());
                    }
                    why.push(format!("{name} is free"));
                }
                Err(e) => {
                    *since = None;
                    state = DriverState::Failed;
                    why.push(format!("cannot tell whether {name} is in use: {e}"));
                }
            }
        }
        let mut detail = format!(
            "waiting for a Wi-Fi interface to be off other networks for {} s: {}",
            timing.free_for.as_secs(),
            why.join("; ")
        );
        if let Some(e) = &failed {
            state = DriverState::Failed;
            detail = format!("{e}; {detail}");
        }
        if last.as_ref() != Some(&detail) {
            ctx.sink.status(state, detail.clone()).await;
            last = Some(detail);
        }
        if !sleep(ctx, timing.check).await {
            return None;
        }
    }
}

/// How a segment ended.
enum End {
    /// The driver must stop.
    Stopped,
    /// The interface went to another network.
    Taken(String),
    /// The network could not be joined, or went away.
    Failed(String),
}

impl From<Refused> for End {
    fn from(r: Refused) -> Self {
        match r {
            Refused::Taken(what) => Self::Taken(what),
            Refused::Failed(e) => Self::Failed(e),
        }
    }
}

/// The LAN layer, running while the interface is on the segment.
struct Layer {
    stop: tokio_util::sync::CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Layer {
    fn start(cfg: &AdhocConfig, iface: &str, ctx: &DriverContext) -> Result<Self, String> {
        let lan = lan_on(cfg, iface).map_err(|e| e.to_string())?;
        let mut ctx = ctx.clone();
        ctx.cancel = ctx.cancel.child_token();
        Ok(Self {
            stop: ctx.cancel.clone(),
            task: tokio::spawn(lan.run_on(ctx)),
        })
    }

    async fn stop(self) {
        self.stop.cancel();
        let _ = self.task.await;
    }
}

/// Run the driver: take an interface when one is free, and give way when it is not.
async fn run(
    cfg: AdhocConfig,
    ctls: Vec<Arc<dyn WifiControl>>,
    ctx: DriverContext,
    timing: Timing,
) {
    let mut failed = None;
    while let Some(ctl) = wait_free(&ctls, &ctx, timing, failed.take()).await {
        let iface = ctl.interface();
        let mut layer = None;
        let end = if cfg.method == Method::HostOrJoin {
            host_or_join(&cfg, &ctl, &mut layer, &ctx, timing).await
        } else {
            ibss(&cfg, &ctl, &mut layer, &ctx, timing).await
        };
        if let Some(l) = layer {
            l.stop().await;
        }
        match end {
            End::Stopped => break,
            End::Taken(what) => {
                tracing::info!(%iface, "ad-hoc Wi-Fi gives way: the interface is {what}");
            }
            End::Failed(e) => {
                tracing::warn!(%iface, "ad-hoc Wi-Fi failed: {e}");
                failed = Some(e);
            }
        }
    }
    // This ends only our own network, so another one stays up.
    for ctl in &ctls {
        let _ = blocking(ctl, |c| {
            c.stop();
            Ok(())
        })
        .await;
    }
}

/// The IBSS method: join, and stay until the interface leaves the network.
async fn ibss(
    cfg: &AdhocConfig,
    ctl: &Arc<dyn WifiControl>,
    layer: &mut Option<Layer>,
    ctx: &DriverContext,
    timing: Timing,
) -> End {
    let (ssid, channel, iface) = (&cfg.ssid, cfg.channel, ctl.interface());
    ctx.sink
        .status(
            DriverState::Starting,
            format!("joining ad-hoc network '{ssid}' on channel {channel} via {iface}"),
        )
        .await;
    let cmds = nmcli_join(cfg, iface);
    let joined = take(ctl, move |_| {
        let _ = nmcli(&cmds[0]);
        cmds[1..]
            .iter()
            .try_for_each(|c| nmcli(c))
            .map_err(|e| format!("nmcli: {e}"))
    });
    if let Err(r) = joined.await {
        return r.into();
    }
    match Layer::start(cfg, iface, ctx) {
        Ok(l) => *layer = Some(l),
        Err(e) => return End::Failed(e),
    }
    while sleep(ctx, timing.check).await {
        match blocking(ctl, |c| c.network_use()).await {
            Ok(NetworkUse::Other(what)) => return End::Taken(what),
            Ok(NetworkUse::Free) => return End::Failed(format!("left the network '{ssid}'")),
            Ok(NetworkUse::Ours) | Err(_) => {}
        }
    }
    End::Stopped
}

/// The elected-host method: keeps the node on the network, hosting it when elected.
async fn host_or_join(
    cfg: &AdhocConfig,
    ctl: &Arc<dyn WifiControl>,
    layer: &mut Option<Layer>,
    ctx: &DriverContext,
    timing: Timing,
) -> End {
    use std::time::Instant;

    const RETRY: Duration = Duration::from_secs(10);

    let ssid = &cfg.ssid;
    let channel = cfg.channel;
    let status = |s: String| ctx.sink.status(DriverState::Starting, s);
    let jitter = || {
        let r: [u8; 2] = am_host::util::random_bytes();
        Duration::from_millis(u64::from(u16::from_le_bytes(r)) % 2000)
    };
    let mut el = Elector::new(cfg.power, ctx.node_id, ctl.can_host());
    let mut step = Step::Scan;
    status(format!("looking for '{ssid}'")).await;
    loop {
        if ctx.cancel.is_cancelled() {
            return End::Stopped;
        }
        let name = ssid.clone();
        let (doing, on_network) = match step {
            Step::Scan => match take(ctl, move |c| c.scan(&name)).await {
                // A backend that cannot see names joins by name.
                Ok(None) => {
                    el.assume_member();
                    step = Step::Join;
                    continue;
                }
                Ok(Some(hosts)) => {
                    step = el.on_scan(Instant::now(), &hosts, jitter());
                    continue;
                }
                // Many drivers cannot scan while hosting; keep hosting quietly.
                Err(Refused::Failed(_)) if el.is_host() => {
                    step = Step::Wait(el.rescan);
                    continue;
                }
                Err(r) => ("scan for", Err(r)),
            },
            Step::Join | Step::Yield => {
                // A host joins without stopping first: a free interface could go to
                // another network in between.
                let joined = take(ctl, move |c| c.join(&name)).await;
                ("join", joined)
            }
            Step::Host => {
                let hosting = take(ctl, move |c| c.host(&name, channel)).await;
                ("host", hosting.map(|bssid| el.hosting_as(bssid)))
            }
            Step::Wait(d) => {
                let until = tokio::time::Instant::now() + d;
                let mut lost = false;
                while !lost {
                    let left = until.saturating_duration_since(tokio::time::Instant::now());
                    if left.is_zero() {
                        break;
                    }
                    if !sleep(ctx, left.min(timing.check)).await {
                        return End::Stopped;
                    }
                    if el.is_host() || el.is_member() {
                        match blocking(ctl, |c| c.network_use()).await {
                            Ok(NetworkUse::Other(what)) => return End::Taken(what),
                            Ok(NetworkUse::Free) => lost = true,
                            Ok(NetworkUse::Ours) | Err(_) => {}
                        }
                    }
                }
                step = if lost {
                    el.on_lost()
                } else {
                    el.on_tick(Instant::now())
                };
                continue;
            }
        };
        step = match on_network {
            Ok(()) => {
                tracing::info!(%ssid, channel, "ad-hoc Wi-Fi is up ({doing})");
                if layer.is_none() {
                    match Layer::start(cfg, ctl.interface(), ctx) {
                        Ok(l) => *layer = Some(l),
                        Err(e) => return End::Failed(e),
                    }
                }
                Step::Wait(el.rescan)
            }
            Err(Refused::Taken(what)) => return End::Taken(what),
            Err(Refused::Failed(why)) => {
                status(format!("could not {doing} '{ssid}': {why}")).await;
                el.on_lost();
                Step::Wait(RETRY)
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(s: &str) -> AdhocConfig {
        parse_config(&toml::from_str(s).unwrap()).unwrap()
    }

    #[test]
    fn channels() {
        let r = channel_range(6).unwrap();
        assert_eq!((r.low_hz, r.high_hz), (2_427_000_000, 2_447_000_000));
        assert_eq!(channel_range(14).unwrap().low_hz, 2_474_000_000);
        assert_eq!(channel_range(36).unwrap().low_hz, 5_170_000_000);
        assert!(channel_range(0).is_none());
        assert!(channel_range(15).is_none());
    }

    #[test]
    fn join_commands() {
        let c = cfg("ssid = 'aegis-x'\nchannel = 11");
        let cmds = nmcli_join(&c, "wlan0");
        assert_eq!(cmds.len(), 3);
        let add = cmds[1].join(" ");
        assert!(add.contains("ifname wlan0 ssid aegis-x"), "{add}");
        assert!(add.contains("802-11-wireless.mode adhoc"));
        assert!(add.contains("802-11-wireless.band bg 802-11-wireless.channel 11"));
        assert!(add.contains("ipv4.method link-local ipv6.method link-local"));
        assert_eq!(cmds[2], ["connection", "up", "id", NM_CONNECTION]);
    }

    #[test]
    fn config_is_checked() {
        let t = |s: &str| toml::from_str::<toml::Table>(s).unwrap();
        assert!(AdhocDriver::from_config(&t("channel = 200")).is_err());
        assert!(AdhocDriver::from_config(&t("lan = { interface = 'eth0' }")).is_err());
        assert!(AdhocDriver::from_config(&t("lan = { prot = 1 }")).is_err());
        assert!(AdhocDriver::from_config(&t("lan = { port = 4800 }")).is_ok());
    }

    #[test]
    fn caps_are_proximity() {
        let c = adhoc_caps(1);
        assert_eq!(c.carrier, CarrierClass::Proximity);
        assert_eq!(c.frequencies.len(), 1);
    }

    /// A Wi-Fi interface that records what the driver does to it.
    #[derive(Default)]
    struct FakeWifi {
        /// The network that the interface is on, if it is not ours.
        other: std::sync::Mutex<Option<String>>,
        ours: std::sync::atomic::AtomicBool,
        taken: std::sync::atomic::AtomicU32,
    }

    use std::sync::atomic::Ordering::SeqCst;

    impl WifiControl for FakeWifi {
        fn interface(&self) -> &str {
            "am-test0"
        }
        fn network_use(&self) -> Result<NetworkUse, String> {
            Ok(match &*self.other.lock().unwrap() {
                Some(n) => NetworkUse::Other(format!("connected to '{n}'")),
                None if self.ours.load(SeqCst) => NetworkUse::Ours,
                None => NetworkUse::Free,
            })
        }
        fn can_host(&self) -> bool {
            false
        }
        fn scan(&self, _: &str) -> Result<Option<Vec<crate::election::Bssid>>, String> {
            Ok(None)
        }
        fn join(&self, _: &str) -> Result<(), String> {
            assert!(self.other.lock().unwrap().is_none(), "took a network away");
            self.ours.store(true, SeqCst);
            self.taken.fetch_add(1, SeqCst);
            Ok(())
        }
        fn host(&self, _: &str, _: u8) -> Result<crate::election::Bssid, String> {
            Err("cannot host".into())
        }
        fn stop(&self) {
            self.ours.store(false, SeqCst);
        }
    }

    impl FakeWifi {
        fn on(&self, network: Option<&str>) {
            self.ours.store(false, SeqCst);
            *self.other.lock().unwrap() = network.map(Into::into);
        }
    }

    struct FakeDriver(Arc<FakeWifi>);

    impl Driver for FakeDriver {
        fn start(self: Box<Self>, ctx: DriverContext) -> Result<(), HostError> {
            let timing = Timing {
                free_for: Duration::from_millis(300),
                check: Duration::from_millis(20),
            };
            let c = cfg("method = 'host-or-join'");
            tokio::spawn(run(c, vec![self.0], ctx, timing));
            Ok(())
        }
    }

    async fn node_on(wifi: &Arc<FakeWifi>) -> am_host::Node {
        let mut c = am_host::config::NodeConfig::default();
        c.node.state_dir = std::env::temp_dir().join(format!(
            "am-adhoc-{}",
            am_host::util::hex(&am_host::util::random_bytes::<8>())
        ));
        for (part, kind) in [
            (&mut c.components.forwarder, "flood-test"),
            (&mut c.components.store, "memory"),
        ] {
            *part = am_host::config::ComponentRef {
                kind: kind.into(),
                config: toml::Table::new(),
            };
        }
        c.drivers.push(am_host::config::DriverConfig {
            name: "adhoc".into(),
            kind: "fake-adhoc".into(),
            enabled: true.into(),
            config: toml::Table::new(),
        });
        let mut reg = am_host::Registry::with_builtins();
        let wifi = wifi.clone();
        reg.add_driver(
            "fake-adhoc",
            InterfaceKind::Wifi,
            "test",
            Arc::new(move |_| Ok(Box::new(FakeDriver(wifi.clone())))),
        );
        am_host::Node::start(c, reg, None).await.unwrap()
    }

    /// Wait until the driver's detail contains `text`.
    async fn says(n: &am_host::Node, text: &str) {
        let detail = || n.drivers()[0].status.detail.clone();
        for _ in 0..250 {
            if detail().contains(text) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("'{text}' is not in '{}'", detail());
    }

    #[tokio::test]
    async fn leaves_other_networks_alone_and_gives_way() {
        let wifi = Arc::new(FakeWifi::default());
        let taken = || wifi.taken.load(SeqCst);
        wifi.on(Some("Home"));
        let n = node_on(&wifi).await;
        says(&n, "am-test0 is connected to 'Home'").await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(taken(), 0);

        // Off the network for a moment only.
        wifi.on(None);
        says(&n, "am-test0 is free").await;
        wifi.on(Some("Home"));
        says(&n, "am-test0 is connected to 'Home'").await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(taken(), 0);

        // Off it for good: ours, and the LAN layer runs.
        wifi.on(None);
        says(&n, "no interface 'am-test0'").await;
        assert_eq!(taken(), 1);

        // Another network again: the LAN layer stops, and nothing is taken.
        wifi.on(Some("Office"));
        says(&n, "am-test0 is connected to 'Office'").await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(taken(), 1);

        wifi.on(None);
        says(&n, "no interface 'am-test0'").await;
        assert_eq!(taken(), 2);
        n.shutdown();
        n.drivers_stopped().await;
        assert!(!wifi.ours.load(SeqCst), "leaves the network when it stops");
    }

    #[test]
    fn has_its_own_port() {
        let port = |s: &str| {
            let t = toml::from_str::<toml::Table>(s).unwrap();
            let mut c: AdhocConfig = parse_config(&t).unwrap();
            own_port(&mut c);
            lan_on(&c, "wlan0").unwrap()
        };
        assert!(format!("{:?}", port("")).contains("port: 4718"));
        assert!(format!("{:?}", port("lan = { port = 4800 }")).contains("port: 4800"));
    }
}
