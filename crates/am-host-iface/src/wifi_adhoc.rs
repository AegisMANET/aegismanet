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
//! The segment is open (no Wi-Fi encryption): NetworkManager's IBSS support for WPA is
//! patchy across drivers. Bundles carry their own protection.

use std::process::Command;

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
use crate::wifi_ctl::{self, WifiControl};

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
        let cfg: AdhocConfig = parse_config(t)?;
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
        // Check the LAN options now, so a typo fails at configuration time.
        let _: LanConfig = parse_config(&cfg.lan)?;
        Ok(Box::new(Self { cfg }))
    }

    fn interface(&self) -> Result<String, HostError> {
        if let Some(i) = &self.cfg.interface {
            return Ok(i.clone());
        }
        netif::all()
            .into_iter()
            .find(|i| i.kind == InterfaceKind::Wifi)
            .map(|i| i.name)
            .ok_or_else(|| HostError::NotFound("no Wi-Fi interface".into()))
    }
}

impl Driver for AdhocDriver {
    fn start(self: Box<Self>, ctx: DriverContext) -> Result<(), HostError> {
        if self.cfg.method == Method::Ibss && !cfg!(target_os = "linux") {
            return Err(HostError::Unsupported(
                "IBSS ad-hoc Wi-Fi is only available on Linux; use method = \"host-or-join\" or \"manual\"".into(),
            ));
        }
        let iface = self.interface()?;
        let mut lan_cfg: LanConfig = parse_config(&self.cfg.lan)?;
        lan_cfg.interface = Some(iface.clone());
        let lan = LanDriver::on_segment(lan_cfg, adhoc_caps(self.cfg.channel));
        let cfg = self.cfg;
        if cfg.method == Method::HostOrJoin {
            let ctl = wifi_ctl::for_interface(&iface).ok_or_else(|| {
                HostError::Unsupported(
                    "joining or hosting Wi-Fi is not implemented on this platform yet".into(),
                )
            })?;
            tokio::spawn(host_or_join(cfg, ctl, lan, ctx));
            return Ok(());
        }
        tokio::spawn(async move {
            if cfg.method == Method::Ibss {
                ctx.sink
                    .status(
                        DriverState::Starting,
                        format!(
                            "joining ad-hoc network '{}' on channel {} via {iface}",
                            cfg.ssid, cfg.channel
                        ),
                    )
                    .await;
                let cmds = nmcli_join(&cfg, &iface);
                let joined = tokio::task::spawn_blocking(move || {
                    let _ = nmcli(&cmds[0]);
                    cmds[1..].iter().try_for_each(|c| nmcli(c))
                })
                .await
                .unwrap_or_else(|e| Err(e.to_string()));
                if let Err(e) = joined {
                    ctx.sink
                        .status(DriverState::Failed, format!("nmcli: {e}"))
                        .await;
                    return;
                }
            }
            let cancel = ctx.cancel.clone();
            if let Err(e) = Box::new(lan).start(ctx.clone()) {
                ctx.sink.status(DriverState::Failed, e.to_string()).await;
            }
            cancel.cancelled().await;
            if cfg.method == Method::Ibss {
                let down = vec![
                    "connection".into(),
                    "down".into(),
                    "id".into(),
                    NM_CONNECTION.into(),
                ];
                let _ = tokio::task::spawn_blocking(move || nmcli(&down)).await;
            }
        });
        Ok(())
    }
}

/// Run the blocking Wi-Fi call `f` off the async runtime.
async fn blocking<T: Send + 'static>(
    ctl: &std::sync::Arc<dyn WifiControl>,
    f: impl FnOnce(&dyn WifiControl) -> T + Send + 'static,
) -> Option<T> {
    let c = ctl.clone();
    tokio::task::spawn_blocking(move || f(&*c)).await.ok()
}

/// The elected-host method: runs the LAN layer on the interface and keeps the node on
/// the network, hosting it when elected.
async fn host_or_join(
    cfg: AdhocConfig,
    ctl: Box<dyn WifiControl>,
    lan: LanDriver,
    ctx: DriverContext,
) {
    use std::time::{Duration, Instant};

    let ctl: std::sync::Arc<dyn WifiControl> = ctl.into();
    let ssid = cfg.ssid.clone();
    let channel = cfg.channel;
    if let Err(e) = Box::new(lan).start(ctx.clone()) {
        ctx.sink.status(DriverState::Failed, e.to_string()).await;
        return;
    }
    let status = |s: String| {
        let sink = ctx.sink.clone();
        async move { sink.status(DriverState::Starting, s).await }
    };
    let jitter = || {
        let r: [u8; 2] = am_host::util::random_bytes();
        Duration::from_millis(u64::from(u16::from_le_bytes(r)) % 2000)
    };
    let mut el = Elector::new(cfg.power, ctx.node_id, ctl.can_host());
    let mut step = Step::Scan;
    status(format!("looking for '{ssid}'")).await;
    loop {
        step = match step {
            Step::Scan => match blocking(&ctl, {
                let ssid = ssid.clone();
                move |c| c.scan(&ssid)
            })
            .await
            {
                // A backend that cannot see names joins by name.
                Some(Ok(None)) => {
                    el.assume_member();
                    Step::Join
                }
                Some(Ok(Some(hosts))) => el.on_scan(Instant::now(), &hosts, jitter()),
                // Many drivers cannot scan while hosting; keep hosting quietly.
                _ if el.is_host() => Step::Wait(el.rescan),
                other => {
                    let why = match other {
                        Some(Err(e)) => e,
                        _ => "scan task failed".into(),
                    };
                    status(format!("scan failed: {why}")).await;
                    Step::Wait(Duration::from_secs(10))
                }
            },
            Step::Join | Step::Yield => {
                let yielding = step == Step::Yield;
                let r = blocking(&ctl, {
                    let ssid = ssid.clone();
                    move |c| {
                        if yielding {
                            c.stop();
                        }
                        c.join(&ssid)
                    }
                })
                .await;
                match r {
                    Some(Ok(())) => {
                        tracing::info!(%ssid, "joined Wi-Fi network");
                        Step::Wait(el.rescan)
                    }
                    other => {
                        let why = match other {
                            Some(Err(e)) => e,
                            _ => "join task failed".into(),
                        };
                        status(format!("could not join '{ssid}': {why}")).await;
                        el.on_lost();
                        Step::Wait(Duration::from_secs(10))
                    }
                }
            }
            Step::Host => {
                let r = blocking(&ctl, {
                    let ssid = ssid.clone();
                    move |c| c.host(&ssid, channel)
                })
                .await;
                match r {
                    Some(Ok(bssid)) => {
                        el.hosting_as(bssid);
                        tracing::info!(%ssid, channel, "hosting Wi-Fi network");
                        Step::Wait(el.rescan)
                    }
                    other => {
                        let why = match other {
                            Some(Err(e)) => e,
                            _ => "host task failed".into(),
                        };
                        status(format!("could not host '{ssid}': {why}")).await;
                        el.on_lost();
                        Step::Wait(Duration::from_secs(10))
                    }
                }
            }
            Step::Wait(d) => {
                tokio::select! {
                    () = ctx.cancel.cancelled() => break,
                    () = tokio::time::sleep(d) => {}
                }
                let on_net = blocking(&ctl, |c| c.connected()).await.unwrap_or(false);
                if !on_net && (el.is_host() || el.is_member()) {
                    el.on_lost()
                } else {
                    el.on_tick(Instant::now())
                }
            }
        };
        if ctx.cancel.is_cancelled() {
            break;
        }
    }
    let _ = blocking(&ctl, |c| c.stop()).await;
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
}
