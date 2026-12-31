//! Joining and hosting a Wi-Fi network by name, per platform, for the elected-host
//! method of `wifi-adhoc`. Every call blocks (it runs an OS tool as a separate
//! process); call them from a blocking thread.
//!
//! - Linux: NetworkManager's `nmcli` scans, joins and hosts (access point mode), with
//!   IPv4 and IPv6 link-local addresses, so no DHCP server is needed.
//! - macOS: `networksetup` joins. macOS hides network names from scans unless the
//!   process has Location permission, and has no supported way to host, so a Mac joins
//!   by name without scanning and never hosts.
//! - Windows: not yet (Wi-Fi Direct legacy-mode group owner to host, a WLAN profile to
//!   join).

use crate::election::Bssid;

/// What a Wi-Fi interface is doing now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkUse {
    /// Not on any network, nor connecting to one.
    Free,
    /// On the network that this driver joined or hosts.
    Ours,
    /// On another network, or connecting to one; the text names it for the operator.
    Other(String),
}

/// Wi-Fi control for one interface.
pub trait WifiControl: Send + Sync + 'static {
    /// The interface's name.
    fn interface(&self) -> &str;
    /// What the interface is doing. Only a [`NetworkUse::Free`] interface may be taken.
    ///
    /// # Errors
    /// The backend cannot tell.
    fn network_use(&self) -> Result<NetworkUse, String>;
    /// The backend can host the network.
    fn can_host(&self) -> bool;
    /// Hosts with this network name in range, or `None` if this backend cannot see
    /// network names.
    ///
    /// # Errors
    /// The scan failed.
    fn scan(&self, ssid: &str) -> Result<Option<Vec<Bssid>>, String>;
    /// Join the network, and stop hosting it if this node does.
    ///
    /// # Errors
    /// The join failed.
    fn join(&self, ssid: &str) -> Result<(), String>;
    /// Host the network on a channel; returns our BSSID.
    ///
    /// # Errors
    /// The network could not be started.
    fn host(&self, ssid: &str, channel: u8) -> Result<Bssid, String>;
    /// Leave or stop hosting, whichever applies.
    fn stop(&self);
}

/// Parse a MAC address such as `AA:BB:CC:DD:EE:FF`.
#[must_use]
pub fn parse_mac(s: &str) -> Option<Bssid> {
    let mut out = [0u8; 6];
    let mut parts = s.trim().split(':');
    for b in &mut out {
        *b = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// Split one line of `nmcli -t` output into fields; `\:` and `\\` are escapes.
#[must_use]
pub fn nmcli_fields(line: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    if let Some(f) = fields.last_mut() {
                        f.push(n);
                    }
                }
            }
            ':' => fields.push(String::new()),
            c => {
                if let Some(f) = fields.last_mut() {
                    f.push(c);
                }
            }
        }
    }
    fields
}

/// BSSIDs of `ssid` in `nmcli -t -f BSSID,SSID dev wifi list` output.
#[must_use]
pub fn parse_nmcli_scan(out: &str, ssid: &str) -> Vec<Bssid> {
    out.lines()
        .filter_map(|l| {
            let f = nmcli_fields(l);
            (f.len() == 2 && f[1] == ssid)
                .then(|| parse_mac(&f[0]))
                .flatten()
        })
        .collect()
}

/// Read `nmcli -t -f GENERAL.STATE,GENERAL.CONNECTION device show` output. `None` if
/// `NetworkManager` does not manage the interface, or the output makes no sense.
#[must_use]
pub fn parse_nmcli_use(out: &str, ours: &[&str]) -> Option<NetworkUse> {
    let field = |name: &str| {
        out.lines().find_map(|l| {
            let f = nmcli_fields(l);
            (f.len() >= 2 && f[0] == name).then(|| f[1..].join(":"))
        })
    };
    let state = field("GENERAL.STATE")?;
    let connection = field("GENERAL.CONNECTION").unwrap_or_default();
    // NMDeviceState: 40 to 90 connecting, 100 connected, 110 disconnecting.
    match state.split_whitespace().next()?.parse::<u32>().ok()? {
        40..=110 if ours.contains(&connection.as_str()) => Some(NetworkUse::Ours),
        40..=110 => Some(NetworkUse::Other(format!("connected to '{connection}'"))),
        20 | 30 | 120 => Some(NetworkUse::Free),
        _ => None,
    }
}

/// Whether `ifconfig` output for one macOS interface says that it is on a network.
#[must_use]
pub fn parse_ifconfig_active(out: &str) -> Option<bool> {
    out.lines()
        .find_map(|l| l.trim().strip_prefix("status:"))
        .map(|s| s.trim() == "active")
}

/// What a Mac's Wi-Fi is doing. macOS hides the network's name, so this goes by the
/// addresses: our network has no DHCP server and no router, so an address from one means
/// another network. `joined`: this process joined our network and has not left it.
#[must_use]
pub fn mac_use(active: bool, addrs: &[std::net::IpAddr], joined: bool) -> NetworkUse {
    use crate::netif::{scope_of, AddrScope};
    let routed = addrs
        .iter()
        .any(|a| matches!(scope_of(a), AddrScope::Ipv4 | AddrScope::Ipv6));
    if routed || (active && !joined) {
        NetworkUse::Other("connected to another network".into())
    } else if active {
        NetworkUse::Ours
    } else {
        NetworkUse::Free
    }
}

#[cfg(target_os = "linux")]
pub use linux::Nmcli;

#[cfg(target_os = "linux")]
mod linux {
    use std::process::Command;

    use super::{parse_mac, parse_nmcli_scan, parse_nmcli_use, Bssid, NetworkUse, WifiControl};
    use crate::wifi_adhoc::NM_CONNECTION;

    const JOIN: &str = "aegismanet-join";
    const HOST: &str = "aegismanet-host";

    /// NetworkManager.
    #[derive(Debug)]
    pub struct Nmcli {
        iface: String,
    }

    impl Nmcli {
        /// Control `iface`.
        #[must_use]
        pub const fn new(iface: String) -> Self {
            Self { iface }
        }

        fn run(args: &[&str]) -> Result<String, String> {
            let out = Command::new("nmcli")
                .args(args)
                .output()
                .map_err(|e| format!("cannot run nmcli: {e}"))?;
            if out.status.success() {
                Ok(String::from_utf8_lossy(&out.stdout).into_owned())
            } else {
                Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
            }
        }

        fn profile(&self, name: &str, ssid: &str, extra: &[&str]) -> Result<(), String> {
            let _ = Self::run(&["connection", "delete", "id", name]);
            let mut args = vec![
                "connection",
                "add",
                "type",
                "wifi",
                "con-name",
                name,
                "ifname",
                &self.iface,
                "ssid",
                ssid,
                "connection.autoconnect",
                "no",
                "ipv4.method",
                "link-local",
                "ipv6.method",
                "link-local",
            ];
            args.extend_from_slice(extra);
            Self::run(&args)?;
            Self::run(&["connection", "up", "id", name]).map(|_| ())
        }
    }

    impl WifiControl for Nmcli {
        fn interface(&self) -> &str {
            &self.iface
        }

        fn network_use(&self) -> Result<NetworkUse, String> {
            let out = Self::run(&[
                "-t",
                "-f",
                "GENERAL.STATE,GENERAL.CONNECTION",
                "device",
                "show",
                &self.iface,
            ])?;
            Ok(
                parse_nmcli_use(&out, &[NM_CONNECTION, JOIN, HOST]).unwrap_or_else(|| {
                    // Something else manages it. An address means that it is in use.
                    if crate::netif::by_name(&self.iface).is_some() {
                        NetworkUse::Other("connected to a network outside NetworkManager".into())
                    } else {
                        NetworkUse::Free
                    }
                }),
            )
        }

        fn can_host(&self) -> bool {
            true
        }

        fn scan(&self, ssid: &str) -> Result<Option<Vec<Bssid>>, String> {
            let out = Self::run(&[
                "-t",
                "-f",
                "BSSID,SSID",
                "device",
                "wifi",
                "list",
                "ifname",
                &self.iface,
                "--rescan",
                "yes",
            ])?;
            Ok(Some(parse_nmcli_scan(&out, ssid)))
        }

        fn join(&self, ssid: &str) -> Result<(), String> {
            self.profile(JOIN, ssid, &[])
        }

        fn host(&self, ssid: &str, channel: u8) -> Result<Bssid, String> {
            let ch = channel.to_string();
            let band = if channel <= 14 { "bg" } else { "a" };
            self.profile(
                HOST,
                ssid,
                &[
                    "802-11-wireless.mode",
                    "ap",
                    "802-11-wireless.band",
                    band,
                    "802-11-wireless.channel",
                    &ch,
                ],
            )?;
            let mac = std::fs::read_to_string(format!("/sys/class/net/{}/address", self.iface))
                .map_err(|e| e.to_string())?;
            parse_mac(&mac).ok_or_else(|| format!("bad MAC address '{}'", mac.trim()))
        }

        fn stop(&self) {
            for p in [NM_CONNECTION, JOIN, HOST] {
                let _ = Self::run(&["connection", "down", "id", p]);
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub use mac::Networksetup;

#[cfg(target_os = "macos")]
mod mac {
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::{mac_use, parse_ifconfig_active, Bssid, NetworkUse, WifiControl};

    /// `networksetup`: join only, without scanning.
    #[derive(Debug)]
    pub struct Networksetup {
        iface: String,
        /// This process joined our network, and the Wi-Fi has not been off it since.
        joined: AtomicBool,
    }

    impl Networksetup {
        /// Control `iface`.
        #[must_use]
        pub const fn new(iface: String) -> Self {
            Self {
                iface,
                joined: AtomicBool::new(false),
            }
        }
    }

    impl WifiControl for Networksetup {
        fn interface(&self) -> &str {
            &self.iface
        }

        fn network_use(&self) -> Result<NetworkUse, String> {
            let out = Command::new("/sbin/ifconfig")
                .arg(&self.iface)
                .output()
                .map_err(|e| format!("cannot run ifconfig: {e}"))?;
            let active = parse_ifconfig_active(&String::from_utf8_lossy(&out.stdout))
                .ok_or_else(|| format!("ifconfig gives no status for {}", self.iface))?;
            let addrs = crate::netif::by_name(&self.iface).map_or_else(Vec::new, |i| i.addrs);
            let u = mac_use(active, &addrs, self.joined.load(Ordering::Relaxed));
            if u != NetworkUse::Ours {
                self.joined.store(false, Ordering::Relaxed);
            }
            Ok(u)
        }

        fn can_host(&self) -> bool {
            false
        }

        fn scan(&self, _ssid: &str) -> Result<Option<Vec<Bssid>>, String> {
            Ok(None)
        }

        fn join(&self, ssid: &str) -> Result<(), String> {
            let out = Command::new("/usr/sbin/networksetup")
                .args(["-setairportnetwork", &self.iface, ssid])
                .output()
                .map_err(|e| e.to_string())?;
            // networksetup exits 0 on failure too, and prints the reason.
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if out.status.success() && text.is_empty() {
                self.joined.store(true, Ordering::Relaxed);
                Ok(())
            } else {
                Err(text)
            }
        }

        fn host(&self, _ssid: &str, _channel: u8) -> Result<Bssid, String> {
            Err("macOS cannot host".into())
        }

        fn stop(&self) {}
    }
}

/// The backend for this platform, if there is one.
#[must_use]
pub fn for_interface(iface: &str) -> Option<Box<dyn WifiControl>> {
    #[cfg(target_os = "linux")]
    return Some(Box::new(Nmcli::new(iface.to_string())));
    #[cfg(target_os = "macos")]
    return Some(Box::new(Networksetup::new(iface.to_string())));
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = iface;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macs() {
        assert_eq!(
            parse_mac("aa:BB:0c:dd:ee:ff\n"),
            Some([0xaa, 0xbb, 0x0c, 0xdd, 0xee, 0xff])
        );
        assert_eq!(parse_mac("aa:bb:cc"), None);
        assert_eq!(parse_mac("aa:bb:cc:dd:ee:ff:00"), None);
    }

    #[test]
    fn nmcli_use() {
        let u = |s: &str| parse_nmcli_use(s, &["aegismanet-join"]);
        let other = |s: &str| Some(NetworkUse::Other(format!("connected to '{s}'")));
        assert_eq!(
            u("GENERAL.STATE:100 (connected)\nGENERAL.CONNECTION:Home\\: 5G\n"),
            other("Home: 5G")
        );
        // Still connecting: taking it now would stop the connection from coming up.
        assert_eq!(
            u("GENERAL.STATE:50 (connecting (configuring))\nGENERAL.CONNECTION:Home\n"),
            other("Home")
        );
        assert_eq!(
            u("GENERAL.STATE:100 (connected)\nGENERAL.CONNECTION:aegismanet-join\n"),
            Some(NetworkUse::Ours)
        );
        assert_eq!(
            u("GENERAL.STATE:30 (disconnected)\nGENERAL.CONNECTION:\n"),
            Some(NetworkUse::Free)
        );
        assert_eq!(
            u("GENERAL.STATE:10 (unmanaged)\nGENERAL.CONNECTION:\n"),
            None
        );
        assert_eq!(u(""), None);
    }

    #[test]
    fn mac_wifi_use() {
        let a = |s: &[&str]| s.iter().map(|x| x.parse().unwrap()).collect::<Vec<_>>();
        let taken = |u| matches!(u, NetworkUse::Other(_));
        assert_eq!(mac_use(false, &[], false), NetworkUse::Free);
        assert_eq!(mac_use(false, &a(&["fe80::1"]), false), NetworkUse::Free);
        // Associated, but DHCP has not answered yet.
        assert!(taken(mac_use(true, &a(&["fe80::1"]), false)));
        assert!(taken(mac_use(true, &a(&["192.168.1.4"]), false)));
        let ours = a(&["fe80::1", "169.254.3.7"]);
        assert_eq!(mac_use(true, &ours, true), NetworkUse::Ours);
        // The user picked another network after we joined ours.
        assert!(taken(mac_use(true, &a(&["192.168.1.4"]), true)));
        assert!(taken(mac_use(true, &a(&["2001:db8::4"]), true)));
        assert_eq!(
            parse_ifconfig_active("en0:\n\tstatus: active\n"),
            Some(true)
        );
        assert_eq!(parse_ifconfig_active("\tstatus: inactive\n"), Some(false));
        assert_eq!(parse_ifconfig_active("en0: flags\n"), None);
    }

    #[test]
    fn nmcli_scan_output() {
        let out = "AA\\:BB\\:CC\\:DD\\:EE\\:01:aegismanet\n\
                   AA\\:BB\\:CC\\:DD\\:EE\\:02:home\\:net\n\
                   AA\\:BB\\:CC\\:DD\\:EE\\:03:aegismanet\n";
        assert_eq!(
            parse_nmcli_scan(out, "aegismanet"),
            vec![
                [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 1],
                [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 3]
            ]
        );
        assert_eq!(nmcli_fields("a\\:b:c")[0], "a:b");
        assert_eq!(parse_nmcli_scan(out, "home:net").len(), 1);
    }
}
