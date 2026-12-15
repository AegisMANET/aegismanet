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

/// Wi-Fi control for one interface.
pub trait WifiControl: Send + Sync + 'static {
    /// The backend can host the network.
    fn can_host(&self) -> bool;
    /// Hosts with this network name in range, or `None` if this backend cannot see
    /// network names.
    ///
    /// # Errors
    /// The scan failed.
    fn scan(&self, ssid: &str) -> Result<Option<Vec<Bssid>>, String>;
    /// Join the network.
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
    /// Still on the network (joined or hosting), as far as the backend can tell.
    fn connected(&self) -> bool;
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

#[cfg(target_os = "linux")]
pub use linux::Nmcli;

#[cfg(target_os = "linux")]
mod linux {
    use std::process::Command;

    use super::{parse_mac, parse_nmcli_scan, Bssid, WifiControl};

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
            for p in [JOIN, HOST] {
                let _ = Self::run(&["connection", "down", "id", p]);
            }
        }

        fn connected(&self) -> bool {
            Self::run(&["-t", "-f", "NAME", "connection", "show", "--active"])
                .is_ok_and(|o| o.lines().any(|l| l == JOIN || l == HOST))
        }
    }
}

#[cfg(target_os = "macos")]
pub use mac::Networksetup;

#[cfg(target_os = "macos")]
mod mac {
    use std::process::Command;

    use super::{Bssid, WifiControl};

    /// `networksetup`: join only, without scanning.
    #[derive(Debug)]
    pub struct Networksetup {
        iface: String,
    }

    impl Networksetup {
        /// Control `iface`.
        #[must_use]
        pub const fn new(iface: String) -> Self {
            Self { iface }
        }
    }

    impl WifiControl for Networksetup {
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
                Ok(())
            } else {
                Err(text)
            }
        }

        fn host(&self, _ssid: &str, _channel: u8) -> Result<Bssid, String> {
            Err("macOS cannot host".into())
        }

        fn stop(&self) {}

        /// macOS hides the current network's name too, so this goes by the address: on
        /// a network with no DHCP server macOS self-assigns 169.254/16.
        fn connected(&self) -> bool {
            crate::netif::by_name(&self.iface)
                .and_then(|i| i.ipv4())
                .is_some_and(|a| a.is_link_local())
        }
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
