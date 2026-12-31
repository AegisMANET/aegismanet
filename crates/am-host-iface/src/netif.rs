//! Network interface discovery and classification.

use std::collections::BTreeMap;
use std::net::IpAddr;

use am_host::caps::InterfaceKind;
use serde::Serialize;

/// A network interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetInterface {
    /// OS name (`en0`, `wlan0`, `Wi-Fi`).
    pub name: String,
    /// Ethernet, Wi-Fi or other.
    pub kind: InterfaceKind,
    /// Addresses.
    pub addrs: Vec<IpAddr>,
    /// Loopback.
    pub loopback: bool,
    /// OS interface index, used as the IPv6 scope id.
    pub index: Option<u32>,
    /// Operationally up (link detected), where the OS reports it.
    pub up: bool,
}

/// How an address was most likely obtained, for the operator and for picking a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AddrScope {
    /// IPv4 169.254/16, self-assigned (RFC 3927) because no DHCP server answered.
    Ipv4LinkLocal,
    /// Any other IPv4 address (DHCP or static).
    Ipv4,
    /// IPv6 fe80::/10, present on every interface with no configuration.
    Ipv6LinkLocal,
    /// Any other IPv6 address.
    Ipv6,
}

/// Classify an address.
#[must_use]
pub fn scope_of(a: &IpAddr) -> AddrScope {
    match a {
        IpAddr::V4(v) if v.is_link_local() => AddrScope::Ipv4LinkLocal,
        IpAddr::V4(_) => AddrScope::Ipv4,
        IpAddr::V6(v) if (v.segments()[0] & 0xffc0) == 0xfe80 => AddrScope::Ipv6LinkLocal,
        IpAddr::V6(_) => AddrScope::Ipv6,
    }
}

impl NetInterface {
    /// The interface's IPv4 address, preferring a routable one over 169.254.
    #[must_use]
    pub fn ipv4(&self) -> Option<std::net::Ipv4Addr> {
        let mut v4: Vec<_> = self
            .addrs
            .iter()
            .filter_map(|a| match a {
                IpAddr::V4(v) => Some(*v),
                IpAddr::V6(_) => None,
            })
            .collect();
        v4.sort_by_key(std::net::Ipv4Addr::is_link_local);
        v4.first().copied()
    }

    /// Whether the interface has an IPv6 link-local address.
    #[must_use]
    pub fn has_ipv6_link_local(&self) -> bool {
        self.addrs
            .iter()
            .any(|a| scope_of(a) == AddrScope::Ipv6LinkLocal)
    }

    /// Whether the interface has any IPv6 address.
    #[must_use]
    pub fn has_ipv6(&self) -> bool {
        self.addrs.iter().any(IpAddr::is_ipv6)
    }

    /// Whether other computers can be on the other side: not loopback, nor the links that
    /// macOS keeps for its own device-to-device features (AirDrop, Sidecar), which have an
    /// address but never carry other traffic.
    #[must_use]
    pub fn on_a_network(&self) -> bool {
        let apple = ["awdl", "llw"].iter().any(|p| self.name.starts_with(p));
        !self.loopback && !(cfg!(target_os = "macos") && apple)
    }

    /// Usable for the mesh: not loopback, and has IPv4 or IPv6 link-local.
    #[must_use]
    pub fn usable(&self) -> bool {
        !self.loopback && (self.ipv4().is_some() || self.has_ipv6_link_local())
    }

    /// One line for the operator, for example `en5: IPv6 link-local, IPv4 169.254.3.7
    /// (self-assigned)`.
    #[must_use]
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if self.has_ipv6_link_local() {
            parts.push("IPv6 link-local".to_string());
        }
        if let Some(v4) = self.ipv4() {
            if v4.is_link_local() {
                parts.push(format!("IPv4 {v4} (self-assigned)"));
            } else {
                parts.push(format!("IPv4 {v4}"));
            }
        }
        if parts.is_empty() {
            parts.push("no address".into());
        }
        format!("{}: {}", self.name, parts.join(", "))
    }
}

/// Interfaces that have at least one address.
#[must_use]
pub fn list() -> Vec<NetInterface> {
    let mut by_name: BTreeMap<String, NetInterface> = BTreeMap::new();
    for a in if_addrs::get_if_addrs().unwrap_or_default() {
        let e = by_name
            .entry(a.name.clone())
            .or_insert_with(|| NetInterface {
                kind: if a.is_loopback() {
                    InterfaceKind::Other
                } else {
                    platform::kind_of(&a.name)
                },
                name: a.name.clone(),
                addrs: Vec::new(),
                loopback: a.is_loopback(),
                index: a.index,
                up: a.is_oper_up(),
            });
        e.addrs.push(a.ip());
    }
    by_name.into_values().collect()
}

/// Every interface, including ones with no address yet (on Linux, from sysfs: a Wi-Fi
/// interface that has not joined anything has no address). Elsewhere the same as
/// [`list`].
#[must_use]
pub fn all() -> Vec<NetInterface> {
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut v = list();
    #[cfg(target_os = "linux")]
    if let Ok(dir) = std::fs::read_dir("/sys/class/net") {
        for e in dir.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !v.iter().any(|i| i.name == name) {
                v.push(NetInterface {
                    kind: platform::kind_of(&name),
                    name,
                    addrs: Vec::new(),
                    loopback: false,
                    index: None,
                    up: false,
                });
            }
        }
    }
    v
}

/// The best usable interface of `kind`: one with IPv4 first (a wired LAN with DHCP or a
/// self-assigned address), then one with only IPv6 link-local (a bare cable on Linux).
#[must_use]
pub fn first_of(kind: InterfaceKind) -> Option<NetInterface> {
    let mut c: Vec<_> = list()
        .into_iter()
        .filter(|i| i.kind == kind && i.usable())
        .collect();
    c.sort_by_key(|i| (i.ipv4().is_none(), !i.up));
    c.into_iter().next()
}

/// An interface by name.
#[must_use]
pub fn by_name(name: &str) -> Option<NetInterface> {
    list().into_iter().find(|i| i.name == name)
}

/// Name-based guess used where the OS gives nothing better.
fn guess(name: &str) -> InterfaceKind {
    let n = name.to_ascii_lowercase();
    if n.contains("wi-fi")
        || n.contains("wifi")
        || n.contains("wlan")
        || n.contains("wireless")
        || n.starts_with("wl")
    {
        InterfaceKind::Wifi
    } else if n.contains("ethernet") || n.starts_with("eth") || n.starts_with("en") {
        InterfaceKind::Ethernet
    } else {
        InterfaceKind::Other
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::InterfaceKind;

    /// sysfs: a `wireless` (or `phy80211`) entry marks Wi-Fi; ARP type 1 with a backing
    /// device marks Ethernet; virtual interfaces (bridges, tunnels, veth) are Other.
    pub fn kind_of(name: &str) -> InterfaceKind {
        let base = std::path::Path::new("/sys/class/net").join(name);
        if base.join("wireless").exists() || base.join("phy80211").exists() {
            return InterfaceKind::Wifi;
        }
        let arp_type = std::fs::read_to_string(base.join("type")).unwrap_or_default();
        if arp_type.trim() == "1" && base.join("device").exists() {
            return InterfaceKind::Ethernet;
        }
        if base.exists() {
            InterfaceKind::Other
        } else {
            super::guess(name)
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::collections::HashMap;
    use std::sync::OnceLock;

    use super::InterfaceKind;

    /// `networksetup -listallhardwareports` maps devices to hardware port names
    /// ("Wi-Fi", "Ethernet", "USB 10/100/1000 LAN", "Thunderbolt Bridge").
    fn ports() -> &'static HashMap<String, String> {
        static PORTS: OnceLock<HashMap<String, String>> = OnceLock::new();
        PORTS.get_or_init(|| {
            let out = std::process::Command::new("/usr/sbin/networksetup")
                .arg("-listallhardwareports")
                .output();
            let text = out
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_default();
            let mut map = HashMap::new();
            let mut port = None;
            for line in text.lines() {
                if let Some(p) = line.strip_prefix("Hardware Port: ") {
                    port = Some(p.trim().to_string());
                } else if let (Some(d), Some(p)) = (line.strip_prefix("Device: "), port.take()) {
                    map.insert(d.trim().to_string(), p);
                }
            }
            map
        })
    }

    pub fn kind_of(name: &str) -> InterfaceKind {
        match ports().get(name) {
            Some(p) if p.contains("Wi-Fi") || p.contains("AirPort") => InterfaceKind::Wifi,
            Some(p) if p.contains("Ethernet") || p.contains("LAN") => InterfaceKind::Ethernet,
            Some(_) => InterfaceKind::Other,
            None if name.starts_with("en") => InterfaceKind::Other,
            None => super::guess(name),
        }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::InterfaceKind;

    /// if-addrs reports the adapter's friendly name ("Wi-Fi", "Ethernet 2") on Windows.
    /// GetAdaptersAddresses IfType (71 = IEEE 802.11) is the precise test; a follow-up.
    pub fn kind_of(name: &str) -> InterfaceKind {
        super::guess(name)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod platform {
    pub fn kind_of(name: &str) -> super::InterfaceKind {
        super::guess(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_loopback() {
        assert!(list().iter().any(|i| i.loopback));
    }

    #[test]
    fn scopes() {
        let s = |a: &str| scope_of(&a.parse().unwrap());
        assert_eq!(s("169.254.3.7"), AddrScope::Ipv4LinkLocal);
        assert_eq!(s("192.168.1.2"), AddrScope::Ipv4);
        assert_eq!(s("fe80::1"), AddrScope::Ipv6LinkLocal);
        assert_eq!(s("febf::1"), AddrScope::Ipv6LinkLocal);
        assert_eq!(s("fec0::1"), AddrScope::Ipv6);
        assert_eq!(s("2001:db8::1"), AddrScope::Ipv6);
    }

    #[test]
    fn prefers_routable_ipv4() {
        let i = NetInterface {
            name: "en5".into(),
            kind: InterfaceKind::Ethernet,
            addrs: vec![
                "169.254.3.7".parse().unwrap(),
                "fe80::1".parse().unwrap(),
                "10.0.0.2".parse().unwrap(),
            ],
            loopback: false,
            index: Some(7),
            up: true,
        };
        assert_eq!(i.ipv4(), Some("10.0.0.2".parse().unwrap()));
        assert!(i.usable());
        let bare = NetInterface {
            addrs: vec!["fe80::1".parse().unwrap()],
            ..i
        };
        assert!(bare.usable());
        assert_eq!(bare.describe(), "en5: IPv6 link-local");
    }

    #[test]
    fn guesses() {
        assert_eq!(guess("Wi-Fi"), InterfaceKind::Wifi);
        assert_eq!(guess("wlp2s0"), InterfaceKind::Wifi);
        assert_eq!(guess("Ethernet 2"), InterfaceKind::Ethernet);
        assert_eq!(guess("eth0"), InterfaceKind::Ethernet);
        assert_eq!(guess("utun3"), InterfaceKind::Other);
    }
}
