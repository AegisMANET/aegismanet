//! How to reach a gateway over the internet: the text forms of a record's endpoints,
//! and what the gateway's own reachability check found (see
//! `docs/design/backbone-transport.md`).

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::SocketAddr;

use crate::record::MAX_ENDPOINT_LEN;

/// One way to reach a gateway.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Endpoint {
    /// A UDP address and port: `[2001:db8::7]:7400` or `203.0.113.5:7400`.
    Direct(SocketAddr),
    /// A relay the gateway keeps a connection to: `relay:https://relay.example.org`.
    /// The URL is kept as written.
    Relay(String),
}

const RELAY: &str = "relay:";

/// Why an endpoint is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadEndpoint;

impl Endpoint {
    /// Parse the text form.
    ///
    /// # Errors
    /// [`BadEndpoint`] for anything else, for a relay that is not `https`, and for
    /// direct addresses that can never be reached from another site (unspecified,
    /// loopback, link-local, multicast, port 0).
    pub fn parse(b: &[u8]) -> Result<Self, BadEndpoint> {
        let s = core::str::from_utf8(b).map_err(|_| BadEndpoint)?;
        if s.is_empty() || s.len() > MAX_ENDPOINT_LEN {
            return Err(BadEndpoint);
        }
        if let Some(url) = s.strip_prefix(RELAY) {
            let host = url.strip_prefix("https://").ok_or(BadEndpoint)?;
            let ok = !host.is_empty()
                && host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-._:/[]".contains(&c));
            return if ok {
                Ok(Self::Relay(url.to_string()))
            } else {
                Err(BadEndpoint)
            };
        }
        let a: SocketAddr = s.parse().map_err(|_| BadEndpoint)?;
        if a.port() == 0 || !global_enough(&a) {
            return Err(BadEndpoint);
        }
        Ok(Self::Direct(a))
    }

    /// The text form, as it goes in a record.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Direct(a) => a.to_string().into_bytes(),
            Self::Relay(u) => {
                let mut v = Vec::from(RELAY.as_bytes());
                v.extend_from_slice(u.as_bytes());
                v
            }
        }
    }

    /// Order of preference: IPv6 first, then IPv4, then relays.
    #[must_use]
    pub fn preference(&self) -> u8 {
        match self {
            Self::Direct(SocketAddr::V6(_)) => 0,
            Self::Direct(SocketAddr::V4(_)) => 1,
            Self::Relay(_) => 2,
        }
    }
}

/// Addresses that can be reached from another site. Private IPv4 ranges are allowed:
/// a gateway may sit on a wide-area private network (a national emergency network, a
/// VPN) that other gateways share.
fn global_enough(a: &SocketAddr) -> bool {
    match a {
        SocketAddr::V4(v) => {
            let ip = v.ip();
            !(ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast())
        }
        SocketAddr::V6(v) => {
            let ip = v.ip();
            let link_local = ip.segments()[0] & 0xffc0 == 0xfe80;
            !(ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || link_local)
        }
    }
}

/// The endpoints of a record that parse, best first (IPv6, IPv4, relays; within a
/// kind, in record order).
#[must_use]
pub fn endpoints(raw: &[Vec<u8>]) -> Vec<Endpoint> {
    let mut v: Vec<Endpoint> = raw.iter().filter_map(|e| Endpoint::parse(e).ok()).collect();
    v.sort_by_key(Endpoint::preference);
    v
}

/// What a gateway's own reachability check found, signed in its record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Reach(pub u8);

impl Reach {
    /// Not checked yet.
    pub const UNKNOWN: Self = Self(0);
    /// A listed IPv6 address answered a dial-back.
    pub const V6_OPEN: Self = Self(1);
    /// It has a listed IPv6 address that only answers once it has sent itself (a
    /// stateful firewall): reachable by a rendezvous request.
    pub const V6_FIREWALLED: Self = Self(2);
    /// A listed public IPv4 address answered a dial-back.
    pub const V4_OPEN: Self = Self(4);
    /// A listed IPv4 address mapped by UPnP, NAT-PMP or PCP answered a dial-back.
    pub const V4_MAPPED: Self = Self(8);
    /// Its IPv4 is behind NAT with no mapping.
    pub const V4_NAT: Self = Self(16);
    /// It keeps a connection to a listed relay.
    pub const RELAY: Self = Self(32);

    /// Whether all of `other`'s flags are set.
    #[must_use]
    pub const fn has(self, other: Self) -> bool {
        self.0 & other.0 == other.0 && other.0 != 0
    }

    /// Union.
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Another gateway can dial it directly.
    #[must_use]
    pub const fn open(self) -> bool {
        self.0 & (Self::V6_OPEN.0 | Self::V4_OPEN.0 | Self::V4_MAPPED.0) != 0
    }

    /// Rank for exit choice, lower is better: dialable, then through a relay, then by
    /// IPv6 rendezvous, then unknown or unreachable.
    #[must_use]
    pub const fn rank(self) -> u8 {
        if self.open() {
            0
        } else if self.has(Self::RELAY) {
            1
        } else if self.has(Self::V6_FIREWALLED) {
            2
        } else {
            3
        }
    }
}
