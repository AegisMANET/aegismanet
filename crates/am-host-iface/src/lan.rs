//! `ethernet`, `wifi` and `lan-udp`: frames over UDP on a local network. Other nodes are
//! found by multicast beacons on the chosen interface, or listed as fixed peers. Each
//! peer node is its own link, so routing sees who is reachable. Carrier class `internet`
//! (an IP network, licence-free by nature); the frames are whatever the forwarder sends.
//!
//! No DHCP server is needed. Every OS gives every interface an IPv6 link-local address,
//! so the driver beacons and carries frames over IPv6 link-local first, and over IPv4
//! (DHCP, static or self-assigned 169.254/16) as well where the interface has it. See
//! docs/design/link-drivers.md.
//!
//! `lan-udp` with no interface named uses every interface that has an address: one
//! socket per address family joins the discovery group on each, and beacons go out on
//! each. A node heard on several of them is still one link.
//!
//! Interfaces are watched, not resolved once: a cable plugged in later, an address that
//! arrives late, another Wi-Fi network or a USB adapter that appears are all taken up
//! without a restart.
//!
//! Peers are keyed by node id, not address, so one node heard over IPv4 and IPv6 is one
//! link, and a node that restarts (new session tag) gets a fresh link.
//!
//! Multicast does not cross a router or a VPN tunnel, so a node elsewhere is added by
//! address (`peers`): an IP address or a host name, with or without a port. Each such
//! peer is always a link. The driver beacons it from a socket of its own (an ephemeral
//! port, so its answers come back to this driver instance and not to another one sharing
//! the discovery port), and anything heard from that peer's IP address, on any socket,
//! is that peer. Whether it answers is reported in the driver's status.
//!
//! Beacons to a peer added by address carry one payload byte, [`ANSWER_ME`]: the peer
//! answers with a beacon straight back, so it shows as answering even when it does not
//! list this node and has nothing to send yet. Older nodes ignore the byte.
//!
//! Hearing a peer does not mean that it hears this node: a firewall may let IPv4 in and
//! drop IPv6. So a discovered peer heard over both is asked for an answer at each of
//! its addresses with every beacon. The answer carries [`ANSWER`], and frames go to an
//! address that answered, IPv6 first; if none did (an older node does not send the
//! byte), to IPv6 as before.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use am_host::caps::{InterfaceKind, LinkCapabilities};
use am_host::driver::{
    parse_config, Driver, DriverContext, DriverState, DriverStatus, FrameSender, LinkId, PeerState,
    PeerStatus,
};
use am_host::HostError;
use serde::Deserialize;
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

use crate::netif::{self, NetInterface};

const MAGIC: &[u8; 2] = b"AM";
/// Beacon, wire version 2.
const BEACON: u8 = 0x11;
/// Data frame, wire version 2.
const DATA: u8 = 0x12;
/// Beacon payload asking the receiver to answer with a unicast beacon.
pub const ANSWER_ME: u8 = 0x01;
/// Beacon payload of such an answer.
pub const ANSWER: u8 = 0x02;
/// Magic, kind, node id, session tag.
pub const HEADER: usize = 2 + 1 + 16 + 4;

/// Configuration for the LAN drivers.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LanConfig {
    /// Interface name; default: the best Ethernet (or Wi-Fi) interface for those kinds,
    /// and every interface for `lan-udp`.
    #[serde(default)]
    pub interface: Option<String>,
    /// UDP port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// IPv4 multicast group for discovery.
    #[serde(default = "default_group")]
    pub group: Ipv4Addr,
    /// IPv6 link-scope multicast group for discovery.
    #[serde(default = "default_group6")]
    pub group6: Ipv6Addr,
    /// Use IPv4 where the interface has an address.
    #[serde(default = "yes")]
    pub ipv4: bool,
    /// Use IPv6 link-local.
    #[serde(default = "yes")]
    pub ipv6: bool,
    /// Send and listen for discovery beacons.
    #[serde(default = "yes")]
    pub discovery: bool,
    /// Seconds between beacons; a peer silent for three intervals is dropped.
    #[serde(default = "default_beacon")]
    pub beacon_s: u64,
    /// Seconds between checks of the interface and its addresses.
    #[serde(default = "default_rescan")]
    pub rescan_s: u64,
    /// Peers added by address, always linked: `host`, `host:port`, an IP address, or
    /// `[IPv6]:port`. Without a port, `port` is used.
    #[serde(default)]
    pub peers: Vec<String>,
    /// IPv4 bind address override (default `0.0.0.0`).
    #[serde(default)]
    pub bind: Option<Ipv4Addr>,
}

const fn default_port() -> u16 {
    4717
}
const fn default_group() -> Ipv4Addr {
    Ipv4Addr::new(239, 255, 71, 17)
}
/// `ff02::a3:4717`: link scope, provisional.
const fn default_group6() -> Ipv6Addr {
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0xa3, 0x4717)
}
const fn yes() -> bool {
    true
}
const fn default_beacon() -> u64 {
    5
}
const fn default_rescan() -> u64 {
    5
}

/// The LAN driver.
#[derive(Debug)]
pub struct LanDriver {
    cfg: LanConfig,
    want: Option<InterfaceKind>,
    /// Capabilities to report instead of a plain IP LAN's (for example an ad-hoc Wi-Fi
    /// segment with no infrastructure behind it).
    caps: Option<LinkCapabilities>,
}

/// Where the driver runs.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Where {
    /// On this interface.
    Iface(NetInterface),
    /// On every interface that has an address.
    All(Vec<Segment>),
    /// No interface in particular: nothing to discover, or the operator gave an address
    /// to bind.
    Any,
    /// The interface is not there, or has no usable address yet.
    Missing(String),
}

/// An interface to discover on, and the addresses that decide how.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Segment {
    name: String,
    /// The IPv4 address to discover from.
    v4: Option<Ipv4Addr>,
    /// The IPv6 scope, if it has IPv6.
    v6: Option<u32>,
}

impl Segment {
    fn of(i: &NetInterface) -> Self {
        Self {
            name: i.name.clone(),
            v4: i.ipv4(),
            v6: i.index.filter(|_| i.has_ipv6()),
        }
    }
}

/// The interfaces to discover on, from all there are.
fn segments(all: &[NetInterface]) -> Vec<Segment> {
    let mut all: Vec<_> = all.iter().filter(|i| i.on_a_network()).collect();
    // The OS may limit how many groups one socket joins, so real networks first and
    // bridges and tunnels last.
    all.sort_by_key(|i| (i.kind == InterfaceKind::Other, !i.up));
    all.into_iter()
        .map(Segment::of)
        .filter(|s| s.v4.is_some() || s.v6.is_some())
        .collect()
}

impl LanDriver {
    /// Build from config; `want` restricts automatic interface choice to a kind.
    ///
    /// # Errors
    /// Bad configuration.
    pub fn from_config(
        t: &toml::Table,
        want: Option<InterfaceKind>,
    ) -> Result<Box<dyn Driver>, HostError> {
        let cfg: LanConfig = parse_config(t)?;
        if !cfg.ipv4 && !cfg.ipv6 {
            return Err(HostError::Config(
                "at least one of ipv4 and ipv6 must be enabled".into(),
            ));
        }
        for p in &cfg.peers {
            PeerSpec::parse(p, cfg.port).map_err(HostError::Config)?;
        }
        Ok(Box::new(Self {
            cfg,
            want,
            caps: None,
        }))
    }

    /// A LAN driver on a segment another driver brought up, reporting `caps` for its
    /// links.
    #[must_use]
    pub const fn on_segment(cfg: LanConfig, caps: LinkCapabilities) -> Self {
        Self {
            cfg,
            want: None,
            caps: Some(caps),
        }
    }

    /// Run until `ctx` is cancelled and the links are down.
    pub(crate) async fn run_on(self, ctx: DriverContext) {
        let ttl = Duration::from_secs(self.cfg.beacon_s.max(1) * 3);
        Run {
            d: self,
            ctx,
            session: am_host::util::random_bytes(),
            shared: Arc::default(),
            table: PeerTable::new(ttl),
            links: HashMap::new(),
            fixed: Vec::new(),
            uni: Arc::default(),
            ident: None,
            applied: None,
            caps: LinkCapabilities::ip_lan(InterfaceKind::Other),
            state: DriverState::Starting,
            detail: String::new(),
            last_status: None,
            ttl,
            answered: HashMap::new(),
        }
        .run()
        .await;
    }

    fn caps_for(&self, w: &Where) -> LinkCapabilities {
        self.caps
            .clone()
            .unwrap_or_else(|| LinkCapabilities::ip_lan(self.kind_of(w)))
    }

    fn resolve(&self) -> Where {
        match (&self.cfg.interface, self.want) {
            (Some(name), _) => match netif::by_name(name) {
                Some(i) if i.usable() => Where::Iface(i),
                Some(i) => Where::Missing(format!("{} has no address yet", i.name)),
                None => Where::Missing(format!("no interface '{name}'")),
            },
            (None, Some(kind)) => netif::first_of(kind).map_or_else(
                || Where::Missing(format!("no {kind:?} interface with an address")),
                Where::Iface,
            ),
            (None, None) if !self.cfg.discovery || self.cfg.bind.is_some() => Where::Any,
            (None, None) => match segments(&netif::list()) {
                s if s.is_empty() => Where::Missing("no network interface has an address".into()),
                s => Where::All(s),
            },
        }
    }

    fn kind_of(&self, w: &Where) -> InterfaceKind {
        match (self.want, w) {
            (Some(k), _) => k,
            (None, Where::Iface(i)) => i.kind,
            (None, _) => InterfaceKind::Other,
        }
    }

    /// The IPv4 socket, with the discovery group joined on each of `ifaces`, given by
    /// address. Returns those that worked.
    fn socket_v4(&self, ifaces: &[Ipv4Addr]) -> std::io::Result<(UdpSocket, Vec<Ipv4Addr>)> {
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        reuse(&s)?;
        let bind = SocketAddrV4::new(
            self.cfg.bind.unwrap_or(Ipv4Addr::UNSPECIFIED),
            self.cfg.port,
        );
        s.bind(&bind.into())?;
        let mut joined = Vec::new();
        if self.cfg.discovery {
            joined = join_each(ifaces, |a| s.join_multicast_v4(&self.cfg.group, a))?;
            s.set_multicast_loop_v4(true)?;
            s.set_multicast_ttl_v4(1)?;
        }
        s.set_nonblocking(true)?;
        Ok((UdpSocket::from_std(s.into())?, joined))
    }

    /// The IPv6 socket, likewise; `scopes` are interface indexes.
    fn socket_v6(&self, scopes: &[u32]) -> std::io::Result<(UdpSocket, Vec<u32>)> {
        let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        s.set_only_v6(true)?;
        reuse(&s)?;
        s.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, self.cfg.port, 0, 0).into())?;
        let mut joined = Vec::new();
        if self.cfg.discovery {
            joined = join_each(scopes, |i| s.join_multicast_v6(&self.cfg.group6, *i))?;
            s.set_multicast_loop_v6(true)?;
            s.set_multicast_hops_v6(1)?;
        }
        s.set_nonblocking(true)?;
        Ok((UdpSocket::from_std(s.into())?, joined))
    }

    /// Sockets on ephemeral ports for peers added by address.
    fn uni_sockets(&self) -> Uni {
        let v4 = || -> std::io::Result<UdpSocket> {
            let s = std::net::UdpSocket::bind(SocketAddrV4::new(
                self.cfg.bind.unwrap_or(Ipv4Addr::UNSPECIFIED),
                0,
            ))?;
            s.set_nonblocking(true)?;
            UdpSocket::from_std(s)
        };
        let v6 = || -> std::io::Result<UdpSocket> {
            let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
            s.set_only_v6(true)?;
            s.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0).into())?;
            s.set_nonblocking(true)?;
            UdpSocket::from_std(s.into())
        };
        Uni {
            v4: self.cfg.ipv4.then(v4).and_then(Result::ok).map(Arc::new),
            v6: self.cfg.ipv6.then(v6).and_then(Result::ok).map(Arc::new),
        }
    }
}

/// Join on each interface, and return those that worked. A tunnel that cannot multicast
/// must not keep the others from being used, so it is an error only if none works.
fn join_each<T: Copy>(
    ifaces: &[T],
    join: impl Fn(&T) -> std::io::Result<()>,
) -> std::io::Result<Vec<T>> {
    let mut joined = Vec::new();
    let mut failed = None;
    for i in ifaces {
        match join(i) {
            Ok(()) => joined.push(*i),
            Err(e) => failed = Some(e),
        }
    }
    match failed {
        Some(e) if joined.is_empty() => Err(e),
        _ => Ok(joined),
    }
}

fn reuse(s: &Socket) -> std::io::Result<()> {
    s.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    s.set_reuse_port(true)?;
    Ok(())
}

/// A peer added by address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSpec {
    /// Host name or IP address.
    pub host: String,
    /// UDP port.
    pub port: u16,
    /// The address, when `host` is an IP address.
    pub literal: Option<SocketAddr>,
}

impl PeerSpec {
    /// Parse `host`, `host:port`, an IPv4 or IPv6 address, `ip:port` or `[IPv6]:port`;
    /// `default_port` where none is given.
    ///
    /// # Errors
    /// A message for the operator.
    pub fn parse(s: &str, default_port: u16) -> Result<Self, String> {
        let s = s.trim();
        let lit = |a: SocketAddr| Self {
            host: a.ip().to_string(),
            port: a.port(),
            literal: Some(a),
        };
        if s.is_empty() {
            return Err("a peer address is empty".into());
        }
        if let Ok(a) = s.parse::<SocketAddr>() {
            if a.port() == 0 {
                return Err(format!("peer '{s}': port 0 is not a port"));
            }
            return Ok(lit(a));
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(lit(SocketAddr::new(ip, default_port)));
        }
        if s.starts_with('[') && s.ends_with(']') {
            return format!("{s}:{default_port}")
                .parse::<SocketAddr>()
                .map(lit)
                .map_err(|_| format!("peer '{s}': not an IPv6 address"));
        }
        let (host, port) = match s.rsplit_once(':') {
            Some((h, p)) => (
                h,
                p.parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or_else(|| format!("peer '{s}': '{p}' is not a port"))?,
            ),
            None => (s, default_port),
        };
        if host.contains(':') || host.starts_with('[') {
            return Err(format!(
                "peer '{s}': write an IPv6 address in brackets, like [fd00::1]:{default_port}"
            ));
        }
        let ok = !host.is_empty()
            && host.len() <= 253
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'));
        if !ok {
            return Err(format!("peer '{s}': not a host name or IP address"));
        }
        Ok(Self {
            host: host.to_string(),
            port,
            literal: None,
        })
    }
}

/// Same host: same IP, ignoring the port and an IPv6 scope.
fn same_host(a: &SocketAddr, b: &SocketAddr) -> bool {
    a.ip() == b.ip()
}

/// A decoded packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// `BEACON` or `DATA`.
    pub kind: u8,
    /// Sender's node id.
    pub node: [u8; 16],
    /// Sender's session tag, random per run.
    pub session: [u8; 4],
}

impl Header {
    /// Is this a data frame.
    #[must_use]
    pub const fn is_data(&self) -> bool {
        self.kind == DATA
    }
}

/// Encode a packet.
#[must_use]
pub fn encode(data: bool, node: &[u8; 16], session: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(HEADER + payload.len());
    p.extend_from_slice(MAGIC);
    p.push(if data { DATA } else { BEACON });
    p.extend_from_slice(node);
    p.extend_from_slice(session);
    p.extend_from_slice(payload);
    p
}

/// Decode a packet; `None` for anything that is not a version 2 AegisMANET packet.
#[must_use]
pub fn decode(p: &[u8]) -> Option<(Header, &[u8])> {
    if p.len() < HEADER || &p[..2] != MAGIC || !matches!(p[2], BEACON | DATA) {
        return None;
    }
    let mut node = [0u8; 16];
    node.copy_from_slice(&p[3..19]);
    let mut session = [0u8; 4];
    session.copy_from_slice(&p[19..23]);
    Some((
        Header {
            kind: p[2],
            node,
            session,
        },
        &p[HEADER..],
    ))
}

/// What hearing from a node meant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    /// A node not seen before (or since it expired).
    New,
    /// A known node, same run.
    Known,
    /// A known node with a new session tag: it restarted.
    Restarted,
}

#[derive(Debug)]
struct PeerAddrs {
    session: [u8; 4],
    v4: Option<(SocketAddr, Instant)>,
    v6: Option<(SocketAddr, Instant)>,
    /// When it last answered us at its IPv4 and at its IPv6 address.
    answered4: Option<Instant>,
    answered6: Option<Instant>,
}

impl PeerAddrs {
    const fn new(session: [u8; 4]) -> Self {
        Self {
            session,
            v4: None,
            v6: None,
            answered4: None,
            answered6: None,
        }
    }
}

/// Peer nodes and the addresses they were last heard from. Pure state, no I/O.
#[derive(Debug)]
pub struct PeerTable {
    ttl: Duration,
    peers: HashMap<[u8; 16], PeerAddrs>,
}

impl PeerTable {
    /// A table that forgets an address after `ttl` of silence on it.
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            peers: HashMap::new(),
        }
    }

    /// Record a packet from `node`, run `session`, source `from`.
    pub fn heard(
        &mut self,
        node: [u8; 16],
        session: [u8; 4],
        from: SocketAddr,
        now: Instant,
    ) -> Heard {
        // A peer on two of our networks is heard at two addresses in turn. Stay with the
        // one in use until it misses a beacon.
        let settled = self.ttl / 2;
        let slot = |p: &mut PeerAddrs| {
            let e = if from.is_ipv6() { &mut p.v6 } else { &mut p.v4 };
            if e.is_none_or(|(a, t)| a == from || now.saturating_duration_since(t) > settled) {
                *e = Some((from, now));
            }
        };
        match self.peers.get_mut(&node) {
            Some(p) if p.session == session => {
                slot(p);
                Heard::Known
            }
            Some(p) => {
                *p = PeerAddrs::new(session);
                slot(p);
                Heard::Restarted
            }
            None => {
                let mut p = PeerAddrs::new(session);
                slot(&mut p);
                self.peers.insert(node, p);
                Heard::New
            }
        }
    }

    /// `node` answered a beacon we sent straight to it, from `from`: it hears us there.
    pub fn answered(&mut self, node: &[u8; 16], from: SocketAddr, now: Instant) {
        if let Some(p) = self.peers.get_mut(node) {
            if from.is_ipv6() {
                p.answered6 = Some(now);
            } else {
                p.answered4 = Some(now);
            }
        }
    }

    /// The addresses `node` was heard from recently: IPv6 link-local, IPv4.
    fn fresh(&self, p: &PeerAddrs, now: Instant) -> [Option<SocketAddr>; 2] {
        [p.v6, p.v4].map(|e| {
            e.filter(|(_, t)| now.saturating_duration_since(*t) <= self.ttl)
                .map(|(a, _)| a)
        })
    }

    /// Where to send to `node`, of the addresses it was heard from recently: its IPv6
    /// link-local one, unless only the IPv4 one answers us.
    #[must_use]
    pub fn best(&self, node: &[u8; 16], now: Instant) -> Option<SocketAddr> {
        let p = self.peers.get(node)?;
        let [v6, v4] = self.fresh(p, now);
        let answers =
            |t: Option<Instant>| t.is_some_and(|t| now.saturating_duration_since(t) <= self.ttl);
        if v4.is_some() && answers(p.answered4) && !answers(p.answered6) {
            return v4;
        }
        v6.or(v4)
    }

    /// Addresses to ask for an answer: both, of every node heard over IPv6 and IPv4.
    #[must_use]
    pub fn to_ask(&self, now: Instant) -> Vec<SocketAddr> {
        self.peers
            .values()
            .filter_map(|p| match self.fresh(p, now) {
                [Some(a), Some(b)] => Some([a, b]),
                _ => None,
            })
            .flatten()
            .collect()
    }

    /// Forget nodes with no fresh address; returns them.
    pub fn expire(&mut self, now: Instant) -> Vec<[u8; 16]> {
        let gone: Vec<_> = self
            .peers
            .keys()
            .filter(|n| self.best(n, now).is_none())
            .copied()
            .collect();
        for n in &gone {
            self.peers.remove(n);
        }
        gone
    }

    /// Forget everything.
    pub fn clear(&mut self) -> Vec<[u8; 16]> {
        self.peers.drain().map(|(n, _)| n).collect()
    }

    /// Known nodes.
    pub fn nodes(&self) -> impl Iterator<Item = &[u8; 16]> {
        self.peers.keys()
    }
}

/// The sockets in use; replaced when the interface or its addresses change.
#[derive(Debug, Default)]
struct Sockets {
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
    /// Where to send IPv4 beacons: the addresses of the interfaces.
    on4: Vec<Ipv4Addr>,
    /// Where to send IPv6 beacons: the interfaces' indexes.
    on6: Vec<u32>,
}

type Shared = Arc<RwLock<Sockets>>;

fn socket_for(shared: &Shared, to: &SocketAddr) -> Option<Arc<UdpSocket>> {
    let g = shared.read().ok()?;
    if to.is_ipv6() {
        g.v6.clone()
    } else {
        g.v4.clone()
    }
}

async fn send(shared: &Shared, to: SocketAddr, bytes: &[u8]) {
    if let Some(s) = socket_for(shared, &to) {
        let _ = s.send_to(bytes, to).await;
    }
}

/// Sockets on ephemeral ports for peers added by address; made once, so a peer keeps
/// seeing this node at the same address.
#[derive(Debug, Default)]
struct Uni {
    v4: Option<Arc<UdpSocket>>,
    v6: Option<Arc<UdpSocket>>,
}

/// Which sockets a link sends from.
#[derive(Debug, Clone)]
enum Via {
    /// The discovery sockets.
    Shared(Shared),
    /// The peer-by-address sockets, falling back to the discovery ones.
    Uni(Arc<Uni>, Shared),
}

impl Via {
    async fn send(&self, to: SocketAddr, bytes: &[u8]) {
        match self {
            Self::Shared(s) => send(s, to, bytes).await,
            Self::Uni(u, s) => {
                let own = if to.is_ipv6() { &u.v6 } else { &u.v4 };
                match own {
                    Some(sock) => {
                        let _ = sock.send_to(bytes, to).await;
                    }
                    None => send(s, to, bytes).await,
                }
            }
        }
    }
}

async fn recv(s: Option<Arc<UdpSocket>>, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
    match s {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

/// A link's send task: frames go to whatever address `target` holds at the time.
fn spawn_sender(
    via: Via,
    node: [u8; 16],
    session: [u8; 4],
    target: watch::Receiver<Option<SocketAddr>>,
) -> FrameSender {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
    tokio::spawn(async move {
        while let Some(f) = rx.recv().await {
            let to = *target.borrow();
            if let Some(to) = to {
                via.send(to, &encode(true, &node, &session, &f)).await;
            }
        }
    });
    tx
}

struct Run {
    d: LanDriver,
    ctx: DriverContext,
    session: [u8; 4],
    shared: Shared,
    table: PeerTable,
    /// Discovered peers: link id and the address their sender uses.
    links: HashMap<[u8; 16], (LinkId, watch::Sender<Option<SocketAddr>>)>,
    /// Peers added by address.
    fixed: Vec<Fixed>,
    uni: Arc<Uni>,
    /// Interface identity (name, index) the peers were found on.
    ident: Option<(String, Option<u32>)>,
    /// Last applied interface state.
    applied: Option<Where>,
    caps: LinkCapabilities,
    state: DriverState,
    detail: String,
    last_status: Option<DriverStatus>,
    /// Silence after which a peer counts as gone.
    ttl: Duration,
    /// When each address asking for an answer was last answered.
    answered: HashMap<SocketAddr, Instant>,
}

/// A peer added by address.
#[derive(Debug)]
struct Fixed {
    /// As configured.
    text: String,
    spec: PeerSpec,
    id: LinkId,
    /// Where its link sends.
    target: watch::Sender<Option<SocketAddr>>,
    /// When the name was last looked up.
    looked_up: Option<Instant>,
    error: Option<String>,
    /// Node heard from it, and when.
    heard: Option<([u8; 16], Instant)>,
}

impl Fixed {
    fn addr(&self) -> Option<SocketAddr> {
        *self.target.borrow()
    }

    fn status(&self, now: Instant, ttl: Duration) -> PeerStatus {
        let addr = self.addr();
        let state = match (&self.error, addr, self.heard) {
            (Some(_), None, _) => PeerState::Unresolved,
            (None, None, _) => PeerState::Resolving,
            (_, Some(_), None) => PeerState::Waiting,
            (_, Some(_), Some((_, t))) if now.saturating_duration_since(t) <= ttl => {
                PeerState::Answering
            }
            (_, Some(_), Some(_)) => PeerState::Silent,
        };
        PeerStatus {
            address: self.text.clone(),
            resolved: addr.map(|a| a.to_string()),
            state,
            node: self.heard.map(|(n, _)| am_host::util::hex(&n)),
            link: Some(self.id.clone()),
            detail: self.error.clone(),
        }
    }
}

/// The socket that was opened, if it was, and the interfaces it discovers on.
fn opened<T>(
    r: Option<std::io::Result<(UdpSocket, Vec<T>)>>,
    family: &str,
    errors: &mut Vec<String>,
) -> (Option<Arc<UdpSocket>>, Vec<T>) {
    match r {
        Some(Ok((s, on))) => (Some(Arc::new(s)), on),
        Some(Err(e)) => {
            errors.push(format!("{family}: {e}"));
            (None, Vec::new())
        }
        None => (None, Vec::new()),
    }
}

/// How often a peer's host name is looked up again.
const RELOOKUP: Duration = Duration::from_secs(60);

impl Run {
    async fn status(&mut self, state: DriverState, detail: String) {
        self.state = state;
        self.detail = detail;
        self.publish().await;
    }

    /// Report the status if it changed.
    async fn publish(&mut self) {
        let now = Instant::now();
        let s = DriverStatus {
            state: self.state,
            detail: self.detail.clone(),
            peers: self.fixed.iter().map(|f| f.status(now, self.ttl)).collect(),
        };
        if self.last_status.as_ref() != Some(&s) {
            self.last_status = Some(s.clone());
            self.ctx.sink.report(s).await;
        }
    }

    /// Look up peers given by name: once, then every [`RELOOKUP`], sooner while one fails.
    async fn resolve_peers(&mut self) {
        let now = Instant::now();
        let has_v4 = self.uni.v4.is_some();
        for f in &mut self.fixed {
            if f.spec.literal.is_some()
                || f.looked_up.is_some_and(|t| {
                    now.saturating_duration_since(t) < RELOOKUP && f.error.is_none()
                })
            {
                continue;
            }
            f.looked_up = Some(now);
            let q = (f.spec.host.clone(), f.spec.port);
            let found = tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host(q))
                .await
                .map_err(|_| "name lookup timed out".to_string())
                .and_then(|r| r.map_err(|e| e.to_string()))
                .map(|it| {
                    let all: Vec<SocketAddr> = it.collect();
                    all.iter()
                        .find(|a| a.is_ipv4() == has_v4)
                        .or_else(|| all.first())
                        .copied()
                });
            match found {
                Ok(Some(a)) => {
                    f.error = None;
                    f.target.send_if_modified(|t| {
                        let changed = *t != Some(a);
                        *t = Some(a);
                        changed
                    });
                }
                Ok(None) => f.error = Some(format!("no address for {}", f.spec.host)),
                Err(e) => f.error = Some(e),
            }
        }
        self.publish().await;
    }

    async fn link_up(&mut self, node: [u8; 16]) {
        let (wtx, wrx) = watch::channel(self.table.best(&node, Instant::now()));
        let tx = spawn_sender(
            Via::Shared(self.shared.clone()),
            self.ctx.node_id,
            self.session,
            wrx,
        );
        let id = self
            .ctx
            .sink
            .up(&am_host::util::hex(&node), self.caps.clone(), tx)
            .await;
        self.links.insert(node, (id, wtx));
    }

    async fn link_down(&mut self, node: &[u8; 16], reason: &str) {
        if let Some((id, _)) = self.links.remove(node) {
            self.ctx.sink.down_because(&id, reason).await;
        }
    }

    async fn drop_discovered(&mut self, reason: &str) {
        for n in self.table.clear() {
            self.link_down(&n, reason).await;
        }
    }

    /// Re-resolve the interface; rebuild sockets when it or its addresses changed.
    async fn rescan(&mut self) {
        self.resolve_peers().await;
        let w = self.d.resolve();
        if self.applied.as_ref() == Some(&w) {
            return;
        }
        let ident = match &w {
            Where::Iface(i) => Some((i.name.clone(), i.index)),
            _ => None,
        };
        if ident != self.ident {
            self.drop_discovered("our network interface changed").await;
            self.ident = ident;
        }
        self.caps = self.d.caps_for(&w);
        let cfg = &self.d.cfg;
        let (v4, v6, label) = match &w {
            Where::Missing(why) => {
                if let Ok(mut g) = self.shared.write() {
                    *g = Sockets::default();
                }
                self.applied = Some(w.clone());
                self.status(DriverState::Starting, format!("waiting: {why}"))
                    .await;
                return;
            }
            Where::Any => (
                cfg.ipv4.then(|| self.d.socket_v4(&[Ipv4Addr::UNSPECIFIED])),
                cfg.ipv6.then(|| self.d.socket_v6(&[0])),
                "any interface".to_string(),
            ),
            Where::Iface(i) => {
                let scope = i.index.unwrap_or(0);
                (
                    i.ipv4()
                        .filter(|_| cfg.ipv4)
                        .map(|a| self.d.socket_v4(&[a])),
                    (cfg.ipv6 && i.has_ipv6_link_local()).then(|| self.d.socket_v6(&[scope])),
                    i.describe(),
                )
            }
            Where::All(on) => {
                let v4: Vec<_> = on.iter().filter_map(|s| s.v4).collect();
                let v6: Vec<_> = on.iter().filter_map(|s| s.v6).collect();
                let names: Vec<_> = on.iter().map(|s| s.name.as_str()).collect();
                (
                    (cfg.ipv4 && !v4.is_empty()).then(|| self.d.socket_v4(&v4)),
                    (cfg.ipv6 && !v6.is_empty()).then(|| self.d.socket_v6(&v6)),
                    names.join(", "),
                )
            }
        };
        let mut errors = Vec::new();
        let (v4, on4) = opened(v4, "IPv4", &mut errors);
        let (v6, on6) = opened(v6, "IPv6", &mut errors);
        let any = v4.is_some() || v6.is_some();
        if let Ok(mut g) = self.shared.write() {
            *g = Sockets { v4, v6, on4, on6 };
        }
        if any {
            self.applied = Some(w);
            let mut detail = format!("UDP {} on {label}", cfg.port);
            if cfg.discovery {
                detail.push_str(", discovering");
            }
            if !errors.is_empty() {
                detail.push_str(&format!(" ({})", errors.join("; ")));
            }
            self.status(DriverState::Running, detail).await;
        } else {
            // Leave `applied` unset so the next rescan retries.
            self.applied = None;
            let why = if errors.is_empty() {
                "no usable address family".to_string()
            } else {
                errors.join("; ")
            };
            self.status(DriverState::Failed, format!("{label}: {why}"))
                .await;
        }
    }

    /// Send a beacon to the discovery groups on each interface.
    async fn discover(&self, pkt: &[u8]) {
        let (v4, v6, on4, on6) = match self.shared.read() {
            Ok(g) => (g.v4.clone(), g.v6.clone(), g.on4.clone(), g.on6.clone()),
            Err(_) => return,
        };
        let cfg = &self.d.cfg;
        // Only multicast follows the interface set here, and only this task sends any,
        // so other traffic on the sockets is not affected.
        if let Some(s) = v4 {
            for a in on4 {
                if SockRef::from(&*s).set_multicast_if_v4(&a).is_ok() {
                    let _ = s.send_to(pkt, (cfg.group, cfg.port)).await;
                }
            }
        }
        if let Some(s) = v6 {
            for scope in on6 {
                let to = SocketAddrV6::new(cfg.group6, cfg.port, 0, scope);
                if SockRef::from(&*s).set_multicast_if_v6(scope).is_ok() {
                    let _ = s.send_to(pkt, to).await;
                }
            }
        }
    }

    async fn beacon(&mut self) {
        let cfg = &self.d.cfg;
        let pkt = encode(false, &self.ctx.node_id, &self.session, &[]);
        if cfg.discovery {
            self.discover(&pkt).await;
        }
        let via = Via::Uni(self.uni.clone(), self.shared.clone());
        let ask = encode(false, &self.ctx.node_id, &self.session, &[ANSWER_ME]);
        for f in &self.fixed {
            if let Some(a) = f.addr() {
                via.send(a, &ask).await;
            }
        }
        let now = Instant::now();
        for a in self.table.to_ask(now) {
            send(&self.shared, a, &ask).await;
        }
        let ttl = self.ttl;
        self.answered
            .retain(|_, t| now.saturating_duration_since(*t) <= ttl);
        for n in self.table.expire(now) {
            self.link_down(&n, "no beacons from the peer on the local network")
                .await;
        }
        for (n, (_, w)) in &self.links {
            let best = self.table.best(n, now);
            w.send_if_modified(|t| {
                let changed = *t != best;
                *t = best;
                changed
            });
        }
        self.publish().await;
    }

    /// Answer a beacon that asked for one, at most once per beacon interval per address,
    /// from the discovery port if it came in there (`shared`).
    async fn answer(&mut self, to: SocketAddr, shared: bool) {
        let now = Instant::now();
        let gap = Duration::from_secs(self.d.cfg.beacon_s.max(1)) / 2;
        if self
            .answered
            .get(&to)
            .is_some_and(|t| now.saturating_duration_since(*t) < gap)
        {
            return;
        }
        self.answered.insert(to, now);
        let pkt = encode(false, &self.ctx.node_id, &self.session, &[ANSWER]);
        let via = if shared {
            Via::Shared(self.shared.clone())
        } else {
            Via::Uni(self.uni.clone(), self.shared.clone())
        };
        via.send(to, &pkt).await;
    }

    async fn packet(&mut self, p: &[u8], from: SocketAddr, shared: bool) {
        let Some((h, payload)) = decode(p) else {
            return;
        };
        if h.node == self.ctx.node_id {
            return;
        }
        let deliver = h.is_data() && payload.len() <= self.caps.mtu;
        if !h.is_data() && payload.first() == Some(&ANSWER_ME) {
            self.answer(from, shared).await;
        }
        if let Some(f) = self
            .fixed
            .iter_mut()
            .find(|f| f.addr().is_some_and(|a| same_host(&a, &from)))
        {
            let fresh = f.heard.is_none_or(|(n, t)| {
                n != h.node || t.elapsed() > Duration::from_secs(self.d.cfg.beacon_s.max(1))
            });
            f.heard = Some((h.node, Instant::now()));
            if deliver {
                let id = f.id.clone();
                self.ctx.sink.frame(&id, payload.to_vec()).await;
            }
            if fresh {
                self.publish().await;
            }
            return;
        }
        let now = Instant::now();
        match self.table.heard(h.node, h.session, from, now) {
            Heard::New => self.link_up(h.node).await,
            Heard::Restarted => {
                self.link_down(&h.node, "the peer restarted").await;
                self.link_up(h.node).await;
            }
            Heard::Known => {}
        }
        if !h.is_data() && payload.first() == Some(&ANSWER) {
            self.table.answered(&h.node, from, now);
        }
        let best = self.table.best(&h.node, now);
        if let Some((id, w)) = self.links.get(&h.node) {
            w.send_if_modified(|t| {
                let changed = *t != best;
                *t = best;
                changed
            });
            if deliver {
                self.ctx.sink.frame(id, payload.to_vec()).await;
            }
        }
    }

    async fn run(mut self) {
        let w = self.d.resolve();
        self.caps = self.d.caps_for(&w);
        if !self.d.cfg.peers.is_empty() {
            self.uni = Arc::new(self.d.uni_sockets());
        }
        for text in self.d.cfg.peers.clone() {
            let Ok(spec) = PeerSpec::parse(&text, self.d.cfg.port) else {
                continue; // checked in from_config
            };
            let (target, wrx) = watch::channel(spec.literal);
            let via = Via::Uni(self.uni.clone(), self.shared.clone());
            let tx = spawn_sender(via, self.ctx.node_id, self.session, wrx);
            let id = self
                .ctx
                .sink
                .up(&format!("peer-{}", text.trim()), self.caps.clone(), tx)
                .await;
            self.fixed.push(Fixed {
                text: text.trim().to_string(),
                spec,
                id,
                target,
                looked_up: None,
                error: None,
                heard: None,
            });
        }
        let mut beacon = tokio::time::interval(Duration::from_secs(self.d.cfg.beacon_s.max(1)));
        let mut rescan = tokio::time::interval(Duration::from_secs(self.d.cfg.rescan_s.max(1)));
        rescan.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        self.rescan().await;
        rescan.tick().await;
        let mut buf4 = vec![0u8; 65_536];
        let mut buf6 = vec![0u8; 65_536];
        let mut ubuf4 = vec![0u8; 65_536];
        let mut ubuf6 = vec![0u8; 65_536];
        let (u4, u6) = (self.uni.v4.clone(), self.uni.v6.clone());
        loop {
            let (s4, s6) = self
                .shared
                .read()
                .map(|g| (g.v4.clone(), g.v6.clone()))
                .unwrap_or_default();
            tokio::select! {
                () = self.ctx.cancel.cancelled() => break,
                _ = rescan.tick() => self.rescan().await,
                _ = beacon.tick() => self.beacon().await,
                got = recv(s4, &mut buf4) => {
                    if let Ok((n, from)) = got {
                        self.packet(&buf4[..n], from, true).await;
                    }
                }
                got = recv(s6, &mut buf6) => {
                    if let Ok((n, from)) = got {
                        self.packet(&buf6[..n], from, true).await;
                    }
                }
                got = recv(u4.clone(), &mut ubuf4) => {
                    if let Ok((n, from)) = got {
                        self.packet(&ubuf4[..n], from, false).await;
                    }
                }
                got = recv(u6.clone(), &mut ubuf6) => {
                    if let Ok((n, from)) = got {
                        self.packet(&ubuf6[..n], from, false).await;
                    }
                }
            }
        }
        self.drop_discovered("the driver stopped").await;
        for f in &self.fixed {
            self.ctx.sink.down(&f.id).await;
        }
    }
}

impl Driver for LanDriver {
    fn start(self: Box<Self>, ctx: DriverContext) -> Result<(), HostError> {
        tokio::spawn(self.run_on(ctx));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 16] = [1; 16];

    #[test]
    fn header_round_trip() {
        let p = encode(true, &A, &[9, 8, 7, 6], b"hi");
        let (h, body) = decode(&p).unwrap();
        assert!(h.is_data());
        assert_eq!(h.node, A);
        assert_eq!(h.session, [9, 8, 7, 6]);
        assert_eq!(body, b"hi");
        let b = encode(false, &A, &[0; 4], &[]);
        assert!(!decode(&b).unwrap().0.is_data());
    }

    #[test]
    fn rejects_foreign_and_v1() {
        assert!(decode(b"AM").is_none());
        let mut v1 = b"AM\x02".to_vec();
        v1.extend_from_slice(&[0; 30]);
        assert!(decode(&v1).is_none());
        let mut junk = encode(true, &A, &[0; 4], b"x");
        junk[0] = b'X';
        assert!(decode(&junk).is_none());
    }

    #[test]
    fn one_peer_over_two_families_prefers_ipv6() {
        let mut t = PeerTable::new(Duration::from_secs(15));
        let now = Instant::now();
        let v4: SocketAddr = "169.254.3.7:4717".parse().unwrap();
        let v6: SocketAddr = "[fe80::1%4]:4717".parse().unwrap();
        assert_eq!(t.heard(A, [1; 4], v4, now), Heard::New);
        assert_eq!(t.best(&A, now), Some(v4));
        assert_eq!(t.heard(A, [1; 4], v6, now), Heard::Known);
        assert_eq!(t.best(&A, now), Some(v6));
        assert_eq!(t.nodes().count(), 1);
    }

    #[test]
    fn falls_back_to_ipv4_then_expires() {
        let mut t = PeerTable::new(Duration::from_secs(15));
        let t0 = Instant::now();
        let v4: SocketAddr = "10.0.0.2:4717".parse().unwrap();
        let v6: SocketAddr = "[fe80::1%4]:4717".parse().unwrap();
        t.heard(A, [1; 4], v6, t0);
        t.heard(A, [1; 4], v4, t0 + Duration::from_secs(10));
        let t1 = t0 + Duration::from_secs(20);
        assert_eq!(t.best(&A, t1), Some(v4));
        assert!(t.expire(t1).is_empty());
        let t2 = t0 + Duration::from_secs(30);
        assert_eq!(t.expire(t2), vec![A]);
        assert_eq!(t.best(&A, t2), None);
    }

    #[test]
    fn sends_over_ipv4_when_only_that_is_answered() {
        let mut t = PeerTable::new(Duration::from_secs(15));
        let t0 = Instant::now();
        let v4: SocketAddr = "10.0.0.2:4717".parse().unwrap();
        let v6: SocketAddr = "[fe80::1%4]:4717".parse().unwrap();
        t.heard(A, [1; 4], v4, t0);
        assert!(t.to_ask(t0).is_empty(), "nothing to choose");
        t.heard(A, [1; 4], v6, t0);
        assert_eq!(t.to_ask(t0), vec![v6, v4]);
        // An older node answers without saying so: IPv6, as ever.
        assert_eq!(t.best(&A, t0), Some(v6));
        t.answered(&A, v4, t0);
        assert_eq!(t.best(&A, t0), Some(v4));
        t.answered(&A, v6, t0);
        assert_eq!(t.best(&A, t0), Some(v6));
        // IPv6 stops being answered while its multicast beacons still come in.
        let t1 = t0 + Duration::from_secs(20);
        t.heard(A, [1; 4], v6, t1);
        t.heard(A, [1; 4], v4, t1);
        t.answered(&A, v4, t1);
        assert_eq!(t.best(&A, t1), Some(v4));
        // The IPv4 address went quiet: IPv6 is all there is.
        let t2 = t1 + Duration::from_secs(10);
        t.heard(A, [1; 4], v6, t2);
        assert_eq!(t.best(&A, t2 + Duration::from_secs(6)), Some(v6));
    }

    #[test]
    fn stays_with_one_of_two_networks_until_it_goes_quiet() {
        let mut t = PeerTable::new(Duration::from_secs(15));
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        let wired: SocketAddr = "[fe80::1%4]:4717".parse().unwrap();
        let wifi: SocketAddr = "[fe80::2%5]:4717".parse().unwrap();
        for s in [0, 5, 10] {
            t.heard(A, [1; 4], wired, at(s));
            t.heard(A, [1; 4], wifi, at(s));
            assert_eq!(t.best(&A, at(s)), Some(wired));
        }
        // The cable is pulled.
        t.heard(A, [1; 4], wifi, at(15));
        t.heard(A, [1; 4], wifi, at(20));
        assert_eq!(t.best(&A, at(20)), Some(wifi));
        assert!(t.expire(at(30)).is_empty());
    }

    #[test]
    fn discovers_on_every_interface_with_an_address() {
        let i = |name: &str, kind, index, addrs: &[&str]| NetInterface {
            name: name.into(),
            kind,
            addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
            loopback: name == "lo",
            index: Some(index),
            up: true,
        };
        let s = segments(&[
            i("lo", InterfaceKind::Other, 1, &["127.0.0.1", "::1"]),
            i("wg0", InterfaceKind::Other, 2, &["10.9.0.2"]),
            i("eth0", InterfaceKind::Ethernet, 3, &["fe80::3"]),
            i("eth1", InterfaceKind::Ethernet, 4, &[]),
            i("wlan0", InterfaceKind::Wifi, 5, &["192.168.1.7", "fe80::5"]),
            i("ppp0", InterfaceKind::Other, 6, &["2001:db8::6"]),
        ]);
        let s: Vec<_> = s.iter().map(|s| (s.name.as_str(), s.v4, s.v6)).collect();
        let v4 = |a: &str| Some(a.parse().unwrap());
        assert_eq!(
            s,
            [
                ("eth0", None, Some(3)),
                ("wlan0", v4("192.168.1.7"), Some(5)),
                ("wg0", v4("10.9.0.2"), None),
                ("ppp0", None, Some(6)),
            ]
        );
    }

    #[test]
    fn one_interface_that_cannot_multicast_does_not_stop_the_others() {
        let no = || std::io::Error::other("no multicast here");
        let join = |i: &u32| if *i == 2 { Err(no()) } else { Ok(()) };
        assert_eq!(join_each(&[1, 2, 3], join).unwrap(), [1, 3]);
        assert!(join_each(&[2], join).is_err());
    }

    #[test]
    fn restart_is_detected() {
        let mut t = PeerTable::new(Duration::from_secs(15));
        let now = Instant::now();
        let a: SocketAddr = "[fe80::1%4]:4717".parse().unwrap();
        t.heard(A, [1; 4], a, now);
        assert_eq!(t.heard(A, [2; 4], a, now), Heard::Restarted);
        assert_eq!(t.heard(A, [2; 4], a, now), Heard::Known);
    }

    #[test]
    fn peer_addresses() {
        let p = |s| PeerSpec::parse(s, 4717);
        let a = p("192.168.178.16").unwrap();
        assert_eq!(a.literal, Some("192.168.178.16:4717".parse().unwrap()));
        assert_eq!(p(" 10.0.0.2:5000 ").unwrap().port, 5000);
        assert_eq!(
            p("fd00::1").unwrap().literal,
            Some("[fd00::1]:4717".parse().unwrap())
        );
        assert_eq!(
            p("[fd00::1]").unwrap().literal,
            Some("[fd00::1]:4717".parse().unwrap())
        );
        assert_eq!(p("[fd00::1]:9").unwrap().port, 9);
        let n = p("home-node.local").unwrap();
        assert_eq!(
            (n.host.as_str(), n.port, n.literal),
            ("home-node.local", 4717, None)
        );
        assert_eq!(p("pi:4800").unwrap().port, 4800);
        for bad in [
            "",
            "pi:",
            "pi:x",
            "pi:0",
            "1.2.3.4:0",
            "a b",
            "fd00::1:99999",
            "[fd00::1",
        ] {
            assert!(p(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn config_rejects_bad_peers() {
        let t: toml::Table = toml::from_str("peers = ['10.0.0.2', 'pi:4800']").unwrap();
        assert!(LanDriver::from_config(&t, None).is_ok());
        let t: toml::Table = toml::from_str("peers = ['pi:x']").unwrap();
        assert!(LanDriver::from_config(&t, None).is_err());
    }

    #[test]
    fn config_needs_a_family() {
        let t: toml::Table = toml::from_str("ipv4 = false\nipv6 = false").unwrap();
        assert!(LanDriver::from_config(&t, None).is_err());
        let t: toml::Table = toml::from_str("ipv4 = false").unwrap();
        assert!(LanDriver::from_config(&t, None).is_ok());
    }
}
