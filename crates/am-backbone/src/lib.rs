//! # am-backbone
//!
//! Gateway-to-gateway transport for the backbone (see `docs/design/backbone-transport.md`
//! in aegis-docs): QUIC connections dialed by the gateway's node key, over IPv6 first,
//! then IPv4, then relays, built on [iroh](https://docs.rs/iroh).
//!
//! - **Frames.** Each frame travels on its own unidirectional stream: a bundle, a
//!   catalog sync message, a dial-back request or a rendezvous request ([`Frame`]).
//! - **Reachability** ([`Backbone::check_reach`]): a peer dials each candidate address
//!   back from a fresh socket and key, so that only addresses another site can reach
//!   pass. The result is the record's [`Reach`] byte.
//! - **IPv6 rendezvous** ([`Backbone::rendezvous`]): both gateways dial each other's
//!   catalog addresses for a while, so each one's own packets open its firewall for the
//!   other's. No relay or third party carries anything; the request that starts it
//!   travels as a [`Frame::Rendezvous`] through any chain of gateways.
//! - **Relays, hole punching and port mapping** are iroh's: relays are configured
//!   ([`Config::relays`]); hole punching runs whenever two gateways share a relay or a
//!   connection; port mapping (UPnP, NAT-PMP, PCP) is on unless disabled.
//!
//! The crate does no routing and holds no catalog: the host decides whom to send to,
//! looks up their endpoints, and forwards rendezvous requests.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use am_catalog::{Endpoint, Reach};
use ed25519_dalek::{Signer as _, SigningKey, Verifier as _, VerifyingKey};
use iroh::endpoint::{presets, Connection, PortmapperConfig};
use iroh::{EndpointAddr, PublicKey, RelayMode, RelayUrl, SecretKey, TransportAddr, Watcher as _};
use tokio::sync::{mpsc, oneshot};

/// ALPN of gateway-to-gateway connections.
pub const ALPN: &[u8] = b"aegis/backbone/1";
/// ALPN of dial-back probes (see [`Backbone::check_reach`]).
pub const ALPN_DIALBACK: &[u8] = b"aegis/dialback/1";
/// Default UDP port.
pub const DEFAULT_PORT: u16 = 7400;
/// Largest frame accepted (a bundle plus framing, or a sync message).
pub const MAX_FRAME: usize = 256 * 1024;
/// How long one connection attempt may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a dial-back may take to arrive.
pub const DIALBACK_TIMEOUT: Duration = Duration::from_secs(6);
/// Interval between dials during a rendezvous.
pub const RENDEZVOUS_INTERVAL: Duration = Duration::from_secs(5);

/// A gateway's node key (Ed25519 public key).
pub type Key = [u8; 32];

/// Transport settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// The gateway's Ed25519 node key (secret half); the same key signs its record.
    pub secret: [u8; 32],
    /// UDP port on every address (0: any free port).
    pub port: u16,
    /// Relay URLs (`https://...`) from the deployment configuration. Empty: no relays.
    pub relays: Vec<String>,
    /// Ask the router for a UDP mapping (UPnP, NAT-PMP, PCP).
    pub port_mapping: bool,
    /// Bind only to loopback (tests).
    pub loopback_only: bool,
    /// Accept relays with any TLS certificate. Tests only.
    #[cfg(feature = "test-utils")]
    pub insecure_relay_tls: bool,
}

impl Config {
    /// Settings for a gateway with this key: default port, no relays, port mapping on.
    #[must_use]
    pub fn new(secret: [u8; 32]) -> Self {
        Self {
            secret,
            port: DEFAULT_PORT,
            relays: Vec::new(),
            port_mapping: true,
            loopback_only: false,
            #[cfg(feature = "test-utils")]
            insecure_relay_tls: false,
        }
    }
}

/// Transport errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The endpoint could not be set up.
    Bind(String),
    /// A relay URL does not parse.
    BadRelay(String),
    /// No connection could be made.
    Connect(String),
    /// A stream failed.
    Stream(String),
    /// A frame does not decode.
    Malformed,
    /// Timed out.
    Timeout,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}

/// A request that `to` dial `from` until `until` (unix seconds), signed by `from`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RendezvousRequest {
    /// The gateway asking to be dialed.
    pub from: Key,
    /// The gateway that should dial.
    pub to: Key,
    /// Unix seconds after which the request is void.
    pub until: u64,
    /// Ed25519 signature by `from`.
    pub sig: [u8; 64],
}

const RV_LABEL: &[u8] = b"aegis-rendezvous-v1";

impl RendezvousRequest {
    fn signed_bytes(from: &Key, to: &Key, until: u64) -> Vec<u8> {
        let mut v = Vec::from(RV_LABEL);
        v.extend_from_slice(from);
        v.extend_from_slice(to);
        v.extend_from_slice(&until.to_be_bytes());
        v
    }

    /// Make and sign a request with the gateway's secret key.
    #[must_use]
    pub fn new(secret: &[u8; 32], to: Key, until: u64) -> Self {
        let sk = SigningKey::from_bytes(secret);
        let from = sk.verifying_key().to_bytes();
        let sig = sk.sign(&Self::signed_bytes(&from, &to, until)).to_bytes();
        Self {
            from,
            to,
            until,
            sig,
        }
    }

    /// The signature verifies under `from`.
    #[must_use]
    pub fn verify(&self) -> bool {
        VerifyingKey::from_bytes(&self.from).is_ok_and(|k| {
            k.verify(
                &Self::signed_bytes(&self.from, &self.to, self.until),
                &ed25519_dalek::Signature::from_bytes(&self.sig),
            )
            .is_ok()
        })
    }
}

/// What travels between gateways.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// An encoded bundle (bundle-in-bundle).
    Bundle(Vec<u8>),
    /// A catalog sync message (`am_catalog::sync`).
    Sync(Vec<u8>),
    /// "Dial me back at `addr` and send `nonce`" (see [`Backbone::check_reach`]).
    DialBack {
        /// Echoed on the dial-back.
        nonce: [u8; 16],
        /// The address to dial.
        addr: SocketAddr,
    },
    /// A rendezvous request on its way to `to`.
    Rendezvous(RendezvousRequest),
}

impl Frame {
    /// Wire form: a kind byte, then the body.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        match self {
            Self::Bundle(b) => {
                v.push(1);
                v.extend_from_slice(b);
            }
            Self::Sync(b) => {
                v.push(2);
                v.extend_from_slice(b);
            }
            Self::DialBack { nonce, addr } => {
                v.push(3);
                v.extend_from_slice(nonce);
                v.extend_from_slice(addr.to_string().as_bytes());
            }
            Self::Rendezvous(r) => {
                v.push(4);
                v.extend_from_slice(&r.from);
                v.extend_from_slice(&r.to);
                v.extend_from_slice(&r.until.to_be_bytes());
                v.extend_from_slice(&r.sig);
            }
        }
        v
    }

    /// Decode a frame.
    ///
    /// # Errors
    /// [`Error::Malformed`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let (&k, rest) = b.split_first().ok_or(Error::Malformed)?;
        match k {
            1 => Ok(Self::Bundle(rest.to_vec())),
            2 => Ok(Self::Sync(rest.to_vec())),
            3 => {
                if rest.len() < 16 {
                    return Err(Error::Malformed);
                }
                let (n, a) = rest.split_at(16);
                let addr = core::str::from_utf8(a)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or(Error::Malformed)?;
                Ok(Self::DialBack {
                    nonce: n.try_into().map_err(|_| Error::Malformed)?,
                    addr,
                })
            }
            4 => {
                if rest.len() != 32 + 32 + 8 + 64 {
                    return Err(Error::Malformed);
                }
                let arr = |r: core::ops::Range<usize>| rest[r].to_vec();
                Ok(Self::Rendezvous(RendezvousRequest {
                    from: arr(0..32).try_into().map_err(|_| Error::Malformed)?,
                    to: arr(32..64).try_into().map_err(|_| Error::Malformed)?,
                    until: u64::from_be_bytes(
                        arr(64..72).try_into().map_err(|_| Error::Malformed)?,
                    ),
                    sig: arr(72..136).try_into().map_err(|_| Error::Malformed)?,
                }))
            }
            _ => Err(Error::Malformed),
        }
    }
}

/// A frame from another gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inbound {
    /// The sending gateway's key (authenticated by the connection).
    pub from: Key,
    /// What it sent. Dial-back requests are handled here and never delivered.
    pub frame: Frame,
}

/// Why connections ended, by key, until asked.
type Lost = Arc<Mutex<HashMap<Key, String>>>;

/// Reasons kept at most; anyone may connect, and not every reason is asked for.
const LOST_MAX: usize = 256;

type Waiters = Arc<Mutex<HashMap<[u8; 16], oneshot::Sender<()>>>>;

/// One gateway's backbone transport.
#[derive(Debug)]
pub struct Backbone {
    ep: iroh::Endpoint,
    secret: [u8; 32],
    conns: Arc<Mutex<HashMap<Key, Connection>>>,
    lost: Lost,
    waiters: Waiters,
    inbox: tokio::sync::Mutex<mpsc::Receiver<Inbound>>,
    tx: Arc<mpsc::Sender<Inbound>>,
    loopback_only: bool,
    task: tokio::task::JoinHandle<()>,
}

fn relay_mode(relays: &[String]) -> Result<RelayMode, Error> {
    if relays.is_empty() {
        return Ok(RelayMode::Disabled);
    }
    let urls = relays
        .iter()
        .map(|u| {
            u.parse::<RelayUrl>()
                .map_err(|_| Error::BadRelay(u.clone()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(RelayMode::custom(urls))
}

/// The iroh address of a gateway from its catalog endpoints.
fn endpoint_addr(key: &Key, endpoints: &[Endpoint]) -> Result<EndpointAddr, Error> {
    let id = PublicKey::from_bytes(key).map_err(|e| Error::Connect(e.to_string()))?;
    let mut addr = EndpointAddr::new(id);
    for e in endpoints {
        match e {
            Endpoint::Direct(a) => {
                addr.addrs.insert(TransportAddr::Ip(*a));
            }
            Endpoint::Relay(u) => {
                if let Ok(u) = u.parse::<RelayUrl>() {
                    addr.addrs.insert(TransportAddr::Relay(u));
                }
            }
        }
    }
    Ok(addr)
}

impl Backbone {
    /// Bind and start accepting, on IPv6 and IPv4, or on IPv4 alone if the host has no
    /// IPv6.
    ///
    /// # Errors
    /// [`Error::Bind`] or [`Error::BadRelay`].
    pub async fn start(cfg: Config) -> Result<Self, Error> {
        let mut b = iroh::Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(&cfg.secret))
            .alpns(vec![ALPN.to_vec(), ALPN_DIALBACK.to_vec()])
            .relay_mode(relay_mode(&cfg.relays)?)
            .clear_address_lookup()
            .portmapper_config(if cfg.port_mapping {
                PortmapperConfig::default()
            } else {
                PortmapperConfig::Disabled
            });
        #[cfg(feature = "test-utils")]
        if cfg.insecure_relay_tls {
            b = b.ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify());
        }
        let (v6, v4): (SocketAddr, SocketAddr) = if cfg.loopback_only {
            (
                (std::net::Ipv6Addr::LOCALHOST, cfg.port).into(),
                (std::net::Ipv4Addr::LOCALHOST, cfg.port).into(),
            )
        } else {
            (
                (std::net::Ipv6Addr::UNSPECIFIED, cfg.port).into(),
                (std::net::Ipv4Addr::UNSPECIFIED, cfg.port).into(),
            )
        };
        b = b.clear_ip_transports();
        // A host or container can run with IPv6 off. Use IPv4 alone there; on any other
        // host a port that cannot be bound is still an error.
        if std::net::UdpSocket::bind((v6.ip(), 0)).is_ok() {
            b = b.bind_addr(v6).map_err(|e| Error::Bind(e.to_string()))?;
        }
        b = b.bind_addr(v4).map_err(|e| Error::Bind(e.to_string()))?;
        let ep = b.bind().await.map_err(|e| Error::Bind(e.to_string()))?;
        let (tx, rx) = mpsc::channel(256);
        let tx = Arc::new(tx);
        let conns: Arc<Mutex<HashMap<Key, Connection>>> = Arc::default();
        let lost: Lost = Arc::default();
        let waiters: Waiters = Arc::default();
        let task = tokio::spawn(accept_loop(
            ep.clone(),
            tx.clone(),
            conns.clone(),
            lost.clone(),
            waiters.clone(),
        ));
        Ok(Self {
            ep,
            secret: cfg.secret,
            conns,
            lost,
            waiters,
            inbox: tokio::sync::Mutex::new(rx),
            tx,
            loopback_only: cfg.loopback_only,
            task,
        })
    }

    /// This gateway's key.
    #[must_use]
    pub fn key(&self) -> Key {
        *self.ep.id().as_bytes()
    }

    /// The sockets bound.
    #[must_use]
    pub fn bound(&self) -> Vec<SocketAddr> {
        self.ep.bound_sockets()
    }

    /// Candidate endpoints to check and publish: every address iroh knows for itself
    /// (interfaces, port mappings, addresses relays report), IPv6 first, then relays it
    /// is connected to. Addresses no other site could reach are left out, except with
    /// `loopback_only`.
    #[must_use]
    pub fn candidates(&self) -> Vec<Endpoint> {
        let mut v: Vec<Endpoint> = Vec::new();
        for a in self.ep.addr().addrs {
            match a {
                TransportAddr::Ip(ip) => {
                    let ok =
                        self.loopback_only || Endpoint::parse(ip.to_string().as_bytes()).is_ok();
                    if ok && !v.contains(&Endpoint::Direct(ip)) {
                        v.push(Endpoint::Direct(ip));
                    }
                }
                TransportAddr::Relay(u) => {
                    let s = u.to_string();
                    let s = s.trim_end_matches('/').to_owned();
                    v.push(Endpoint::Relay(s));
                }
                _ => {}
            }
        }
        v.sort_by_key(Endpoint::preference);
        v
    }

    /// A relay connection is up.
    #[must_use]
    pub fn relay_connected(&self) -> bool {
        self.ep
            .home_relay_status()
            .get()
            .iter()
            .any(iroh::endpoint::RelayStatus::is_connected)
    }

    /// The next frame from another gateway.
    pub async fn recv(&self) -> Option<Inbound> {
        self.inbox.lock().await.recv().await
    }

    async fn connection(&self, key: &Key, endpoints: &[Endpoint]) -> Result<Connection, Error> {
        if let Some(c) = self.cached(key) {
            return Ok(c);
        }
        let addr = endpoint_addr(key, endpoints)?;
        let c = tokio::time::timeout(CONNECT_TIMEOUT, self.ep.connect(addr, ALPN))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|e| Error::Connect(e.to_string()))?;
        self.conns.lock().expect("lock").insert(*key, c.clone());
        tokio::spawn(read_frames(
            c.clone(),
            self.tx.clone(),
            self.conns.clone(),
            self.lost.clone(),
        ));
        Ok(c)
    }

    fn cached(&self, key: &Key) -> Option<Connection> {
        let mut m = self.conns.lock().expect("lock");
        match m.get(key) {
            Some(c) if c.close_reason().is_none() => Some(c.clone()),
            Some(c) => {
                note_lost(&self.lost, *key, c);
                m.remove(key);
                None
            }
            None => None,
        }
    }

    /// Why the last connection to `key` ended, if it ended since this was last asked.
    #[must_use]
    pub fn lost_because(&self, key: &Key) -> Option<String> {
        self.lost.lock().expect("lock").remove(key)
    }

    /// Whether a live connection to `key` exists.
    #[must_use]
    pub fn connected(&self, key: &Key) -> bool {
        self.cached(key).is_some()
    }

    /// The IP address that `key` is connected from, if it is connected without a relay.
    #[must_use]
    pub fn remote_ip(&self, key: &Key) -> Option<std::net::IpAddr> {
        let c = self.cached(key)?;
        let paths = c.paths();
        let mut ips = paths.iter().filter_map(|p| match p.remote_addr() {
            TransportAddr::Ip(a) => Some((p.is_selected(), a.ip())),
            _ => None,
        });
        let first = ips.next()?;
        Some(ips.find(|(used, _)| *used && !first.0).unwrap_or(first).1)
    }

    /// Send a frame to the gateway `key`, connecting through `endpoints` if there is no
    /// connection yet.
    ///
    /// # Errors
    /// [`Error`].
    pub async fn send(
        &self,
        key: &Key,
        endpoints: &[Endpoint],
        frame: &Frame,
    ) -> Result<(), Error> {
        let c = self.connection(key, endpoints).await?;
        send_on(&c, frame).await
    }

    /// Ask `peer` to dial back each of `candidates` from a fresh socket and key; return
    /// those that answered within [`DIALBACK_TIMEOUT`].
    ///
    /// # Errors
    /// [`Error`] when `peer` cannot be reached at all.
    pub async fn check_reach(
        &self,
        peer: &Key,
        peer_endpoints: &[Endpoint],
        candidates: &[SocketAddr],
    ) -> Result<Vec<SocketAddr>, Error> {
        let mut waits = Vec::new();
        for &addr in candidates {
            let nonce: [u8; 16] = rand_bytes();
            let (tx, rx) = oneshot::channel();
            self.waiters.lock().expect("lock").insert(nonce, tx);
            self.send(peer, peer_endpoints, &Frame::DialBack { nonce, addr })
                .await?;
            waits.push((addr, nonce, rx));
        }
        let mut ok = Vec::new();
        for (addr, nonce, rx) in waits {
            if matches!(tokio::time::timeout(DIALBACK_TIMEOUT, rx).await, Ok(Ok(()))) {
                ok.push(addr);
            }
            self.waiters.lock().expect("lock").remove(&nonce);
        }
        Ok(ok)
    }

    /// Dial `key` at `endpoints` every [`RENDEZVOUS_INTERVAL`] for up to `for_`, until a
    /// connection is up. Run on both sides of a rendezvous: each side's attempts open
    /// its own firewall for the other's.
    ///
    /// # Errors
    /// [`Error::Timeout`] if no attempt succeeded.
    pub async fn rendezvous(
        &self,
        key: &Key,
        endpoints: &[Endpoint],
        for_: Duration,
    ) -> Result<(), Error> {
        let end = tokio::time::Instant::now() + for_;
        loop {
            if self.connected(key) {
                return Ok(());
            }
            let attempt = tokio::time::Instant::now();
            if self.connection(key, endpoints).await.is_ok() {
                return Ok(());
            }
            let next = attempt + RENDEZVOUS_INTERVAL;
            if next >= end {
                return Err(Error::Timeout);
            }
            tokio::time::sleep_until(next).await;
        }
    }

    /// A signed rendezvous request asking `to` to dial this gateway for `secs`.
    #[must_use]
    pub fn rendezvous_request(&self, to: Key, now_unix: u64, secs: u64) -> RendezvousRequest {
        RendezvousRequest::new(&self.secret, to, now_unix + secs)
    }

    /// Close every connection and the endpoint.
    pub async fn close(&self) {
        self.task.abort();
        self.ep.close().await;
    }
}

/// The TXT records at `name`, each with its strings joined, from the system's DNS
/// resolvers.
///
/// # Errors
/// What the lookup gave instead, as text.
pub async fn lookup_txt(name: &str, timeout: Duration) -> Result<Vec<Vec<u8>>, String> {
    let resolver = iroh::dns::DnsResolver::new();
    let records = resolver
        .lookup_txt(name, timeout)
        .await
        .map_err(|e| e.to_string())?;
    Ok(records
        .map(|r| r.iter().flat_map(|s| s.iter().copied()).collect())
        .collect())
}

/// The [`Reach`] byte from a dial-back check: `candidates` that were tried, `answered`
/// those that came back, `mapped` addresses obtained by port mapping, `relay` whether a
/// relay connection is up.
#[must_use]
pub fn reach(
    candidates: &[SocketAddr],
    answered: &[SocketAddr],
    mapped: &[SocketAddr],
    relay: bool,
) -> Reach {
    let mut r = Reach::UNKNOWN;
    let ok = |f: fn(&SocketAddr) -> bool| answered.iter().any(f);
    let tried = |f: fn(&SocketAddr) -> bool| candidates.iter().any(f);
    if ok(SocketAddr::is_ipv6) {
        r = r.with(Reach::V6_OPEN);
    } else if tried(SocketAddr::is_ipv6) {
        r = r.with(Reach::V6_FIREWALLED);
    }
    let v4_ok: Vec<&SocketAddr> = answered.iter().filter(|a| a.is_ipv4()).collect();
    if v4_ok.iter().any(|a| mapped.contains(a)) {
        r = r.with(Reach::V4_MAPPED);
    } else if !v4_ok.is_empty() {
        r = r.with(Reach::V4_OPEN);
    } else if tried(SocketAddr::is_ipv4) {
        r = r.with(Reach::V4_NAT);
    }
    if relay {
        r = r.with(Reach::RELAY);
    }
    r
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("random");
    b
}

async fn send_on(c: &Connection, frame: &Frame) -> Result<(), Error> {
    let mut s = c
        .open_uni()
        .await
        .map_err(|e| Error::Stream(e.to_string()))?;
    s.write_all(&frame.encode())
        .await
        .map_err(|e| Error::Stream(e.to_string()))?;
    s.finish().map_err(|e| Error::Stream(e.to_string()))?;
    Ok(())
}

async fn accept_loop(
    ep: iroh::Endpoint,
    tx: Arc<mpsc::Sender<Inbound>>,
    conns: Arc<Mutex<HashMap<Key, Connection>>>,
    lost: Lost,
    waiters: Waiters,
) {
    while let Some(incoming) = ep.accept().await {
        let (tx, conns, lost, waiters) = (tx.clone(), conns.clone(), lost.clone(), waiters.clone());
        tokio::spawn(async move {
            let Ok(c) = incoming.await else {
                return;
            };
            if c.alpn() == ALPN_DIALBACK {
                // Accept a probe from anyone: its only content is a nonce we made.
                if let Ok(mut r) = c.accept_uni().await {
                    if let Ok(n) = r.read_to_end(16).await {
                        if let Ok(n) = <[u8; 16]>::try_from(n.as_slice()) {
                            if let Some(w) = waiters.lock().expect("lock").remove(&n) {
                                let _ = w.send(());
                            }
                        }
                    }
                }
                c.close(0u32.into(), b"ok");
                return;
            }
            if c.alpn() != ALPN {
                return;
            }
            let key = *c.remote_id().as_bytes();
            conns.lock().expect("lock").insert(key, c.clone());
            read_frames(c, tx, conns, lost).await;
        });
    }
}

/// Note why `c` ended, for [`Backbone::lost_because`].
fn note_lost(lost: &Lost, key: Key, c: &Connection) {
    if let Some(why) = c.close_reason() {
        let mut m = lost.lock().expect("lock");
        if m.len() >= LOST_MAX {
            m.clear();
        }
        m.insert(key, why.to_string());
    }
}

/// Deliver frames arriving on `c` until it closes, then forget it.
async fn read_frames(
    c: Connection,
    tx: Arc<mpsc::Sender<Inbound>>,
    conns: Arc<Mutex<HashMap<Key, Connection>>>,
    lost: Lost,
) {
    let key = *c.remote_id().as_bytes();
    while let Ok(mut r) = c.accept_uni().await {
        let Ok(b) = r.read_to_end(MAX_FRAME).await else {
            continue;
        };
        let Ok(frame) = Frame::decode(&b) else {
            continue;
        };
        match frame {
            Frame::DialBack { nonce, addr } => {
                tokio::spawn(dial_back(key, nonce, addr));
            }
            frame => {
                if tx.send(Inbound { from: key, frame }).await.is_err() {
                    break;
                }
            }
        }
    }
    let mut m = conns.lock().expect("lock");
    if m.get(&key).is_some_and(|x| x.stable_id() == c.stable_id()) {
        note_lost(&lost, key, &c);
        m.remove(&key);
    }
}

/// Dial `key` at `addr` only, from a fresh endpoint with a random key and no relays,
/// so that no existing path or pinhole helps, and send `nonce`.
async fn dial_back(key: Key, nonce: [u8; 16], addr: SocketAddr) {
    let any: SocketAddr = if addr.is_ipv6() {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    };
    let Ok(b) = iroh::Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::from_bytes(&rand_bytes()))
        .relay_mode(RelayMode::Disabled)
        .clear_address_lookup()
        .portmapper_config(PortmapperConfig::Disabled)
        .clear_ip_transports()
        .bind_addr(any)
    else {
        return;
    };
    let Ok(probe) = b.bind().await else {
        return;
    };
    let Ok(id) = PublicKey::from_bytes(&key) else {
        return;
    };
    let target = EndpointAddr::new(id).with_ip_addr(addr);
    let attempt = async {
        let c = probe.connect(target, ALPN_DIALBACK).await.ok()?;
        let mut s = c.open_uni().await.ok()?;
        s.write_all(&nonce).await.ok()?;
        s.finish().ok()?;
        c.closed().await;
        Some(())
    };
    let _ = tokio::time::timeout(DIALBACK_TIMEOUT, attempt).await;
    probe.close().await;
}
