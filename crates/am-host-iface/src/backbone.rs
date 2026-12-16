//! The `backbone` driver: internet links between gateways, over QUIC through NAT
//! ([`am_backbone`]). Each configured peer gateway that is connected is one link.
//!
//! ```toml
//! [[drivers]]
//! name = "backbone"
//! kind = "backbone"
//! [drivers.config]
//! port = 7400                                  # UDP, on IPv6 and IPv4
//! relays = ["https://relay.example.org"]       # optional; none: no relays
//! port_mapping = true                          # UPnP, NAT-PMP, PCP
//! [[drivers.config.peers]]
//! key = "<64 hex digits: the peer gateway's node key>"
//! endpoints = ["[2001:db8::7]:7400", "203.0.113.5:7400", "relay:https://relay.example.org"]
//! ```
//!
//! The driver authenticates as the node key, so a peer's key is also its identity on
//! the link. Frames from gateways that are not configured are ignored.
//!
//! Connecting: a peer that is not connected is dialed by rendezvous (every 5 s for
//! 30 s, then again after a minute), and a signed rendezvous request is sent to every
//! connected peer, which passes it on to the target if it is connected to it. The
//! target then dials back at the same time, which opens both IPv6 firewalls with no
//! relay. Requests addressed to this node from a configured peer start a rendezvous to
//! it.
//!
//! Once a peer is connected, the driver checks which of its own addresses another site
//! can reach (a dial-back from that peer) and reports the result in its status, the
//! value a catalog record will carry. The catalog itself (publishing, sync, exits) is
//! not wired yet; peers come from configuration.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use am_backbone::{reach, Backbone, Config, Frame, Key, RendezvousRequest};
use am_catalog::{Endpoint, Reach};
use am_host::caps::{InterfaceKind, LinkCapabilities};
use am_host::driver::{
    parse_config, DriverContext, DriverState, DriverStatus, PeerState, PeerStatus,
};
use am_host::error::HostError;
use am_host::{Driver, LinkId};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

const fn default_port() -> u16 {
    am_backbone::DEFAULT_PORT
}

const fn yes() -> bool {
    true
}

/// One peer gateway.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// Its node key, 64 hex digits.
    pub key: String,
    /// Where to reach it, in the catalog's endpoint forms.
    #[serde(default)]
    pub endpoints: Vec<String>,
}

/// `[drivers.config]` of the `backbone` driver.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackboneConfig {
    /// UDP port on every address.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Relay URLs (`https://...`).
    #[serde(default)]
    pub relays: Vec<String>,
    /// Ask the router for a UDP mapping.
    #[serde(default = "yes")]
    pub port_mapping: bool,
    /// Bind to loopback only (tests).
    #[serde(default)]
    pub loopback_only: bool,
    /// Peer gateways.
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
}

struct Peer {
    key: Key,
    endpoints: Vec<Endpoint>,
}

fn parse_peer(p: &PeerConfig, loopback: bool) -> Result<Peer, HostError> {
    let key = am_host::util::unhex::<32>(&p.key)
        .ok_or_else(|| HostError::Config(format!("peer key '{}' is not 64 hex digits", p.key)))?;
    let mut endpoints = Vec::new();
    for e in &p.endpoints {
        let parsed = if loopback {
            // Tests on one machine use loopback addresses, which records refuse.
            e.parse::<SocketAddr>()
                .map(Endpoint::Direct)
                .or_else(|_| Endpoint::parse(e.as_bytes()))
        } else {
            Endpoint::parse(e.as_bytes())
        };
        endpoints.push(
            parsed.map_err(|_| HostError::Config(format!("peer endpoint '{e}' is not usable")))?,
        );
    }
    endpoints.sort_by_key(Endpoint::preference);
    Ok(Peer { key, endpoints })
}

/// The `backbone` driver.
#[derive(Debug)]
pub struct BackboneDriver {
    cfg: BackboneConfig,
}

impl BackboneDriver {
    /// Build from `[drivers.config]`.
    ///
    /// # Errors
    /// [`HostError::Config`] for a bad peer key or endpoint.
    pub fn from_config(t: &toml::Table) -> Result<Box<dyn Driver>, HostError> {
        let cfg: BackboneConfig = parse_config(t)?;
        for p in &cfg.peers {
            parse_peer(p, cfg.loopback_only)?;
        }
        Ok(Box::new(Self { cfg }))
    }
}

impl Driver for BackboneDriver {
    fn start(self: Box<Self>, ctx: DriverContext) -> Result<(), HostError> {
        tokio::spawn(run(self.cfg, ctx));
        Ok(())
    }
}

/// How long one rendezvous runs.
const RENDEZVOUS_FOR: Duration = Duration::from_secs(30);
/// Pause after a rendezvous fails.
const RETRY_AFTER: Duration = Duration::from_secs(60);
/// How long a rendezvous request is valid.
const REQUEST_SECS: u64 = 120;
/// How often the reachability check is repeated.
const RECHECK: Duration = Duration::from_secs(30 * 60);

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn short(k: &Key) -> String {
    am_host::util::hex(&k[..8])
}

/// The operator's line for a reach byte.
#[must_use]
pub fn describe(r: Reach) -> String {
    let mut parts = Vec::new();
    if r.has(Reach::V6_OPEN) {
        parts.push("reachable over IPv6");
    } else if r.has(Reach::V6_FIREWALLED) {
        parts.push("IPv6 behind a firewall (reachable by rendezvous)");
    }
    if r.has(Reach::V4_OPEN) {
        parts.push("reachable over IPv4");
    } else if r.has(Reach::V4_MAPPED) {
        parts.push("reachable over IPv4 by port mapping");
    } else if r.has(Reach::V4_NAT) {
        parts.push("IPv4 behind NAT");
    }
    if r.has(Reach::RELAY) {
        parts.push("relay connected");
    }
    if r.rank() == 3 {
        parts.push("not reachable: other gateways cannot send to this one");
    }
    parts.join("; ")
}

struct State {
    bb: Arc<Backbone>,
    peers: Vec<Peer>,
    links: HashMap<Key, LinkId>,
    trying: HashMap<Key, tokio::task::JoinHandle<()>>,
    retry_at: HashMap<Key, tokio::time::Instant>,
    seen_requests: HashSet<(Key, Key, u64)>,
    reach: Option<Reach>,
    checked_at: Option<tokio::time::Instant>,
    checking: Option<tokio::task::JoinHandle<()>>,
    reach_slot: Arc<std::sync::Mutex<Option<Reach>>>,
    last_report: Option<DriverStatus>,
}

#[allow(clippy::too_many_lines)]
async fn run(cfg: BackboneConfig, ctx: DriverContext) {
    let sink = ctx.sink.clone();
    let peers: Vec<Peer> = cfg
        .peers
        .iter()
        .filter_map(|p| parse_peer(p, cfg.loopback_only).ok())
        .collect();
    let mut bcfg = Config::new(ctx.node_secret.0);
    bcfg.port = cfg.port;
    bcfg.relays.clone_from(&cfg.relays);
    bcfg.port_mapping = cfg.port_mapping;
    bcfg.loopback_only = cfg.loopback_only;
    let bb = match Backbone::start(bcfg).await {
        Ok(b) => Arc::new(b),
        Err(e) => {
            sink.status(DriverState::Failed, e.to_string()).await;
            return;
        }
    };
    let mut st = State {
        bb,
        peers,
        links: HashMap::new(),
        trying: HashMap::new(),
        retry_at: HashMap::new(),
        seen_requests: HashSet::new(),
        reach: None,
        checked_at: None,
        checking: None,
        reach_slot: Arc::default(),
        last_report: None,
    };
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        tokio::select! {
            () = ctx.cancel.cancelled() => break,
            _ = tick.tick() => maintain(&mut st, &ctx).await,
            got = st.bb.recv() => {
                let Some(got) = got else { break };
                inbound(&mut st, &ctx, got).await;
            }
        }
    }
    for (_, id) in st.links.drain() {
        sink.down(&id).await;
    }
    for (_, t) in st.trying.drain() {
        t.abort();
    }
    sink.status(DriverState::Stopped, "").await;
    if let Ok(bb) = Arc::try_unwrap(st.bb) {
        bb.close().await;
    }
}

async fn link_up(st: &mut State, ctx: &DriverContext, key: Key) -> LinkId {
    if let Some(id) = st.links.get(&key) {
        return id.clone();
    }
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
    let id = ctx
        .sink
        .up(
            &short(&key),
            LinkCapabilities::ip_lan(InterfaceKind::Other),
            tx,
        )
        .await;
    let bb = st.bb.clone();
    let eps = st
        .peers
        .iter()
        .find(|p| p.key == key)
        .map(|p| p.endpoints.clone())
        .unwrap_or_default();
    tokio::spawn(async move {
        while let Some(f) = rx.recv().await {
            if let Err(e) = bb.send(&key, &eps, &Frame::Bundle(f)).await {
                tracing::debug!(peer = %short(&key), error = %e, "backbone send failed");
            }
        }
    });
    st.links.insert(key, id.clone());
    id
}

async fn inbound(st: &mut State, ctx: &DriverContext, got: am_backbone::Inbound) {
    let known = st.peers.iter().any(|p| p.key == got.from);
    match got.frame {
        Frame::Bundle(b) if known => {
            let id = link_up(st, ctx, got.from).await;
            ctx.sink.frame(&id, b).await;
        }
        Frame::Rendezvous(req) if known => {
            if !req.verify() || req.until < now_unix() {
                return;
            }
            if !st.seen_requests.insert((req.from, req.to, req.until)) {
                return;
            }
            let me = st.bb.key();
            if req.to == me {
                if st.peers.iter().any(|p| p.key == req.from) {
                    start_rendezvous(st, req.from, true);
                }
            } else if st.bb.connected(&req.to) {
                // Pass it on, once, to a gateway we are connected to.
                let to = req.to;
                let _ = st.bb.send(&to, &[], &Frame::Rendezvous(req)).await;
            }
        }
        _ => {}
    }
}

fn start_rendezvous(st: &mut State, key: Key, now: bool) {
    if st.trying.get(&key).is_some_and(|t| !t.is_finished()) {
        return;
    }
    if !now
        && st
            .retry_at
            .get(&key)
            .is_some_and(|t| *t > tokio::time::Instant::now())
    {
        return;
    }
    let Some(eps) = st
        .peers
        .iter()
        .find(|p| p.key == key)
        .map(|p| p.endpoints.clone())
    else {
        return;
    };
    let bb = st.bb.clone();
    st.retry_at.insert(
        key,
        tokio::time::Instant::now() + RENDEZVOUS_FOR + RETRY_AFTER,
    );
    st.trying.insert(
        key,
        tokio::spawn(async move {
            let _ = bb.rendezvous(&key, &eps, RENDEZVOUS_FOR).await;
        }),
    );
}

async fn maintain(st: &mut State, ctx: &DriverContext) {
    let keys: Vec<Key> = st.peers.iter().map(|p| p.key).collect();
    for key in &keys {
        let up = st.bb.connected(key);
        match (up, st.links.contains_key(key)) {
            (true, false) => {
                link_up(st, ctx, *key).await;
            }
            (false, true) => {
                if let Some(id) = st.links.remove(key) {
                    ctx.sink.down(&id).await;
                }
            }
            _ => {}
        }
        if !up {
            let was_trying = st.trying.get(key).is_some_and(|t| !t.is_finished());
            start_rendezvous(st, *key, false);
            if !was_trying && st.trying.get(key).is_some_and(|t| !t.is_finished()) {
                // Ask the far side to dial us too, through whoever is connected.
                let req = st.bb.rendezvous_request(*key, now_unix(), REQUEST_SECS);
                send_request(st, &req).await;
            }
        }
    }
    check_reach(st, &keys);
    report(st, ctx).await;
}

async fn send_request(st: &State, req: &RendezvousRequest) {
    for p in &st.peers {
        if p.key != req.to && st.bb.connected(&p.key) {
            let _ = st
                .bb
                .send(&p.key, &[], &Frame::Rendezvous(req.clone()))
                .await;
        }
    }
}

fn check_reach(st: &mut State, keys: &[Key]) {
    if let Some(r) = *st.reach_slot.lock().expect("lock") {
        st.reach = Some(r);
    }
    if st.checking.as_ref().is_some_and(|t| !t.is_finished()) {
        return;
    }
    let due = st.checked_at.is_none_or(|t| t.elapsed() > RECHECK);
    let Some(peer) = keys.iter().find(|k| st.bb.connected(k)).copied() else {
        return;
    };
    if !due {
        return;
    }
    st.checked_at = Some(tokio::time::Instant::now());
    let bb = st.bb.clone();
    let slot = st.reach_slot.clone();
    st.checking = Some(tokio::spawn(async move {
        let cands: Vec<SocketAddr> = bb
            .candidates()
            .into_iter()
            .filter_map(|e| match e {
                Endpoint::Direct(a) => Some(a),
                Endpoint::Relay(_) => None,
            })
            .collect();
        if let Ok(ok) = bb.check_reach(&peer, &[], &cands).await {
            *slot.lock().expect("lock") = Some(reach(&cands, &ok, &[], bb.relay_connected()));
        }
    }));
}

async fn report(st: &mut State, ctx: &DriverContext) {
    let connected = st.links.len();
    let mut detail = format!("{connected} of {} peer gateways connected", st.peers.len());
    if let Some(r) = st.reach {
        detail.push_str("; ");
        detail.push_str(&describe(r));
    }
    let mut status = DriverStatus::new(DriverState::Running, detail);
    status.peers = st
        .peers
        .iter()
        .map(|p| PeerStatus {
            address: short(&p.key),
            resolved: p
                .endpoints
                .first()
                .map(|e| String::from_utf8(e.to_bytes()).unwrap_or_default()),
            state: if st.links.contains_key(&p.key) {
                PeerState::Answering
            } else {
                PeerState::Waiting
            },
            node: Some(am_host::util::hex(&p.key)),
            link: st.links.get(&p.key).cloned(),
            detail: None,
        })
        .collect();
    if st.last_report.as_ref() != Some(&status) {
        st.last_report = Some(status.clone());
        ctx.sink.report(status).await;
    }
}
