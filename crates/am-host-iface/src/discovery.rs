//! Finding gateways the backbone driver does not know yet, beyond its configured
//! peers, its address book and radio beacons: the BitTorrent Mainline DHT, and signed
//! seed lists read from DNS as a last resort.
//!
//! Everything found here is a hint. A gateway's key is proved by the handshake when
//! it is dialed, and what it is worth is judged by how it behaves.
//!
//! **Mainline DHT** (with the `dht` feature, `dht = true` by default). Two uses:
//!
//! - *By key.* A node with an uplink stores its signed ticket on the DHT under its own
//!   node key (a BEP 44 mutable item, salt `aegis-backbone-v1`), every 30 minutes and
//!   when its addresses change.
//!   Another node that knows the key but cannot reach the addresses it has, for
//!   example after the first one moved to another network, looks the key up and gets
//!   its current addresses. No one else can write under that key.
//! - *By topic.* A node that others can reach at a public IPv4 address announces its
//!   backbone port under one well-known info hash (BEP 5), and a node with fewer than
//!   two others connected asks the DHT who announced there, then asks addresses picked
//!   at random, over many networks, for their ticket on the ticket port. This finds nodes no one has told it about, so a new
//!   node needs no configuration. Announcing makes the node's address listable by
//!   anyone. Nodes behind NAT only search. `dht_announce = false` turns announcing off,
//!   `true` announces in any case. Anyone can also announce there, real gateway
//!   or not, so what is found this way is judged like any other peer, and can't push out
//!   nodes that a connection once worked with. Enough announcements can still push real
//!   ones off the DHT. A node that knows others finds them by key, which no one can
//!   flood.
//!
//! **Seed lists** (`seed_domains`, `seed_lists`). A gateway that has had no other
//! gateway connected for two minutes, or never knew one, reads TXT records `aegisseeds1:...` at each
//! domain in `seed_domains` (by default `_gateways.aegismanet.org`), and any lists
//! pasted into `seed_lists`, at most every 30 minutes. A list counts only if a root in
//! the node's `[trust]` section accepted for `backbone.seeds` signed it
//! (`am_catalog::seeds`). The gateways named on the newest current lists go into the
//! address book and are dialed; once one answers, the catalog sync does the rest.
//!
//! The newest valid list a node has seen is kept in `<state_dir>/seed-lists.txt` and
//! read with the others at each round, so a node that once read a list can still use it
//! when DNS gives no answer. Connected nodes also pass it on to each other (it is signed,
//! so it does not matter who carries it), so a node that never reached DNS, or whose
//! domains were lost, learns the newest list from any node that has it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use am_catalog::{Minutes, Seed, SeedList, SeedsError};
use base64::Engine as _;

/// Text form prefix of a seed list.
pub const SEEDS_PREFIX: &str = "aegisseeds1:";
/// Default domains whose TXT records hold seed lists.
pub const DEFAULT_SEED_DOMAINS: &[&str] = &["_gateways.aegismanet.org"];
/// How long without any gateway connected before seed lists are read.
pub const ISOLATED_AFTER: Duration = Duration::from_secs(2 * 60);
/// Seed lists are read at most this often.
pub const SEEDS_EVERY: Duration = Duration::from_secs(30 * 60);
/// How long one DNS lookup may take.
const DNS_WAIT: Duration = Duration::from_secs(10);

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// A seed list in text form: `aegisseeds1:` and the list in unpadded URL-safe base64.
#[must_use]
pub fn seeds_to_text(l: &SeedList) -> String {
    format!("{SEEDS_PREFIX}{}", B64.encode(l.encode()))
}

/// Read a seed list's text form (signature checked, signer not).
///
/// # Errors
/// [`SeedsError::Malformed`] for text that is not a seed list.
pub fn seeds_from_text(s: &str) -> Result<SeedList, SeedsError> {
    let b = s
        .trim()
        .strip_prefix(SEEDS_PREFIX)
        .and_then(|b| B64.decode(b).ok())
        .ok_or(SeedsError::Malformed)?;
    SeedList::decode(&b)
}

/// A seed's endpoints as the catalog writes them, with host names looked up (the
/// catalog takes addresses only).
async fn seed_endpoints(s: &Seed, loopback: bool) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for e in &s.endpoints {
        let Ok(text) = core::str::from_utf8(e) else {
            continue;
        };
        if am_catalog::Endpoint::parse(e).is_ok()
            || (loopback && text.parse::<SocketAddr>().is_ok())
        {
            out.push(e.clone());
        } else if let Ok(addrs) = crate::gwticket::resolve(text).await {
            out.extend(addrs.iter().map(|a| a.to_string().into_bytes()));
        }
    }
    out.dedup();
    out
}

/// What a round of seed-list reading found: gateways and their endpoints, and a line
/// for the status page.
#[derive(Debug, Default, Clone)]
pub struct SeedsFound {
    /// Gateways to learn and dial.
    pub seeds: Vec<(am_catalog::PublicKey, Vec<Vec<u8>>)>,
    /// The lists they came from.
    pub lists: Vec<SeedList>,
    /// What happened, for the operator.
    pub note: String,
}

/// File in the state directory that keeps the newest valid seed lists, one text form a
/// line.
pub const SEEDS_FILE: &str = "seed-lists.txt";

/// Reads seed lists from DNS and configuration, in the background.
pub struct SeedReader {
    domains: Vec<String>,
    inline: Vec<String>,
    trust: am_trust::TrustConfig,
    loopback: bool,
    last: Option<tokio::time::Instant>,
    task: Option<tokio::task::JoinHandle<()>>,
    slot: Arc<Mutex<Option<SeedsFound>>>,
    /// The newest valid lists seen, from any source.
    held: Vec<SeedList>,
    /// Where `held` is kept.
    path: Option<std::path::PathBuf>,
    /// The last round's note.
    pub note: Option<String>,
}

impl SeedReader {
    /// Lists from TXT records at `domains` and from `inline` text, checked against
    /// `trust`.
    #[must_use]
    pub fn new(
        domains: Vec<String>,
        inline: Vec<String>,
        trust: am_trust::TrustConfig,
        loopback: bool,
    ) -> Self {
        Self {
            domains,
            inline,
            trust,
            loopback,
            last: None,
            task: None,
            slot: Arc::default(),
            held: Vec::new(),
            path: None,
            note: None,
        }
    }

    /// Keep the newest valid lists in the file at `path`, and start from those an
    /// earlier run kept there.
    pub fn keep_at(&mut self, path: std::path::PathBuf, now: Minutes) {
        let saved: Vec<SeedList> = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .lines()
            .filter_map(|t| seeds_from_text(t).ok())
            .filter(|l| l.signer_trusted(&self.trust))
            .collect();
        self.path = Some(path);
        self.held = newest(Vec::new(), saved, now);
    }

    /// Whether there is anywhere to read lists from.
    #[must_use]
    pub fn enabled(&self) -> bool {
        !self.domains.is_empty() || !self.inline.is_empty() || !self.held.is_empty()
    }

    /// The newest valid lists seen, encoded, to pass on to other nodes.
    pub fn held(&self) -> impl Iterator<Item = Vec<u8>> + '_ {
        self.held.iter().map(SeedList::encode)
    }

    /// The gateways the newest valid lists name.
    #[must_use]
    pub fn listed(&self) -> std::collections::BTreeSet<am_catalog::PublicKey> {
        self.held
            .iter()
            .flat_map(|l| l.seeds.iter().map(|s| s.key))
            .collect()
    }

    /// A list another node passed on (encoded). Returns whether it was valid, trusted and
    /// newer than, or issued with, those held, so now held too.
    pub fn offer(&mut self, encoded: &[u8], now: Minutes) -> bool {
        if self.held.iter().any(|l| l.encode() == encoded) {
            return false;
        }
        match SeedList::decode_trusted(encoded, &self.trust) {
            Ok(l) => self.hold(vec![l], now),
            Err(e) => {
                tracing::debug!(error = ?e, "seed list from a peer refused");
                false
            }
        }
    }

    /// Hold `lists` if they are as new as or newer than those held, and save the result.
    fn hold(&mut self, lists: Vec<SeedList>, now: Minutes) -> bool {
        let next = newest(self.held.clone(), lists, now);
        if next == self.held {
            return false;
        }
        self.held = next;
        if let Some(path) = &self.path {
            let text: String = self.held.iter().map(|l| seeds_to_text(l) + "\n").collect();
            let tmp = path.with_extension("txt.tmp");
            if std::fs::write(&tmp, text)
                .and_then(|()| std::fs::rename(&tmp, path))
                .is_err()
            {
                tracing::debug!(path = %path.display(), "could not save the seed lists");
            }
        }
        true
    }

    /// Start a round if `isolated` and none ran in the last [`SEEDS_EVERY`].
    pub fn poll(&mut self, isolated: bool, now: Minutes) {
        if !isolated
            || !self.enabled()
            || self.task.as_ref().is_some_and(|t| !t.is_finished())
            || self.last.is_some_and(|t| t.elapsed() < SEEDS_EVERY)
        {
            return;
        }
        self.last = Some(tokio::time::Instant::now());
        let domains = self.domains.clone();
        let mut inline = self.inline.clone();
        inline.extend(self.held.iter().map(seeds_to_text));
        let trust = self.trust.clone();
        let loopback = self.loopback;
        let slot = self.slot.clone();
        self.task = Some(tokio::spawn(async move {
            let found = read_seeds(&domains, &inline, &trust, loopback, now).await;
            *slot.lock().expect("lock") = Some(found);
        }));
    }

    /// The result of the last round, once. Its lists are held from then on.
    pub fn take(&mut self, now: Minutes) -> Option<SeedsFound> {
        let f = self.slot.lock().expect("lock").take()?;
        self.note = Some(f.note.clone());
        self.hold(f.lists.clone(), now);
        Some(f)
    }
}

/// The lists to hold of `held` and `new`: those [`am_catalog::seeds::choose`] picks,
/// each once.
fn newest(mut held: Vec<SeedList>, new: Vec<SeedList>, now: Minutes) -> Vec<SeedList> {
    for l in new {
        if !held.contains(&l) {
            held.push(l);
        }
    }
    am_catalog::seeds::choose(&held, now)
        .into_iter()
        .cloned()
        .collect()
}

/// Read every source and keep the gateways on the newest trusted lists.
pub async fn read_seeds(
    domains: &[String],
    inline: &[String],
    trust: &am_trust::TrustConfig,
    loopback: bool,
    now: Minutes,
) -> SeedsFound {
    let mut texts: Vec<String> = inline.to_vec();
    let mut failed: Vec<String> = Vec::new();
    for d in domains {
        match am_backbone::lookup_txt(d, DNS_WAIT).await {
            Ok(records) => texts.extend(
                records
                    .into_iter()
                    .filter_map(|r| String::from_utf8(r).ok())
                    .filter(|t| t.starts_with(SEEDS_PREFIX)),
            ),
            Err(e) => {
                tracing::debug!(domain = %d, error = %e, "seed list lookup failed");
                failed.push(d.clone());
            }
        }
    }
    let mut lists = Vec::new();
    let mut refused = 0usize;
    for t in &texts {
        match seeds_from_text(t).and_then(|l| {
            if l.signer_trusted(trust) {
                Ok(l)
            } else {
                Err(SeedsError::UntrustedSigner)
            }
        }) {
            Ok(l) => lists.push(l),
            Err(e) => {
                refused += 1;
                tracing::warn!(error = ?e, "seed list refused");
            }
        }
    }
    let chosen = am_catalog::seeds::choose(&lists, now);
    let mut seeds: Vec<(am_catalog::PublicKey, Vec<Vec<u8>>)> = Vec::new();
    for l in &chosen {
        for s in &l.seeds {
            if !seeds.iter().any(|(k, _)| *k == s.key) {
                seeds.push((s.key, seed_endpoints(s, loopback).await));
            }
        }
    }
    let expired = chosen.first().is_some_and(|l| !l.current(now));
    let mut note = format!(
        "seed lists: {} gateway(s) from {} list(s){}",
        seeds.len(),
        chosen.len(),
        if expired {
            " (expired, used as a last resort)"
        } else {
            ""
        }
    );
    if refused > 0 {
        note.push_str(&format!(
            ", {refused} refused (bad signature or signer not trusted for backbone.seeds)"
        ));
    }
    if !failed.is_empty() {
        note.push_str(&format!(", no answer from {}", failed.join(", ")));
    }
    let lists = chosen.into_iter().cloned().collect();
    SeedsFound { seeds, lists, note }
}

#[cfg(feature = "dht")]
pub use dht::{Dht, Start, LOOKUP_EVERY, NODES_KEPT};

#[cfg(feature = "dht")]
mod dht {
    use super::{Arc, Duration, Mutex, SocketAddr};
    use am_catalog::{PublicKey, Ticket};
    use am_geo::Cell;
    use mainline::{Id, MutableItem};
    use std::collections::HashMap;

    /// Salt of the BEP 44 item a gateway stores its ticket under.
    pub const SALT: &[u8] = b"aegis-backbone-v1";
    /// The BEP 5 topic gateways announce under: SHA-1 of this text. A
    /// gateway with a home region also announces under its region's topic: SHA-1 of
    /// this text followed by the region's H3 index (8 bytes, big-endian).
    pub const TOPIC: &[u8] = b"aegismanet backbone gateways v1";
    /// The BEP 5 topic of one node is SHA-1 of this text followed by its node id (16
    /// bytes). The node announces there, and so do the nodes that hold its mail, so that
    /// a sender who has only a mail address finds one that knows its ticket.
    pub const NODE_TOPIC: &[u8] = b"aegismanet node v1";
    /// How often one node's topic is searched, at most.
    pub const NODE_SEARCH_EVERY: Duration = Duration::from_secs(5 * 60);
    /// Node topics announced under, and searched, per round, at most.
    const NODES_PER_ROUND: usize = 2;
    /// Addresses from a node's topic asked for their ticket, at most.
    const NODE_TICKETS: usize = 64;
    /// Answers about a node that don't prove anything, kept per search, at most. A node
    /// without internet has no ticket, so those that hold its mail can't prove it.
    pub(crate) const NODE_UNPROVEN: usize = 4;
    /// How often a serving gateway stores its ticket and, if it announces, announces.
    pub const PUBLISH_EVERY: Duration = Duration::from_secs(30 * 60);
    /// How often one gateway's key is looked up, at most.
    pub const LOOKUP_EVERY: Duration = Duration::from_secs(30 * 60);
    /// Keys looked up per round, at most.
    pub const LOOKUPS_PER_ROUND: usize = 2;
    /// How often the topic is searched, at most, while few gateways are connected.
    pub const SEARCH_EVERY: Duration = Duration::from_secs(10 * 60);
    /// The same while nothing is connected.
    pub const SEARCH_ALONE_EVERY: Duration = Duration::from_secs(60);
    /// Addresses from one topic asked for their ticket per search, at most.
    pub const TOPIC_TICKETS: usize = 32;
    /// The same while nothing is connected. Anyone can announce addresses that lead
    /// nowhere, so a node that has no one yet asks many.
    pub const TOPIC_TICKETS_ALONE: usize = 128;
    /// Addresses asked at the same time.
    const ASK_AT_ONCE: usize = 32;
    /// An address asked is asked again only after this.
    const ASK_AGAIN: Duration = Duration::from_secs(5 * 60);
    /// How long to wait for a ticket from a topic address.
    const TICKET_WAIT: Duration = Duration::from_secs(2);
    /// Addresses taken from one answer of a DHT node, and from a whole search, at most.
    const PER_ANSWER: usize = 32;
    const GATHERED_MAX: usize = 1024;
    /// How long one search of a topic may take.
    const GATHER_WAIT: Duration = Duration::from_secs(20);

    /// A ticket found on the DHT, with the address a topic search found it at.
    type Found = (Ticket, Option<SocketAddr>);

    pub(crate) fn topic() -> Id {
        Id::from(sha1(TOPIC))
    }

    /// The topic of one region.
    #[must_use]
    pub fn region_topic(region: Cell) -> Id {
        let mut b = TOPIC.to_vec();
        b.extend_from_slice(&region.to_bytes());
        Id::from(sha1(&b))
    }

    /// The topic of one node.
    #[must_use]
    pub fn node_topic(node: &[u8; 16]) -> Id {
        Id::from(sha1(&[NODE_TOPIC, node].concat()))
    }

    fn sha1(b: &[u8]) -> [u8; 20] {
        // mainline's own SHA-1 is not public; this is the same one it uses.
        sha1_smol::Sha1::from(b).digest().bytes()
    }

    /// How often the DHT nodes met are saved, besides at stop.
    pub const SAVE_NODES_EVERY: Duration = Duration::from_secs(30 * 60);
    /// DHT nodes saved, at most.
    pub const NODES_KEPT: usize = 32;

    /// Where a DHT client starts from.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Start {
        /// The operator's own list (`dht_bootstrap`), as configured.
        Configured(Vec<String>),
        /// DHT nodes met in an earlier run; the public bootstrap servers only if none
        /// of them answers.
        Remembered(Vec<String>),
        /// The public bootstrap servers (first run, or nothing saved).
        Public,
    }

    impl Start {
        /// Choose: the operator's list wins, then nodes met before, then the public
        /// servers.
        #[must_use]
        pub fn choose(configured: &[String], remembered: Vec<String>) -> Self {
            if !configured.is_empty() {
                Self::Configured(configured.to_vec())
            } else if !remembered.is_empty() {
                Self::Remembered(remembered)
            } else {
                Self::Public
            }
        }
    }

    /// Read the DHT nodes saved by an earlier run (`ip:port` each, JSON). Missing or
    /// unreadable: none.
    #[must_use]
    pub fn load_nodes(path: &std::path::Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|t| serde_json::from_str::<Vec<String>>(&t).ok())
            .unwrap_or_default()
            .into_iter()
            .filter(|a| a.parse::<std::net::SocketAddrV4>().is_ok())
            .take(NODES_KEPT)
            .collect()
    }

    /// Up to [`NODES_KEPT`] of `nodes`, spread over the whole list (the routing table
    /// lists them by distance, so this keeps near and far ones).
    #[must_use]
    pub fn sample(nodes: &[String]) -> Vec<String> {
        if nodes.len() <= NODES_KEPT {
            return nodes.to_vec();
        }
        (0..NODES_KEPT)
            .map(|i| nodes[i * nodes.len() / NODES_KEPT].clone())
            .collect()
    }

    fn build(start: &Start, loopback: bool) -> std::io::Result<mainline::async_dht::AsyncDht> {
        let mut b = mainline::Dht::builder();
        match start {
            Start::Configured(v) | Start::Remembered(v) => {
                b.bootstrap(v);
            }
            Start::Public => {}
        }
        if loopback {
            b.bind_address(std::net::Ipv4Addr::LOCALHOST);
        }
        Ok(b.build()?.as_async())
    }

    /// Whether an address from the DHT can be another node's.
    fn usable(a: std::net::SocketAddrV4, loopback: bool) -> bool {
        let ip = a.ip();
        a.port() != 0
            && a.port() != u16::MAX
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !ip.is_broadcast()
            && (loopback || !(ip.is_loopback() || ip.is_private() || ip.is_link_local()))
    }

    fn shuffle<T>(v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let r = u64::from_le_bytes(am_host::util::random_bytes::<8>());
            #[allow(clippy::cast_possible_truncation)]
            v.swap(i, (r % (i as u64 + 1)) as usize);
        }
    }

    /// Who announced under `topic`. Each DHT node asked adds a few at most, so that one
    /// that answers with a long list of its own doesn't drown out the others.
    async fn gather(
        dht: &mainline::async_dht::AsyncDht,
        topic: Id,
        loopback: bool,
    ) -> Vec<SocketAddr> {
        use futures_lite::StreamExt as _;
        let mut addrs = std::collections::BTreeSet::new();
        let mut stream = dht.get_peers(topic);
        let _ = tokio::time::timeout(GATHER_WAIT, async {
            while let Some(mut batch) = stream.next().await {
                batch.retain(|a| usable(*a, loopback));
                shuffle(&mut batch);
                addrs.extend(batch.into_iter().take(PER_ANSWER).map(SocketAddr::V4));
                if addrs.len() >= GATHERED_MAX {
                    break;
                }
            }
        })
        .await;
        addrs.into_iter().collect()
    }

    /// Up to `n` of `addrs` at random, taken in turn from the networks (/16) they are
    /// in, so that many addresses in one network count for little.
    pub(crate) fn pick(addrs: Vec<SocketAddr>, n: usize) -> Vec<SocketAddr> {
        let mut nets: HashMap<[u8; 2], Vec<SocketAddr>> = HashMap::new();
        for a in addrs {
            let net = match a.ip() {
                std::net::IpAddr::V4(ip) => [ip.octets()[0], ip.octets()[1]],
                std::net::IpAddr::V6(_) => [0, 0],
            };
            nets.entry(net).or_default().push(a);
        }
        let mut nets: Vec<Vec<SocketAddr>> = nets.into_values().collect();
        shuffle(&mut nets);
        for v in &mut nets {
            shuffle(v);
        }
        let mut picked = Vec::new();
        while picked.len() < n && !nets.is_empty() {
            nets.retain_mut(|v| {
                if picked.len() < n {
                    picked.extend(v.pop());
                }
                !v.is_empty()
            });
        }
        picked
    }

    /// Whether this is the ticket of `node`.
    fn is(t: &Ticket, node: &[u8; 16]) -> bool {
        crate::backbone::node_id(&t.key) == *node
    }

    /// Ask each address for its ticket, many at once. With `about`: for the ticket of
    /// that node. Its signature proves such an answer, so those count first, and only a
    /// few others are kept.
    async fn fetch_tickets(
        addrs: Vec<SocketAddr>,
        about: Option<[u8; 16]>,
        found: &Mutex<Vec<Found>>,
        count: &std::sync::atomic::AtomicU64,
    ) {
        let mut others = 0;
        let keep = |t: Ticket, at: Option<SocketAddr>| {
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            found.lock().expect("lock").push((t, at));
        };
        for some in addrs.chunks(ASK_AT_ONCE) {
            let mut asks = tokio::task::JoinSet::new();
            for a in some.iter().copied() {
                asks.spawn(async move {
                    let Some(node) = about else {
                        let t = crate::gwticket::fetch(a, TICKET_WAIT).await;
                        return (a, t, None);
                    };
                    let t = crate::gwticket::fetch_about(a, &node, TICKET_WAIT).await;
                    // It may be another node that answered: then its own ticket says
                    // where the mail goes.
                    let own = match &t {
                        Ok(t) if is(t, &node) => crate::gwticket::fetch(a, TICKET_WAIT).await.ok(),
                        _ => None,
                    };
                    (a, t, own)
                });
            }
            while let Some(r) = asks.join_next().await {
                let Ok((a, t, own)) = r else { continue };
                let t = match t {
                    Ok(t) => t,
                    Err(e) => {
                        tracing::debug!(%a, error = %e, "no ticket from a DHT address");
                        continue;
                    }
                };
                match about {
                    None => keep(t, Some(a)),
                    Some(n) if !is(&t, &n) => {
                        if others < NODE_UNPROVEN {
                            others += 1;
                            keep(t, Some(a));
                        }
                    }
                    Some(_) => match own {
                        Some(own) if own.key == t.key => keep(t, Some(a)),
                        Some(own) if t.peers.contains(&own.key) => {
                            keep(t, None);
                            keep(own, Some(a));
                        }
                        _ => keep(t, None),
                    },
                }
            }
        }
    }

    async fn save_nodes(dht: &mainline::async_dht::AsyncDht, path: Option<&std::path::Path>) {
        let Some(path) = path else { return };
        let nodes = sample(&dht.to_bootstrap().await);
        // Keep what an earlier run saved rather than write an empty list.
        if nodes.is_empty() {
            return;
        }
        let Ok(text) = serde_json::to_string(&nodes) else {
            return;
        };
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, text)
            .and_then(|()| std::fs::rename(&tmp, path))
            .is_err()
        {
            tracing::debug!(path = %path.display(), "could not save the DHT nodes");
        }
    }

    /// The DHT client and what it found.
    pub struct Dht {
        /// The client. Replaced once if the remembered nodes do not answer.
        dht: Arc<Mutex<mainline::async_dht::AsyncDht>>,
        /// Where the nodes met are saved, if anywhere.
        nodes_path: Option<std::path::PathBuf>,
        saved_at: Option<tokio::time::Instant>,
        /// The port to announce under the topics, if announcing.
        announce: Option<u16>,
        found: Arc<Mutex<Vec<Found>>>,
        published_at: Option<tokio::time::Instant>,
        searched_at: Option<tokio::time::Instant>,
        asked: HashMap<PublicKey, tokio::time::Instant>,
        /// Nodes announced under their own topics, and searched for there: when.
        nodes_announced: HashMap<[u8; 16], tokio::time::Instant>,
        nodes_searched: HashMap<[u8; 16], tokio::time::Instant>,
        /// This gateway's home region, if it has a position.
        region: Option<Cell>,
        /// Searches made, to take the neighbouring regions in turn.
        searches: usize,
        /// Topic addresses asked lately, and when.
        tried: Arc<Mutex<HashMap<SocketAddr, tokio::time::Instant>>>,
        /// Accept loopback addresses (tests).
        loopback: bool,
        /// Tickets found so far, for the status page.
        pub found_count: Arc<std::sync::atomic::AtomicU64>,
    }

    impl Dht {
        /// Join the DHT as a client. `bootstrap`: the operator's nodes to start from
        /// (`host:port`), used as given. Without them, the nodes saved at `nodes_path`
        /// by an earlier run are tried first, and the usual public bootstrap servers only
        /// if none of those answers (or on a first run). `loopback`: bind to 127.0.0.1
        /// (tests).
        ///
        /// # Errors
        /// The socket could not be opened.
        pub fn start(
            bootstrap: &[String],
            loopback: bool,
            nodes_path: Option<std::path::PathBuf>,
        ) -> std::io::Result<Self> {
            let remembered = nodes_path.as_deref().map(load_nodes).unwrap_or_default();
            let start = Start::choose(bootstrap, remembered);
            let dht = Arc::new(Mutex::new(build(&start, loopback)?));
            if let Start::Remembered(v) = &start {
                tracing::info!(nodes = v.len(), "joining the DHT through nodes met before");
                let slot = dht.clone();
                let first = dht.lock().expect("lock").clone();
                tokio::spawn(async move {
                    if first.bootstrapped().await {
                        return;
                    }
                    tracing::info!(
                        "no DHT node met before answered; joining through the public bootstrap servers"
                    );
                    match build(&Start::Public, loopback) {
                        Ok(d) => *slot.lock().expect("lock") = d,
                        Err(e) => tracing::warn!(error = %e, "could not rejoin the DHT"),
                    }
                });
            }
            Ok(Self {
                dht,
                nodes_path,
                saved_at: Some(tokio::time::Instant::now()),
                announce: None,
                found: Arc::default(),
                published_at: None,
                searched_at: None,
                asked: HashMap::new(),
                nodes_announced: HashMap::new(),
                nodes_searched: HashMap::new(),
                region: None,
                searches: 0,
                tried: Arc::default(),
                loopback,
                found_count: Arc::default(),
            })
        }

        /// Start again from these DHT nodes (`ip:port`) if this client found none yet.
        pub fn start_from(&self, nodes: Vec<String>) {
            let (slot, first, loopback) = (self.dht.clone(), self.handle(), self.loopback);
            tokio::spawn(async move {
                if first.bootstrapped().await {
                    return;
                }
                if let Ok(d) = build(&Start::Remembered(nodes), loopback) {
                    *slot.lock().expect("lock") = d;
                }
            });
        }

        /// A few DHT nodes met, for an invitation.
        pub async fn some_nodes(
            dht: mainline::async_dht::AsyncDht,
            n: usize,
        ) -> Vec<std::net::SocketAddrV4> {
            let mut v: Vec<_> = dht
                .to_bootstrap()
                .await
                .iter()
                .filter_map(|a| a.parse().ok())
                .collect();
            shuffle(&mut v);
            v.truncate(n);
            v
        }

        /// The current client.
        pub(crate) fn handle(&self) -> mainline::async_dht::AsyncDht {
            self.dht.lock().expect("lock").clone()
        }

        /// Save the DHT nodes met, every [`SAVE_NODES_EVERY`], so the next start needs
        /// no public bootstrap server.
        pub fn keep_nodes(&mut self) {
            if self.nodes_path.is_none()
                || self
                    .saved_at
                    .is_some_and(|t| t.elapsed() < SAVE_NODES_EVERY)
            {
                return;
            }
            self.saved_at = Some(tokio::time::Instant::now());
            let dht = self.handle();
            let path = self.nodes_path.clone();
            tokio::spawn(async move { save_nodes(&dht, path.as_deref()).await });
        }

        /// Save the DHT nodes met now (at stop).
        pub async fn save(&self) {
            save_nodes(&self.handle(), self.nodes_path.as_deref()).await;
        }

        /// Whether this gateway announces itself under the public topic.
        #[must_use]
        pub fn announces(&self) -> bool {
            self.announce.is_some()
        }

        /// Announce `port` under the topics from the next round on, or stop (`None`).
        /// What was announced lapses from the DHT by itself.
        pub fn set_announce(&mut self, port: Option<u16>) {
            if port.is_some() && self.announce != port {
                self.nodes_announced.clear();
                self.published_at = None;
            }
            self.announce = port;
        }

        /// Store the ticket again at the next round: this node's addresses changed.
        pub fn renew(&mut self) {
            self.published_at = None;
        }

        /// Set this gateway's home region (or none): it announces and searches there
        /// first.
        pub fn set_region(&mut self, region: Option<Cell>) {
            if self.region != region {
                self.region = region;
                // Announce under the new topic and search it soon.
                self.published_at = None;
                self.searched_at = None;
            }
        }

        /// The topics to search this round: the home region, one neighbouring region
        /// (a different one each round), then the global topic.
        pub(crate) fn search_topics(&mut self) -> Vec<Id> {
            let mut v = Vec::new();
            if let Some(r) = self.region {
                v.push(region_topic(r));
                let ring: Vec<Cell> = r.disk(1).into_iter().filter(|c| *c != r).collect();
                if !ring.is_empty() {
                    v.push(region_topic(ring[self.searches % ring.len()]));
                }
            }
            self.searches = self.searches.wrapping_add(1);
            v.push(topic());
            v
        }

        /// Store `ticket` (encoded) under this node's key and, if announcing, announce
        /// the port under the topics, every [`PUBLISH_EVERY`].
        pub fn publish(&mut self, secret: &[u8; 32], ticket: Option<Vec<u8>>) {
            if self
                .published_at
                .is_some_and(|t| t.elapsed() < PUBLISH_EVERY)
            {
                return;
            }
            let Some(ticket) = ticket else { return };
            self.published_at = Some(tokio::time::Instant::now());
            let dht = self.handle();
            let sk = mainline::SigningKey::from_bytes(secret);
            let port = self.announce;
            let topics: Vec<Id> = if port.is_some() {
                self.region
                    .map(region_topic)
                    .into_iter()
                    .chain([topic()])
                    .collect()
            } else {
                Vec::new()
            };
            tokio::spawn(async move {
                let secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let seq = i64::try_from(secs).unwrap_or(i64::MAX);
                let item = MutableItem::new(sk, &ticket, seq, Some(SALT));
                if let Err(e) = dht.put_mutable(item, None).await {
                    tracing::debug!(error = %e, "storing ticket on the DHT failed");
                }
                for t in topics {
                    if let Err(e) = dht.announce_peer(t, port).await {
                        tracing::debug!(error = %e, "announcing on the DHT failed");
                    }
                }
            });
        }

        /// Look up the current tickets of `keys` (gateways we cannot reach), a few
        /// per round, each at most every `every`.
        pub fn lookup(&mut self, keys: impl IntoIterator<Item = PublicKey>, every: Duration) {
            let mut n = 0;
            for key in keys {
                if n >= LOOKUPS_PER_ROUND {
                    break;
                }
                if self.asked.get(&key).is_some_and(|t| t.elapsed() < every) {
                    continue;
                }
                self.asked.insert(key, tokio::time::Instant::now());
                n += 1;
                let dht = self.handle();
                let found = self.found.clone();
                let count = self.found_count.clone();
                tokio::spawn(async move {
                    let Some(item) = dht.get_mutable_most_recent(&key, Some(SALT)).await else {
                        return;
                    };
                    match Ticket::decode(item.value()) {
                        Ok(t) if t.key == key => {
                            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            found.lock().expect("lock").push((t, None));
                        }
                        _ => tracing::debug!("DHT item under a gateway key is not its ticket"),
                    }
                });
            }
            self.asked.retain(|_, t| t.elapsed() < LOOKUP_EVERY);
        }

        /// When `needed` (few gateways connected, or none from the home region): ask
        /// who announced under the home region's topic, a neighbouring region's and
        /// the global one, in that order, and ask addresses picked at random from each
        /// for their tickets. While `alone` (nothing connected), more often and more.
        pub fn search(&mut self, needed: bool, alone: bool) {
            let (every, most) = if alone {
                (SEARCH_ALONE_EVERY, TOPIC_TICKETS_ALONE)
            } else {
                (SEARCH_EVERY, TOPIC_TICKETS)
            };
            if !needed || self.searched_at.is_some_and(|t| t.elapsed() < every) {
                return;
            }
            self.searched_at = Some(tokio::time::Instant::now());
            let topics = self.search_topics();
            let dht = self.handle();
            let found = self.found.clone();
            let tried = self.tried.clone();
            let count = self.found_count.clone();
            let loopback = self.loopback;
            tokio::spawn(async move {
                for t in topics {
                    let mut addrs = gather(&dht, t, loopback).await;
                    let picked = {
                        let mut tried = tried.lock().expect("lock");
                        tried.retain(|_, t| t.elapsed() < ASK_AGAIN);
                        addrs.retain(|a| !tried.contains_key(a));
                        let picked = pick(addrs, most);
                        let now = tokio::time::Instant::now();
                        tried.extend(picked.iter().map(|a| (*a, now)));
                        picked
                    };
                    fetch_tickets(picked, None, &found, &count).await;
                }
            });
        }

        /// While announcing: announce under the topics of `nodes` too (this node and
        /// those it holds mail for), a few per round, each every [`PUBLISH_EVERY`].
        pub fn announce_nodes(&mut self, nodes: impl IntoIterator<Item = [u8; 16]>) {
            self.nodes_announced
                .retain(|_, t| t.elapsed() < PUBLISH_EVERY);
            let Some(port) = self.announce else { return };
            let due: Vec<[u8; 16]> = nodes
                .into_iter()
                .filter(|n| !self.nodes_announced.contains_key(n))
                .take(NODES_PER_ROUND)
                .collect();
            for n in due {
                self.nodes_announced.insert(n, tokio::time::Instant::now());
                let dht = self.handle();
                tokio::spawn(async move {
                    if let Err(e) = dht.announce_peer(node_topic(&n), Some(port)).await {
                        tracing::debug!(error = %e, "announcing a node on the DHT failed");
                    }
                });
            }
        }

        /// Ask who announced under the topics of `nodes`, which cannot be reached
        /// otherwise, and ask those for their tickets: a few per round, each at most
        /// every [`NODE_SEARCH_EVERY`].
        pub fn search_nodes(&mut self, nodes: impl IntoIterator<Item = [u8; 16]>) {
            self.nodes_searched
                .retain(|_, t| t.elapsed() < NODE_SEARCH_EVERY);
            let due: Vec<[u8; 16]> = nodes
                .into_iter()
                .filter(|n| !self.nodes_searched.contains_key(n))
                .take(NODES_PER_ROUND)
                .collect();
            for n in due {
                self.nodes_searched.insert(n, tokio::time::Instant::now());
                let dht = self.handle();
                let found = self.found.clone();
                let count = self.found_count.clone();
                let loopback = self.loopback;
                tokio::spawn(async move {
                    let addrs = gather(&dht, node_topic(&n), loopback).await;
                    fetch_tickets(pick(addrs, NODE_TICKETS), Some(n), &found, &count).await;
                });
            }
        }

        /// Forget which keys were looked up and which topic addresses were asked, so
        /// they may be asked again at once.
        #[cfg(test)]
        pub fn forget_asks(&mut self) {
            self.asked.clear();
            self.nodes_searched.clear();
            self.searched_at = None;
            self.tried.lock().expect("lock").clear();
        }

        /// Let the next search start at once (the addresses asked stay known).
        #[cfg(test)]
        pub fn searched_again(&mut self) {
            self.searched_at = None;
        }

        /// Tickets found since the last call, with the address a topic search found
        /// them at.
        pub fn take(&mut self) -> Vec<Found> {
            std::mem::take(&mut *self.found.lock().expect("lock"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use am_catalog::SeedListBody;
    use am_trust::{Role, RoleSet, Root, TrustConfig};
    use ed25519_dalek::{Signer as _, SigningKey};

    fn list(sk: &SigningKey, issued: Minutes) -> SeedList {
        SeedListBody {
            signer: sk.verifying_key().to_bytes(),
            issued,
            expires: issued + 1000,
            seeds: vec![Seed {
                key: [3; 32],
                endpoints: vec![b"127.0.0.1:7400".to_vec(), b"localhost:7400".to_vec()],
            }],
        }
        .sign(|m| sk.sign(m).to_bytes())
        .unwrap()
    }

    #[test]
    fn text_form_round_trips() {
        let sk = SigningKey::from_bytes(&[5; 32]);
        let l = list(&sk, 100);
        let t = seeds_to_text(&l);
        assert!(t.starts_with(SEEDS_PREFIX));
        assert_eq!(seeds_from_text(&format!(" {t}\n")).unwrap(), l);
        assert_eq!(seeds_from_text("aegisgw1:abc"), Err(SeedsError::Malformed));
    }

    #[tokio::test]
    async fn only_trusted_newest_lists_are_used() {
        let root = SigningKey::from_bytes(&[5; 32]);
        let other = SigningKey::from_bytes(&[6; 32]);
        let trust = TrustConfig {
            roots: vec![Root {
                key: root.verifying_key().to_bytes(),
                roles: RoleSet::of(&[Role::BackboneSeeds]),
            }],
        };
        let inline = vec![
            seeds_to_text(&list(&root, 100)),
            seeds_to_text(&list(&other, 200)),
        ];
        let f = read_seeds(&[], &inline, &trust, true, 150).await;
        assert_eq!(f.seeds.len(), 1);
        assert_eq!(f.seeds[0].0, [3; 32]);
        // The host name is looked up; the address is kept as written.
        assert!(f.seeds[0].1.iter().any(|e| e == b"127.0.0.1:7400"));
        assert!(f.note.contains("1 refused"), "{}", f.note);
        let none = read_seeds(&[], &inline, &TrustConfig::default(), true, 150).await;
        assert!(none.seeds.is_empty());
    }

    fn tempdir() -> std::path::PathBuf {
        let n: u64 = u64::from_le_bytes(am_host::util::random_bytes::<8>());
        let d = std::env::temp_dir().join(format!("am-seeds-{n:x}"));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn trusting(k: &SigningKey) -> TrustConfig {
        TrustConfig {
            roots: vec![Root {
                key: k.verifying_key().to_bytes(),
                roles: RoleSet::of(&[Role::BackboneSeeds]),
            }],
        }
    }

    #[test]
    fn lists_passed_on_are_kept_if_trusted_and_newer() {
        let root = SigningKey::from_bytes(&[5; 32]);
        let other = SigningKey::from_bytes(&[6; 32]);
        let dir = tempdir();
        let path = dir.join(SEEDS_FILE);
        let mut r = SeedReader::new(Vec::new(), Vec::new(), trusting(&root), true);
        r.keep_at(path.clone(), 150);
        assert!(!r.enabled());
        assert!(r.offer(&list(&root, 100).encode(), 150));
        assert!(r.enabled());
        // The same again, an untrusted signer, an older list: nothing changes.
        assert!(!r.offer(&list(&root, 100).encode(), 150));
        assert!(!r.offer(&list(&other, 300).encode(), 150));
        assert!(!r.offer(&list(&root, 50).encode(), 150));
        assert!(!r.offer(b"junk", 150));
        assert!(r.offer(&list(&root, 120).encode(), 150));
        let held: Vec<Vec<u8>> = r.held().collect();
        assert_eq!(held, vec![list(&root, 120).encode()]);
        assert_eq!(r.listed().into_iter().collect::<Vec<_>>(), vec![[3; 32]]);

        // A later run starts from the saved list, if its signer is still trusted.
        let mut again = SeedReader::new(Vec::new(), Vec::new(), trusting(&root), true);
        again.keep_at(path.clone(), 150);
        assert_eq!(again.held().collect::<Vec<_>>(), held);
        let mut distrusting = SeedReader::new(Vec::new(), Vec::new(), trusting(&other), true);
        distrusting.keep_at(path, 150);
        assert_eq!(distrusting.held().count(), 0);
    }

    #[tokio::test]
    async fn a_held_list_is_used_when_no_domain_answers() {
        let root = SigningKey::from_bytes(&[5; 32]);
        let dir = tempdir();
        let mut r = SeedReader::new(Vec::new(), Vec::new(), trusting(&root), true);
        r.keep_at(dir.join(SEEDS_FILE), 150);
        assert!(r.offer(&list(&root, 100).encode(), 150));
        r.poll(true, 150);
        let f = loop {
            if let Some(f) = r.take(150) {
                break f;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(f.seeds.len(), 1);
        assert_eq!(f.seeds[0].0, [3; 32]);
    }

    #[tokio::test]
    async fn lists_read_in_a_round_are_kept() {
        let root = SigningKey::from_bytes(&[5; 32]);
        let dir = tempdir();
        let path = dir.join(SEEDS_FILE);
        let inline = vec![seeds_to_text(&list(&root, 100))];
        let mut r = SeedReader::new(Vec::new(), inline, trusting(&root), true);
        r.keep_at(path.clone(), 150);
        r.poll(true, 150);
        while r.take(150).is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut later = SeedReader::new(Vec::new(), Vec::new(), trusting(&root), true);
        later.keep_at(path, 150);
        assert_eq!(later.listed().len(), 1);
    }
}

#[cfg(all(test, feature = "dht"))]
mod dht_tests {
    use super::*;
    use am_catalog::{Ticket, TicketBody};
    use ed25519_dalek::{Signer as _, SigningKey};

    #[tokio::test(flavor = "multi_thread")]
    async fn a_gateway_is_found_by_key_on_the_dht() {
        let net = mainline::Testnet::builder(10).build().unwrap();
        let sk = SigningKey::from_bytes(&[9; 32]);
        let key = sk.verifying_key().to_bytes();
        let ticket = TicketBody {
            key,
            issued: 100,
            endpoints: vec![b"192.0.2.7:7400".to_vec()],
            peers: vec![[4; 32]],
            region: None,
        }
        .sign(|m| sk.sign(m).to_bytes())
        .unwrap();
        let mut a = Dht::start(&net.bootstrap, true, None).unwrap();
        let mut b = Dht::start(&net.bootstrap, true, None).unwrap();
        a.publish(&[9; 32], Some(ticket.encode()));
        let mut got = Vec::new();
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            got.extend(b.take());
            if !got.is_empty() {
                break;
            }
            // Each key is asked at most every 30 minutes; ask again until stored.
            b.forget_asks();
            b.lookup([key], LOOKUP_EVERY);
        }
        assert!(!got.is_empty(), "ticket found by key");
        assert!(got.iter().all(|(t, at)| *t == ticket && at.is_none()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_announced_gateway_is_found_by_topic() {
        let net = mainline::Testnet::builder(10).build().unwrap();
        let sk = SigningKey::from_bytes(&[11; 32]);
        let ticket = TicketBody {
            key: sk.verifying_key().to_bytes(),
            issued: 100,
            endpoints: vec![b"192.0.2.8:7400".to_vec()],
            peers: Vec::new(),
            region: None,
        }
        .sign(|m| sk.sign(m).to_bytes())
        .unwrap();
        // The ticket responder sits on the backbone port plus one.
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port() - 1;
        let slot = Arc::new(Mutex::new(Some(ticket.encode())));
        tokio::spawn(crate::gwticket::serve(
            sock,
            slot,
            crate::gwticket::HeldTickets::default(),
        ));
        let mut a = Dht::start(&net.bootstrap, true, None).unwrap();
        a.set_announce(Some(port));
        a.publish(&[11; 32], Some(ticket.encode()));
        let mut b = Dht::start(&net.bootstrap, true, None).unwrap();
        let mut got = Vec::new();
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            got.extend(b.take());
            if !got.is_empty() {
                break;
            }
            b.forget_asks();
            b.search(true, true);
        }
        assert!(!got.is_empty(), "ticket found through the topic");
        let (t, at) = &got[0];
        assert_eq!(*t, ticket);
        assert_eq!(*at, Some(SocketAddr::from(([127, 0, 0, 1], port))));
    }

    #[test]
    fn searches_start_at_home_and_take_neighbours_in_turn() {
        let madrid = am_geo::Cell::from_lat_lng(40.4, -3.7, am_geo::Cell::REGION_RES).unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _g = rt.enter();
        let net = mainline::Testnet::builder(3).build().unwrap();
        let mut d = Dht::start(&net.bootstrap, true, None).unwrap();
        assert_eq!(d.search_topics(), vec![dht::topic()]);
        d.set_region(Some(madrid));
        let mut seen = std::collections::HashSet::new();
        for _ in 0..6 {
            let t = d.search_topics();
            assert_eq!(t.len(), 3);
            assert_eq!(t[0], dht::region_topic(madrid));
            assert_eq!(t[2], dht::topic());
            seen.insert(t[1]);
        }
        assert_eq!(seen.len(), 6, "all six neighbours in six rounds");
    }

    #[test]
    fn the_start_list_is_configured_then_remembered_then_public() {
        let mine = vec!["dht.example.org:6881".to_owned()];
        let met = vec!["192.0.2.9:6881".to_owned()];
        assert_eq!(
            Start::choose(&mine, met.clone()),
            Start::Configured(mine.clone())
        );
        assert_eq!(Start::choose(&[], met.clone()), Start::Remembered(met));
        assert_eq!(Start::choose(&[], Vec::new()), Start::Public);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_restarted_client_joins_through_the_nodes_it_met() {
        let net = mainline::Testnet::builder(10).build().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "am-dht-nodes-{}",
            am_host::util::hex(&am_host::util::random_bytes::<8>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dht-nodes.json");
        // First run: from the configured list; the nodes it met are saved at stop.
        let a = Dht::start(&net.bootstrap, true, Some(path.clone())).unwrap();
        assert!(a.handle().bootstrapped().await);
        a.save().await;
        let saved = super::dht::load_nodes(&path);
        assert!(!saved.is_empty(), "nodes saved");
        assert!(saved.len() <= NODES_KEPT);
        // Second run, nothing configured: it joins through the saved nodes alone (in
        // a test, the public servers are out of reach).
        let b = Dht::start(&[], true, Some(path.clone())).unwrap();
        assert!(
            b.handle().bootstrapped().await,
            "joined through saved nodes"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_sample_keeps_near_and_far_nodes() {
        let all: Vec<String> = (0..100).map(|i| format!("192.0.2.{i}:6881")).collect();
        let s = super::dht::sample(&all);
        assert_eq!(s.len(), NODES_KEPT);
        assert_eq!(s[0], all[0]);
        assert_eq!(s[NODES_KEPT - 1], all[96]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_node_is_found_by_its_id_through_the_one_that_holds_its_mail() {
        let net = mainline::Testnet::builder(10).build().unwrap();
        let sk = SigningKey::from_bytes(&[12; 32]);
        let ticket = TicketBody {
            key: sk.verifying_key().to_bytes(),
            issued: 100,
            endpoints: vec![b"192.0.2.9:7400".to_vec()],
            peers: Vec::new(),
            region: None,
        }
        .sign(|m| sk.sign(m).to_bytes())
        .unwrap();
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port() - 1;
        let slot = Arc::new(Mutex::new(Some(ticket.encode())));
        tokio::spawn(crate::gwticket::serve(
            sock,
            slot,
            crate::gwticket::HeldTickets::default(),
        ));
        let mut holder = Dht::start(&net.bootstrap, true, None).unwrap();
        holder.set_announce(Some(port));
        holder.announce_nodes([[7; 16]]);
        let mut sender = Dht::start(&net.bootstrap, true, None).unwrap();
        let mut got = Vec::new();
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            got.extend(sender.take());
            if !got.is_empty() {
                break;
            }
            sender.forget_asks();
            sender.search_nodes([[7; 16]]);
        }
        assert!(got.iter().any(|(t, at)| *t == ticket && at.is_some()));
    }

    /// A node with a ticket responder. Returns its ticket and its backbone port.
    async fn responder(seed: u8, peers: Vec<[u8; 32]>, held: &[Ticket]) -> (Ticket, u16) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let ticket = TicketBody {
            key: sk.verifying_key().to_bytes(),
            issued: 100,
            endpoints: vec![b"192.0.2.9:7400".to_vec()],
            peers,
            region: None,
        }
        .sign(|m| sk.sign(m).to_bytes())
        .unwrap();
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port() - 1;
        let held = held
            .iter()
            .map(|t| (crate::backbone::node_id(&t.key), t.encode()))
            .collect();
        tokio::spawn(crate::gwticket::serve(
            sock,
            Arc::new(Mutex::new(Some(ticket.encode()))),
            Arc::new(Mutex::new(held)),
        ));
        (ticket, port)
    }

    /// Announce many ports under `topic` at every DHT node, as an attacker with one
    /// socket does: each time with another id.
    async fn flood(nodes: &[String], topic: mainline::Id, ports: &[u16]) {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let topic = topic.as_bytes();
        let mut buf = [0u8; 2048];
        for node in nodes {
            let mut q = b"d1:ad2:id20:".to_vec();
            q.extend(am_host::util::random_bytes::<20>());
            q.extend(b"9:info_hash20:");
            q.extend(topic);
            q.extend(b"e1:q9:get_peers1:t4:aaaa1:y1:qe");
            sock.send_to(&q, node).await.unwrap();
            let token = loop {
                let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf))
                    .await
                    .expect("the DHT node answers")
                    .unwrap();
                if let Some(i) = buf[..n].windows(7).position(|w| w == b"5:token") {
                    let rest = &buf[i + 7..n];
                    let colon = rest.iter().position(|b| *b == b':').unwrap();
                    let len: usize = std::str::from_utf8(&rest[..colon])
                        .unwrap()
                        .parse()
                        .unwrap();
                    break rest[..=colon + len].to_vec();
                }
            };
            for some in ports.chunks(50) {
                for p in some {
                    let mut q = b"d1:ad2:id20:".to_vec();
                    q.extend(am_host::util::random_bytes::<20>());
                    q.extend(b"9:info_hash20:");
                    q.extend(topic);
                    q.extend(format!("4:porti{p}e5:token").as_bytes());
                    q.extend(&token);
                    q.extend(b"e1:q13:announce_peer1:t4:bbbb1:y1:qe");
                    sock.send_to(&q, node).await.unwrap();
                }
                // Each is answered, or the DHT node dropped it.
                for _ in some {
                    let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf))
                        .await
                        .expect("an announcement is answered")
                        .unwrap();
                    assert!(buf[..n].windows(6).any(|w| w == b"1:y1:r"), "accepted");
                }
            }
        }
    }

    /// 1,000 fake addresses among ten real ones: a node that is alone finds a real one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_flooded_topic_keeps_no_new_node_out() {
        let net = mainline::Testnet::builder(10).build().unwrap();
        let fakes: Vec<u16> = (20_000..21_000).collect();
        flood(&net.bootstrap, dht::topic(), &fakes).await;
        let mut real = Vec::new();
        for seed in 20..30 {
            real.push(responder(seed, Vec::new(), &[]).await.1);
        }
        flood(&net.bootstrap, dht::topic(), &real).await;
        let mut b = Dht::start(&net.bootstrap, true, None).unwrap();
        let mut searches = 0;
        let mut got = Vec::new();
        while got.is_empty() {
            searches += 1;
            // One a minute while alone. Each finds one in about seven cases of eight.
            assert!(searches <= 6, "no real node in 6 searches");
            b.searched_again();
            b.search(true, true);
            for _ in 0..24 {
                tokio::time::sleep(Duration::from_millis(500)).await;
                got.extend(b.take());
                if !got.is_empty() {
                    break;
                }
            }
        }
        println!("found after {searches} search(es)");
    }

    /// Fake addresses, and real nodes that know nothing, under one person's node: the
    /// signed answer of the node that holds its mail is found.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_flooded_node_is_still_found_where_its_mail_is_held() {
        let net = mainline::Testnet::builder(10).build().unwrap();
        let holder_key = SigningKey::from_bytes(&[40; 32]).verifying_key().to_bytes();
        let (ben, _) = responder(41, vec![holder_key], &[]).await;
        let (holder, port) = responder(40, Vec::new(), std::slice::from_ref(&ben)).await;
        let id = crate::backbone::node_id(&ben.key);
        let mut ports: Vec<u16> = (21_000..21_030).collect();
        for seed in 50..70 {
            ports.push(responder(seed, Vec::new(), &[]).await.1);
        }
        ports.push(port);
        flood(&net.bootstrap, dht::node_topic(&id), &ports).await;
        let mut sender = Dht::start(&net.bootstrap, true, None).unwrap();
        let mut got = Vec::new();
        for _ in 0..20 {
            sender.forget_asks();
            sender.search_nodes([id]);
            tokio::time::sleep(Duration::from_secs(5)).await;
            let found = sender.take();
            let others = found.iter().filter(|(t, _)| *t != ben && *t != holder);
            assert!(others.count() <= dht::NODE_UNPROVEN);
            got.extend(found);
            if got.iter().any(|(t, _)| *t == ben) {
                break;
            }
        }
        assert!(
            got.contains(&(ben, None)),
            "its own ticket, without the address"
        );
        let at = SocketAddr::from(([127, 0, 0, 1], port));
        assert!(
            got.contains(&(holder, Some(at))),
            "and where its mail is held"
        );
    }

    #[test]
    fn addresses_are_picked_over_many_networks() {
        let mut all: Vec<SocketAddr> = (0..1000u32)
            .map(|i| SocketAddr::from(([198, 51, (i >> 8) as u8, i as u8], 7400)))
            .collect();
        let real: Vec<SocketAddr> = (0..5u8)
            .map(|i| SocketAddr::from(([10 + i, 1, 1, 1], 7400)))
            .collect();
        all.extend(&real);
        let picked = dht::pick(all, 16);
        assert_eq!(picked.len(), 16);
        assert!(real.iter().all(|a| picked.contains(a)));
    }
}
