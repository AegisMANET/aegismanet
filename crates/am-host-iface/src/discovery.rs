//! Finding gateways the backbone driver does not know yet, beyond its configured
//! peers, its address book and radio beacons: the BitTorrent Mainline DHT, and signed
//! seed lists read from DNS as a last resort.
//!
//! Everything found here is a hint. A gateway's key is proved by the handshake when
//! it is dialed, and what it is worth is judged by how it behaves.
//!
//! **Mainline DHT** (with the `dht` feature, `dht = true` by default). Two uses:
//!
//! - *By key.* While serving, a gateway stores its signed ticket on the DHT under its
//!   own node key (a BEP 44 mutable item, salt `aegis-backbone-v1`), every 30 minutes.
//!   Another gateway that knows the key but cannot reach the addresses it has, for
//!   example after the first one moved to another network, looks the key up and gets
//!   its current addresses. No one else can write under that key.
//! - *By topic* (opt-in: `dht_announce = true`). A serving gateway announces its
//!   backbone port under one well-known info hash (BEP 5), and a gateway with fewer
//!   than two others connected asks the DHT who announced there, then asks each address
//!   for its ticket on the ticket port. This finds gateways no one has told it about.
//!   Announcing makes the gateway's public IPv4 address listable by anyone, so it is
//!   off unless the operator turns it on. Anyone can also announce there, real gateway
//!   or not, so what is found this way is dialed a few at a time and judged like any
//!   other peer. Defences against flooding the topic (trust and reputation) are
//!   future work.
//!
//! **Seed lists** (`seed_domains`, `seed_lists`). A gateway that has had no other
//! gateway connected for two minutes reads TXT records `aegisseeds1:...` at each
//! domain in `seed_domains` (by default `_gateways.aegismanet.org`), and any lists
//! pasted into `seed_lists`, at most every 30 minutes. A list counts only if a root in
//! the node's `[trust]` section accepted for `backbone.seeds` signed it
//! (`am_catalog::seeds`). The gateways named on the newest current lists go into the
//! address book and are dialed; once one answers, the catalog sync does the rest.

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
    /// What happened, for the operator.
    pub note: String,
}

/// Reads seed lists from DNS and configuration, in the background.
pub struct SeedReader {
    domains: Vec<String>,
    inline: Vec<String>,
    trust: am_trust::TrustConfig,
    loopback: bool,
    last: Option<tokio::time::Instant>,
    task: Option<tokio::task::JoinHandle<()>>,
    slot: Arc<Mutex<Option<SeedsFound>>>,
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
            note: None,
        }
    }

    /// Whether there is anywhere to read lists from.
    #[must_use]
    pub fn enabled(&self) -> bool {
        !self.domains.is_empty() || !self.inline.is_empty()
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
        let inline = self.inline.clone();
        let trust = self.trust.clone();
        let loopback = self.loopback;
        let slot = self.slot.clone();
        self.task = Some(tokio::spawn(async move {
            let found = read_seeds(&domains, &inline, &trust, loopback, now).await;
            *slot.lock().expect("lock") = Some(found);
        }));
    }

    /// The result of the last round, once.
    pub fn take(&mut self) -> Option<SeedsFound> {
        let f = self.slot.lock().expect("lock").take()?;
        self.note = Some(f.note.clone());
        Some(f)
    }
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
    SeedsFound { seeds, note }
}

#[cfg(feature = "dht")]
pub use dht::Dht;

#[cfg(feature = "dht")]
mod dht {
    use super::{Arc, Duration, Mutex, SocketAddr};
    use am_catalog::{PublicKey, Ticket};
    use am_geo::Cell;
    use mainline::{Id, MutableItem};
    use std::collections::HashMap;

    /// Salt of the BEP 44 item a gateway stores its ticket under.
    pub const SALT: &[u8] = b"aegis-backbone-v1";
    /// The BEP 5 topic gateways announce under (opt-in): SHA-1 of this text. A
    /// gateway with a home region also announces under its region's topic: SHA-1 of
    /// this text followed by the region's H3 index (8 bytes, big-endian).
    pub const TOPIC: &[u8] = b"aegismanet backbone gateways v1";
    /// How often a serving gateway stores its ticket and, if it announces, announces.
    pub const PUBLISH_EVERY: Duration = Duration::from_secs(30 * 60);
    /// How often one gateway's key is looked up, at most.
    pub const LOOKUP_EVERY: Duration = Duration::from_secs(30 * 60);
    /// Keys looked up per round, at most.
    pub const LOOKUPS_PER_ROUND: usize = 2;
    /// How often the topic is searched, at most, while few gateways are connected.
    pub const SEARCH_EVERY: Duration = Duration::from_secs(10 * 60);
    /// Addresses from the topic asked for their ticket per search, at most.
    pub const TOPIC_TICKETS: usize = 8;
    /// How long to wait for a ticket from a topic address.
    const TICKET_WAIT: Duration = Duration::from_secs(5);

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

    fn sha1(b: &[u8]) -> [u8; 20] {
        // mainline's own SHA-1 is not public; this is the same one it uses.
        sha1_smol::Sha1::from(b).digest().bytes()
    }

    /// The DHT client and what it found.
    pub struct Dht {
        dht: mainline::async_dht::AsyncDht,
        announce: bool,
        found: Arc<Mutex<Vec<Found>>>,
        published_at: Option<tokio::time::Instant>,
        searched_at: Option<tokio::time::Instant>,
        asked: HashMap<PublicKey, tokio::time::Instant>,
        /// This gateway's home region, if it has a position.
        region: Option<Cell>,
        /// Searches made, to take the neighbouring regions in turn.
        searches: usize,
        /// Topic addresses already asked, so each is asked once per run.
        tried: Arc<Mutex<std::collections::HashSet<SocketAddr>>>,
        /// Tickets found so far, for the status page.
        pub found_count: Arc<std::sync::atomic::AtomicU64>,
    }

    impl Dht {
        /// Join the DHT as a client. `bootstrap`: nodes to start from (`host:port`);
        /// empty: the usual public ones. `loopback`: bind to 127.0.0.1 (tests).
        ///
        /// # Errors
        /// The socket could not be opened.
        pub fn start(
            bootstrap: &[String],
            announce: bool,
            loopback: bool,
        ) -> std::io::Result<Self> {
            let mut b = mainline::Dht::builder();
            if !bootstrap.is_empty() {
                b.bootstrap(bootstrap);
            }
            if loopback {
                b.bind_address(std::net::Ipv4Addr::LOCALHOST);
            }
            Ok(Self {
                dht: b.build()?.as_async(),
                announce,
                found: Arc::default(),
                published_at: None,
                searched_at: None,
                asked: HashMap::new(),
                region: None,
                searches: 0,
                tried: Arc::default(),
                found_count: Arc::default(),
            })
        }

        /// Whether this gateway announces itself under the public topic.
        #[must_use]
        pub fn announces(&self) -> bool {
            self.announce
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

        /// While serving: store `ticket` (encoded) under this gateway's key and, if
        /// announcing, announce `port` under the topic, every [`PUBLISH_EVERY`].
        pub fn publish(&mut self, secret: &[u8; 32], ticket: Option<Vec<u8>>, port: u16) {
            if self
                .published_at
                .is_some_and(|t| t.elapsed() < PUBLISH_EVERY)
            {
                return;
            }
            let Some(ticket) = ticket else { return };
            self.published_at = Some(tokio::time::Instant::now());
            let dht = self.dht.clone();
            let sk = mainline::SigningKey::from_bytes(secret);
            let topics: Vec<Id> = if self.announce {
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
                    if let Err(e) = dht.announce_peer(t, Some(port)).await {
                        tracing::debug!(error = %e, "announcing on the DHT failed");
                    }
                }
            });
        }

        /// Look up the current tickets of `keys` (gateways we cannot reach), a few
        /// per round, each at most every [`LOOKUP_EVERY`].
        pub fn lookup(&mut self, keys: impl IntoIterator<Item = PublicKey>) {
            let mut n = 0;
            for key in keys {
                if n >= LOOKUPS_PER_ROUND {
                    break;
                }
                if self
                    .asked
                    .get(&key)
                    .is_some_and(|t| t.elapsed() < LOOKUP_EVERY)
                {
                    continue;
                }
                self.asked.insert(key, tokio::time::Instant::now());
                n += 1;
                let dht = self.dht.clone();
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
        /// the global one, in that order, and ask each new address for its ticket.
        pub fn search(&mut self, needed: bool) {
            if !needed || self.searched_at.is_some_and(|t| t.elapsed() < SEARCH_EVERY) {
                return;
            }
            self.searched_at = Some(tokio::time::Instant::now());
            let topics = self.search_topics();
            let dht = self.dht.clone();
            let found = self.found.clone();
            let tried = self.tried.clone();
            let count = self.found_count.clone();
            tokio::spawn(async move {
                use futures_lite::StreamExt as _;
                let mut addrs: Vec<SocketAddr> = Vec::new();
                'topics: for t in topics {
                    let mut stream = dht.get_peers(t);
                    while let Some(batch) = stream.next().await {
                        for a in batch {
                            let a = SocketAddr::V4(a);
                            if !addrs.contains(&a) && tried.lock().expect("lock").insert(a) {
                                addrs.push(a);
                            }
                        }
                        if addrs.len() >= TOPIC_TICKETS {
                            break 'topics;
                        }
                    }
                }
                for a in addrs.into_iter().take(TOPIC_TICKETS) {
                    match crate::gwticket::fetch(a, TICKET_WAIT).await {
                        Ok(t) => {
                            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            found.lock().expect("lock").push((t, Some(a)));
                        }
                        Err(e) => tracing::debug!(%a, error = %e, "no ticket from a DHT address"),
                    }
                }
            });
        }

        /// Forget which keys were looked up and which topic addresses were asked, so
        /// they may be asked again at once.
        #[cfg(test)]
        pub fn forget_asks(&mut self) {
            self.asked.clear();
            self.searched_at = None;
            self.tried.lock().expect("lock").clear();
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
}

#[cfg(all(test, feature = "dht"))]
mod dht_tests {
    use super::*;
    use am_catalog::TicketBody;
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
        let mut a = Dht::start(&net.bootstrap, false, true).unwrap();
        let mut b = Dht::start(&net.bootstrap, false, true).unwrap();
        a.publish(&[9; 32], Some(ticket.encode()), 7400);
        let mut got = Vec::new();
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            got.extend(b.take());
            if !got.is_empty() {
                break;
            }
            // Each key is asked at most every 30 minutes; ask again until stored.
            b.forget_asks();
            b.lookup([key]);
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
        tokio::spawn(crate::gwticket::serve(sock, slot));
        let mut a = Dht::start(&net.bootstrap, true, true).unwrap();
        a.publish(&[11; 32], Some(ticket.encode()), port);
        let mut b = Dht::start(&net.bootstrap, false, true).unwrap();
        let mut got = Vec::new();
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            got.extend(b.take());
            if !got.is_empty() {
                break;
            }
            b.forget_asks();
            b.search(true);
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
        let mut d = Dht::start(&net.bootstrap, false, true).unwrap();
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
}
