//! The sans-IO store-carry-forward engine.
//!
//! The caller drives the engine with events and pulls transmissions from it:
//!
//! 1. [`Engine::contact_up`] returns a [`Hello`] to send to the peer.
//! 2. The peer's hello goes to [`Engine::on_hello`]; the link is now open.
//!    A peer may be reachable over several links at once, one per carrier class.
//! 3. Whenever the link is free, [`Engine::next_for`] yields the next bundle to send.
//! 4. [`Engine::tx_done`] reports whether that transmission succeeded.
//!    A link that sends several bundles before it waits for an answer asks for the
//!    others with [`Engine::next_alongside`] and settles each with
//!    [`Engine::tx_done_for`].
//! 5. Arriving bundles go to [`Engine::receive`].
//! 6. [`Engine::contact_down`] closes the link; [`Engine::tick`] purges expired bundles.
//!
//! No allocation, clock or radio is involved, so the simulator and the firmware run the
//! same code.

use am_types::{
    CarrierClass, MeshMode, MessageClass, NodeId, OriginLabel, Priority, Protection, Timestamp,
};
use heapless::Vec;

use crate::bloom::{self, Summary};
use crate::bundle::{Auth, BundleId, BundleMeta, Destination, UNLIMITED_COPIES};
use crate::law::{admit, envelope_in, Admission, Envelope, LegalMatrix, LinkProfile, RegProfile};
use crate::list::List;
use crate::mode::{Declaration, ModeConfig, ModeSource, ModeState};
use crate::police::{Police, PoliceStats, Policing};
use crate::policy::{Ctx, Forward, ForwardingPolicy};
use crate::profile::RoutingMatrix;
use crate::store::{Insert, Store};

/// Engine errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// Payload larger than the class allows.
    TooLarge,
    /// The store is full of more valuable bundles.
    StoreFull,
    /// More concurrent contacts than the engine has peer slots for.
    TooManyPeers,
    /// No open contact with that peer.
    UnknownPeer,
    /// Subscribed to as many channels as the engine holds.
    TooManyChannels,
}

/// The hello exchanged at the start of every contact.
#[derive(Debug, Clone)]
pub struct Hello<G> {
    /// Sender.
    pub node: NodeId,
    /// Sender's licence profile and role.
    pub reg: RegProfile,
    /// Bundles the sender holds or recently had delivered to it.
    pub knows: Summary,
    /// The sender reads salted summaries (see [`crate::bloom`]). v0.1.0 does not.
    pub reads_salted: bool,
    /// Routing-policy state.
    pub gossip: Option<G>,
    /// A periodic refresh on a long-lived link rather than a new contact.
    pub refresh: bool,
    /// The mode declaration the sender holds, complete or still gathering signatures.
    pub decl: Option<Declaration>,
    /// The sender is a leaf (a handset that only sends its own bundles and receives its
    /// own): offer it deliveries only.
    pub leaf: bool,
    /// Bundles cancelled or superseded by their originator. Receivers that can verify
    /// the originator's signature drop them and pass the news on (immunity), so
    /// carrying stops before expiry.
    pub tombstones: Vec<Tombstone, TOMBSTONES>,
    /// Channels the sender subscribes to, so peers can deliver to it directly. (For
    /// closed channels this should be a per-epoch blinded tag, not the id.)
    pub channels: Vec<u32, CHANNELS>,
}

/// Tombstones a node keeps and advertises.
pub const TOMBSTONES: usize = 16;

/// Channels a node can subscribe to.
pub const CHANNELS: usize = 8;

/// An originator's notice that one of its bundles is cancelled. On the wire it is the
/// bundle id, the expiry and an Ed25519 signature over both by the originator's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Tombstone {
    /// The cancelled bundle.
    pub id: BundleId,
    /// When the tombstone lapses. Never later than the bundle's own expiry where the
    /// receiver knows it, so a tombstone cannot keep anything alive.
    pub expires: Timestamp,
    /// The key whose signature the crypto layer verified, or `None` if the signature
    /// was missing or invalid. Only the bundle's originator may cancel it.
    pub signer: Option<NodeId>,
}

impl Tombstone {
    /// Bytes on the wire: source (16) + sequence (4) + expiry (4) + signature (64).
    pub const WIRE_LEN: usize = 88;

    /// Signed by the bundle's own originator.
    #[must_use]
    pub fn is_authentic(&self) -> bool {
        self.signer == Some(self.id.src)
    }
}

/// Longest a tombstone for a bundle this node has never seen is kept (7 days).
const UNKNOWN_TOMBSTONE_MS: u64 = 7 * 24 * 3_600_000;

/// Options for [`Engine::originate_with`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Originate {
    /// Most hops the bundle may travel (0 = no limit).
    pub hop_limit: u8,
    /// Replication tokens, overriding the policy's initial copies.
    pub copies: Option<u16>,
    /// Region hint for the destination (see [`BundleMeta::region`]).
    pub region: Option<u64>,
    /// The originator's label (see [`BundleMeta::label`]).
    pub label: OriginLabel,
}

/// What happened to a received bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Received {
    /// This node is the destination and had not seen it before.
    Delivered,
    /// This node is the destination and already had it.
    DuplicateDelivery,
    /// Stored for forwarding.
    Stored,
    /// Stored for forwarding after evicting another bundle.
    StoredEvicting(BundleMeta),
    /// Already held.
    Duplicate,
    /// Dropped: store full of more valuable bundles.
    Rejected,
    /// Dropped: already expired.
    Expired,
}

/// A bundle the caller should transmit now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offer {
    /// The bundle as it should go on the wire (copies and hop count already set).
    pub meta: BundleMeta,
    /// The peer is the destination.
    pub delivery: bool,
    /// A Mode 2 bridge decrypts it to signed-only for this hop.
    pub as_plaintext: bool,
}

#[derive(Debug, Clone, Copy)]
struct InFlight {
    id: BundleId,
    give: u16,
    delivery: bool,
    handoff: bool,
    /// Tokens held before a handoff reserved them all.
    prior: u16,
}

/// Most bundles in flight at once on one link (see [`Engine::next_alongside`]).
pub const BATCH: usize = 4;

/// Bundles learned to be at a peer during one contact (beyond its hello summary).
const LEARNED: usize = 64;

#[derive(Debug, Clone)]
struct Peer {
    id: NodeId,
    link: LinkProfile,
    env: Option<Envelope>,
    summary: Summary,
    /// The summary before it on this link, and the number the next settled bundle had
    /// when the last was checked (see [`Engine::receipts_due`]).
    earlier: Option<Summary>,
    checked: u32,
    learned: Vec<u64, LEARNED>,
    in_flight: Vec<InFlight, BATCH>,
    leaf: bool,
    channels: Vec<u32, CHANNELS>,
    /// Bundles sent on this link so far, by the neighbour they came from, for fair
    /// service order within a tier.
    served: Vec<(Option<NodeId>, u16), SERVED>,
    /// Bundles that failed on this link, held back so the others get their turn.
    deferred: Vec<Deferred, DEFERRED>,
    /// The peer answers on this link (see [`Engine::set_answering`]).
    answering: bool,
    /// Its hello said it reads the plain summary hash only.
    plain_only: bool,
    /// Bundles whose receipts were handed to it on this link.
    told: Ring<TOLD>,
}

/// A bundle held back from one link after failing on it (see [`Engine::defer`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deferred {
    /// The bundle.
    pub id: BundleId,
    /// Failed transfers in a row on this link.
    pub failures: u8,
    /// Not offered on this link before this time.
    pub until: Timestamp,
    /// The peer refused it: not offered on this link again while the link is up.
    pub refused: bool,
}

/// Bundles remembered per link as having failed on it.
pub const DEFERRED: usize = 16;
/// Hold-back after a bundle's first failure on a link; it doubles with each failure.
pub const DEFER_BASE_MS: u64 = 30_000;
/// Longest hold-back after failures.
pub const DEFER_MAX_MS: u64 = 30 * 60_000;

/// Why a transfer failed, for [`Engine::defer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// No answer: lost, or too slow. Held back for a while, longer each time.
    NoAnswer,
    /// The peer answered that it will not take it (refused, expired, invalid).
    Refused,
}

/// Own bundles remembered as not yet sent to anyone.
const UNSENT: usize = 32;

/// Distinct upstream neighbours tracked per link for fair service order.
const SERVED: usize = 16;

impl Peer {
    fn held_back(&self, id: &BundleId, now: Timestamp) -> bool {
        self.deferred
            .iter()
            .any(|d| d.id == *id && (d.refused || now < d.until))
    }

    fn served(&self, via: Option<NodeId>) -> u16 {
        self.served
            .iter()
            .find(|(v, _)| *v == via)
            .map_or(0, |(_, n)| *n)
    }

    fn note_served(&mut self, via: Option<NodeId>) {
        if let Some(e) = self.served.iter_mut().find(|(v, _)| *v == via) {
            e.1 = e.1.saturating_add(1);
        } else if self.served.push((via, 1)).is_err() {
            // Forget the least served; it only loses a little priority.
            if let Some(e) = self.served.iter_mut().min_by_key(|(_, n)| *n) {
                *e = (via, 1);
            }
        }
    }

    fn knows(&self, d: u64) -> bool {
        self.summary.contains(d) || self.learned.contains(&d)
    }

    fn learn(&mut self, d: u64) {
        if !self.learned.contains(&d) && self.learned.push(d).is_err() {
            // Forget the oldest; at worst the peer is offered a duplicate it refuses.
            self.learned.remove(0);
            let _ = self.learned.push(d);
        }
    }
}

/// Receipts due to one neighbour at once (see [`Engine::receipts_due`]).
pub const RECEIPTS: usize = 32;

/// Bundles delivered here that a summary lists when it has no room for all.
const DELIVERED_LISTED: usize = 64;

/// Receipts remembered per link as handed over.
const TOLD: usize = 64;

/// A bundle for one node that is known to have reached it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Settled {
    id: BundleId,
    digest: u64,
    dst: NodeId,
    expires: Timestamp,
    /// How many were settled before it.
    number: u32,
}

/// Fixed-size ring of delivered-bundle digests.
#[derive(Debug, Clone)]
struct Ring<const N: usize> {
    buf: List<u64, N>,
    next: usize,
}

impl<const N: usize> Ring<N> {
    const fn new() -> Self {
        Self {
            buf: List::new(),
            next: 0,
        }
    }

    fn contains(&self, d: u64) -> bool {
        self.buf.contains(&d)
    }

    /// The `k` pushed last.
    fn latest(&self, k: usize) -> impl Iterator<Item = u64> + '_ {
        let n = self.buf.len();
        // While it fills, `next` stays 0 and the last one is at the end.
        let end = self.next + n;
        (0..k.min(n)).map(move |i| self.buf[(end - 1 - i) % n])
    }

    fn push(&mut self, d: u64) {
        if N == 0 {
            return;
        }
        if self.buf.push(d).is_err() {
            self.buf[self.next] = d;
            self.next = (self.next + 1) % N;
        }
    }
}

/// Store-carry-forward engine holding at most `N` bundles and `PEERS` open contacts.
#[derive(Debug, Clone)]
pub struct Engine<P, const N: usize, const PEERS: usize> {
    me: NodeId,
    reg: RegProfile,
    policy: P,
    store: Store<N>,
    peers: List<Peer, PEERS>,
    delivered: Ring<N>,
    /// Bundles known to have reached their destination, oldest first.
    settled: List<Settled, N>,
    /// Last call of [`Engine::tick`].
    ticked: Option<Timestamp>,
    settled_ever: u32,
    next_seq: u32,
    police: Police<64>,
    credentialed: bool,
    mode: ModeState,
    leaf: bool,
    legal: LegalMatrix,
    routing: RoutingMatrix,
    channels: Vec<u32, CHANNELS>,
    /// (digest, expiry) of cancelled bundles.
    tombstones: Vec<Tombstone, TOMBSTONES>,
    tombstones_refused: u32,
    /// Digests of own bundles not yet sent to anyone, oldest first: no neighbour can
    /// hold one, whatever its summary seems to say.
    unsent: Vec<u64, UNSENT>,
    /// The salt of the last salted summary; 0 before the first.
    salt: u8,
}

impl<P: ForwardingPolicy, const N: usize, const PEERS: usize> Engine<P, N, PEERS> {
    /// New engine for node `me`.
    pub fn new(me: NodeId, reg: RegProfile, policy: P) -> Self {
        Self {
            me,
            reg,
            policy,
            store: Store::default(),
            peers: List::new(),
            delivered: Ring::new(),
            settled: List::new(),
            ticked: None,
            settled_ever: 0,
            next_seq: 0,
            police: Police::default(),
            credentialed: false,
            mode: ModeState::new(ModeConfig::default(), reg.mode),
            leaf: false,
            legal: LegalMatrix::BASELINE,
            routing: RoutingMatrix::NEUTRAL,
            channels: Vec::new(),
            tombstones: Vec::new(),
            tombstones_refused: 0,
            unsent: Vec::new(),
            salt: 0,
        }
    }

    /// This node.
    pub fn id(&self) -> NodeId {
        self.me
    }

    /// This node's licence profile and role.
    pub fn reg(&self) -> &RegProfile {
        &self.reg
    }

    /// Change mesh mode or role at runtime.
    pub fn set_reg(&mut self, reg: RegProfile) {
        // `reg.mode` is the configured mode; a declaration in force overrides it at
        // the next hello, bundle or tick.
        self.mode.set_base(reg.mode);
        self.reg = reg;
    }

    /// The routing policy.
    pub fn policy(&self) -> &P {
        &self.policy
    }

    /// The routing policy, mutably.
    pub fn policy_mut(&mut self) -> &mut P {
        &mut self.policy
    }

    /// The bundle store.
    pub fn store(&self) -> &Store<N> {
        &self.store
    }

    /// Change policing settings.
    pub fn set_policing(&mut self, cfg: Policing) {
        self.store.set_fair(cfg.enabled && cfg.per_neighbour);
        self.police.cfg = cfg;
    }

    /// What policing has done so far.
    pub fn police_stats(&self) -> PoliceStats {
        self.police.stats
    }

    /// Whether this node's key holds a responder credential.
    pub fn set_credentialed(&mut self, yes: bool) {
        self.credentialed = yes;
    }

    /// Store a bundle built elsewhere as if this node had originated it, for
    /// example one handed over by a local application gateway. Applies the same
    /// tier rules as received bundles.
    pub fn inject(&mut self, mut meta: BundleMeta, now: Timestamp) -> Result<(), Error> {
        self.police.check(&mut meta, None, now);
        match self.store.insert(meta, now) {
            Insert::Stored | Insert::StoredEvicting(_) => Ok(()),
            Insert::Duplicate | Insert::Rejected => Err(Error::StoreFull),
        }
    }

    /// Drop a held bundle without sending it anywhere.
    pub fn discard(&mut self, id: &BundleId) -> Option<BundleMeta> {
        self.store.remove(id)
    }

    /// Bundle `id`, held here, has reached its destination: the caller holds a receipt
    /// that only the destination can have made. Drops the copy and returns it. Until it
    /// would have expired, the bundle is refused as a duplicate, and
    /// [`Engine::receipts_due`] names the neighbours' copies that can go too.
    ///
    /// `None`, and nothing changes, if the bundle is not held or is for a channel (one
    /// member having it says nothing of the others).
    pub fn settle(&mut self, id: &BundleId) -> Option<BundleMeta> {
        let m = *self.store.get(id)?;
        let dst = m.dst.node()?;
        self.store.remove(id);
        self.note_settled(&m, dst);
        Some(m)
    }

    fn note_settled(&mut self, m: &BundleMeta, dst: NodeId) {
        let digest = m.id.digest();
        if N == 0 || self.is_settled(&m.id) {
            return;
        }
        if self.settled.is_full() {
            // Forget the oldest: at worst a copy still about is carried once more.
            self.settled.remove(0);
        }
        let _ = self.settled.push(Settled {
            id: m.id,
            digest,
            dst,
            expires: m.expires(),
            number: self.settled_ever,
        });
        self.settled_ever = self.settled_ever.saturating_add(1);
    }

    /// Whether bundle `id` is known to have reached its destination and would not have
    /// expired yet.
    #[must_use]
    pub fn is_settled(&self, id: &BundleId) -> bool {
        self.settled.iter().any(|s| s.id == *id)
    }

    /// Bundles known to have reached their destination, oldest first.
    pub fn settled(&self) -> impl Iterator<Item = BundleId> + '_ {
        self.settled.iter().map(|s| s.id)
    }

    /// `peer` holds the receipt of bundle `id`: do not hand it over again.
    pub fn receipt_told(&mut self, peer: NodeId, id: &BundleId) {
        let d = id.digest();
        for p in self.peers.iter_mut().filter(|p| p.id == peer) {
            if !p.told.contains(d) {
                p.told.push(d);
            }
        }
    }

    /// Settled bundles that `peer` still carries, by its last hello: hand it their
    /// receipts over `carrier` now, so that it stops carrying them. Call it after
    /// each hello, and for bundles just settled. At most `max` (and [`RECEIPTS`]), latest first, each once per contact.
    /// If one is lost, the peer offers the bundle again and gets the receipt with the
    /// answer.
    ///
    /// A summary matches falsely now and then, which adds up over many settled bundles.
    /// One listing is enough for a bundle not yet compared with this peer's hellos; one
    /// that an earlier hello did not list needs two hellos in a row.
    pub fn receipts_due(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        max: usize,
    ) -> Vec<BundleId, RECEIPTS> {
        let mut due = Vec::new();
        let Some(i) = self.slot(peer, carrier) else {
            return due;
        };
        let p = &mut self.peers[i];
        for s in self.settled.iter().rev() {
            if due.len() >= max.min(RECEIPTS) {
                break;
            }
            let listed = p.learned.contains(&s.digest)
                || p.summary.contains(s.digest)
                    && (s.number >= p.checked
                        || p.earlier.as_ref().is_some_and(|e| e.contains(s.digest)));
            // The destination lists what it has received, and needs no telling.
            if listed && s.dst != peer && !p.told.contains(s.digest) {
                p.told.push(s.digest);
                let _ = due.push(s.id);
            }
        }
        p.checked = self.settled_ever;
        due
    }

    /// Limit the store to `limit` bundles (at most `N`).
    pub fn set_store_limit(&mut self, limit: usize, now: Timestamp) {
        self.store.set_limit(limit, now);
    }

    /// Create and store a new bundle from this node.
    #[allow(clippy::too_many_arguments)]
    pub fn originate(
        &mut self,
        dst: Destination,
        class: MessageClass,
        tier: Priority,
        protection: Protection,
        size: u32,
        lifetime_ms: Option<u64>,
        now: Timestamp,
    ) -> Result<BundleMeta, Error> {
        self.originate_with(
            dst,
            class,
            tier,
            protection,
            size,
            lifetime_ms,
            Originate::default(),
            now,
        )
    }

    /// [`Self::originate`] with a hop limit and an explicit copy budget.
    #[allow(clippy::too_many_arguments)]
    pub fn originate_with(
        &mut self,
        dst: Destination,
        class: MessageClass,
        tier: Priority,
        protection: Protection,
        size: u32,
        lifetime_ms: Option<u64>,
        opts: Originate,
        now: Timestamp,
    ) -> Result<BundleMeta, Error> {
        let rules = class.rules();
        if size > rules.max_size {
            return Err(Error::TooLarge);
        }
        let mut meta = BundleMeta {
            id: BundleId {
                src: self.me,
                seq: self.next_seq,
            },
            dst,
            class,
            tier: class.clamp_tier(tier),
            protection,
            created: now,
            lifetime_ms: lifetime_ms.unwrap_or(rules.default_lifetime_ms),
            size,
            copies: 1,
            hops: 0,
            hop_limit: opts.hop_limit,
            region: opts.region,
            backboned: false,
            label: opts.label,
            auth: if self.credentialed {
                Auth::Credentialed
            } else {
                Auth::Signed
            },
        };
        if class.rules().max_tier == Priority::Responder
            && matches!(
                class,
                MessageClass::ResponderOps | MessageClass::SosAck | MessageClass::Bulletin
            )
            && !self.credentialed
        {
            meta.tier = Priority::Civilian;
        }
        meta.copies = opts.copies.unwrap_or_else(|| {
            if meta.dst.channel().is_some() {
                UNLIMITED_COPIES
            } else {
                self.policy.initial_copies(&meta)
            }
        });
        match self.store.insert(meta, now) {
            Insert::Stored | Insert::StoredEvicting(_) => {
                self.next_seq = self.next_seq.wrapping_add(1);
                if self.unsent.is_full() {
                    self.unsent.remove(0);
                }
                let _ = self.unsent.push(meta.id.digest());
                if meta
                    .dst
                    .channel()
                    .is_some_and(|c| self.channels.contains(&c))
                {
                    self.delivered.push(meta.id.digest());
                }
                Ok(meta)
            }
            Insert::Duplicate | Insert::Rejected => Err(Error::StoreFull),
        }
    }

    fn slot(&self, peer: NodeId, carrier: CarrierClass) -> Option<usize> {
        self.peers
            .iter()
            .position(|p| p.id == peer && p.link.carrier == carrier)
    }

    /// Union of the envelopes of the open links to `peer`, skipping slot `except`.
    fn union_env(&self, peer: NodeId, except: Option<usize>) -> Option<Envelope> {
        self.peers
            .iter()
            .enumerate()
            .filter(|(i, p)| p.id == peer && Some(*i) != except)
            .filter_map(|(_, p)| p.env)
            .reduce(|a, b| a.union(&b))
    }

    /// A contact with `peer` came up over `link`. Send the returned hello to the peer
    /// over that link. A node may have several links to the same peer, one per
    /// carrier class; each is a separate contact.
    pub fn contact_up(
        &mut self,
        peer: NodeId,
        link: LinkProfile,
        now: Timestamp,
    ) -> Result<Hello<P::Gossip>, Error> {
        if let Some(i) = self.slot(peer, link.carrier) {
            let p = &mut self.peers[i];
            p.link = link;
            p.env = None;
            p.served.clear();
        } else {
            self.peers
                .push(Peer {
                    id: peer,
                    link,
                    env: None,
                    summary: Summary::default(),
                    earlier: None,
                    checked: 0,
                    learned: Vec::new(),
                    in_flight: Vec::new(),
                    leaf: false,
                    channels: Vec::new(),
                    served: Vec::new(),
                    deferred: Vec::new(),
                    answering: false,
                    plain_only: false,
                    told: Ring::new(),
                })
                .map_err(|_| Error::TooManyPeers)?;
        }
        Ok(self.make_hello(false, link.carrier, now))
    }

    /// A fresh hello for an open link, to send periodically while a contact lasts
    /// (RFC 6693 likewise keeps updating predictability during long contacts). The
    /// receiver treats it as a renewed encounter and refreshes its summary of us.
    pub fn refresh_hello(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        now: Timestamp,
    ) -> Option<Hello<P::Gossip>> {
        self.slot(peer, carrier)?;
        Some(self.make_hello(true, carrier, now))
    }

    /// What this node holds or has had, for a hello over `carrier`.
    ///
    /// A slow link gets at most [`bloom::SLOW_BYTES`]. A store too large for that is
    /// listed in the order in which a neighbour would offer the same bundles (tier, then
    /// earliest expiry), as far as there is room: the others cost a repeat at worst, and
    /// only once the neighbour has nothing better to send.
    fn summary(&self, salt: u8, carrier: CarrierClass) -> Summary {
        let slow = self
            .peers
            .iter()
            .any(|p| p.link.carrier == carrier && p.link.is_slow());
        let max = if slow {
            bloom::SLOW_BYTES
        } else {
            bloom::MAX_BYTES
        };
        let room = bloom::room(max) - self.tombstones.len();
        let all = self.store.len() + self.delivered.buf.len();
        let recent = if all <= room {
            self.delivered.buf.len()
        } else {
            self.delivered.buf.len().min(DELIVERED_LISTED)
        };
        let last = self.store.last_offered(room - recent);
        Summary::build_within(
            max,
            salt,
            all.min(room) + self.tombstones.len(),
            self.store
                .iter_with_digest()
                .filter(|(m, _)| last.is_none_or(|l| (m.tier as u8, m.expires()) <= l))
                .map(|(_, d)| d)
                .chain(self.delivered.latest(recent))
                .chain(self.tombstones.iter().map(|t| t.id.digest())),
        )
    }

    fn make_hello(
        &mut self,
        refresh: bool,
        carrier: CarrierClass,
        now: Timestamp,
    ) -> Hello<P::Gossip> {
        self.tombstones.retain(|t| t.expires > now);
        // One hello may go to every peer on the link, so one that reads the plain hash
        // only decides for all: it would take a salted summary for an empty one and
        // send everything again. A peer not heard yet is taken to read salts.
        let plain = self
            .peers
            .iter()
            .any(|p| p.link.carrier == carrier && p.plain_only);
        let salt = if plain {
            0
        } else {
            // 1 to 255, another in each hello.
            self.salt = self.salt.checked_add(1).unwrap_or(1);
            self.salt
        };
        Hello {
            node: self.me,
            reg: self.reg,
            knows: self.summary(salt, carrier),
            reads_salted: true,
            gossip: self.policy.gossip(now),
            refresh,
            decl: self.mode.advertise(now),
            leaf: self.leaf,
            tombstones: self.tombstones.clone(),
            channels: self.channels.clone(),
        }
    }

    /// Size of a hello on the wire, for overhead accounting.
    pub fn hello_wire_len(&self, h: &Hello<P::Gossip>) -> usize {
        // node id + reg flags + summary salt + summary length + summary + gossip.
        16 + 1
            + 1
            + 2
            + h.knows.wire_len()
            + h.gossip
                .as_ref()
                .map_or(0, |g| self.policy.gossip_wire_len(g))
            + h.decl.map_or(0, |d| d.wire_len())
            + if h.tombstones.is_empty() {
                0
            } else {
                1 + Tombstone::WIRE_LEN * h.tombstones.len()
            }
            + if h.channels.is_empty() {
                0
            } else {
                1 + 4 * h.channels.len()
            }
    }

    /// The peer's hello arrived over the link of class `carrier`; that link is now
    /// open for bundles.
    pub fn on_hello(
        &mut self,
        hello: &Hello<P::Gossip>,
        carrier: CarrierClass,
        now: Timestamp,
    ) -> Result<(), Error> {
        if let Some(d) = &hello.decl {
            self.mode.merge(d, now);
        }
        for t in &hello.tombstones {
            self.bury(*t, now);
        }
        self.sync_mode(now);
        let reg = self.reg;
        let i = self.slot(hello.node, carrier).ok_or(Error::UnknownPeer)?;
        let before = self.union_env(hello.node, Some(i));
        let p = &mut self.peers[i];
        let env = envelope_in(&self.legal, &p.link, &reg, &hello.reg);
        p.env = Some(env);
        p.earlier = Some(core::mem::replace(&mut p.summary, hello.knows.clone()));
        p.plain_only = !hello.reads_salted;
        p.learned.clear();
        p.leaf = hello.leaf;
        p.channels.clone_from(&hello.channels);
        let after = before.map_or(env, |b| b.union(&env));
        if hello.refresh {
            // A renewed encounter over everything currently open to this peer.
            self.policy.on_contact_up(hello.node, &after, None, now);
            if let Some(g) = &hello.gossip {
                self.policy.on_gossip(hello.node, g, now);
            }
            return Ok(());
        }
        if before != Some(after) {
            self.policy
                .on_contact_up(hello.node, &after, before.as_ref(), now);
        }
        if before.is_none() {
            if let Some(g) = &hello.gossip {
                self.policy.on_gossip(hello.node, g, now);
            }
        }
        Ok(())
    }

    /// The contact with `peer` over `carrier` ended. A transmission in flight on it is
    /// lost.
    pub fn contact_down(&mut self, peer: NodeId, carrier: CarrierClass, now: Timestamp) {
        if let Some(pos) = self.slot(peer, carrier) {
            let p = self.peers.swap_remove(pos);
            for f in &p.in_flight {
                self.release(f);
            }
            if !self.peers.iter().any(|q| q.id == peer) {
                self.policy.on_contact_down(peer, now);
            }
        }
    }

    /// Number of open links.
    pub fn open_contacts(&self) -> usize {
        self.peers.len()
    }

    /// The next bundle to send to `peer` over `carrier`, if that link is open and idle
    /// and there is one.
    pub fn next_for(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        now: Timestamp,
    ) -> Option<Offer> {
        self.next_for_tier(peer, carrier, Priority::Civilian, now)
    }

    /// [`Engine::next_for`], considering only bundles of tier `tier` or more urgent:
    /// for a link that is backing off, which SOS traffic may still use.
    pub fn next_for_tier(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        tier: Priority,
        now: Timestamp,
    ) -> Option<Offer> {
        let si = self.slot(peer, carrier)?;
        if !self.peers[si].in_flight.is_empty() {
            return None;
        }
        self.pick(si, tier, u32::MAX, now, None, None)
    }

    /// As [`Engine::next_for_tier`], but only a bundle whose destination is `peer`
    /// itself or one of `keeps_for`, the nodes that `peer` holds mail for: for a link
    /// that is not to carry anything else. A bundle left with `peer` that way goes with
    /// one copy, which `peer` can only deliver. It costs this node no copies, and the
    /// policy is not asked.
    pub fn next_for_peer_or_kept(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        tier: Priority,
        keeps_for: &[NodeId],
        now: Timestamp,
    ) -> Option<Offer> {
        let si = self.slot(peer, carrier)?;
        if !self.peers[si].in_flight.is_empty() {
            return None;
        }
        self.pick(si, tier, u32::MAX, now, None, Some(keeps_for))
    }

    /// Another bundle to send to `peer` over `carrier` together with those already in
    /// flight there, of tier `tier` or more urgent and with a payload of at most
    /// `max_size` bytes. At most [`BATCH`] are in flight on a link.
    pub fn next_alongside(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        tier: Priority,
        max_size: u32,
        now: Timestamp,
    ) -> Option<Offer> {
        let si = self.slot(peer, carrier)?;
        if self.peers[si].in_flight.is_full() {
            return None;
        }
        self.pick(si, tier, max_size, now, None, None)
    }

    /// Bundle `id`, already on its way to another neighbour, for `peer` over `carrier`
    /// too, if that link is open and idle and the peer should have it: for a frame that
    /// several neighbours take at once. It is then in flight on this link as well, and
    /// finishes there on its own ([`Engine::tx_done`]).
    pub fn also_for(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        id: BundleId,
        now: Timestamp,
    ) -> Option<Offer> {
        let si = self.slot(peer, carrier)?;
        if !self.peers[si].in_flight.is_empty() {
            return None;
        }
        self.pick(si, Priority::Civilian, u32::MAX, now, Some(id), None)
    }

    /// The best bundle for the link in slot `si`, or `only` that one if it may go; with
    /// `keeps_for`, only one for that peer or for those nodes. It is now in flight there.
    fn pick(
        &mut self,
        si: usize,
        tier: Priority,
        max_size: u32,
        now: Timestamp,
        only: Option<BundleId>,
        keeps_for: Option<&[NodeId]>,
    ) -> Option<Offer> {
        let me = self.me;
        let reg = self.reg;
        let p = &self.peers[si];
        let peer = p.id;
        let env = p.env?;
        let ctx = Ctx {
            me,
            peer,
            env: &env,
            now,
        };
        let busy_elsewhere = |id: &BundleId| {
            self.peers
                .iter()
                .any(|q| q.id == peer && q.in_flight.iter().any(|f| f.id == *id))
        };
        // (ordering key, offer, tokens given, handoff, upstream neighbour)
        type Candidate = (
            (u8, bool, u8, u16, u8, Timestamp),
            Offer,
            u16,
            bool,
            Option<NodeId>,
        );
        let mut best: Option<Candidate> = None;
        let renewal = self.policy.renewal();
        for ((m, d), via) in self.store.iter_with_digest().zip(self.store.vias()) {
            let left = keeps_for.is_some_and(|k| m.dst.node().is_some_and(|n| k.contains(&n)));
            if only.is_some_and(|id| id != m.id)
                || (keeps_for.is_some() && !left && !m.dst.is(peer))
            {
                continue;
            }
            if m.is_expired(now) || m.copies == 0 || busy_elsewhere(&m.id) {
                continue;
            }
            // A summary now and then matches a bundle the peer lacks.
            if p.knows(d) && !self.unsent.contains(&d) {
                continue;
            }
            if m.tier > tier || m.size > max_size || p.held_back(&m.id, now) {
                continue;
            }
            if m.hop_limit != 0 && m.hops >= m.hop_limit {
                continue;
            }
            let adm = admit(m, &env, &reg);
            if !adm.is_allowed() {
                continue;
            }
            let route = self.routing.rule(reg.mode, env.carrier, m.tier);
            if !route.enabled {
                continue;
            }
            // Over the carrier's size cap: held for a contact on a better carrier.
            if route
                .size_cap(p.link.bitrate_bps, &p.link.air)
                .is_some_and(|cap| m.size > cap)
            {
                continue;
            }
            let delivery =
                m.dst.is(peer) || m.dst.channel().is_some_and(|c| p.channels.contains(&c));
            if !delivery && m.tier != Priority::Sos && self.goes_direct(m, now) {
                continue;
            }
            let mut handoff = false;
            if !delivery && (p.leaf || (self.leaf && m.id.src != me)) {
                continue;
            }
            let give = if m.dst.channel().is_some() && !self.leaf {
                // Fan-out spreads by its own copy budget, not by the unicast policy,
                // whose delivery estimates are per node and mean nothing for a group.
                // Members hand the bundle on to members they meet even with one token.
                if m.copies == UNLIMITED_COPIES {
                    UNLIMITED_COPIES
                } else if m.copies > 1 {
                    m.copies / 2
                } else if delivery {
                    0
                } else {
                    continue;
                }
            } else if delivery || left {
                0
            } else if self.leaf {
                // A leaf hands its own bundles, with every copy, to the first relay.
                handoff = true;
                if m.copies == UNLIMITED_COPIES {
                    1
                } else {
                    m.copies
                }
            } else {
                match self.policy.decide(m, &ctx) {
                    Forward::No => continue,
                    Forward::Handoff => {
                        handoff = true;
                        if m.copies == UNLIMITED_COPIES {
                            1
                        } else {
                            m.copies
                        }
                    }
                    Forward::Replicate { give } if m.copies == UNLIMITED_COPIES => give,
                    Forward::Replicate { give } => {
                        let g = give.min(m.copies.saturating_sub(1));
                        if g == 0 {
                            continue;
                        }
                        g
                    }
                }
            };
            // Tier first, then deliveries before relays, then bundles renewed less often
            // (so that second tries never hold up first ones), then the upstream neighbour
            // served least on this link (round-robin, so one flooding neighbour cannot
            // monopolise a contact), then carrier preference, then earliest expiry.
            let served = if self.police.cfg.enabled && self.police.cfg.per_neighbour {
                p.served(via)
            } else {
                0
            };
            let key = (
                m.tier as u8,
                !delivery,
                renewal.map_or(0, |r| r.count(m.created, now)),
                served,
                route.preference,
                m.expires(),
            );
            if best.as_ref().is_some_and(|(k, _, _, _, _)| *k <= key) {
                continue;
            }
            let mut out = *m;
            out.hops = out.hops.saturating_add(1);
            out.backboned |= self.policy.backbone_hop(peer, env.carrier);
            if m.copies != UNLIMITED_COPIES {
                out.copies = if give == 0 { 1 } else { give };
            }
            best = Some((
                key,
                Offer {
                    meta: out,
                    delivery,
                    as_plaintext: adm == Admission::AllowedAsPlaintext,
                },
                give,
                handoff,
                via,
            ));
        }
        let (_, offer, give, handoff, via) = best?;
        self.peers[si].note_served(via);
        let d = offer.meta.id.digest();
        self.unsent.retain(|u| *u != d);
        let mut prior = 0;
        // Reserve the tokens now, so concurrent contacts cannot hand out the same ones.
        if give > 0 || handoff {
            if let Some(m) = self.store.get_mut(&offer.meta.id) {
                prior = m.copies;
                if handoff {
                    m.copies = 0;
                } else if m.copies != UNLIMITED_COPIES {
                    m.copies -= give;
                }
            }
        }
        // The callers checked that there is room.
        let _ = self.peers[si].in_flight.push(InFlight {
            id: offer.meta.id,
            give,
            delivery: offer.delivery,
            handoff,
            prior,
        });
        Some(offer)
    }

    /// Return tokens reserved for a transfer that did not happen.
    fn release(&mut self, f: &InFlight) {
        if f.give == 0 && !f.handoff {
            return;
        }
        if let Some(m) = self.store.get_mut(&f.id) {
            if f.handoff {
                m.copies = f.prior;
            } else if m.copies != UNLIMITED_COPIES {
                m.copies = m.copies.saturating_add(f.give);
            }
        }
    }

    fn learn_all(&mut self, peer: NodeId, d: u64) {
        for p in self.peers.iter_mut().filter(|p| p.id == peer) {
            p.learn(d);
        }
    }

    /// Bundle `id` failed on the link to `peer` over `carrier`: hold it back there so
    /// that the link's other bundles get their turn. After no answer it is held back
    /// for [`DEFER_BASE_MS`], doubling with each failure in a row up to
    /// [`DEFER_MAX_MS`]; once refused, it is not offered on that link again until the
    /// link goes down. Call it as well as [`Engine::tx_done`]. Returns the failures in a
    /// row so far.
    pub fn defer(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        id: BundleId,
        why: Failure,
        now: Timestamp,
    ) -> u8 {
        let Some(i) = self.slot(peer, carrier) else {
            return 0;
        };
        let p = &mut self.peers[i];
        // Entries for bundles no longer held are of no use.
        let store = &self.store;
        p.deferred.retain(|d| store.contains(&d.id));
        let pos = match p.deferred.iter().position(|d| d.id == id) {
            Some(pos) => pos,
            None => {
                if p.deferred.is_full() {
                    // Forget the entry that would be offered soonest anyway.
                    if let Some(old) = p
                        .deferred
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, d)| (d.refused, d.until))
                        .map(|(i, _)| i)
                    {
                        p.deferred.swap_remove(old);
                    }
                }
                let _ = p.deferred.push(Deferred {
                    id,
                    failures: 0,
                    until: now,
                    refused: false,
                });
                p.deferred.len() - 1
            }
        };
        let d = &mut p.deferred[pos];
        d.failures = d.failures.saturating_add(1);
        match why {
            Failure::Refused => d.refused = true,
            Failure::NoAnswer => {
                let wait = (DEFER_BASE_MS << u32::from(d.failures - 1).min(16)).min(DEFER_MAX_MS);
                d.until = Timestamp(now.0.saturating_add(wait));
            }
        }
        d.failures
    }

    /// Whether `peer` answers what is sent to it over `carrier`. While it does, bundles
    /// for it wait for that link, and no copies of them go to other neighbours: on a
    /// shared channel those copies would compete with the delivery itself. A bundle
    /// held back on the link (see [`Engine::defer`]), or that may not or cannot go on
    /// it, is still copied to others, and so is every SOS. Off until set.
    pub fn set_answering(&mut self, peer: NodeId, carrier: CarrierClass, answering: bool) {
        if let Some(i) = self.slot(peer, carrier) {
            self.peers[i].answering = answering;
        }
    }

    /// `m` can go straight to its destination, over a link where it answers.
    fn goes_direct(&self, m: &BundleMeta, now: Timestamp) -> bool {
        self.peers.iter().any(|p| {
            let Some(env) = p.env.filter(|_| p.answering && m.dst.is(p.id)) else {
                return false;
            };
            let route = self.routing.rule(self.reg.mode, env.carrier, m.tier);
            !p.held_back(&m.id, now)
                && admit(m, &env, &self.reg).is_allowed()
                && route.enabled
                && route
                    .size_cap(p.link.bitrate_bps, &p.link.air)
                    .is_none_or(|cap| m.size <= cap)
        })
    }

    /// Offer `peer` at once what was held back because it did not answer: the contact
    /// moved to another link, and the failures were the old one's.
    pub fn retry_unanswered(&mut self, peer: NodeId, carrier: CarrierClass, now: Timestamp) {
        if let Some(i) = self.slot(peer, carrier) {
            for d in self.peers[i].deferred.iter_mut().filter(|d| !d.refused) {
                d.until = now;
            }
        }
    }

    /// The bundles held back on the link to `peer` over `carrier`.
    #[must_use]
    pub fn deferred(&self, peer: NodeId, carrier: CarrierClass) -> &[Deferred] {
        self.slot(peer, carrier)
            .map_or(&[], |i| self.peers[i].deferred.as_slice())
    }

    /// The transmission started by the last [`Engine::next_for`] to `peer` over
    /// `carrier` finished. Bundles sent with it ([`Engine::next_alongside`]) finish
    /// with the same outcome, unless settled before with [`Engine::tx_done_for`].
    pub fn tx_done(&mut self, peer: NodeId, carrier: CarrierClass, ok: bool, now: Timestamp) {
        while let Some(id) = self
            .slot(peer, carrier)
            .and_then(|i| self.peers[i].in_flight.first())
            .map(|f| f.id)
        {
            self.tx_done_for(peer, carrier, id, ok, now);
        }
    }

    /// The transmission of bundle `id` to `peer` over `carrier` finished; others in
    /// flight there stay so.
    pub fn tx_done_for(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        id: BundleId,
        ok: bool,
        now: Timestamp,
    ) {
        let Some(i) = self.slot(peer, carrier) else {
            return;
        };
        let Some(pos) = self.peers[i].in_flight.iter().position(|f| f.id == id) else {
            return;
        };
        let f = self.peers[i].in_flight.remove(pos);
        if !ok {
            self.release(&f);
            return;
        }
        self.peers[i].deferred.retain(|d| d.id != f.id);
        let d = f.id.digest();
        self.learn_all(peer, d);
        self.policy.on_sent(&f.id, peer, carrier, now);
        let fanout = self
            .store
            .get(&f.id)
            .is_some_and(|m| m.dst.channel().is_some());
        if f.delivery && fanout {
            // One member has it; the others may not. Keep carrying it.
        } else if f.delivery {
            // The destination has it: this copy has done its job.
            self.store.remove(&f.id);
            if !self.is_settled(&f.id) {
                self.delivered.push(d);
            }
        } else if f.handoff {
            // Custody moved to the peer.
            self.store.remove(&f.id);
        }
    }

    /// A bundle arrived from `from`.
    pub fn receive(&mut self, from: NodeId, mut meta: BundleMeta, now: Timestamp) -> Received {
        let d = meta.id.digest();
        self.learn_all(from, d);
        if meta.is_expired(now) {
            return Received::Expired;
        }
        if meta.tier != Priority::Sos && self.tombstones.iter().any(|t| t.id == meta.id) {
            return Received::Rejected;
        }
        if let Some(c) = meta.dst.channel() {
            if self.channels.contains(&c) {
                if self.delivered.contains(d) || self.store.contains(&meta.id) {
                    return Received::DuplicateDelivery;
                }
                // Deliver locally and keep carrying it for the other members.
                self.delivered.push(d);
                self.police.check(&mut meta, Some(from), now);
                if !self.leaf {
                    if self.police.cfg.enabled {
                        self.enforce_quota(&meta, now);
                    }
                    let _ = self.store.insert_via(meta, Some(from), now);
                }
                return Received::Delivered;
            }
        }
        if meta.dst.is(self.me) {
            if self.delivered.contains(d) {
                return Received::DuplicateDelivery;
            }
            self.delivered.push(d);
            self.note_settled(&meta, self.me);
            self.note_sos(&meta, from, now);
            return Received::Delivered;
        }
        if self.delivered.contains(d) || self.store.contains(&meta.id) || self.is_settled(&meta.id)
        {
            return Received::Duplicate;
        }
        if self.leaf {
            // Leaves carry nothing for others.
            return Received::Rejected;
        }
        self.police.check(&mut meta, Some(from), now);
        self.note_sos(&meta, from, now);
        if self.police.cfg.enabled {
            self.enforce_quota(&meta, now);
        }
        match self.store.insert_via(meta, Some(from), now) {
            Insert::Stored => Received::Stored,
            Insert::StoredEvicting(v) => Received::StoredEvicting(v),
            Insert::Duplicate => Received::Duplicate,
            Insert::Rejected => Received::Rejected,
        }
    }

    /// Make room if `meta`'s sender already holds its quota of this tier here.
    fn enforce_quota(&mut self, meta: &BundleMeta, _now: Timestamp) {
        let quota = self.police.quota(meta.auth, self.store.limit());
        let mut count = 0usize;
        let mut oldest: Option<(Timestamp, BundleId)> = None;
        for m in self.store.iter() {
            if m.id.src == meta.id.src && m.tier == meta.tier {
                count += 1;
                if oldest.is_none_or(|(t, _)| m.created < t) {
                    oldest = Some((m.created, m.id));
                }
            }
        }
        if count >= quota {
            if let Some((_, id)) = oldest {
                self.store.remove(&id);
                self.police.stats.quota_evictions += 1;
            }
        }
    }

    /// Purge expired bundles, calling `f` on each, and renew the copies of those under way
    /// when the policy says so ([`ForwardingPolicy::renewal`]).
    pub fn tick(&mut self, now: Timestamp, f: impl FnMut(&BundleMeta)) {
        self.store.purge_expired(now, f);
        // A leaf has handed its bundles to a relay, which renews them.
        if let (Some(r), Some(last), false) = (self.policy.renewal(), self.ticked, self.leaf) {
            for m in self.store.iter_mut() {
                if m.dst.node().is_some() && r.count(m.created, now) > r.count(m.created, last) {
                    m.copies = m.copies.max(r.copies);
                }
            }
        }
        self.ticked = Some(now);
        self.settled.retain(|s| s.expires > now);
        self.sync_mode(now);
    }

    /// Subscribe to a channel: bundles to it are delivered here and still carried on.
    pub fn join_channel(&mut self, channel: u32) -> Result<(), Error> {
        if !self.channels.contains(&channel) {
            self.channels
                .push(channel)
                .map_err(|_| Error::TooManyChannels)?;
        }
        Ok(())
    }

    /// Unsubscribe from a channel.
    pub fn leave_channel(&mut self, channel: u32) {
        self.channels.retain(|c| *c != channel);
    }

    /// Cancel a bundle this node originated (an SOS resolved, a bulletin replaced by a
    /// newer version). It is dropped here, and a tombstone spreads on hellos so other
    /// nodes drop it and stop carrying it, until the bundle would have expired anyway.
    /// The crypto layer signs the tombstone with this node's key. SOS bundles cannot be
    /// cancelled: a distress call is closed by an acknowledgement, not withdrawn.
    pub fn cancel(&mut self, id: &BundleId, now: Timestamp) -> bool {
        if id.src != self.me {
            return false;
        }
        let held = self.store.get(id).copied();
        if held.is_some_and(|m| m.tier == Priority::Sos) {
            return false;
        }
        let expires = held.map_or(now.plus_ms(UNKNOWN_TOMBSTONE_MS), |m| m.expires());
        self.bury(
            Tombstone {
                id: *id,
                expires,
                signer: Some(self.me),
            },
            now,
        );
        true
    }

    /// Apply a tombstone: drop the bundle it names and remember it, so the bundle is not
    /// taken back and the news travels on. Ignored unless signed by the bundle's
    /// originator (when policing is on), and never applied to an SOS bundle. Its life
    /// is clamped to the held bundle's expiry, or to a week for a bundle not seen here.
    fn bury(&mut self, mut t: Tombstone, now: Timestamp) {
        if self.police.cfg.enabled && !t.is_authentic() {
            self.tombstones_refused = self.tombstones_refused.saturating_add(1);
            return;
        }
        if t.expires <= now || self.tombstones.iter().any(|x| x.id == t.id) {
            return;
        }
        let held = self.store.get(&t.id).copied();
        if let Some(m) = held {
            if m.tier == Priority::Sos {
                return;
            }
            self.store.remove(&m.id);
            t.expires = t.expires.min(m.expires());
        } else {
            t.expires = t.expires.min(now.plus_ms(UNKNOWN_TOMBSTONE_MS));
        }
        if self.tombstones.is_full() {
            // Forget the one that lapses first.
            if let Some(pos) = self
                .tombstones
                .iter()
                .enumerate()
                .min_by_key(|(_, x)| x.expires)
                .map(|(i, _)| i)
            {
                self.tombstones.swap_remove(pos);
            }
        }
        let _ = self.tombstones.push(t);
    }

    /// Tombstones held and advertised now.
    pub fn tombstones(&self) -> &[Tombstone] {
        &self.tombstones
    }

    /// Channels this node subscribes to.
    pub fn channels(&self) -> &[u32] {
        &self.channels
    }

    /// Sequence number the next originated bundle will get.
    pub fn next_seq(&self) -> u32 {
        self.next_seq
    }

    /// Set the next sequence number. A host that keeps no engine state across restarts
    /// must restore it, or new bundles reuse old ids and peers that remember those ids
    /// treat them as duplicates.
    pub fn set_next_seq(&mut self, seq: u32) {
        self.next_seq = seq;
    }

    /// Tombstones refused because they were not signed by the bundle's originator.
    pub fn tombstones_refused(&self) -> u32 {
        self.tombstones_refused
    }

    /// Set the legal rules (from the regional tables). Links opened from now on use
    /// them; open links pick them up at their next hello.
    pub fn set_legal_matrix(&mut self, legal: LegalMatrix) {
        self.legal = legal;
    }

    /// The legal rules in force.
    pub fn legal_matrix(&self) -> &LegalMatrix {
        &self.legal
    }

    /// Set routing preferences. They apply within the legal envelope, never beyond it.
    pub fn set_routing_matrix(&mut self, routing: RoutingMatrix) {
        self.routing = routing;
    }

    /// Make this node a leaf: it originates and receives its own bundles and relays
    /// nothing. Peers learn this from its hellos.
    pub fn set_leaf(&mut self, leaf: bool) {
        self.leaf = leaf;
    }

    /// Configure mode declarations: threshold, this node's declarer index, and the
    /// local SOS switch.
    pub fn set_mode_config(&mut self, cfg: ModeConfig) {
        self.mode = ModeState::new(cfg, self.reg.mode);
    }

    /// Sign a mode declaration with this node's declarer key; false if it has none.
    /// The signature spreads on hellos and merges with other declarers'.
    pub fn declare(&mut self, epoch: u16, mode: MeshMode, now: Timestamp) -> bool {
        let ok = self.mode.sign(epoch, mode, now);
        self.sync_mode(now);
        ok
    }

    /// The mesh mode in force at this node, and why.
    pub fn mode(&self, now: Timestamp) -> (MeshMode, ModeSource) {
        self.mode.mode(now)
    }

    fn sync_mode(&mut self, now: Timestamp) {
        self.reg.mode = self.mode.mode(now).0;
    }

    /// Count a signed, still-SOS bundle, received from radio neighbour `from`, towards
    /// the local emergency switch. By default only a credentialed sender (anywhere) or
    /// the neighbour an SOS came from directly counts, so self-made keys behind one
    /// radio count once and relayed uncredentialed SOS does not count.
    fn note_sos(&mut self, meta: &BundleMeta, from: NodeId, now: Timestamp) {
        if meta.class != MessageClass::Sos
            || meta.tier != Priority::Sos
            || meta.auth == Auth::Unsigned
        {
            return;
        }
        let witness = if !self.mode.cfg().auto_by_neighbour || meta.auth == Auth::Credentialed {
            Some(meta.id.src)
        } else if meta.hops <= 1 {
            Some(from)
        } else {
            None
        };
        if witness.is_some_and(|w| self.mode.saw_sos(w, now)) {
            self.sync_mode(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Backbone, BackboneParams, Epidemic, SprayAndRenew, SprayAndWait};

    const LF: LinkProfile = LinkProfile {
        carrier: CarrierClass::LicenceFree,
        bitrate_bps: 5_000,
        duty_cycle_permille: 10,
        air: crate::profile::AirCost::NONE,
    };
    const HAM: LinkProfile = LinkProfile {
        carrier: CarrierClass::Amateur,
        bitrate_bps: 1_200,
        duty_cycle_permille: 1000,
        air: crate::profile::AirCost::NONE,
    };

    fn n(i: u32) -> NodeId {
        NodeId::from_index(i)
    }

    fn connect<P: ForwardingPolicy, const N: usize, const K: usize>(
        a: &mut Engine<P, N, K>,
        b: &mut Engine<P, N, K>,
        link: LinkProfile,
    ) {
        let t = Timestamp(0);
        let ha = a.contact_up(b.id(), link, t).unwrap();
        let hb = b.contact_up(a.id(), link, t).unwrap();
        a.on_hello(&hb, link.carrier, t).unwrap();
        b.on_hello(&ha, link.carrier, t).unwrap();
    }

    fn pump_on<P: ForwardingPolicy, const N: usize, const K: usize>(
        a: &mut Engine<P, N, K>,
        b: &mut Engine<P, N, K>,
        c: CarrierClass,
    ) -> usize {
        let t = Timestamp(1);
        let mut sent = 0;
        while let Some(o) = a.next_for(b.id(), c, t) {
            b.receive(a.id(), o.meta, t);
            a.tx_done(b.id(), c, true, t);
            sent += 1;
        }
        sent
    }

    fn pump<P: ForwardingPolicy, const N: usize, const K: usize>(
        a: &mut Engine<P, N, K>,
        b: &mut Engine<P, N, K>,
    ) -> usize {
        pump_on(a, b, CarrierClass::LicenceFree)
    }

    #[test]
    fn a_settled_bundle_is_dropped_refused_and_its_receipt_offered_to_carriers_only() {
        type E = Engine<Epidemic, 8, 4>;
        let reg = RegProfile::default();
        let t = Timestamp(1);
        let engine = |i| E::new(n(i), reg, Epidemic);
        // 1 writes to 4; 2 and 3 carry copies, and 2 meets 4.
        let (mut a, mut b, mut c, mut d) = (engine(1), engine(2), engine(3), engine(4));
        let m = a
            .originate(
                Destination::Node(n(4)),
                MessageClass::Chat,
                Priority::Civilian,
                Protection::EndToEnd,
                100,
                None,
                Timestamp(0),
            )
            .unwrap();
        for x in [&mut b, &mut c] {
            connect(&mut a, x, LF);
            assert_eq!(pump(&mut a, x), 1);
            a.contact_down(x.id(), LF.carrier, t);
            x.contact_down(n(1), LF.carrier, t);
        }
        connect(&mut b, &mut d, LF);
        let o = b.next_for(n(4), LF.carrier, t).unwrap();
        assert_eq!(d.receive(n(2), o.meta, t), Received::Delivered);
        assert!(d.is_settled(&m.id));
        // The answer brings the receipt: the last carrier drops its copy and knows why.
        assert_eq!(b.settle(&m.id).map(|x| x.id), Some(m.id));
        b.tx_done(n(4), LF.carrier, true, t);
        assert!(b.store().is_empty() && b.is_settled(&m.id));
        assert!(b.settle(&m.id).is_none(), "nothing left to settle");
        // The destination needs no telling; the node that still carries it does, once.
        assert!(b.receipts_due(n(4), LF.carrier, 8).is_empty());
        connect(&mut b, &mut c, LF);
        assert_eq!(b.receipts_due(n(3), LF.carrier, 8).as_slice(), [m.id]);
        assert!(b.receipts_due(n(3), LF.carrier, 8).is_empty());
        // A copy offered all the same is refused as a duplicate.
        let o = c.next_for(n(2), LF.carrier, t).unwrap();
        assert_eq!(b.receive(n(3), o.meta, t), Received::Duplicate);
        assert!(b.store().is_empty());
        // Forgotten once the bundle would have expired.
        b.tick(m.expires(), |_| {});
        assert_eq!(b.settled().count(), 0);
    }

    #[cfg(feature = "std")]
    #[test]
    fn a_large_store_is_listed_whole_on_a_fast_link_and_most_urgent_first_on_a_slow_one() {
        type E = Engine<Epidemic, 8192, 4>;
        const HELD: u32 = 6000;
        let t = Timestamp(0);
        let meta = |seq: u32| BundleMeta {
            id: BundleId { src: n(9), seq },
            dst: Destination::Node(n(8)),
            class: MessageClass::Chat,
            tier: Priority::Civilian,
            protection: Protection::EndToEnd,
            created: t,
            // The later ones expire first.
            lifetime_ms: 10_000_000 - u64::from(seq) * 1000,
            size: 100,
            copies: UNLIMITED_COPIES,
            hops: 0,
            hop_limit: 0,
            auth: Auth::Signed,
            region: None,
            backboned: false,
            label: Default::default(),
        };
        let engine = |i| {
            let mut e = E::new(n(i), RegProfile::default(), Epidemic);
            for seq in 0..HELD {
                e.inject(meta(seq), t).unwrap();
            }
            e
        };
        let wired = LinkProfile {
            carrier: CarrierClass::Wired,
            bitrate_bps: 100_000_000,
            duty_cycle_permille: 1000,
            air: crate::profile::AirCost::NONE,
        };
        let (mut a, mut b) = (engine(1), engine(2));
        // Both hold the same: over a fast link neither offers anything.
        connect(&mut a, &mut b, wired);
        assert_eq!(a.next_for(n(2), wired.carrier, t), None);
        a.contact_down(n(2), wired.carrier, t);
        b.contact_down(n(1), wired.carrier, t);
        // Over radio the hello stays small. The neighbour hears of what it would send
        // first, so a bundle that is new to it goes before any repeat.
        b.inject(meta(HELD + 1), t).unwrap();
        let h = a.contact_up(n(2), LF, t).unwrap();
        assert_eq!(h.knows.wire_len(), bloom::SLOW_BYTES);
        b.contact_up(n(1), LF, t).unwrap();
        b.on_hello(&h, LF.carrier, t).unwrap();
        let o = b.next_for(n(1), LF.carrier, t).unwrap();
        assert_eq!(o.meta.id.seq, HELD + 1);
    }

    #[test]
    fn a_channel_bundle_is_never_settled() {
        let mut a: Engine<Epidemic, 8, 4> = Engine::new(n(1), RegProfile::default(), Epidemic);
        let m = a
            .originate(
                Destination::Channel(7),
                MessageClass::Chat,
                Priority::Civilian,
                Protection::SignedOnly,
                100,
                None,
                Timestamp(0),
            )
            .unwrap();
        assert!(a.settle(&m.id).is_none());
        assert!(a.store().contains(&m.id));
    }

    #[test]
    fn epidemic_relays_and_delivers() {
        let reg = RegProfile::default();
        let mut a: Engine<Epidemic, 8, 4> = Engine::new(n(1), reg, Epidemic);
        let mut b: Engine<Epidemic, 8, 4> = Engine::new(n(2), reg, Epidemic);
        let mut c: Engine<Epidemic, 8, 4> = Engine::new(n(3), reg, Epidemic);
        a.originate(
            Destination::Node(n(3)),
            MessageClass::Chat,
            Priority::Civilian,
            Protection::EndToEnd,
            100,
            None,
            Timestamp(0),
        )
        .unwrap();
        connect(&mut a, &mut b, LF);
        assert_eq!(pump(&mut a, &mut b), 1);
        assert_eq!(pump(&mut a, &mut b), 0, "peer now holds it");
        connect(&mut b, &mut c, LF);
        let lf = CarrierClass::LicenceFree;
        let o = b.next_for(n(3), lf, Timestamp(2)).unwrap();
        assert!(o.delivery);
        assert_eq!(c.receive(n(2), o.meta, Timestamp(2)), Received::Delivered);
        b.tx_done(n(3), lf, true, Timestamp(2));
        assert!(b.store().is_empty(), "carrier drops a delivered bundle");
    }

    #[test]
    fn a_failing_bundle_is_held_back_so_the_next_gets_its_turn() {
        let reg = RegProfile::default();
        let mut a: Engine<Epidemic, 8, 4> = Engine::new(n(1), reg, Epidemic);
        let mut b: Engine<Epidemic, 8, 4> = Engine::new(n(2), reg, Epidemic);
        let lf = CarrierClass::LicenceFree;
        let mut ids = [None; 3];
        for (i, (class, tier)) in [
            (MessageClass::Chat, Priority::Civilian),
            (MessageClass::Chat, Priority::Civilian),
            (MessageClass::Sos, Priority::Sos),
        ]
        .into_iter()
        .enumerate()
        {
            ids[i] = Some(
                a.originate(
                    Destination::Node(n(2)),
                    class,
                    tier,
                    Protection::SignedOnly,
                    100,
                    None,
                    Timestamp(i as u64),
                )
                .unwrap()
                .id,
            );
        }
        let [Some(first), Some(second), Some(sos)] = ids else {
            unreachable!()
        };
        connect(&mut a, &mut b, LF);
        let t = Timestamp(10);
        // SOS first; no answer: held back, and the chats go next.
        assert_eq!(a.next_for(n(2), lf, t).unwrap().meta.id, sos);
        a.tx_done(n(2), lf, false, t);
        assert_eq!(a.defer(n(2), lf, sos, Failure::NoAnswer, t), 1);
        // Only SOS may use a link that is backing off, and the SOS is held back itself.
        assert!(a.next_for_tier(n(2), lf, Priority::Sos, t).is_none());
        let o = a.next_for(n(2), lf, t).unwrap();
        assert_eq!(o.meta.id, first);
        a.tx_done(n(2), lf, false, t);
        // Refused: never again on this link while it is up.
        a.defer(n(2), lf, first, Failure::Refused, t);
        assert_eq!(a.next_for(n(2), lf, t).unwrap().meta.id, second);
        a.tx_done(n(2), lf, false, t);
        // Each failure in a row doubles the hold-back.
        a.defer(n(2), lf, second, Failure::NoAnswer, t);
        assert!(a
            .next_for(n(2), lf, Timestamp(10 + DEFER_BASE_MS - 1))
            .is_none());
        let later = Timestamp(10 + DEFER_BASE_MS);
        let o = a.next_for(n(2), lf, later).unwrap();
        assert!(o.meta.id == sos || o.meta.id == second);
        assert_eq!(o.meta.id, sos, "SOS first once both are free");
        a.tx_done(n(2), lf, false, later);
        assert_eq!(a.defer(n(2), lf, sos, Failure::NoAnswer, later), 2);
        let d = a
            .deferred(n(2), lf)
            .iter()
            .find(|d| d.id == sos)
            .copied()
            .unwrap();
        assert_eq!(d.until, Timestamp(later.0 + 2 * DEFER_BASE_MS));
        assert!(a
            .deferred(n(2), lf)
            .iter()
            .any(|d| d.id == first && d.refused));
        // Success clears the record; the link going down forgets the refusal.
        let o = a.next_for(n(2), lf, later).unwrap();
        assert_eq!(o.meta.id, second);
        a.tx_done(n(2), lf, true, later);
        assert!(a.deferred(n(2), lf).iter().all(|d| d.id != second));
        a.contact_down(n(2), lf, later);
        connect(&mut a, &mut b, LF);
        assert!(a.deferred(n(2), lf).is_empty());
        assert_eq!(a.next_for(n(2), lf, later).unwrap().meta.id, sos);
        a.tx_done(n(2), lf, true, later);
        assert_eq!(a.next_for(n(2), lf, later).unwrap().meta.id, first);
    }

    #[test]
    fn a_new_bundle_goes_even_if_the_peers_summary_seems_to_hold_it() {
        let reg = RegProfile::default();
        let lf = CarrierClass::LicenceFree;
        let mut a: Engine<Epidemic, 8, 4> = Engine::new(n(1), reg, Epidemic);
        let mut b: Engine<Epidemic, 8, 4> = Engine::new(n(2), reg, Epidemic);
        let t = Timestamp(1);
        a.contact_up(n(2), LF, t).unwrap();
        let mut hello = b.contact_up(n(1), LF, t).unwrap();
        // The worst false positive: a summary that matches everything.
        hello.knows = Summary::saturated();
        a.on_hello(&hello, lf, t).unwrap();
        let to = Destination::Node(n(2));
        let (class, tier) = (MessageClass::Chat, Priority::Civilian);
        let id = a
            .originate(to, class, tier, Protection::SignedOnly, 100, None, t)
            .unwrap()
            .id;
        assert_eq!(a.next_for(n(2), lf, t).map(|o| o.meta.id), Some(id));
        // Sent once, the peer may hold it although no answer came: its word counts.
        a.tx_done(n(2), lf, false, t);
        assert!(a.next_for(n(2), lf, t).is_none());
    }

    #[test]
    fn a_relayed_bundle_wrongly_listed_in_one_hello_goes_after_the_next() {
        let reg = RegProfile::default();
        let lf = CarrierClass::LicenceFree;
        let t = Timestamp(1);
        let to = Destination::Node(n(3));
        // `c` holds six bundles in a row from `s`; `a` relays the next three. The
        // plain hash takes some of those for bundles `c` holds, in every hello.
        let mut wrong = 0;
        for src in 10..200 {
            let mut s: Engine<Epidemic, 64, 4> = Engine::new(n(src), reg, Epidemic);
            let mut a: Engine<Epidemic, 64, 4> = Engine::new(n(1), reg, Epidemic);
            let mut c: Engine<Epidemic, 64, 4> = Engine::new(n(3), reg, Epidemic);
            let mut metas: Vec<_, 9> = Vec::new();
            for _ in 0..9 {
                let (class, tier) = (MessageClass::Chat, Priority::Civilian);
                let m = s
                    .originate(to, class, tier, Protection::SignedOnly, 100, None, t)
                    .unwrap();
                metas.push(m).unwrap();
            }
            for m in &metas[..6] {
                c.receive(n(9), *m, t);
            }
            for m in &metas[6..] {
                a.receive(n(9), *m, t);
            }
            a.contact_up(n(3), LF, t).unwrap();
            let first = c.contact_up(n(1), LF, t).unwrap();
            let second = c.refresh_hello(n(1), lf, t).unwrap();
            assert_ne!(first.knows.salt(), second.knows.salt());
            let listed = |h: &Hello<_>| {
                let l = metas[6..].iter().map(|m| h.knows.contains(m.id.digest()));
                l.collect::<Vec<_, 9>>()
            };
            wrong += listed(&first).iter().filter(|l| **l).count();
            let both = listed(&first)
                .iter()
                .zip(listed(&second))
                .any(|(x, y)| *x && y);
            assert!(!both, "sender {src}");
            a.on_hello(&first, lf, t).unwrap();
            let mut sent = 0;
            while a.next_for(n(3), lf, t).is_some() {
                a.tx_done(n(3), lf, true, t);
                sent += 1;
            }
            a.on_hello(&second, lf, t).unwrap();
            while a.next_for(n(3), lf, t).is_some() {
                a.tx_done(n(3), lf, true, t);
                sent += 1;
            }
            assert_eq!(sent, 3, "sender {src}");
        }
        assert!(wrong > 0, "no false match to test with");
    }

    #[test]
    fn a_peer_that_reads_the_plain_hash_only_gets_it() {
        let reg = RegProfile::default();
        let lf = CarrierClass::LicenceFree;
        let t = Timestamp(1);
        let mut a: Engine<Epidemic, 8, 4> = Engine::new(n(1), reg, Epidemic);
        let mut old: Engine<Epidemic, 8, 4> = Engine::new(n(2), reg, Epidemic);
        assert_ne!(a.contact_up(n(2), LF, t).unwrap().knows.salt(), 0);
        let mut hello = old.contact_up(n(1), LF, t).unwrap();
        hello.reads_salted = false;
        a.on_hello(&hello, lf, t).unwrap();
        a.contact_up(n(3), LF, t).unwrap();
        // A refresh made for one goes to both.
        assert_eq!(a.refresh_hello(n(3), lf, t).unwrap().knows.salt(), 0);
        a.contact_down(n(2), lf, t);
        assert_ne!(a.refresh_hello(n(3), lf, t).unwrap().knows.salt(), 0);
    }

    #[test]
    fn no_copies_while_the_destination_answers() {
        let reg = RegProfile::default();
        let lf = CarrierClass::LicenceFree;
        let mut a: Engine<Epidemic, 8, 4> = Engine::new(n(1), reg, Epidemic);
        let mut b: Engine<Epidemic, 8, 4> = Engine::new(n(2), reg, Epidemic);
        let mut c: Engine<Epidemic, 8, 4> = Engine::new(n(3), reg, Epidemic);
        connect(&mut a, &mut b, LF);
        connect(&mut a, &mut c, LF);
        let t = Timestamp(10);
        let send = |a: &mut Engine<Epidemic, 8, 4>, class, tier| {
            let to = Destination::Node(n(2));
            a.originate(to, class, tier, Protection::SignedOnly, 100, None, t)
                .unwrap()
                .id
        };
        let chat = send(&mut a, MessageClass::Chat, Priority::Civilian);
        // What the third station is offered, without sending it.
        let offered = |a: &mut Engine<Epidemic, 8, 4>, now| {
            let o = a.next_for(n(3), lf, now).map(|o| o.meta.id);
            a.tx_done(n(3), lf, false, now);
            o
        };
        assert_eq!(offered(&mut a, t), Some(chat), "not known to answer");
        a.set_answering(n(2), lf, true);
        assert_eq!(offered(&mut a, t), None);
        // The destination missed it: others may carry it while it is held back.
        assert_eq!(a.next_for(n(2), lf, t).unwrap().meta.id, chat);
        a.tx_done(n(2), lf, false, t);
        a.defer(n(2), lf, chat, Failure::NoAnswer, t);
        assert_eq!(offered(&mut a, t), Some(chat));
        assert_eq!(offered(&mut a, Timestamp(10 + DEFER_BASE_MS)), None);
        a.set_answering(n(2), lf, false);
        assert_eq!(offered(&mut a, Timestamp(10 + DEFER_BASE_MS)), Some(chat));
        // An SOS is always copied.
        a.set_answering(n(2), lf, true);
        let sos = send(&mut a, MessageClass::Sos, Priority::Sos);
        assert_eq!(offered(&mut a, t), Some(sos));
    }

    #[test]
    fn encrypted_bundle_waits_on_amateur_link() {
        let reg = RegProfile {
            amateur_licensed: true,
            ..RegProfile::default()
        };
        let mut a: Engine<Epidemic, 8, 4> = Engine::new(n(1), reg, Epidemic);
        let mut b: Engine<Epidemic, 8, 4> = Engine::new(n(2), reg, Epidemic);
        a.originate(
            Destination::Node(n(2)),
            MessageClass::Chat,
            Priority::Civilian,
            Protection::EndToEnd,
            100,
            None,
            Timestamp(0),
        )
        .unwrap();
        a.originate(
            Destination::Node(n(2)),
            MessageClass::Sos,
            Priority::Sos,
            Protection::SignedOnly,
            100,
            None,
            Timestamp(0),
        )
        .unwrap();
        connect(&mut a, &mut b, HAM);
        assert_eq!(
            pump_on(&mut a, &mut b, CarrierClass::Amateur),
            1,
            "only the signed SOS crosses"
        );
        assert_eq!(a.store().len(), 1);
        // A licence-free link to the same peer opens alongside: the chat goes there.
        connect(&mut a, &mut b, LF);
        assert_eq!(pump(&mut a, &mut b), 1);
        assert!(a.store().is_empty());
    }

    #[test]
    fn spray_halves_tokens_then_waits() {
        let reg = RegProfile::default();
        let sw = SprayAndWait { copies: 4 };
        let mut a: Engine<SprayAndWait, 8, 4> = Engine::new(n(1), reg, sw);
        let mut b: Engine<SprayAndWait, 8, 4> = Engine::new(n(2), reg, sw);
        let mut c: Engine<SprayAndWait, 8, 4> = Engine::new(n(3), reg, sw);
        let mut d: Engine<SprayAndWait, 8, 4> = Engine::new(n(4), reg, sw);
        let m = a
            .originate(
                Destination::Node(n(9)),
                MessageClass::Chat,
                Priority::Civilian,
                Protection::SignedOnly,
                10,
                None,
                Timestamp(0),
            )
            .unwrap();
        connect(&mut a, &mut b, LF);
        pump(&mut a, &mut b);
        assert_eq!(a.store().get(&m.id).unwrap().copies, 2);
        assert_eq!(b.store().get(&m.id).unwrap().copies, 2);
        connect(&mut a, &mut c, LF);
        pump(&mut a, &mut c);
        assert_eq!(a.store().get(&m.id).unwrap().copies, 1);
        connect(&mut a, &mut d, LF);
        assert_eq!(pump(&mut a, &mut d), 0, "wait phase");
    }

    #[test]
    fn copies_are_renewed_as_a_bundle_under_way_ages() {
        type E = Engine<SprayAndRenew, 8, 4>;
        let policy = SprayAndRenew {
            spray: SprayAndWait { copies: 2 },
            every_ms: 100,
        };
        let engine = |i| E::new(n(i), RegProfile::default(), policy);
        let (mut a, mut b, mut c) = (engine(1), engine(2), engine(3));
        let send = |a: &mut E, to, at| {
            a.originate(
                to,
                MessageClass::Chat,
                Priority::Civilian,
                Protection::SignedOnly,
                10,
                None,
                Timestamp(at),
            )
            .unwrap()
        };
        let old = send(&mut a, Destination::Node(n(9)), 0);
        let channel = send(&mut a, Destination::Channel(7), 0);
        let copies = |e: &E, m: &BundleMeta| e.store().get(&m.id).unwrap().copies;
        let budget = copies(&a, &channel);
        a.tick(Timestamp(1), |_| {});
        connect(&mut a, &mut b, LF);
        pump(&mut a, &mut b);
        assert_eq!(copies(&a, &old), 1);
        a.tick(Timestamp(99), |_| {});
        assert_eq!(copies(&a, &old), 1);
        a.tick(Timestamp(100), |_| {});
        assert_eq!(copies(&a, &old), 2);
        assert!(
            copies(&a, &channel) <= budget,
            "channels have their own budget"
        );
        // First tries go before second ones, although the old bundle expires earlier.
        let new = send(&mut a, Destination::Node(n(9)), 100);
        connect(&mut a, &mut c, LF);
        let first = a.next_for(n(3), LF.carrier, Timestamp(100)).unwrap();
        assert_eq!(first.meta.id, new.id);
        a.tx_done(n(3), LF.carrier, true, Timestamp(100));
        pump(&mut a, &mut c);
        assert_eq!(copies(&a, &old), 1);
        // Next at 200 and 400, not at 300; ticking again changes nothing.
        a.tick(Timestamp(200), |_| {});
        assert_eq!(copies(&a, &old), 2);
        a.store.get_mut(&old.id).unwrap().copies = 1;
        for (t, want) in [(200, 1), (300, 1), (399, 1), (400, 2)] {
            a.tick(Timestamp(t), |_| {});
            assert_eq!(copies(&a, &old), want, "at {t}");
        }
    }

    #[test]
    fn a_gateway_renews_nothing() {
        let inner = SprayAndRenew {
            spray: SprayAndWait { copies: 2 },
            every_ms: 100,
        };
        let mut p: Backbone<SprayAndRenew, 4, 4> = Backbone::new(inner, BackboneParams::default());
        assert_eq!(p.renewal().map(|r| r.copies), Some(2));
        p.set_backbone(None, true);
        assert_eq!(p.renewal().map(|r| (r.every_ms, r.copies)), Some((100, 0)));
    }

    #[test]
    fn a_bundle_under_way_to_one_neighbour_goes_to_others_with_their_own_tokens() {
        let reg = RegProfile::default();
        let sw = SprayAndWait { copies: 8 };
        let mut a: Engine<SprayAndWait, 8, 4> = Engine::new(n(1), reg, sw);
        let mut b: Engine<SprayAndWait, 8, 4> = Engine::new(n(2), reg, sw);
        let mut c: Engine<SprayAndWait, 8, 4> = Engine::new(n(3), reg, sw);
        let send = |a: &mut Engine<SprayAndWait, 8, 4>, dst| {
            a.originate(
                Destination::Node(n(dst)),
                MessageClass::Chat,
                Priority::Civilian,
                Protection::SignedOnly,
                10,
                None,
                Timestamp(0),
            )
            .unwrap()
            .id
        };
        let far = send(&mut a, 9);
        let other = send(&mut a, 8);
        connect(&mut a, &mut b, LF);
        connect(&mut a, &mut c, LF);
        let lf = CarrierClass::LicenceFree;
        let first = a.next_for(n(2), lf, Timestamp(1)).unwrap();
        let id = first.meta.id;
        assert!(id == far || id == other);
        assert_eq!(first.meta.copies, 4);
        let second = a.also_for(n(3), lf, id, Timestamp(1)).unwrap();
        assert_eq!((second.meta.id, second.meta.copies), (id, 2));
        // The link is busy now, for this bundle or another.
        assert!(a.also_for(n(3), lf, id, Timestamp(1)).is_none());
        assert!(a.next_for(n(3), lf, Timestamp(1)).is_none());
        // Each ends on its own: what the second did not get comes back.
        a.tx_done(n(2), lf, true, Timestamp(2));
        a.tx_done(n(3), lf, false, Timestamp(2));
        let again = a.also_for(n(3), lf, id, Timestamp(3)).unwrap();
        assert_eq!(again.meta.copies, 2);
        assert!(
            a.also_for(n(2), lf, id, Timestamp(3)).is_none(),
            "it has it"
        );
    }

    #[test]
    fn mail_is_left_with_the_node_that_holds_it_and_reaches_the_destination_there() {
        type E = Engine<SprayAndWait, 8, 4>;
        let t = Timestamp(1);
        let [mut a, mut m, mut c] =
            [1, 2, 3].map(|i| E::new(n(i), RegProfile::default(), SprayAndWait { copies: 4 }));
        let ids = [3, 4].map(|d| {
            a.originate(
                Destination::Node(n(d)),
                MessageClass::Chat,
                Priority::Civilian,
                Protection::SignedOnly,
                10,
                None,
                Timestamp(0),
            )
            .unwrap()
        });
        connect(&mut a, &mut m, LF);
        let next = |e: &mut E, peer, keeps_for: &[NodeId]| {
            e.next_for_peer_or_kept(peer, LF.carrier, Priority::Civilian, keeps_for, t)
        };
        // Neither is for the peer, and it holds mail for nobody.
        assert!(next(&mut a, n(2), &[]).is_none());
        let o = next(&mut a, n(2), &[n(3)]).unwrap();
        assert_eq!(
            (o.meta.id, o.meta.copies, o.delivery),
            (ids[0].id, 1, false)
        );
        assert_eq!(m.receive(n(1), o.meta, t), Received::Stored);
        a.tx_done(n(2), LF.carrier, true, t);
        // Left once, and still carried here with every copy.
        assert!(next(&mut a, n(2), &[n(3)]).is_none());
        assert_eq!(a.store().get(&ids[0].id).unwrap().copies, 4);
        connect(&mut m, &mut c, LF);
        let o = next(&mut m, n(3), &[]).unwrap();
        assert!(o.delivery);
        assert_eq!(c.receive(n(2), o.meta, t), Received::Delivered);
    }

    #[test]
    fn spray_tokens_are_not_double_spent_across_contacts() {
        let reg = RegProfile::default();
        let sw = SprayAndWait { copies: 2 };
        let mut a: Engine<SprayAndWait, 8, 4> = Engine::new(n(1), reg, sw);
        let mut b: Engine<SprayAndWait, 8, 4> = Engine::new(n(2), reg, sw);
        let mut c: Engine<SprayAndWait, 8, 4> = Engine::new(n(3), reg, sw);
        a.originate(
            Destination::Node(n(9)),
            MessageClass::Chat,
            Priority::Civilian,
            Protection::SignedOnly,
            10,
            None,
            Timestamp(0),
        )
        .unwrap();
        connect(&mut a, &mut b, LF);
        connect(&mut a, &mut c, LF);
        assert!(a
            .next_for(n(2), CarrierClass::LicenceFree, Timestamp(1))
            .is_some());
        assert!(
            a.next_for(n(3), CarrierClass::LicenceFree, Timestamp(1))
                .is_none(),
            "the only spare token is in flight"
        );
        a.tx_done(n(2), CarrierClass::LicenceFree, false, Timestamp(1));
        assert!(
            a.next_for(n(3), CarrierClass::LicenceFree, Timestamp(1))
                .is_some(),
            "failed transfer returns it"
        );
    }

    /// Hands off single copies to any peer (for testing custody transfer).
    struct AlwaysHandoff;
    impl ForwardingPolicy for AlwaysHandoff {
        type Gossip = ();
        fn name(&self) -> &'static str {
            "always-handoff"
        }
        fn initial_copies(&self, _: &BundleMeta) -> u16 {
            1
        }
        fn decide(&self, _: &BundleMeta, _: &Ctx<'_>) -> Forward {
            Forward::Handoff
        }
    }

    #[test]
    fn handoff_moves_custody_and_failure_restores_it() {
        let reg = RegProfile::default();
        let mut a: Engine<AlwaysHandoff, 8, 4> = Engine::new(n(1), reg, AlwaysHandoff);
        let mut b: Engine<AlwaysHandoff, 8, 4> = Engine::new(n(2), reg, AlwaysHandoff);
        let m = a
            .originate(
                Destination::Node(n(9)),
                MessageClass::Chat,
                Priority::Civilian,
                Protection::SignedOnly,
                10,
                None,
                Timestamp(0),
            )
            .unwrap();
        connect(&mut a, &mut b, LF);
        let lf = CarrierClass::LicenceFree;
        assert!(a.next_for(n(2), lf, Timestamp(1)).is_some());
        a.tx_done(n(2), lf, false, Timestamp(1));
        assert_eq!(a.store().get(&m.id).unwrap().copies, 1);
        assert_eq!(pump(&mut a, &mut b), 1);
        assert!(a.store().is_empty());
        assert_eq!(b.store().get(&m.id).unwrap().copies, 1);
    }

    #[test]
    fn sos_goes_before_civilian() {
        let reg = RegProfile::default();
        let mut a: Engine<Epidemic, 8, 4> = Engine::new(n(1), reg, Epidemic);
        let mut b: Engine<Epidemic, 8, 4> = Engine::new(n(2), reg, Epidemic);
        for (class, tier) in [
            (MessageClass::Chat, Priority::Civilian),
            (MessageClass::Sos, Priority::Sos),
        ] {
            a.originate(
                Destination::Node(n(7)),
                class,
                tier,
                Protection::SignedOnly,
                10,
                None,
                Timestamp(0),
            )
            .unwrap();
        }
        connect(&mut a, &mut b, LF);
        assert_eq!(
            a.next_for(n(2), CarrierClass::LicenceFree, Timestamp(1))
                .unwrap()
                .meta
                .tier,
            Priority::Sos
        );
    }

    #[test]
    fn threshold_declaration_gathers_signatures_on_hellos() {
        let reg = RegProfile::default();
        let mk = |i: u32, declarer: Option<u8>| {
            let mut e: Engine<Epidemic, 8, 4> = Engine::new(n(i), reg, Epidemic);
            e.set_mode_config(ModeConfig {
                k: 2,
                declarer,
                ..ModeConfig::default()
            });
            e
        };
        let (mut a, mut b, mut c) = (mk(1, Some(0)), mk(2, Some(1)), mk(3, None));
        let t = Timestamp(0);
        assert!(a.declare(1, MeshMode::Emergency, t));
        assert!(b.declare(1, MeshMode::Emergency, t));
        assert!(!c.declare(1, MeshMode::Emergency, t), "not a declarer");
        assert_eq!(a.mode(t).0, MeshMode::Normal, "one of two signatures");
        connect(&mut a, &mut c, LF);
        assert_eq!(c.mode(t).0, MeshMode::Normal);
        connect(&mut b, &mut c, LF);
        assert_eq!(c.mode(t), (MeshMode::Emergency, ModeSource::Declared));
        assert_eq!(c.reg().mode, MeshMode::Emergency);
        c.contact_down(n(1), CarrierClass::LicenceFree, t);
        connect(&mut a, &mut c, LF);
        assert_eq!(a.mode(t).0, MeshMode::Emergency, "learned from c");
    }

    #[test]
    fn leaf_offloads_its_own_bundles_and_carries_nothing_else() {
        let reg = RegProfile::default();
        let mut phone: Engine<SprayAndWait, 8, 4> =
            Engine::new(n(1), reg, SprayAndWait { copies: 4 });
        let mut node: Engine<SprayAndWait, 8, 4> =
            Engine::new(n(2), reg, SprayAndWait { copies: 4 });
        let mut other: Engine<SprayAndWait, 8, 4> =
            Engine::new(n(3), reg, SprayAndWait { copies: 4 });
        phone.set_leaf(true);
        let t = Timestamp(0);
        let mine = phone
            .originate(
                Destination::Node(n(9)),
                MessageClass::Chat,
                Priority::Civilian,
                Protection::EndToEnd,
                100,
                None,
                t,
            )
            .unwrap();
        other
            .originate(
                Destination::Node(n(9)),
                MessageClass::Chat,
                Priority::Civilian,
                Protection::EndToEnd,
                100,
                None,
                t,
            )
            .unwrap();
        connect(&mut phone, &mut node, LF);
        assert_eq!(pump(&mut phone, &mut node), 1);
        let held = node.store().get(&mine.id).unwrap();
        assert_eq!(held.copies, 4, "all copies handed over");
        assert!(phone.store().get(&mine.id).is_none_or(|m| m.copies == 0));
        connect(&mut other, &mut phone, LF);
        assert_eq!(
            pump(&mut other, &mut phone),
            0,
            "nothing relayed via a leaf"
        );
    }

    #[test]
    fn routing_matrix_can_reserve_a_carrier_for_sos() {
        let reg = RegProfile::default();
        let mut a: Engine<Epidemic, 8, 4> = Engine::new(n(1), reg, Epidemic);
        let mut b: Engine<Epidemic, 8, 4> = Engine::new(n(2), reg, Epidemic);
        let mut m = RoutingMatrix::NEUTRAL;
        for tier in [Priority::Responder, Priority::Civilian] {
            m.rule_mut(MeshMode::Normal, CarrierClass::LicenceFree, tier)
                .enabled = false;
        }
        a.set_routing_matrix(m);
        let t = Timestamp(0);
        for (class, tier) in [
            (MessageClass::Chat, Priority::Civilian),
            (MessageClass::Sos, Priority::Sos),
        ] {
            a.originate(
                Destination::Node(n(9)),
                class,
                tier,
                Protection::SignedOnly,
                100,
                None,
                t,
            )
            .unwrap();
        }
        connect(&mut a, &mut b, LF);
        assert_eq!(pump(&mut a, &mut b), 1, "only the SOS bundle");
        assert!(b.store().iter().all(|m| m.tier == Priority::Sos));
    }

    #[test]
    fn several_bundles_go_together_and_settle_one_by_one() {
        let reg = RegProfile::default();
        let mut a: Engine<SprayAndWait, 8, 4> = Engine::new(n(1), reg, SprayAndWait { copies: 8 });
        let mut b: Engine<SprayAndWait, 8, 4> = Engine::new(n(2), reg, SprayAndWait { copies: 8 });
        let lf = CarrierClass::LicenceFree;
        let t = Timestamp(1);
        connect(&mut a, &mut b, LF);
        let mut send = |to, size| {
            a.originate(
                Destination::Node(n(to)),
                MessageClass::Chat,
                Priority::Civilian,
                Protection::SignedOnly,
                size,
                None,
                t,
            )
            .unwrap()
        };
        let relayed = send(9, 100);
        let direct = send(2, 100);
        let big = send(2, 900);
        let first = a.next_for(n(2), lf, t).unwrap();
        assert_ne!(first.meta.id, relayed.id, "deliveries before relays");
        // One at a time unless asked for more.
        assert!(a.next_for(n(2), lf, t).is_none());
        let mut got: Vec<BundleId, BATCH> = Vec::new();
        got.push(first.meta.id).unwrap();
        // Nothing as urgent as asked for.
        assert!(a
            .next_alongside(n(2), lf, Priority::Responder, 200, t)
            .is_none());
        while let Some(o) = a.next_alongside(n(2), lf, Priority::Civilian, 200, t) {
            got.push(o.meta.id).unwrap();
        }
        // Not the big one, unless it went first.
        assert!(!got[1..].contains(&big.id));
        assert!(got.contains(&relayed.id) && got.contains(&direct.id));
        // Half the relayed bundle's copies are promised; a failure gives them back.
        assert_eq!(a.store().get(&relayed.id).unwrap().copies, 4);
        a.tx_done_for(n(2), lf, relayed.id, false, t);
        assert_eq!(a.store().get(&relayed.id).unwrap().copies, 8);
        assert!(a.next_for(n(2), lf, t).is_none(), "others still in flight");
        a.tx_done_for(n(2), lf, direct.id, true, t);
        assert!(!a.store().contains(&direct.id), "delivered");
        // The rest finish together.
        a.tx_done(n(2), lf, false, t);
        assert!(a.next_for(n(2), lf, t).is_some());
        a.contact_down(n(2), lf, t);
        assert_eq!(a.store().get(&relayed.id).unwrap().copies, 8);
    }

    #[test]
    fn bundles_over_a_carriers_size_cap_wait_for_a_better_one() {
        let reg = RegProfile::default();
        let mut a: Engine<Epidemic, 8, 4> = Engine::new(n(1), reg, Epidemic);
        let mut b: Engine<Epidemic, 8, 4> = Engine::new(n(2), reg, Epidemic);
        let mut m = RoutingMatrix::NEUTRAL;
        // 1 s of airtime at 5,000 bit/s: 625 bytes.
        m.rule_mut(
            MeshMode::Normal,
            CarrierClass::LicenceFree,
            Priority::Civilian,
        )
        .max_airtime_ms = 1_000;
        a.set_routing_matrix(m);
        let t = Timestamp(0);
        for size in [500, 1_000] {
            a.originate(
                Destination::Node(n(9)),
                MessageClass::Chat,
                Priority::Civilian,
                Protection::SignedOnly,
                size,
                None,
                t,
            )
            .unwrap();
        }
        connect(&mut a, &mut b, LF);
        assert_eq!(pump(&mut a, &mut b), 1, "only the small bundle");
        assert!(b.store().iter().all(|m| m.size == 500));
        // The big one is still held, and goes on an uncapped carrier.
        assert_eq!(a.store().len(), 2);
        let wired = LinkProfile {
            carrier: CarrierClass::Wired,
            bitrate_bps: 0,
            duty_cycle_permille: 1000,
            air: crate::profile::AirCost::NONE,
        };
        connect(&mut a, &mut b, wired);
        assert_eq!(pump_on(&mut a, &mut b, CarrierClass::Wired), 1);
    }

    fn chat_to_channel<P: ForwardingPolicy, const N: usize, const K: usize>(
        e: &mut Engine<P, N, K>,
        opts: Originate,
    ) -> BundleMeta {
        e.originate_with(
            Destination::Channel(7),
            MessageClass::Chat,
            Priority::Civilian,
            Protection::SignedOnly,
            100,
            None,
            opts,
            Timestamp(0),
        )
        .unwrap()
    }

    #[test]
    fn channel_bundles_are_delivered_to_members_and_carried_on() {
        let reg = RegProfile::default();
        let mut a: Engine<SprayAndWait, 8, 4> = Engine::new(n(1), reg, SprayAndWait { copies: 1 });
        let mut b: Engine<SprayAndWait, 8, 4> = Engine::new(n(2), reg, SprayAndWait { copies: 1 });
        let mut c: Engine<SprayAndWait, 8, 4> = Engine::new(n(3), reg, SprayAndWait { copies: 1 });
        b.join_channel(7).unwrap();
        c.join_channel(7).unwrap();
        // One token: no relaying through non-members, but members get direct delivery.
        let m = chat_to_channel(
            &mut a,
            Originate {
                copies: Some(1),
                ..Originate::default()
            },
        );
        connect(&mut a, &mut b, LF);
        assert_eq!(pump(&mut a, &mut b), 1);
        assert!(b.store().contains(&m.id), "a member keeps carrying it");
        connect(&mut b, &mut c, LF);
        assert_eq!(pump(&mut b, &mut c), 1);
        assert_eq!(
            pump(&mut b, &mut c),
            0,
            "no repeats to a member that has it"
        );
        assert!(
            a.store().contains(&m.id),
            "no finality: the origin keeps it too"
        );
    }

    #[test]
    fn fanout_ignores_the_unicast_policy_and_spends_its_copy_budget() {
        let reg = RegProfile::default();
        // Spray-and-wait with one token would never relay a unicast bundle.
        let mk = |i| -> Engine<SprayAndWait, 8, 4> {
            Engine::new(n(i), reg, SprayAndWait { copies: 1 })
        };
        let (mut a, mut b, mut c, mut d) = (mk(1), mk(2), mk(3), mk(4));
        d.join_channel(7).unwrap();
        let m = chat_to_channel(
            &mut a,
            Originate {
                copies: Some(2),
                ..Originate::default()
            },
        );
        connect(&mut a, &mut b, LF);
        assert_eq!(
            pump(&mut a, &mut b),
            1,
            "a non-member carrier gets one token"
        );
        assert_eq!(a.store().get(&m.id).map(|x| x.copies), Some(1));
        connect(&mut b, &mut c, LF);
        assert_eq!(pump(&mut b, &mut c), 0, "budget spent: no more carriers");
        connect(&mut b, &mut d, LF);
        assert_eq!(pump(&mut b, &mut d), 1, "but members still get it");
    }

    #[test]
    fn hop_limit_bounds_the_flood() {
        let reg = RegProfile::default();
        let mut a: Engine<Epidemic, 8, 4> = Engine::new(n(1), reg, Epidemic);
        let mut b: Engine<Epidemic, 8, 4> = Engine::new(n(2), reg, Epidemic);
        let mut c: Engine<Epidemic, 8, 4> = Engine::new(n(3), reg, Epidemic);
        chat_to_channel(
            &mut a,
            Originate {
                label: OriginLabel::Unlabelled,
                hop_limit: 1,
                copies: None,
                region: None,
            },
        );
        connect(&mut a, &mut b, LF);
        assert_eq!(pump(&mut a, &mut b), 1);
        connect(&mut b, &mut c, LF);
        assert_eq!(pump(&mut b, &mut c), 0, "already one hop out");
    }

    #[test]
    fn cancel_spreads_as_a_tombstone() {
        let reg = RegProfile::default();
        let mut a: Engine<Epidemic, 8, 4> = Engine::new(n(1), reg, Epidemic);
        let mut b: Engine<Epidemic, 8, 4> = Engine::new(n(2), reg, Epidemic);
        let mut c: Engine<Epidemic, 8, 4> = Engine::new(n(3), reg, Epidemic);
        let m = chat_to_channel(&mut a, Originate::default());
        connect(&mut a, &mut b, LF);
        pump(&mut a, &mut b);
        connect(&mut b, &mut c, LF);
        pump(&mut b, &mut c);
        assert!(c.store().contains(&m.id));
        assert!(
            !b.cancel(&m.id, Timestamp(5)),
            "only the originator may cancel"
        );
        assert!(a.cancel(&m.id, Timestamp(5)));
        assert!(!a.store().contains(&m.id));
        a.contact_down(n(2), CarrierClass::LicenceFree, Timestamp(5));
        b.contact_down(n(1), CarrierClass::LicenceFree, Timestamp(5));
        connect(&mut a, &mut b, LF);
        assert!(!b.store().contains(&m.id), "dropped on the tombstone");
        b.contact_down(n(3), CarrierClass::LicenceFree, Timestamp(5));
        c.contact_down(n(2), CarrierClass::LicenceFree, Timestamp(5));
        connect(&mut b, &mut c, LF);
        assert!(!c.store().contains(&m.id), "and passed on");
        assert_eq!(b.receive(n(3), m, Timestamp(6)), Received::Rejected);
    }

    #[test]
    fn forged_tombstones_are_refused() {
        let reg = RegProfile::default();
        let mut a: Engine<Epidemic, 8, 4> = Engine::new(n(1), reg, Epidemic);
        let mut b: Engine<Epidemic, 8, 4> = Engine::new(n(2), reg, Epidemic);
        let mut c: Engine<Epidemic, 8, 4> = Engine::new(n(3), reg, Epidemic);
        let m = chat_to_channel(&mut a, Originate::default());
        connect(&mut a, &mut b, LF);
        pump(&mut a, &mut b);
        let t = Timestamp(2);
        let mut hc = c.contact_up(n(2), LF, t).unwrap();
        b.contact_up(n(3), LF, t).unwrap();
        let far = Timestamp(u64::MAX / 2);
        // Signed by the forger's own key, and with no valid signature at all.
        for signer in [Some(n(3)), None] {
            hc.tombstones.clear();
            hc.tombstones
                .push(Tombstone {
                    id: m.id,
                    expires: far,
                    signer,
                })
                .unwrap();
            b.on_hello(&hc, LF.carrier, t).unwrap();
            assert!(b.store().contains(&m.id), "forged cancel ignored");
        }
        assert_eq!(b.tombstones_refused(), 2);
        // A genuine one is applied, and clamped to the bundle's own expiry.
        hc.tombstones[0].signer = Some(n(1));
        b.on_hello(&hc, LF.carrier, t).unwrap();
        assert!(!b.store().contains(&m.id));
        assert_eq!(b.tombstones[0].expires, m.expires());
    }

    #[test]
    fn sybil_sos_behind_one_radio_counts_once() {
        let reg = RegProfile::default();
        let mut e: Engine<Epidemic, 32, 4> = Engine::new(n(1), reg, Epidemic);
        e.set_mode_config(ModeConfig {
            auto_sos_senders: 3,
            ..ModeConfig::default()
        });
        let sos = |e: &mut Engine<Epidemic, 32, 4>, src: u32, from: u32, hops: u8| {
            let mut s: Engine<Epidemic, 4, 1> = Engine::new(n(src), reg, Epidemic);
            let mut m = s
                .originate(
                    Destination::Node(n(99)),
                    MessageClass::Sos,
                    Priority::Sos,
                    Protection::SignedOnly,
                    100,
                    None,
                    Timestamp(0),
                )
                .unwrap();
            m.hops = hops;
            e.receive(n(from), m, Timestamp(1));
        };
        let t = Timestamp(2);
        // Three self-made keys, all heard from radio neighbour 50.
        for k in 10..13 {
            sos(&mut e, k, 50, 1);
        }
        // Relayed SOS from afar does not count either.
        for k in 20..23 {
            sos(&mut e, k, 60 + k, 3);
        }
        assert_eq!(e.mode(t).0, MeshMode::Normal);
        // Three neighbours each in distress do.
        for k in 30..33 {
            sos(&mut e, k, k, 1);
        }
        assert_eq!(e.mode(t).0, MeshMode::Emergency);
    }

    #[test]
    fn service_order_rotates_across_upstream_neighbours() {
        let reg = RegProfile::default();
        let mut hub: Engine<Epidemic, 16, 4> = Engine::new(n(1), reg, Epidemic);
        let mut out: Engine<Epidemic, 16, 4> = Engine::new(n(2), reg, Epidemic);
        let src = |i: u32| -> BundleMeta {
            let mut e: Engine<Epidemic, 4, 1> = Engine::new(n(i), reg, Epidemic);
            let mut m = chat_to_channel(&mut e, Originate::default());
            m.hops = 1;
            m
        };
        // Three bundles from a busy neighbour (50) arrive first, then one from 60.
        for i in 10..13 {
            hub.receive(n(50), src(i), Timestamp(0));
        }
        // It expires last, so without fairness it would be sent last.
        let mut late = src(20);
        late.created = Timestamp(1);
        hub.receive(n(60), late, Timestamp(1));
        connect(&mut hub, &mut out, LF);
        let t = Timestamp(1);
        let first = hub.next_for(n(2), LF.carrier, t).unwrap();
        hub.tx_done(n(2), LF.carrier, true, t);
        let second = hub.next_for(n(2), LF.carrier, t).unwrap();
        assert_ne!(first.meta.id.src, n(20));
        assert_eq!(second.meta.id.src, n(20), "the quiet neighbour goes second");
    }

    #[test]
    fn sos_cannot_be_cancelled() {
        let reg = RegProfile::default();
        let mut a: Engine<Epidemic, 8, 4> = Engine::new(n(1), reg, Epidemic);
        let m = a
            .originate(
                Destination::Node(n(9)),
                MessageClass::Sos,
                Priority::Sos,
                Protection::SignedOnly,
                100,
                None,
                Timestamp(0),
            )
            .unwrap();
        assert!(!a.cancel(&m.id, Timestamp(1)));
        assert!(a.store().contains(&m.id));
    }
}
