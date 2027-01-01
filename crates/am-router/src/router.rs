//! The `dtn` forwarder: a `dtn-core` [`Engine`] driven by the host's inputs.
//!
//! The engine thinks in contacts, one per peer and carrier class. The host thinks in
//! links, which may be point-to-point (a LAN peer, a BLE central) or shared (a radio
//! channel, a simulated medium). The router maps between them:
//!
//! - every link is announced with `Ident`; a peer heard on a link is bound to it;
//! - a contact `(peer, carrier)` is opened with `Hello`s and sends on one link, the best
//!   one to that peer for that carrier (Ethernet before Wi-Fi); bundles and hellos from
//!   the peer may arrive on any of its links;
//! - one bundle, or on radio links one batch of them, is in flight per contact and is
//!   released only by the peer's `Ack`, so a lost frame means a retry, never a lost copy;
//! - a contact closes when its link goes down or the peer is silent for three refresh
//!   intervals, and moves to another link to the same peer if there is one.
//!
//! ## Links that work one way only
//!
//! A firewall, or a network that drops one address family, can let a node hear a peer
//! on a link that the peer cannot hear it on. So on links with per-contact hellos (all
//! but the slow radio channels) a hello also says whether its sender hears the other
//! node *on that link* ([`WireHello::hears`]):
//!
//! - A node greets a peer on every link of the contact's carrier that reaches it, once
//!   per refresh interval, not only on the one the contact sends on. It answers at once
//!   when it first hears the peer on a link, or when the peer says it does not hear it.
//! - The contact moves to a better link only when the peer has said there that it hears
//!   this node. It leaves a link where the peer has not said so for two refresh
//!   intervals and 10 s, if there is another link where it has.
//! - A link that failed this way is taken again only once the peer has confirmed it for
//!   longer than that, so one stray packet does not bring it back.
//! - With only one link to a peer there is nothing to choose, and it is used as before.
//!   A hello without this field (an older router) counts as "I hear you".
//! - Over the backbone, two nodes that are not both serving gateways exchange only
//!   bundles addressed to each other, so a peer whose LAN link fails is still reached
//!   and no local traffic crosses the internet.
//!
//! ## Node names
//!
//! A node's display name (`[node] name`) is part of discovery: when a contact opens,
//! the router sends its signed `Name` right after its hello, and sends it again to every
//! open contact when an admin renames the node. Names learned are kept in the state
//! folder, so a node keeps its name in the lists after the contact closes.
//!
//! Names go only on links where they cost nothing that matters: wired and internet
//! links (Ethernet, Wi-Fi LANs, the backbone), short-range proximity links (BLE, Wi-Fi
//! Direct, Aware and ad-hoc), and any other link of [`NAME_MIN_BPS`] or more. They never
//! go on long-range licence-free, amateur or telephony links. There a 100-byte name
//! frame is several hundred milliseconds of a channel that every node within range
//! shares, sent at every contact, for a label that the routing does not need. A
//! neighbour heard only by radio is shown by its name if this node ever met it on
//! another link, and by its node id otherwise.
//!
//! ## Idents on radio channels
//!
//! On wired, internet and proximity links, and any link of [`NAME_MIN_BPS`] or more, a
//! router sends `Ident` every 5 s while it has no open contact there, and every minute
//! while it has. On slower radio channels it sends far less often: the interval is set
//! so that idents use 5 % of the link's airtime allowance (its duty-cycle cap, or 1 %
//! of a channel without one), between 10 s and 15 min. With today's ident of about
//! 80 bytes, that is about 4 min on 868 MHz LoRa at 5.5 kbit/s and a 1 % cap, and the
//! 15 min ceiling on 1200 bd packet. A router skips
//! an ident if it sent any other frame on that link within the interval, since
//! every frame names its sender, and a router that overhears a frame addressed to
//! another node learns of the sender as if it had heard an `Ident`.
//!
//! A station whose link or node restarts loses its side of a contact, and its neighbour
//! goes on sending it bundles with short ids. It finds the sender among the keys it
//! still holds and greets it. If it holds none (the node restarted), it sends an
//! `Ident` out of turn, at most every eighth of the interval, and the neighbour's next
//! hello to everyone then carries its key.
//!
//! Simulation backs these choices (aegis-docs `docs/testing/discovery-beacons.md`):
//! with this budget and suppression, discovery uses under 0.1 % of airtime, misses
//! under 1 % of contacts, and delivers within 1 to 2 points of instant discovery.
//! Faster idents cost delivery on duty-cycled radios, so there is no emergency
//! speed-up.
//!
//! ## Hellos on radio channels
//!
//! On those same slow radio channels (issues 61 and 64), contacts are kept with one
//! refresh hello to everyone per interval, not one per neighbour: the interval is set
//! so that hellos use 10 % of the link's airtime allowance, by the size of the last
//! hello sent, between the configured refresh and 15 min, with ±25 % jitter. A contact
//! there closes after three intervals and 10 s of silence.
//!
//! A station heard by its ident, a hello to everyone or a frame for someone else is
//! greeted after a random delay that grows with the stations heard on the link and the
//! hello's airtime, so that the neighbours of a newcomer do not all key up at once.
//! There is one delay per link, not one per station, and all the greetings due on the
//! link go out as one: a hello to everyone if they are for two stations or more. The
//! answers to opening hellos are gathered the same way, so a newcomer greeted by each
//! of its neighbours answers them all with one hello (a station that hears only one
//! other answers it at once). `n` stations that meet then need
//! about `n` hellos, not one for each pair and direction. A contact whose peer still
//! waits for our answer carries SOS bundles only, after that answer.
//!
//! An unanswered hello is sent again after 3 s, doubling each time (with jitter), five
//! times at most, and to everyone if several stations have not answered: on a busy
//! channel hellos collide, and asking each station again would keep it busy. A station
//! that never answers stays heard-only until it is heard again after the back-off. Gateway beacons for a station
//! whose hello went to everyone wait for a random delay too. Faster links, and links
//! that only respond, keep the per-contact hellos.
//!
//! ## Copies
//!
//! The policy spreads copies of a bundle for a station out of reach to the neighbours
//! met. While the destination itself is a neighbour that answers, bundles for it go
//! only to it: copies to others would compete with the delivery for the same channel.
//! A bundle whose flight to it failed is copied to others, and after two failures in a
//! row so are the rest, until it answers. So are bundles that the link to it may not
//! carry, and SOS bundles always.
//!
//! ## Batches on radio channels
//!
//! A half-duplex radio cannot hear an ack while it sends, and each turn of the channel
//! costs a wait, a key-up and a tail: at 1200 bit/s often more than the ack itself. So
//! when several bundles wait for one neighbour on a radio link with a known bit rate,
//! the router sends up to [`RouterConfig::radio_batch`] of them, or about
//! [`BATCH_AIR_MS`] of airtime, as one [`Body::Batch`], then listens for one ack that
//! gives a status for each.
//!
//! - A batch longer than the MTU goes in pieces like any long frame, and only the
//!   pieces the receiver lacks are sent again. If no answer comes at all, the last
//!   piece goes again: the receiver answers it with its ack if it has the batch, or
//!   with the pieces it holds.
//! - After an ack time-out the contact goes back to one bundle at a time, and doubles
//!   with each clean exchange.
//! - A batch holds bundles of one tier. SOS bundles always go on their own, so that
//!   none waits for the rest of a batch to arrive. An SOS for the same neighbour does
//!   wait for a batch already in flight, as it does for a long message; one for
//!   another neighbour goes between its pieces.
//! - Only neighbours whose hellos say they read batches get them. Links with working
//!   slots send bundles one at a time.
//!
//! ## One frame for several neighbours
//!
//! Every station in range hears a frame on a shared radio channel, whoever it is
//! addressed to. So when a bundle should go to several neighbours there, the router
//! sends it once, as one [`Body::Shared`]: addressed to the first of them, and naming
//! up to three more by short id, each with the number of copies it may make
//! ([`RouterConfig::radio_receivers`]).
//!
//! - Each station answers with its own ack: the addressed one at once, the others in
//!   the order named, when they have heard the acks before theirs or after the time
//!   those would take.
//! - A station that does not answer gets the bundle again in a frame of its own, so a
//!   shared frame that some missed costs no more than separate ones from the start.
//!   Only the addressed station asks for lost pieces of a long one.
//! - A bundle goes this way only to neighbours that are idle and that would be offered
//!   it anyway. It comes before a batch: one bundle to two neighbours saves a whole
//!   frame, two bundles to one neighbour save an ack.
//! - Only neighbours whose hellos say so get them. Links with working slots do not use
//!   them, since neighbours may be listening on different slots.
//!
//! ## Delivery receipts
//!
//! An ack ends one hop. The other copies of a message, which the mesh made to get it
//! there, would be carried and copied on until they expire, and take the airtime and
//! store room of messages still under way. So the destination answers a message for it
//! with a *receipt* that only it can have made, and every node that carries a copy
//! drops it when it sees the receipt:
//!
//! - The originator puts a check in the message; the destination shows the secret
//!   behind it, which the two alone can compute from their node keys: 17 bytes. When
//!   the originator does not hold the destination's key yet, the message carries no
//!   check and the destination signs its receipt instead: about 115 bytes. The answer
//!   teaches the originator the key. See [`crate::wire::WireReceipt`].
//! - A message to a neighbour carries no check either: it goes straight there, and the
//!   ack is enough. On radio links the originator gets no signed receipt with its ack.
//! - A receipt goes with the ack to the last carrier, and with the ack to any neighbour
//!   that offers a copy later. A neighbour whose hello lists a message that this node
//!   holds a receipt for gets it at once (on a shared radio channel after a random
//!   delay, and not if another node was heard giving it). On other links a new receipt
//!   does not wait for the neighbour's next hello. No receipt goes to a node
//!   that does not carry the message, so a receipt crosses each link about once.
//! - A node takes a receipt only for a message it holds, checks it, and then drops the
//!   copy, refuses others and passes the receipt on until the message would have
//!   expired. It forgets receipts when it restarts; its neighbours give them again.
//! - The originator, when a receipt reaches it, shows the message as delivered however
//!   many hops away that was.
//! - Messages to channels have no receipts, and none go on leaf links. A receipt hides
//!   nothing, so amateur links may carry it.
//!
//! ## Sealed frames
//!
//! Bundles, cancels, names, beacons and gateway records are signed by whoever made
//! them. The frames that drive a contact (`Hello`, `Ack`, `Qsy`) are sealed by their
//! sender (issue 67), on every link but leaf links, so that no one else can end a
//! flight with a false ack, tell a node that a neighbour holds everything, or send it
//! off the calling channel:
//!
//! - **Frames to one station** carry an 8-byte tag under the key the two share
//!   ([`am_crypto::NodeKey::pair_key`], from their node keys; nothing goes on the air
//!   to agree it) and a counter: 9 or 10 bytes. A sender that does not hold the
//!   recipient's key yet signs instead.
//! - **Hellos to everyone** (on shared radio channels) are signed: 64 bytes and the
//!   counter. The hello interval follows the hello's size, so this costs fewer
//!   hellos, not more airtime.
//! - **Checking.** A hello is checked in the session it names and is the only frame
//!   that moves a station to a new session; acks and slot moves are checked in the
//!   session of its last hello. A counter is taken once, and up to 63 back of the
//!   highest seen (a queue lets acks pass hellos). Frames that fail are dropped and
//!   counted (`unsealed_dropped`, `replays_dropped`).
//! - **What counts as hearing a station.** Only a sealed frame keeps its contact
//!   alive or moves it to a better link. An `Ident` is not sealed: a session in it
//!   that differs from the station's hello only brings our next hello forward, and
//!   the station, if it really restarted, opens the contact again with a sealed hello.
//! - **Limits.** An overheard slot move cannot be checked by a third station; it only
//!   marks the slot busy for a while. After this node restarts it has forgotten the
//!   counters, so a frame recorded earlier in a neighbour's current session can be
//!   taken once more: it repeats what that neighbour really said. A hello recorded in
//!   a neighbour's earlier session, played back, makes the contact start again until
//!   the neighbour's next hello. Sealing hides nothing, so it is allowed on amateur
//!   bands.
//!
//! ## Calling channel and working slots
//!
//! On a radio link whose driver can retune (it reports `slots` in its capabilities,
//! for example a KISS TNC with a rig under `rigctld` or FLRig and `slots_hz` set), the
//! driver's frequency is a calling channel. A bundle for one neighbour is not sent
//! there: the router proposes a working slot to it (a `Qsy` frame), both move once it
//! accepts, exchange, and return when the exchange goes quiet or after a minute. Frames
//! for other nodes wait meanwhile; a neighbour that does not answer gets its bundles on
//! the calling channel. See [`crate::slots`] for the rules.
//!
//! ## Radio log
//!
//! On licence-free and amateur links the router keeps a log of the stations it worked
//! and a timeline of every frame it sent or heard there (see [`crate::radiolog`]),
//! served at `GET /api/v1/radio-log` and on the management UI's Radio log page. Where
//! a driver reports SNR, RSSI or the sender's callsign with a frame
//! ([`am_host::driver::FrameMeta`]), the log keeps them per station.
//!
//! ## Size caps on radio links
//!
//! One big message can hold a slow shared channel for minutes. On licence-free and
//! amateur links a message may take at most [`crate::RadioCaps::airtime_s`] of
//! airtime at the link's bit rate (60 s by default; 240 s in emergency mode), and at
//! most `max_bytes` where set. A message over the cap is not refused: the engine holds
//! it and offers it on the next contact over a carrier it fits. SOS messages are never
//! capped.
//!
//! ## Gateway map
//!
//! Every backbone gateway holds the whole gateway catalog: each gateway's signed record
//! with its home cell (H3 resolution 5, about 17 km across) and the regions it serves
//! (resolution 3, about 120 km). The router keeps those records for the gateway map on
//! the status page. A gateway takes them from its backbone driver, which has checked
//! their credentials. Other nodes learn them from neighbours, one [`Body::Gateway`]
//! frame per record, but only on the links that carry node names (see "Node names"),
//! never on leaf links or the backbone itself: a map costs no long-range airtime. A
//! node checks each record's signature, its dates and the shape of its claims (served
//! regions next to its home), keeps the newest record of each gateway, at most
//! [`GATEWAY_MAP_KEPT`], and hands a new one on at once to its other neighbours on such
//! links. A gateway's record goes to the same neighbour at most every
//! [`GATEWAY_MAP_RESEND_MS`] (gateways publish a new one every 10 minutes, valid for
//! 30), except the first one it hears of. The map shows what gateways claim; only a
//! gateway's own map says whose credential checked.
//!
//! On the radio links that carry no map, a serving gateway puts only its own area, the
//! home cell of its record, in its hellos: 8 bytes. A neighbour shows it on its map as
//! what the gateway says, with no record behind it, and does not pass it on.
//!
//! ## Ways in
//!
//! A node with internet that is connected to nobody there asks its neighbours on other
//! links for a way in ([`Body::Ways`]). A neighbour whose backbone driver knows nodes
//! answers with signed tickets of up to three of them, or of one by radio. So a new
//! node needs neither DNS nor the DHT if it has such a neighbour. Nothing is sent unless
//! a node asks.
//!
//! ## Backbone beacons
//!
//! The radio mesh carries news of backbone splits across cuts in the internet (see
//! `am_catalog::beacon`). A serving gateway hands its signed beacon to every neighbour
//! it meets. Every node keeps the newest beacon of each of up to [`BEACONS_CARRIED`]
//! views of the backbone (distinct catalog summaries) and hands up to
//! [`BEACONS_PER_MEETING`] of them to each neighbour, so beacons cross the mesh hop by
//! hop; a new one goes at once to every neighbour in contact. A gateway's router
//! passes the beacons it receives to its backbone driver, which dials a gateway whose
//! beacon shows a different view of the backbone. Every hello lists 4-byte tags of the
//! views its sender carries (a serving gateway lists only its own, so it keeps being
//! fed the others), and a node hands a neighbour only beacons of views that neighbour
//! does not list. A view whose newest beacon is more than an hour old is stale
//! (`am_catalog::beacon::STALE_VIEW`): it is no longer listed or handed on, except to
//! serving gateways. While the backbone is one, every node carries the same one view
//! and is fed a fresh copy now and then; the cost is five bytes per hello plus that.
//! Besides that, a
//! view goes to the same neighbour at most every [`BEACON_RESEND_MS`] while the node
//! carries more than one view that is not stale (a split is in sight), and every
//! [`BEACON_CALM_RESEND_MS`] otherwise, and never back to the neighbour it came from
//! within that time. A neighbour that opens its contact again on a link that is not a
//! shared radio channel has restarted or lost its side, and is handed what it lacks at
//! once. Beacons do not go
//! on leaf links or over the backbone itself. They are signed, not encrypted, so they
//! may use amateur links.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use am_catalog::beacon::{peek as peek_beacon, tag as view_tag, BeaconCache, ViewTag};
use std::path::{Path, PathBuf};

use am_crypto::{NodeKey, RECEIPT_CHECK_LEN};
use am_host::am_identity::Handle;
use am_host::caps::{CarrierClass as HostCarrier, InterfaceKind};
use am_host::config::Enabled;
use am_host::driver::FrameMeta;
use am_host::forwarder::{
    Action, Forwarder, ForwarderCtx, ForwarderInput, LinkView, Notice, OperatorCommand,
};
use am_host::gateway::{GatewayDirectory, Sought};
use am_host::message::{
    Destination, Flow, Lifecycle, MessageClass as HostClass, MessageId, MessageRecord,
    Protection as HostProtection,
};
use am_host::profile::MeshMode as HostMode;
use am_host::txq::TxClass;
use am_host::{util, HostError, LinkId};
use am_types::{CarrierClass, MeshMode, MessageClass, NodeId, Priority, Protection, Timestamp};
use dtn_core::bloom::Summary;
use dtn_core::policy::{
    Backbone, BackboneGossip, BackboneParams, Epidemic, ExitRoute, Renewal, SprayAndRenew,
    SprayAndWait,
};
use dtn_core::{
    AirCost, Auth, BundleId, BundleMeta, Ctx, Engine, Forward, ForwardingPolicy, LinkProfile,
    Originate, Received, RegProfile, Tombstone, UNLIMITED_COPIES,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::payload::Payload;
use crate::wire::{
    AckStatus, Body, Enc, Form, Frame, WireBundle, WireDst, WireHello, WireReceipt, WireTombstone,
    EVERYONE, RECEIPTS_MAX,
};
use crate::{PolicyKind, RouterConfig};

/// Most bundles the engine can hold: about 5 MB on disk with short messages, 40 MB if
/// every one is of the largest size.
pub const STORE: usize = 8192;
/// Most open contacts. A node that others can reach over the internet holds mail for
/// many of them and has a contact with each.
pub const PEERS: usize = 512;
/// The channel every router joins: neighbourhood destinations, bounded by hop limit.
pub const NEIGHBOURHOOD: u32 = 0;

const IDENT_IDLE_MS: u64 = 5_000;
const IDENT_BUSY_MS: u64 = 60_000;
/// On radio channels, the share of the link's airtime allowance that idents may use
/// (see "Idents on radio channels" above).
const IDENT_BUDGET: f64 = 0.05;
/// The allowance assumed on a radio channel with no duty-cycle cap: a polite share of
/// a channel others use too.
const IDENT_OPEN_SHARE: f64 = 0.01;
/// Bounds of the ident interval on radio channels.
const IDENT_MIN_MS: u64 = 10_000;
const IDENT_MAX_MS: u64 = 900_000;
const HELLO_RETRY_MS: u64 = 3_000;
/// How long a link that stopped working both ways is remembered as such while its peer
/// is not heard there.
const LINK_FAILED_MS: u64 = 3_600_000;
/// Most hellos sent to a station that does not answer before it is left heard-only.
const HELLO_TRIES: u8 = 5;
/// On radio channels, the share of the link's airtime allowance that refresh hellos may
/// use (see "Hellos on radio channels").
const HELLO_BUDGET: f64 = 0.10;
/// Bounds of the delay before answering a station heard on a shared radio channel.
const ANSWER_MIN_MS: u64 = 1_000;
const ANSWER_MAX_MS: u64 = 20_000;
/// Hello size assumed before one has been sent, bytes.
const HELLO_BYTES_GUESS: usize = 80;
/// Hellos' airtimes without another opening hello before the ones heard are answered.
const ANSWER_SETTLE_HELLOS: u64 = 2;
const HELLO_GUARD_MS: u64 = 2_000;
/// Shortest wait for an ack; on radio links the wait follows the airtime (issue 60).
const ACK_TIMEOUT_MS: u64 = 4_000;
const PAUSE_MS: u64 = 3_000;
/// Most times one bundle goes out in one flight before the flight is given up.
const FLIGHT_SENDS: u8 = 3;
/// Key-up time assumed per radio frame (a typical TNC TXDELAY) when estimating
/// airtime, until drivers report when frames leave (issue 63).
const KEYUP_MS: u64 = 300;
/// Link framing assumed per radio frame (AX.25 header, flags, KISS), bytes.
const LINK_OVERHEAD_BYTES: u64 = 20;
/// An ack on air, bytes, for the ack time-out.
const ACK_AIR_BYTES: u64 = 40;
/// Longest pause after failed flights; also the pause of a contact treated as one-way.
const MAX_PAUSE_MS: u64 = 600_000;
/// Flights given up in a row after which a contact is treated as one-way.
const ONE_WAY_AFTER: u32 = 4;
/// How long an ack for a flight that was given up is still taken.
const LATE_ACK_MS: u64 = 120_000;
/// How often the host calls the router at least: an ack that waits for its turn can go
/// this much late.
const TICK_MS: u64 = 1_000;
const GC_MS: u64 = 10_000;
/// Longest a batch may hold a radio channel, by estimate with one key-up, before the
/// router listens for the ack (see "Batches on radio channels").
const BATCH_AIR_MS: u64 = 7_000;
/// Fields of a bundle in a batch beyond its message body, bytes: about the least, for
/// picking bundles that may fit. What really fits is checked once each is encoded.
const BATCH_ITEM_OVERHEAD: usize = 100;
/// Batch number and count, and the frame header and seal around them, bytes.
const BATCH_OVERHEAD: usize = 24;
/// Public keys kept of nodes that wrote to or through this one.
const ORIGIN_KEYS_KEPT: usize = 4096;
/// Links this fast or faster carry node names whatever their carrier class.
pub const NAME_MIN_BPS: u64 = 250_000;
/// Most node names kept; the longest unheard are forgotten first.
pub const NAMES: usize = 4096;
/// Gateways heard are forgotten after this long without a hello.
const GATEWAY_FORGET_MS: u64 = 24 * 3_600_000;
/// Most gateways remembered.
const GATEWAYS_KEPT: usize = 64;
/// Views of the backbone whose newest beacon a node carries.
pub const BEACONS_CARRIED: usize = 4;
/// Carried beacons handed to one neighbour at a meeting.
pub const BEACONS_PER_MEETING: usize = 2;
/// The same view goes to the same neighbour at most this often while a split is in
/// sight...
pub const BEACON_RESEND_MS: u64 = 30 * 60_000;
/// ...and at most this often otherwise.
pub const BEACON_CALM_RESEND_MS: u64 = 3 * 3_600_000;
/// Most gateways on the gateway map (see "Gateway map" above).
pub const GATEWAY_MAP_KEPT: usize = 1024;
/// A gateway's record goes to the same neighbour at most this often.
pub const GATEWAY_MAP_RESEND_MS: u64 = 20 * 60_000;
/// How far ahead of this node's clock a record's issue time may be (minutes).
const GATEWAY_MAP_SKEW_MIN: u32 = 10;
/// How often the backbone driver is told which nodes have messages waiting.
const SOUGHT_EVERY_MS: u64 = 2_000;
/// Nodes with messages waiting that it is told of, at most.
const SOUGHT_MAX: usize = 128;
/// Neighbours that it is told of, at most.
const NEAR_MAX: usize = 256;
/// How often a neighbour is asked for a way in, on a local link and by radio.
const WAYS_LOCAL_MS: u64 = 60_000;
const WAYS_RADIO_MS: u64 = 2 * 3_600_000;
/// Tickets given to a neighbour that asks, at most.
const WAYS_GIVEN: usize = 3;
/// Tickets waiting for this node's backbone driver, at most.
const WAYS_FOR_DRIVER: usize = 12;
/// Beacons waiting for this node's backbone driver, at most.
const BEACONS_FOR_DRIVER: usize = 64;
/// A partial frame is dropped once no piece of it has come for this long, or for 16
/// pieces' airtime on a slow link if that is longer (issue 65).
const FRAG_TTL_MS: u64 = 60_000;
/// A receiver reports the pieces it holds of a frame for it once no piece has come for
/// this long, plus three pieces' airtime on a radio link (the last may be the one lost).
const FRAG_IDLE_MS: u64 = 2_000;
const UNKNOWN_TOMBSTONE_MS: u64 = 7 * 24 * 3_600_000;
/// Most regions with exits at a time. The backbone driver chooses exits for the regions
/// that messages here are for, and for the nearest others, so this does not limit how many
/// regions the mesh has.
const EXITS: usize = 512;
/// Most regions that the backbone driver is asked to choose exits for; the rest of
/// [`EXITS`] is for the nearest ones.
const REGIONS_SOUGHT: usize = EXITS - am_host::gateway::NEAREST_REGIONS;
/// Most nodes whose last region is remembered (for replies over the backbone).
const REGIONS_KEPT: usize = 4096;

type Policy = Backbone<HostPolicy, PEERS, EXITS>;
type Eng = Engine<Policy, STORE, PEERS>;

/// The unicast policies the router offers. Their gossip is empty, so hellos carry none.
#[derive(Debug, Clone, Copy)]
pub enum HostPolicy {
    /// Epidemic.
    Epidemic(Epidemic),
    /// Binary spray-and-wait.
    Spray(SprayAndWait),
    /// Binary spray-and-wait with renewed copies.
    Renew(SprayAndRenew),
}

impl ForwardingPolicy for HostPolicy {
    type Gossip = ();

    fn name(&self) -> &'static str {
        match self {
            Self::Epidemic(p) => p.name(),
            Self::Spray(p) => p.name(),
            Self::Renew(p) => p.name(),
        }
    }

    fn initial_copies(&self, meta: &BundleMeta) -> u16 {
        match self {
            Self::Epidemic(p) => p.initial_copies(meta),
            Self::Spray(p) => p.initial_copies(meta),
            Self::Renew(p) => p.initial_copies(meta),
        }
    }

    fn renewal(&self) -> Option<Renewal> {
        match self {
            Self::Epidemic(p) => p.renewal(),
            Self::Spray(p) => p.renewal(),
            Self::Renew(p) => p.renewal(),
        }
    }

    fn decide(&self, meta: &BundleMeta, ctx: &Ctx<'_>) -> Forward {
        match self {
            Self::Epidemic(p) => p.decide(meta, ctx),
            Self::Spray(p) => p.decide(meta, ctx),
            Self::Renew(p) => p.decide(meta, ctx),
        }
    }
}

#[derive(Debug, Clone)]
struct Held {
    wire: WireBundle,
    payload: Payload,
    since_ms: u64,
}

#[derive(Debug)]
struct LinkInfo {
    carrier: CarrierClass,
    interface: InterfaceKind,
    mtu: usize,
    /// Net bit rate as the driver reports it (0: unknown), for the size caps.
    bitrate_bps: u32,
    may_transmit: bool,
    /// Peers heard on this link, with when.
    peers: BTreeMap<NodeId, u64>,
    last_ident_ms: u64,
    /// The last ident came when the link was not allowed to transmit.
    ident_lost: bool,
    /// When this router last sent any frame here.
    last_tx_ms: u64,
    /// On radio channels: the ident interval from the airtime budget; `None` on links
    /// that use the fixed idle and busy intervals.
    ident_every_ms: Option<u64>,
    reasm: crate::wire::Reassembly,
    /// The far end is a leaf that does not run the contact protocol (a phone on the BLE
    /// leaf service): no idents or hellos go out here, and a peer heard here gets a
    /// contact the router keeps for it.
    leaf: bool,
    /// Node names are sent here (see "Node names" above).
    names: bool,
    /// The one frequency the driver reports for this link, if it reports exactly one
    /// (a radio tuned to a channel), for the radio log's contact export.
    frequency_hz: Option<u64>,
    /// Calling channel and working slots, on radio links whose driver offers slots.
    slots: Option<crate::slots::Slots<HeldFrame>>,
    /// Stations on this link by short id (wire version 3), with when last heard; `None`
    /// where two stations (this node included) share the short id.
    shorts: BTreeMap<u32, (Option<NodeId>, u64)>,
    /// On radio links with a known bit rate: when the frames this router has handed
    /// to the driver should be off the air, by estimate.
    air_free_ms: u64,
    /// The link's transmit queue, as the host last reported it.
    queue: am_host::txq::QueueView,
    /// Duty-cycle limit in force, permille (1000: none).
    duty_permille: u16,
    /// Hash of this link's working-slot frequencies, where the driver lists them.
    slot_table: Option<u32>,
    /// Neighbours whose slot table differs from ours, with when last seen (issue 70).
    slot_mismatch: BTreeMap<NodeId, u64>,
    /// Operation is unattended and the link runs respond-only (issue 73).
    respond_only: bool,
    /// Stations that sent this node a frame addressed to it, with when: on a
    /// respond-only link, the only ones it may send to.
    called_by: BTreeMap<NodeId, u64>,
    /// On shared radio channels: the interval of the refresh hello to everyone (see
    /// "Hellos on radio channels"); `None` where each contact gets its own.
    hello_every_ms: Option<u64>,
    /// When the next refresh hello to everyone is due.
    next_hello_ms: u64,
    /// The next refresh hello to everyone carries our key, for a neighbour that has
    /// forgotten our short id.
    hello_with_key: bool,
    /// Size of the last refresh hello sent here, bytes.
    hello_bytes: usize,
    /// This round's ident interval, with jitter.
    ident_wait_ms: u64,
    /// When to send an ident out of turn, to a station that wrote to us and that we
    /// cannot place.
    ident_due_ms: Option<u64>,
    /// Which peers hear us here (see "Links that work one way only").
    both_ways: BTreeMap<NodeId, BothWays>,
}

/// What this node and a peer know about hearing each other on one link.
#[derive(Debug, Clone, Copy, Default)]
struct BothWays {
    /// Last sealed frame from the peer here.
    heard_ms: Option<u64>,
    /// Our last hello to it here: when, and whether it said that we hear the peer.
    told: Option<(u64, bool)>,
    /// The peer's hellos here said that it hears us: since when without a gap, and last.
    confirmed: Option<(u64, u64)>,
    /// When a contact last left this link because the peer no longer heard us here.
    failed: Option<u64>,
    /// The peer has said that it does not hear us here since then.
    deaf_since: Option<u64>,
    deaf_logged: bool,
}

impl BothWays {
    /// The peer's hello here said whether it hears us.
    fn said(&mut self, hears: bool, now: u64, window: u64) {
        if hears {
            let since = match self.confirmed {
                Some((since, last)) if now.saturating_sub(last) <= window => since,
                _ => now,
            };
            self.confirmed = Some((since, now));
            self.deaf_since = None;
            self.deaf_logged = false;
        } else {
            self.confirmed = None;
            self.deaf_since.get_or_insert(now);
        }
    }

    /// The peer hears us here, by what it said within `window`.
    fn works(&self, now: u64, window: u64) -> bool {
        self.confirmed
            .is_some_and(|(_, last)| now.saturating_sub(last) <= window)
    }

    /// Good enough to move a contact here: after a failure, one confirmation is not.
    /// The peer goes on saying that it hears us for `window` after the last frame it
    /// heard, so only a longer run shows that it heard another.
    fn trusted(&self, now: u64, window: u64) -> bool {
        self.works(now, window)
            && (self.failed.is_none() || self.confirmed.is_some_and(|(a, b)| b - a > window))
    }
}

/// Most short ids remembered per link.
const SHORTS_PER_LINK: usize = 1024;
/// Most public keys of other stations remembered.
const KEYS_KEPT: usize = 4096;

impl LinkInfo {
    /// Note that `node` was heard here with its key or its full id.
    fn learn_short(&mut self, node: NodeId, now: u64) {
        let s = crate::wire::short_id(&node.0);
        if s == 0 {
            return;
        }
        match self.shorts.get_mut(&s) {
            Some((Some(n), at)) if *n == node => *at = now,
            Some((who, at)) => {
                if who.is_some() {
                    tracing::info!(
                        short = s,
                        "two stations share a short id: full ids from now on"
                    );
                }
                *who = None;
                *at = now;
            }
            None => {
                if self.shorts.len() >= SHORTS_PER_LINK {
                    if let Some(old) = self
                        .shorts
                        .iter()
                        .filter(|(_, (w, _))| w.is_some())
                        .min_by_key(|(_, (_, at))| *at)
                        .map(|(k, _)| *k)
                    {
                        self.shorts.remove(&old);
                    }
                }
                self.shorts.insert(s, (Some(node), now));
            }
        }
    }

    /// Whether frames between this node and `peer` may use short ids here.
    fn short_ok(&self, peer: &[u8; 16]) -> bool {
        let clear = |id: &[u8; 16]| {
            *id == EVERYONE
                || matches!(self.shorts.get(&crate::wire::short_id(id)), Some((Some(n), _)) if n.0 == *id)
        };
        !self.leaf && clear(peer)
    }
}

/// What a link's receiver knows, for reading version 3 frames.
struct LinkDir<'a> {
    shorts: Option<&'a BTreeMap<u32, (Option<NodeId>, u64)>>,
    keys: &'a HashMap<NodeId, [u8; 32]>,
}

impl crate::wire::Directory for LinkDir<'_> {
    fn node(&self, short: u32) -> Option<[u8; 16]> {
        if let Some((n, _)) = self.shorts?.get(&short) {
            return n.map(|n| n.0);
        }
        // Not heard with its key since this link came up, for example because its
        // driver was restarted. A neighbour does not notice that and goes on with short
        // ids, so look among all the stations known.
        let mut known = self
            .keys
            .keys()
            .filter(|n| crate::wire::short_id(&n.0) == short);
        known.next().filter(|_| known.next().is_none()).map(|n| n.0)
    }
    fn key(&self, node: &[u8; 16]) -> Option<[u8; 32]> {
        self.keys.get(&NodeId(*node)).copied()
    }
}

/// Bundle fields and framing beyond the payload, for estimates of a bundle's size on
/// air (an upper figure for version 3 frames).
const BUNDLE_OVERHEAD_BYTES: usize = 200;

/// A frame kept back by the slot logic: its body and the messages it carries.
type HeldFrame = (Body, Vec<MessageRecord>);

/// The single frequency a link is on, if its capabilities name exactly one, or, on a
/// link with working slots, its calling channel (listed first).
fn single_frequency(caps: &am_host::caps::LinkCapabilities) -> Option<u64> {
    match caps.frequencies.as_slice() {
        [f] if f.low_hz == f.high_hz && f.low_hz > 0 => Some(f.low_hz),
        [f, ..] if caps.slots > 0 && f.low_hz == f.high_hz && f.low_hz > 0 => Some(f.low_hz),
        _ => None,
    }
}

/// A hash of a link's working-slot frequencies, in slot order, where the driver lists
/// the calling channel and then each slot (issue 70). Two stations move together only
/// when theirs match, so slot `n` is the same frequency at both ends.
fn slot_table_hash(caps: &am_host::caps::LinkCapabilities) -> Option<u32> {
    let n = usize::from(caps.slots);
    if n == 0 || caps.frequencies.len() != n + 1 {
        return None;
    }
    // FNV-1a over the slot count and each slot's frequency.
    let mut h: u32 = 0x811c_9dc5;
    let mut eat = |b: u8| {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    };
    eat(caps.slots);
    for f in &caps.frequencies[1..] {
        f.low_hz.to_be_bytes().into_iter().for_each(&mut eat);
    }
    Some(h)
}

/// Whether a link carries node names: wired, internet and proximity links, and any
/// other link of [`NAME_MIN_BPS`] or more; never a slower radio channel.
fn carries_names(caps: &am_host::caps::LinkCapabilities) -> bool {
    matches!(
        caps.carrier,
        HostCarrier::Internet | HostCarrier::Wired | HostCarrier::Proximity
    ) || caps.bitrate_bps.is_some_and(|b| b >= NAME_MIN_BPS)
}

/// The refresh-hello interval on a shared radio channel from its airtime budget (see
/// "Hellos on radio channels"), at least `floor_ms` (the configured refresh).
fn hello_interval_ms(
    caps: &am_host::caps::LinkCapabilities,
    duty_cycle_cap_permille: u16,
    hello_bytes: usize,
    floor_ms: u64,
) -> Option<u64> {
    let bps = caps.bitrate_bps.filter(|&b| b > 0)?;
    let air_ms = hello_bytes as f64 * 8_000.0 / bps as f64;
    let allowance = if duty_cycle_cap_permille > 0 && duty_cycle_cap_permille < 1000 {
        f64::from(duty_cycle_cap_permille) / 1000.0
    } else {
        IDENT_OPEN_SHARE
    };
    let ms = (air_ms / (HELLO_BUDGET * allowance)) as u64;
    Some(ms.clamp(floor_ms.min(IDENT_MAX_MS), IDENT_MAX_MS))
}

/// A random number below `n` (0 if `n` is 0).
fn random_below(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    u64::from_be_bytes(util::random_bytes()) % n
}

/// `ms`, moved at random by up to `permille` of itself either way.
fn jitter(ms: u64, permille: u64) -> u64 {
    let spread = ms * permille / 1000;
    ms - spread + random_below(2 * spread + 1)
}

/// The ident interval on a radio channel from its airtime budget (see "Idents on radio
/// channels"), or `None` on links that use the fixed intervals.
fn ident_interval_ms(
    caps: &am_host::caps::LinkCapabilities,
    duty_cycle_cap_permille: u16,
    ident_bytes: usize,
) -> Option<u64> {
    if carries_names(caps) {
        return None;
    }
    let bps = caps.bitrate_bps.filter(|&b| b > 0)?;
    let air_ms = ident_bytes as f64 * 8_000.0 / bps as f64;
    let allowance = if duty_cycle_cap_permille > 0 && duty_cycle_cap_permille < 1000 {
        f64::from(duty_cycle_cap_permille) / 1000.0
    } else {
        IDENT_OPEN_SHARE
    };
    let ms = (air_ms / (IDENT_BUDGET * allowance)) as u64;
    Some(ms.clamp(IDENT_MIN_MS, IDENT_MAX_MS))
}

/// A neighbour's name, and when it was last heard.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct KnownName {
    name: String,
    heard_ms: u64,
}

#[derive(Debug, Clone)]
struct Flight {
    /// The bundles, in the order sent, and whether the peer is each one's destination.
    /// One, or several in a batch.
    items: Vec<(BundleId, bool)>,
    /// The batch's number, if it is one.
    batch: Option<u16>,
    /// Its key in the link's transmit queue.
    key: u64,
    /// Acks of other stations that come before this peer's (see "One frame for several
    /// neighbours"); 0 when the frame is for this peer alone.
    turn: u8,
    /// It carries an SOS.
    sos: bool,
    /// When the ack is due: the estimated end of the last send on air, plus the ack's
    /// airtime and an allowance that doubles with each send.
    deadline_ms: u64,
    /// Times sent in this flight. An ack for any of them ends it.
    sends: u8,
    /// Pieces of it had to be sent again.
    repaired: bool,
    /// What went out, for a resend.
    body: Body,
    /// Message bytes in it.
    payload: usize,
    /// Its estimated airtime, ms (0 off radio).
    air_ms: u64,
    /// When the current copy was queued, and whether it has left the link's queue. A
    /// copy still queued (waiting behind more urgent frames, or for duty-cycle budget)
    /// does not time out, for up to [`UNSENT_MAX_MS`].
    queued_ms: u64,
    sent: bool,
    /// When the bundle went in pieces: their message number and the pieces, so that
    /// only those the receiver lacks are sent again (issue 65).
    frag: Option<(u32, Vec<Vec<u8>>)>,
    admit: Vec<MessageRecord>,
}

/// An ack for a bundle that came in a frame for several stations, held until the acks
/// before it have gone.
#[derive(Debug, Clone)]
struct TurnAck {
    link: LinkId,
    peer: NodeId,
    id: BundleId,
    status: AckStatus,
    /// Acks of other stations still to be heard before it.
    before: u8,
    /// When it goes anyway.
    due_ms: u64,
}

/// A neighbour that takes a bundle from a frame addressed to another.
struct Also {
    key: (NodeId, CarrierClass),
    offer: dtn_core::Offer,
    wire: WireBundle,
    admit: MessageRecord,
}

/// A flight given up without an ack: an ack that still comes is taken until `until_ms`.
#[derive(Debug, Clone)]
struct Lost {
    items: Vec<(BundleId, bool)>,
    batch: Option<u16>,
    until_ms: u64,
}

/// The ack this node gave for the last batch from a neighbour, to give again if it was
/// lost.
#[derive(Debug, Clone)]
struct BatchAck {
    num: u16,
    codes: Vec<u8>,
    /// Its bundles, for the receipts of those known to have arrived.
    ids: Vec<BundleId>,
    /// The message number of the batch's pieces, if it came in pieces.
    msg: Option<u32>,
    at_ms: u64,
}

/// A neighbour whose hellos say it is an internet gateway.
#[derive(Debug, Clone, Copy)]
struct HeardGateway {
    carrier: CarrierClass,
    /// Its last hello did not say it is out of service.
    serving: bool,
    first_heard_ms: u64,
    last_heard_ms: u64,
    /// The area its last hello gave (on radio links, while it serves).
    area: Option<am_geo::Cell>,
}

/// Hellos that wait to go out together on a shared radio channel.
#[derive(Debug)]
struct Greetings {
    /// When the first of them was planned.
    since_ms: u64,
    /// Where in the answer window they go, in thousandths. Drawn once: the earliest of
    /// a draw for each station would come at the start of the window more often the more
    /// stations there are.
    at_permille: u64,
    /// Stations to greet, with the hello to everyone that made them known here, if one
    /// did: taken in once the contact is open.
    greet: BTreeMap<(NodeId, CarrierClass), Option<WireHello>>,
    /// Stations whose opening hello is in and that wait for ours.
    answer: BTreeSet<(NodeId, CarrierClass)>,
    /// When the last of those opening hellos came.
    last_ms: u64,
}

impl Greetings {
    /// When they go, on a link with this answer window and hello airtime.
    fn due_ms(&self, window_ms: u64, hello_ms: u64) -> u64 {
        if self.greet.is_empty() {
            // Only answers: once no more opening hellos come in.
            (self.last_ms + ANSWER_SETTLE_HELLOS * hello_ms).min(self.since_ms + window_ms)
        } else {
            self.since_ms + window_ms * self.at_permille / 1000
        }
    }
}

#[derive(Debug)]
struct Contact {
    link: LinkId,
    opened_ms: u64,
    /// "contact open" was logged, so its end is too.
    logged_open: bool,
    hello_sent_ms: u64,
    hello_rcvd_ms: Option<u64>,
    /// The peer waits for our hello, which is planned (see [`Greetings::answer`]).
    owes_hello: bool,
    peer_session: Option<u32>,
    last_refresh_ms: u64,
    last_heard_ms: u64,
    flight: Option<Flight>,
    paused_until: u64,
    /// Until then only SOS bundles are offered: an ordinary one was taken back for
    /// want of duty-cycle budget (issue 62).
    sos_only_until: u64,
    /// Opening hellos sent without an answer, and the wait before the next.
    hello_tries: u8,
    hello_retry_ms: u64,
    sent: u64,
    received: u64,
    retries: u64,
    peer_leaf: bool,
    peer_channels: usize,
    /// Opened by this router for a leaf on a leaf link; it lasts while the link does.
    kept: bool,
    /// The peer said it lacks our key: put it in our bundles to this peer.
    send_key: bool,
    /// This node started or stopped serving as a gateway after its opening hello went
    /// out and before the peer's came in: tell the peer once the contact is open.
    role_news: bool,
    /// Flights given up in a row; reset by an ack.
    failures: u32,
    /// The last flight given up, whose ack is still welcome.
    lost: Option<Lost>,
    /// The salt of the peer's last summary, and the bundles for the peer, sent without
    /// an answer, that it listed.
    listed: (u8, Vec<BundleId>),
    /// The peer's hellos say it reads batches.
    peer_batches: bool,
    /// Most bundles in the next flight here, within the configured limit.
    batch: usize,
}

/// Of the bundles a summary with `salt` lists (`now`), those that the peer holds almost surely:
/// listed in the one before it too (`last`), hashed with another salt. A plain summary
/// (salt 0) would only repeat its answer, so its word is taken at once.
fn listed_twice(last: &mut (u8, Vec<BundleId>), salt: u8, now: Vec<BundleId>) -> Vec<BundleId> {
    if salt == 0 {
        return now;
    }
    if last.0 == salt {
        // The same hello again tells nothing new.
        return Vec::new();
    }
    let sure = now.iter().filter(|id| last.1.contains(id)).copied();
    let sure = sure.collect();
    *last = (salt, now);
    sure
}

/// Pause before offering a contact another bundle after `failures` flights in a row
/// were given up: doubling, and the longest once the contact looks one-way.
fn failure_pause_ms(failures: u32) -> u64 {
    if failures >= ONE_WAY_AFTER {
        MAX_PAUSE_MS
    } else {
        (PAUSE_MS << failures.min(16)).min(MAX_PAUSE_MS)
    }
}

/// Airtime of a frame of `bytes` on a radio link at `bitrate_bps`, with key-up and
/// link framing.
fn airtime_ms(bytes: usize, bitrate_bps: u32) -> u64 {
    KEYUP_MS + (bytes as u64 + LINK_OVERHEAD_BYTES) * 8_000 / u64::from(bitrate_bps.max(1))
}

#[derive(Debug, Default, Clone, Serialize)]
struct Counters {
    originated: u64,
    delivered_here: u64,
    stored_for_others: u64,
    duplicates: u64,
    rejected: u64,
    arrived_expired: u64,
    invalid: u64,
    bundles_sent: u64,
    bundles_acked: u64,
    ack_timeouts: u64,
    refused_by_host: u64,
    expired_dropped: u64,
    cancels_sent: u64,
    bad_cancel_signatures: u64,
    beacons_sent: u64,
    beacons_kept: u64,
    frames_in: u64,
    frames_out: u64,
    /// Idents skipped on radio channels because another frame went out recently.
    idents_suppressed: u64,
    /// Neighbours found by overhearing frames addressed to other nodes.
    overheard_peers: u64,
    /// Version 3 frames dropped because the sender's short id was not known here.
    unresolved_frames: u64,
    /// Bundles sent again in the same flight after an ack time-out.
    bundle_resends: u64,
    /// Batches sent and received, and acks for one given again.
    batches_sent: u64,
    batches_received: u64,
    /// Bundles sent once for several neighbours, and those taken from a frame that was
    /// addressed to another station.
    shared_sent: u64,
    shared_received: u64,
    batch_acks_repeated: u64,
    /// Flights given up after their last send went unacknowledged.
    flights_given_up: u64,
    /// Acks that came after their flight was given up, and were taken.
    late_acks: u64,
    /// Bundles held back on a contact after a flight with no answer.
    bundles_held_back: u64,
    /// Of those, bundles the destination's summary later listed: delivered.
    delivered_by_summary: u64,
    /// Delivery receipts sent, with acks and to neighbours still carrying the message.
    receipts_sent: u64,
    /// Copies dropped because a receipt showed that the message had arrived.
    receipts_taken: u64,
    /// Receipts for a message held here that did not check.
    receipts_refused: u64,
    /// Mail sent on to the node where the person it is for is now.
    sent_on: u64,
    /// Flights taken back because their bundle was waiting for duty-cycle budget.
    held_for_airtime: u64,
    /// Refresh hellos sent to everyone on shared radio channels.
    hellos_to_everyone: u64,
    /// Answers to a station heard on a shared radio channel sent after a random delay.
    hellos_delayed: u64,
    /// Stations left heard-only after unanswered hellos.
    hellos_unanswered: u64,
    /// Reports of missing pieces sent, as the receiver of a fragmented frame.
    piece_reports_sent: u64,
    /// Pieces sent again because a receiver reported them missing.
    pieces_resent: u64,
    /// Bundles held back on a contact because they cannot be cut into few enough
    /// pieces for the link.
    too_large_for_link: u64,
    /// Bundles a peer refused (rejected, expired, invalid), not offered to it again
    /// during that contact.
    bundles_refused_by_peer: u64,
    /// Messages for this node that only a later version can deliver.
    newer_refused: u64,
    /// Hellos, acks and slot moves dropped because they were not sealed, or their
    /// seal did not check (issue 67).
    unsealed_dropped: u64,
    /// Sealed frames dropped because they were heard before (replayed).
    replays_dropped: u64,
    /// Ident sessions that did not match the session of the station's last hello.
    ident_session_mismatches: u64,
    bytes_in: u64,
    bytes_out: u64,
    /// Frames a radio driver dropped instead of sending (rig off frequency, no
    /// callsign, too large), with the last reason (issue 71).
    frames_not_sent: u64,
    last_not_sent: Option<String>,
    /// Frames pushed out of a full working-slot hold queue (issue 69).
    slot_frames_dropped: u64,
    /// Slot moves refused because the neighbour's slot table differs (issue 70).
    slot_table_mismatches: u64,
    /// Slots given up because the radio could not be retuned (issue 70).
    retune_failures: u64,
    /// Frames not sent on respond-only links: to everyone, or to a station that had
    /// not called (issue 73).
    respond_only_withheld: u64,
    /// Times a shared radio channel went to SOS only because this node had used its
    /// hourly share of it (issue 77).
    airtime_share_reached: u64,
}

/// A unit queued on a radio link whose transmission the driver has not reported yet.
/// Counters and the radio log take it only once it is sent (issue 71).
#[derive(Debug)]
struct PendingTx {
    link: LinkId,
    carrier: CarrierClass,
    peer: Option<NodeId>,
    kind: &'static str,
    frames: usize,
    bytes: usize,
    air_ms: u64,
    queued_ms: u64,
}

/// On a respond-only link, how long after a station called this node it may be
/// answered.
const RESPOND_WINDOW_MS: u64 = 10 * 60_000;

/// How long a radio unit may wait for its transmission report before it is forgotten
/// (refused by the host, dropped from a full queue).
const PENDING_TX_MS: u64 = 3_600_000;
/// Keys for radio units that have no key of their own, so their transmission is
/// reported: the top bit set, then a counter.
const OWN_KEY_BIT: u64 = 1 << 63;

/// The live router.
pub struct Router {
    key: NodeKey,
    me: NodeId,
    public: [u8; 32],
    session: u32,
    cfg: RouterConfig,
    engine: Box<Eng>,
    dir: Option<PathBuf>,
    held: HashMap<BundleId, Held>,
    /// Mail for persons delivered here, as it was signed, for sending it on if they move:
    /// when it expires, and the bundle.
    person_mail: HashMap<MessageId, (u64, Vec<u8>)>,
    /// Own messages: host id to bundle id and expiry.
    by_mid: HashMap<MessageId, (BundleId, u64)>,
    /// Own bundles: how many peers have taken a copy.
    taken_by: HashMap<BundleId, u32>,
    /// Own bundles delivered to their destination or cancelled: no more state updates.
    settled: HashSet<BundleId>,
    links: BTreeMap<LinkId, LinkInfo>,
    contacts: BTreeMap<(NodeId, CarrierClass), Contact>,
    tomb_sigs: HashMap<BundleId, WireTombstone>,
    /// Neighbours heard claiming to be internet gateways, by node.
    gateways: BTreeMap<NodeId, HeardGateway>,
    /// This node's region (H3 resolution 3), from the configured position.
    region: Option<u64>,
    /// This node is an internet gateway (see [`Router::settle_role`]).
    gateway_role: bool,
    /// The backbone driver says the uplink works and the record is published.
    serving: bool,
    /// Exits last handed to the policy.
    exits: Vec<ExitRoute>,
    /// The region each node last sent from, and when (from signed origin hints).
    regions: HashMap<NodeId, (u64, u64)>,
    channels: Vec<(String, u32)>,
    /// This node's name as last sent, and its signed frame.
    name: Option<crate::wire::WireName>,
    /// Names other nodes sent, by node.
    names: BTreeMap<NodeId, KnownName>,
    /// Backbone beacons carried for gateways.
    beacons: BeaconCache,
    /// When the backbone driver was last told which nodes have messages waiting.
    sought_ms: u64,
    /// Nodes connected over the internet that hold mail for others, and for whom.
    keeps: HashMap<NodeId, Vec<NodeId>>,
    /// This gateway's own beacon, from the backbone driver, while serving.
    own_beacon: Vec<u8>,
    /// When each view last went to, or came from, each neighbour.
    beacon_sent: HashMap<(NodeId, [u8; 16]), u64>,
    /// Beacons received, for this node's backbone driver.
    beacons_for_driver: Vec<Vec<u8>>,
    /// Tickets to give to neighbours that ask for a way in, from the backbone driver.
    ways: Vec<Vec<u8>>,
    /// Ask the neighbours for some, and when each was asked last.
    ways_wanted: bool,
    ways_asked: HashMap<(NodeId, LinkId), u64>,
    /// When each neighbour was last given some.
    ways_given: HashMap<NodeId, u64>,
    /// Tickets received, for this node's backbone driver.
    ways_for_driver: Vec<Vec<u8>>,
    /// The view tags each neighbour's last hello listed.
    peer_views: HashMap<NodeId, Vec<ViewTag>>,
    /// Gateway records for the gateway map, by gateway key.
    map: BTreeMap<[u8; 32], MapEntry>,
    /// The backbone driver's records as last taken, to notice changes.
    map_from_driver: Vec<am_host::gateway::SharedRecord>,
    /// This node runs a backbone driver: its map is the driver's catalog.
    map_is_catalog: bool,
    /// The record sequence of each gateway last sent to, or received from, each
    /// neighbour, and when.
    map_sent: HashMap<(NodeId, [u8; 32]), (u64, u64)>,
    /// Public keys of stations heard with one (idents, first hellos, names), for
    /// version 3 bundles that leave the originator's key out.
    keys: HashMap<NodeId, [u8; 32]>,
    /// Public keys of nodes further away, from the bundles they sent: a message to one
    /// carries the check of its receipt.
    origin_keys: HashMap<NodeId, [u8; 32]>,
    /// Receipts of the bundles the engine knows to have arrived.
    receipts: HashMap<BundleId, WireReceipt>,
    /// A bundle was settled by the input being handled: its receipt is news.
    receipt_news: bool,
    stats: Counters,
    /// Stations worked and frames sent or heard on radio links.
    radio: crate::radiolog::RadioLog,
    /// Time of the input being handled, for frame bookkeeping.
    now_ms: u64,
    frag_msg: u32,
    /// Estimated airtime of the last frame [`Router::send`] queued, ms (0 off radio).
    last_air_ms: u64,
    /// The message number and pieces of the last frame [`Router::send`] cut into
    /// pieces for one peer, kept for selective repeat (issue 65).
    last_frag: Option<(u32, Vec<Vec<u8>>)>,
    /// Acks waiting for their turn (see "One frame for several neighbours").
    turn_acks: Vec<TurnAck>,
    /// Number of the last batch sent.
    batch_num: u16,
    /// The last batch ack given to each neighbour.
    batch_acks: BTreeMap<NodeId, BatchAck>,
    /// The last frame [`Router::send`] refused was too large for the link.
    too_large: bool,
    started_ms: u64,
    last_gc_ms: u64,
    /// The greetings that wait on each shared radio channel (see "Hellos on radio
    /// channels").
    greetings: BTreeMap<LinkId, Greetings>,
    /// Stations on shared radio channels whose hello to everyone is to be answered with
    /// the beacons and receipts they lack, and when.
    beacons_due: BTreeMap<(NodeId, LinkId), u64>,
    saved_seq: u32,
    /// Counter of the sealed frames sent in this session (see "Sealed frames").
    seal_counter: u64,
    /// Keys shared with other stations, from their public keys in [`Router::keys`].
    pair_keys: HashMap<NodeId, [u8; 32]>,
    /// Each station's session and seal counters as last authenticated.
    peer_seals: HashMap<NodeId, PeerSeal>,
    /// Radio units queued and not yet reported sent, by key (issue 71).
    pending_tx: HashMap<u64, PendingTx>,
    /// What each link carried, kept while the link is down (issue 72).
    link_stats: BTreeMap<LinkId, crate::linkstats::LinkStats>,
    /// Links whose driver is dropping frames, told to the operator (issue 72).
    not_sending: BTreeSet<LinkId>,
    /// Conditions for the operator, handed out with the next actions.
    notices: Vec<Notice>,
    /// Shared radio channels on which this node used its hourly share (issue 77).
    over_share: BTreeSet<LinkId>,
    /// The frame being handled was joined from pieces already counted as heard.
    rejoined: bool,
    /// Counter for [`OWN_KEY_BIT`] keys.
    own_keys: u64,
    /// Append-only transmit log on disk.
    tx_log: crate::radiolog::TxLog,
}

/// What a station's sealed frames have shown so far: its session, and which counters
/// near the highest have been seen, so a frame replayed on the air is not taken twice.
#[derive(Debug, Clone, Copy)]
struct PeerSeal {
    session: u32,
    high: u64,
    /// Bit `i`: counter `high - i` seen.
    seen: u64,
}

impl PeerSeal {
    const fn new(session: u32, counter: u64) -> Self {
        Self {
            session,
            high: counter,
            seen: 1,
        }
    }

    /// Take `counter` if it has not been seen and is not too far behind the highest.
    /// Frames may arrive out of order (a queue lets acks pass hellos), so up to 63
    /// counters back are still taken once each.
    fn take(&mut self, counter: u64) -> bool {
        if counter > self.high {
            let shift = counter - self.high;
            self.seen = if shift >= 64 { 0 } else { self.seen << shift };
            self.seen |= 1;
            self.high = counter;
            return true;
        }
        let back = self.high - counter;
        if back >= 64 {
            return false;
        }
        let bit = 1u64 << back;
        let fresh = self.seen & bit == 0;
        self.seen |= bit;
        fresh
    }
}

impl std::fmt::Debug for Router {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Router")
            .field("me", &hex(self.me))
            .field("held", &self.held.len())
            .field("contacts", &self.contacts.len())
            .finish_non_exhaustive()
    }
}

fn hex(n: NodeId) -> String {
    util::hex(&n.0)
}

fn short(id: &BundleId) -> String {
    format!("{}:{}", &hex(id.src)[..8], id.seq)
}

const fn ts(ms: u64) -> Timestamp {
    Timestamp(ms)
}

/// Channel id of an open channel name: FNV-1a over the trimmed, lowercased name. Never
/// [`NEIGHBOURHOOD`].
#[must_use]
pub fn channel_id(name: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in name.trim().to_lowercase().bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    if h == NEIGHBOURHOOD {
        1
    } else {
        h
    }
}

/// The region (H3 resolution 3) of a position.
fn region_of(position: Option<[f64; 2]>) -> Option<u64> {
    position.and_then(|[lat, lng]| {
        am_geo::Cell::from_lat_lng(lat, lng, am_geo::Cell::REGION_RES)
            .ok()
            .map(am_geo::Cell::to_u64)
    })
}

/// The role every gateway holds.
pub use am_host::dirmsg::GATEWAY_ROLE;

fn role_channel(role: &str) -> u32 {
    channel_id(&format!("role:{role}"))
}

fn class_code(c: HostClass) -> u8 {
    HostClass::ALL
        .iter()
        .position(|x| *x == c)
        .and_then(|i| u8::try_from(i).ok())
        .unwrap_or(u8::MAX)
}

fn class_from_code(c: u8) -> Option<HostClass> {
    HostClass::ALL.get(c as usize).copied()
}

const fn core_class(c: HostClass) -> MessageClass {
    match c {
        HostClass::Sos => MessageClass::Sos,
        HostClass::SosAck => MessageClass::SosAck,
        HostClass::ResponderOps => MessageClass::ResponderOps,
        HostClass::Triage => MessageClass::Triage,
        HostClass::Bulletin => MessageClass::Bulletin,
        HostClass::Reunification => MessageClass::Reunification,
        HostClass::Status => MessageClass::Status,
        HostClass::Chat => MessageClass::Chat,
        HostClass::Experiment => MessageClass::Experiment,
    }
}

const fn tier_from(c: u8) -> Option<Priority> {
    Some(match c {
        0 => Priority::Sos,
        1 => Priority::Responder,
        2 => Priority::Civilian,
        _ => return None,
    })
}

const fn tier_name(p: Priority) -> &'static str {
    match p {
        Priority::Sos => "sos",
        Priority::Responder => "responder",
        Priority::Civilian => "civilian",
    }
}

const fn protection_code(p: Protection) -> u8 {
    match p {
        Protection::SignedOnly => 0,
        Protection::BridgeEncrypted => 1,
        Protection::EndToEnd => 2,
    }
}

const fn protection_from(c: u8) -> Option<Protection> {
    Some(match c {
        0 => Protection::SignedOnly,
        1 => Protection::BridgeEncrypted,
        2 => Protection::EndToEnd,
        _ => return None,
    })
}

const fn core_carrier(c: HostCarrier) -> CarrierClass {
    match c {
        HostCarrier::Internet => CarrierClass::Internet,
        HostCarrier::Telephony => CarrierClass::Telephony,
        HostCarrier::LicenceFree => CarrierClass::LicenceFree,
        HostCarrier::Amateur => CarrierClass::Amateur,
        HostCarrier::Wired => CarrierClass::Wired,
        HostCarrier::Proximity => CarrierClass::Proximity,
    }
}

const fn carrier_name(c: CarrierClass) -> &'static str {
    match c {
        CarrierClass::Internet => "internet",
        CarrierClass::Telephony => "telephony",
        CarrierClass::LicenceFree => "licence-free",
        CarrierClass::Amateur => "amateur",
        CarrierClass::Wired => "wired",
        CarrierClass::Proximity => "proximity",
    }
}

/// The driver instance a link belongs to (see [`am_host::LinkSink`]).
fn instance(link: &LinkId) -> &str {
    link.split_once('/').map_or(link, |(i, _)| i)
}

/// Lower is better when choosing which link to a peer sends.
const fn rank(i: InterfaceKind) -> u8 {
    match i {
        InterfaceKind::Ethernet => 0,
        InterfaceKind::Wifi => 1,
        InterfaceKind::Simulated | InterfaceKind::Other => 2,
        // Last: a peer that is also a radio or LAN neighbour is reached that way.
        InterfaceKind::Backbone => 5,
        InterfaceKind::Ble => 3,
        InterfaceKind::AttachedRadio => 4,
    }
}

fn wire_dst(d: dtn_core::Destination) -> WireDst {
    match (d.node(), d.channel()) {
        (Some(n), _) => WireDst::Node(n.0),
        (None, Some(c)) => WireDst::Channel(c),
        (None, None) => WireDst::Channel(NEIGHBOURHOOD),
    }
}

fn core_dst(d: WireDst) -> dtn_core::Destination {
    match d {
        WireDst::Node(n) => dtn_core::Destination::Node(NodeId(n)),
        WireDst::Channel(c) => dtn_core::Destination::Channel(c),
    }
}

/// The engine metadata a received (or reloaded) bundle stands for. `None` if the payload's
/// class disagrees with the signed one. A class or tier from a later version counts as an
/// ordinary civilian message here, and a protection as the one that fewest links may carry;
/// the bundle itself goes on as it came (see [`pass_on`]).
fn meta_of(w: &WireBundle, p: &Payload) -> Option<BundleMeta> {
    if class_from_code(w.class).is_some_and(|c| c != p.message.class) {
        return None;
    }
    let class = core_class(p.message.class);
    let orig = tier_from(w.orig_tier).unwrap_or(Priority::Civilian);
    let cur = tier_from(w.tier).unwrap_or(Priority::Civilian);
    // A relay may lower the tier, never raise it; lower discriminant is more urgent.
    let tier = class.clamp_tier(orig.max(cur));
    Some(BundleMeta {
        id: BundleId {
            src: NodeId(w.src()),
            seq: w.seq,
        },
        dst: core_dst(w.dst),
        class,
        tier,
        protection: protection_from(w.protection).unwrap_or(Protection::EndToEnd),
        created: ts(w.created_ms),
        lifetime_ms: w.lifetime_ms,
        size: u32::try_from(p.message.body.len() + p.sent_on.len()).unwrap_or(u32::MAX),
        copies: w.copies,
        hops: w.hops,
        hop_limit: w.hop_limit,
        auth: Auth::Signed,
        region: w.region,
        backboned: w.backboned,
        label: am_host::message::effective_label(p.label, &p.message),
    })
}

/// Write what relays change into `w`, from the engine's copy of it. The tier stays as it
/// came where this version cannot read it, or the class that bounds it.
fn pass_on(w: &mut WireBundle, m: &BundleMeta) {
    if class_from_code(w.class).is_some() && tier_from(w.tier).is_some() {
        w.tier = m.tier as u8;
    }
    w.copies = m.copies;
    w.hops = m.hops;
    w.backboned = m.backboned;
}

fn record(p: &Payload, src: NodeId, flow: Flow, now: u64) -> MessageRecord {
    MessageRecord {
        id: p.mid,
        seq: 0,
        flow,
        source_node: hex(src),
        owner: None,
        sender_name: p.sender_name.clone(),
        from_person: p.writer.as_ref().map(Handle::address),
        message: p.message.clone(),
        label: p.label,
        created_ms: p.created_ms,
        updated_ms: now,
        state: Lifecycle::Received,
    }
}

pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

impl Router {
    /// A router for the node with `key`. `dir` keeps the sequence number and, when
    /// `cfg.persist` is set, held bundles; without it nothing survives a restart.
    ///
    /// # Errors
    /// The state folder cannot be created or read.
    pub fn new(key: NodeKey, cfg: RouterConfig, dir: Option<PathBuf>) -> Result<Self, HostError> {
        let now = util::now_ms();
        let me = NodeId(key.node_id());
        let policy = match cfg.policy {
            PolicyKind::Epidemic => HostPolicy::Epidemic(Epidemic),
            PolicyKind::SprayAndWait => {
                let spray = SprayAndWait { copies: cfg.copies };
                if cfg.renew_copies_s == 0 {
                    HostPolicy::Spray(spray)
                } else {
                    HostPolicy::Renew(SprayAndRenew {
                        spray,
                        every_ms: cfg.renew_copies_s.saturating_mul(1000),
                    })
                }
            }
        };
        let region = region_of(cfg.position);
        let mut policy = Backbone::new(policy, BackboneParams::default());
        policy.set_backbone(region, false);
        let mut engine = Box::new(Eng::new(me, RegProfile::default(), policy));
        engine.set_store_limit(cfg.store_limit, ts(now));
        engine.set_credentialed(cfg.credentialed);
        engine.set_leaf(cfg.leaf);
        engine.set_routing_matrix(cfg.radio_caps.routing_matrix());
        let mut channels = vec![("(neighbourhood)".to_string(), NEIGHBOURHOOD)];
        channels.extend(cfg.channels.iter().map(|c| (c.clone(), channel_id(c))));
        channels.extend(
            cfg.roles
                .iter()
                .map(|r| (format!("role:{r}"), role_channel(r))),
        );
        for (_, c) in &channels {
            engine
                .join_channel(*c)
                .map_err(|e| HostError::Config(format!("dtn: cannot join channel: {e:?}")))?;
        }
        let mut r = Self {
            gateway_role: false,
            public: key.public(),
            key,
            me,
            session: u32::from_be_bytes(util::random_bytes()),
            cfg,
            engine,
            dir,
            held: HashMap::new(),
            person_mail: HashMap::new(),
            by_mid: HashMap::new(),
            taken_by: HashMap::new(),
            settled: HashSet::new(),
            links: BTreeMap::new(),
            contacts: BTreeMap::new(),
            tomb_sigs: HashMap::new(),
            gateways: BTreeMap::new(),
            region,
            serving: false,
            exits: Vec::new(),
            regions: HashMap::new(),
            channels,
            name: None,
            names: BTreeMap::new(),
            beacons: BeaconCache::new(BEACONS_CARRIED),
            sought_ms: 0,
            keeps: HashMap::new(),
            own_beacon: Vec::new(),
            beacon_sent: HashMap::new(),
            beacons_for_driver: Vec::new(),
            ways: Vec::new(),
            ways_wanted: false,
            ways_asked: HashMap::new(),
            ways_given: HashMap::new(),
            ways_for_driver: Vec::new(),
            peer_views: HashMap::new(),
            map: BTreeMap::new(),
            map_from_driver: Vec::new(),
            map_is_catalog: false,
            map_sent: HashMap::new(),
            keys: HashMap::new(),
            origin_keys: HashMap::new(),
            receipts: HashMap::new(),
            receipt_news: false,
            stats: Counters::default(),
            radio: crate::radiolog::RadioLog::new(None),
            now_ms: 0,
            frag_msg: 0,
            last_air_ms: 0,
            last_frag: None,
            turn_acks: Vec::new(),
            batch_num: 0,
            batch_acks: BTreeMap::new(),
            too_large: false,
            started_ms: now,
            last_gc_ms: now,
            greetings: BTreeMap::new(),
            beacons_due: BTreeMap::new(),
            saved_seq: 0,
            seal_counter: 0,
            pair_keys: HashMap::new(),
            peer_seals: HashMap::new(),
            pending_tx: HashMap::new(),
            link_stats: BTreeMap::new(),
            not_sending: BTreeSet::new(),
            notices: Vec::new(),
            over_share: BTreeSet::new(),
            rejoined: false,
            own_keys: 0,
            tx_log: crate::radiolog::TxLog::new(None),
        };
        r.load(now)?;
        r.radio = crate::radiolog::RadioLog::new(r.dir.as_deref());
        r.tx_log = crate::radiolog::TxLog::new(r.dir.as_deref());
        Ok(r)
    }

    fn bundle_dir(&self) -> Option<PathBuf> {
        self.dir
            .as_ref()
            .filter(|_| self.cfg.persist)
            .map(|d| d.join("bundles"))
    }

    fn person_mail_path(&self, id: &MessageId) -> Option<PathBuf> {
        self.dir
            .as_ref()
            .filter(|_| self.cfg.persist)
            .map(|d| d.join("person-mail").join(format!("{id}.bundle")))
    }

    /// Keep the signed bundle of mail for a person that is delivered here.
    fn keep_person_mail(&mut self, w: &WireBundle, p: &Payload) {
        if !matches!(p.message.destination, Destination::Person { .. })
            || self.person_mail.contains_key(&p.mid)
        {
            return;
        }
        if self.person_mail.len() >= self.cfg.store_limit {
            if let Some(id) = self
                .person_mail
                .iter()
                .min_by_key(|(_, (until, _))| *until)
                .map(|(id, _)| *id)
            {
                self.drop_person_mail(&id);
            }
        }
        let bytes = w.encode_v3(true);
        if let Some(path) = self.person_mail_path(&p.mid) {
            if let Err(e) = write_atomic(&path, &bytes) {
                tracing::warn!(error = %e, "could not save mail held for a person");
            }
        }
        self.person_mail
            .insert(p.mid, (w.created_ms.saturating_add(w.lifetime_ms), bytes));
    }

    fn drop_person_mail(&mut self, id: &MessageId) {
        if self.person_mail.remove(id).is_some() {
            if let Some(path) = self.person_mail_path(id) {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    /// Mail for a person from its signed bundle, if that is genuine.
    fn read_person_mail(bytes: &[u8]) -> Option<(WireBundle, Payload)> {
        let w = WireBundle::decode_v3(bytes).filter(WireBundle::verify)?;
        let p = crate::payload::decode(&w)?;
        meta_of(&w, &p)?;
        (p.sent_on.is_empty() && matches!(p.message.destination, Destination::Person { .. }))
            .then_some((w, p))
    }

    fn load_person_mail(&mut self, dir: &Path, now: u64) -> std::io::Result<()> {
        let dir = dir.join("person-mail");
        std::fs::create_dir_all(&dir)?;
        for entry in std::fs::read_dir(&dir)?.flatten() {
            let path = entry.path();
            let good = std::fs::read(&path).ok().and_then(|b| {
                let (w, p) = Self::read_person_mail(&b)?;
                let until = w.created_ms.saturating_add(w.lifetime_ms);
                (until > now).then_some((p.mid, (until, b)))
            });
            match good {
                Some((id, kept)) => {
                    self.person_mail.insert(id, kept);
                }
                None => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        Ok(())
    }

    /// Send mail held here for a person on to `node`, where they are now.
    fn send_on(
        &mut self,
        ctx: &ForwarderCtx<'_>,
        rec: &MessageRecord,
        node: &str,
        now: u64,
    ) -> Vec<Action> {
        let mut on = rec.clone();
        if let Destination::Person { node: n, .. } = &mut on.message.destination {
            node.clone_into(n);
        }
        if rec.source_node == ctx.local_node {
            return self.submit(ctx, &on, now);
        }
        let Some((until, bytes)) = self.person_mail.get(&rec.id).cloned() else {
            tracing::warn!(id = %rec.id, "mail for a person who moved is not held any more");
            return Vec::new();
        };
        let left_s = until.saturating_sub(now) / 1000;
        if left_s == 0 {
            return Vec::new();
        }
        on.message.destination = Destination::Node { id: node.into() };
        on.message.lifetime_s = Some(u32::try_from(left_s).unwrap_or(u32::MAX));
        on.message.content_type = "text/plain; charset=utf-8".into();
        on.message.body.clear();
        on.message.region = None;
        on.sender_name = None;
        on.from_person = None;
        on.created_ms = now;
        self.stats.sent_on += 1;
        self.originate(ctx, &on, bytes, now)
    }

    fn bundle_path(&self, id: &BundleId) -> Option<PathBuf> {
        self.bundle_dir()
            .map(|d| d.join(format!("{}-{}.bundle", hex(id.src), id.seq)))
    }

    /// Restore the sequence number and held bundles.
    fn load(&mut self, now: u64) -> Result<(), HostError> {
        let Some(dir) = self.dir.clone() else {
            return Ok(());
        };
        std::fs::create_dir_all(&dir)?;
        self.names = std::fs::read(dir.join("names.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<BTreeMap<String, KnownName>>(&b).ok())
            .map(|m| {
                m.into_iter()
                    .filter_map(|(k, v)| Some((NodeId(util::unhex::<16>(&k)?), v)))
                    .filter(|(_, v)| {
                        am_host::config::normalise_node_name(&v.name)
                            .ok()
                            .as_deref()
                            == Some(v.name.as_str())
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut seq = std::fs::read_to_string(dir.join("seq"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0);
        if let Some(bdir) = self.bundle_dir() {
            std::fs::create_dir_all(&bdir)?;
            let mut loaded = 0usize;
            for entry in std::fs::read_dir(&bdir)?.flatten() {
                let path = entry.path();
                // `.bundle`: wire version 3 encoding. `.bin`: a router before version 3
                // saved it; it is rewritten as `.bundle` below.
                let legacy = match path.extension().and_then(|e| e.to_str()) {
                    Some("bundle") => false,
                    Some("bin") => true,
                    _ => {
                        let _ = std::fs::remove_file(&path);
                        continue;
                    }
                };
                let good = std::fs::read(&path).ok().and_then(|b| {
                    let w = if legacy {
                        WireBundle::decode(&b)?
                    } else {
                        WireBundle::decode_v3(&b)?
                    };
                    if !w.verify() {
                        return None;
                    }
                    let p = crate::payload::decode(&w)?;
                    let m = meta_of(&w, &p)?;
                    Some((w, p, m))
                });
                let Some((w, p, m)) = good else {
                    tracing::warn!(path = %path.display(), "dropping unreadable held bundle");
                    let _ = std::fs::remove_file(&path);
                    continue;
                };
                if m.is_expired(ts(now)) || self.engine.inject(m, ts(now)).is_err() {
                    let _ = std::fs::remove_file(&path);
                    continue;
                }
                if legacy {
                    let new = bdir.join(format!("{}-{}.bundle", hex(m.id.src), m.id.seq));
                    if write_atomic(&new, &w.encode_v3(true)).is_ok() {
                        let _ = std::fs::remove_file(&path);
                    }
                }
                if m.id.src == self.me {
                    seq = seq.max(m.id.seq.wrapping_add(1));
                }
                if m.id.src == self.me && p.sent_on.is_empty() {
                    self.by_mid.insert(p.mid, (m.id, m.expires().0));
                }
                self.held.insert(
                    m.id,
                    Held {
                        wire: w,
                        payload: p,
                        since_ms: now,
                    },
                );
                loaded += 1;
            }
            self.load_person_mail(&dir, now)?;
            if loaded > 0 {
                tracing::info!(bundles = loaded, "router restored held bundles");
            }
        }
        self.engine.set_next_seq(seq);
        self.saved_seq = seq;
        Ok(())
    }

    fn save_names(&self) {
        let Some(dir) = &self.dir else {
            return;
        };
        let m: BTreeMap<String, &KnownName> =
            self.names.iter().map(|(k, v)| (hex(*k), v)).collect();
        if let Err(e) = serde_json::to_vec(&m)
            .map_err(std::io::Error::other)
            .and_then(|b| write_atomic(&dir.join("names.json"), &b))
        {
            tracing::warn!(error = %e, "could not save node names");
        }
    }

    /// Send this node's name to `peer` on `link`, if the link carries names.
    fn send_name(&mut self, link: &LinkId, peer: NodeId, out: &mut Vec<Action>) {
        if !self.links.get(link).is_some_and(|l| l.names && !l.leaf) {
            return;
        }
        if let Some(n) = self.name.clone() {
            self.send(link, peer.0, Body::Name(n), None, out);
        }
    }

    fn on_name(&mut self, peer: NodeId, n: &crate::wire::WireName, now: u64) {
        if am_crypto::node_id_of(&n.public) != peer.0 || !n.verify() {
            return;
        }
        // The same rule as for this node's own name, so nothing odd reaches the lists.
        if am_host::config::normalise_node_name(&n.name)
            .ok()
            .as_deref()
            != Some(n.name.as_str())
        {
            return;
        }
        let changed = self.names.get(&peer).is_none_or(|k| k.name != n.name);
        self.names.insert(
            peer,
            KnownName {
                name: n.name.clone(),
                heard_ms: now,
            },
        );
        if self.names.len() > NAMES {
            if let Some(old) = self
                .names
                .iter()
                .min_by_key(|(_, k)| k.heard_ms)
                .map(|(id, _)| *id)
            {
                self.names.remove(&old);
            }
        }
        if changed {
            tracing::info!(peer = %hex(peer), name = %n.name, "node name learned");
            self.save_names();
        }
    }

    fn save_seq(&mut self) {
        let seq = self.engine.next_seq();
        if seq == self.saved_seq {
            return;
        }
        if let Some(dir) = &self.dir {
            if let Err(e) = write_atomic(&dir.join("seq"), seq.to_string().as_bytes()) {
                tracing::warn!(error = %e, "could not save the router sequence number");
                return;
            }
        }
        self.saved_seq = seq;
    }

    fn hold(&mut self, id: BundleId, wire: WireBundle, payload: Payload, now: u64) {
        if let Some(path) = self.bundle_path(&id) {
            if let Err(e) = write_atomic(&path, &wire.encode_v3(true)) {
                tracing::warn!(error = %e, "could not save a held bundle");
            }
        }
        self.held.insert(
            id,
            Held {
                wire,
                payload,
                since_ms: now,
            },
        );
    }

    fn unhold(&mut self, id: &BundleId) {
        if self.held.remove(id).is_some() {
            if let Some(path) = self.bundle_path(id) {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    /// Let go of the bundles that the engine does not hold any more.
    fn drop_gone(&mut self) {
        // Every bundle the engine holds is held here too.
        if self.held.len() == self.engine.store().len() {
            return;
        }
        let live: HashSet<BundleId> = self.engine.store().iter().map(|m| m.id).collect();
        let gone: Vec<_> = self
            .held
            .keys()
            .filter(|id| !live.contains(id))
            .copied()
            .collect();
        for id in gone {
            self.unhold(&id);
        }
    }

    // ---- links and contacts ------------------------------------------------------

    /// `down` is the link this input reports down, and why.
    fn sync(
        &mut self,
        ctx: &ForwarderCtx<'_>,
        down: Option<(&LinkId, &str)>,
        now: u64,
        out: &mut Vec<Action>,
    ) {
        let reg = RegProfile {
            amateur_licensed: ctx.profile.requires_licence,
            bridge: false,
            mode: match ctx.profile.mesh_mode {
                HostMode::Normal => MeshMode::Normal,
                HostMode::Emergency => MeshMode::Emergency,
            },
            third_party: ctx.third_party,
        };
        if *self.engine.reg() != reg {
            self.engine.set_reg(reg);
        }
        if self.share_gateway(ctx.gateway, reg.amateur_licensed, now) {
            // Neighbours learn at once that this node started or stopped serving; one
            // whose hello is still on its way, as soon as that is in.
            for c in self.contacts.values_mut() {
                c.role_news = c.hello_rcvd_ms.is_none() && !c.kept;
            }
            let open: Vec<_> = self
                .contacts
                .iter()
                .filter(|(_, c)| c.hello_rcvd_ms.is_some())
                .map(|(k, _)| *k)
                .collect();
            for key in open {
                let link = self.contacts.get(&key).map(|c| c.link.clone());
                match link {
                    Some(l) if self.shared(&l) => self.hello_soon(&l, now),
                    _ => self.send_refresh(key, now, out),
                }
            }
        }
        for l in ctx.links {
            self.ensure_link(l);
        }
        if self.name.as_ref().is_none_or(|n| n.name != ctx.node_name) {
            let first = self.name.is_none();
            self.name = Some(crate::wire::WireName::sign(&self.key, ctx.node_name));
            if !first {
                // Renamed: tell every contact on a link that carries names, also one
                // whose hello is still unanswered (its opening hello had the old name).
                let open: Vec<_> = self
                    .contacts
                    .iter()
                    .filter(|(_, c)| !c.kept)
                    .map(|((p, _), c)| (*p, c.link.clone()))
                    .collect();
                for (peer, link) in open {
                    self.send_name(&link, peer, out);
                }
            }
        }
        let gone: Vec<LinkId> = self
            .links
            .keys()
            .filter(|id| !ctx.links.iter().any(|l| &l.id == *id))
            .cloned()
            .collect();
        for id in gone {
            // The runtime drops a stopped driver's links together, then reports them one
            // by one: the reason holds for all of them.
            let why = down
                .filter(|(l, _)| **l == id || instance(l) == instance(&id))
                .map_or("the link went down", |(_, why)| why);
            self.link_down(&id, why, now, out);
        }
    }

    /// The radio egress this node can offer the backbone (`am_catalog::Egress` bits):
    /// licence-free if a licence-free radio link is up, amateur if one on an amateur
    /// band is up and the operator is licensed. None without a radio, so a node that
    /// only relays between gateways never claims to reach radio.
    fn radio_egress(&self, amateur: bool) -> u8 {
        let on = |c: CarrierClass| {
            self.links
                .values()
                .any(|l| l.carrier == c && !l.leaf && l.may_transmit)
        };
        let mut e = 0;
        if on(CarrierClass::LicenceFree) {
            e |= 1;
        }
        if amateur && on(CarrierClass::Amateur) {
            e |= 2;
        }
        e
    }

    /// The nodes that messages carried here are addressed to and that are not in
    /// contact: own messages first, then by urgency, then the newest.
    fn sought(&self) -> Vec<Sought> {
        let mut waiting: Vec<_> = self
            .engine
            .store()
            .iter()
            .filter_map(|m| Some((m.dst.node()?, m)))
            .filter(|(n, _)| *n != self.me && !self.contacts.keys().any(|(p, _)| p == n))
            .map(|(n, m)| {
                (
                    (m.id.src != self.me, m.tier, std::cmp::Reverse(m.created)),
                    n,
                )
            })
            .collect();
        waiting.sort_unstable();
        let mut seen = HashSet::new();
        waiting
            .into_iter()
            .map(|(_, n)| n)
            .filter(|n| seen.insert(*n))
            .take(SOUGHT_MAX)
            .map(|n| Sought {
                node: n.0,
                key: self
                    .keys
                    .get(&n)
                    .or_else(|| self.origin_keys.get(&n))
                    .copied(),
            })
            .collect()
    }

    /// The nodes in contact on a link other than the internet.
    fn near(&self) -> Vec<[u8; 16]> {
        self.contacts
            .iter()
            .filter(|(_, c)| {
                c.hello_rcvd_ms.is_some()
                    && self
                        .links
                        .get(&c.link)
                        .is_some_and(|l| l.interface != InterfaceKind::Backbone && l.may_transmit)
            })
            .map(|((n, _), _)| n.0)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(NEAR_MAX)
            .collect()
    }

    /// The regions that messages here are to cross the backbone to: most urgent first, then
    /// the newest.
    fn regions_sought(&self) -> Vec<u64> {
        let mut waiting: Vec<_> = self
            .engine
            .store()
            .iter()
            .filter(|m| m.dst.node().is_some() && !m.backboned && m.region != self.region)
            .filter_map(|m| Some(((m.tier, std::cmp::Reverse(m.created)), m.region?)))
            .collect();
        waiting.sort_unstable();
        let mut seen = HashSet::new();
        waiting
            .into_iter()
            .map(|(_, r)| r)
            .filter(|r| seen.insert(*r))
            .take(REGIONS_SOUGHT)
            .collect()
    }

    /// Settle whether this node is an internet gateway: what the operator chose or, left to
    /// the node, once it has a radio, a position and a connection over the internet. It
    /// stays one while it has the first two: while the internet is away its hellos say
    /// that it is out of service.
    fn settle_role(&mut self, egress: u8, driver: bool, uplink: bool) {
        let role = match self.cfg.gateway {
            Enabled::On => true,
            Enabled::Off => false,
            Enabled::Auto => {
                egress != 0
                    && self.cfg.position.is_some()
                    && !self.cfg.leaf
                    && driver
                    && (uplink || self.gateway_role)
            }
        };
        if role == self.gateway_role {
            return;
        }
        self.gateway_role = role;
    }

    /// Nodes reach "any gateway" by sending to this role (registrations of people and
    /// lookups). Gateways hear it, and so do nodes with internet, which pass what they get
    /// to the nodes that keep the list of people.
    fn hear_gateway_role(&mut self, driver: bool, uplink: bool) {
        if self.cfg.roles.iter().any(|r| r == GATEWAY_ROLE) {
            return;
        }
        let c = role_channel(GATEWAY_ROLE);
        let hears = self.channels.iter().any(|(_, x)| *x == c);
        // A node stays one that hears it while its internet is away.
        let wants = self.gateway_role || (!self.cfg.leaf && driver && (uplink || hears));
        if wants == hears {
            return;
        }
        if wants {
            if self.engine.join_channel(c).is_err() {
                tracing::warn!("too many channels to hear messages for any gateway");
                return;
            }
            self.channels.push((format!("role:{GATEWAY_ROLE}"), c));
        } else {
            self.engine.leave_channel(c);
            self.channels.retain(|(_, x)| *x != c);
        }
    }

    /// Tell the backbone driver what the router knows about this node's gateway role,
    /// and take what the driver knows: whether it serves, and the exits per region.
    /// True if this node started or stopped serving.
    fn share_gateway(&mut self, dir: &GatewayDirectory, amateur: bool, now: u64) -> bool {
        let was = self.gateway_role;
        let (serving, exits) = {
            let Ok(mut g) = dir.lock() else {
                return false;
            };
            if let Some(place) = g.place.take() {
                self.cfg.position = place;
                self.region = region_of(place);
                self.engine
                    .policy_mut()
                    .set_backbone(self.region, self.serving);
            }
            g.egress = self.radio_egress(amateur);
            self.settle_role(g.egress, g.driver, g.uplink);
            self.hear_gateway_role(g.driver, g.uplink);
            g.designated = self.gateway_role;
            g.position = self.cfg.position;
            if g.driver {
                if now.saturating_sub(self.sought_ms) >= SOUGHT_EVERY_MS {
                    self.sought_ms = now;
                    g.sought = self.sought();
                    g.near = self.near();
                    g.regions_sought = self.regions_sought();
                }
            } else {
                g.sought.clear();
                g.near.clear();
                g.regions_sought.clear();
                self.sought_ms = 0;
            }
            self.keeps = g
                .keeps
                .iter()
                .map(|(peer, held)| (NodeId(*peer), held.iter().copied().map(NodeId).collect()))
                .collect();
            let serving = self.gateway_role && g.driver && g.serving;
            self.own_beacon = if serving {
                g.beacon.clone()
            } else {
                Vec::new()
            };
            if g.driver {
                let room = BEACONS_FOR_DRIVER.saturating_sub(g.beacons_in.len());
                let n = self.beacons_for_driver.len().min(room);
                g.beacons_in.extend(self.beacons_for_driver.drain(..n));
            }
            self.beacons_for_driver.clear();
            self.ways_wanted = g.driver && g.ways_wanted;
            self.ways = if g.driver { g.ways.clone() } else { Vec::new() };
            if g.ways_in.is_empty() {
                g.ways_in.append(&mut self.ways_for_driver);
            }
            self.ways_for_driver.clear();
            if g.driver != self.map_is_catalog {
                self.map_is_catalog = g.driver;
                self.map.clear();
                self.map_from_driver.clear();
            }
            if g.driver && g.records != self.map_from_driver {
                self.map_from_driver.clone_from(&g.records);
                self.map = self
                    .map_from_driver
                    .iter()
                    .filter_map(|r| {
                        let record = am_catalog::Record::decode(&r.bytes).ok()?;
                        Some((
                            record.key,
                            MapEntry {
                                record,
                                bytes: r.bytes.clone(),
                                org: r.org,
                            },
                        ))
                    })
                    .collect();
            }
            let exits = if serving {
                g.exits
                    .iter()
                    .map(|e| ExitRoute {
                        region: e.region,
                        sealed: e.sealed.map(|n| n.map(NodeId)),
                        open: e.open.map(|n| n.map(NodeId)),
                    })
                    .collect()
            } else {
                Vec::new()
            };
            (serving, exits)
        };
        if exits != self.exits {
            self.engine.policy_mut().set_exits(&exits);
            self.exits = exits;
        }
        if serving == self.serving {
            return was != self.gateway_role;
        }
        self.serving = serving;
        tracing::info!(serving, "backbone gateway role");
        self.engine.policy_mut().set_backbone(self.region, serving);
        true
    }

    fn ensure_link(&mut self, l: &LinkView) {
        let may_transmit = l.envelope.may_transmit && l.caps.direction.can_tx();
        let ident_len: usize = Frame {
            from: self.me.0,
            to: EVERYONE,
            body: Body::Ident {
                public: self.public,
                session: self.session,
            },
        }
        .encode_for(l.caps.mtu.max(1), 0, Enc::COMPACT)
        .iter()
        .map(Vec::len)
        .sum();
        let ident_every_ms =
            ident_interval_ms(&l.caps, l.envelope.duty_cycle_cap_permille, ident_len);
        let info = self.links.entry(l.id.clone()).or_insert_with(|| LinkInfo {
            carrier: core_carrier(l.caps.carrier),
            interface: l.caps.interface,
            mtu: l.caps.mtu,
            bitrate_bps: bitrate(&l.caps),
            may_transmit,
            peers: BTreeMap::new(),
            last_ident_ms: 0,
            ident_lost: false,
            last_tx_ms: 0,
            ident_every_ms,
            reasm: crate::wire::Reassembly::default(),
            leaf: l.caps.leaf,
            names: carries_names(&l.caps),
            frequency_hz: single_frequency(&l.caps),
            slots: None,
            shorts: BTreeMap::new(),
            air_free_ms: 0,
            queue: l.queue,
            duty_permille: 1000,
            slot_table: None,
            slot_mismatch: BTreeMap::new(),
            respond_only: false,
            called_by: BTreeMap::new(),
            hello_every_ms: None,
            next_hello_ms: 0,
            hello_with_key: false,
            hello_bytes: HELLO_BYTES_GUESS,
            ident_wait_ms: 0,
            ident_due_ms: None,
            both_ways: BTreeMap::new(),
        });
        info.queue = l.queue;
        info.duty_permille = l.envelope.duty_cycle_cap_permille.clamp(1, 1000);
        info.learn_short(self.me, 0);
        info.frequency_hz = single_frequency(&l.caps);
        info.slot_table = slot_table_hash(&l.caps);
        info.respond_only = l.envelope.respond_only;
        let idle = crate::slots::idle_ms(l.caps.mtu, bitrate(&l.caps));
        let listen = crate::slots::listen_ms(l.caps.mtu, bitrate(&l.caps));
        if l.caps.slots == 0 || !crate::radiolog::is_radio(core_carrier(l.caps.carrier)) {
            info.slots = None;
        } else if let Some(sl) = info.slots.as_mut() {
            sl.set_count(l.caps.slots, idle);
        } else {
            let seed = u64::from(self.session)
                ^ u64::from_be_bytes(self.me.0[..8].try_into().unwrap_or_default());
            info.slots = Some(crate::slots::Slots::new(self.me, l.caps.slots, idle, seed));
        }
        if let Some(sl) = info.slots.as_mut() {
            sl.set_listen(listen);
        }
        info.carrier = core_carrier(l.caps.carrier);
        info.leaf = l.caps.leaf;
        info.names = carries_names(&l.caps);
        info.interface = l.caps.interface;
        info.mtu = l.caps.mtu;
        info.bitrate_bps = bitrate(&l.caps);
        // The ident at link-up was lost if the link could not transmit then, and on a radio
        // channel the next may be 15 minutes away: say that we are here once it may.
        if may_transmit && info.ident_lost {
            info.ident_due_ms = Some(self.now_ms);
        }
        info.may_transmit = may_transmit;
        info.ident_every_ms = ident_every_ms;
        let first = info.hello_every_ms.is_none();
        info.hello_every_ms = ident_every_ms.and_then(|_| {
            hello_interval_ms(
                &l.caps,
                l.envelope.duty_cycle_cap_permille,
                info.hello_bytes,
                self.cfg.hello_refresh_s * 1000,
            )
        });
        if first {
            if let Some(every) = info.hello_every_ms {
                info.next_hello_ms = self.now_ms + jitter(every, 250);
            }
        }
    }

    /// Send a frame on a link, in pieces if needed. False if it could not be sent at all.
    fn send(
        &mut self,
        link: &LinkId,
        to: [u8; 16],
        body: Body,
        admit: Option<MessageRecord>,
        out: &mut Vec<Action>,
    ) -> bool {
        self.send_all(link, to, body, admit.into_iter().collect(), out)
    }

    /// As [`Router::send`], for a body that carries any number of messages.
    fn send_all(
        &mut self,
        link: &LinkId,
        to: [u8; 16],
        body: Body,
        admit: Vec<MessageRecord>,
        out: &mut Vec<Action>,
    ) -> bool {
        self.last_air_ms = 0;
        self.last_frag = None;
        self.too_large = false;
        let Some(info) = self.links.get_mut(link) else {
            return false;
        };
        if !info.may_transmit {
            return false;
        }
        let now = self.now_ms;
        // Respond-only (issue 73): nothing to everyone, and frames only to stations
        // that called this node recently.
        if info.respond_only
            && (to == EVERYONE
                || !info
                    .called_by
                    .get(&NodeId(to))
                    .is_some_and(|t| now.saturating_sub(*t) < RESPOND_WINDOW_MS))
        {
            self.stats.respond_only_withheld += 1;
            return false;
        }
        let peer_to = (to != EVERYONE).then_some(NodeId(to));
        // Slot moves themselves go at once, where the link is: an acceptance before
        // the retune, a "done" or "not now" on the slot even while listening there.
        if let Some(sl) = info
            .slots
            .as_mut()
            .filter(|_| !matches!(body, Body::Qsy { .. }))
        {
            let bulk = matches!(body, Body::Bundle(_) | Body::Shared { .. });
            let gate = sl.gate(now, peer_to, bulk);
            if gate == crate::slots::Gate::Now {
                sl.sent(now, peer_to);
            } else {
                let key = tx_class_key(to, &body).1;
                let pushed_out = sl.hold(crate::slots::Held {
                    to: peer_to,
                    frame: (body, admit),
                    key,
                });
                // A replaced copy of the same frame is simply gone; a different frame
                // pushed out of a full hold queue was not sent (issue 69).
                if let Some(old) = pushed_out.filter(|o| o.key.is_none() || o.key != key) {
                    self.slot_frame_dropped(old, now);
                }
                if let crate::slots::Gate::Ask(slot) = gate {
                    let table = self.links.get(link).and_then(|l| l.slot_table);
                    return self.send(
                        link,
                        to,
                        Body::Qsy {
                            slot,
                            ok: false,
                            table,
                        },
                        None,
                        out,
                    );
                }
                return true;
            }
        }
        let Some(info) = self.links.get(link) else {
            return false;
        };
        let is_ident = matches!(body, Body::Ident { .. });
        let kind = body_kind(&body);
        let (class, key) = tx_class_key(to, &body);
        let carrier = info.carrier;
        // Version 3: short ids where they are unambiguous on this link, and our key left
        // out of our own bundles to a peer that has it (a leaf link gets full frames).
        let enc = Enc {
            short: info.short_ok(&to) && info.short_ok(&self.me.0),
            elide: !info.leaf
                && to != EVERYONE
                && self
                    .contacts
                    .get(&(NodeId(to), carrier))
                    .is_some_and(|c| !c.send_key),
        };
        self.frag_msg = self.frag_msg.wrapping_add(1);
        let seal_it = !info.leaf && sealed_kind(&body);
        let mtu = info.mtu;
        let frame = Frame {
            from: self.me.0,
            to,
            body,
        };
        let pair = if seal_it && to != EVERYONE {
            self.pair_key(NodeId(to))
        } else {
            None
        };
        let pieces = if seal_it {
            self.seal_counter += 1;
            let sealing = crate::wire::Sealing {
                seal: pair
                    .as_ref()
                    .map_or(crate::wire::Seal::Sign(&self.key), crate::wire::Seal::Mac),
                session: self.session,
                counter: self.seal_counter,
            };
            frame.encode_for_sealed(mtu, self.frag_msg, enc, Some(&sealing))
        } else {
            frame.encode_for(mtu, self.frag_msg, enc)
        };
        if pieces.is_empty() {
            tracing::warn!(%link, mtu, "frame too large for the link");
            self.too_large = true;
            return false;
        }
        if pieces.len() > 1 && to != EVERYONE {
            self.last_frag = Some((self.frag_msg, pieces.clone()));
        }
        self.queue_pieces(link, to, kind, pieces, admit, class, key, is_ident, out);
        true
    }

    /// Queue the encoded pieces of one frame on `link`, with the bookkeeping of a send.
    #[allow(clippy::too_many_arguments)]
    fn queue_pieces(
        &mut self,
        link: &LinkId,
        to: [u8; 16],
        kind: &'static str,
        pieces: Vec<Vec<u8>>,
        admit: Vec<MessageRecord>,
        class: TxClass,
        key: Option<u64>,
        is_ident: bool,
        out: &mut Vec<Action>,
    ) {
        let Some(carrier) = self.links.get(link).map(|l| l.carrier) else {
            return;
        };
        if !is_ident {
            if let Some(info) = self.links.get_mut(link) {
                info.last_tx_ms = self.now_ms;
            }
        }
        if let Some(info) = self
            .links
            .get_mut(link)
            .filter(|l| crate::radiolog::is_radio(l.carrier) && l.bitrate_bps > 0)
        {
            let air: u64 = pieces
                .iter()
                .map(|p| airtime_ms(p.len(), info.bitrate_bps))
                .sum();
            info.air_free_ms = info.air_free_ms.max(self.now_ms) + air;
            self.last_air_ms = air;
        } else {
            self.last_air_ms = 0;
        }
        let mut key = key;
        if crate::radiolog::is_radio(carrier) {
            // Logged and counted once the driver reports it sent (issue 71); every radio
            // unit gets a key so that it is reported.
            let k = *key.get_or_insert_with(|| {
                self.own_keys += 1;
                OWN_KEY_BIT | self.own_keys
            });
            self.pending_tx.insert(
                k,
                PendingTx {
                    link: link.clone(),
                    carrier,
                    peer: (to != EVERYONE).then_some(NodeId(to)),
                    kind,
                    frames: pieces.len(),
                    bytes: pieces.iter().map(Vec::len).sum(),
                    air_ms: self.last_air_ms,
                    queued_ms: self.now_ms,
                },
            );
        } else {
            self.stats.frames_out += pieces.len() as u64;
            self.stats.bytes_out += pieces.iter().map(|p| p.len() as u64).sum::<u64>();
            self.link_stats.entry(link.clone()).or_default().sent(
                self.now_ms,
                kind,
                pieces.len(),
                pieces.iter().map(Vec::len).sum(),
                0,
            );
        }
        // The pieces go out as one unit, so a frame is never half sent (issue 63).
        out.push(Action::Transmit {
            link: link.clone(),
            frames: pieces,
            messages: admit,
            class,
            key,
        });
    }

    fn ident(&mut self, link: &LinkId, now: u64, out: &mut Vec<Action>) {
        if let Some(info) = self.links.get_mut(link) {
            info.last_ident_ms = now;
            info.ident_wait_ms = 0;
            info.ident_due_ms = None;
            info.ident_lost = !info.may_transmit;
            if info.leaf {
                return;
            }
        }
        let body = Body::Ident {
            public: self.public,
            session: self.session,
        };
        self.send(link, EVERYONE, body, None, out);
    }

    /// This gateway's area for a hello on `link`: only while it serves, as with its
    /// catalog record, and only on radio links that do not carry the gateway map.
    fn own_area(&self, link: &LinkId, serving: bool) -> Option<am_geo::Cell> {
        let l = self.links.get(link)?;
        if !serving || !self.gateway_role || l.names || !crate::radiolog::is_radio(l.carrier) {
            return None;
        }
        let [lat, lng] = self.cfg.position?;
        am_geo::Cell::from_lat_lng(lat, lng, am_geo::Cell::AREA_RES).ok()
    }

    fn hello_to_wire(
        &self,
        h: &dtn_core::Hello<BackboneGossip<()>>,
        link: &LinkId,
        now: u64,
    ) -> WireHello {
        let (p, gateway) = h.gossip.as_ref().map_or((0.0, false), |g| (g.p, g.gateway));
        WireHello {
            session: self.session,
            public: (!h.refresh).then_some(self.public),
            refresh: h.refresh,
            leaf: h.leaf,
            amateur: h.reg.amateur_licensed,
            bridge: h.reg.bridge,
            emergency: h.reg.mode == MeshMode::Emergency,
            gateway: self.gateway_role,
            out_of_service: self.gateway_role && !gateway,
            // Quantised; the cast saturates.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            backbone_p: (p.clamp(0.0, 1.0) * 255.0).round() as u8,
            summary: h.knows.as_bytes().to_vec(),
            salt: Some(h.knows.salt()),
            channels: h.channels.to_vec(),
            tombstones: h
                .tombstones
                .iter()
                .filter_map(|t| self.tomb_sigs.get(&t.id).copied())
                .collect(),
            views: self.view_tags(now),
            area: self.own_area(link, gateway),
            // Said where they are used, so other links' hellos stay as they were.
            batches: self.links.get(link).is_some_and(|l| {
                crate::radiolog::is_radio(l.carrier) && l.bitrate_bps > 0 && l.slots.is_none()
            }),
            hears: None,
        }
    }

    /// How long a peer's word that it hears us on a link holds.
    fn both_ways_ms(&self) -> u64 {
        self.cfg.hello_refresh_s * 2_000 + 10_000
    }

    /// Whether hellos on `link` say if their sender hears the other node there.
    fn checks_both_ways(&self, link: &LinkId) -> bool {
        self.links
            .get(link)
            .is_some_and(|l| !l.leaf && l.ident_every_ms.is_none())
    }

    /// Say in `wh`, a hello to `peer` on `link`, whether we hear the peer there.
    fn say_hears(&mut self, wh: &mut WireHello, peer: NodeId, link: &LinkId, now: u64) {
        if !self.checks_both_ways(link) {
            return;
        }
        let window = self.both_ways_ms();
        if let Some(l) = self.links.get_mut(link) {
            let b = l.both_ways.entry(peer).or_default();
            let hears = b.heard_ms.is_some_and(|t| now.saturating_sub(t) <= window);
            b.told = Some((now, hears));
            wh.hears = Some(hears);
        }
    }

    /// A refresh hello to `key`'s peer on `link`, which need not be the contact's own, so
    /// that both learn whether the link works both ways.
    fn send_check(
        &mut self,
        key: (NodeId, CarrierClass),
        link: &LinkId,
        now: u64,
        out: &mut Vec<Action>,
    ) {
        let Some(h) = self.engine.refresh_hello(key.0, key.1, ts(now)) else {
            return;
        };
        let mut wh = self.hello_to_wire(&h, link, now);
        // The peer may not have heard our key on this link.
        wh.public = Some(self.public);
        self.say_hears(&mut wh, key.0, link, now);
        self.send(link, key.0 .0, Body::Hello(wh), None, out);
    }

    /// Take in what a hello from `key`'s peer on `link` said about hearing us there, and
    /// answer if the peer still has to learn that we hear it.
    fn on_hears(
        &mut self,
        key: (NodeId, CarrierClass),
        link: &LinkId,
        hears: Option<bool>,
        now: u64,
        out: &mut Vec<Action>,
    ) {
        if !self.checks_both_ways(link) {
            return;
        }
        let window = self.both_ways_ms();
        let Some(b) = self
            .links
            .get_mut(link)
            .map(|l| l.both_ways.entry(key.0).or_default())
        else {
            return;
        };
        b.said(hears.unwrap_or(true), now, window);
        let answer = hears.is_some()
            && match b.told {
                Some((_, true)) if hears == Some(true) => false,
                Some((at, true)) => now.saturating_sub(at) >= HELLO_GUARD_MS,
                _ => true,
            };
        if answer {
            self.send_check(key, link, now, out);
        }
        self.settle_link(key, now);
    }

    /// Keep `key`'s contact on the best link that works both ways, if any does.
    fn settle_link(&mut self, key: (NodeId, CarrierClass), now: u64) {
        let Some(c) = self.contacts.get(&key) else {
            return;
        };
        if c.kept || c.flight.is_some() {
            return;
        }
        let from = c.link.clone();
        let window = self.both_ways_ms();
        let Some(cur) = self.links.get(&from) else {
            return;
        };
        // Not known on a radio channel: it is left for a better link only.
        let works = !self.checks_both_ways(&from)
            || cur
                .both_ways
                .get(&key.0)
                .is_some_and(|b| b.works(now, window));
        let cur_rank = rank(cur.interface);
        let best = self
            .links
            .iter()
            .filter(|(id, l)| {
                *id != &from
                    && l.carrier == key.1
                    && l.may_transmit
                    && !l.leaf
                    && l.ident_every_ms.is_none()
                    && (!works || rank(l.interface) < cur_rank)
                    && l.both_ways
                        .get(&key.0)
                        .is_some_and(|b| b.trusted(now, window))
            })
            .min_by_key(|(_, l)| rank(l.interface))
            .map(|(id, _)| id.clone());
        let Some(to) = best else {
            return;
        };
        if works {
            tracing::info!(peer = %hex(key.0), %from, %to, "contact moves to a better link");
        } else {
            tracing::info!(peer = %hex(key.0), %from, %to, "the peer does not hear us on this link: contact moves to one that works both ways");
            if let Some(b) = self
                .links
                .get_mut(&from)
                .and_then(|l| l.both_ways.get_mut(&key.0))
            {
                b.failed = Some(now);
            }
        }
        if let Some(c) = self.contacts.get_mut(&key) {
            c.link = to;
            // Failures on the old link say nothing about this one.
            c.failures = 0;
            c.paused_until = 0;
        }
        self.engine.retry_unanswered(key.0, key.1, ts(now));
    }

    /// Check the links of every contact: greet its peer where a check is due, and move
    /// the contact if its link stopped working both ways.
    fn check_links(&mut self, now: u64, out: &mut Vec<Action>) {
        let every = self.cfg.hello_refresh_s * 1000;
        let keys: Vec<_> = self
            .contacts
            .iter()
            .filter(|(_, c)| !c.kept && c.hello_rcvd_ms.is_some())
            .map(|(k, c)| (*k, c.link.clone()))
            .collect();
        for (key, own) in keys {
            let due: Vec<LinkId> = self
                .links
                .iter()
                .filter(|(id, l)| {
                    // The contact's own link gets its refresh hellos.
                    **id != own
                        && l.carrier == key.1
                        && !l.leaf
                        && l.ident_every_ms.is_none()
                        && l.peers.contains_key(&key.0)
                        && l.both_ways
                            .get(&key.0)
                            .and_then(|b| b.told)
                            .is_none_or(|(at, _)| now.saturating_sub(at) >= every)
                })
                .map(|(id, _)| id.clone())
                .collect();
            for link in due {
                self.send_check(key, &link, now, out);
            }
            self.settle_link(key, now);
        }
        for (id, l) in &mut self.links {
            for (peer, b) in &mut l.both_ways {
                if !b.deaf_logged
                    && b.deaf_since
                        .is_some_and(|t| now.saturating_sub(t) >= 2 * every)
                {
                    b.deaf_logged = true;
                    tracing::warn!(peer = %hex(*peer), link = %id, "we hear this peer but it does not hear us on this link: a firewall there may block our packets");
                }
            }
        }
    }

    /// Open (or reopen) the contact with `peer` over `carrier`, sending on `link`.
    fn open_contact(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        link: &LinkId,
        now: u64,
        out: &mut Vec<Action>,
    ) {
        let Some(hello) = self.ready_contact(peer, carrier, link, now) else {
            return;
        };
        let mut wh = self.hello_to_wire(&hello, link, now);
        self.say_hears(&mut wh, peer, link, now);
        tracing::debug!(peer = %hex(peer), %link, "contact hello sent");
        self.send(link, peer.0, Body::Hello(wh), None, out);
        self.send_name(link, peer, out);
    }

    /// Set up (or reset) the contact with `peer` for an opening hello that the caller
    /// sends now or plans, and return that hello.
    fn ready_contact(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        link: &LinkId,
        now: u64,
    ) -> Option<dtn_core::Hello<BackboneGossip<()>>> {
        let key = (peer, carrier);
        if let Some(c) = self.contacts.get_mut(&key) {
            if c.flight.take().is_some() {
                self.engine.tx_done(peer, carrier, false, ts(now));
            }
        }
        let lp = LinkProfile {
            carrier,
            bitrate_bps: self.links.get(link).map_or(0, |l| l.bitrate_bps),
            duty_cycle_permille: self.links.get(link).map_or(1000, |l| l.duty_permille),
            air: self
                .links
                .get(link)
                .map_or(AirCost::NONE, LinkInfo::air_cost),
        };
        let hello = match self.engine.contact_up(peer, lp, ts(now)) {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(peer = %hex(peer), error = ?e, "cannot open contact");
                return None;
            }
        };
        self.forget_greeting(&key);
        // On a shared radio channel the answer may wait for a frame on air each way,
        // and for the hellos of the other stations there.
        let retry_base = HELLO_RETRY_MS
            + self
                .links
                .get(link)
                .filter(|l| l.hello_every_ms.is_some())
                .map_or(0, |l| 2 * airtime_ms(l.mtu, l.bitrate_bps.max(1)))
            + if self.shared(link) {
                self.answer_window_ms(link)
            } else {
                0
            };
        let retry = self
            .contacts
            .get(&key)
            .is_some_and(|c| c.hello_rcvd_ms.is_none());
        let c = self.contacts.entry(key).or_insert_with(|| Contact {
            link: link.clone(),
            opened_ms: now,
            logged_open: false,
            hello_sent_ms: 0,
            hello_rcvd_ms: None,
            owes_hello: false,
            peer_session: None,
            last_refresh_ms: now,
            last_heard_ms: now,
            flight: None,
            paused_until: 0,
            sos_only_until: 0,
            hello_tries: 0,
            hello_retry_ms: HELLO_RETRY_MS,
            sent: 0,
            received: 0,
            retries: 0,
            peer_leaf: false,
            peer_channels: 0,
            kept: false,
            send_key: false,
            role_news: false,
            failures: 0,
            lost: None,
            listed: (0, Vec::new()),
            peer_batches: false,
            batch: dtn_core::BATCH,
        });
        c.link = link.clone();
        c.hello_sent_ms = now;
        c.hello_rcvd_ms = None;
        c.owes_hello = false;
        c.last_refresh_ms = now;
        c.role_news = false;
        c.hello_tries = if retry {
            c.hello_tries.saturating_add(1)
        } else {
            1
        };
        c.hello_retry_ms = jitter(
            retry_base << u32::from(c.hello_tries.saturating_sub(1)).min(6),
            250,
        );
        Some(hello)
    }

    /// Whether `link` is a shared radio channel with refresh hellos to everyone.
    fn shared(&self, link: &LinkId) -> bool {
        self.links
            .get(link)
            .is_some_and(|l| l.hello_every_ms.is_some())
    }

    /// The window a station heard on a shared radio channel is answered in: the
    /// airtime of a hello for each station heard there, and one more.
    fn answer_window_ms(&self, link: &LinkId) -> u64 {
        self.links.get(link).map_or(ANSWER_MIN_MS, |l| {
            let hello = airtime_ms(l.hello_bytes, l.bitrate_bps.max(1));
            (hello * (l.peers.len() as u64 + 1)).clamp(ANSWER_MIN_MS, ANSWER_MAX_MS)
        })
    }

    /// Whether hellos on `link` are gathered: on shared radio channels, except where
    /// this node only responds and so sends nothing to everyone.
    fn gathers(&self, link: &LinkId) -> bool {
        self.shared(link) && self.links.get(link).is_some_and(|l| !l.respond_only)
    }

    /// Greet `peer` on a shared radio channel after a random delay, unless that is
    /// already planned (issue 64). Elsewhere at once. `heard` is its hello to everyone,
    /// if that is how it was heard.
    fn open_later(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        link: &LinkId,
        heard: Option<WireHello>,
        now: u64,
        out: &mut Vec<Action>,
    ) {
        if !self.shared(link) {
            self.open_contact(peer, carrier, link, now, out);
            return;
        }
        let greet = &mut self.greetings_on(link, now).greet;
        let before = greet.len();
        let planned = greet.entry((peer, carrier)).or_default();
        if heard.is_some() {
            *planned = heard;
        }
        if greet.len() > before {
            self.stats.hellos_delayed += 1;
        }
    }

    /// The greetings planned on `link`, a new plan if there is none.
    fn greetings_on(&mut self, link: &LinkId, now: u64) -> &mut Greetings {
        self.greetings
            .entry(link.clone())
            .or_insert_with(|| Greetings {
                since_ms: now,
                at_permille: random_below(1001),
                greet: BTreeMap::new(),
                answer: BTreeSet::new(),
                last_ms: now,
            })
    }

    /// Answer the opening hello of a contact on `link` soon, together with others that
    /// come in meanwhile; at once where hellos are not gathered, and where no other
    /// station is heard.
    fn answer_later(
        &mut self,
        key: (NodeId, CarrierClass),
        link: &LinkId,
        now: u64,
        out: &mut Vec<Action>,
    ) {
        let alone = !self.greetings.contains_key(link)
            && self.links.get(link).is_none_or(|l| l.peers.len() < 2);
        if alone || !self.gathers(link) {
            self.send_refresh_with(key, true, now, out);
            return;
        }
        if let Some(c) = self.contacts.get_mut(&key) {
            c.owes_hello = true;
        }
        let g = self.greetings_on(link, now);
        g.answer.insert(key);
        g.last_ms = now;
    }

    /// Nothing planned for this station any more.
    fn forget_greeting(&mut self, key: &(NodeId, CarrierClass)) {
        self.greetings.retain(|_, g| {
            g.greet.remove(key);
            g.answer.remove(key);
            !(g.greet.is_empty() && g.answer.is_empty())
        });
    }

    /// Send the greetings and answers whose delay has passed: as one hello to everyone
    /// if they are for several stations, else to the one.
    fn send_due_hellos(&mut self, now: u64, out: &mut Vec<Action>) {
        let due: Vec<LinkId> = self
            .greetings
            .iter()
            .filter(|(link, g)| {
                let hello = self
                    .links
                    .get(*link)
                    .map_or(0, |l| airtime_ms(l.hello_bytes, l.bitrate_bps.max(1)));
                now >= g.due_ms(self.answer_window_ms(link), hello)
            })
            .map(|(link, _)| link.clone())
            .collect();
        for link in due {
            let Some(mut g) = self.greetings.remove(&link) else {
                continue;
            };
            if !self.links.contains_key(&link) {
                continue;
            }
            // One whose own hello came meanwhile needs no greeting.
            g.greet.retain(|key, _| {
                self.contacts
                    .get(key)
                    .is_none_or(|c| c.hello_rcvd_ms.is_none_or(|t| t < g.since_ms))
            });
            g.answer
                .retain(|key| self.contacts.get(key).is_some_and(|c| c.owes_hello));
            if g.greet.len() + g.answer.len() < 2 || !self.gathers(&link) {
                for key in g.greet.into_keys() {
                    self.open_contact(key.0, key.1, &link, now, out);
                }
                for key in g.answer {
                    self.send_refresh_with(key, true, now, out);
                }
                continue;
            }
            self.greet_everyone(&link, g, now, out);
        }
    }

    /// One hello to everyone on `link` for all of `g`: an opening hello if any station
    /// is to answer it, else a refresh hello with our key.
    fn greet_everyone(&mut self, link: &LinkId, g: Greetings, now: u64, out: &mut Vec<Action>) {
        let mut hello = None;
        let mut heard = Vec::new();
        for (key, wh) in g.greet {
            if let Some(h) = self.ready_contact(key.0, key.1, link, now) {
                hello = Some(h);
                heard.extend(wh.map(|wh| (key, wh)));
            }
        }
        if hello.is_none() {
            hello = g
                .answer
                .iter()
                .find_map(|key| self.engine.refresh_hello(key.0, key.1, ts(now)));
        }
        let Some(hello) = hello else {
            return;
        };
        let mut wh = self.hello_to_wire(&hello, link, now);
        wh.public = Some(self.public);
        tracing::debug!(%link, answers = g.answer.len(), "hello to everyone sent");
        self.hello_to_everyone(link, wh, now, out);
        // Our hello is on its way, so theirs only have to be taken in.
        for (key, wh) in heard {
            self.on_hello(key.0, key.1, link, wh, true, now, out);
        }
    }

    /// Send `wh` to everyone on `link`. It stands in for the refresh hello of every
    /// contact there.
    fn hello_to_everyone(&mut self, link: &LinkId, wh: WireHello, now: u64, out: &mut Vec<Action>) {
        if let Some(l) = self.links.get_mut(link) {
            l.next_hello_ms = now + jitter(l.hello_every_ms.unwrap_or(IDENT_MAX_MS), 250);
            l.hello_with_key &= wh.public.is_none();
        }
        let with_key = wh.public.is_some();
        let opening = !wh.refresh;
        for c in self.contacts.values_mut() {
            if &c.link == link && opening && c.hello_rcvd_ms.is_none() {
                // It asks these too, planned or not.
                c.hello_sent_ms = now;
            }
            if &c.link == link && c.hello_rcvd_ms.is_some() && !c.kept {
                c.last_refresh_ms = now;
                c.hello_sent_ms = now;
                c.owes_hello &= !with_key;
            }
        }
        if self.send(link, EVERYONE, Body::Hello(wh), None, out) {
            self.stats.hellos_to_everyone += 1;
        }
    }

    /// Give the stations whose hello to everyone was heard a while ago the beacons they
    /// lack.
    fn hand_due_beacons(&mut self, now: u64, out: &mut Vec<Action>) {
        let due: Vec<_> = self
            .beacons_due
            .iter()
            .filter(|(_, at)| now >= **at)
            .map(|(k, _)| k.clone())
            .collect();
        for key in due {
            self.beacons_due.remove(&key);
            self.hand_beacons(key.0, &key.1, now, out);
            self.hand_receipts(key.0, &key.1, out);
        }
    }

    /// Send the refresh hello to everyone on each shared radio channel where one is
    /// due and some contact is open (issue 61).
    fn broadcast_hellos(&mut self, now: u64, out: &mut Vec<Action>) {
        let due: Vec<LinkId> = self
            .links
            .iter()
            .filter(|(_, l)| l.hello_every_ms.is_some() && now >= l.next_hello_ms)
            .map(|(id, _)| id.clone())
            .collect();
        for link in due {
            let open = self
                .contacts
                .iter()
                .find(|(_, c)| c.link == link && c.hello_rcvd_ms.is_some() && !c.kept)
                .map(|(k, _)| *k);
            let Some((peer, carrier)) = open else {
                continue;
            };
            let Some(h) = self.engine.refresh_hello(peer, carrier, ts(now)) else {
                continue;
            };
            let wh = self.hello_to_wire(&h, &link, now);
            let Some(l) = self.links.get_mut(&link) else {
                continue;
            };
            // A hello to everyone is signed (see "Sealed frames").
            l.hello_bytes = Frame {
                from: self.me.0,
                to: EVERYONE,
                body: Body::Hello(wh.clone()),
            }
            .encode_for(l.mtu.max(1), 0, Enc::COMPACT)
            .iter()
            .map(Vec::len)
            .sum::<usize>()
            .max(1)
                + SIGNED_SEAL_BYTES;
            let mut wh = wh;
            if l.hello_with_key {
                wh.public = Some(self.public);
            }
            self.hello_to_everyone(&link, wh, now, out);
        }
    }

    /// Bring the next refresh hello to everyone on `link` forward to within the answer
    /// window, for a neighbour that may have lost its side of the contact, and with it
    /// our short id: that hello carries our key.
    fn hello_soon(&mut self, link: &LinkId, now: u64) {
        let soon = now + random_below(self.answer_window_ms(link));
        if let Some(l) = self.links.get_mut(link) {
            l.next_hello_ms = l.next_hello_ms.min(soon);
            l.hello_with_key = true;
        }
    }

    /// Send an ident on a radio channel within the answer window, unless one went out a
    /// short while ago.
    fn ident_soon(&mut self, link: &LinkId, now: u64) {
        let soon = now + random_below(self.answer_window_ms(link));
        if let Some(l) = self.links.get_mut(link) {
            let Some(every) = l.ident_every_ms else {
                return;
            };
            if now.saturating_sub(l.last_ident_ms) >= (every / 8).max(IDENT_MIN_MS) {
                l.ident_due_ms.get_or_insert(soon);
            }
        }
    }

    /// Close the contact and log why. One whose hellos were never answered was not
    /// logged as open, so its end is no news either.
    fn close_contact(&mut self, key: (NodeId, CarrierClass), reason: &str, now: u64) {
        let Some(c) = self.contacts.remove(&key) else {
            return;
        };
        self.engine.contact_down(key.0, key.1, ts(now));
        let (peer, carrier) = (hex(key.0), carrier_name(key.1));
        let last_heard_s = now.saturating_sub(c.last_heard_ms) / 1000;
        if c.logged_open {
            tracing::info!(%peer, link = %c.link, carrier, reason, last_heard_s, "contact closed");
        } else {
            tracing::debug!(%peer, link = %c.link, carrier, reason, "gave up on a contact that never opened");
        }
    }

    /// Open a contact for a leaf heard on a leaf link, standing in for the hello it does
    /// not send: a leaf with no summary and no channels, so the engine offers it only
    /// bundles addressed to it.
    fn open_leaf_contact(&mut self, peer: NodeId, carrier: CarrierClass, link: &LinkId, now: u64) {
        let lp = LinkProfile {
            carrier,
            bitrate_bps: self.links.get(link).map_or(0, |l| l.bitrate_bps),
            duty_cycle_permille: self.links.get(link).map_or(1000, |l| l.duty_permille),
            air: self
                .links
                .get(link)
                .map_or(AirCost::NONE, LinkInfo::air_cost),
        };
        if let Err(e) = self.engine.contact_up(peer, lp, ts(now)) {
            tracing::warn!(peer = %hex(peer), error = ?e, "cannot open leaf contact");
            return;
        }
        let hello = dtn_core::Hello {
            node: peer,
            reg: RegProfile::default(),
            knows: Summary::default(),
            reads_salted: true,
            gossip: None,
            refresh: false,
            decl: None,
            leaf: true,
            tombstones: heapless::Vec::new(),
            channels: heapless::Vec::new(),
        };
        if let Err(e) = self.engine.on_hello(&hello, carrier, ts(now)) {
            tracing::warn!(peer = %hex(peer), error = ?e, "leaf hello refused");
            self.engine.contact_down(peer, carrier, ts(now));
            return;
        }
        self.contacts.insert(
            (peer, carrier),
            Contact {
                link: link.clone(),
                opened_ms: now,
                logged_open: true,
                hello_sent_ms: now,
                hello_rcvd_ms: Some(now),
                owes_hello: false,
                peer_session: None,
                last_refresh_ms: now,
                last_heard_ms: now,
                flight: None,
                paused_until: 0,
                sos_only_until: 0,
                hello_tries: 0,
                hello_retry_ms: HELLO_RETRY_MS,
                sent: 0,
                received: 0,
                retries: 0,
                peer_leaf: true,
                peer_channels: 0,
                kept: true,
                send_key: false,
                role_news: false,
                failures: 0,
                lost: None,
                listed: (0, Vec::new()),
                peer_batches: false,
                batch: dtn_core::BATCH,
            },
        );
        tracing::info!(peer = %hex(peer), %link, "leaf contact open");
    }

    fn send_refresh(&mut self, key: (NodeId, CarrierClass), now: u64, out: &mut Vec<Action>) {
        self.send_refresh_with(key, false, now, out);
    }

    /// A refresh hello to one peer, with our key if `with_key` (for a peer that may
    /// not have heard our opening hello).
    fn send_refresh_with(
        &mut self,
        key: (NodeId, CarrierClass),
        with_key: bool,
        now: u64,
        out: &mut Vec<Action>,
    ) {
        if self.contacts.get(&key).is_some_and(|c| c.kept) {
            return;
        }
        let Some(h) = self.engine.refresh_hello(key.0, key.1, ts(now)) else {
            return;
        };
        let Some(link) = self.contacts.get(&key).map(|c| c.link.clone()) else {
            return;
        };
        let mut wh = self.hello_to_wire(&h, &link, now);
        if with_key {
            wh.public = Some(self.public);
        }
        self.say_hears(&mut wh, key.0, &link, now);
        let Some(c) = self.contacts.get_mut(&key) else {
            return;
        };
        c.last_refresh_ms = now;
        c.hello_sent_ms = now;
        c.owes_hello &= !with_key;
        self.send(&link, key.0 .0, Body::Hello(wh), None, out);
    }

    fn link_down(&mut self, link: &LinkId, reason: &str, now: u64, out: &mut Vec<Action>) {
        let Some(info) = self.links.remove(link) else {
            return;
        };
        let affected: Vec<_> = self
            .contacts
            .iter()
            .filter(|(_, c)| &c.link == link)
            .map(|(k, _)| *k)
            .collect();
        for key in affected {
            if self.contacts.get(&key).is_some_and(|c| c.kept) {
                // A leaf's next frame on another link opens a new one.
                self.close_contact(key, reason, now);
                continue;
            }
            // Move to another link that reaches the same peer on the same carrier, one
            // where it hears us if there is one.
            let window = self.both_ways_ms();
            let alt = self
                .links
                .iter()
                .filter(|(_, l)| l.carrier == info.carrier && l.peers.contains_key(&key.0))
                .min_by_key(|(_, l)| {
                    let works = l
                        .both_ways
                        .get(&key.0)
                        .is_some_and(|b| b.works(now, window));
                    (!works, rank(l.interface))
                })
                .map(|(id, _)| id.clone());
            self.close_contact(key, reason, now);
            if let Some(alt) = alt {
                self.open_contact(key.0, key.1, &alt, now, out);
            }
        }
    }

    /// A frame from `peer` to another node was heard on `link`. On a radio channel with
    /// budgeted idents, a sender without a contact here gets one, as on an `Ident`.
    fn overheard(&mut self, peer: NodeId, link: &LinkId, now: u64, out: &mut Vec<Action>) {
        let Some(info) = self.links.get(link) else {
            return;
        };
        if info.leaf || info.ident_every_ms.is_none() {
            return;
        }
        let Some(carrier) = self.heard(peer, link, now, false) else {
            return;
        };
        if !self.contacts.contains_key(&(peer, carrier)) {
            self.stats.overheard_peers += 1;
            self.open_later(peer, carrier, link, None, now, out);
        }
    }

    /// Note that `peer` was heard on `link`. A frame whose seal checked (`authentic`)
    /// also keeps its contact alive and, on a radio channel, moves the contact to this
    /// link if it is better; elsewhere the peer must first say that it hears us here
    /// (see "Links that work one way only"). Any other frame could be a replay or carry
    /// a false sender.
    fn heard(
        &mut self,
        peer: NodeId,
        link: &LinkId,
        now: u64,
        authentic: bool,
    ) -> Option<CarrierClass> {
        let info = self.links.get_mut(link)?;
        info.peers.insert(peer, now);
        let carrier = info.carrier;
        let this_rank = rank(info.interface);
        if !authentic {
            return Some(carrier);
        }
        let checked = !info.leaf && info.ident_every_ms.is_none();
        if checked {
            info.both_ways.entry(peer).or_default().heard_ms = Some(now);
        }
        if let Some(c) = self.contacts.get_mut(&(peer, carrier)) {
            c.last_heard_ms = now;
            if &c.link != link && c.flight.is_none() && !checked {
                let cur = self
                    .links
                    .get(&c.link)
                    .map_or(u8::MAX, |l| rank(l.interface));
                if this_rank < cur {
                    tracing::info!(peer = %hex(peer), from = %c.link, to = %link, "contact moves to a better link");
                    c.link = link.clone();
                }
            }
        }
        Some(carrier)
    }

    // ---- frames --------------------------------------------------------------------

    fn frame(
        &mut self,
        link: &LinkId,
        data: &[u8],
        meta: &FrameMeta,
        now: u64,
        out: &mut Vec<Action>,
    ) {
        self.stats.frames_in += 1;
        self.stats.bytes_in += data.len() as u64;
        let dir = LinkDir {
            shorts: self.links.get(link).map(|l| &l.shorts),
            keys: &self.keys,
        };
        let decoded = Frame::decode_sealed(data, &dir);
        // What the link carries, both ways (issue 72); joined frames were counted as
        // their pieces.
        if !std::mem::take(&mut self.rejoined) {
            let kind = decoded
                .as_ref()
                .map_or("undecodable", |(f, _)| body_kind(&f.body));
            let air = self
                .links
                .get(link)
                .filter(|l| crate::radiolog::is_radio(l.carrier) && l.bitrate_bps > 0)
                .map_or(0, |l| airtime_ms(data.len(), l.bitrate_bps));
            self.link_stats
                .entry(link.clone())
                .or_default()
                .heard(now, kind, data.len(), air);
        }
        let Some((f, opened)) = decoded else {
            return;
        };
        if f.from == self.me.0 {
            return;
        }
        self.learn_station(link, &f, now);
        if crate::wire::is_unresolved(&f.from) {
            // A version 3 frame from a station whose short id we cannot place: it has
            // not been heard with its key here yet. It will ident, but on a radio
            // channel that can take long. If it wrote to us, it has a contact with us
            // that we have lost: our ident makes it say hello with its key.
            self.stats.unresolved_frames += 1;
            if f.to == self.me.0 {
                self.ident_soon(link, now);
            }
            return;
        }
        let overheard = f.to != EVERYONE && f.to != self.me.0;
        let leaf_link = self.links.get(link).is_some_and(|l| l.leaf);
        // Hellos, acks and slot moves count only when sealed by their sender (see
        // "Sealed frames"); on a leaf link nothing is sealed, and frames for other
        // nodes cannot be checked here.
        let authentic =
            leaf_link || (!overheard && opened.as_ref().is_some_and(|o| self.check_seal(&f, o)));
        if !authentic && !overheard && opened.is_none() && sealed_kind(&f.body) {
            self.stats.unsealed_dropped += 1;
        }
        if authentic && f.to == self.me.0 {
            if let Some(l) = self.links.get_mut(link) {
                l.called_by.insert(NodeId(f.from), now);
            }
        }
        let mut qsy = match f.body {
            // An overheard proposal only marks a slot busy for a while.
            Body::Qsy { slot, ok, .. } if authentic || overheard => Some((slot, ok)),
            _ => None,
        };
        // A move with a station whose slot numbers name other frequencies would put
        // the two on different channels (issue 70): refuse it and tell the operator.
        if let (Body::Qsy { slot, ok, table }, true) = (&f.body, authentic && !overheard) {
            let ours = self.links.get(link).and_then(|l| l.slot_table);
            if *slot > 0 && (ours.is_none() || *table != ours) {
                let peer = NodeId(f.from);
                self.stats.slot_table_mismatches += 1;
                if let Some(l) = self.links.get_mut(link) {
                    if l.slot_mismatch.insert(peer, now).is_none() {
                        tracing::warn!(
                            %link,
                            peer = %hex(peer),
                            "neighbour's working slots differ from ours: no slot moves with it"
                        );
                    }
                    if let Some(sl) = l.slots.as_mut() {
                        sl.refuse(now, peer);
                    }
                }
                // A proposal gets "not now"; an acceptance is taken as "not now", so
                // the frames we held go on the calling channel.
                if !ok {
                    self.send(
                        link,
                        f.from,
                        Body::Qsy {
                            slot: 0,
                            ok: false,
                            table: None,
                        },
                        None,
                        out,
                    );
                    qsy = None;
                } else {
                    qsy = Some((0, false));
                }
            }
        }
        let effects = self
            .links
            .get_mut(link)
            .and_then(|l| l.slots.as_mut())
            .map(|sl| sl.heard(now, NodeId(f.from), f.to == self.me.0, qsy));
        if let Some(e) = effects {
            self.slot_effects(link, e, out);
        }
        // Pieces are logged once, as the whole frame, when they are joined; pieces of
        // frames for other nodes are logged as they are overheard.
        if let Some(carrier) = self
            .links
            .get(link)
            .map(|l| l.carrier)
            .filter(|c| crate::radiolog::is_radio(*c))
        {
            if overheard || !matches!(f.body, Body::Frag { .. }) {
                let dir = if overheard {
                    crate::radiolog::Dir::Overheard
                } else {
                    crate::radiolog::Dir::Received
                };
                self.radio.heard(
                    now,
                    link,
                    carrier,
                    NodeId(f.from),
                    dir,
                    f.to == self.me.0,
                    body_kind(&f.body),
                    data.len(),
                    meta,
                );
            }
        }
        // A receipt proves itself, whoever it was sent to.
        if let Body::Ack { receipts, .. } | Body::Receipts(receipts) = &f.body {
            self.on_receipts(NodeId(f.from), NodeId(f.to), receipts, out);
        }
        if overheard {
            // Overheard: the sender is a neighbour on this link, as good as an ident.
            self.overheard(NodeId(f.from), link, now, out);
            self.overheard_body(link, f, now, out);
            return;
        }
        let peer = NodeId(f.from);
        let Some(carrier) = self.heard(peer, link, now, authentic) else {
            return;
        };
        if !authentic && sealed_kind(&f.body) {
            return;
        }
        if leaf_link && !self.contacts.contains_key(&(peer, carrier)) {
            self.open_leaf_contact(peer, carrier, link, now);
        }
        match f.body {
            Body::Frag {
                msg,
                index,
                count,
                piece,
            } => {
                let to_me = f.to == self.me.0;
                if to_me && self.batch_piece_again(link, peer, msg, index + 1 == count, now, out) {
                    return;
                }
                let whole = self
                    .links
                    .get_mut(link)
                    .and_then(|l| l.reasm.add(f.from, msg, index, count, piece, to_me, now));
                if whole.is_none() && index + 1 == count {
                    // The last piece came and others did not: say which we hold, so
                    // only the rest is sent again (issue 65).
                    let have = self
                        .links
                        .get_mut(link)
                        .and_then(|l| l.reasm.report(f.from, msg));
                    if let Some(have) = have {
                        self.send_piece_report(link, f.from, msg, have, out);
                    }
                }
                if let Some(whole) = whole {
                    // Count the joined frame's bytes once, as the pieces already were.
                    self.stats.frames_in -= 1;
                    self.stats.bytes_in -= whole.len() as u64;
                    let body = Frame::decode(&whole).map(|g| g.body);
                    if body
                        .as_ref()
                        .is_some_and(|b| !matches!(b, Body::Frag { .. }))
                    {
                        self.rejoined = true;
                        self.frame(link, &whole, meta, now, out);
                    }
                    if let Some(Body::Batch { num, .. }) = body {
                        // Any of these pieces again means that our ack was lost.
                        if let Some(a) = self.batch_acks.get_mut(&peer).filter(|a| a.num == num) {
                            a.msg = Some(msg);
                        }
                    }
                }
            }
            // A leaf's contact is the router's to keep; it says hello by being heard.
            Body::Ident { .. } | Body::Hello(_) if leaf_link => {}
            Body::Ident { public, session } => {
                if am_crypto::node_id_of(&public) != f.from {
                    return;
                }
                self.on_ident(peer, carrier, link, session, now, out);
            }
            Body::Hello(h) => {
                let to_everyone = f.to == EVERYONE;
                self.on_hello(peer, carrier, link, h, to_everyone, now, out);
            }
            Body::Name(n) => self.on_name(peer, &n, now),
            Body::Beacon(b) => self.on_beacon(peer, &b, now, out),
            Body::Gateway(b) => self.on_gateway_record(peer, b, now, out),
            Body::Ways(b) => self.on_ways(peer, link, &b, now, out),
            // Handled above.
            Body::Qsy { .. } | Body::Receipts(_) => {}
            Body::NeedKey { seq } => {
                self.send(
                    link,
                    peer.0,
                    Body::Ack {
                        src: peer.0,
                        seq,
                        status: AckStatus::UnknownKey,
                        have: None,
                        receipts: Vec::new(),
                    },
                    None,
                    out,
                );
            }
            Body::Bundle(b) | Body::Shared { bundle: b, .. } => {
                // It has a contact with us that we have lost: open ours again.
                self.overheard(peer, link, now, out);
                self.on_bundle(peer, carrier, link, *b, now, out);
            }
            Body::Batch { num, bundles } => {
                self.overheard(peer, link, now, out);
                self.on_batch(peer, carrier, link, num, bundles, now, out);
            }
            Body::Ack {
                src,
                seq,
                status: AckStatus::Pieces,
                have,
                ..
            } => {
                if let Some(have) = have {
                    self.on_piece_report(peer, carrier, src, seq, &have, now, out);
                }
            }
            Body::Ack {
                src,
                seq,
                status: AckStatus::Batch,
                have,
                ..
            } => {
                if let (true, Ok(num)) = (src == self.me.0, u16::try_from(seq)) {
                    self.on_batch_ack(peer, num, &have.unwrap_or_default(), now, out);
                }
            }
            Body::Ack {
                src, seq, status, ..
            } => {
                self.on_ack(
                    peer,
                    BundleId {
                        src: NodeId(src),
                        seq,
                    },
                    status,
                    now,
                    out,
                );
            }
        }
    }

    /// A frame for another station: it may name this one too, or be the ack before ours.
    fn overheard_body(&mut self, link: &LinkId, f: Frame, now: u64, out: &mut Vec<Action>) {
        let me = crate::wire::short_id(&self.me.0);
        let from = NodeId(f.from);
        match f.body {
            Body::Ack { src, seq, .. } => {
                let id = BundleId {
                    src: NodeId(src),
                    seq,
                };
                for a in &mut self.turn_acks {
                    if a.id == id && a.peer.0 == f.to && &a.link == link {
                        a.before = a.before.saturating_sub(1);
                    }
                }
                self.send_turn_acks(now, out);
            }
            Body::Frag {
                msg,
                index,
                count,
                piece,
            } => {
                let Some(l) = self.links.get_mut(link).filter(|l| !l.leaf) else {
                    return;
                };
                // Only the first piece says for whom it is.
                if !l.reasm.holds(f.from, msg)
                    && !(index == 0 && crate::wire::shares_with(&piece, me))
                {
                    return;
                }
                let whole = l.reasm.add(f.from, msg, index, count, piece, false, now);
                let dir = LinkDir {
                    shorts: Some(&l.shorts),
                    keys: &self.keys,
                };
                let whole = whole.and_then(|w| Frame::decode_with(&w, &dir));
                if let Some(w) = whole.filter(|w| matches!(w.body, Body::Shared { .. })) {
                    self.overheard_body(link, w, now, out);
                }
            }
            Body::Shared { also, mut bundle } => {
                let Some(turn) = also.iter().position(|(s, _)| *s == me) else {
                    return;
                };
                let Some(carrier) = self.links.get(link).filter(|l| !l.leaf).map(|l| l.carrier)
                else {
                    return;
                };
                bundle.copies = also[turn].1;
                let id = BundleId {
                    src: NodeId(bundle.src()),
                    seq: bundle.seq,
                };
                self.stats.shared_received += 1;
                let status = self.take_bundle(from, carrier, link, *bundle, now, out);
                let before = u8::try_from(turn + 1).unwrap_or(u8::MAX);
                self.turn_acks
                    .retain(|a| a.id != id || a.peer != from || &a.link != link);
                self.turn_acks.push(TurnAck {
                    link: link.clone(),
                    peer: from,
                    id,
                    status,
                    before,
                    due_ms: now + self.turn_ms(link, before),
                });
            }
            _ => {}
        }
    }

    /// How long the acks of `turns` stations take on `link`.
    fn turn_ms(&self, link: &LinkId, turns: u8) -> u64 {
        let bitrate = self.links.get(link).map_or(0, |l| l.bitrate_bps);
        u64::from(turns) * (airtime_ms(ACK_AIR_BYTES as usize, bitrate) + KEYUP_MS)
    }

    /// Send the acks whose turn has come.
    fn send_turn_acks(&mut self, now: u64, out: &mut Vec<Action>) {
        let (go, wait) = std::mem::take(&mut self.turn_acks)
            .into_iter()
            .partition(|a: &TurnAck| a.before == 0 || now >= a.due_ms);
        self.turn_acks = wait;
        for a in go {
            self.ack_bundle(&a.link, a.peer, a.id, a.status, out);
        }
    }

    /// Remember the key and short id of a station whose frame carries its key.
    fn learn_station(&mut self, link: &LinkId, f: &Frame, now: u64) {
        let public = match &f.body {
            Body::Ident { public, .. } => public,
            Body::Hello(WireHello {
                public: Some(public),
                ..
            }) => public,
            Body::Name(n) => &n.public,
            _ => return,
        };
        if am_crypto::node_id_of(public) != f.from {
            return;
        }
        let node = NodeId(f.from);
        if let Some(l) = self.links.get_mut(link) {
            l.learn_short(node, now);
        }
        if self.keys.len() >= KEYS_KEPT && !self.keys.contains_key(&node) {
            // Forget a key we hold no contact for; they come back with the next ident.
            let spare = self
                .keys
                .keys()
                .find(|n| !self.contacts.keys().any(|(p, _)| p == *n))
                .copied();
            match spare {
                Some(n) => {
                    self.keys.remove(&n);
                }
                None => return,
            }
        }
        self.keys.insert(node, *public);
    }

    /// The key this node shares with `peer`, if its public key is known.
    fn pair_key(&mut self, peer: NodeId) -> Option<[u8; 32]> {
        if let Some(k) = self.pair_keys.get(&peer) {
            return Some(*k);
        }
        let k = self.key.pair_key(self.keys.get(&peer)?)?;
        if self.pair_keys.len() >= KEYS_KEPT {
            self.pair_keys.clear();
        }
        self.pair_keys.insert(peer, k);
        Some(k)
    }

    /// Whether the seal on `f` is its sender's and the frame is new (see "Sealed
    /// frames"). A hello's seal is checked in the session it names, and a hello is the
    /// only frame that moves a station to a new session; other frames are checked in
    /// the session of its last hello.
    fn check_seal(&mut self, f: &Frame, o: &crate::wire::Opened) -> bool {
        let peer = NodeId(f.from);
        let known = self.peer_seals.get(&peer).copied();
        let session = match &f.body {
            Body::Hello(h) => Some(h.session),
            _ => known.map(|k| k.session),
        };
        let Some(session) = session else {
            self.stats.unsealed_dropped += 1;
            return false;
        };
        let ok = match &o.tag {
            crate::wire::Tag::Mac(_) => self
                .pair_key(peer)
                .is_some_and(|k| o.check_mac(f, session, &k)),
            crate::wire::Tag::Sig(_) => self
                .keys
                .get(&peer)
                .is_some_and(|p| o.check_sig(f, session, p)),
        };
        if !ok {
            self.stats.unsealed_dropped += 1;
            return false;
        }
        match self.peer_seals.get_mut(&peer) {
            Some(s) if s.session == session => {
                if !s.take(o.counter) {
                    self.stats.replays_dropped += 1;
                    return false;
                }
            }
            _ => {
                if self.peer_seals.len() >= KEYS_KEPT {
                    let contacts = &self.contacts;
                    self.peer_seals
                        .retain(|n, _| contacts.keys().any(|(p, _)| p == n));
                }
                self.peer_seals
                    .insert(peer, PeerSeal::new(session, o.counter));
            }
        }
        true
    }

    fn on_ident(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        link: &LinkId,
        session: u32,
        now: u64,
        out: &mut Vec<Action>,
    ) {
        let key = (peer, carrier);
        let Some(c) = self.contacts.get(&key) else {
            self.open_later(peer, carrier, link, None, now, out);
            return;
        };
        if now.saturating_sub(c.hello_sent_ms) < HELLO_GUARD_MS {
            return;
        }
        let l = c.link.clone();
        if c.peer_session.is_some_and(|s| s != session) {
            // The peer may have restarted, but an ident is not sealed: anyone could
            // send it. Our refresh hello makes a restarted peer, which has no contact
            // with us, open one with a sealed hello in its new session; only that
            // reopens the contact here (issue 67).
            self.stats.ident_session_mismatches += 1;
        }
        if c.hello_rcvd_ms.is_some() {
            // The peer may have lost its side of the contact (its link went down and up,
            // or it restarted): a refresh hello lets it reopen. It carries our key,
            // because such a peer has forgotten our short id and could not tell whose
            // hello it is. On a shared radio channel the next one to everyone comes
            // sooner.
            if self.shared(&l) {
                self.hello_soon(&l, now);
            } else {
                self.send_refresh_with(key, true, now, out);
            }
        } else if now.saturating_sub(c.hello_sent_ms) >= c.hello_retry_ms {
            // Not answered yet: again, no sooner than the back-off allows.
            self.open_later(peer, carrier, &l, None, now, out);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_hello(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        link: &LinkId,
        wh: WireHello,
        to_everyone: bool,
        now: u64,
        out: &mut Vec<Action>,
    ) {
        self.note_gateway(peer, carrier, wh.gateway, !wh.out_of_service, wh.area, now);
        if wh.views.is_empty() {
            self.peer_views.remove(&peer);
        } else {
            self.peer_views.insert(peer, wh.views.clone());
        }
        let key = (peer, carrier);
        if self.contacts.get(&key).and_then(|c| c.peer_session) != Some(wh.session) {
            // It numbers its frames afresh.
            self.batch_acks.remove(&peer);
        }
        if !wh.refresh
            && !self.shared(link)
            && self
                .contacts
                .get(&key)
                .is_some_and(|c| c.hello_rcvd_ms.is_some())
        {
            // An opening hello on a contact that was open here: the peer restarted or
            // lost its side, and with it the beacons we gave it. Its hello lists the
            // views it still has, so only what it lacks goes again.
            self.beacon_sent.retain(|(p, _), _| *p != peer);
        }
        if to_everyone && self.shared(link) {
            // Every station that heard it would hand them over at once (issue 64).
            let at = now + random_below(self.answer_window_ms(link));
            self.beacons_due.entry((peer, link.clone())).or_insert(at);
        } else {
            self.hand_beacons(peer, link, now, out);
        }
        self.hand_map(peer, link, now, out);
        let reopen = match self.contacts.get(&key) {
            None => true,
            Some(c) => {
                let restarted = c.peer_session.is_some_and(|s| s != wh.session);
                let unanswered = c.peer_session.is_none() && !wh.refresh;
                // On a shared radio channel, the peer's opening hello crossing ours
                // needs no second opening hello from us: ours is on its way (issue 61).
                let crossing = unanswered && self.shared(&c.link);
                (restarted || (unanswered && !crossing))
                    && now.saturating_sub(c.hello_sent_ms) >= HELLO_GUARD_MS
            }
        };
        // Its opening hello again: it did not get ours. A refresh hello answers it
        // without making it answer in turn. One to everyone may be meant for others, so
        // it counts only once ours has had time to arrive.
        let again = self.contacts.get(&key).is_some_and(|c| {
            let guard = if to_everyone {
                HELLO_GUARD_MS.max(self.answer_window_ms(&c.link))
            } else {
                HELLO_GUARD_MS
            };
            c.peer_session == Some(wh.session)
                && !wh.refresh
                && self.shared(&c.link)
                && now.saturating_sub(c.hello_sent_ms) >= guard
        });
        let mut answer = None;
        if reopen {
            let l = self
                .contacts
                .get(&key)
                .map(|c| c.link.clone())
                .filter(|l| self.links.contains_key(l))
                .unwrap_or_else(|| link.clone());
            if to_everyone && self.shared(&l) {
                // Every station that heard it would answer at once: answer later, and
                // take the hello in once the contact is open (issue 64).
                self.open_later(peer, carrier, &l, Some(wh), now, out);
                return;
            }
            if self.gathers(&l) && !wh.refresh {
                // Other neighbours are likely to greet this node now too: take its hello
                // in, and answer them all with one.
                if self.ready_contact(peer, carrier, &l, now).is_none() {
                    return;
                }
                answer = Some(l);
            } else {
                self.open_contact(peer, carrier, &l, now, out);
            }
        } else if let Some(c) = self
            .contacts
            .get_mut(&key)
            .filter(|c| c.peer_session.is_some_and(|s| s != wh.session))
        {
            // The peer restarted, and our refresh hello on its ident has just gone out,
            // so no opening hello is due. A bundle in flight was sent to the session
            // that ended: nothing will ack it, so offer it again now.
            c.paused_until = 0;
            c.failures = 0;
            if c.flight.take().is_some() {
                self.engine.tx_done(peer, carrier, false, ts(now));
            }
        }
        let mut tombstones = heapless::Vec::<Tombstone, { dtn_core::TOMBSTONES }>::new();
        for t in wh.tombstones.iter().take(dtn_core::TOMBSTONES) {
            let ok = t.verify();
            let id = BundleId {
                src: NodeId(t.src()),
                seq: t.seq,
            };
            if ok {
                self.tomb_sigs.entry(id).or_insert(*t);
            } else {
                self.stats.bad_cancel_signatures += 1;
            }
            let _ = tombstones.push(Tombstone {
                id,
                expires: ts(t.expires_ms),
                signer: ok.then_some(id.src),
            });
        }
        let mut channels = heapless::Vec::<u32, { dtn_core::CHANNELS }>::new();
        for c in wh.channels.iter().take(dtn_core::CHANNELS) {
            let _ = channels.push(*c);
        }
        let hello = dtn_core::Hello {
            node: peer,
            reg: RegProfile {
                amateur_licensed: wh.amateur,
                bridge: wh.bridge,
                mode: if wh.emergency {
                    MeshMode::Emergency
                } else {
                    MeshMode::Normal
                },
                // Not in a hello: every node applies its own.
                third_party: am_types::ThirdPartyTraffic::default(),
            },
            knows: Summary::from_bytes(wh.salt.unwrap_or(0), &wh.summary).unwrap_or_default(),
            reads_salted: wh.salt.is_some(),
            gossip: Some(BackboneGossip {
                inner: None,
                p: f32::from(wh.backbone_p) / 255.0,
                gateway: wh.gateway && !wh.out_of_service,
            }),
            refresh: wh.refresh,
            decl: None,
            leaf: wh.leaf,
            tombstones,
            channels,
        };
        if let Err(e) = self.engine.on_hello(&hello, carrier, ts(now)) {
            tracing::debug!(peer = %hex(peer), error = ?e, "hello for a contact that is not open");
            return;
        }
        // A bundle for this peer that we sent without hearing an ack, and that its
        // summary now lists, reached it: the engine will not offer it again, so say it
        // was delivered rather than leave it waiting. Only bundles held back after no
        // answer count, so a summary's false positives cannot mark an unsent one. With a
        // salt each hello is another chance of a false match, so two in a row must list
        // it; the plain hash would only repeat its answer.
        let mut reached: Vec<BundleId> = self
            .engine
            .deferred(peer, carrier)
            .iter()
            .filter(|d| !d.refused && hello.knows.contains(d.id.digest()))
            .map(|d| d.id)
            .filter(|id| {
                self.engine
                    .store()
                    .get(id)
                    .is_some_and(|m| m.dst.node() == Some(peer))
            })
            .collect();
        if let Some(c) = self.contacts.get_mut(&key) {
            reached = listed_twice(&mut c.listed, hello.knows.salt(), reached);
        }
        for id in reached {
            let dst = self.engine.store().get(&id).map(|m| m.dst);
            self.engine.discard(&id);
            self.unhold(&id);
            self.stats.delivered_by_summary += 1;
            tracing::info!(peer = %hex(peer), id = %short(&id), "the destination's summary lists a bundle whose ack was lost: delivered");
            self.report_taken(id, true, dst, out);
        }
        let mut news = false;
        if let Some(c) = self.contacts.get_mut(&key) {
            news = std::mem::take(&mut c.role_news);
            let first = c.hello_rcvd_ms.is_none();
            c.peer_session = Some(wh.session);
            c.hello_rcvd_ms = Some(now);
            c.peer_leaf = wh.leaf;
            c.peer_channels = wh.channels.len();
            c.peer_batches = wh.batches;
            if first {
                c.logged_open = true;
                tracing::info!(peer = %hex(peer), link = %c.link, carrier = carrier_name(carrier), "contact open");
            }
        }
        self.on_hears(key, link, wh.hears, now, out);
        if again {
            answer = self.contacts.get(&key).map(|c| c.link.clone());
        }
        if let Some(l) = answer {
            self.answer_later(key, &l, now, out);
        } else if news && !self.shared(link) {
            self.send_refresh_with(key, true, now, out);
        } else if news {
            self.hello_soon(link, now);
        }
        if !(to_everyone && self.shared(link)) {
            self.hand_receipts(peer, link, out);
        }
        // Tombstones may have removed held bundles.
        self.drop_gone();
    }

    fn on_bundle(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        link: &LinkId,
        w: WireBundle,
        now: u64,
        out: &mut Vec<Action>,
    ) {
        let (src, seq) = (w.src(), w.seq);
        let status = self.take_bundle(peer, carrier, link, w, now, out);
        let id = BundleId {
            src: NodeId(src),
            seq,
        };
        self.ack_bundle(link, peer, id, status, out);
    }

    /// Answer `peer` for the one bundle `id`.
    fn ack_bundle(
        &mut self,
        link: &LinkId,
        peer: NodeId,
        id: BundleId,
        status: AckStatus,
        out: &mut Vec<Action>,
    ) {
        let receipts = self.receipts_with_ack(link, peer, [id]);
        self.send(
            link,
            peer.0,
            Body::Ack {
                src: id.src.0,
                seq: id.seq,
                status,
                have: None,
                receipts,
            },
            None,
            out,
        );
    }

    /// Several bundles from `peer` in one frame: take each, then answer once.
    #[allow(clippy::too_many_arguments)]
    fn on_batch(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        link: &LinkId,
        num: u16,
        bundles: Vec<Result<WireBundle, AckStatus>>,
        now: u64,
        out: &mut Vec<Action>,
    ) {
        self.stats.batches_received += 1;
        if crate::radiolog::is_radio(carrier) {
            self.radio
                .batch(peer, crate::radiolog::Dir::Received, bundles.len());
        }
        let ids = bundles
            .iter()
            .flatten()
            .map(|w| BundleId {
                src: NodeId(w.src()),
                seq: w.seq,
            })
            .collect();
        let codes = bundles
            .into_iter()
            .map(|b| match b {
                Ok(w) => self.take_bundle(peer, carrier, link, w, now, out),
                Err(status) => status,
            })
            .map(AckStatus::code)
            .collect();
        self.batch_acks.insert(
            peer,
            BatchAck {
                num,
                codes,
                ids,
                msg: None,
                at_ms: now,
            },
        );
        self.send_batch_ack(link, peer, out);
    }

    /// Give `peer` the ack for its last batch.
    fn send_batch_ack(&mut self, link: &LinkId, peer: NodeId, out: &mut Vec<Action>) {
        let Some(a) = self.batch_acks.get(&peer) else {
            return;
        };
        let (num, codes, ids) = (a.num, a.codes.clone(), a.ids.clone());
        let receipts = self.receipts_with_ack(link, peer, ids);
        let body = Body::Ack {
            src: peer.0,
            seq: u32::from(num),
            status: AckStatus::Batch,
            have: Some(codes),
            receipts,
        };
        self.send(link, peer.0, body, None, out);
    }

    /// Whether a piece from `peer` belongs to the batch it last sent, which arrived
    /// whole: then our ack was lost, and goes again on the last piece.
    fn batch_piece_again(
        &mut self,
        link: &LinkId,
        peer: NodeId,
        msg: u32,
        last: bool,
        now: u64,
        out: &mut Vec<Action>,
    ) -> bool {
        let again = self
            .batch_acks
            .get(&peer)
            .is_some_and(|a| a.msg == Some(msg) && now.saturating_sub(a.at_ms) < LATE_ACK_MS);
        if again && last {
            self.stats.batch_acks_repeated += 1;
            self.send_batch_ack(link, peer, out);
        }
        again
    }

    /// Take in one bundle from `peer`; the status is for the ack.
    fn take_bundle(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        link: &LinkId,
        w: WireBundle,
        now: u64,
        out: &mut Vec<Action>,
    ) -> AckStatus {
        let checked = w
            .verify()
            .then(|| crate::payload::decode(&w))
            .flatten()
            .and_then(|p| meta_of(&w, &p).map(|m| (p, m)))
            .map(|(p, m)| (p, self.restamp_leaf(link, peer, m)));
        match checked {
            None => {
                self.stats.invalid += 1;
                tracing::warn!(peer = %hex(peer), "bundle with a bad signature or encoding dropped");
                AckStatus::Invalid
            }
            Some((p, meta)) => {
                if let Some(c) = self.contacts.get_mut(&(peer, carrier)) {
                    c.received += 1;
                }
                if let Some(r) = w.from_region {
                    self.learn_region(meta.id.src, r, meta.created.0);
                }
                self.learn_origin(meta.id.src, w.public);
                if p.newer.destination && meta.dst.is(self.me) {
                    // For someone here, in a way only a later version can tell. Showing
                    // it to the wrong person would be worse, and a receipt false.
                    self.stats.newer_refused += 1;
                    tracing::warn!(from = %hex(meta.id.src), id = %short(&meta.id), "a message that needs a newer version of AegisMANET was refused");
                    return AckStatus::Rejected;
                }
                let r = self.engine.receive(peer, meta, ts(now));
                if r == Received::Delivered && meta.dst.is(self.me) {
                    self.make_receipt(meta.id, &w.public, p.receipt);
                }
                let held_now = self.engine.store().get(&meta.id).copied();
                let keep = |s: &mut Self, p: Payload| {
                    if let Some(m) = held_now {
                        let mut w = w.clone();
                        pass_on(&mut w, &m);
                        s.hold(m.id, w, p, now);
                    }
                };
                match r {
                    Received::Delivered => {
                        self.stats.delivered_here += 1;
                        tracing::info!(from = %hex(meta.id.src), id = %short(&meta.id), "bundle delivered here");
                        if p.newer.destination {
                            // To a channel this node is on, in a way it cannot read: it
                            // only carries it.
                            self.stats.newer_refused += 1;
                        } else if p.sent_on.is_empty() {
                            self.keep_person_mail(&w, &p);
                            out.push(Action::Deliver(Box::new(record(
                                &p,
                                meta.id.src,
                                Flow::Inbound,
                                now,
                            ))));
                        } else {
                            self.deliver_sent_on(&p.sent_on, now, out);
                        }
                        keep(self, p);
                        AckStatus::Accepted
                    }
                    Received::Stored | Received::StoredEvicting(_) => {
                        self.stats.stored_for_others += 1;
                        if let Received::StoredEvicting(v) = r {
                            self.unhold(&v.id);
                        }
                        // Word for the gateways of where a person is now: this node may
                        // hold mail for them.
                        if p.message.content_type == am_host::dirmsg::CONTENT_TYPE
                            && meta.dst.channel().is_some()
                        {
                            out.push(Action::Deliver(Box::new(record(
                                &p,
                                meta.id.src,
                                Flow::Inbound,
                                now,
                            ))));
                        }
                        keep(self, p);
                        AckStatus::Accepted
                    }
                    Received::Duplicate | Received::DuplicateDelivery => {
                        self.stats.duplicates += 1;
                        AckStatus::Duplicate
                    }
                    Received::Rejected => {
                        self.stats.rejected += 1;
                        AckStatus::Rejected
                    }
                    Received::Expired => {
                        self.stats.arrived_expired += 1;
                        AckStatus::Expired
                    }
                }
            }
        }
    }

    /// Mail for a person that the node they left sent on to this one.
    fn deliver_sent_on(&mut self, bytes: &[u8], now: u64, out: &mut Vec<Action>) {
        let Some((w, mut p)) = Self::read_person_mail(bytes) else {
            self.stats.invalid += 1;
            tracing::warn!("mail sent on with a bad signature or encoding dropped");
            return;
        };
        if w.created_ms.saturating_add(w.lifetime_ms) <= now {
            self.stats.arrived_expired += 1;
            return;
        }
        self.learn_origin(NodeId(w.src()), w.public);
        self.keep_person_mail(&w, &p);
        if let Destination::Person { node, .. } = &mut p.message.destination {
            *node = hex(self.me);
        }
        out.push(Action::Deliver(Box::new(record(
            &p,
            NodeId(w.src()),
            Flow::Inbound,
            now,
        ))));
    }

    /// A bundle a leaf originated, arriving on its leaf link, gets this router's copy
    /// budget, as if it had been submitted here: a phone does not know the mesh's policy,
    /// and the copies are outside the signature.
    fn restamp_leaf(&self, link: &LinkId, peer: NodeId, mut m: BundleMeta) -> BundleMeta {
        if !self.links.get(link).is_some_and(|l| l.leaf) || m.id.src != peer || m.hops != 0 {
            return m;
        }
        m.copies = match m.dst.channel() {
            Some(NEIGHBOURHOOD) => UNLIMITED_COPIES,
            Some(_) => self.cfg.fanout_copies,
            None => self.engine.policy().initial_copies(&m),
        };
        m
    }

    /// The ack for a bundle that went on its own.
    fn on_ack(
        &mut self,
        peer: NodeId,
        id: BundleId,
        status: AckStatus,
        now: u64,
        out: &mut Vec<Action>,
    ) {
        let is_it = |batch: Option<u16>, items: &[(BundleId, bool)]| {
            batch.is_none() && items.first().is_some_and(|(i, _)| *i == id)
        };
        self.on_receipt(peer, is_it, &[status], now, out);
    }

    /// The one ack for a batch: a status code for each of its bundles, in order.
    fn on_batch_ack(
        &mut self,
        peer: NodeId,
        num: u16,
        codes: &[u8],
        now: u64,
        out: &mut Vec<Action>,
    ) {
        // One we do not know is a no.
        let statuses: Vec<_> = codes
            .iter()
            .map(|c| AckStatus::from_code(*c).unwrap_or(AckStatus::Rejected))
            .collect();
        self.on_receipt(peer, |batch, _| batch == Some(num), &statuses, now, out);
    }

    /// The peer answered the flight that `is_it` picks out, by its batch number and
    /// bundles, with a status for each bundle.
    fn on_receipt(
        &mut self,
        peer: NodeId,
        is_it: impl Fn(Option<u16>, &[(BundleId, bool)]) -> bool,
        statuses: &[AckStatus],
        now: u64,
        out: &mut Vec<Action>,
    ) {
        let Some((&key, c)) = self.contacts.iter_mut().find(|((p, _), c)| {
            *p == peer && c.flight.as_ref().is_some_and(|f| is_it(f.batch, &f.items))
        }) else {
            self.on_late_receipt(peer, is_it, statuses, now, out);
            return;
        };
        let Some(flight) = c.flight.take() else {
            return;
        };
        // A resend still waiting in the link's queue is not needed any more.
        out.push(Action::Withdraw {
            link: c.link.clone(),
            key: flight.key,
        });
        let taken = statuses.iter().filter(|s| s.taken()).count();
        if taken > 0 {
            if c.failures >= ONE_WAY_AFTER {
                self.notices.push(no_acks_cleared(&c.link, peer));
            }
            c.sent += taken as u64;
            c.failures = 0;
            c.lost = None;
            if flight.sends == 1 && !flight.repaired {
                c.batch = (c.batch * 2).min(dtn_core::BATCH);
            }
        }
        if statuses.contains(&AckStatus::UnknownKey) {
            // Send it again at once, with our key.
            c.send_key = true;
        }
        for (i, (id, delivery)) in flight.items.iter().enumerate() {
            let Some(&status) = statuses.get(i) else {
                // Not in the answer: offered again.
                self.engine.tx_done_for(peer, key.1, *id, false, ts(now));
                continue;
            };
            if status.taken() && crate::radiolog::is_radio(key.1) {
                self.radio.confirmed(now, peer);
            }
            let dst = self.engine.store().get(id).map(|m| m.dst);
            self.engine
                .tx_done_for(peer, key.1, *id, status.taken(), ts(now));
            if status.taken() {
                self.stats.bundles_acked += 1;
                if !self.engine.store().contains(id) {
                    self.unhold(id);
                }
                self.report_taken(*id, *delivery, dst, out);
            } else if status != AckStatus::UnknownKey {
                // A definite no: not this bundle to this peer again during this
                // contact; the next one goes at once (issue 66).
                self.engine
                    .defer(peer, key.1, *id, dtn_core::Failure::Refused, ts(now));
                self.stats.bundles_refused_by_peer += 1;
                tracing::info!(peer = %hex(peer), id = %short(id), ?status, "peer refused a bundle; not offering it again on this contact");
            }
        }
    }

    /// An ack with no flight open for it: taken if it is for the flight given up last
    /// on that contact (it was slower than the time-out, not lost).
    fn on_late_receipt(
        &mut self,
        peer: NodeId,
        is_it: impl Fn(Option<u16>, &[(BundleId, bool)]) -> bool,
        statuses: &[AckStatus],
        now: u64,
        out: &mut Vec<Action>,
    ) {
        let Some((&key, c)) = self.contacts.iter_mut().find(|((p, _), c)| {
            *p == peer
                && c.lost
                    .as_ref()
                    .is_some_and(|l| is_it(l.batch, &l.items) && now <= l.until_ms)
        }) else {
            return;
        };
        let Some(lost) = c.lost.take() else {
            return;
        };
        let taken: Vec<_> = lost
            .items
            .iter()
            .zip(statuses)
            .filter(|(_, s)| s.taken())
            .map(|(i, _)| *i)
            .collect();
        if taken.is_empty() {
            return;
        }
        if c.failures >= ONE_WAY_AFTER {
            self.notices.push(no_acks_cleared(&c.link, peer));
        }
        c.sent += taken.len() as u64;
        c.failures = 0;
        c.paused_until = c.paused_until.min(now);
        self.stats.late_acks += 1;
        for (id, delivery) in taken {
            if crate::radiolog::is_radio(key.1) {
                self.radio.confirmed(now, peer);
            }
            let dst = self.engine.store().get(&id).map(|m| m.dst);
            // The flight was given up, so the engine still holds the copy. If the peer
            // was the destination, it has done its job.
            if delivery && dst.is_some_and(|d| d.node() == Some(peer)) {
                self.engine.discard(&id);
                self.unhold(&id);
            }
            self.report_taken(id, delivery, dst, out);
        }
    }

    // ---- delivery receipts ---------------------------------------------------------

    /// Remember the key of a node that a bundle came from.
    fn learn_origin(&mut self, node: NodeId, public: [u8; 32]) {
        if node == self.me || self.keys.contains_key(&node) {
            return;
        }
        if self.origin_keys.len() >= ORIGIN_KEYS_KEPT && !self.origin_keys.contains_key(&node) {
            // Any one: at worst its next message goes without a check.
            if let Some(n) = self.origin_keys.keys().next().copied() {
                self.origin_keys.remove(&n);
            }
        }
        self.origin_keys.insert(node, public);
    }

    /// The check that a bundle with number `seq` from here to `dst` carries, if the key
    /// of `dst` is known.
    fn receipt_check(&mut self, dst: NodeId, seq: u32) -> Option<[u8; RECEIPT_CHECK_LEN]> {
        let pair = match self.pair_key(dst) {
            Some(k) => k,
            None => self.key.pair_key(self.origin_keys.get(&dst)?)?,
        };
        let secret = am_crypto::receipt_secret(&pair, &self.me.0, seq);
        Some(am_crypto::receipt_check(&secret))
    }

    /// Bundle `id`, from the node whose key is `public`, is delivered here: make its
    /// receipt, from the secret behind `check` or else signed.
    fn make_receipt(
        &mut self,
        id: BundleId,
        public: &[u8; 32],
        check: Option<[u8; RECEIPT_CHECK_LEN]>,
    ) {
        let secret = check.and_then(|c| {
            let pair = self.key.pair_key(public)?;
            let s = am_crypto::receipt_secret(&pair, &id.src.0, id.seq);
            (am_crypto::receipt_check(&s) == c).then_some(s)
        });
        let receipt = match secret {
            Some(s) => WireReceipt::Secret(s),
            None => WireReceipt::sign(&self.key, id.src.0, id.seq),
        };
        self.receipts.insert(id, receipt);
        self.receipt_news = true;
    }

    /// The receipts that go with an ack to `peer` for these bundles.
    fn receipts_with_ack(
        &mut self,
        link: &LinkId,
        peer: NodeId,
        ids: impl IntoIterator<Item = BundleId>,
    ) -> Vec<WireReceipt> {
        let Some(l) = self.links.get(link).filter(|l| !l.leaf) else {
            return Vec::new();
        };
        let radio = crate::radiolog::is_radio(l.carrier);
        let mut out = Vec::new();
        for id in ids {
            if let Some(r) = self.receipts.get(&id) {
                // To the originator the ack itself says it all, unless it gave copies to
                // others too: not worth a signature on a slow channel.
                if radio && id.src == peer && matches!(r, WireReceipt::Signed { .. }) {
                    continue;
                }
                out.push(*r);
                self.engine.receipt_told(peer, &id);
            }
        }
        self.stats.receipts_sent += out.len() as u64;
        out
    }

    /// Give `peer` the receipts of bundles that it still carries: on radio at most what
    /// fits one frame, elsewhere up to [`RECEIPTS_MAX`] at a time.
    fn hand_receipts(&mut self, peer: NodeId, link: &LinkId, out: &mut Vec<Action>) {
        let Some((carrier, max)) = self.links.get(link).filter(|l| !l.leaf).map(|l| {
            let max = if crate::radiolog::is_radio(l.carrier) {
                let each = 1 + am_crypto::RECEIPT_LEN;
                (l.mtu.saturating_sub(crate::wire::HEADER + 1) / each).clamp(1, RECEIPTS_MAX)
            } else {
                RECEIPTS_MAX
            };
            (l.carrier, max)
        }) else {
            return;
        };
        let give: Vec<_> = self
            .engine
            .receipts_due(peer, carrier, max)
            .iter()
            .filter_map(|id| self.receipts.get(id).copied())
            .collect();
        if give.is_empty() {
            return;
        }
        let n = give.len() as u64;
        if self.send(link, peer.0, Body::Receipts(give), None, out) {
            self.stats.receipts_sent += n;
        }
    }

    /// A receipt just made or taken goes at once to the neighbours that carry the
    /// message, except on shared radio channels: there it waits for their next hello.
    fn pass_on_receipts(&mut self, out: &mut Vec<Action>) {
        if !std::mem::take(&mut self.receipt_news) {
            return;
        }
        let open: Vec<(NodeId, LinkId)> = self
            .contacts
            .iter()
            .filter(|(_, c)| c.hello_rcvd_ms.is_some() && !self.shared(&c.link))
            .map(|((p, _), c)| (*p, c.link.clone()))
            .collect();
        for (peer, link) in open {
            self.hand_receipts(peer, &link, out);
        }
    }

    /// Receipts that `from` gave `to` (this node or another in earshot): drop the copies
    /// of the bundles they prove delivered, and pass them on.
    fn on_receipts(
        &mut self,
        from: NodeId,
        to: NodeId,
        receipts: &[WireReceipt],
        out: &mut Vec<Action>,
    ) {
        for r in receipts {
            let (id, ok) = match r {
                WireReceipt::Secret(s) => {
                    let check = am_crypto::receipt_check(s);
                    // It names its bundle by its check. None is not an error: the copy
                    // may be gone, or the summary that brought the receipt mistaken.
                    let Some(id) = self
                        .held
                        .iter()
                        .find(|(_, h)| h.payload.receipt == Some(check))
                        .map(|(id, _)| *id)
                    else {
                        continue;
                    };
                    (id, true)
                }
                WireReceipt::Signed {
                    src,
                    seq,
                    public,
                    sig,
                } => {
                    let id = BundleId {
                        src: NodeId(*src),
                        seq: *seq,
                    };
                    let Some(h) = self.held.get(&id) else {
                        continue;
                    };
                    let ok = h.wire.dst == WireDst::Node(am_crypto::node_id_of(public))
                        && am_crypto::verify(public, &WireReceipt::signed_bytes(src, *seq), sig);
                    if ok {
                        self.learn_origin(NodeId(am_crypto::node_id_of(public)), *public);
                    }
                    (id, ok)
                }
            };
            if !ok {
                self.stats.receipts_refused += 1;
                tracing::warn!(from = %hex(from), id = %short(&id), "a delivery receipt that is not the destination's was refused");
                continue;
            }
            // Both ends of that link know now.
            self.engine.receipt_told(from, &id);
            self.engine.receipt_told(to, &id);
            let Some(m) = self.engine.settle(&id) else {
                continue;
            };
            self.receipts.insert(id, *r);
            self.receipt_news = true;
            self.unhold(&id);
            self.stats.receipts_taken += 1;
            tracing::info!(id = %short(&id), "receipt from the destination: delivered, copy dropped");
            self.report_taken(id, true, Some(m.dst), out);
        }
    }

    /// Tell the host what became of one of its own bundles that a peer took.
    fn report_taken(
        &mut self,
        id: BundleId,
        delivery: bool,
        dst: Option<dtn_core::Destination>,
        out: &mut Vec<Action>,
    ) {
        if id.src != self.me || self.settled.contains(&id) {
            return;
        }
        let Some((&mid, _)) = self.by_mid.iter().find(|(_, (b, _))| *b == id) else {
            return;
        };
        let unicast = dst.is_some_and(|d| d.node().is_some());
        if delivery && unicast {
            self.settled.insert(id);
            out.push(Action::SetState {
                id: mid,
                state: Lifecycle::Delivered,
            });
        } else {
            let n = self.taken_by.entry(id).or_default();
            *n += 1;
            out.push(Action::SetState {
                id: mid,
                state: Lifecycle::Forwarded { links: *n },
            });
        }
    }

    // ---- local messages --------------------------------------------------------------

    fn destination(&self, d: &Destination) -> Result<(dtn_core::Destination, u8, bool), String> {
        Ok(match d {
            Destination::Node { id } | Destination::Person { node: id, .. } => {
                let n = util::unhex::<16>(id.trim())
                    .ok_or_else(|| format!("'{id}' is not a 32-digit hex node id"))?;
                (dtn_core::Destination::Node(NodeId(n)), 0, false)
            }
            Destination::Channel { name } => {
                (dtn_core::Destination::Channel(channel_id(name)), 0, true)
            }
            Destination::Role { role, .. } => {
                (dtn_core::Destination::Channel(role_channel(role)), 0, true)
            }
            Destination::Neighbourhood { hops } => (
                dtn_core::Destination::Channel(NEIGHBOURHOOD),
                (*hops).max(1),
                true,
            ),
            Destination::Area { .. } => {
                return Err("area addressing is not routed yet; use a channel".into())
            }
        })
    }

    /// The region hint for a new bundle: the sender's, for a node destination, or the
    /// region that node last sent from.
    fn region_for(
        &self,
        dst: dtn_core::Destination,
        given: Option<&str>,
    ) -> Result<Option<u64>, String> {
        let Some(node) = dst.node() else {
            return Ok(None);
        };
        if let Some(s) = given {
            let c =
                am_geo::Cell::parse(s.trim()).map_err(|_| format!("'{s}' is not an H3 cell"))?;
            let r = c.parent(am_geo::Cell::REGION_RES).ok_or_else(|| {
                format!(
                    "region '{s}' is coarser than resolution {}",
                    am_geo::Cell::REGION_RES
                )
            })?;
            return Ok(Some(r.to_u64()));
        }
        Ok(self.regions.get(&node).map(|(r, _)| *r))
    }

    /// Remember the region `node` sent from, if this is the newest word of it.
    fn learn_region(&mut self, node: NodeId, region: u64, at: u64) {
        if node == self.me
            || am_geo::Cell::from_u64(region).map(am_geo::Cell::resolution)
                != Ok(am_geo::Cell::REGION_RES)
        {
            return;
        }
        if self.regions.get(&node).is_some_and(|(_, t)| *t >= at) {
            return;
        }
        if self.regions.len() >= REGIONS_KEPT && !self.regions.contains_key(&node) {
            if let Some(old) = self
                .regions
                .iter()
                .min_by_key(|(_, (_, t))| *t)
                .map(|(n, _)| *n)
            {
                self.regions.remove(&old);
            }
        }
        self.regions.insert(node, (region, at));
    }

    fn submit(&mut self, ctx: &ForwarderCtx<'_>, rec: &MessageRecord, now: u64) -> Vec<Action> {
        self.originate(ctx, rec, Vec::new(), now)
    }

    /// Start a bundle for `rec`, carrying `sent_on` if that is not empty.
    fn originate(
        &mut self,
        ctx: &ForwarderCtx<'_>,
        rec: &MessageRecord,
        sent_on: Vec<u8>,
        now: u64,
    ) -> Vec<Action> {
        if rec.is_for_node(ctx.local_node) {
            return vec![Action::SetState {
                id: rec.id,
                state: Lifecycle::Delivered,
            }];
        }
        let refuse = |reason: String| {
            vec![Action::SetState {
                id: rec.id,
                state: Lifecycle::Refused { reason },
            }]
        };
        let (dst, hop_limit, fanout) = match self.destination(&rec.message.destination) {
            Ok(d) => d,
            Err(e) => return refuse(e),
        };
        let m = &rec.message;
        let cap = self.cfg.lifetime_cap_s(m.class, fanout);
        let lifetime_s = m.lifetime_s.unwrap_or(cap).min(cap);
        let copies = match (fanout, &m.destination) {
            (true, Destination::Neighbourhood { .. }) => Some(UNLIMITED_COPIES),
            (true, _) => Some(self.cfg.fanout_copies),
            (false, _) => None,
        };
        let class = core_class(m.class);
        let protection = match m.protection {
            HostProtection::Signed => Protection::SignedOnly,
            HostProtection::Encrypted => Protection::EndToEnd,
        };
        let size = u32::try_from(m.body.len() + sent_on.len()).unwrap_or(u32::MAX);
        let region = match self.region_for(dst, m.region.as_deref()) {
            Ok(r) => r,
            Err(e) => return refuse(e),
        };
        let meta = match self.engine.originate_with(
            dst,
            class,
            m.priority.unwrap_or(m.class.default_tier()),
            protection,
            size,
            Some(u64::from(lifetime_s) * 1000),
            Originate {
                hop_limit,
                copies,
                region,
                label: am_host::message::effective_label(rec.label, m),
            },
            // Version 3 bundles carry whole seconds.
            ts(rec.created_ms / 1000 * 1000),
        ) {
            Ok(meta) => meta,
            Err(dtn_core::Error::TooLarge) => return refuse("too large for its class".into()),
            Err(e) => return refuse(format!("router store refused it: {e:?}")),
        };
        let receipt = meta
            .dst
            .node()
            // A neighbour gets it straight from here, and answers for itself.
            .filter(|n| !self.contacts.keys().any(|(p, _)| p == n))
            .and_then(|n| self.receipt_check(n, meta.id.seq));
        let payload = Payload {
            mid: rec.id,
            sender_name: rec.sender_name.clone(),
            message: am_host::Submission {
                destination: rec.message.destination.clone().on_air(),
                ..rec.message.clone()
            },
            label: rec.label,
            created_ms: meta.created.0,
            receipt,
            sent_on,
            writer: rec
                .from_person
                .as_deref()
                .and_then(|a| Handle::parse_address(a).ok()),
            newer: crate::payload::Newer::default(),
        };
        let mut w = WireBundle {
            public: self.public,
            seq: meta.id.seq,
            dst: wire_dst(meta.dst),
            class: class_code(m.class),
            orig_tier: meta.tier as u8,
            protection: protection_code(meta.protection),
            created_ms: meta.created.0,
            lifetime_ms: meta.lifetime_ms / 1000 * 1000,
            hop_limit: meta.hop_limit,
            payload: Vec::new(),
            region: meta.region,
            // Only unicast senders say where they are: a reply needs it, a group
            // message does not.
            from_region: if fanout { None } else { self.region },
            sig: [0; 64],
            tier: meta.tier as u8,
            copies: meta.copies,
            hops: 0,
            backboned: false,
            form: Form::V3,
        };
        w.payload = crate::payload::encode(&payload, &w);
        w.sign(&self.key);
        // The state of a message sent on is its author's to follow, not this node's.
        let own = payload.sent_on.is_empty();
        self.hold(meta.id, w, payload, now);
        if own {
            self.by_mid.insert(rec.id, (meta.id, meta.expires().0));
        }
        self.save_seq();
        self.stats.originated += 1;
        tracing::info!(id = %short(&meta.id), class = m.class.name(), lifetime_s, "bundle originated");
        Vec::new()
    }

    // ---- periodic work -------------------------------------------------------------

    /// Carry out what the slot logic decided for `link`.
    /// A frame pushed out of a full slot hold queue: count it, and if it was a bundle
    /// in flight, take the flight back without counting a failure, so the bundle is
    /// offered again instead of waiting for an ack that cannot come.
    fn slot_frame_dropped(&mut self, h: crate::slots::Held<HeldFrame>, now: u64) {
        self.stats.slot_frames_dropped += 1;
        let (Some(peer), Body::Bundle(b)) = (h.to, &h.frame.0) else {
            return;
        };
        let key = bundle_tx_key(peer.0, b);
        let found = self.contacts.iter().find_map(|(k, c)| {
            (k.0 == peer)
                .then_some(())
                .and(c.flight.as_ref())
                .filter(|f| f.key == key)
                .map(|_| *k)
        });
        if let Some(k) = found {
            if let Some(c) = self.contacts.get_mut(&k) {
                c.flight = None;
            }
            self.engine.tx_done(k.0, k.1, false, ts(now));
        }
    }

    /// How long a stint on a slot with `peer` should hold: long enough for what is held
    /// for it and its bundle in flight at the link's rate, with a quarter more, plus the
    /// idle time (issue 69). [`crate::slots::Slots::set_hold`] keeps it within bounds.
    fn stint_ms(&self, link: &LinkId, peer: NodeId) -> u64 {
        let Some(l) = self.links.get(link).filter(|l| l.bitrate_bps > 0) else {
            return crate::slots::HOLD_MS;
        };
        let size = |b: &Body| match b {
            // Bundle fields and framing, as for the size caps.
            Body::Bundle(w) => w.payload.len() + BUNDLE_OVERHEAD_BYTES,
            _ => 64,
        };
        let held: usize = l
            .slots
            .as_ref()
            .map(|sl| {
                sl.held()
                    .filter(|h| h.to == Some(peer))
                    .map(|h| size(&h.frame.0))
                    .sum()
            })
            .unwrap_or(0);
        let flying: usize = self
            .contacts
            .iter()
            .filter(|((p, _), c)| *p == peer && &c.link == link)
            .filter_map(|(_, c)| c.flight.as_ref())
            .filter(|f| !f.sent)
            .map(|f| f.payload + f.items.len() * BUNDLE_OVERHEAD_BYTES)
            .sum();
        let bytes = held + flying;
        // Each piece a full frame at most, with its key-up: an upper estimate.
        let room = l
            .mtu
            .saturating_sub(crate::wire::HEADER + crate::wire::FRAG_HEADER)
            .max(1);
        let pieces = bytes.div_ceil(room).max(1) as u64;
        let air = pieces * airtime_ms(l.mtu, l.bitrate_bps);
        air * 5 / 4 + crate::slots::idle_ms(l.mtu, l.bitrate_bps)
    }

    fn slot_effects(
        &mut self,
        link: &LinkId,
        effects: Vec<crate::slots::Effect>,
        out: &mut Vec<Action>,
    ) {
        use crate::slots::Effect;
        for e in effects {
            match e {
                Effect::Say { to, slot, ok } => {
                    // Proposals and acceptances name our slot table (issue 70).
                    let table = (slot > 0)
                        .then(|| self.links.get(link).and_then(|l| l.slot_table))
                        .flatten();
                    self.send(link, to.0, Body::Qsy { slot, ok, table }, None, out);
                }
                Effect::Tune(slot) => {
                    if slot > 0 {
                        let peer = self
                            .links
                            .get(link)
                            .and_then(|l| l.slots.as_ref())
                            .and_then(crate::slots::Slots::pair);
                        if let Some(p) = peer {
                            let ms = self.stint_ms(link, p);
                            if let Some(sl) =
                                self.links.get_mut(link).and_then(|l| l.slots.as_mut())
                            {
                                sl.set_hold(ms);
                            }
                        }
                    }
                    out.push(Action::Tune {
                        link: link.clone(),
                        slot,
                    });
                }
                Effect::Flush => {
                    let held = self
                        .links
                        .get_mut(link)
                        .and_then(|l| l.slots.as_mut())
                        .map(crate::slots::Slots::take_held)
                        .unwrap_or_default();
                    for h in held {
                        let (body, admit) = h.frame;
                        self.send_all(link, h.to.map_or(EVERYONE, |n| n.0), body, admit, out);
                    }
                }
            }
        }
    }

    fn tick(&mut self, now: u64, out: &mut Vec<Action>) {
        self.radio.save(now, false);
        self.pending_tx
            .retain(|_, p| now.saturating_sub(p.queued_ms) < PENDING_TX_MS);
        let slotted: Vec<LinkId> = self
            .links
            .iter()
            .filter(|(_, l)| l.slots.is_some())
            .map(|(id, _)| id.clone())
            .collect();
        for link in slotted {
            let e = self
                .links
                .get_mut(&link)
                .and_then(|l| l.slots.as_mut())
                .map(|sl| sl.tick(now))
                .unwrap_or_default();
            self.slot_effects(&link, e, out);
        }
        let mut expired = 0;
        self.engine.tick(ts(now), |_| expired += 1);
        let over: Vec<MessageId> = self
            .person_mail
            .iter()
            .filter(|(_, (until, _))| *until <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in over {
            self.drop_person_mail(&id);
        }
        self.stats.expired_dropped += expired;
        let silent_ms = self.cfg.hello_refresh_s * 3_000 + 10_000;
        let refresh_ms = self.cfg.hello_refresh_s * 1000;
        // On a shared radio channel, the refresh to everyone is three intervals apart
        // at most before a contact closes.
        let silent_on = |l: Option<&LinkInfo>| {
            l.and_then(|l| l.hello_every_ms)
                .map_or(silent_ms, |every| (every * 5 / 4) * 3 + 10_000)
        };
        self.send_turn_acks(now, out);
        self.send_due_hellos(now, out);
        self.hand_due_beacons(now, out);
        self.ask_ways(now, out);
        let keys: Vec<_> = self.contacts.keys().copied().collect();
        for key in keys {
            let silent_here = silent_on(
                self.contacts
                    .get(&key)
                    .and_then(|c| self.links.get(&c.link)),
            );
            let Some(c) = self.contacts.get_mut(&key) else {
                continue;
            };
            if c.kept {
                // Lasts as long as its link; link_down closes it.
                if !self.links.contains_key(&c.link) {
                    self.close_contact(key, "the link went down", now);
                    continue;
                }
            } else if now.saturating_sub(c.last_heard_ms) > silent_here {
                self.close_contact(key, "nothing heard from the peer for too long", now);
                continue;
            }
            if c.flight.as_ref().is_some_and(|f| {
                !f.sent
                    && !f.sos
                    && self
                        .links
                        .get(&c.link)
                        .is_some_and(|l| l.queue.budget_frees_ms.is_some())
            }) {
                // Waiting in the queue for duty-cycle budget: take it back without
                // counting a failure, so an SOS for this neighbour is not stuck behind
                // it; it is offered again when there is budget (issue 62).
                self.hold_for_airtime(key, now, out);
                continue;
            }
            if c.flight.as_ref().is_some_and(|f| {
                now > f.deadline_ms && (f.sent || now > f.queued_ms + UNSENT_MAX_MS)
            }) {
                self.flight_timed_out(key, now, out);
            }
            let Some(c) = self.contacts.get(&key) else {
                continue;
            };
            if c.hello_rcvd_ms.is_none() {
                // Unanswered: again after a back-off that doubles, a few times at most
                // (issue 61); then the station stays heard-only until heard again.
                if now.saturating_sub(c.hello_sent_ms) >= c.hello_retry_ms {
                    if c.hello_tries < HELLO_TRIES {
                        let l = c.link.clone();
                        let others = self
                            .contacts
                            .iter()
                            .any(|(k, o)| *k != key && o.link == l && o.hello_rcvd_ms.is_none());
                        if others && self.gathers(&l) {
                            // One hello asks them all again.
                            self.open_later(key.0, key.1, &l, None, now, out);
                        } else {
                            self.open_contact(key.0, key.1, &l, now, out);
                        }
                    } else if c.hello_tries == HELLO_TRIES {
                        if let Some(c) = self.contacts.get_mut(&key) {
                            c.hello_tries += 1;
                        }
                        self.stats.hellos_unanswered += 1;
                        tracing::debug!(peer = %hex(key.0), "no answer to our hellos: heard only");
                    }
                }
            } else if !self.shared(&c.link) && now.saturating_sub(c.last_refresh_ms) >= refresh_ms {
                self.send_refresh(key, now, out);
            }
        }
        self.check_links(now, out);
        self.broadcast_hellos(now, out);
        let mut pending_reports = Vec::new();
        let links: Vec<_> = self.links.keys().cloned().collect();
        for id in links {
            let Some(l) = self.links.get_mut(&id) else {
                continue;
            };
            let piece_ms = if l.bitrate_bps > 0 && crate::radiolog::is_radio(l.carrier) {
                airtime_ms(l.mtu, l.bitrate_bps)
            } else {
                0
            };
            let expired = l.reasm.expire(now, FRAG_TTL_MS.max(16 * piece_ms));
            if expired > 0 {
                self.link_stats
                    .entry(id.clone())
                    .or_default()
                    .partials_expired += expired as u64;
            }
            let reports = l.reasm.idle_reports(now, FRAG_IDLE_MS + 3 * piece_ms);
            for (from, msg, have) in reports {
                pending_reports.push((id.clone(), from, msg, have));
            }
            let silent_here = l
                .hello_every_ms
                .map_or(silent_ms, |every| (every * 5 / 4) * 3 + 10_000);
            l.peers
                .retain(|_, heard| now.saturating_sub(*heard) <= silent_here);
            let peers = &l.peers;
            // A failure is remembered while the peer is silent here, or the next stray
            // frame would bring the contact back.
            l.both_ways.retain(|p, b| {
                peers.contains_key(p)
                    || b.failed
                        .is_some_and(|t| now.saturating_sub(t) < LINK_FAILED_MS)
            });
            l.slot_mismatch
                .retain(|_, at| now.saturating_sub(*at) < 3_600_000);
            l.called_by
                .retain(|_, at| now.saturating_sub(*at) < RESPOND_WINDOW_MS);
            let busy = self
                .contacts
                .values()
                .any(|c| c.link == id && c.hello_rcvd_ms.is_some());
            let (every, suppress) = match l.ident_every_ms {
                Some(ms) => {
                    // ±25 % jitter, drawn afresh each round (issue 64).
                    if l.ident_wait_ms == 0 {
                        l.ident_wait_ms = jitter(ms, 250);
                    }
                    (
                        l.ident_wait_ms,
                        now.saturating_sub(l.last_tx_ms) < ms && l.last_tx_ms > 0,
                    )
                }
                None if busy => (IDENT_BUSY_MS, false),
                None => (IDENT_IDLE_MS, false),
            };
            if l.ident_due_ms.is_some_and(|t| now >= t) {
                self.ident(&id, now, out);
            } else if now.saturating_sub(l.last_ident_ms) >= every {
                if suppress {
                    // A recent frame already told neighbours we are here.
                    l.last_ident_ms = now;
                    l.ident_wait_ms = 0;
                    self.stats.idents_suppressed += 1;
                } else {
                    self.ident(&id, now, out);
                }
            }
        }
        for (link, from, msg, have) in pending_reports {
            self.send_piece_report(&link, from, msg, have, out);
        }
        if now.saturating_sub(self.last_gc_ms) >= GC_MS {
            self.last_gc_ms = now;
            self.batch_acks
                .retain(|_, a| now.saturating_sub(a.at_ms) < LATE_ACK_MS);
            if self.receipts.len() > self.engine.settled().count() {
                let live: HashSet<BundleId> = self.engine.settled().collect();
                self.receipts.retain(|id, _| live.contains(id));
            }
            let min = minute(now);
            self.map.retain(|_, e| e.record.expires > min);
            let map = &self.map;
            self.map_sent.retain(|(_, k), (_, t)| {
                map.contains_key(k) && now.saturating_sub(*t) < 2 * GATEWAY_MAP_RESEND_MS
            });
            self.drop_gone();
            let live: HashSet<BundleId> = self.engine.tombstones().iter().map(|t| t.id).collect();
            self.tomb_sigs.retain(|id, _| live.contains(id));
            self.by_mid.retain(|_, (_, exp)| *exp > now);
            let own: HashSet<BundleId> = self.by_mid.values().map(|(b, _)| *b).collect();
            self.taken_by.retain(|id, _| own.contains(id));
            self.settled.retain(|id| own.contains(id));
            self.gateways
                .retain(|_, g| now.saturating_sub(g.last_heard_ms) < GATEWAY_FORGET_MS);
            self.beacons.expire(minute(now));
            self.beacon_sent
                .retain(|_, t| now.saturating_sub(*t) < BEACON_CALM_RESEND_MS);
            let heard: HashSet<NodeId> = self.contacts.keys().map(|(p, _)| *p).collect();
            self.peer_views.retain(|p, _| heard.contains(p));
        }
    }

    /// Give `peer` this gateway's own beacon and the newest carried beacons of other
    /// views; each view at most every [`BEACON_RESEND_MS`] or
    /// [`BEACON_CALM_RESEND_MS`].
    fn hand_beacons(&mut self, peer: NodeId, link: &LinkId, now: u64, out: &mut Vec<Action>) {
        if !self
            .links
            .get(link)
            .is_some_and(|l| !l.leaf && l.interface != InterfaceKind::Backbone)
        {
            return;
        }
        let serving = self.gateways.get(&peer).is_some_and(|g| g.serving);
        let mut give: Vec<([u8; 16], Vec<u8>)> = Vec::new();
        if let Some(p) = peek_beacon(&self.own_beacon) {
            give.push((p.view, self.own_beacon.clone()));
        }
        give.extend(
            self.beacons
                .for_peer(&peer.0, BEACONS_PER_MEETING, minute(now), serving)
                .into_iter()
                .map(|c| (c.view, c.bytes.clone())),
        );
        let resend = if self.beacons.views(minute(now)) > 1 {
            BEACON_RESEND_MS
        } else {
            BEACON_CALM_RESEND_MS
        };
        let has = self.peer_views.get(&peer).cloned().unwrap_or_default();
        for (view, b) in give {
            if has.contains(&view_tag(&view))
                || self
                    .beacon_sent
                    .get(&(peer, view))
                    .is_some_and(|t| now.saturating_sub(*t) < resend)
            {
                continue;
            }
            if self.send(link, peer.0, Body::Beacon(b), None, out) {
                self.beacon_sent.insert((peer, view), now);
                self.stats.beacons_sent += 1;
            }
        }
    }

    /// What this node's hellos list: the views it carries. A serving gateway lists only
    /// its own, so that neighbours keep handing it fresh beacons of every other view
    /// (at most every [`BEACON_RESEND_MS`]): it is their consumer, and a split it
    /// could not heal when it first heard of it (the internet was still cut) needs
    /// another beacon later.
    fn view_tags(&self, now: u64) -> Vec<ViewTag> {
        if let Some(p) = peek_beacon(&self.own_beacon) {
            return vec![view_tag(&p.view)];
        }
        let mut v: Vec<ViewTag> = Vec::new();
        for t in self
            .beacons
            .view_tags(crate::wire::HELLO_VIEWS, minute(now))
        {
            if v.len() < crate::wire::HELLO_VIEWS && !v.contains(&t) {
                v.push(t);
            }
        }
        v
    }

    /// A beacon heard from `from`: carry it, hand it on to the neighbours in contact
    /// now, and, on a gateway, pass it to the backbone driver.
    fn on_beacon(&mut self, from: NodeId, b: &[u8], now: u64, out: &mut Vec<Action>) {
        let Some(p) = peek_beacon(b) else {
            return;
        };
        // `from` has this view: do not hand it back.
        self.beacon_sent.insert((from, p.view), now);
        if p.key[..16] == self.me.0 {
            return;
        }
        let min = minute(now);
        if self.beacons.offer(b, min) {
            self.stats.beacons_kept += 1;
            if self.gateway_role && self.beacons_for_driver.len() < BEACONS_FOR_DRIVER {
                self.beacons_for_driver.push(b.to_vec());
            }
            // Hand it on now to every neighbour in contact, not only at the next hello:
            // a contact may have opened just before the beacon came. Hello view tags and
            // the resend limit in `hand_beacons` keep this to one copy per view.
            let open: Vec<(NodeId, LinkId)> = self
                .contacts
                .iter()
                .filter(|((peer, _), c)| {
                    c.hello_rcvd_ms.is_some() && *peer != from && p.key[..16] != peer.0
                })
                .map(|((peer, _), c)| (*peer, c.link.clone()))
                .collect();
            for (peer, link) in open {
                self.hand_beacons(peer, &link, now, out);
            }
        }
    }

    /// While this node has internet but knows nobody there: ask each neighbour in contact
    /// for a way in, now and then.
    fn ask_ways(&mut self, now: u64, out: &mut Vec<Action>) {
        if !self.ways_wanted {
            self.ways_asked.clear();
            return;
        }
        let due: Vec<(NodeId, LinkId)> = self
            .contacts
            .iter()
            .filter(|(_, c)| c.hello_rcvd_ms.is_some())
            .map(|((peer, _), c)| (*peer, c.link.clone()))
            .filter(|(peer, link)| {
                let Some(l) = self.links.get(link) else {
                    return false;
                };
                let every = if l.names {
                    WAYS_LOCAL_MS
                } else {
                    WAYS_RADIO_MS
                };
                !l.leaf
                    && l.interface != InterfaceKind::Backbone
                    && self
                        .ways_asked
                        .get(&(*peer, link.clone()))
                        .is_none_or(|t| now.saturating_sub(*t) >= every)
            })
            .collect();
        for (peer, link) in due {
            if self.send(&link, peer.0, Body::Ways(Vec::new()), None, out) {
                self.ways_asked.insert((peer, link), now);
            }
        }
    }

    /// A neighbour asks for a way in, or answers this node's question. Answers that
    /// nobody asked for are dropped.
    fn on_ways(&mut self, peer: NodeId, link: &LinkId, b: &[u8], now: u64, out: &mut Vec<Action>) {
        if !b.is_empty() {
            if self.ways_wanted && self.ways_asked.keys().any(|(p, _)| *p == peer) {
                let mut rest = b;
                while let Some((n, r)) = rest.split_first_chunk::<2>() {
                    let n = usize::from(u16::from_be_bytes(*n));
                    let Some((t, r)) = r.split_at_checked(n) else {
                        break;
                    };
                    if self.ways_for_driver.len() < WAYS_FOR_DRIVER {
                        self.ways_for_driver.push(t.to_vec());
                    }
                    rest = r;
                }
            }
            return;
        }
        let Some(l) = self.links.get(link) else {
            return;
        };
        // One over radio, to save airtime.
        let (most, every) = if l.names {
            (WAYS_GIVEN, WAYS_LOCAL_MS / 2)
        } else {
            (1, WAYS_RADIO_MS / 2)
        };
        if l.leaf
            || l.interface == InterfaceKind::Backbone
            || self
                .ways_given
                .get(&peer)
                .is_some_and(|t| now.saturating_sub(*t) < every)
        {
            return;
        }
        let mut list = Vec::new();
        for t in self
            .ways
            .iter()
            .filter(|t| t.get(1..17) != Some(&peer.0[..]))
            .take(most)
        {
            let Ok(n) = u16::try_from(t.len()) else {
                continue;
            };
            if list.len() + 2 + t.len() <= crate::wire::WAYS_MAX_BYTES {
                list.extend_from_slice(&n.to_be_bytes());
                list.extend_from_slice(t);
            }
        }
        if !list.is_empty() && self.send(link, peer.0, Body::Ways(list), None, out) {
            self.ways_given
                .retain(|_, t| now.saturating_sub(*t) < WAYS_RADIO_MS);
            self.ways_given.insert(peer, now);
        }
    }

    /// Hand `peer` the gateway records it has not had lately, if `link` carries the
    /// gateway map (see "Gateway map").
    fn hand_map(&mut self, peer: NodeId, link: &LinkId, now: u64, out: &mut Vec<Action>) {
        if !self
            .links
            .get(link)
            .is_some_and(|l| l.names && !l.leaf && l.interface != InterfaceKind::Backbone)
        {
            return;
        }
        let min = minute(now);
        let give: Vec<([u8; 32], u64, Vec<u8>)> = self
            .map
            .iter()
            .filter(|(k, e)| e.record.expires > min && k[..16] != peer.0)
            .filter(|(k, e)| {
                self.map_sent.get(&(peer, **k)).is_none_or(|(seq, t)| {
                    *seq < e.record.seq && now.saturating_sub(*t) >= GATEWAY_MAP_RESEND_MS
                })
            })
            .map(|(k, e)| (*k, e.record.seq, e.bytes.clone()))
            .collect();
        for (k, seq, b) in give {
            if self.send(link, peer.0, Body::Gateway(b), None, out) {
                self.map_sent.insert((peer, k), (seq, now));
            }
        }
    }

    /// A gateway record from a neighbour: check it, keep it if it is the newest of that
    /// gateway, and hand it on at once to the neighbours on map links.
    fn on_gateway_record(&mut self, from: NodeId, b: Vec<u8>, now: u64, out: &mut Vec<Action>) {
        if self.map_is_catalog {
            // A gateway's map is its backbone catalog, whose credentials it checked.
            return;
        }
        let Ok(record) = am_catalog::Record::decode(&b) else {
            return;
        };
        let min = minute(now);
        if !map_record_ok(&record, min) {
            return;
        }
        let key = record.key;
        let seq = record.seq;
        // `from` has this one: do not hand it back.
        let sent = self.map_sent.entry((from, key)).or_insert((seq, now));
        if sent.0 < seq {
            *sent = (seq, now);
        }
        if self
            .map
            .get(&key)
            .is_some_and(|e| e.record.expires > min && e.record.seq >= seq)
        {
            return;
        }
        if self.map.len() >= GATEWAY_MAP_KEPT && !self.map.contains_key(&key) {
            let soonest = self
                .map
                .iter()
                .min_by_key(|(_, e)| e.record.expires)
                .map(|(k, _)| *k);
            if let Some(k) = soonest {
                self.map.remove(&k);
            }
        }
        let first = !self.map.contains_key(&key);
        self.map.insert(
            key,
            MapEntry {
                record,
                bytes: b,
                org: None,
            },
        );
        if first {
            tracing::debug!(gateway = %hex(NodeId(key[..16].try_into().unwrap_or_default())), "gateway added to the map");
        }
        let open: Vec<(NodeId, LinkId)> = self
            .contacts
            .iter()
            .filter(|((peer, _), c)| c.hello_rcvd_ms.is_some() && *peer != from)
            .map(|((peer, _), c)| (*peer, c.link.clone()))
            .collect();
        for (peer, link) in open {
            self.hand_map(peer, &link, now, out);
        }
    }

    /// The gateway map for the status page: each gateway's home and served regions,
    /// with region outlines (latitude, longitude) given once.
    fn map_json(&self, now: u64) -> Value {
        let min = minute(now);
        let mut outlines: BTreeMap<String, Value> = BTreeMap::new();
        let mut outline = |c: am_geo::Cell| -> String {
            let h = format!("{:x}", c.to_u64());
            outlines.entry(h.clone()).or_insert_with(|| {
                json!(c
                    .boundary()
                    .iter()
                    .map(|(a, o)| [round4(*a), round4(*o)])
                    .collect::<Vec<_>>())
            });
            h
        };
        let mut gateways: Vec<Value> = self
            .map
            .values()
            .filter(|e| e.record.expires > min)
            .map(|e| {
                let r = &e.record;
                let (lat, lng) = r.home.center();
                let id = NodeId(r.key[..16].try_into().unwrap_or_default());
                json!({
                    "node_id": hex(id),
                    "me": id == self.me,
                    "home": format!("{:x}", r.home.to_u64()),
                    "center": [round4(lat), round4(lng)],
                    "home_outline": outline(r.home),
                    "regions": r.regions.iter().map(|c| outline(*c)).collect::<Vec<_>>(),
                    "egress": r.egress.0,
                    "reach": r.reach.0,
                    "org": e.org.map(|o| o.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                    "expires_in_min": i64::from(r.expires) - i64::from(min),
                })
            })
            .collect();
        // Gateways with no record here that gave their area in a hello.
        let recorded: HashSet<NodeId> = self
            .map
            .values()
            .filter(|e| e.record.expires > min)
            .map(|e| NodeId(e.record.key[..16].try_into().unwrap_or_default()))
            .collect();
        for (id, g) in &self.gateways {
            let Some(home) = g.area.filter(|_| !recorded.contains(id)) else {
                continue;
            };
            let (lat, lng) = home.center();
            gateways.push(json!({
                "node_id": hex(*id),
                "me": false,
                "from_hello": true,
                "last_heard_s": now.saturating_sub(g.last_heard_ms) / 1000,
                "home": format!("{:x}", home.to_u64()),
                "center": [round4(lat), round4(lng)],
                "home_outline": outline(home),
                "regions": [],
            }));
        }
        json!({
            "source": if self.map_is_catalog { "catalog" } else { "neighbours" },
            "gateways": gateways,
            "outlines": outlines,
        })
    }

    /// Remember (or forget) a neighbour by what its latest hello says about being a
    /// gateway. A neighbour that stops saying so is dropped at once.
    fn note_gateway(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        says: bool,
        serving: bool,
        area: Option<am_geo::Cell>,
        now: u64,
    ) {
        if !says {
            self.gateways.remove(&peer);
            return;
        }
        if let Some(g) = self.gateways.get_mut(&peer) {
            g.last_heard_ms = now;
            // Hellos on other links do not give the area: that takes nothing back.
            if area.is_some() || g.carrier == carrier || !serving {
                g.area = area;
            }
            g.carrier = carrier;
            if g.serving != serving {
                tracing::info!(peer = %hex(peer), serving, "internet gateway changed service");
                g.serving = serving;
            }
            return;
        }
        if self.gateways.len() >= GATEWAYS_KEPT {
            let oldest = self
                .gateways
                .iter()
                .min_by_key(|(_, g)| g.last_heard_ms)
                .map(|(n, _)| *n);
            if let Some(n) = oldest {
                self.gateways.remove(&n);
            }
        }
        tracing::info!(peer = %hex(peer), carrier = carrier_name(carrier), "internet gateway heard");
        self.gateways.insert(
            peer,
            HeardGateway {
                carrier,
                serving,
                first_heard_ms: now,
                last_heard_ms: now,
                area,
            },
        );
    }

    /// When the ack for a bundle just handed to `link` is due, on its `sends`-th send.
    /// On a radio link with a known bit rate: when our frames should be off the air,
    /// plus the ack's airtime, plus an allowance for the peer and the channel (at least
    /// 2 s, or as long as our frames took) that doubles with each send. Never sooner
    /// than [`ACK_TIMEOUT_MS`].
    fn ack_deadline(&self, link: &LinkId, sends: u8, now: u64) -> u64 {
        let floor = now + ACK_TIMEOUT_MS;
        let Some(l) = self
            .links
            .get(link)
            .filter(|l| crate::radiolog::is_radio(l.carrier) && l.bitrate_bps > 0)
        else {
            return floor;
        };
        let off_air = l.air_free_ms.max(now);
        let ack = airtime_ms(ACK_AIR_BYTES as usize, l.bitrate_bps);
        let allowance = (off_air - now).max(2_000) << u32::from(sends.saturating_sub(1)).min(4);
        (off_air + ack + allowance).max(floor)
    }

    /// A bundle in flight left the link's queue just now: its ack is due no sooner than
    /// its airtime, the ack's and the allowance from now (issue 63). Only ever moves the
    /// deadline later, so a long wait in the queue does not count against the peer.
    fn on_sent(&mut self, link: &LinkId, key: u64, now: u64) {
        // An opening hello left the queue: its answer is awaited from now. One to
        // everyone asks each station that has not answered yet.
        if tx_key(b"hello", &EVERYONE, &[1]) == key {
            for c in self.contacts.values_mut() {
                if &c.link == link && c.hello_rcvd_ms.is_none() {
                    c.hello_sent_ms = now;
                }
            }
            return;
        }
        for (k, c) in &mut self.contacts {
            if &c.link == link
                && c.hello_rcvd_ms.is_none()
                && tx_key(b"hello", &k.0 .0, &[1]) == key
            {
                c.hello_sent_ms = now;
                return;
            }
        }
        let Some(bitrate) = self
            .links
            .get(link)
            .filter(|l| crate::radiolog::is_radio(l.carrier) && l.bitrate_bps > 0)
            .map(|l| l.bitrate_bps)
        else {
            // No airtime to reckon with on a wire: the ack is due from now.
            for c in self.contacts.values_mut().filter(|c| &c.link == link) {
                if let Some(f) = c.flight.as_mut().filter(|f| f.key == key) {
                    f.sent = true;
                    f.deadline_ms = f.deadline_ms.max(now + ACK_TIMEOUT_MS);
                }
            }
            return;
        };
        // Another station's frame of at most the MTU may hold the channel before ours
        // goes, and the peer may have up to two of its own frames committed to its
        // driver and modem before it can send the ack.
        let frame = self
            .links
            .get(link)
            .map_or(0, |l| airtime_ms(l.mtu, bitrate));
        let ack = 2 * frame + airtime_ms(ACK_AIR_BYTES as usize, bitrate);
        let turns = [0, 1, 2, 3].map(|t| self.turns_wait_ms(link, t));
        // More than one flight when the frame was for several neighbours.
        for ((peer, _), c) in &mut self.contacts {
            let Some(f) = c
                .flight
                .as_mut()
                .filter(|f| f.key == key && &c.link == link)
            else {
                continue;
            };
            let off_air = now + frame + f.air_ms;
            let allowance = f.air_ms.max(2_000) << u32::from(f.sends.saturating_sub(1)).min(4);
            if f.batch.is_some() && f.sends == 1 && !f.repaired {
                self.radio
                    .batch(*peer, crate::radiolog::Dir::Sent, f.items.len());
            }
            let turn = turns[usize::from(f.turn).min(turns.len() - 1)];
            f.sent = true;
            f.deadline_ms = f.deadline_ms.max(off_air + ack + allowance + turn);
        }
    }

    /// Shared radio channels on which this node has used its share of the last hour
    /// (issue 77): only SOS bundles are offered there until it falls back. Tells the
    /// operator when a link goes over or comes back under.
    fn check_shares(&mut self, now: u64) -> BTreeSet<LinkId> {
        let share = u64::from(self.cfg.radio_caps.share_permille(self.engine.reg().mode));
        let over: BTreeSet<LinkId> = self
            .links
            .iter()
            .filter(|(_, l)| {
                share > 0
                    && share < 1000
                    && !l.leaf
                    && crate::radiolog::is_radio(l.carrier)
                    && l.ident_every_ms.is_some()
            })
            .filter(|(id, _)| {
                self.link_stats
                    .get(*id)
                    .is_some_and(|s| s.air_sent.last(now, 3_600_000) * 1000 >= share * 3_600_000)
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in over.difference(&self.over_share) {
            self.stats.airtime_share_reached += 1;
            tracing::info!(link = %id, share_permille = share, "airtime share for the hour used: SOS only here for now");
            self.notices.push(Notice {
                link: Some(id.clone()),
                condition: "airtime-share",
                detail: format!(
                    "this node used its share of the channel ({} % of the last hour): only SOS goes until it falls back",
                    share / 10
                ),
                cleared: false,
            });
        }
        for id in self.over_share.difference(&over) {
            self.notices.push(Notice {
                link: Some(id.clone()),
                condition: "airtime-share",
                detail: "back under this node's share of the channel".into(),
                cleared: true,
            });
        }
        self.over_share.clone_from(&over);
        over
    }

    /// Take back a flight whose bundle is still waiting in the link's queue for
    /// duty-cycle budget. Not a failure: the engine offers the bundle again later.
    fn hold_for_airtime(&mut self, key: (NodeId, CarrierClass), now: u64, out: &mut Vec<Action>) {
        let frees = self
            .contacts
            .get(&key)
            .and_then(|c| self.links.get(&c.link))
            .and_then(|l| l.queue.budget_frees_ms);
        let Some(c) = self.contacts.get_mut(&key) else {
            return;
        };
        let Some(f) = c.flight.take() else {
            return;
        };
        c.sos_only_until = frees.unwrap_or(now + 60_000).max(now + 10_000);
        out.push(Action::Withdraw {
            link: c.link.clone(),
            key: f.key,
        });
        self.stats.held_for_airtime += 1;
        self.engine.tx_done(key.0, key.1, false, ts(now));
    }

    /// Tell the sender of a fragmented frame which pieces we hold (issue 65).
    fn send_piece_report(
        &mut self,
        link: &LinkId,
        to: [u8; 16],
        msg: u32,
        have: Vec<u8>,
        out: &mut Vec<Action>,
    ) {
        let body = Body::Ack {
            src: to,
            seq: msg,
            status: AckStatus::Pieces,
            have: Some(have),
            receipts: Vec::new(),
        };
        if self.send(link, to, body, None, out) {
            self.stats.piece_reports_sent += 1;
        }
    }

    /// A receiver says which pieces of our fragmented frame `msg` it holds: send the
    /// others again, once the frame has left our queue (before that, they are still on
    /// their way).
    #[allow(clippy::too_many_arguments)]
    fn on_piece_report(
        &mut self,
        peer: NodeId,
        carrier: CarrierClass,
        about: [u8; 16],
        msg: u32,
        have: &[u8],
        now: u64,
        out: &mut Vec<Action>,
    ) {
        if about != self.me.0 {
            return;
        }
        let key = (peer, carrier);
        let Some(c) = self.contacts.get(&key) else {
            return;
        };
        let link = c.link.clone();
        let Some(f) = c.flight.as_ref().filter(|f| f.sent) else {
            return;
        };
        let Some(pieces) = f
            .frag
            .as_ref()
            .filter(|(m, _)| *m & 0xffff == msg & 0xffff)
            .map(|(_, p)| p)
        else {
            return;
        };
        let missing: Vec<Vec<u8>> = crate::wire::missing_pieces(have, pieces.len())
            .into_iter()
            .filter_map(|i| pieces.get(i).cloned())
            .collect();
        if missing.is_empty() || self.links.get(&link).is_some_and(|l| l.slots.is_some()) {
            return;
        }
        let (class, tx) = tx_class_key(peer.0, &f.body);
        let kind = body_kind(&f.body);
        let admit = f.admit.clone();
        let n = missing.len() as u64;
        self.queue_pieces(&link, peer.0, kind, missing, admit, class, tx, false, out);
        self.stats.pieces_resent += n;
        self.link_stats
            .entry(link.clone())
            .or_default()
            .pieces_resent += n;
        if let Some(fl) = self.contacts.get_mut(&key).and_then(|c| c.flight.as_mut()) {
            // The ack is awaited again once these have gone.
            fl.sent = false;
            fl.queued_ms = now;
            fl.air_ms = self.last_air_ms;
            fl.repaired = true;
        }
    }

    /// No ack before the deadline: send the bundle again in the same flight, or give
    /// the flight up after [`FLIGHT_SENDS`] sends and pause the contact.
    fn flight_timed_out(&mut self, key: (NodeId, CarrierClass), now: u64, out: &mut Vec<Action>) {
        self.stats.ack_timeouts += 1;
        if crate::radiolog::is_radio(key.1) {
            self.radio.lost(key.0);
        }
        let Some(c) = self.contacts.get_mut(&key) else {
            return;
        };
        c.batch = 1;
        let link = c.link.clone();
        let Some(f) = c.flight.clone() else {
            return;
        };
        self.link_stats
            .entry(link.clone())
            .or_default()
            .ack_timeouts += 1;
        let slotted = self.links.get(&link).is_some_and(|l| l.slots.is_some());
        if f.sends < FLIGHT_SENDS && !slotted {
            if let Some((_, pieces)) = &f.frag {
                // The same pieces under the same message number, so that the receiver
                // joins them with any it already holds (issue 65). Of a batch only the
                // last: the receiver answers it with its ack or with what it lacks.
                let (class, tx) = tx_class_key(key.0 .0, &f.body);
                let again = match (f.batch, pieces.last()) {
                    (Some(_), Some(last)) => vec![last.clone()],
                    _ => pieces.clone(),
                };
                self.queue_pieces(
                    &link,
                    key.0 .0,
                    body_kind(&f.body),
                    again,
                    f.admit.clone(),
                    class,
                    tx,
                    false,
                    out,
                );
                self.stats.bundle_resends += 1;
                self.link_stats.entry(link.clone()).or_default().resends += 1;
                let deadline_ms = self.ack_deadline(&link, f.sends + 1, now);
                let air_ms = self.last_air_ms;
                if let Some(fl) = self.contacts.get_mut(&key).and_then(|c| c.flight.as_mut()) {
                    fl.sends += 1;
                    fl.air_ms = air_ms;
                    fl.deadline_ms = deadline_ms;
                    fl.queued_ms = now;
                    fl.sent = false;
                }
                return;
            }
        }
        if f.sends < FLIGHT_SENDS
            && self.send_all(&link, key.0 .0, f.body.clone(), f.admit.clone(), out)
        {
            // On its own now, also if it first went in a frame for several neighbours.
            let tx = tx_class_key(key.0 .0, &f.body).1.unwrap_or(0);
            self.stats.bundle_resends += 1;
            self.link_stats.entry(link.clone()).or_default().resends += 1;
            let deadline_ms = self.ack_deadline(&link, f.sends + 1, now);
            let air_ms = self.last_air_ms;
            let frag = self.last_frag.take();
            if let Some(fl) = self.contacts.get_mut(&key).and_then(|c| c.flight.as_mut()) {
                fl.sends += 1;
                fl.deadline_ms = deadline_ms;
                fl.air_ms = air_ms;
                fl.queued_ms = now;
                fl.sent = false;
                fl.frag = frag;
                fl.key = tx;
                fl.turn = 0;
            }
            return;
        }
        // A last copy still waiting in the link's queue is no use now.
        out.push(Action::Withdraw {
            link: link.clone(),
            key: f.key,
        });
        let Some(c) = self.contacts.get_mut(&key) else {
            return;
        };
        c.flight = None;
        c.retries += 1;
        c.failures += 1;
        c.lost = Some(Lost {
            items: f.items.clone(),
            batch: f.batch,
            until_ms: now + LATE_ACK_MS,
        });
        c.paused_until = now + failure_pause_ms(c.failures);
        if c.failures == ONE_WAY_AFTER {
            tracing::warn!(peer = %hex(key.0), link = %c.link, "no acks from this neighbour: treating the contact as one-way for now");
            self.notices.push(Notice {
                link: Some(c.link.clone()),
                condition: "no-acks",
                detail: format!(
                    "{} has not acknowledged {} bundles in a row",
                    self.names
                        .get(&key.0)
                        .map_or_else(|| hex(key.0), |k| k.name.clone()),
                    ONE_WAY_AFTER
                ),
                cleared: false,
            });
        }
        self.stats.flights_given_up += 1;
        self.link_stats
            .entry(link.clone())
            .or_default()
            .flights_given_up += 1;
        self.engine.tx_done(key.0, key.1, false, ts(now));
        // Hold these bundles back on this contact so the others get their turn (issue 66).
        for (id, _) in &f.items {
            let n = self
                .engine
                .defer(key.0, key.1, *id, dtn_core::Failure::NoAnswer, ts(now));
            self.stats.bundles_held_back += 1;
            if n >= 3 {
                tracing::warn!(peer = %hex(key.0), id = %short(id), failures = n, "stuck bundle: no answer to it on this contact");
                if n == 3 {
                    self.notices.push(Notice {
                        link: Some(link.clone()),
                        condition: "stuck-bundle",
                        detail: format!(
                            "bundle {} to {} went unanswered {n} times",
                            short(id),
                            hex(key.0)
                        ),
                        cleared: false,
                    });
                }
            }
        }
    }

    /// Offer each idle, open contact its next bundle.
    fn pump(&mut self, now: u64, out: &mut Vec<Action>) {
        let over_share = self.check_shares(now);
        let keys: Vec<_> = self.contacts.keys().copied().collect();
        // Which neighbours take their own bundles now, so that no copies of those go to
        // others (see "Copies").
        for (key, c) in &self.contacts {
            let answering = c.hello_rcvd_ms.is_some()
                && match c.failures {
                    0 => now >= c.paused_until,
                    // Often a collision: only the bundle that failed is copied.
                    1 => true,
                    _ => false,
                }
                && now >= c.sos_only_until
                && !over_share.contains(&c.link)
                && self
                    .links
                    .get(&c.link)
                    .is_some_and(|l| l.may_transmit && l.interface != InterfaceKind::Backbone);
            self.engine.set_answering(key.0, key.1, answering);
        }
        let waiting: HashSet<NodeId> = if self
            .links
            .values()
            .any(|l| l.interface == InterfaceKind::Backbone)
        {
            let store = self.engine.store();
            store.iter().filter_map(|m| m.dst.node()).collect()
        } else {
            HashSet::new()
        };
        for key in keys {
            let Some(c) = self.contacts.get(&key) else {
                continue;
            };
            // A contact backing off after failed flights still carries SOS traffic,
            // which backs off per bundle (issue 66).
            let paused = now < c.paused_until;
            if c.hello_rcvd_ms.is_none() || c.flight.is_some() || (paused && c.failures == 0) {
                continue;
            }
            let link = c.link.clone();
            let Some(l) = self.links.get(&link) else {
                continue;
            };
            // A link whose queue is backed up takes only SOS bundles until it drains
            // (issue 63): anything else would wait longer than its ack time-out.
            let owes_hello = c.owes_hello;
            let tier = if paused
                || owes_hello
                || now < c.sos_only_until
                || over_share.contains(&link)
                || backed_up(&l.queue)
                || !bulk_room(&l.queue, l.mtu, l.bitrate_bps)
            {
                Priority::Sos
            } else {
                Priority::Civilian
            };
            if !l.may_transmit {
                continue;
            }
            // Between two serving gateways a backbone link carries what the policy sends
            // to exits; between other nodes only bundles for the peer itself, which has no
            // better link, and for the nodes it holds mail for. Never other local traffic.
            let internet = l.interface == InterfaceKind::Backbone;
            let direct_only =
                internet && !(self.serving && self.gateways.get(&key.0).is_some_and(|g| g.serving));
            let mut offer = None;
            if !direct_only {
                offer = self.engine.next_for_tier(key.0, key.1, tier, ts(now));
            }
            let kept = self.keeps.get(&key.0).map_or(&[][..], Vec::as_slice);
            // Such a node may have hundreds of contacts, and a store too long to go
            // through for each.
            if internet
                && offer.is_none()
                && kept.iter().chain([&key.0]).any(|n| waiting.contains(n))
            {
                offer = self
                    .engine
                    .next_for_peer_or_kept(key.0, key.1, tier, kept, ts(now));
            }
            let Some(offer) = offer else {
                continue;
            };
            if owes_hello {
                // An SOS does not wait for the other answers, but the peer needs our
                // key to take it.
                self.send_refresh_with(key, true, now, out);
                if let Some(c) = self.contacts.get_mut(&key) {
                    // The SOS may overtake that hello in the link's queue.
                    c.send_key = true;
                }
            }
            let first = offer.meta.id;
            let Some((wire, admit)) = self.outgoing(&offer, now) else {
                self.engine.tx_done(key.0, key.1, false, ts(now));
                self.engine.discard(&first);
                continue;
            };
            let sos = offer.meta.tier == Priority::Sos;
            let mut items = vec![(first, offer.delivery)];
            let mut admits = vec![admit];
            let mut wires = vec![wire];
            let mut also = self.also_for(key, &offer, &wires[0], now);
            if !sos && also.is_empty() {
                self.fill_batch(
                    key,
                    offer.meta.tier,
                    &mut items,
                    &mut wires,
                    &mut admits,
                    now,
                );
            }
            let payload = wires.iter().map(|w| w.payload.len()).sum();
            let (batch, body) = if wires.len() > 1 {
                self.batch_num = self.batch_num.wrapping_add(1);
                let bundles = wires.into_iter().map(Ok).collect();
                let num = self.batch_num;
                (Some(num), Body::Batch { num, bundles })
            } else {
                match wires.pop() {
                    Some(w) => (None, Body::Bundle(Box::new(w))),
                    None => continue,
                }
            };
            let mut went = false;
            if let (Body::Bundle(b), false) = (&body, also.is_empty()) {
                let shared = Body::Shared {
                    also: also
                        .iter()
                        .map(|a| (crate::wire::short_id(&a.key.0 .0), a.wire.copies))
                        .collect(),
                    bundle: b.clone(),
                };
                went = self.send_all(&link, key.0 .0, shared, admits.clone(), out);
                if !went {
                    for a in also.drain(..) {
                        self.engine.tx_done(a.key.0, a.key.1, false, ts(now));
                    }
                }
            }
            if went || self.send_all(&link, key.0 .0, body.clone(), admits.clone(), out) {
                self.stats.bundles_sent += (items.len() + also.len()) as u64;
                self.stats.shared_sent += u64::from(!also.is_empty());
                self.stats.batches_sent += u64::from(batch.is_some());
                let deadline_ms = self.ack_deadline(&link, 1, now);
                let tx = tx_class_key(key.0 .0, &body).1.unwrap_or(0);
                for (a, turn) in also.into_iter().zip(1..) {
                    let turn_ms = self.turns_wait_ms(&link, turn);
                    if let Some(c) = self.contacts.get_mut(&a.key) {
                        c.flight = Some(Flight {
                            items: vec![(a.offer.meta.id, a.offer.delivery)],
                            batch: None,
                            key: tx,
                            turn,
                            sos,
                            deadline_ms: deadline_ms + turn_ms,
                            sends: 1,
                            repaired: false,
                            payload: a.wire.payload.len(),
                            body: Body::Bundle(Box::new(a.wire)),
                            air_ms: self.last_air_ms,
                            queued_ms: now,
                            sent: false,
                            frag: None,
                            admit: vec![a.admit],
                        });
                    }
                }
                if let Some(c) = self.contacts.get_mut(&key) {
                    c.flight = Some(Flight {
                        items,
                        batch,
                        key: tx,
                        turn: 0,
                        sos,
                        deadline_ms,
                        sends: 1,
                        repaired: false,
                        body,
                        payload,
                        air_ms: self.last_air_ms,
                        queued_ms: now,
                        sent: false,
                        frag: self.last_frag.take(),
                        admit: admits,
                    });
                }
            } else if self.too_large {
                // It can never go on this link: hold it back for the rest of the
                // contact, not offer it again every few seconds (issue 65).
                self.engine.tx_done(key.0, key.1, false, ts(now));
                self.engine
                    .defer(key.0, key.1, first, dtn_core::Failure::Refused, ts(now));
                self.stats.too_large_for_link += 1;
            } else {
                self.engine.tx_done(key.0, key.1, false, ts(now));
                if let Some(c) = self.contacts.get_mut(&key) {
                    c.paused_until = now + PAUSE_MS;
                }
            }
        }
    }

    /// How long the sender waits more for the ack of the station whose turn is `turn`.
    fn turns_wait_ms(&self, link: &LinkId, turn: u8) -> u64 {
        match turn {
            0 => 0,
            t => self.turn_ms(link, t) + TICK_MS,
        }
    }

    /// The other neighbours that can take the bundle of `offer`, which goes to `first` as
    /// `wire`, from the same frame (see "One frame for several neighbours"). It is then
    /// in flight to them too.
    fn also_for(
        &mut self,
        first: (NodeId, CarrierClass),
        offer: &dtn_core::Offer,
        wire: &WireBundle,
        now: u64,
    ) -> Vec<Also> {
        let most = usize::from(self.cfg.radio_receivers).saturating_sub(1);
        let Some(c) = self.contacts.get(&first).filter(|c| c.peer_batches) else {
            return Vec::new();
        };
        let Some(l) = self.links.get(&c.link).filter(|l| {
            crate::radiolog::is_radio(l.carrier)
                && l.bitrate_bps > 0
                && l.ident_every_ms.is_some()
                && !l.leaf
                && !l.respond_only
                && l.slots.is_none()
        }) else {
            return Vec::new();
        };
        let ready: Vec<_> = self
            .contacts
            .iter()
            .filter(|(k, o)| {
                **k != first
                    && o.link == c.link
                    && o.peer_batches
                    && o.hello_rcvd_ms.is_some()
                    && o.flight.is_none()
                    && o.failures == 0
                    && now >= o.paused_until
                    && now >= o.sos_only_until
                    && !o.owes_hello
                    && !o.send_key
                    && l.short_ok(&k.0 .0)
            })
            .map(|(k, _)| *k)
            .collect();
        let mut also = Vec::new();
        for key in ready {
            if also.len() >= most.min(crate::wire::ALSO_MAX) {
                break;
            }
            let Some(o) = self.engine.also_for(key.0, key.1, offer.meta.id, ts(now)) else {
                continue;
            };
            // All but the copy count is the same for everyone who reads the frame.
            let same = |w: &WireBundle| w.hops == wire.hops && w.backboned == wire.backboned;
            match self.outgoing(&o, now).filter(|(w, _)| same(w)) {
                Some((wire, admit)) => also.push(Also {
                    key,
                    offer: o,
                    wire,
                    admit,
                }),
                None => self.engine.tx_done(key.0, key.1, false, ts(now)),
            }
        }
        also
    }

    /// The bundle of `offer` as it goes on the wire, and the record the host checks
    /// against the link's envelope and the policy; `None` if its payload is not held.
    fn outgoing(&self, offer: &dtn_core::Offer, now: u64) -> Option<(WireBundle, MessageRecord)> {
        let id = offer.meta.id;
        let Some(h) = self.held.get(&id) else {
            tracing::warn!(id = %short(&id), "held bundle has no payload; dropping it");
            return None;
        };
        let mut w = h.wire.clone();
        pass_on(&mut w, &offer.meta);
        // The record's id is blank so the host leaves lifecycle to the router.
        let mut admit = record(&h.payload, id.src, Flow::Outbound, now);
        admit.id = MessageId([0; 16]);
        Some((w, admit))
    }

    /// Bytes of bundles that may go to a neighbour on `link` before listening for the
    /// ack: [`BATCH_AIR_MS`] of airtime, or less where the duty-cycle budget left for
    /// ordinary traffic is smaller. 0 on links that take no batches.
    fn batch_room(&self, link: &LinkId) -> usize {
        let Some(l) = self.links.get(link).filter(|l| {
            crate::radiolog::is_radio(l.carrier)
                && l.bitrate_bps > 0
                && !l.leaf
                && l.slots.is_none()
        }) else {
            return 0;
        };
        let piece = l
            .mtu
            .saturating_sub(crate::wire::HEADER_SHORT + crate::wire::FRAG_HEADER_V3);
        let on_air = l.mtu + LINK_OVERHEAD_BYTES as usize;
        let raw = (BATCH_AIR_MS - KEYUP_MS) * u64::from(l.bitrate_bps) / 8_000;
        let mut room = usize::try_from(raw).unwrap_or(usize::MAX / 1024) / on_air.max(1) * piece
            + usize::try_from(raw).unwrap_or(usize::MAX / 1024) % on_air.max(1) * piece
                / on_air.max(1);
        while room > 0 && !bulk_room(&l.queue, room, l.bitrate_bps) {
            room = room.saturating_sub(piece.max(1));
        }
        room.saturating_sub(BATCH_OVERHEAD)
    }

    /// Add more bundles of the same tier for the same neighbour to a flight that holds
    /// one, while they fit (see "Batches on radio channels").
    fn fill_batch(
        &mut self,
        key: (NodeId, CarrierClass),
        tier: Priority,
        items: &mut Vec<(BundleId, bool)>,
        wires: &mut Vec<WireBundle>,
        admits: &mut Vec<MessageRecord>,
        now: u64,
    ) {
        let Some(c) = self.contacts.get(&key).filter(|c| c.peer_batches) else {
            return;
        };
        let most = c.batch.min(usize::from(self.cfg.radio_batch));
        if most < 2 {
            return;
        }
        let elide = !c.send_key;
        let me = self.me.0;
        let size = |w: &WireBundle| {
            w.encode_v3_to(!(elide && w.src() == me), elide.then_some(key.0 .0))
                .len()
                + 2
        };
        let room = self.batch_room(&c.link.clone());
        let mut used: usize = wires.iter().map(size).sum();
        while wires.len() < most && used + BATCH_ITEM_OVERHEAD < room {
            let max = u32::try_from(room - used - BATCH_ITEM_OVERHEAD).unwrap_or(u32::MAX);
            let Some(offer) = self.engine.next_alongside(key.0, key.1, tier, max, ts(now)) else {
                return;
            };
            let id = offer.meta.id;
            let next = self.outgoing(&offer, now);
            let Some((w, admit)) = next.filter(|(w, _)| used + size(w) <= room) else {
                // Its turn comes in a later flight.
                self.engine.tx_done_for(key.0, key.1, id, false, ts(now));
                return;
            };
            used += size(&w);
            items.push((id, offer.delivery));
            wires.push(w);
            admits.push(admit);
        }
    }

    /// A radio unit went on air: count it and log it, with the frequency it went out on
    /// (the link's, unless the driver said otherwise).
    fn on_air(&mut self, key: u64, frequency_hz: Option<u64>, now: u64) {
        let Some(p) = self.pending_tx.remove(&key) else {
            return;
        };
        self.stats.frames_out += p.frames as u64;
        self.stats.bytes_out += p.bytes as u64;
        self.link_stats
            .entry(p.link.clone())
            .or_default()
            .sent(now, p.kind, p.frames, p.bytes, p.air_ms);
        if self.not_sending.remove(&p.link) {
            self.notices.push(Notice {
                link: Some(p.link.clone()),
                condition: "not-sending",
                detail: "frames go on the air again".into(),
                cleared: true,
            });
        }
        let hz = frequency_hz.or_else(|| self.links.get(&p.link).and_then(|l| l.frequency_hz));
        self.radio
            .sent(now, &p.link, p.carrier, p.peer, p.kind, p.bytes, hz);
        self.tx_log.append(&crate::radiolog::TxRecord {
            at_ms: now,
            link: &p.link,
            carrier: p.carrier,
            frequency_hz: hz,
            peer: p.peer,
            kind: p.kind,
            frames: p.frames,
            bytes: p.bytes,
            air_ms: p.air_ms,
        });
    }

    /// The driver dropped a unit it was handed: nothing went on air. Flights on the
    /// link pause as after a host refusal, so a link that cannot transmit (rig off
    /// frequency) is not hammered with resends.
    fn not_sent(&mut self, link: &LinkId, key: u64, reason: &str, now: u64) {
        let frames = self.pending_tx.remove(&key).map_or(1, |p| p.frames);
        self.stats.frames_not_sent += frames as u64;
        let ls = self.link_stats.entry(link.clone()).or_default();
        ls.not_sent += frames as u64;
        ls.last_not_sent = Some(reason.to_string());
        // The operator's own flush is no fault of the radio.
        if !reason.contains("operator") && self.not_sending.insert(link.clone()) {
            self.notices.push(Notice {
                link: Some(link.clone()),
                condition: "not-sending",
                detail: format!("the radio driver drops frames: {reason}"),
                cleared: false,
            });
        }
        if self.stats.last_not_sent.as_deref() != Some(reason) {
            tracing::info!(%link, reason, "radio driver did not send");
            self.stats.last_not_sent = Some(reason.to_string());
        }
        let flights: Vec<_> = self
            .contacts
            .iter()
            .filter(|(_, c)| &c.link == link && c.flight.as_ref().is_some_and(|f| f.key == key))
            .map(|(k, _)| *k)
            .collect();
        for k in flights {
            if let Some(c) = self.contacts.get_mut(&k) {
                c.flight = None;
                c.paused_until = now + 10 * PAUSE_MS;
            }
            self.engine.tx_done(k.0, k.1, false, ts(now));
        }
    }

    /// The operator asked for something on a link (issue 72).
    fn operator(
        &mut self,
        link: &LinkId,
        command: OperatorCommand,
        now: u64,
        out: &mut Vec<Action>,
    ) {
        match command {
            OperatorCommand::SendIdent => {
                tracing::info!(%link, "ident sent on the operator's request");
                self.ident(link, now, out);
            }
            OperatorCommand::CallingChannel => {
                let e = self
                    .links
                    .get_mut(link)
                    .and_then(|l| l.slots.as_mut())
                    .map(|sl| sl.abort(now))
                    .unwrap_or_default();
                if !e.is_empty() {
                    tracing::info!(%link, "back to the calling channel on the operator's request");
                }
                self.slot_effects(link, e, out);
            }
        }
    }

    fn refused(&mut self, link: &LinkId, now: u64) {
        self.stats.refused_by_host += 1;
        let keys: Vec<_> = self
            .contacts
            .iter()
            .filter(|(_, c)| &c.link == link && c.flight.is_some())
            .map(|(k, _)| *k)
            .collect();
        for key in keys {
            if let Some(c) = self.contacts.get_mut(&key) {
                c.flight = None;
                c.paused_until = now + 10 * PAUSE_MS;
                // If the host refused one message of a batch, the others go without it.
                c.batch = 1;
            }
            self.engine.tx_done(key.0, key.1, false, ts(now));
        }
    }

    fn channel_name(&self, c: u32) -> String {
        self.channels
            .iter()
            .find(|(_, id)| *id == c)
            .map_or_else(|| format!("#{c:08x}"), |(n, _)| n.clone())
    }
}

impl Forwarder for Router {
    fn kind(&self) -> &'static str {
        "dtn"
    }

    fn handle(&mut self, ctx: &ForwarderCtx<'_>, input: ForwarderInput<'_>) -> Vec<Action> {
        let now = ctx.now_ms;
        self.now_ms = now;
        let mut out = Vec::new();
        let down = match &input {
            ForwarderInput::LinkDown { link, reason } => Some((*link, *reason)),
            _ => None,
        };
        // Takes down the links that are gone, usually before the input below does.
        self.sync(ctx, down, now, &mut out);
        match input {
            ForwarderInput::Submitted(rec) => out.extend(self.submit(ctx, rec, now)),
            ForwarderInput::SendOn { message, node } => {
                out.extend(self.send_on(ctx, message, node, now));
            }
            ForwarderInput::Frame { link, data, meta } => {
                self.frame(link, data, meta, now, &mut out);
            }
            ForwarderInput::LinkUp(link) => self.ident(link, now, &mut out),
            ForwarderInput::LinkDown { link, reason } => {
                self.link_down(link, reason, now, &mut out);
            }
            ForwarderInput::Tick => self.tick(now, &mut out),
            ForwarderInput::Refused { link, .. } => self.refused(link, now),
            ForwarderInput::Sent {
                link,
                key,
                frequency_hz,
            } => {
                self.on_air(key, frequency_hz, now);
                self.on_sent(link, key, now);
            }
            ForwarderInput::NotSent { link, key, reason } => {
                self.not_sent(link, key, reason, now);
            }
            ForwarderInput::Tuned { link, slot, error } => {
                if let (Some(_), true) = (error, slot > 0) {
                    // The radio stayed where it was: give the slot up (issue 70).
                    self.stats.retune_failures += 1;
                    let e = self
                        .links
                        .get_mut(link)
                        .and_then(|l| l.slots.as_mut())
                        .map(|sl| sl.abort(now))
                        .unwrap_or_default();
                    self.slot_effects(link, e, &mut out);
                }
            }
            ForwarderInput::Operator { link, command } => {
                self.operator(link, command, now, &mut out)
            }
            ForwarderInput::ProfileChanged => {}
        }
        self.pass_on_receipts(&mut out);
        self.pump(now, &mut out);
        out.extend(self.notices.drain(..).map(Action::Notify));
        for a in &out {
            if let Action::Withdraw { key, .. } = a {
                self.pending_tx.remove(key);
            }
        }
        out
    }

    fn cancel(
        &mut self,
        ctx: &ForwarderCtx<'_>,
        rec: &MessageRecord,
    ) -> Result<Vec<Action>, String> {
        let now = ctx.now_ms;
        if rec.message.class == HostClass::Sos {
            return Err("an SOS cannot be withdrawn; it is closed by an acknowledgement".into());
        }
        let &(id, _) = self.by_mid.get(&rec.id).ok_or(
            "the router no longer knows this message (it expired, or was sent before a restart)",
        )?;
        let held = self.engine.store().get(&id).copied();
        let expires_ms = held.map_or(now + UNKNOWN_TOMBSTONE_MS, |m| m.expires().0);
        if !self.engine.cancel(&id, ts(now)) {
            return Err("the router refused to cancel this message".into());
        }
        let sig = self.key.sign(&WireTombstone::signed_bytes(
            &self.public,
            id.seq,
            expires_ms,
        ));
        self.tomb_sigs.insert(
            id,
            WireTombstone {
                public: self.public,
                seq: id.seq,
                expires_ms,
                sig,
            },
        );
        self.unhold(&id);
        self.settled.insert(id);
        self.stats.cancels_sent += 1;
        tracing::info!(id = %short(&id), "bundle cancelled; tombstone spreading");
        let mut out = vec![Action::SetState {
            id: rec.id,
            state: Lifecycle::Cancelled,
        }];
        let open: Vec<_> = self
            .contacts
            .iter()
            .filter(|(_, c)| c.hello_rcvd_ms.is_some())
            .map(|(k, _)| *k)
            .collect();
        for key in open {
            self.send_refresh(key, now, &mut out);
        }
        Ok(out)
    }

    fn check_destination(
        &self,
        _ctx: &ForwarderCtx<'_>,
        d: &am_host::message::Destination,
    ) -> Result<(), String> {
        self.destination(d).map(|_| ())
    }

    fn radio_log(&self, ctx: &ForwarderCtx<'_>, limit: usize) -> Value {
        let caps = self.cfg.radio_caps.routing_matrix();
        let (mode, _) = self.engine.mode(ts(ctx.now_ms));
        let mut v = self.radio.view(ctx.now_ms, limit, |id| {
            self.names.get(id).map(|k| k.name.clone())
        });
        v["radio_links"] = self
            .links
            .iter()
            .filter(|(_, l)| crate::radiolog::is_radio(l.carrier))
            .map(|(id, l)| {
                json!({
                    "id": id,
                    "carrier": carrier_name(l.carrier),
                    "transmit": l.may_transmit,
                    "bitrate_bps": (l.bitrate_bps > 0).then_some(l.bitrate_bps),
                    "frequency_hz": l.frequency_hz,
                    "interface": l.interface,
                    // Working slots: how many, where the link is (0: calling channel),
                    // and the neighbour it is on a slot with.
                    "slots": l.slots.as_ref().map(crate::slots::Slots::count),
                    "slot": l.slots.as_ref().map(crate::slots::Slots::here),
                    "slot_peer": l.slots.as_ref().and_then(crate::slots::Slots::pair).map(hex),
                    // Unattended operation: answers only (issue 73).
                    "respond_only": l.respond_only,
                    // Neighbours that use other slot frequencies: no moves with them.
                    "slot_table_mismatch": l.slot_mismatch.keys().map(|n| hex(*n)).collect::<Vec<_>>(),
                    // Largest message offered here now (SOS excepted); null: no cap.
                    "size_cap_bytes": caps
                        .rule(mode, l.carrier, Priority::Civilian)
                        .size_cap(l.bitrate_bps, &l.air_cost()),
                })
            })
            .collect::<Vec<_>>()
            .into();
        v
    }

    fn status(&self, ctx: &ForwarderCtx<'_>) -> Value {
        let now = ctx.now_ms;
        let secs = |ms: u64| now.saturating_sub(ms) / 1000;
        let store = self.engine.store();
        let mut bundles: Vec<_> = store.iter().collect();
        bundles.sort_by_key(|m| (m.tier, std::cmp::Reverse(m.created)));
        let bundles: Vec<Value> = bundles
            .iter()
            .take(200)
            .map(|m| {
                let h = self.held.get(&m.id);
                let to = match (m.dst.node(), m.dst.channel()) {
                    (Some(n), _) => format!("node {}", hex(n)),
                    (None, Some(c)) => h.map_or_else(
                        || format!("channel {}", self.channel_name(c)),
                        |h| match &h.payload.message.destination {
                            Destination::Channel { name } if !name.is_empty() => format!("channel {name}"),
                            Destination::Role { role, .. } => format!("role {role}"),
                            Destination::Neighbourhood { hops } => format!("neighbourhood, {hops} hops"),
                            _ => format!("channel {}", self.channel_name(c)),
                        },
                    ),
                    _ => String::new(),
                };
                json!({
                    "id": short(&m.id),
                    "own": m.id.src == self.me,
                    "class": class_from_code(h.map_or(u8::MAX, |h| h.wire.class)).map_or("?", HostClass::name),
                    "to": to,
                    "tier": tier_name(m.tier),
                    "label": m.label,
                    "copies": if m.copies == UNLIMITED_COPIES { Value::from("unlimited") } else { Value::from(m.copies) },
                    "hops": m.hops,
                    "hop_limit": m.hop_limit,
                    "size": m.size,
                    "age_s": secs(m.created.0),
                    "held_s": h.map_or(0, |h| secs(h.since_ms)),
                    "expires_in_s": m.expires().0.saturating_sub(now) / 1000,
                })
            })
            .collect();
        let contacts: Vec<Value> = self
            .contacts
            .iter()
            .map(|((peer, carrier), c)| {
                json!({
                    "peer": hex(*peer),
                    "name": self.names.get(peer).map(|k| k.name.as_str()),
                    "carrier": carrier_name(*carrier),
                    "link": c.link,
                    "state": if c.hello_rcvd_ms.is_some() { "open" } else { "opening" },
                    "since_s": secs(c.opened_ms),
                    "last_heard_s": secs(c.last_heard_ms),
                    "bundles_sent": c.sent,
                    "bundles_received": c.received,
                    "in_flight": c.flight.as_ref().and_then(|f| f.items.first()).map(|(id, _)| short(id)),
                    "in_flight_bundles": c.flight.as_ref().map_or(0, |f| f.items.len()),
                    "reads_batches": c.peer_batches,
                    "flight_sends": c.flight.as_ref().map(|f| f.sends),
                    "retries": c.retries,
                    "failures_in_a_row": c.failures,
                    "one_way": c.failures >= ONE_WAY_AFTER,
                    "held_back": self.engine.deferred(*peer, *carrier).iter().map(|d| json!({
                        "id": short(&d.id),
                        "failures": d.failures,
                        "refused": d.refused,
                        "for_s": d.until.0.saturating_sub(now) / 1000,
                    })).collect::<Vec<_>>(),
                    "peer_is_leaf": c.peer_leaf,
                    "peer_channels": c.peer_channels,
                })
            })
            .collect();
        let links: Vec<Value> = self
            .links
            .iter()
            .map(|(id, l)| {
                json!({
                    "id": id,
                    "carrier": carrier_name(l.carrier),
                    "interface": l.interface,
                    "mtu": l.mtu,
                    "transmit": l.may_transmit,
                    "carries_names": l.names && !l.leaf,
                    "peers": l.peers.keys().map(|p| hex(*p)).collect::<Vec<_>>(),
                    // Peers heard here that say they do not hear us here.
                    "not_heard_by": l.both_ways.iter().filter(|(_, b)| b.deaf_since.is_some()).map(|(p, _)| hex(*p)).collect::<Vec<_>>(),
                    // The host's transmit queue and duty-cycle meter (issues 62, 63).
                    "queue": ctx.links.iter().find(|v| &v.id == id).map(|v| v.queue),
                    "why_not_transmitting": ctx.links.iter().find(|v| &v.id == id).filter(|v| !v.envelope.may_transmit).map(|v| v.envelope.reasons.join("; ")),
                    "bitrate_bps": (l.bitrate_bps > 0).then_some(l.bitrate_bps),
                    "frequency_hz": l.frequency_hz,
                    // What the link carried (issue 72).
                    "stats": self.link_stats.get(id).map(|s| s.view(now)),
                    "slot": l.slots.as_ref().map(|sl| json!({
                        "here": sl.here(),
                        "count": sl.count(),
                        "partner": sl.pair().map(hex),
                        "held": sl.held_count(),
                    })),
                    "sending_problem": self.not_sending.contains(id),
                    // This node used its hourly share of the channel (issue 77).
                    "over_airtime_share": self.over_share.contains(id),
                })
            })
            .collect();
        let tombstones: Vec<Value> = self
            .engine
            .tombstones()
            .iter()
            .map(|t| {
                json!({
                    "id": short(&t.id),
                    "own": t.id.src == self.me,
                    "expires_in_s": t.expires.0.saturating_sub(now) / 1000,
                })
            })
            .collect();
        let lifetimes: Vec<Value> = HostClass::ALL
            .iter()
            .map(|c| {
                json!({
                    "class": c.name(),
                    "unicast_s": self.cfg.lifetime_cap_s(*c, false),
                    "fanout_s": self.cfg.lifetime_cap_s(*c, true),
                })
            })
            .collect();
        let tiers = [Priority::Sos, Priority::Responder, Priority::Civilian];
        let by_tier: serde_json::Map<String, Value> = tiers
            .iter()
            .map(|t| (tier_name(*t).to_string(), Value::from(store.count_tier(*t))))
            .collect();
        let mut gateways: Vec<(&NodeId, &HeardGateway)> = self.gateways.iter().collect();
        gateways.sort_by_key(|(_, g)| std::cmp::Reverse(g.last_heard_ms));
        let gateways: Vec<Value> = gateways
            .into_iter()
            .map(|(peer, g)| {
                json!({
                    "peer": hex(*peer),
                    "name": self.names.get(peer).map(|k| k.name.as_str()),
                    "carrier": carrier_name(g.carrier),
                    "in_contact": self.contacts.keys().any(|(p, _)| p == peer),
                    "serving": g.serving,
                    "first_heard_s": secs(g.first_heard_ms),
                    "last_heard_s": secs(g.last_heard_ms),
                    "verified": false,
                })
            })
            .collect();
        let backbone = {
            let g = ctx.gateway.lock().map(|g| g.clone()).unwrap_or_default();
            json!({
                "region": self.region.map(|r| format!("{r:x}")),
                "designated": self.gateway_role,
                "choice": self.cfg.gateway,
                "position": self.cfg.position,
                "egress": g.egress,
                "serving": self.serving,
                "driver": g.driver,
                "detail": g.detail,
                "reach": g.reach,
                "port": g.port,
                "endpoints": g.endpoints,
                "ticket": (!g.ticket.is_empty()).then_some(&g.ticket),
                "invitation": (!g.invitation.is_empty()).then_some(&g.invitation),
                "predictability": self.engine.policy().predictability(),
                "catalog": g.catalog,
                "exits": self.exits.iter().map(|e| json!({
                    "region": format!("{:x}", e.region),
                    "sealed": e.sealed.iter().flatten().map(|n| hex(*n)).collect::<Vec<_>>(),
                    "open": e.open.iter().flatten().map(|n| hex(*n)).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
                "known_regions": self.regions.len(),
                "map": self.map_json(now),
            })
        };
        let police = self.engine.police_stats();
        let (mode, _) = self.engine.mode(ts(now));
        json!({
            "node_id": hex(self.me),
            "name": self.name.as_ref().map(|n| n.name.as_str()),
            "names": self.names.iter().map(|(id, k)| (hex(*id), Value::from(k.name.as_str()))).collect::<serde_json::Map<_, _>>(),
            "public_key": util::hex(&self.public),
            "policy": self.engine.policy().name(),
            "mode": if mode == MeshMode::Emergency { "emergency" } else { "normal" },
            "leaf": self.cfg.leaf,
            "uptime_s": secs(self.started_ms),
            "persist": self.cfg.persist && self.dir.is_some(),
            "next_seq": self.engine.next_seq(),
            "fanout_copies": self.cfg.fanout_copies,
            "hello_refresh_s": self.cfg.hello_refresh_s,
            "counters": self.stats,
            "store": { "held": store.len(), "limit": store.limit(), "by_tier": by_tier, "bundles": bundles },
            "receipts": self.receipts.len(),
            "contacts": contacts,
            "gateway": self.gateway_role,
            "gateways": gateways,
            "beacons_carried": self.beacons.len(),
            "backbone": backbone,
            "links": links,
            "channels": self.channels.iter().map(|(n, id)| json!({ "name": n, "id": format!("{id:08x}") })).collect::<Vec<_>>(),
            "tombstones": tombstones,
            "tombstones_refused": self.engine.tombstones_refused(),
            "policing": {
                "demoted_unsigned": police.demoted_unsigned,
                "demoted_uncredentialed": police.demoted_uncredentialed,
                "demoted_rate": police.demoted_rate,
                "quota_evictions": police.quota_evictions,
            },
            "lifetimes": lifetimes,
        })
    }
}

/// A link's bit rate for the size caps (0: unknown).
fn bitrate(caps: &am_host::caps::LinkCapabilities) -> u32 {
    caps.bitrate_bps
        .map_or(0, |b| u32::try_from(b).unwrap_or(u32::MAX))
}

/// A frame's kind, for the radio log.
/// Where a frame goes in the link's transmit queue, and the key under which a newer
/// frame replaces it there (issue 63): acks and SOS bundles first, then small control
/// frames, then responder bundles, then the rest. A resend of a bundle replaces a copy
/// still queued; a newer hello or ident replaces an older one.
/// Typical size of the seal on a signed frame: the counter varint and the signature.
const SIGNED_SEAL_BYTES: usize = 3 + am_crypto::SIGNATURE_LEN;

/// Frames that drive the contact protocol, sealed by their sender on every link but
/// leaf links (issue 67).
const fn sealed_kind(b: &Body) -> bool {
    matches!(b, Body::Hello(_) | Body::Ack { .. } | Body::Qsy { .. })
}

fn tx_class_key(to: [u8; 16], body: &Body) -> (TxClass, Option<u64>) {
    match body {
        Body::Ack { .. } => (TxClass::Urgent, None),
        Body::Bundle(b) | Body::Shared { bundle: b, .. } => {
            let class = match b.tier {
                t if t == Priority::Sos as u8 => TxClass::Urgent,
                t if t == Priority::Responder as u8 => TxClass::Priority,
                _ => TxClass::Bulk,
            };
            (class, Some(bundle_tx_key(to, b)))
        }
        Body::Batch { num, bundles } => {
            // Never an SOS: those go on their own.
            let responder = bundles
                .iter()
                .flatten()
                .all(|b| b.tier == Priority::Responder as u8);
            let class = if responder {
                TxClass::Priority
            } else {
                TxClass::Bulk
            };
            (class, Some(tx_key(b"batch", &to, &num.to_be_bytes())))
        }
        Body::Hello(h) => (
            TxClass::Control,
            Some(tx_key(b"hello", &to, &[u8::from(h.public.is_some())])),
        ),
        Body::Receipts(_) => (TxClass::Control, None),
        Body::Ident { .. } => (TxClass::Control, Some(tx_key(b"ident", &to, &[]))),
        Body::Name(_) | Body::Qsy { .. } | Body::NeedKey { .. } | Body::Frag { .. } => {
            (TxClass::Control, None)
        }
        Body::Beacon(_) | Body::Gateway(_) | Body::Ways(_) => (TxClass::Bulk, None),
    }
}

/// Longest a bundle may wait in the link's queue before its flight can time out
/// anyway (a link that never reports it sent), ms.
const UNSENT_MAX_MS: u64 = 10 * 60 * 1000;

/// Queued airtime past which a link takes only SOS bundles, ms.
const BACKED_UP_AIR_MS: u64 = 10_000;
/// Queued units past which a link without a known bit rate takes only SOS bundles.
const BACKED_UP_UNITS: usize = 256;

/// Whether a link's transmit queue is too long to offer it more ordinary bundles.
/// Whether a duty-cycle-limited link has budget left for another ordinary frame of up
/// to `mtu` bytes (issue 62). Bulk may use 80 % of the budget, leaving the rest for
/// acks and SOS traffic.
fn bulk_room(q: &am_host::txq::QueueView, mtu: usize, bitrate_bps: u32) -> bool {
    if q.air_budget_ms == 0 {
        return true;
    }
    let frame =
        am_host::txq::metered_air_ms(Some(u64::from(bitrate_bps)).filter(|b| *b > 0), mtu, 1);
    q.air_used_ms + q.air_ms + frame <= q.air_budget_ms * 8 / 10
}

/// Also when frames are waiting for duty-cycle budget (issue 62).
const fn backed_up(q: &am_host::txq::QueueView) -> bool {
    q.air_ms > BACKED_UP_AIR_MS || q.units > BACKED_UP_UNITS || q.budget_frees_ms.is_some()
}

/// The transmit-queue key of bundle `b` sent to `to`.
fn bundle_tx_key(to: [u8; 16], b: &WireBundle) -> u64 {
    tx_key(
        b"bundle",
        &to,
        &[&b.public[..], &b.seq.to_be_bytes()].concat(),
    )
}

/// FNV-1a over a tag, a station and some bytes.
fn tx_key(tag: &[u8], to: &[u8; 16], extra: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in tag.iter().chain(to).chain(extra) {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// A neighbour that had stopped acknowledging did so again (issue 72).
fn no_acks_cleared(link: &LinkId, peer: NodeId) -> Notice {
    Notice {
        link: Some(link.clone()),
        condition: "no-acks",
        detail: format!("{} acknowledges again", hex(peer)),
        cleared: true,
    }
}

impl LinkInfo {
    /// What a bundle costs on this link beyond its body's bits, for the size caps
    /// (issue 77): on radio links with a known bit rate, the bundle's fields, each
    /// frame's headers and framing, and its key-up.
    fn air_cost(&self) -> AirCost {
        if !crate::radiolog::is_radio(self.carrier) || self.bitrate_bps == 0 {
            return AirCost::NONE;
        }
        let small = |n: u64| u16::try_from(n).unwrap_or(u16::MAX);
        AirCost {
            per_bundle_bytes: small(BUNDLE_OVERHEAD_BYTES as u64),
            mtu: small(self.mtu as u64),
            per_frame_bytes: small(
                (crate::wire::HEADER + crate::wire::FRAG_HEADER) as u64 + LINK_OVERHEAD_BYTES,
            ),
            per_frame_ms: small(KEYUP_MS),
        }
    }
}

const fn body_kind(b: &Body) -> &'static str {
    match b {
        Body::Ident { .. } => "ident",
        Body::Hello(_) => "hello",
        Body::Bundle(_) | Body::Shared { .. } => "bundle",
        Body::Batch { .. } => "batch",
        Body::Ack { .. } => "ack",
        Body::Frag { .. } => "fragment",
        Body::Name(_) => "name",
        Body::Beacon(_) => "beacon",
        Body::Gateway(_) => "gateway",
        Body::Ways(_) => "ways",
        Body::Qsy { .. } => "qsy",
        Body::Receipts(_) => "receipts",
        Body::NeedKey { .. } => "bundle",
    }
}

/// Minutes since the epoch, as beacons count time.
/// A gateway record on the map.
struct MapEntry {
    record: am_catalog::Record,
    /// Wire form, as received or as the driver gave it.
    bytes: Vec<u8>,
    /// Organisation of its checked credential (on a gateway; `None` elsewhere).
    org: Option<[u8; 4]>,
}

/// Whether a gateway record may go on the map: current, not issued in the future, a
/// home area cell, and served regions next to the home region (the catalog's rules).
fn map_record_ok(r: &am_catalog::Record, min: u32) -> bool {
    use am_geo::Cell;
    if r.expires <= min || r.issued > min.saturating_add(GATEWAY_MAP_SKEW_MIN) {
        return false;
    }
    if r.home.resolution() != Cell::AREA_RES {
        return false;
    }
    let Some(home) = r.home.parent(Cell::REGION_RES) else {
        return false;
    };
    r.regions
        .iter()
        .all(|c| c.resolution() == Cell::REGION_RES && home.distance(*c).is_some_and(|d| d <= 1))
}

/// Degrees to four places (about 10 m), to keep the status JSON short.
fn round4(x: f64) -> f64 {
    (x * 10_000.0).round() / 10_000.0
}

fn minute(now_ms: u64) -> u32 {
    u32::try_from(now_ms / 60_000).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_that_failed_is_not_taken_again_on_one_stray_hello() {
        let window = 70_000;
        let mut b = BothWays::default();
        assert!(!b.trusted(0, window), "nothing said yet");
        b.said(true, 0, window);
        assert!(b.trusted(0, window), "the first time, at once");
        assert!(!b.works(70_001, window), "its word expires");
        b.failed = Some(80_000);
        b.said(true, 100_000, window);
        assert!(b.works(100_000, window) && !b.trusted(100_000, window));
        // The next stray one comes too late to count with it.
        b.said(true, 200_000, window);
        assert!(!b.trusted(200_000, window));
        // Until 70 s after it, the peer says so on the strength of that one frame.
        b.said(true, 270_000, window);
        assert!(!b.trusted(270_000, window));
        b.said(true, 300_000, window);
        assert!(b.trusted(300_000, window), "it heard another");
        b.said(false, 301_000, window);
        assert!(!b.works(301_000, window) && b.deaf_since == Some(301_000));
    }

    #[test]
    fn mail_held_for_a_person_survives_a_restart_until_it_expires() {
        let dir = std::env::temp_dir().join(format!(
            "am-person-mail-{}",
            util::hex(&util::random_bytes::<8>())
        ));
        let author = NodeKey::from_seed(&[1; 32]);
        let me = NodeKey::from_seed(&[2; 32]);
        // Bundles carry whole seconds.
        let now = util::now_ms() / 1000 * 1000;
        let p = Payload {
            mid: MessageId([7; 16]),
            sender_name: None,
            message: am_host::Submission {
                class: HostClass::Chat,
                priority: Some(Priority::Civilian),
                destination: Destination::Person {
                    address: String::new(),
                    node: util::hex(&me.node_id()),
                    tag: "0123456789abcdef".into(),
                },
                lifetime_s: Some(3600),
                protection: HostProtection::Signed,
                content_type: "text/plain; charset=utf-8".into(),
                body: "hello".into(),
                region: None,
            },
            label: am_host::message::OriginLabel::Unlabelled,
            created_ms: now,
            receipt: None,
            sent_on: Vec::new(),
            writer: None,
            newer: crate::payload::Newer::default(),
        };
        let mut w = WireBundle {
            public: author.public(),
            seq: 1,
            dst: WireDst::Node(me.node_id()),
            class: class_code(HostClass::Chat),
            orig_tier: Priority::Civilian as u8,
            protection: 0,
            created_ms: now,
            lifetime_ms: 3_600_000,
            hop_limit: 8,
            payload: Vec::new(),
            region: None,
            from_region: None,
            sig: [0; 64],
            tier: Priority::Civilian as u8,
            copies: 1,
            hops: 0,
            backboned: false,
            form: Form::V3,
        };
        w.payload = crate::payload::encode(&p, &w);
        w.sign(&author);
        let router = || {
            Router::new(
                NodeKey::from_seed(&[2; 32]),
                RouterConfig::default(),
                Some(dir.clone()),
            )
            .unwrap()
        };
        router().keep_person_mail(&w, &p);
        let mut r = router();
        let (until, bytes) = r.person_mail.get(&p.mid).cloned().unwrap();
        assert_eq!(until, now + 3_600_000);
        let (back, _) = Router::read_person_mail(&bytes).unwrap();
        assert_eq!(back.public, author.public());
        // A changed byte is not the author's word.
        let mut bad = bytes.clone();
        let i = bad.windows(5).position(|x| x == b"hello").unwrap();
        bad[i] = b'j';
        assert!(Router::read_person_mail(&bad).is_none());
        r.tick(until + 1, &mut Vec::new());
        assert!(r.person_mail.is_empty());
        assert!(router().person_mail.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A relay carries a message whose class, tier, protection, content type, kind of
    /// destination and further fields it does not know, over a restart too, as it came.
    #[test]
    fn a_message_of_a_later_version_is_carried_unchanged() {
        let dir = std::env::temp_dir().join(format!(
            "am-later-{}",
            util::hex(&util::random_bytes::<8>())
        ));
        let author = NodeKey::from_seed(&[1; 32]);
        let me = NodeKey::from_seed(&[2; 32]);
        let now = util::now_ms() / 1000 * 1000;
        let of = |dst: [u8; 16], seq| {
            let mut e = minicbor::Encoder::new(Vec::new());
            e.map(5).unwrap();
            e.u8(0).unwrap().bytes(&[7; 16]).unwrap();
            e.u8(1).unwrap().str("hello").unwrap();
            e.u8(3).unwrap().u8(200).unwrap();
            e.u8(4).unwrap().array(2).unwrap().u8(77).unwrap();
            e.str("x").unwrap();
            e.u8(99).unwrap().bool(true).unwrap();
            let mut w = WireBundle {
                public: author.public(),
                seq,
                dst: WireDst::Node(dst),
                class: 200,
                orig_tier: 3,
                protection: 3,
                created_ms: now,
                lifetime_ms: 3_600_000,
                hop_limit: 8,
                payload: e.into_writer(),
                region: None,
                from_region: None,
                sig: [0; 64],
                tier: 3,
                copies: 4,
                hops: 0,
                backboned: false,
                form: Form::V3,
            };
            w.sign(&author);
            w
        };
        let router = || {
            let key = NodeKey::from_seed(&[2; 32]);
            Router::new(key, RouterConfig::default(), Some(dir.clone())).unwrap()
        };
        let take = |r: &mut Router, w: WireBundle| {
            let mut out = Vec::new();
            let link: LinkId = "t".into();
            let peer = NodeId(author.node_id());
            let s = r.take_bundle(peer, CarrierClass::Internet, &link, w, now, &mut out);
            (s, out.len())
        };
        let mut r = router();
        let sent = of([9; 16], 1);
        assert_eq!(take(&mut r, sent.clone()), (AckStatus::Accepted, 0));
        for r in [r, router()] {
            let w = &r.held.values().next().expect("held").wire;
            assert!(w.verify());
            assert_eq!((w.class, w.orig_tier, w.tier), (200, 3, 3));
            assert_eq!((w.protection, &w.payload), (3, &sent.payload));
        }
        // For a person on this node, who it is for only a later version can tell.
        let mut r = router();
        let (status, _) = take(&mut r, of(me.node_id(), 2));
        assert_eq!((status, r.stats.newer_refused), (AckStatus::Rejected, 1));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn channel_ids_are_stable_and_never_the_neighbourhood() {
        assert_eq!(channel_id("Village"), channel_id(" village "));
        assert_ne!(channel_id("village"), channel_id("town"));
        assert_ne!(channel_id(""), NEIGHBOURHOOD);
    }

    fn radio(carrier: HostCarrier, bps: Option<u64>) -> am_host::caps::LinkCapabilities {
        am_host::caps::LinkCapabilities {
            carrier,
            bitrate_bps: bps,
            ..am_host::caps::LinkCapabilities::ip_lan(InterfaceKind::Ethernet)
        }
    }

    #[test]
    fn idents_on_radio_channels_follow_the_airtime_budget() {
        // LAN links keep the fixed intervals.
        let lan = am_host::caps::LinkCapabilities::ip_lan(InterfaceKind::Ethernet);
        assert_eq!(ident_interval_ms(&lan, 1000, 80), None);
        // 868 MHz LoRa at 5,470 bit/s and a 1 % cap: 80 B = 117 ms, / (5 % of 1 %).
        let lora = radio(HostCarrier::LicenceFree, Some(5470));
        let ms = ident_interval_ms(&lora, 10, 80).unwrap();
        assert!((233_000..=235_000).contains(&ms), "{ms}");
        // 1200 bd packet with no cap: 1 % share of the channel, clamped to 15 min.
        let vhf = radio(HostCarrier::Amateur, Some(1200));
        assert_eq!(ident_interval_ms(&vhf, 1000, 80), Some(IDENT_MAX_MS));
        // Fast radios clamp to the floor; unknown bit rate keeps the fixed intervals.
        let fast = radio(HostCarrier::Amateur, Some(200_000));
        assert_eq!(ident_interval_ms(&fast, 1000, 80), Some(IDENT_MIN_MS));
        assert_eq!(
            ident_interval_ms(&radio(HostCarrier::Amateur, None), 1000, 80),
            None
        );
    }

    #[test]
    fn failed_flights_back_off_until_the_contact_looks_one_way() {
        assert_eq!(failure_pause_ms(0), PAUSE_MS);
        assert_eq!(failure_pause_ms(1), 2 * PAUSE_MS);
        assert_eq!(failure_pause_ms(3), 8 * PAUSE_MS);
        assert_eq!(failure_pause_ms(ONE_WAY_AFTER), MAX_PAUSE_MS);
        assert_eq!(failure_pause_ms(u32::MAX), MAX_PAUSE_MS);
        // 1200 bit/s: a 240-byte frame is about 2 s on air with key-up.
        assert_eq!(airtime_ms(240, 1200), 300 + 260 * 8_000 / 1200);
    }

    #[test]
    fn a_lost_ack_is_settled_by_two_summaries_with_different_salts() {
        let id = |seq| BundleId {
            src: NodeId([1; 16]),
            seq,
        };
        let mut last = (0, Vec::new());
        // Bundle 2 is a false match in one summary, bundle 1 is at the peer.
        assert!(listed_twice(&mut last, 5, vec![id(1), id(2)]).is_empty());
        assert!(listed_twice(&mut last, 5, vec![id(1), id(2)]).is_empty());
        assert_eq!(listed_twice(&mut last, 6, vec![id(1)]), [id(1)]);
        assert!(listed_twice(&mut last, 7, vec![id(2)]).is_empty());
        // The plain hash of older routers: at its word.
        assert_eq!(listed_twice(&mut last, 0, vec![id(3)]), [id(3)]);
    }

    #[test]
    fn class_codes_round_trip() {
        for c in HostClass::ALL {
            assert_eq!(class_from_code(class_code(c)), Some(c));
            assert_eq!(core_class(c).is_emergency(), c.is_emergency());
        }
    }
}
