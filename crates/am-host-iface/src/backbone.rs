//! The `backbone` driver: internet links between nodes, over QUIC through NAT
//! ([`am_backbone`]), and the gateway catalog that says who the gateways are.
//!
//! **Every node may use it.** A node joins by connecting to any other. Only those with a
//! radio and a position serve as gateways and are in the catalog; the
//! text below calls every node on the backbone a gateway.
//!
//! **Direct delivery.** The router names the nodes that messages here wait for
//! ([`am_host::gateway::Sought`]). For each one not connected, the driver asks the
//! connected nodes for its signed ticket (which also gives the key, if only the node id is
//! known), looks the key up on the DHT, and dials it. It also asks the other side,
//! through the nodes in between, to dial back; they pass on this node's ticket first, so
//! that works when only this side can be reached. Two nodes that both sit behind NAT
//! without IPv6 usually cannot connect.
//!
//! ```toml
//! [[drivers]]
//! name = "backbone"
//! kind = "backbone"
//! [drivers.config]
//! port = 7400                                  # UDP, on IPv6 and IPv4
//! relays = ["https://relay.example.org"]       # optional; none: no relays
//! port_mapping = true                          # UPnP, NAT-PMP, PCP
//! public_addresses = ["203.0.113.5:7400"]      # optional: see "Reachability"
//! [[drivers.config.peers]]                     # seeds: gateways to start from
//! key = "<64 hex digits: the peer gateway's node key>"
//! endpoints = ["[2001:db8::7]:7400", "203.0.113.5:7400", "relay:https://relay.example.org"]
//! [[drivers.config.peers]]                     # or: the other gateway's ticket
//! ticket = "aegisgw1:..."
//! [[drivers.config.peers]]                     # or: just its address (trust on first use)
//! address = "203.0.113.5:7400"
//! # Discovery beyond the peers above (see `crate::discovery`):
//! dht = true                                   # Mainline DHT: find gateways by key
//! # dht_announce = false                       # default: only if others can reach it
//! seed_domains = ["_gateways.aegismanet.org"]  # signed seed lists, when alone
//! ```
//!
//! **Adding a peer by hand.** Three forms, all always available: a ticket
//! ([`crate::gwticket`]), which carries the key and addresses, signed and dated; a key
//! with endpoints; or an address alone, for example read out over a radio. For an
//! address alone the driver asks the gateway there for its ticket on the backbone port
//! plus one (`ticket_port`), pins the key it names, and shows its fingerprint on the
//! Status page so the operators can compare it. A later answer from that address with
//! another key is refused.
//!
//! The driver authenticates as the node key, so a peer's key is also its identity on
//! the link. A gateway's own key, addresses and ready-made peer block are on its Status
//! page and from `am-node peer-info`. Each connected gateway that is a seed or in the catalog is one link.
//!
//! **Catalog.** The driver holds a replica of the gateway catalog (`am_catalog`). When
//! the router says this node is a gateway and gives its position,
//! and the uplink works (another gateway or a relay is connected), the driver signs and
//! publishes this node's record every 10 minutes (valid 30), with the endpoints and
//! reach byte from its own check. It reconciles the catalog with every connected
//! gateway once a minute. From the catalog it chooses two exits per region for sealed
//! and open bundles, and hands them, with whether it is serving, to the router through
//! the shared [`am_host::gateway::GatewayDirectory`].
//!
//! **People.** A node that holds mail for others, or serves as a gateway, keeps the list of
//! people ([`am_host::directory`]) and reconciles it with every connected node that does too,
//! in the same round. The driver names up to three of those to the rest of the node, first
//! the ones that hold its mail, for registering the people here and for lookups.
//!
//! **Connections.** It keeps connections to the seeds, to the exits it chose, and to
//! three more gateways from the catalog for sync: the nearest by key, which stays the
//! same, and two chosen for spread over organisations and areas, which turn over every
//! hour, so groups of gateways cannot keep reconciling only among themselves. After
//! each sync round it sends a summary of the gateways its catalog holds; a connected
//! gateway whose summary still differs after ten minutes is logged and shown on the
//! status page as a possible split or withheld records. One it cannot reach is dialed by
//! rendezvous (every 5 s for 30 s, then again after a minute), and a signed rendezvous
//! request goes to every connected gateway, which passes it on to the target if it is
//! connected to it. The target then dials back at the same time, which opens both IPv6
//! firewalls with no relay.
//!
//! **Radio beacons.** While serving, the driver signs a backbone beacon every ten
//! minutes (`am_catalog::beacon`: its key, the summary of its catalog and, unless
//! `beacon_endpoints = false`, two of its endpoints), and the router hands it to radio
//! neighbours, which carry it to other gateways. Beacons the router hears come back to
//! the driver: their endpoints go in the address book, and one from a gateway that is
//! not connected and sees a different set of gateways shows a split, so that gateway
//! is dialed at once, and again every five minutes until it is connected or in the
//! catalog (the internet between the parts may still be cut), and the status page
//! counts it.
//!
//! **Reachability.** Once a gateway is connected, the driver asks it to dial back each
//! of this node's addresses, and publishes only those that answered, with the
//! resulting reach byte. A gateway in a container, or on a cloud machine whose public
//! address is translated, sees only private addresses on its interfaces; the operator
//! gives its public ones in `public_addresses`, and they are checked like the others.
//!
//! **Address book.** Every gateway seen in the catalog or configured as a seed goes
//! into an address book (`am_catalog::book`) that outlives its record by 14 days and
//! is saved in the state directory. Gateways whose records have lapsed are dialed
//! again with a backoff from 1 to 15 minutes, a few at a time, so that the two sides of
//! a cut find each other again on their own once it heals. Seeds are pinned and never
//! forgotten.
//!
//! **Discovery.** Beyond configured peers, the address book and radio beacons, the
//! driver looks gateways up on the Mainline DHT (by key, and by a public topic)
//! and, when no other gateway has been connected for two minutes, or none ever, reads signed seed
//! lists from DNS ([`crate::discovery`]). Whatever these find goes in the address book
//! and is dialed. A gateway stores its ticket on the DHT whenever it has an uplink,
//! serving or not.
//!
//! **Mail for nodes that cannot be reached.** A node that others can reach from outside
//! offers its connected nodes to hold their mail (`hold_mail`). Each node picks up to
//! three of those and names them in its signed ticket (`crate::keepers`). When a message
//! waits here for a node that is not connected, the driver gets that node's ticket from
//! the nodes it is connected to, or from the DHT, and connects to the nodes named there.
//! The router leaves a copy with all of them. The node collects its mail when it
//! connects. This also serves two nodes behind routers that let neither reach the other.
//!
//! **Mail for neighbours without internet.** The router says which nodes it is in contact
//! with on other links. Those with no ticket of their own in use have no internet, so this
//! node names them to the nodes that hold its own mail ([`crate::neighbours`]). These hold
//! mail for them too, say so when a sender asks, and leave it with this node, which
//! delivers it over the local link.
//!
//! **Ways in without infrastructure.** A node that is connected to nobody asks its
//! neighbours on other links for tickets (the router carries them). Each node also makes
//! an invitation ([`crate::invite`]): a line of text with a few tickets and DHT nodes,
//! which another node takes from its web page or `am-node join`. The address book keeps
//! the nodes known for longest for good.
//!
//! **Regional peers.** The catalog answers how to get between radio and the backbone;
//! discovery answers which gateways nearby get a bundle closer to a radio gateway.
//! Relays without a radio exit publish no record, so they are found this way only. A
//! gateway with a position puts its home region (H3 resolution 3) in its signed
//! ticket. Connected gateways exchange tickets every 10 minutes (their own and up to
//! 15 others, nearest the receiver's region first), and each keeps the two gateways
//! nearest its region connected. On the DHT it also announces (if announcing) under its
//! region's topic, and searches its own region and its neighbours first. Any gateway
//! that connects is noted in the address book and its bundles are taken.
//!
//! **Credentials.** A gateway's own `gateway.operate` chain, if the operator put one in
//! `<state_dir>/gateway-credential` (hex, as `am-cli trust issue` writes it), goes
//! into its record. Records are checked against the node's `[trust]` roots. With
//! `require_credential`, uncredentialed gateways are not used as exits, but their
//! records are still stored and synced, so gateways with different settings keep one
//! catalog.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::keepers::{network, Keepers, Offer};
use crate::neighbours::Neighbours;
use am_backbone::{reach, Backbone, Config, Frame, Key, RendezvousRequest};
use am_catalog::book::RETAIN_DAYS;
use am_catalog::diversity::{Candidate, CrossCheck, Summary};
use am_catalog::sync::Message;
use am_catalog::{
    AddressBook, BookEntry, Catalog, Egress, Endpoint, Minutes, Policy, Reach, Record, RecordBody,
};
use am_geo::Cell;
use am_host::caps::{InterfaceKind, LinkCapabilities};
use am_host::driver::{
    parse_config, DriverContext, DriverState, DriverStatus, PeerState, PeerStatus,
};
use am_host::error::HostError;
use am_host::gateway::{EndpointView, ExitView, GatewayView, NEAREST_REGIONS};
use am_host::util::hex;
use am_host::{Driver, LinkId};
use am_types::Protection;
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use tokio::sync::mpsc;

const fn default_port() -> u16 {
    am_backbone::DEFAULT_PORT
}

const fn yes() -> bool {
    true
}

const fn default_book_size() -> usize {
    4096
}

/// One seed gateway: `ticket`, or `key` with `endpoints`, or `address` alone.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// Its node key, 64 hex digits.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    /// Where to reach it, in the catalog's endpoint forms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    /// Its ticket (`aegisgw1:...`), in place of `key` and `endpoints`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    /// Its backbone address alone (`203.0.113.5:7400`, `[2001:db8::7]:7400` or
    /// `gw.example.org:7400`): the key is learned from it on first contact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

/// A configured peer, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Peer {
    /// Key and endpoints known; `hints` are other gateways a ticket named.
    Known {
        key: Key,
        endpoints: Vec<Endpoint>,
        hints: Vec<Key>,
    },
    /// Only an address: the key comes from the gateway's ticket.
    Address(String),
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
    /// Addresses and ports (`203.0.113.5:7400`, `[2001:db8::7]:7400`) where other
    /// gateways reach this one, when it cannot see them on its own interfaces: in a
    /// container, or behind a translated public address. They are offered first, and
    /// still published only if they answer a dial-back.
    #[serde(default)]
    pub public_addresses: Vec<SocketAddr>,
    /// Bind to loopback only, and accept loopback endpoints (tests).
    #[serde(default)]
    pub loopback_only: bool,
    /// Use only gateways with a valid `gateway.operate` credential as exits. Records
    /// without one are still stored and synced.
    #[serde(default)]
    pub require_credential: bool,
    /// Most gateways the address book keeps, besides seeds.
    #[serde(default = "default_book_size")]
    pub address_book: usize,
    /// UDP port answering ticket requests, for peers that know only this gateway's
    /// address. Default: `port` + 1; 0: do not answer.
    #[serde(default)]
    pub ticket_port: Option<u16>,
    /// Put up to two of this gateway's endpoints in the backbone beacon that radio
    /// neighbours carry to other gateways. Off ("quiet"): the beacon still names the
    /// gateway and its view of the backbone, and other gateways find its addresses in
    /// the catalog or address book.
    #[serde(default = "yes")]
    pub beacon_endpoints: bool,
    /// Look gateways up on the BitTorrent Mainline DHT by key, and store this
    /// gateway's ticket there under its own key (`crate::discovery`). Off in
    /// `loopback_only` mode unless `dht_bootstrap` is set.
    #[serde(default = "yes")]
    pub dht: bool,
    /// Announce on the DHT's public gateway topic, so nodes that know nothing of this
    /// one can find it; anyone can then list its public IPv4 address. Left out: only
    /// while this node has a public IPv4 address that others can reach. `true`:
    /// always. `false`: never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dht_announce: Option<bool>,
    /// Hold mail for nodes that cannot be reached now, and hand it over when they
    /// connect. Left out: while another node has reached this one from outside. `true`:
    /// always. `false`: never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_mail: Option<bool>,
    /// DHT nodes to start from (`host:port`), used as given. Empty: the DHT nodes met in
    /// earlier runs (saved in `<state_dir>/dht-nodes.json`), and the usual public
    /// bootstrap servers only on a first run or if none of those answers.
    #[serde(default)]
    pub dht_bootstrap: Vec<String>,
    /// Domains whose TXT records hold signed seed lists, read when no other gateway has
    /// been connected for two minutes, or none ever. Empty: none.
    #[serde(default = "default_seed_domains")]
    pub seed_domains: Vec<String>,
    /// Seed lists in text form (`aegisseeds1:...`), for lists passed on by hand.
    #[serde(default)]
    pub seed_lists: Vec<String>,
    /// Seed gateways.
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
}

fn default_seed_domains() -> Vec<String> {
    crate::discovery::DEFAULT_SEED_DOMAINS
        .iter()
        .map(|d| (*d).to_owned())
        .collect()
}

fn parse_endpoint(e: &str, loopback: bool) -> Option<Endpoint> {
    if loopback {
        // Tests on one machine use loopback addresses, which records otherwise refuse.
        if let Ok(a) = e.parse::<SocketAddr>() {
            return Some(Endpoint::Direct(a));
        }
    }
    Endpoint::parse(e.as_bytes()).ok()
}

fn parse_peer(p: &PeerConfig, loopback: bool) -> Result<Peer, HostError> {
    let forms = usize::from(!p.key.is_empty())
        + usize::from(p.ticket.is_some())
        + usize::from(p.address.is_some());
    if forms != 1 || (!p.endpoints.is_empty() && p.key.is_empty()) {
        return Err(HostError::Config(
            "a peer needs exactly one of: `ticket`, `key` (with `endpoints`), or `address`".into(),
        ));
    }
    if let Some(a) = &p.address {
        if a.trim().is_empty() || !a.contains(':') {
            return Err(HostError::Config(format!(
                "peer address '{a}' needs a port, like 203.0.113.5:7400"
            )));
        }
        return Ok(Peer::Address(a.trim().to_owned()));
    }
    let (key, texts, hints) = if let Some(t) = &p.ticket {
        let t = crate::gwticket::from_text(t)
            .map_err(|e| HostError::Config(format!("peer ticket: {e:?}")))?;
        let texts: Vec<String> = t
            .endpoints
            .iter()
            .map(|e| String::from_utf8_lossy(e).into_owned())
            .collect();
        (t.key, texts, t.peers.clone())
    } else {
        let key = am_host::util::unhex::<32>(&p.key).ok_or_else(|| {
            HostError::Config(format!("peer key '{}' is not 64 hex digits", p.key))
        })?;
        (key, p.endpoints.clone(), Vec::new())
    };
    let mut endpoints = Vec::new();
    for e in &texts {
        endpoints.push(
            parse_endpoint(e, loopback)
                .ok_or_else(|| HostError::Config(format!("peer endpoint '{e}' is not usable")))?,
        );
    }
    endpoints.sort_by_key(Endpoint::preference);
    Ok(Peer::Known {
        key,
        endpoints,
        hints,
    })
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
        for a in &cfg.public_addresses {
            if parse_endpoint(&a.to_string(), cfg.loopback_only).is_none() {
                return Err(HostError::Config(format!(
                    "public address '{a}' cannot be reached from another site"
                )));
            }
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

/// The operator's public addresses first, so that the limit on endpoints in a record or
/// ticket never drops them, then the others.
fn with_public(public: &[SocketAddr], found: Vec<Endpoint>) -> Vec<Endpoint> {
    let mut v: Vec<Endpoint> = Vec::with_capacity(public.len() + found.len());
    for e in public.iter().copied().map(Endpoint::Direct).chain(found) {
        if !v.contains(&e) {
            v.push(e);
        }
    }
    v
}

/// How long one rendezvous runs.
const RENDEZVOUS_FOR: Duration = Duration::from_secs(30);
/// Pause after a rendezvous fails.
const RETRY_AFTER: Duration = Duration::from_secs(60);
/// How long a rendezvous request is valid.
const REQUEST_SECS: u64 = 120;
/// How often the reachability check is repeated.
const RECHECK: Duration = Duration::from_secs(30 * 60);
/// The same after this node's addresses changed, such as on another network.
const RECHECK_MOVED: Duration = Duration::from_secs(60);
/// How often the catalog is reconciled with each connected gateway.
const SYNC_EVERY: Duration = Duration::from_secs(60);
/// Gateways from the catalog kept connected for sync, besides seeds and exits: one
/// stable neighbour and the rest chosen for spread (see [`am_catalog::diversity`]).
const SYNC_PEERS: usize = 3;
/// How often the spread part of the sync peers turns over.
const SYNC_EPOCH_SECS: u64 = 3600;
/// How long a connected gateway's catalog may differ from ours before it is reported.
const MISMATCH_GRACE: Minutes = 10;
/// Peers whose catalog summaries are remembered.
const CROSS_CHECK_PEERS: usize = 64;
/// Gateways from the address book dialed per round, at most.
const REDIAL_PER_ROUND: usize = 4;
/// Nodes found on the DHT that are dialed at once, at most.
#[cfg(feature = "dht")]
const FOUND_DIALED: usize = 16;
/// With this many nodes connected, others from the address book are dialed only every
/// [`REDIAL_WHEN_ENOUGH`], one at a time.
const ENOUGH_PEERS: usize = 8;
/// See [`ENOUGH_PEERS`].
const REDIAL_WHEN_ENOUGH: Duration = Duration::from_secs(5 * 60);
/// How often the address book is saved.
const SAVE_BOOK_EVERY: Duration = Duration::from_secs(5 * 60);
/// The address book's file in the state directory.
const BOOK_FILE: &str = "backbone-book.json";
/// Keys learned from peers configured by address, in the state directory.
const TOFU_FILE: &str = "backbone-tofu.json";
/// DHT nodes met, saved so that the next start needs no public bootstrap server.
#[cfg(feature = "dht")]
const DHT_NODES_FILE: &str = "dht-nodes.json";
/// How often the backbone beacon is made again.
const BEACON_EVERY: Duration = Duration::from_secs(10 * 60);
/// A gateway found split off by a radio beacon is dialed at most this often, until it
/// is connected or in the catalog, or its beacon is older than
/// `am_catalog::beacon::MAX_BEACON_AGE`.
const HEAL_RETRY: Duration = Duration::from_secs(5 * 60);
/// How often the ticket is made again.
const TICKET_EVERY: Duration = Duration::from_secs(60);
/// How long to wait for a ticket from an address.
const TICKET_WAIT: Duration = Duration::from_secs(5);
/// Pause after an address gave no ticket.
const ADDRESS_RETRY: Duration = Duration::from_secs(60);
/// This gateway's `gateway.operate` credential chain, hex, in the state directory
/// (as `am-cli trust issue` writes it). Read at every publish, so it can be added or
/// renewed without a restart.
const CREDENTIAL_FILE: &str = "gateway-credential";

const SYNC_MESSAGE: u8 = 1;
const SYNC_RECORD: u8 = 2;
/// Person directory reconciliation and records ([`am_host::listing::DirRecord`]) ride the
/// same frames. Kinds 3 and 4 were the same with records that the gateway signed.
const DIR_MESSAGE: u8 = 12;
const DIR_RECORD: u8 = 13;
/// How long records of people that were not taken from a peer are not asked for again there,
/// and the most of them.
const UNREAD_FOR: Duration = Duration::from_secs(3600);
const UNREAD_MAX: usize = 100_000;
/// A catalog summary ([`am_catalog::diversity::Summary`]) sent after each sync round,
/// for the cross-check.
const SYNC_SUMMARY: u8 = 5;
/// Sync frame kind: peer exchange. The sender's own ticket, then signed tickets of
/// other gateways it knows, nearest to the receiver's region first, each prefixed
/// with its length (2 bytes, big-endian).
const SYNC_TICKETS: u8 = 6;
/// Sync kind: "send me the tickets you hold of these nodes" (node ids, 16 bytes each,
/// at most [`EXCHANGE_TICKETS`]). Answered with [`SYNC_TICKETS`], or not at all.
const SYNC_WHO: u8 = 7;
/// Whether the sender holds mail for the receiver, if the receiver wants that: one byte,
/// [`HOLDS_V6`] and [`HOLDS_V4`], how others reach it; 0: it does not. A node names those
/// that hold its mail as the peers in its ticket.
const SYNC_HOLDS: u8 = 8;
/// It holds mail, and others reach it over IPv6.
const HOLDS_V6: u8 = 1;
/// It holds mail, and others reach it over IPv4.
const HOLDS_V4: u8 = 2;
/// With this many nodes connected, a node offers to hold mail for no others: the router
/// has room for `am_router::router::PEERS`, and senders need some of it.
const HOLD_LINKS: usize = 384;
/// Nodes that hold a node's mail that get a copy of a message.
const COPIES_LEFT: usize = 3;
/// Nodes near one without internet that its mail is passed on through, at most.
const NEAR_COPIES: usize = 2;
/// Connected nodes to look for while too few of them hold this node's mail.
const ENOUGH_TO_FIND_KEEPERS: usize = 24;
/// The nodes that hold this node's mail, in the state directory.
/// The current invitation, for `am-node invite`.
pub const INVITATION_FILE: &str = "invitation.txt";
/// An invitation to take, from `am-node join`. Removed once taken.
pub const JOIN_FILE: &str = "join.txt";
/// How often the invitation is made anew.
const INVITE_EVERY: Duration = Duration::from_secs(10 * 60);
/// Connected to nobody for this long, a node asks its neighbours for a way in.
const ASK_WAYS_AFTER: Duration = Duration::from_secs(10);
const KEEPERS_FILE: &str = "backbone-keepers.json";
/// The tickets of the nodes this node holds mail for, in the state directory.
const HELD_FILE: &str = "backbone-held.json";
/// Node ids of the sender's neighbours that have no internet (16 bytes each), all of
/// them: the receiver holds mail for them too.
const SYNC_NEAR: u8 = 9;
/// Of the nodes that [`SYNC_WHO`] asked for, those the sender holds mail for because a
/// node near them said so: they have no ticket that would say it.
const SYNC_HELD: u8 = 10;
/// Sync kind: a signed seed list the sender holds (`am_catalog::SeedList`, encoded), one
/// a frame, sent with the peer exchange. The receiver keeps it if a root it trusts for
/// `backbone.seeds` signed it and it is as new as any it holds.
const SYNC_SEEDS: u8 = 11;
/// How long a [`SYNC_HELD`] answer counts; senders ask again every [`SOUGHT_EVERY`].
const HELD_FOR: Duration = Duration::from_secs(10 * 60);
/// A neighbour that had a ticket this recently has internet itself: nodes pass theirs on
/// every [`EXCHANGE_EVERY`].
const TICKET_IN_USE: Minutes = 30;
/// How long a node is a neighbour before it is named, so that its ticket can come first.
const NEAR_AFTER: Duration = Duration::from_secs(15);
/// The neighbours of others that this node holds mail for, in the state directory.
const NEAR_FILE: &str = "backbone-near.json";
/// Nodes this node holds mail for, at most.
const HELD_MAX: usize = 1024;
/// How often the same node is asked for, of connected nodes and on the DHT, while
/// messages wait for it.
const SOUGHT_EVERY: Duration = Duration::from_secs(2 * 60);
/// Tickets sent in one peer exchange, the sender's own included.
const EXCHANGE_TICKETS: usize = 16;
/// Other gateways' tickets kept for peer exchange, at most.
const TICKETS_HELD: usize = 256;
/// Gateways kept connected because they are in or near this gateway's region.
const REGIONAL_PEERS: usize = 2;
/// How often tickets are exchanged with each connected gateway.
const EXCHANGE_EVERY: Duration = Duration::from_secs(10 * 60);

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn now_min() -> Minutes {
    u32::try_from(now_unix() / 60).unwrap_or(Minutes::MAX)
}

fn short(k: &Key) -> String {
    hex(&k[..8])
}

pub(crate) fn node_id(k: &Key) -> [u8; 16] {
    let mut id = [0u8; 16];
    id.copy_from_slice(&k[..16]);
    id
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

#[derive(Debug, Clone, Default)]
struct Checked {
    reach: Reach,
    answered: Vec<SocketAddr>,
    /// Every address it tried.
    tried: Vec<SocketAddr>,
    /// The node that dialed them is not known to be on this node's own network.
    outside: bool,
}

struct State {
    bb: Arc<Backbone>,
    me: Key,
    secret: [u8; 32],
    loopback: bool,
    /// Addresses the operator says reach this gateway.
    public: Vec<SocketAddr>,
    seeds: Vec<(Key, Vec<Endpoint>)>,
    catalog: Catalog,
    seq: u64,
    published_at: Option<tokio::time::Instant>,
    synced_at: HashMap<Key, tokio::time::Instant>,
    links: HashMap<Key, LinkId>,
    trying: HashMap<Key, tokio::task::JoinHandle<()>>,
    retry_at: HashMap<Key, tokio::time::Instant>,
    seen_requests: HashSet<(Key, Key, u64)>,
    checked: Option<Checked>,
    /// The addresses the last check started with.
    checked_for: Vec<SocketAddr>,
    checked_at: Option<tokio::time::Instant>,
    checking: Option<tokio::task::JoinHandle<()>>,
    check_slot: Arc<std::sync::Mutex<Option<Checked>>>,
    last_report: Option<DriverStatus>,
    /// Every gateway known, kept long after its record lapses.
    book: AddressBook,
    book_path: std::path::PathBuf,
    /// Where this gateway's own `gateway.operate` chain is read from.
    credential_path: std::path::PathBuf,
    /// Peers configured by address alone.
    by_address: Vec<AddressPeer>,
    /// Keys learned from addresses on first contact: address to key (hex).
    tofu: HashMap<String, String>,
    tofu_path: std::path::PathBuf,
    /// This gateway's current ticket, encoded, for the ticket responder.
    ticket_slot: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    /// The tickets of the nodes this one holds mail for, for the ticket responder.
    held_slot: crate::gwticket::HeldTickets,
    ticket_at: Option<tokio::time::Instant>,
    book_saved_at: Option<tokio::time::Instant>,
    /// Connected gateways' catalog summaries, compared with ours.
    cross: CrossCheck,
    /// Mismatches already logged, so each is logged once.
    mismatch_logged: BTreeSet<Key>,
    /// Records refused from sync, by gateway: why, logged once per gateway and reason.
    refused: HashMap<Key, Refusal>,
    /// Put endpoints in the beacon.
    beacon_endpoints: bool,
    beacon_at: Option<tokio::time::Instant>,
    /// Gateways a radio beacon showed on another part of the backbone: when they were
    /// last dialed, and when their newest such beacon was made.
    healing: HashMap<Key, (tokio::time::Instant, Minutes)>,
    /// Beacons taken from the radio, and splits they showed, since start.
    beacons_heard: u64,
    splits_seen: u64,
    /// Since when no other gateway has been connected.
    alone_since: Option<tokio::time::Instant>,
    /// The invitation last made: when, and from which tickets.
    invited: Option<(tokio::time::Instant, Vec<Vec<u8>>)>,
    invitation_path: std::path::PathBuf,
    join_path: std::path::PathBuf,
    /// Signed seed lists, read when alone.
    seed_reader: crate::discovery::SeedReader,
    /// This gateway's home region, from its position, if it has one.
    region: Option<Cell>,
    /// The newest signed ticket of each other gateway heard of, for peer exchange.
    tickets: HashMap<Key, am_catalog::Ticket>,
    /// When tickets were last sent to each gateway.
    exchanged_at: HashMap<Key, tokio::time::Instant>,
    /// The Mainline DHT client, if on.
    #[cfg(feature = "dht")]
    dht: Option<crate::discovery::Dht>,
    /// The backbone port.
    #[cfg(feature = "dht")]
    port: u16,
    /// Announce on the DHT topic: the operator's choice, or by what others reach.
    #[cfg(feature = "dht")]
    announce: Option<bool>,
    /// Nodes that messages here wait for, by key.
    sought: Vec<Key>,
    /// When connected nodes were last asked for the ticket of a node, by node id.
    asked: HashMap<[u8; 16], tokio::time::Instant>,
    /// When a node from the address book was last dialed again.
    redialed_at: Option<tokio::time::Instant>,
    /// Hold mail for others: the operator's choice, or by whether others reach this node.
    hold: Option<bool>,
    /// How connected nodes that hold mail for others are reached ([`SYNC_HOLDS`]).
    holders: HashMap<Key, u8>,
    /// Records of people that this node did not take, with their order, by the peer that
    /// sent them, since when.
    unread: HashMap<Key, (tokio::time::Instant, BTreeMap<Key, u64>)>,
    /// What this node last told each connected node about that.
    told: HashMap<Key, u8>,
    /// The nodes that hold this node's mail.
    keepers: Keepers,
    /// Nodes named by the newest seed lists this node holds.
    listed: BTreeSet<Key>,
    keepers_path: std::path::PathBuf,
    held_path: std::path::PathBuf,
    /// This node's ticket names other nodes than before: tell the connected ones.
    tell_ticket: bool,
    /// Nodes that messages here wait for and that no connected node holds mail for.
    unplaced: Vec<[u8; 16]>,
    /// Neighbours of other nodes that this node holds mail for.
    neighbours: Neighbours,
    near_path: std::path::PathBuf,
    /// This node's own neighbours on other links: since when.
    near_since: HashMap<[u8; 16], tokio::time::Instant>,
    /// Those of them without internet, as last named to others.
    near: Vec<[u8; 16]>,
    /// Nodes sought that connected nodes hold mail for without a ticket, and when they
    /// said so.
    held_by: HashMap<[u8; 16], HashMap<Key, tokio::time::Instant>>,
}

impl State {
    /// Where to reach `key`: its catalog record, else its seed entry, else the last
    /// endpoints the address book has for it.
    fn endpoints(&self, key: &Key) -> Vec<Endpoint> {
        let raw: &[Vec<u8>] = if let Some(entry) = self.catalog.get(key) {
            &entry.record.endpoints
        } else if let Some((_, e)) = self.seeds.iter().find(|(k, _)| k == key) {
            return e.clone();
        } else if let Some(b) = self.book.get(key) {
            &b.endpoints
        } else {
            return Vec::new();
        };
        let mut v: Vec<Endpoint> = raw
            .iter()
            .filter_map(|e| {
                core::str::from_utf8(e)
                    .ok()
                    .and_then(|s| parse_endpoint(s, self.loopback))
            })
            .collect();
        v.sort_by_key(Endpoint::preference);
        v
    }

    /// Endpoints to check and publish: the operator's public addresses, then those the
    /// transport finds.
    fn candidates(&self) -> Vec<Endpoint> {
        with_public(&self.public, self.bb.candidates())
    }

    /// The addresses among [`State::candidates`].
    fn direct_candidates(&self) -> Vec<SocketAddr> {
        self.candidates()
            .into_iter()
            .filter_map(|e| match e {
                Endpoint::Direct(a) => Some(a),
                Endpoint::Relay(_) => None,
            })
            .collect()
    }

    /// Our catalog's summary.
    fn summary(&self) -> Summary {
        Summary::of(self.catalog.iter().map(|e| e.record.key))
    }

    /// A gateway we deal with: a seed, in the catalog, or in the address book.
    fn known(&self, key: &Key) -> bool {
        *key != self.me
            && (self.seeds.iter().any(|(k, _)| k == key)
                || self.catalog.get(key).is_some()
                || self.book.get(key).is_some())
    }

    /// Take in a record from sync or from this node, and note its endpoints.
    fn insert(&mut self, r: Record, now: Minutes) -> Result<(), am_catalog::Refused> {
        let key = r.key;
        let endpoints = r.endpoints.clone();
        self.catalog.insert(r, now)?;
        if key != self.me {
            self.book.learn(key, endpoints, now);
        }
        Ok(())
    }

    /// Gateways to keep connected: seeds (the anchors), chosen exits, and a few more
    /// for sync: the nearest by key, so one partner is stable, and others chosen for
    /// spread over organisations and areas, turning over every hour.
    fn wanted(&self, exits: &[ExitView]) -> BTreeSet<Key> {
        let mut w: BTreeSet<Key> = self.seeds.iter().map(|(k, _)| *k).collect();
        for e in exits {
            for id in e.sealed.iter().chain(e.open.iter()).flatten() {
                if let Some(entry) = self.catalog.iter().find(|x| node_id(&x.record.key) == *id) {
                    w.insert(entry.record.key);
                }
            }
        }
        let others: Vec<Candidate> = self
            .catalog
            .iter()
            .filter(|e| e.record.key != self.me && !w.contains(&e.record.key))
            .map(|e| Candidate {
                key: e.record.key,
                org: e.org,
                home: Some(e.record.home),
            })
            .collect();
        let epoch = u32::try_from(now_unix() / SYNC_EPOCH_SECS).unwrap_or_default();
        w.extend(am_catalog::diversity::pick(
            &self.me, &others, SYNC_PEERS, epoch,
        ));
        w.extend(self.regional());
        w.extend(self.sought.iter().copied());
        w.extend(self.keepers.wanted());
        w.remove(&self.me);
        w
    }

    /// The gateways nearest this one's region (catalog or not), nearest first: kept
    /// connected so that gateways without radio, which have no catalog record, still
    /// form a regional mesh. Empty without a position.
    fn regional(&self) -> Vec<Key> {
        let Some(home) = self.region else {
            return Vec::new();
        };
        self.book
            .nearest(home, |k| *k == self.me)
            .into_iter()
            .take(REGIONAL_PEERS)
            .map(|(_, k)| k)
            .collect()
    }

    /// Take in a gateway's signed ticket (from peer exchange, the DHT or a ticket
    /// fetch): note its endpoints, region and peers, and keep the newest for passing
    /// on. Returns whether it was new or newer than the one held.
    fn note_ticket(&mut self, t: am_catalog::Ticket, extra: Option<Vec<u8>>, now: Minutes) -> bool {
        if t.key == self.me {
            return false;
        }
        let keep = RETAIN_DAYS * 24 * 60;
        if now.saturating_sub(t.issued) >= keep || t.issued > now.saturating_add(60) {
            return false;
        }
        if self
            .tickets
            .get(&t.key)
            .is_some_and(|h| h.issued >= t.issued)
        {
            return false;
        }
        let stranger = extra.is_some();
        let mut eps: Vec<Vec<u8>> = extra.into_iter().collect();
        eps.extend(t.endpoints.iter().cloned());
        eps.dedup();
        self.book.learn(t.key, eps, now);
        self.book.set_region(&t.key, t.region);
        // A stranger's word is no reason to look for more nodes.
        for p in t.peers.iter().filter(|_| !stranger) {
            if *p != self.me {
                self.book.learn(*p, Vec::new(), now);
            }
        }
        let held = self.names_me(&t);
        self.tickets.insert(t.key, t);
        // Others' tickets come again; those of the nodes this one holds mail for may not
        // while they are offline.
        let most = if held { HELD_MAX } else { TICKETS_HELD };
        let alike = |t: &am_catalog::Ticket| self.names_me(t) == held;
        if self.tickets.values().filter(|t| alike(t)).count() > most {
            let oldest = self
                .tickets
                .values()
                .filter(|t| alike(t))
                .min_by_key(|t| {
                    let worked = self.book.get(&t.key).is_some_and(|e| e.reached.is_some());
                    (worked, t.issued)
                })
                .map(|t| t.key);
            if let Some(k) = oldest {
                self.tickets.remove(&k);
            }
        }
        true
    }

    /// Whether the ticket names this node as one that holds its owner's mail.
    fn names_me(&self, t: &am_catalog::Ticket) -> bool {
        t.peers.contains(&self.me)
    }

    /// The nodes this one holds mail for.
    fn held(&self) -> impl Iterator<Item = &am_catalog::Ticket> {
        self.tickets.values().filter(|t| self.names_me(t))
    }

    /// The order that `peer` gave for a record of a person that this node did not take.
    fn unread_from(&self, peer: &Key, person: &Key) -> Option<u64> {
        self.unread.get(peer)?.1.get(person).copied()
    }

    /// The list of people for reconciling with `peer`: what this node has, and what it did
    /// not take from that peer.
    fn people_items(&self, ctx: &DriverContext, peer: &Key) -> Vec<(Key, u64)> {
        let have = ctx.directory.shared_items();
        let Some((_, unread)) = self.unread.get(peer) else {
            return have;
        };
        let mut all: BTreeMap<Key, u64> = have.into_iter().collect();
        for (k, order) in unread {
            let o = all.entry(*k).or_default();
            *o = (*o).max(*order);
        }
        all.into_iter().collect()
    }

    /// How others reach this node to leave and collect mail; 0 if it holds none.
    fn holds_mail(&self) -> u8 {
        match self.hold {
            Some(false) => 0,
            Some(true) => HOLDS_V6 | HOLDS_V4,
            None => holds(self.checked.as_ref()),
        }
    }

    /// Whether this node keeps the list of people: it holds mail for others, or it is a
    /// gateway with its record in the catalog.
    fn lists_people(&self) -> bool {
        self.holds_mail() != 0 || self.catalog.get(&self.me).is_some()
    }

    /// Whether `key` keeps the list of people, as far as this node can tell.
    fn is_list_keeper(&self, key: &Key) -> bool {
        self.is_holder(key) || (self.catalog.get(key).is_some() && self.bb.connected(key))
    }

    /// Connected nodes that keep the list of people, best first: those that hold this
    /// node's mail, then others, in an order that differs from node to node.
    fn list_keepers(&self) -> Vec<[u8; 16]> {
        let mut others: Vec<Key> = self
            .links
            .keys()
            .filter(|k| self.is_list_keeper(k))
            .copied()
            .collect();
        others.sort_unstable_by_key(|k| {
            let mut mixed = *k;
            for (m, b) in mixed.iter_mut().zip(self.me) {
                *m ^= b;
            }
            mixed
        });
        let mut all: Vec<Key> = self.keepers.named().filter(|k| self.is_holder(k)).collect();
        for k in others {
            if !all.contains(&k) {
                all.push(k);
            }
        }
        all.iter()
            .take(am_host::listing::MAX_RELAYS)
            .map(node_id)
            .collect()
    }

    /// What to tell `to` about holding its mail ([`SYNC_HOLDS`]).
    fn holds_for(&self, to: &Key) -> u8 {
        let how = self.holds_mail();
        if self.links.len() > HOLD_LINKS && !self.tickets.get(to).is_some_and(|t| self.names_me(t))
        {
            return 0;
        }
        how
    }

    /// Whether `key` is connected and holds mail for others.
    fn is_holder(&self, key: &Key) -> bool {
        self.holders.get(key).is_some_and(|h| *h != 0) && self.bb.connected(key)
    }

    /// Choose the nodes that hold this node's mail among those connected: first those
    /// that others reach over IPv4, as many networks have no IPv6. The rest of the order
    /// differs from node to node, which spreads the load.
    /// Returns whether they changed.
    fn choose_keepers(&mut self, now: Minutes) -> bool {
        let mut offers: Vec<(bool, [u8; 32], Offer)> = self
            .holders
            .iter()
            .filter(|(k, _)| self.is_holder(k))
            .map(|(k, how)| {
                let mut mixed = *k;
                for (m, b) in mixed.iter_mut().zip(self.me) {
                    *m ^= b;
                }
                let offer = Offer {
                    key: *k,
                    net: self.bb.remote_ip(k).map(network),
                    since: self.book.get(k).and_then(|e| e.since).unwrap_or(now),
                    configured: self.seeds.iter().any(|(s, _)| s == k),
                    seed: self.listed.contains(k),
                };
                (how & HOLDS_V4 == 0, mixed, offer)
            })
            .collect();
        offers.sort_unstable_by_key(|(no_v4, mixed, _)| (*no_v4, *mixed));
        let offers: Vec<Offer> = offers.into_iter().map(|(_, _, o)| o).collect();
        if self.keepers.update(&offers, now) {
            self.keepers.save(&self.keepers_path);
            self.ticket_at = None;
            return true;
        }
        false
    }

    /// Take in the tickets of the nodes this one held mail for in an earlier run.
    fn load_held(&mut self, now: Minutes) {
        let saved: Vec<String> = std::fs::read_to_string(&self.held_path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        for t in saved {
            if let Some(t) =
                am_host::util::unhex_vec(&t).and_then(|b| am_catalog::Ticket::decode(&b).ok())
            {
                self.note_ticket(t, None, now);
            }
        }
    }

    /// Tickets of nodes that others can reach, best first, for a newcomer: this node if it
    /// is one, connected ones that hold mail, then those that held this node's mail.
    fn ways(&self) -> Vec<Vec<u8>> {
        let own = (self.holds_for(&self.me) != 0)
            .then(|| self.ticket_slot.lock().expect("lock").clone())
            .flatten();
        let mut keys: Vec<Key> = Vec::new();
        let holders = self.holders.keys().filter(|k| self.is_holder(k)).copied();
        for k in self
            .keepers
            .named()
            .filter(|k| self.is_holder(k))
            .chain(holders)
            .chain(self.keepers.wanted())
        {
            if !keys.contains(&k) {
                keys.push(k);
            }
        }
        let others = keys
            .iter()
            .filter_map(|k| self.tickets.get(k))
            .filter(|t| !t.endpoints.is_empty())
            .map(am_catalog::Ticket::encode);
        own.into_iter()
            .chain(others)
            .take(crate::invite::MAX_TICKETS)
            .collect()
    }

    /// Forget tickets too old to use, and save those of the nodes this one holds mail for.
    fn save_held(&mut self, now: Minutes) {
        let keep = RETAIN_DAYS * 24 * 60;
        self.tickets
            .retain(|_, t| now.saturating_sub(t.issued) < keep);
        let held: Vec<String> = self.held().map(|t| hex(&t.encode())).collect();
        crate::keepers::save_json(&self.held_path, &held);
        self.neighbours.expire(now);
        self.neighbours.save(&self.near_path);
    }

    /// The peer exchange for `to`: our own ticket, then others', those nearest `to`'s
    /// region first (newest first if its region is unknown).
    fn exchange_for(&self, to: &Key) -> Vec<u8> {
        let mut out = vec![SYNC_TICKETS];
        if let Some(own) = self.ticket_slot.lock().expect("lock").as_ref() {
            push_ticket(&mut out, own);
        }
        let there = self.book.get(to).and_then(|e| e.region);
        let mut others: Vec<(u64, &am_catalog::Ticket)> = self
            .tickets
            .values()
            .filter(|t| t.key != *to)
            .map(|t| {
                let rank = match (there, t.region) {
                    (Some(a), Some(b)) => a.distance_km(b) as u64,
                    (Some(_), None) => u64::MAX / 2 - u64::from(t.issued),
                    (None, _) => u64::MAX - u64::from(t.issued),
                };
                (rank, t)
            })
            .collect();
        others.sort_by_key(|(r, _)| *r);
        for (_, t) in others.into_iter().take(EXCHANGE_TICKETS - 1) {
            push_ticket(&mut out, &t.encode());
        }
        out
    }
}

/// Add an encoded ticket to a [`SYNC_TICKETS`] frame.
fn push_ticket(out: &mut Vec<u8>, ticket: &[u8]) {
    if let Ok(n) = u16::try_from(ticket.len()) {
        out.extend_from_slice(&n.to_be_bytes());
        out.extend_from_slice(ticket);
    }
}

#[allow(clippy::too_many_lines)]
async fn run(cfg: BackboneConfig, ctx: DriverContext) {
    let sink = ctx.sink.clone();
    let mut seeds: Vec<(Key, Vec<Endpoint>)> = Vec::new();
    let mut hints: Vec<Key> = Vec::new();
    let mut by_address: Vec<AddressPeer> = Vec::new();
    for p in cfg
        .peers
        .iter()
        .filter_map(|p| parse_peer(p, cfg.loopback_only).ok())
    {
        match p {
            Peer::Known {
                key,
                endpoints,
                hints: h,
            } => {
                seeds.push((key, endpoints));
                hints.extend(h);
            }
            Peer::Address(a) => by_address.push(AddressPeer::new(a)),
        }
    }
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
    {
        let mut g = ctx.gateway.lock().expect("lock");
        g.driver = true;
        g.port = cfg.port;
    }
    let policy = Policy {
        require_credential: cfg.require_credential,
        trust: ctx.trust.clone(),
        ..Policy::default()
    };
    let book_path = ctx.state_dir.join(BOOK_FILE);
    let mut book = load_book(&book_path, cfg.address_book);
    for (k, eps) in &seeds {
        book.pin(*k, eps.iter().map(Endpoint::to_bytes).collect(), now_min());
    }
    for k in hints {
        book.learn(k, Vec::new(), now_min());
    }
    let ticket_slot: Arc<std::sync::Mutex<Option<Vec<u8>>>> = Arc::default();
    let held_slot = crate::gwticket::HeldTickets::default();
    let tport = cfg
        .ticket_port
        .unwrap_or_else(|| crate::gwticket::ticket_port(cfg.port));
    if tport != 0 {
        serve_tickets(tport, cfg.loopback_only, &ticket_slot, &held_slot, &ctx);
    }
    let tofu_path = ctx.state_dir.join(TOFU_FILE);
    let tofu = load_tofu(&tofu_path);
    let mut st = State {
        me: bb.key(),
        bb,
        secret: ctx.node_secret.0,
        loopback: cfg.loopback_only,
        public: cfg.public_addresses.clone(),
        beacon_endpoints: cfg.beacon_endpoints,
        beacon_at: None,
        healing: HashMap::new(),
        beacons_heard: 0,
        splits_seen: 0,
        seeds,
        catalog: Catalog::new(policy),
        seq: 0,
        published_at: None,
        synced_at: HashMap::new(),
        links: HashMap::new(),
        trying: HashMap::new(),
        retry_at: HashMap::new(),
        seen_requests: HashSet::new(),
        checked: None,
        checked_for: Vec::new(),
        checked_at: None,
        checking: None,
        check_slot: Arc::default(),
        last_report: None,
        book,
        book_path,
        credential_path: ctx.state_dir.join(CREDENTIAL_FILE),
        by_address,
        tofu,
        tofu_path,
        ticket_slot,
        held_slot,
        ticket_at: None,
        book_saved_at: None,
        cross: CrossCheck::new(CROSS_CHECK_PEERS),
        mismatch_logged: BTreeSet::new(),
        refused: HashMap::new(),
        alone_since: None,
        invited: None,
        invitation_path: ctx.state_dir.join(INVITATION_FILE),
        join_path: ctx.state_dir.join(JOIN_FILE),
        region: None,
        tickets: HashMap::new(),
        exchanged_at: HashMap::new(),
        seed_reader: crate::discovery::SeedReader::new(
            cfg.seed_domains.clone(),
            cfg.seed_lists.clone(),
            ctx.trust.clone(),
            cfg.loopback_only,
        ),
        #[cfg(feature = "dht")]
        dht: start_dht(&cfg, &ctx.state_dir),
        #[cfg(feature = "dht")]
        port: cfg.port,
        #[cfg(feature = "dht")]
        announce: cfg.dht_announce,
        sought: Vec::new(),
        asked: HashMap::new(),
        redialed_at: None,
        hold: cfg.hold_mail,
        holders: HashMap::new(),
        unread: HashMap::new(),
        told: HashMap::new(),
        listed: BTreeSet::new(),
        keepers: Keepers::load(&ctx.state_dir.join(KEEPERS_FILE)),
        keepers_path: ctx.state_dir.join(KEEPERS_FILE),
        held_path: ctx.state_dir.join(HELD_FILE),
        tell_ticket: false,
        unplaced: Vec::new(),
        neighbours: Neighbours::load(&ctx.state_dir.join(NEAR_FILE), now_min()),
        near_path: ctx.state_dir.join(NEAR_FILE),
        near_since: HashMap::new(),
        near: Vec::new(),
        held_by: HashMap::new(),
    };
    st.load_held(now_min());
    st.seed_reader
        .keep_at(ctx.state_dir.join(crate::discovery::SEEDS_FILE), now_min());
    st.listed = st.seed_reader.listed();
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
    {
        let mut g = ctx.gateway.lock().expect("lock");
        g.driver = false;
        g.serving = false;
        g.uplink = false;
        g.exits.clear();
        g.keeps.clear();
        g.lists_people = false;
        g.list_keepers.clear();
        g.endpoints.clear();
    }
    for (_, id) in st.links.drain() {
        sink.down(&id).await;
    }
    for (_, t) in st.trying.drain() {
        t.abort();
    }
    #[cfg(feature = "dht")]
    if let Some(d) = &st.dht {
        d.save().await;
    }
    save_book(&st.book, &st.book_path);
    st.keepers.save(&st.keepers_path);
    st.save_held(now_min());
    sink.status(DriverState::Stopped, "").await;
    // Send tasks may still hold the transport for a moment; closing ends their sends.
    st.bb.close().await;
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
            LinkCapabilities::ip_lan(InterfaceKind::Backbone),
            tx,
        )
        .await;
    let bb = st.bb.clone();
    let eps = st.endpoints(&key);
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
    // Any gateway that reaches us has proved its key in the handshake: note it, so its
    // bundles are taken and it gets a link. Its endpoints come with its ticket in the
    // peer exchange. Whether to trust what it sends is judged by behaviour, as for any
    // other gateway.
    if got.from != st.me && !st.known(&got.from) {
        st.book.learn(got.from, Vec::new(), now_min());
        tracing::info!(peer = %short(&got.from), "a gateway not known before connected");
    }
    match got.frame {
        Frame::Bundle(b) if st.known(&got.from) => {
            let id = link_up(st, ctx, got.from).await;
            ctx.sink.frame(&id, b).await;
        }
        // Catalog sync from anyone: records are signed and checked on insert.
        Frame::Sync(b) => sync_in(st, ctx, got.from, &b).await,
        Frame::Rendezvous(req) if st.known(&got.from) => {
            if !req.verify() || req.until < now_unix() {
                return;
            }
            if !st.seen_requests.insert((req.from, req.to, req.until)) {
                return;
            }
            if req.to == st.me {
                if st.known(&req.from) {
                    start_rendezvous(st, req.from, true);
                }
            } else if st.bb.connected(&req.to) {
                // Pass it on, once, to a gateway we are connected to.
                let to = req.to;
                // The target can only dial an address it knows.
                if let Some(t) = st.tickets.get(&req.from) {
                    let mut f = vec![SYNC_TICKETS];
                    push_ticket(&mut f, &t.encode());
                    let _ = st.bb.send(&to, &[], &Frame::Sync(f)).await;
                }
                let _ = st.bb.send(&to, &[], &Frame::Rendezvous(req)).await;
            }
        }
        _ => {}
    }
}

async fn sync_in(st: &mut State, ctx: &DriverContext, from: Key, b: &[u8]) {
    let Some((&kind, body)) = b.split_first() else {
        return;
    };
    match kind {
        SYNC_MESSAGE => {
            let Ok(msg) = Message::decode(body) else {
                return;
            };
            let step = st.catalog.sync_step(&msg);
            for k in &step.send {
                if let Some(e) = st.catalog.get(k) {
                    let mut f = vec![SYNC_RECORD];
                    f.extend_from_slice(&e.record.encode());
                    let _ = st.bb.send(&from, &[], &Frame::Sync(f)).await;
                }
            }
            if let Some(reply) = step.reply {
                let mut f = vec![SYNC_MESSAGE];
                f.extend_from_slice(&reply.encode());
                let _ = st.bb.send(&from, &[], &Frame::Sync(f)).await;
            }
        }
        SYNC_RECORD => {
            if let Ok(r) = Record::decode(body) {
                if r.key != st.me {
                    let now = now_min();
                    let (key, issued, expires) = (r.key, r.issued, r.expires);
                    match st.insert(r, now) {
                        Ok(()) => {
                            st.refused.remove(&key);
                        }
                        Err(am_catalog::Refused::Stale) => {}
                        Err(why) => note_refused(st, from, key, why, issued, expires, now),
                    }
                }
            }
        }
        // The list of people, between nodes that keep it. Who passes an entry on does not
        // matter: the person signed it.
        DIR_MESSAGE if st.known(&from) && st.lists_people() => {
            let Ok(msg) = Message::decode(body) else {
                return;
            };
            let step = am_catalog::sync::step(&st.people_items(ctx, &from), &msg);
            for k in &step.send {
                if let Some((order, rec)) = ctx.directory.shared_record(k) {
                    if st
                        .unread_from(&from, k)
                        .is_some_and(|theirs| theirs >= order)
                    {
                        continue;
                    }
                    let mut f = vec![DIR_RECORD];
                    f.extend_from_slice(k);
                    f.extend_from_slice(&order.to_be_bytes());
                    f.extend_from_slice(&rec);
                    let _ = st.bb.send(&from, &[], &Frame::Sync(f)).await;
                }
            }
            if let Some(reply) = step.reply {
                let mut f = vec![DIR_MESSAGE];
                f.extend_from_slice(&reply.encode());
                let _ = st.bb.send(&from, &[], &Frame::Sync(f)).await;
            }
        }
        SYNC_SUMMARY => {
            if let Some(theirs) = Summary::decode(body) {
                let ours = st.summary();
                st.cross.note(from, theirs, &ours, now_min());
            }
        }
        SYNC_TICKETS => {
            let now = now_min();
            let mut rest = body;
            let mut n = 0;
            while let [a, b, tail @ ..] = rest {
                let len = usize::from(u16::from_be_bytes([*a, *b]));
                if tail.len() < len || n >= EXCHANGE_TICKETS {
                    break;
                }
                let (one, next) = tail.split_at(len);
                rest = next;
                n += 1;
                if let Ok(t) = am_catalog::Ticket::decode(one) {
                    st.note_ticket(t, None, now);
                }
            }
        }
        SYNC_WHO => {
            let found: Vec<&am_catalog::Ticket> = body
                .chunks_exact(16)
                .take(EXCHANGE_TICKETS)
                .filter_map(|id| st.tickets.values().find(|t| t.key[..16] == *id))
                .collect();
            // The nodes that hold their mail too: the asker may have to go there.
            let keepers: BTreeSet<Key> = found.iter().flat_map(|t| t.peers.clone()).collect();
            let keepers = keepers.iter().filter_map(|k| st.tickets.get(k));
            let all: Vec<Vec<u8>> = found
                .iter()
                .copied()
                .chain(keepers)
                .map(am_catalog::Ticket::encode)
                .collect();
            for some in all.chunks(EXCHANGE_TICKETS) {
                let mut f = vec![SYNC_TICKETS];
                for t in some {
                    push_ticket(&mut f, t);
                }
                let _ = st.bb.send(&from, &[], &Frame::Sync(f)).await;
            }
            let mut f = vec![SYNC_HELD];
            for id in body.chunks_exact(16).take(EXCHANGE_TICKETS) {
                if st.neighbours.contains(id) {
                    f.extend_from_slice(id);
                }
            }
            if f.len() > 1 && st.holds_for(&from) != 0 {
                let _ = st.bb.send(&from, &[], &Frame::Sync(f)).await;
            }
        }
        SYNC_NEAR if st.holds_for(&from) != 0 => {
            let ids: Vec<[u8; 16]> = body
                .chunks_exact(16)
                .filter_map(|id| id.try_into().ok())
                .collect();
            st.neighbours.said(from, &ids, now_min());
        }
        SYNC_HELD => {
            for id in body.chunks_exact(16).take(EXCHANGE_TICKETS) {
                let Ok(id) = <[u8; 16]>::try_from(id) else {
                    continue;
                };
                // Only what was asked.
                if st.asked.contains_key(&id) {
                    st.held_by
                        .entry(id)
                        .or_default()
                        .insert(from, tokio::time::Instant::now());
                }
            }
        }
        SYNC_SEEDS => {
            if st.seed_reader.offer(body, now_min()) {
                tracing::info!(from = %short(&from), "newer seed list from a peer");
                st.listed = st.seed_reader.listed();
            }
        }
        SYNC_HOLDS => {
            if let Some(how) = body.first() {
                st.holders.insert(from, *how);
            }
        }
        DIR_RECORD if st.known(&from) && st.lists_people() => {
            let Some((key, rest)) = body.split_first_chunk::<32>() else {
                return;
            };
            let Some((order, rest)) = rest.split_first_chunk::<8>() else {
                return;
            };
            let rec = am_host::listing::DirRecord::decode(rest);
            if let Some(e) = rec.and_then(|r| {
                let known = ctx.directory.doc_of(&r.said.identity);
                r.check(known.as_deref(), now_unix())
            }) {
                ctx.directory.offer(e);
            }
            // Not taken, for whatever reason: don't ask this peer for it again each round.
            let order = u64::from_be_bytes(*order);
            if ctx
                .directory
                .shared_record(key)
                .is_none_or(|(o, _)| o < order)
            {
                let (_, unread) = st
                    .unread
                    .entry(from)
                    .or_insert_with(|| (tokio::time::Instant::now(), BTreeMap::new()));
                if unread.len() < UNREAD_MAX {
                    unread.insert(*key, order);
                }
            }
        }
        _ => {}
    }
}

/// Why a gateway's record was refused, for the log and the status page.
#[derive(Debug, Clone)]
struct Refusal {
    why: am_catalog::Refused,
    /// Minutes the record's clock seems to be ahead of ours (negative: behind), for
    /// time refusals.
    ahead: Option<i64>,
    /// When (unix minutes).
    at: Minutes,
}

impl Refusal {
    fn text(&self) -> String {
        use am_catalog::Refused;
        match (self.why, self.ahead) {
            (Refused::Time, Some(m)) if m > 0 => format!(
                "issued {m} min ahead of this gateway's clock (more than the {} min allowed); check both clocks",
                am_catalog::DEFAULT_MAX_SKEW
            ),
            (Refused::Time, _) => {
                "already expired by this gateway's clock; this clock may be ahead, or the record is old".to_owned()
            }
            (Refused::TooLong, _) => "claims a longer lifetime than allowed".to_owned(),
            (Refused::Regions, _) => "its regions are not valid for its home".to_owned(),
            (Refused::Home, _) => "its home is not an area cell".to_owned(),
            (Refused::Stale, _) => "not newer than the one held".to_owned(),
        }
    }
}

/// A record from sync was refused: say why, once per gateway and reason.
fn note_refused(
    st: &mut State,
    from: Key,
    key: Key,
    why: am_catalog::Refused,
    issued: Minutes,
    expires: Minutes,
    now: Minutes,
) {
    let ahead = (why == am_catalog::Refused::Time).then(|| {
        if issued > now {
            i64::from(issued) - i64::from(now)
        } else {
            i64::from(issued) - i64::from(now.min(expires))
        }
    });
    let r = Refusal {
        why,
        ahead,
        at: now,
    };
    if st.refused.get(&key).map(|x| x.why) != Some(why) {
        tracing::warn!(
            gateway = %short(&key),
            via = %short(&from),
            reason = %r.text(),
            "refused a gateway record from sync"
        );
    }
    // Forget refusals not repeated for a while, and keep the map small.
    st.refused
        .retain(|_, x| now.saturating_sub(x.at) < am_catalog::DEFAULT_TTL);
    if st.refused.len() < 256 || st.refused.contains_key(&key) {
        st.refused.insert(key, r);
    }
}

/// On a node that keeps the list of people, share the entries that changed. Tell the rest
/// of this node whether it is one, and which connected nodes are.
fn share_people(st: &mut State, ctx: &DriverContext) {
    let lists = st.lists_people();
    if lists && ctx.directory.publish(&st.secret, st.me) {
        // Tell connected keepers of the list at once.
        st.synced_at.clear();
    }
    let keepers = st.list_keepers();
    let mut g = ctx.gateway.lock().expect("lock");
    g.lists_people = lists;
    g.list_keepers = keepers;
}

async fn sync_with(st: &mut State, ctx: &DriverContext, key: Key) {
    let mut f = vec![SYNC_MESSAGE];
    f.extend_from_slice(&st.catalog.sync_start().encode());
    let _ = st.bb.send(&key, &[], &Frame::Sync(f)).await;
    if st.lists_people() && st.is_list_keeper(&key) {
        let mut f = vec![DIR_MESSAGE];
        f.extend_from_slice(&am_catalog::sync::start(&st.people_items(ctx, &key)).encode());
        let _ = st.bb.send(&key, &[], &Frame::Sync(f)).await;
    }
    // What we hold as of the previous round, for the peer's cross-check.
    let mut f = vec![SYNC_SUMMARY];
    f.extend_from_slice(&st.summary().encode());
    let _ = st.bb.send(&key, &[], &Frame::Sync(f)).await;
    tell_holds(st, key).await;
    if st.keepers.named().any(|k| k == key) {
        tell_near(st, key).await;
    }
    if st
        .exchanged_at
        .get(&key)
        .is_none_or(|t| t.elapsed() > EXCHANGE_EVERY)
    {
        let f = st.exchange_for(&key);
        let _ = st.bb.send(&key, &[], &Frame::Sync(f)).await;
        let lists: Vec<Vec<u8>> = st.seed_reader.held().collect();
        for l in lists {
            let mut f = vec![SYNC_SEEDS];
            f.extend_from_slice(&l);
            let _ = st.bb.send(&key, &[], &Frame::Sync(f)).await;
        }
        st.exchanged_at.insert(key, tokio::time::Instant::now());
    }
    st.synced_at.insert(key, tokio::time::Instant::now());
}

/// Tell `key` whether this node holds its mail, if it wants that.
async fn tell_holds(st: &mut State, key: Key) {
    let how = st.holds_for(&key);
    st.told.insert(key, how);
    let _ = st
        .bb
        .send(&key, &[], &Frame::Sync(vec![SYNC_HOLDS, how]))
        .await;
}

/// Name this node's neighbours without internet to `key`, which holds its mail.
async fn tell_near(st: &State, key: Key) {
    let mut f = vec![SYNC_NEAR];
    f.extend(st.near.iter().flatten());
    let _ = st.bb.send(&key, &[], &Frame::Sync(f)).await;
}

/// Work out which neighbours have no internet, and tell the nodes that hold this node's
/// mail if that changed. Returns the neighbours whose tickets to ask for.
async fn look_near(st: &mut State, near: Vec<[u8; 16]>) -> Vec<[u8; 16]> {
    let now = now_min();
    st.near_since.retain(|n, _| near.contains(n));
    let mut without = Vec::new();
    for n in near {
        let since = *st
            .near_since
            .entry(n)
            .or_insert_with(tokio::time::Instant::now);
        let has_internet = st
            .links
            .keys()
            .any(|k| node_id(k) == n && st.bb.connected(k))
            || st
                .tickets
                .values()
                .any(|t| node_id(&t.key) == n && now.saturating_sub(t.issued) < TICKET_IN_USE);
        if !has_internet {
            without.push((n, since));
        }
    }
    let named: Vec<[u8; 16]> = without
        .iter()
        .filter(|(_, since)| since.elapsed() >= NEAR_AFTER)
        .map(|(n, _)| *n)
        .collect();
    if named != st.near {
        st.near = named;
        let keepers: Vec<Key> = st.keepers.named().filter(|k| st.bb.connected(k)).collect();
        for k in keepers {
            tell_near(st, k).await;
        }
    }
    // This node may be one that holds mail itself.
    if st.holds_for(&st.me) != 0 {
        st.neighbours.said(st.me, &st.near, now);
    }
    without.into_iter().map(|(n, _)| n).collect()
}

/// Dial `key` for a while unless that was done just now. Returns whether a new attempt
/// began, so that the far side can be asked to dial too. That may work where this side
/// has no address to dial.
fn start_rendezvous(st: &mut State, key: Key, now: bool) -> bool {
    if st.trying.get(&key).is_some_and(|t| !t.is_finished()) {
        return false;
    }
    if !now
        && st
            .retry_at
            .get(&key)
            .is_some_and(|t| *t > tokio::time::Instant::now())
    {
        return false;
    }
    let eps = st.endpoints(&key);
    st.retry_at.insert(
        key,
        tokio::time::Instant::now() + RENDEZVOUS_FOR + RETRY_AFTER,
    );
    if eps.is_empty() {
        return true;
    }
    let bb = st.bb.clone();
    st.trying.insert(
        key,
        tokio::spawn(async move {
            let _ = bb.rendezvous(&key, &eps, RENDEZVOUS_FOR).await;
        }),
    );
    true
}

/// Take in which nodes messages wait for here, and ask the connected nodes for the
/// tickets of those not connected: the ticket gives the key, if only the node id is
/// known, the current addresses, and the nodes that hold its mail. Connect to those too,
/// and tell the router which of them are.
async fn seek(st: &mut State, ctx: &DriverContext) {
    let (sought, near) = {
        let g = ctx.gateway.lock().expect("lock");
        (g.sought.clone(), g.near.clone())
    };
    let near = look_near(st, near).await;
    st.held_by.retain(|_, by| {
        by.retain(|_, t| t.elapsed() < HELD_FOR);
        !by.is_empty()
    });
    st.sought.clear();
    st.unplaced.clear();
    let mut keeps: HashMap<Key, Vec<[u8; 16]>> = HashMap::new();
    let mut ask = vec![SYNC_WHO];
    st.asked.retain(|_, t| t.elapsed() < SOUGHT_EVERY);
    let any = st.links.keys().any(|k| st.bb.connected(k));
    for s in sought {
        // Nodes near it that have internet pass its mail on.
        let via = st.neighbours.via(&s.node).into_iter();
        for p in via.filter(|p| st.bb.connected(p)).take(NEAR_COPIES) {
            keeps.entry(p).or_default().push(s.node);
        }
        let held_by: Vec<Key> = st
            .held_by
            .get(&s.node)
            .into_iter()
            .flat_map(HashMap::keys)
            .filter(|p| st.is_holder(p))
            .take(COPIES_LEFT)
            .copied()
            .collect();
        for p in &held_by {
            keeps.entry(*p).or_default().push(s.node);
        }
        let key = s
            .key
            .or_else(|| st.tickets.keys().find(|k| node_id(k) == s.node).copied())
            .or_else(|| {
                st.book
                    .iter()
                    .map(|(k, _)| *k)
                    .find(|k| node_id(k) == s.node)
            });
        if let Some(k) = key {
            if k == st.me || st.bb.connected(&k) {
                continue;
            }
            let named = st
                .tickets
                .get(&k)
                .map(|t| t.peers.clone())
                .unwrap_or_default();
            // It connects here itself to collect its mail.
            if named.contains(&st.me) {
                continue;
            }
            let ready: Vec<Key> = named
                .iter()
                .filter(|p| st.is_holder(p))
                .take(COPIES_LEFT)
                .copied()
                .collect();
            for p in ready.iter().filter(|p| !held_by.contains(p)) {
                keeps.entry(*p).or_default().push(s.node);
            }
            let mut dial = vec![k];
            if ready.len() < COPIES_LEFT {
                dial.extend(named.into_iter().filter(|p| !st.bb.connected(p)));
            }
            if ready.is_empty() && held_by.is_empty() {
                st.unplaced.push(s.node);
            }
            for k in dial {
                // Its link counts only once the node is known.
                if !st.known(&k) {
                    st.book.learn(k, Vec::new(), now_min());
                }
                if !st.sought.contains(&k) {
                    st.sought.push(k);
                }
            }
        } else if held_by.is_empty() {
            st.unplaced.push(s.node);
        }
        if any && ask.len() <= 16 * (EXCHANGE_TICKETS - 1) && !st.asked.contains_key(&s.node) {
            st.asked.insert(s.node, tokio::time::Instant::now());
            ask.extend_from_slice(&s.node);
        }
    }
    for n in near {
        if any && ask.len() <= 16 * (EXCHANGE_TICKETS - 1) && !st.asked.contains_key(&n) {
            st.asked.insert(n, tokio::time::Instant::now());
            ask.extend_from_slice(&n);
        }
    }
    ctx.gateway.lock().expect("lock").keeps =
        keeps.iter().map(|(k, v)| (node_id(k), v.clone())).collect();
    if ask.len() > 1 {
        for k in st.links.keys().filter(|k| st.bb.connected(k)) {
            let _ = st.bb.send(k, &[], &Frame::Sync(ask.clone())).await;
        }
    }
}

async fn maintain(st: &mut State, ctx: &DriverContext) {
    let now = now_min();
    st.catalog.expire(now);
    st.book.expire(now);
    ctx.directory.expire_shared(now);
    st.unread
        .retain(|_, (since, _)| since.elapsed() < UNREAD_FOR);
    let sought = ctx.gateway.lock().expect("lock").regions_sought.clone();
    let exits = choose_exits(&st.catalog, &st.me, st.region, &sought, now);
    seek(st, ctx).await;
    let wanted = st.wanted(&exits);
    // Links follow connections to known gateways.
    let connected: Vec<Key> = st
        .catalog
        .iter()
        .map(|e| e.record.key)
        .chain(st.seeds.iter().map(|(k, _)| *k))
        .chain(st.book.iter().map(|(k, _)| *k))
        .filter(|k| *k != st.me)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    for key in &connected {
        let up = st.bb.connected(key);
        if up {
            st.book.reached(key, now);
        }
        match (up, st.links.contains_key(key)) {
            (true, false) => {
                link_up(st, ctx, *key).await;
            }
            (false, true) => {
                // It may have restarted by the time it is back.
                st.told.remove(key);
                st.holders.remove(key);
                st.unread.remove(key);
                st.neighbours.gone(key);
                if let Some(id) = st.links.remove(key) {
                    let reason = st.bb.lost_because(key).map_or_else(
                        || "the internet connection was lost".to_string(),
                        |why| format!("the internet connection was lost: {why}"),
                    );
                    ctx.sink.down_because(&id, reason).await;
                }
            }
            _ => {}
        }
        if up
            && st
                .synced_at
                .get(key)
                .is_none_or(|t| t.elapsed() > SYNC_EVERY)
        {
            sync_with(st, ctx, *key).await;
        } else if up && st.told.get(key) != Some(&st.holds_for(key)) {
            tell_holds(st, *key).await;
        }
    }
    if st.choose_keepers(now) {
        // A new one doesn't know this node's neighbours yet.
        let keepers: Vec<Key> = st.keepers.named().filter(|k| st.bb.connected(k)).collect();
        for k in keepers {
            tell_near(st, k).await;
        }
    }
    for key in &wanted {
        if st.bb.connected(key) {
            continue;
        }
        if start_rendezvous(st, *key, false) {
            // Ask the far side to dial us too, through whoever is connected.
            let req = st.bb.rendezvous_request(*key, now_unix(), REQUEST_SECS);
            send_request(st, &req).await;
        }
    }
    cross_check(st, &connected, now);
    redial(st, &wanted, now);
    resolve_addresses(st, now);
    make_ticket(st, ctx, now);
    let held = st.held().map(|t| (node_id(&t.key), t.encode())).collect();
    *st.held_slot.lock().expect("lock") = held;
    ways_in(st, ctx, now).await;
    if std::mem::take(&mut st.tell_ticket) {
        let own = st.ticket_slot.lock().expect("lock").clone();
        if let Some(own) = own {
            let mut f = vec![SYNC_TICKETS];
            push_ticket(&mut f, &own);
            for k in st.links.keys().filter(|k| st.bb.connected(k)) {
                let _ = st.bb.send(k, &[], &Frame::Sync(f.clone())).await;
            }
        }
    }
    check_reach(st);
    let serving = publish(st, ctx, now);
    discover(st, now);
    make_beacon(st, ctx, serving.is_ok(), now);
    take_beacons(st, ctx, now).await;
    share_people(st, ctx);
    share(st, ctx, now, exits, serving);
    report(st, ctx).await;
}

/// Join the Mainline DHT if configured. In `loopback_only` mode (tests) only with
/// explicit bootstrap nodes, so tests never touch the public DHT.
#[cfg(feature = "dht")]
fn start_dht(cfg: &BackboneConfig, state_dir: &std::path::Path) -> Option<crate::discovery::Dht> {
    if !cfg.dht || (cfg.loopback_only && cfg.dht_bootstrap.is_empty()) {
        return None;
    }
    match crate::discovery::Dht::start(
        &cfg.dht_bootstrap,
        cfg.loopback_only,
        Some(state_dir.join(DHT_NODES_FILE)),
    ) {
        Ok(d) => Some(d),
        Err(e) => {
            tracing::warn!(error = %e, "could not join the DHT; going on without it");
            None
        }
    }
}

/// Find gateways beyond the configured peers, the address book and radio beacons:
/// the DHT, and signed seed lists when no other gateway has been connected for a
/// while. What is found goes in the address book and is dialed.
fn discover(st: &mut State, now: Minutes) {
    let connected = st.links.keys().filter(|k| st.bb.connected(k)).count();
    if connected == 0 {
        st.alone_since.get_or_insert_with(tokio::time::Instant::now);
    } else {
        st.alone_since = None;
    }
    let isolated = st
        .alone_since
        .is_some_and(|t| t.elapsed() >= crate::discovery::ISOLATED_AFTER)
        // A node that knows nobody is the easiest to lead astray, so it asks at once.
        || !st.book.iter().any(|(_, e)| e.reached.is_some());
    st.seed_reader.poll(isolated, now);
    let mut found: Vec<(Key, Vec<Vec<u8>>, Vec<Key>)> = Vec::new();
    #[allow(unused_mut)]
    let mut dialed: Vec<Key> = Vec::new();
    if let Some(f) = st.seed_reader.take(now) {
        tracing::info!(note = %f.note, "read seed lists");
        st.listed = st.seed_reader.listed();
        found.extend(f.seeds.into_iter().map(|(k, e)| (k, e, Vec::new())));
    }
    // Many connections in one network may all be one party's.
    #[cfg(feature = "dht")]
    let networks = st
        .links
        .keys()
        .filter_map(|k| st.bb.remote_ip(k))
        .map(network)
        .collect::<BTreeSet<_>>()
        .len();
    #[cfg(feature = "dht")]
    let none_near = st.region.is_some() && !st.regional().iter().any(|k| st.bb.connected(k));
    #[cfg(feature = "dht")]
    let mut taken = Vec::new();
    #[cfg(feature = "dht")]
    let announce = announce_port(st);
    #[cfg(feature = "dht")]
    let sought: Vec<Key> = st
        .sought
        .iter()
        .filter(|k| !st.bb.connected(k))
        .copied()
        .collect();
    #[cfg(feature = "dht")]
    let no_keeper = st.keepers.named().next().is_none();
    #[cfg(feature = "dht")]
    let unplaced = st.unplaced.clone();
    #[cfg(feature = "dht")]
    let announce_for: Vec<[u8; 16]> = std::iter::once(node_id(&st.me))
        .chain(st.held().map(|t| node_id(&t.key)))
        .chain(st.neighbours.ids())
        .collect();
    #[cfg(feature = "dht")]
    if let Some(dht) = st.dht.as_mut() {
        dht.set_announce(announce);
        // Stored whenever there is an uplink, serving or not, so that gateways that
        // carry no radio (cloud seeds) can be found by key too.
        // A node that others can reach does so even when alone: in a new mesh, the first
        // ones would wait for each other otherwise.
        let uplink = connected > 0 || st.bb.relay_connected();
        if uplink || announce.is_some() {
            let ticket = st.ticket_slot.lock().expect("lock").clone();
            dht.publish(&st.secret, ticket);
        }
        let mut lost: Vec<(bool, Key)> = st
            .book
            .iter()
            .filter(|(k, e)| {
                **k != st.me && !st.bb.connected(k) && (e.endpoints.is_empty() || e.fails >= 2)
            })
            .map(|(k, e)| (e.reached.is_none(), *k))
            .collect();
        // Those a connection once worked with first.
        lost.sort_unstable();
        dht.keep_nodes();
        dht.lookup(sought, SOUGHT_EVERY);
        dht.announce_nodes(announce_for);
        dht.search_nodes(unplaced);
        dht.lookup(
            lost.into_iter().map(|(_, k)| k),
            crate::discovery::LOOKUP_EVERY,
        );
        // Search while few gateways are connected, none in or near our region, or none
        // that holds this node's mail.
        dht.search(networks < 2 || none_near || no_keeper, connected == 0);
        taken = dht.take();
    }
    #[cfg(feature = "dht")]
    for (t, at) in taken {
        let key = t.key;
        st.note_ticket(t, at.map(|a| a.to_string().into_bytes()), now);
        // The others get their turn from the address book.
        if dialed.len() < FOUND_DIALED {
            dialed.push(key);
        }
    }
    for key in dialed {
        if key != st.me && !st.bb.connected(&key) {
            start_rendezvous(st, key, true);
        }
    }
    for (key, eps, peers) in found {
        if key == st.me {
            continue;
        }
        st.book.learn(key, eps, now);
        for p in peers {
            if p != st.me {
                st.book.learn(p, Vec::new(), now);
            }
        }
        if !st.bb.connected(&key) {
            start_rendezvous(st, key, true);
        }
    }
}

/// Compare connected gateways' catalogs with ours: forget ones that went away, clear
/// ones that now match, and log each lasting difference once.
fn cross_check(st: &mut State, candidates: &[Key], now: Minutes) {
    for k in candidates {
        if !st.bb.connected(k) {
            st.cross.forget(k);
            st.mismatch_logged.remove(k);
        }
    }
    let ours = st.summary();
    st.cross.ours_changed(&ours);
    let now_mismatched: BTreeSet<Key> = st
        .cross
        .mismatches(now, MISMATCH_GRACE)
        .map(|m| {
            if !st.mismatch_logged.contains(&m.key) {
                tracing::warn!(
                    peer = %short(&m.key),
                    theirs = m.theirs,
                    ours = ours.count,
                    minutes = m.minutes,
                    "gateway catalog still differs from ours after reconciling"
                );
            }
            m.key
        })
        .collect();
    st.mismatch_logged = now_mismatched;
}

/// Dial a few gateways from the address book that are not otherwise wanted: mostly
/// ones whose records lapsed, which may be on the far side of a cut. Each attempt
/// counts as failed until a connection shows up, which pushes the next one back.
fn redial(st: &mut State, wanted: &BTreeSet<Key>, now: Minutes) {
    // Connected well enough: a known node now and then, in case the internet split and
    // it is on the other side. Otherwise every node would connect to every other.
    let enough = st.links.keys().filter(|k| st.bb.connected(k)).count()
        >= if st.keepers.full() {
            ENOUGH_PEERS
        } else {
            ENOUGH_TO_FIND_KEEPERS
        };
    let most = match st.redialed_at {
        Some(t) if enough && t.elapsed() < REDIAL_WHEN_ENOUGH => 0,
        _ if enough => 1,
        _ => REDIAL_PER_ROUND,
    };
    let due = if most == 0 {
        Vec::new()
    } else {
        st.book.due(now, usize::MAX)
    };
    let mut n = 0;
    for key in due {
        if n >= most {
            break;
        }
        if key == st.me || wanted.contains(&key) || st.bb.connected(&key) {
            continue;
        }
        start_rendezvous(st, key, false);
        st.book.failed(&key, now);
        st.redialed_at = Some(tokio::time::Instant::now());
        n += 1;
    }
    if st
        .book_saved_at
        .is_none_or(|t| t.elapsed() > SAVE_BOOK_EVERY)
    {
        save_book(&st.book, &st.book_path);
        st.save_held(now);
        st.book_saved_at = Some(tokio::time::Instant::now());
    }
}

/// This gateway's credential chain, if the operator installed one. A chain that does
/// not decode is left out (and logged); the catalog decides whether one that does is
/// valid.
fn own_credential(path: &std::path::Path) -> Vec<am_catalog::Credential> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let chain = am_host::util::unhex_vec(text.trim())
        .and_then(|b| am_catalog::Credential::decode_chain(&b).ok());
    match chain {
        Some(c) if c.len() <= am_catalog::MAX_CHAIN => c,
        _ => {
            tracing::warn!(path = %path.display(), "gateway credential unreadable; publishing without it");
            Vec::new()
        }
    }
}

/// What asking an address for its ticket gave.
type Fetched = Result<(SocketAddr, am_catalog::Ticket), String>;

/// A peer configured by its address alone.
struct AddressPeer {
    address: String,
    /// The key it turned out to have, once known.
    key: Option<Key>,
    fetching: Option<tokio::task::JoinHandle<()>>,
    result: Arc<std::sync::Mutex<Option<Fetched>>>,
    next_try: tokio::time::Instant,
    /// What went wrong last, for the operator.
    problem: Option<String>,
}

impl AddressPeer {
    fn new(address: String) -> Self {
        Self {
            address,
            key: None,
            fetching: None,
            result: Arc::default(),
            next_try: tokio::time::Instant::now(),
            problem: None,
        }
    }
}

/// Ask peers known only by address for their tickets, and turn the answers into seeds.
fn resolve_addresses(st: &mut State, now: Minutes) {
    for i in 0..st.by_address.len() {
        let p = &mut st.by_address[i];
        if p.key.is_some() {
            continue;
        }
        if let Some(h) = &p.fetching {
            if !h.is_finished() {
                continue;
            }
            p.fetching = None;
            let got = p.result.lock().expect("lock").take();
            let address = p.address.clone();
            match got {
                Some(Ok((addr, t))) => {
                    let key_hex = hex(&t.key);
                    match st.tofu.get(&address) {
                        Some(k) if *k != key_hex => {
                            let p = &mut st.by_address[i];
                            p.problem = Some(format!(
                                "{address} now answers with key {} instead of the {} first seen there; not connecting. Remove `{TOFU_FILE}` entry to accept it.",
                                crate::gwticket::fingerprint(&t.key),
                                k.get(..19).unwrap_or(k)
                            ));
                            p.next_try = tokio::time::Instant::now() + ADDRESS_RETRY;
                            tracing::warn!(%address, "peer address answered with another key");
                            continue;
                        }
                        Some(_) => {}
                        None => {
                            st.tofu.insert(address.clone(), key_hex);
                            save_tofu(&st.tofu, &st.tofu_path);
                        }
                    }
                    let mut eps: Vec<Endpoint> = vec![Endpoint::Direct(addr)];
                    eps.extend(t.endpoints.iter().filter_map(|e| {
                        core::str::from_utf8(e)
                            .ok()
                            .and_then(|s| parse_endpoint(s, st.loopback))
                    }));
                    eps.dedup();
                    st.book
                        .pin(t.key, eps.iter().map(Endpoint::to_bytes).collect(), now);
                    for k in &t.peers {
                        st.book.learn(*k, Vec::new(), now);
                    }
                    if !st.seeds.iter().any(|(k, _)| *k == t.key) && t.key != st.me {
                        st.seeds.push((t.key, eps));
                    }
                    tracing::info!(
                        %address,
                        fingerprint = %crate::gwticket::fingerprint(&t.key),
                        "learned a peer's key from its address"
                    );
                    let p = &mut st.by_address[i];
                    p.key = Some(t.key);
                    p.problem = None;
                }
                Some(Err(e)) => {
                    let p = &mut st.by_address[i];
                    p.problem = Some(e);
                    p.next_try = tokio::time::Instant::now() + ADDRESS_RETRY;
                }
                None => {
                    st.by_address[i].next_try = tokio::time::Instant::now() + ADDRESS_RETRY;
                }
            }
            continue;
        }
        if p.next_try > tokio::time::Instant::now() {
            continue;
        }
        let address = p.address.clone();
        let slot = p.result.clone();
        p.fetching = Some(tokio::spawn(async move {
            let r = async {
                let mut last = String::new();
                for a in crate::gwticket::resolve(&address).await? {
                    match crate::gwticket::fetch(a, TICKET_WAIT).await {
                        Ok(t) => return Ok((a, t)),
                        Err(e) => last = e,
                    }
                }
                Err(last)
            }
            .await;
            *slot.lock().expect("lock") = Some(r);
        }));
    }
}

/// The addresses for this node's ticket: those that answered the dial-back check, then
/// those it has not tried yet, then IPv6 ones that did not answer. A firewall lets
/// those through once this node dials out too, which a rendezvous makes it do.
fn ticket_endpoints(found: Vec<Endpoint>, checked: Option<&Checked>) -> Vec<Vec<u8>> {
    let mut v: Vec<(u8, Endpoint)> = found
        .into_iter()
        .filter_map(|e| {
            let rank = match (&e, checked) {
                (Endpoint::Relay(_), _) | (_, None) => 0,
                (Endpoint::Direct(a), Some(c)) if c.answered.contains(a) => 0,
                (Endpoint::Direct(a), Some(c)) if !c.tried.contains(a) => 1,
                (Endpoint::Direct(a), _) if a.is_ipv6() => 2,
                _ => return None,
            };
            Some((rank, e))
        })
        .collect();
    v.sort_by_key(|(rank, _)| *rank);
    v.iter()
        .take(am_catalog::MAX_ENDPOINTS)
        .map(|(_, e)| e.to_bytes())
        .collect()
}

/// Whether an address is one of the whole internet, not of one network.
fn is_global(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v) => {
            let [x, y, ..] = v.octets();
            let shared = x == 100 && (64..128).contains(&y);
            !(v.is_private() || v.is_link_local() || v.is_loopback() || shared)
        }
        IpAddr::V6(v) => v.segments()[0] & 0xe000 == 0x2000,
    }
}

/// How others reach this node from outside ([`SYNC_HOLDS`]), by the last check.
fn holds(checked: Option<&Checked>) -> u8 {
    checked
        .filter(|c| c.outside)
        .map_or(&[][..], |c| &c.answered)
        .iter()
        .filter(|a| is_global(a.ip()))
        .fold(0, |how, a| {
            how | if a.is_ipv4() { HOLDS_V4 } else { HOLDS_V6 }
        })
}

/// Whether a node with `theirs` as addresses is on the network of one with `ours`: they
/// share an IPv6 prefix. It would get past the firewall that stops others.
fn same_network(ours: &[SocketAddr], theirs: &[Endpoint]) -> bool {
    let prefix = |a: &SocketAddr| match a.ip() {
        IpAddr::V6(v) if is_global(a.ip()) => Some(v.octets()[..8].to_vec()),
        _ => None,
    };
    let ours: HashSet<Vec<u8>> = ours.iter().filter_map(prefix).collect();
    theirs.iter().any(|e| match e {
        Endpoint::Direct(a) => prefix(a).is_some_and(|p| ours.contains(&p)),
        Endpoint::Relay(_) => false,
    })
}

/// The port to announce on the DHT's public topic, if this node should: see
/// [`BackboneConfig::dht_announce`].
#[cfg(feature = "dht")]
fn announce_port(st: &State) -> Option<u16> {
    let interfaces: Vec<IpAddr> = match st.announce {
        Some(true) => return Some(st.port),
        Some(false) => return None,
        None => if_addrs::get_if_addrs()
            .unwrap_or_default()
            .iter()
            .map(if_addrs::Interface::ip)
            .collect(),
    };
    reached_port(
        &st.direct_candidates(),
        &st.public,
        &interfaces,
        st.checked.as_ref(),
    )
}

/// The port of a public IPv4 address of this node that others reach, or that no other
/// node has tried yet: the first nodes of a mesh have nobody to check them. An address
/// that a home router mapped does not count, because the ticket port is not mapped.
#[cfg(feature = "dht")]
fn reached_port(
    found: &[SocketAddr],
    public: &[SocketAddr],
    interfaces: &[IpAddr],
    checked: Option<&Checked>,
) -> Option<u16> {
    found
        .iter()
        .filter(|a| {
            // A neighbour on the same network reaches a private address too.
            public.contains(a) || (is_global(a.ip()) && interfaces.contains(&a.ip()))
        })
        .filter(|a| a.is_ipv4())
        .find(|a| checked.is_none_or(|c| c.answered.contains(a) || !c.tried.contains(a)))
        .map(SocketAddr::port)
}

/// Make this gateway's ticket again now and then: its checked endpoints and a few
/// gateways it is connected to.
fn make_ticket(st: &mut State, ctx: &DriverContext, now: Minutes) {
    if st.ticket_at.is_some_and(|t| t.elapsed() < TICKET_EVERY) {
        return;
    }
    st.ticket_at = Some(tokio::time::Instant::now());
    let endpoints = ticket_endpoints(st.candidates(), st.checked.as_ref());
    // Those that hold this node's mail. Without any, some that know the way to it.
    let mut peers: Vec<Key> = st.keepers.named().collect();
    let kept = !peers.is_empty();
    if !kept {
        peers = st
            .links
            .keys()
            .filter(|k| st.bb.connected(k))
            .take(am_catalog::ticket::MAX_TICKET_PEERS)
            .copied()
            .collect();
    }
    let before = st
        .ticket_slot
        .lock()
        .expect("lock")
        .as_ref()
        .and_then(|b| am_catalog::Ticket::decode(b).ok());
    let mut issued = now;
    if let Some(t) = before {
        // Others keep the newest ticket, by the minute.
        issued = now.max(t.issued);
        if kept && t.peers != peers {
            issued = now.max(t.issued + 1);
            st.tell_ticket = true;
        }
        #[cfg(feature = "dht")]
        if st.tell_ticket || t.endpoints != endpoints {
            if let Some(d) = st.dht.as_mut() {
                d.renew();
            }
        }
    }
    let position = ctx.gateway.lock().expect("lock").position;
    st.region = position.and_then(|[lat, lng]| Cell::from_lat_lng(lat, lng, Cell::REGION_RES).ok());
    #[cfg(feature = "dht")]
    if let Some(d) = st.dht.as_mut() {
        d.set_region(st.region);
    }
    let sk = SigningKey::from_bytes(&st.secret);
    let Ok(t) = am_catalog::TicketBody {
        key: st.me,
        issued,
        endpoints,
        peers,
        region: st.region,
    }
    .sign(|m| sk.sign(m).to_bytes()) else {
        return;
    };
    *st.ticket_slot.lock().expect("lock") = Some(t.encode());
    ctx.gateway.lock().expect("lock").ticket = crate::gwticket::to_text(&t);
}

/// Sign this gateway's backbone beacon for radio neighbours to carry, while serving.
fn make_beacon(st: &mut State, ctx: &DriverContext, serving: bool, now: Minutes) {
    if !serving {
        st.beacon_at = None;
        ctx.gateway.lock().expect("lock").beacon.clear();
        return;
    }
    if st.beacon_at.is_some_and(|t| t.elapsed() < BEACON_EVERY) {
        return;
    }
    st.beacon_at = Some(tokio::time::Instant::now());
    let endpoints: Vec<Vec<u8>> = if st.beacon_endpoints {
        let checked = st.checked.clone().unwrap_or_default();
        st.candidates()
            .into_iter()
            .filter(|e| match e {
                Endpoint::Direct(a) => st.checked.is_none() || checked.answered.contains(a),
                Endpoint::Relay(_) => true,
            })
            .map(|e| e.to_bytes())
            .filter(|e| e.len() <= am_catalog::MAX_ENDPOINT_LEN)
            .take(am_catalog::beacon::MAX_BEACON_ENDPOINTS)
            .collect()
    } else {
        Vec::new()
    };
    let sk = SigningKey::from_bytes(&st.secret);
    let Ok(b) = am_catalog::beacon::BeaconBody {
        key: st.me,
        issued: now,
        summary: st.summary(),
        endpoints,
    }
    .sign(|m| sk.sign(m).to_bytes()) else {
        return;
    };
    ctx.gateway.lock().expect("lock").beacon = b.encode();
}

/// Ways into the mesh that need no infrastructure: give some to the neighbours that ask,
/// make the invitation, and take in what neighbours and people gave this node.
async fn ways_in(st: &mut State, ctx: &DriverContext, now: Minutes) {
    let ways = st.ways();
    let wanted = st
        .alone_since
        .is_some_and(|t| t.elapsed() >= ASK_WAYS_AFTER);
    let (got, mut join) = {
        let mut g = ctx.gateway.lock().expect("lock");
        g.ways.clone_from(&ways);
        g.ways_wanted = wanted;
        (std::mem::take(&mut g.ways_in), g.join.take())
    };
    if let Ok(text) = std::fs::read_to_string(&st.join_path) {
        let _ = std::fs::remove_file(&st.join_path);
        join = Some(text);
    }
    for t in got {
        if let Ok(t) = am_catalog::Ticket::decode(&t) {
            tracing::info!(node = %short(&t.key), "a neighbour named a node to connect to");
            try_ticket(st, t, now);
        }
    }
    if let Some(text) = join {
        match crate::invite::Invitation::from_text(&text) {
            Ok(i) => {
                tracing::info!(
                    nodes = i.tickets.len(),
                    dht_nodes = i.dht.len(),
                    "taking an invitation"
                );
                #[cfg(feature = "dht")]
                if let (Some(d), false) = (&st.dht, i.dht.is_empty()) {
                    d.start_from(i.dht.iter().map(ToString::to_string).collect());
                }
                for t in i.tickets {
                    try_ticket(st, t, now);
                }
            }
            Err(e) => tracing::warn!(error = ?e, "not an invitation"),
        }
    }
    if st
        .invited
        .as_ref()
        .is_none_or(|(t, from)| *from != ways || t.elapsed() >= INVITE_EVERY)
    {
        make_invitation(st, ctx, ways).await;
    }
}

/// Dial the node that a neighbour's ticket or an invitation names. However old it is:
/// whoever gave it knows no newer one.
fn try_ticket(st: &mut State, t: am_catalog::Ticket, now: Minutes) {
    let key = t.key;
    if key == st.me {
        return;
    }
    if !st.note_ticket(t.clone(), None, now) && !st.tickets.contains_key(&key) {
        st.book.learn(key, t.endpoints.clone(), now);
    }
    if !st.bb.connected(&key) {
        start_rendezvous(st, key, true);
    }
}

async fn make_invitation(st: &mut State, ctx: &DriverContext, ways: Vec<Vec<u8>>) {
    let own = st.ticket_slot.lock().expect("lock").clone();
    let mut tickets: Vec<am_catalog::Ticket> = ways
        .iter()
        .chain(own.iter().filter(|o| !ways.contains(o)))
        .filter_map(|b| am_catalog::Ticket::decode(b).ok())
        .filter(|t| !t.endpoints.is_empty())
        .collect();
    tickets.truncate(crate::invite::MAX_TICKETS);
    #[cfg(feature = "dht")]
    let dht = match &st.dht {
        Some(d) => tokio::time::timeout(
            Duration::from_secs(1),
            crate::discovery::Dht::some_nodes(d.handle(), crate::invite::MAX_DHT_NODES),
        )
        .await
        .unwrap_or_default(),
        None => Vec::new(),
    };
    #[cfg(not(feature = "dht"))]
    let dht = Vec::new();
    st.invited = Some((tokio::time::Instant::now(), ways));
    let text = if tickets.is_empty() {
        String::new()
    } else {
        crate::invite::Invitation { tickets, dht }.to_text()
    };
    if std::fs::write(&st.invitation_path, &text).is_err() {
        tracing::debug!("could not save the invitation");
    }
    ctx.gateway.lock().expect("lock").invitation = text;
}

/// Take the beacons the router heard on radio. Each one's endpoints go in the address
/// book; one from a gateway we are not connected to, with a different view of the
/// backbone, shows a split, and that gateway is dialed at once, then again every
/// [`HEAL_RETRY`] while the split lasts (the internet between the parts may still be
/// cut, and the next beacon may be long in coming).
async fn take_beacons(st: &mut State, ctx: &DriverContext, now: Minutes) {
    let heard = std::mem::take(&mut ctx.gateway.lock().expect("lock").beacons_in);
    let ours = st.summary();
    for bytes in heard {
        let Ok(b) = am_catalog::beacon::Beacon::decode(&bytes) else {
            continue;
        };
        if b.key == st.me
            || b.issued > now.saturating_add(5)
            || now.saturating_sub(b.issued) > am_catalog::beacon::MAX_BEACON_AGE
        {
            continue;
        }
        st.beacons_heard += 1;
        st.book.learn(b.key, b.endpoints.clone(), now);
        if !b.shows_split(&ours, st.bb.connected(&b.key)) {
            continue;
        }
        match st.healing.get_mut(&b.key) {
            Some(h) => h.1 = h.1.max(b.issued),
            None => {
                st.splits_seen += 1;
                tracing::warn!(
                    gateway = %short(&b.key),
                    theirs = b.summary.count,
                    ours = ours.count,
                    minutes_old = now.saturating_sub(b.issued),
                    "a gateway heard over radio sees a different backbone; dialing it"
                );
                let long_ago = tokio::time::Instant::now()
                    .checked_sub(HEAL_RETRY)
                    .unwrap_or_else(tokio::time::Instant::now);
                st.healing.insert(b.key, (long_ago, b.issued));
            }
        }
    }
    let healed: Vec<Key> = st
        .healing
        .iter()
        .filter(|(k, (_, issued))| {
            st.bb.connected(k)
                || st.catalog.get(k).is_some()
                || now.saturating_sub(*issued) > am_catalog::beacon::MAX_BEACON_AGE
        })
        .map(|(k, _)| *k)
        .collect();
    for k in healed {
        st.healing.remove(&k);
    }
    let due: Vec<Key> = st
        .healing
        .iter()
        .filter(|(_, (tried, _))| tried.elapsed() >= HEAL_RETRY)
        .map(|(k, _)| *k)
        .collect();
    for key in due {
        if let Some(h) = st.healing.get_mut(&key) {
            h.0 = tokio::time::Instant::now();
        }
        start_rendezvous(st, key, true);
        let req = st.bb.rendezvous_request(key, now_unix(), REQUEST_SECS);
        send_request(st, &req).await;
    }
}

/// Answer ticket requests on `port`, over IPv6 and IPv4.
fn serve_tickets(
    port: u16,
    loopback: bool,
    slot: &Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    held: &crate::gwticket::HeldTickets,
    ctx: &DriverContext,
) {
    let addrs: [SocketAddr; 2] = if loopback {
        [
            SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
            SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
        ]
    } else {
        [
            SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)),
            SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port)),
        ]
    };
    for a in addrs {
        let sock = socket2::Socket::new(
            socket2::Domain::for_address(a),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .and_then(|s| {
            if a.is_ipv6() {
                s.set_only_v6(true)?;
            }
            s.set_nonblocking(true)?;
            s.bind(&a.into())?;
            Ok(s)
        })
        .and_then(|s| tokio::net::UdpSocket::from_std(s.into()));
        match sock {
            Ok(sock) => {
                let (slot, held) = (slot.clone(), held.clone());
                let cancel = ctx.cancel.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = cancel.cancelled() => {}
                        () = crate::gwticket::serve(sock, slot, held) => {}
                    }
                });
            }
            Err(e) => tracing::debug!(addr = %a, error = %e, "ticket responder not started"),
        }
    }
}

fn load_tofu(path: &std::path::Path) -> HashMap<String, String> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_tofu(map: &HashMap<String, String>, path: &std::path::Path) {
    if let Ok(text) = serde_json::to_string_pretty(map) {
        let _ = std::fs::write(path, text);
    }
}

/// One saved address book entry.
#[derive(Debug, Serialize, Deserialize)]
struct SavedEntry {
    key: String,
    endpoints: Vec<String>,
    seen: Minutes,
    #[serde(default)]
    reached: Option<Minutes>,
    #[serde(default)]
    since: Option<Minutes>,
    /// Home region (H3 index, hex), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    region: Option<String>,
}

fn load_book(path: &std::path::Path, cap: usize) -> AddressBook {
    let mut book = AddressBook::new(cap);
    let Ok(text) = std::fs::read_to_string(path) else {
        return book;
    };
    let Ok(saved) = serde_json::from_str::<Vec<SavedEntry>>(&text) else {
        tracing::warn!(path = %path.display(), "backbone address book unreadable; starting empty");
        return book;
    };
    let now = now_min();
    for e in saved {
        let Some(key) = am_host::util::unhex::<32>(&e.key) else {
            continue;
        };
        book.restore(
            key,
            BookEntry {
                endpoints: e.endpoints.into_iter().map(String::into_bytes).collect(),
                seen: e.seen,
                reached: e.reached,
                since: e.since.or(e.reached),
                fails: 0,
                next_try: now,
                pinned: false,
                region: e
                    .region
                    .as_deref()
                    .and_then(|r| Cell::parse(r).ok())
                    .and_then(|c| c.parent(Cell::REGION_RES)),
            },
        );
    }
    book.expire(now);
    book
}

fn save_book(book: &AddressBook, path: &std::path::Path) {
    let saved: Vec<SavedEntry> = book
        .iter()
        .map(|(k, e)| SavedEntry {
            key: hex(k),
            endpoints: e
                .endpoints
                .iter()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .collect(),
            seen: e.seen,
            reached: e.reached,
            since: e.since,
            region: e.region.map(|c| c.to_string()),
        })
        .collect();
    let Ok(text) = serde_json::to_string(&saved) else {
        return;
    };
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, text)
        .and_then(|()| std::fs::rename(&tmp, path))
        .is_err()
    {
        tracing::debug!(path = %path.display(), "could not save the backbone address book");
    }
}

async fn send_request(st: &State, req: &RendezvousRequest) {
    for k in st.links.keys() {
        if *k != req.to && st.bb.connected(k) {
            let _ = st.bb.send(k, &[], &Frame::Rendezvous(req.clone())).await;
        }
    }
}

fn check_reach(st: &mut State) {
    if let Some(c) = st.check_slot.lock().expect("lock").take() {
        st.checked = Some(c);
    }
    if st.checking.as_ref().is_some_and(|t| !t.is_finished()) {
        return;
    }
    let cands = st.direct_candidates();
    let due = st.checked_at.is_none_or(|t| {
        t.elapsed() > RECHECK || (t.elapsed() > RECHECK_MOVED && cands != st.checked_for)
    });
    // One on the same network says nothing of what others reach.
    let near = |k: &Key| same_network(&cands, &st.endpoints(k));
    let Some((near, peer)) = st
        .links
        .keys()
        .filter(|k| st.bb.connected(k))
        .map(|k| (near(k), *k))
        .min_by_key(|(near, _)| *near)
    else {
        return;
    };
    let better = !near
        && st.checked.as_ref().is_some_and(|c| !c.outside)
        && st.checked_at.is_none_or(|t| t.elapsed() > RECHECK_MOVED);
    if !due && !better {
        return;
    }
    st.checked_at = Some(tokio::time::Instant::now());
    let bb = st.bb.clone();
    let slot = st.check_slot.clone();
    st.checked_for.clone_from(&cands);
    st.checking = Some(tokio::spawn(async move {
        if let Ok(ok) = bb.check_reach(&peer, &[], &cands).await {
            let r = reach(&cands, &ok, &[], bb.relay_connected());
            *slot.lock().expect("lock") = Some(Checked {
                reach: r,
                answered: ok,
                tried: cands,
                outside: !near,
            });
        }
    }));
}

/// Publish this node's record when it is a gateway with a working uplink.
/// Returns whether it is serving, with the reason when not.
fn publish(st: &mut State, ctx: &DriverContext, now: Minutes) -> Result<(), String> {
    let uplink = st.links.keys().any(|k| st.bb.connected(k)) || st.bb.relay_connected();
    let (designated, position, egress) = {
        let mut g = ctx.gateway.lock().expect("lock");
        g.uplink = uplink;
        (g.designated, g.position, g.egress)
    };
    if !designated {
        return Err(if egress == 0 {
            "no radio".into()
        } else if position.is_none() {
            "this node does not know where it is (Gateways page)".into()
        } else if uplink {
            "switched off (router `gateway = false`)".into()
        } else {
            "no other node or relay reachable".into()
        });
    }
    let Some([lat, lng]) = position else {
        return Err("this node does not know where it is (Gateways page)".into());
    };
    if !uplink {
        return Err("no other node or relay reachable".into());
    }
    if egress == 0 {
        return Err("no radio to carry bundles from the backbone".into());
    }
    let fresh = st.published_at.is_some_and(|t| {
        t.elapsed() < Duration::from_secs(u64::from(am_catalog::DEFAULT_REFRESH) * 60)
    });
    if fresh && st.catalog.get(&st.me).is_some() {
        return Ok(());
    }
    let home = Cell::from_lat_lng(lat, lng, Cell::AREA_RES).map_err(|e| format!("{e:?}"))?;
    let region = home
        .parent(Cell::REGION_RES)
        .ok_or_else(|| "position has no region".to_owned())?;
    let checked = st.checked.clone().unwrap_or_default();
    let mut endpoints: Vec<Vec<u8>> = Vec::new();
    for e in st.candidates() {
        let keep = match &e {
            Endpoint::Direct(a) => st.checked.is_none() || checked.answered.contains(a),
            Endpoint::Relay(_) => true,
        };
        if keep && endpoints.len() < am_catalog::MAX_ENDPOINTS {
            endpoints.push(e.to_bytes());
        }
    }
    st.seq = st
        .seq
        .max(now_unix())
        .saturating_add(u64::from(st.seq != 0));
    let body = RecordBody {
        key: st.me,
        seq: st.seq,
        issued: now,
        expires: now + am_catalog::DEFAULT_TTL,
        home,
        regions: vec![region],
        egress: Egress(egress),
        reach: checked.reach,
        endpoints,
        credential: own_credential(&st.credential_path),
    };
    let sk = SigningKey::from_bytes(&st.secret);
    let rec = body
        .sign(|m| sk.sign(m).to_bytes())
        .map_err(|e| format!("record refused: {e:?}"))?;
    st.insert(rec, now)
        .map_err(|e| format!("own record refused: {e:?}"))?;
    st.published_at = Some(tokio::time::Instant::now());
    // Tell connected gateways at once.
    st.synced_at.clear();
    Ok(())
}

/// This node's addresses for display, with what the last dial-back check said of each
/// (an address the check did not reach is one `publish` leaves out).
fn own_endpoints(cands: &[Endpoint], checked: Option<&Checked>) -> Vec<EndpointView> {
    cands
        .iter()
        .map(|e| EndpointView {
            endpoint: String::from_utf8_lossy(&e.to_bytes()).into_owned(),
            answered: match (e, checked) {
                (Endpoint::Direct(a), Some(c)) => Some(c.answered.contains(a)),
                _ => None,
            },
        })
        .collect()
}

/// A `[[drivers.config.peers]]` block that another gateway pastes into its backbone
/// driver's configuration to use this node as a seed.
#[must_use]
pub fn peer_block(key_hex: &str, endpoints: &[String]) -> String {
    let eps: Vec<String> = endpoints.iter().map(|e| format!("{e:?}")).collect();
    format!(
        "[[drivers.config.peers]]\nkey = \"{key_hex}\"\nendpoints = [{}]\n",
        eps.join(", ")
    )
}

/// A ticket for the gateway with this node key seed and these endpoints (text forms;
/// unusable ones are left out), dated now, naming no other gateways.
#[must_use]
pub fn ticket_text(seed: &[u8; 32], endpoints: &[String]) -> Option<String> {
    let sk = SigningKey::from_bytes(seed);
    let endpoints: Vec<Vec<u8>> = endpoints
        .iter()
        .filter(|e| Endpoint::parse(e.as_bytes()).is_ok())
        .take(am_catalog::MAX_ENDPOINTS)
        .map(|e| e.as_bytes().to_vec())
        .collect();
    am_catalog::TicketBody {
        key: sk.verifying_key().to_bytes(),
        issued: now_min(),
        endpoints,
        peers: Vec::new(),
        region: None,
    }
    .sign(|m| sk.sign(m).to_bytes())
    .ok()
    .map(|t| crate::gwticket::to_text(&t))
}

/// This machine's addresses as backbone endpoints for `cfg`, best first, with its
/// relays last: what the driver would offer, worked out without running it (the
/// driver's own list, with the dial-back result, is on the Status page).
#[must_use]
pub fn local_endpoints(cfg: &BackboneConfig) -> Vec<String> {
    let mut v: Vec<Endpoint> = crate::netif::list()
        .into_iter()
        .filter(|i| i.up && !i.loopback)
        .flat_map(|i| i.addrs)
        .filter_map(|ip| parse_endpoint(&SocketAddr::new(ip, cfg.port).to_string(), false))
        .collect();
    v.extend(cfg.relays.iter().filter_map(|r| {
        Endpoint::parse(format!("relay:{}", r.trim_end_matches('/')).as_bytes()).ok()
    }));
    v.sort_by_key(Endpoint::preference);
    v.dedup();
    with_public(&cfg.public_addresses, v)
        .iter()
        .map(|e| String::from_utf8_lossy(&e.to_bytes()).into_owned())
        .collect()
}

/// Exits for the regions in `sought` that a gateway serves, and for the nearest others. Choosing
/// takes a pass over the catalog per region, and every exit is kept connected, so not for
/// all regions of a big mesh.
fn choose_exits(
    catalog: &Catalog,
    me: &Key,
    here: Option<Cell>,
    sought: &[u64],
    now: Minutes,
) -> Vec<ExitView> {
    let served: BTreeSet<u64> = catalog
        .iter()
        .filter(|e| e.record.key != *me)
        .flat_map(|e| e.record.regions.iter().map(|c| c.to_u64()))
        .collect();
    let pick = |region: Cell, p: Protection| -> [Option<[u8; 16]>; 2] {
        let ex = catalog.exits(region, p, false, 2, me, now);
        [
            ex.first().map(|e| node_id(&e.record.key)),
            ex.get(1).map(|e| node_id(&e.record.key)),
        ]
    };
    // A message for a region that no gateway serves waits until one does.
    let (wanted, mut near): (BTreeSet<u64>, Vec<u64>) = {
        let wanted: BTreeSet<u64> = sought
            .iter()
            .copied()
            .filter(|r| served.contains(r))
            .collect();
        let near = served.difference(&wanted).copied().collect();
        (wanted, near)
    };
    if near.len() > NEAREST_REGIONS {
        near.sort_by_cached_key(|r| {
            let d = here.and_then(|h| h.distance(Cell::from_u64(*r).ok()?));
            (d.unwrap_or(u32::MAX), *r)
        });
        near.truncate(NEAREST_REGIONS);
    }
    wanted
        .into_iter()
        .chain(near)
        .filter_map(|r| Cell::from_u64(r).ok())
        .map(|c| ExitView {
            region: c.to_u64(),
            sealed: pick(c, Protection::EndToEnd),
            open: pick(c, Protection::SignedOnly),
        })
        .collect()
}

fn share(
    st: &State,
    ctx: &DriverContext,
    now: Minutes,
    exits: Vec<ExitView>,
    serving: Result<(), String>,
) {
    let catalog = st
        .catalog
        .iter()
        .map(|e| GatewayView {
            key: hex(&e.record.key),
            home: format!("{:x}", e.record.home.to_u64()),
            regions: e
                .record
                .regions
                .iter()
                .map(|c| format!("{:x}", c.to_u64()))
                .collect(),
            reach: e.record.reach.0,
            egress: e.record.egress.0,
            org: e.org.map(|o| hex(&o)),
            credentialed: e.org.is_some(),
            connected: e.record.key == st.me || st.bb.connected(&e.record.key),
            expires_in_min: i64::from(e.record.expires) - i64::from(now),
        })
        .collect();
    let endpoints = own_endpoints(&st.candidates(), st.checked.as_ref());
    let mut g = ctx.gateway.lock().expect("lock");
    g.serving = serving.is_ok();
    g.endpoints = endpoints;
    g.detail = serving.err().unwrap_or_default();
    g.reach = st.checked.as_ref().map(|c| c.reach.0);
    g.catalog = catalog;
    g.records = st
        .catalog
        .iter()
        .map(|e| am_host::gateway::SharedRecord {
            bytes: e.record.encode(),
            org: e.org,
        })
        .collect();
    g.exits = exits;
}

async fn report(st: &mut State, ctx: &DriverContext) {
    let connected = st.links.len();
    let (serving, why) = {
        let g = ctx.gateway.lock().expect("lock");
        (g.serving, g.detail.clone())
    };
    let mut detail = format!(
        "{connected} gateways connected, {} in the catalog, {} people in the shared directory; {}",
        st.catalog.len(),
        ctx.directory.shared_len(),
        if serving {
            "serving as a gateway".to_owned()
        } else {
            format!("not serving: {why}")
        }
    );
    if let Some(c) = &st.checked {
        detail.push_str("; ");
        detail.push_str(&describe(c.reach));
    }
    let _ = write!(
        detail,
        "; {} node(s) hold mail for this one while it is offline",
        st.keepers.named().count()
    );
    if st.hold.unwrap_or_else(|| holds(st.checked.as_ref()) != 0) {
        let _ = write!(
            detail,
            "; holds mail for {} node(s) and {} without internet",
            st.held().count(),
            st.neighbours.ids().count()
        );
    }
    if st.splits_seen > 0 {
        let _ = write!(
            detail,
            "; {} radio beacon(s) heard, {} showed a gateway on another part of the backbone",
            st.beacons_heard, st.splits_seen
        );
    }
    if let Some(n) = &st.seed_reader.note {
        let _ = write!(detail, "; {n}");
    }
    #[cfg(feature = "dht")]
    if let Some(d) = &st.dht {
        let _ = write!(
            detail,
            "; DHT on{}, {} gateway ticket(s) found there",
            if d.announces() {
                ", announcing on the public gateway topic"
            } else {
                ""
            },
            d.found_count.load(std::sync::atomic::Ordering::Relaxed)
        );
    }
    match st.region {
        Some(r) => {
            let near = st.regional();
            let up = near.iter().filter(|k| st.bb.connected(k)).count();
            let _ = write!(
                detail,
                "; region {r}: {up} of {} nearest gateway(s) connected; {} ticket(s) held for peer exchange",
                near.len(),
                st.tickets.len()
            );
        }
        None => {
            let _ = write!(
                detail,
                "; no position, so no region for choosing regional peers; {} ticket(s) held for peer exchange",
                st.tickets.len()
            );
        }
    }
    let now = now_min();
    st.refused
        .retain(|_, x| now.saturating_sub(x.at) < am_catalog::DEFAULT_TTL);
    if let Some((k, r)) = st.refused.iter().next() {
        let _ = write!(
            detail,
            "; {} gateway record(s) refused, e.g. {}: {}",
            st.refused.len(),
            short(k),
            r.text()
        );
    }
    if !st.mismatch_logged.is_empty() {
        let _ = write!(
            detail,
            "; catalog differs from {} connected gateway(s) after reconciling (possible split or withheld records)",
            st.mismatch_logged.len()
        );
    }
    let mut status = DriverStatus::new(DriverState::Running, detail);
    status.peers = st
        .seeds
        .iter()
        .map(|(k, eps)| PeerStatus {
            address: short(k),
            resolved: eps
                .first()
                .map(|e| String::from_utf8(e.to_bytes()).unwrap_or_default()),
            state: if st.links.contains_key(k) {
                PeerState::Answering
            } else {
                PeerState::Waiting
            },
            node: Some(hex(k)),
            link: st.links.get(k).cloned(),
            detail: st
                .by_address
                .iter()
                .find(|p| p.key.as_ref() == Some(k))
                .map(|p| {
                    format!(
                        "key learned from {}: fingerprint {}; compare it with the other gateway's Status page",
                        p.address,
                        crate::gwticket::fingerprint(k)
                    )
                }),
        })
        .chain(st.by_address.iter().filter(|p| p.key.is_none()).map(|p| {
            PeerStatus {
                address: p.address.clone(),
                resolved: None,
                state: PeerState::Waiting,
                node: None,
                link: None,
                detail: Some(
                    p.problem
                        .clone()
                        .unwrap_or_else(|| "asking for its ticket".to_owned()),
                ),
            }
        }))
        .collect();
    if st.last_report.as_ref() != Some(&status) {
        st.last_report = Some(status.clone());
        ctx.sink.report(status).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A catalog of `n` gateways, each in a region of its own, and those regions.
    fn spread_out(n: u32) -> (Catalog, Vec<Cell>) {
        let now = now_min();
        let mut catalog = Catalog::new(am_catalog::Policy::default());
        let mut regions = Vec::new();
        for i in 0..n {
            let mut seed = [7; 32];
            seed[..4].copy_from_slice(&i.to_be_bytes());
            let sk = SigningKey::from_bytes(&seed);
            let (lat, lng) = (
                -60.0 + 3.0 * f64::from(i / 90),
                -178.0 + 3.9 * f64::from(i % 90),
            );
            let home = Cell::from_lat_lng(lat, lng, Cell::AREA_RES).unwrap();
            let region = home.parent(Cell::REGION_RES).unwrap();
            let rec = RecordBody {
                key: sk.verifying_key().to_bytes(),
                seq: 1,
                issued: now,
                expires: now + 30,
                home,
                regions: vec![region],
                egress: Egress::LICENCE_FREE,
                reach: am_catalog::Reach::default(),
                endpoints: vec![b"[2001:db8::7]:7400".to_vec()],
                credential: Vec::new(),
            }
            .sign(|m| sk.sign(m).to_bytes())
            .unwrap();
            catalog.insert(rec, now).unwrap();
            regions.push(region);
        }
        (catalog, regions)
    }

    #[test]
    fn a_big_mesh_has_exits_for_every_region_that_mail_waits_for() {
        let (catalog, regions) = spread_out(400);
        let now = now_min();
        let here = regions[0];
        let far = *regions.last().unwrap();
        let unserved = Cell::from_lat_lng(80.0, 0.0, Cell::REGION_RES).unwrap();
        let exits = |sought: &[u64]| choose_exits(&catalog, &[0; 32], Some(here), sought, now);
        let has = |v: &[ExitView], c: Cell| {
            v.iter()
                .any(|e| e.region == c.to_u64() && e.sealed[0].is_some())
        };
        // Without mail: the nearest ones only.
        let v = exits(&[]);
        assert_eq!(v.len(), NEAREST_REGIONS);
        assert!(has(&v, here) && has(&v, regions[1]) && !has(&v, far));
        // With mail for a far region, that one too; a region without a gateway has none.
        let v = exits(&[far.to_u64(), unserved.to_u64()]);
        assert_eq!(v.len(), NEAREST_REGIONS + 1);
        assert!(has(&v, far) && !has(&v, unserved));
        // More regions than the router could hold before.
        let all: Vec<u64> = regions.iter().map(|c| c.to_u64()).collect();
        let v = exits(&all);
        assert!(regions.iter().all(|r| has(&v, *r)));
    }

    #[test]
    fn a_refusal_names_the_clock_difference() {
        let r = Refusal {
            why: am_catalog::Refused::Time,
            ahead: Some(12),
            at: 0,
        };
        assert!(r.text().contains("12 min ahead"), "{}", r.text());
        assert!(r.text().contains("check both clocks"));
        let r = Refusal {
            why: am_catalog::Refused::Time,
            ahead: Some(-40),
            at: 0,
        };
        assert!(r.text().contains("already expired"), "{}", r.text());
    }

    #[test]
    fn peer_block_parses_back_as_a_peer() {
        let key = "ab".repeat(32);
        let eps = vec![
            "[2001:db8::7]:7400".to_owned(),
            "192.168.178.20:7400".to_owned(),
        ];
        let t: toml::Table = toml::from_str(&peer_block(&key, &eps)).unwrap();
        let peers = t["drivers"]["config"]["peers"].as_array().unwrap();
        let p: PeerConfig = peers[0].clone().try_into().unwrap();
        assert_eq!(p.key, key);
        assert_eq!(p.endpoints, eps);
        let Peer::Known { endpoints, .. } = parse_peer(&p, false).unwrap() else {
            panic!("not a known peer");
        };
        assert_eq!(endpoints.len(), 2);
    }

    #[test]
    fn a_peer_is_a_ticket_a_key_or_an_address() {
        let sk = SigningKey::from_bytes(&[6; 32]);
        let t = am_catalog::TicketBody {
            key: sk.verifying_key().to_bytes(),
            issued: 1,
            endpoints: vec![b"203.0.113.5:7400".to_vec()],
            peers: vec![[8; 32]],
            region: None,
        }
        .sign(|m| sk.sign(m).to_bytes())
        .unwrap();
        let from_ticket = PeerConfig {
            ticket: Some(crate::gwticket::to_text(&t)),
            ..PeerConfig::default()
        };
        assert_eq!(
            parse_peer(&from_ticket, false).unwrap(),
            Peer::Known {
                key: t.key,
                endpoints: vec![Endpoint::Direct("203.0.113.5:7400".parse().unwrap())],
                hints: vec![[8; 32]],
            }
        );
        let by_address = PeerConfig {
            address: Some("gw.example.org:7400".into()),
            ..PeerConfig::default()
        };
        assert_eq!(
            parse_peer(&by_address, false).unwrap(),
            Peer::Address("gw.example.org:7400".into())
        );
        // One form at a time, and an address needs its port.
        let both = PeerConfig {
            key: "ab".repeat(32),
            address: Some("203.0.113.5:7400".into()),
            ..PeerConfig::default()
        };
        assert!(parse_peer(&both, false).is_err());
        assert!(parse_peer(&PeerConfig::default(), false).is_err());
        let no_port = PeerConfig {
            address: Some("gw.example.org".into()),
            ..PeerConfig::default()
        };
        assert!(parse_peer(&no_port, false).is_err());
        let endpoints_alone = PeerConfig {
            endpoints: vec!["203.0.113.5:7400".into()],
            ticket: Some(crate::gwticket::to_text(&t)),
            ..PeerConfig::default()
        };
        assert!(parse_peer(&endpoints_alone, false).is_err());
    }

    #[test]
    fn own_credential_is_read_from_the_state_directory() {
        use am_trust::{CredentialBody, Role, RoleSet};
        let dir = std::env::temp_dir().join(format!(
            "am-bb-cred-{}",
            hex(&am_host::util::random_bytes::<8>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(CREDENTIAL_FILE);
        assert!(own_credential(&path).is_empty());
        std::fs::write(&path, "not hex").unwrap();
        assert!(own_credential(&path).is_empty());
        let issuer = SigningKey::from_bytes(&[7; 32]);
        let cred = CredentialBody {
            serial: [1; 8],
            issuer: issuer.verifying_key().to_bytes(),
            subject: [9; 32],
            subject_x25519: None,
            roles: RoleSet::of(&[Role::GatewayOperate]),
            incident: None,
            cells: Vec::new(),
            not_before: 0,
            not_after: u32::MAX,
            depth: 0,
            org: *b"TEST",
        }
        .sign(|m| issuer.sign(m).to_bytes())
        .unwrap();
        let text = format!(
            "{}\n",
            hex(&am_catalog::Credential::encode_chain(std::slice::from_ref(
                &cred
            )))
        );
        std::fs::write(&path, text).unwrap();
        assert_eq!(own_credential(&path), vec![cred]);
    }

    #[test]
    fn public_addresses_come_first_and_must_be_reachable() {
        let public: SocketAddr = "203.0.113.5:7400".parse().unwrap();
        let found = vec![
            Endpoint::Direct("[2001:db8::7]:7400".parse().unwrap()),
            Endpoint::Direct(public),
            Endpoint::Direct("172.17.0.2:7400".parse().unwrap()),
        ];
        let v = with_public(&[public], found.clone());
        assert_eq!(v.len(), 3);
        assert_eq!(v[0], Endpoint::Direct(public));
        assert_eq!(with_public(&[], found.clone()), found);

        let parse = |t: &str| BackboneDriver::from_config(&toml::from_str(t).unwrap());
        assert!(parse("public_addresses = ['203.0.113.5:7400']").is_ok());
        assert!(parse("public_addresses = ['127.0.0.1:7400']").is_err());
        assert!(parse("public_addresses = ['203.0.113.5']").is_err());
        let cfg: BackboneConfig =
            toml::from_str("public_addresses = ['203.0.113.5:7400']").unwrap();
        assert_eq!(local_endpoints(&cfg)[0], "203.0.113.5:7400");
    }

    #[test]
    fn own_endpoints_follow_the_dial_back_check() {
        let a: SocketAddr = "192.168.178.20:7400".parse().unwrap();
        let b: SocketAddr = "[2001:db8::7]:7400".parse().unwrap();
        let cands = vec![Endpoint::Direct(b), Endpoint::Direct(a)];
        let none = own_endpoints(&cands, None);
        assert!(none.iter().all(|e| e.answered.is_none()));
        assert_eq!(none[1].endpoint, "192.168.178.20:7400");
        let c = Checked {
            reach: Reach::default(),
            answered: vec![a],
            tried: vec![a, b],
            outside: true,
        };
        let v = own_endpoints(&cands, Some(&c));
        assert_eq!(v[0].answered, Some(false));
        assert_eq!(v[1].answered, Some(true));
    }

    #[test]
    fn a_ticket_keeps_addresses_that_may_still_work() {
        let e = |a: &str| Endpoint::Direct(a.parse().unwrap());
        let (v6, v4, new) = (
            e("[2001:db8::7]:7400"),
            e("198.51.100.7:7400"),
            e("203.0.113.9:7400"),
        );
        let found = vec![v6.clone(), v4.clone(), new.clone()];
        let bytes = |v: &[&Endpoint]| v.iter().map(|e| e.to_bytes()).collect::<Vec<_>>();
        assert_eq!(
            ticket_endpoints(found.clone(), None),
            bytes(&[&v6, &v4, &new])
        );
        // Behind a firewall and NAT, and one address is new since the check. The IPv6
        // address stays: a rendezvous opens the firewall.
        let c = Checked {
            tried: vec![
                "[2001:db8::7]:7400".parse().unwrap(),
                "198.51.100.7:7400".parse().unwrap(),
            ],
            outside: true,
            ..Checked::default()
        };
        assert_eq!(ticket_endpoints(found, Some(&c)), bytes(&[&new, &v6]));
    }

    #[cfg(feature = "dht")]
    #[test]
    fn only_a_node_that_others_can_reach_announces_itself() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let (open, lan, v6) = (
            a("198.51.100.7:7400"),
            a("192.168.1.7:7400"),
            a("[2001:db8::7]:7400"),
        );
        let ips = [open.ip(), lan.ip(), v6.ip()];
        let checked = |answered: &[SocketAddr]| Checked {
            answered: answered.to_vec(),
            tried: vec![open, lan, v6],
            outside: true,
            ..Checked::default()
        };
        // Nobody to check it yet, as for the first node of a mesh.
        assert_eq!(reached_port(&[v6, open], &[], &ips, None), Some(7400));
        assert_eq!(
            reached_port(&[open], &[], &ips, Some(&checked(&[open]))),
            Some(7400)
        );
        assert_eq!(
            reached_port(&[open], &[], &ips, Some(&checked(&[]))),
            None,
            "a firewall"
        );
        // A laptop at home, also when a neighbour on its own network reached it.
        assert_eq!(reached_port(&[v6, lan], &[], &ips, None), None);
        assert_eq!(
            reached_port(&[lan], &[], &ips, Some(&checked(&[lan]))),
            None
        );
        // An address that a home router mapped is not on an interface.
        assert_eq!(reached_port(&[open], &[], &[lan.ip()], None), None);
        // Unless the operator says that it reaches this node.
        assert_eq!(
            reached_port(&[open], &[open], &[lan.ip()], None),
            Some(7400)
        );
        // Asked for or refused by the operator.
        let cfg = |t: &str| toml::from_str::<BackboneConfig>(t).unwrap().dht_announce;
        assert_eq!(cfg(""), None);
        assert_eq!(cfg("dht_announce = false"), Some(false));
    }

    #[test]
    fn only_a_node_reached_from_outside_holds_mail() {
        let v4: SocketAddr = "203.0.113.5:7400".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::7]:7400".parse().unwrap();
        let lan: SocketAddr = "192.168.1.9:7400".parse().unwrap();
        let mut c = Checked {
            reach: Reach::UNKNOWN,
            answered: vec![lan],
            tried: vec![v4, v6, lan],
            outside: true,
        };
        assert_eq!(holds(None), 0);
        assert_eq!(holds(Some(&c)), 0);
        c.answered = vec![lan, v6];
        assert_eq!(holds(Some(&c)), HOLDS_V6);
        c.answered = vec![v4, v6];
        assert_eq!(holds(Some(&c)), HOLDS_V4 | HOLDS_V6);
        c.outside = false;
        assert_eq!(holds(Some(&c)), 0);
        let near = Endpoint::Direct("[2001:db8::8]:7400".parse().unwrap());
        let far = Endpoint::Direct("[2001:db8:1::8]:7400".parse().unwrap());
        assert!(same_network(&[v4, v6], &[near]));
        assert!(!same_network(&[v4, v6], &[far, Endpoint::Direct(v4)]));
    }
}
