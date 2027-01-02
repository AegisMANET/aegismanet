//! Router frames: what two `am-node` routers say to each other over any link.
//!
//! Every frame starts with a 36-byte header: `"AR"`, version, kind, sender node id, and
//! recipient node id (all zeroes for everyone on the link, so the same frames work on
//! point-to-point links such as a LAN peer and on shared media such as a radio channel).
//! Integers are big-endian. Frames larger than a link's MTU travel as [`Body::Frag`]
//! pieces and are joined again by [`Reassembly`].
//!
//! | Kind | Body |
//! | --- | --- |
//! | `Ident` | public key (32), session (4): "I am here and have no open contact with you" |
//! | `Hello` | session, flags (refresh, leaf, amateur, bridge, emergency, gateway, out of service), Bloom summary of held and delivered bundles, channels, signed tombstones, backbone predictability |
//! | `Bundle` | the signed part (originator key, sequence, destination, class, tier, protection, creation, lifetime, hop limit, payload, region hints), its Ed25519 signature, then the fields relays change (tier, copies, hops, crossed the backbone) |
//! | `Ack` | bundle id and what the receiver did with it |
//! | `Frag` | message number, index, count, piece |
//! | `Name` | public key (32), name length (1), name (UTF-8), Ed25519 signature (64): the sender's display name |
//! | `Beacon` | a gateway's signed backbone beacon (`am_catalog::beacon`), opaque |
//! | `Gateway` | one gateway's signed catalog record (`am_catalog::Record`), opaque: for the gateway map, on local links only |
//! | `Ways` | signed tickets of nodes on the internet, each after its length (2); empty: asks the recipient for some |
//! | `Receipts` | count (1), then delivery receipts (see below) |
//! | `Qsy` | slot (1), flags (1, bit 0: accepted, bit 1: table follows), slot table hash (4, if flagged): move to a working slot with the recipient, or (slot 0) back to the calling channel |
//!
//! This is the router's own framing until `am-wire` defines the mesh-wide bundle
//! format; the version byte lets the two coexist.
//!
//! Version 2 added the backbone fields: a hello ends with the sender's backbone
//! predictability, and a bundle ends with a flag byte (crossed the backbone, has a
//! destination region, has an origin region) and the regions present. The regions are
//! signed; a bundle without them is signed exactly as in version 1, and version 1
//! frames (and bundles saved by a version 1 router) still decode.
//!
//! `Name` is a later version 2 kind. A router that predates it drops the frame as an
//! unknown kind and carries on, so it needs no new version. The name is signed with the
//! node key, so a neighbour cannot give another node a name; it says nothing about
//! who runs the node, and names need not be unique.
//!
//! # Version 3: the compact format (issue 68)
//!
//! Version 3 is what a router sends. It reads versions 1 and 2 as before, so frames from
//! older routers and bundles stored by them still decode, but an older router cannot
//! read version 3. On a 1200 bit/s link with a 240-byte MTU a 100-byte chat message
//! now fits in one frame, where version 2 needed three.
//!
//! - **Header (12 bytes).** `"AR"`, version, kind, then the sender's and the
//!   recipient's *short ids*: the first 4 bytes of each node id (0 for everyone). A
//!   receiver maps a short id back to a node id from the stations it has heard with a
//!   key (`Ident`, a first `Hello`, `Name`); see [`Directory`]. When two stations on a
//!   link share a short id, frames from or to them set the kind's top bit
//!   ([`LONG_IDS`]) and carry full 16-byte ids, as in version 2.
//! - **Hello.** A first hello (not a refresh) carries the sender's public key, so the
//!   receiver can resolve its short id and check its bundles without the key in each.
//!   A hello ends with up to [`HELLO_VIEWS`] 4-byte view tags. If the last two are
//!   [`AREA_TAG`] and a packed cell, they give the sender's area instead (8 bytes). A
//!   router that predates this reads them as the tags of two views it does not know,
//!   which has no effect, so it needs no new version. In the same way [`HEARS_TAG`] or
//!   [`DEAF_TAG`] says whether the sender hears the addressed station on this link.
//! - **Bundle.** A flag byte says which optional fields follow; numbers are LEB128
//!   varints; creation is 4 bytes of seconds since the Unix epoch and lifetime is
//!   seconds; class and tier share no space with JSON any more. The originator's 32-byte
//!   key is left out when the originator is the sender of the frame, because the
//!   receiver already holds it from that contact; a receiver that does not acks
//!   [`AckStatus::UnknownKey`] and the sender sends it again with the key. The
//!   signature covers the same fields as before in a fixed layout under its own
//!   context, so relays still change only tier, copies and hops. A version 1 or 2
//!   bundle (from an older router's store) is carried whole behind flag
//!   [`BF_LEGACY`], because its signature is over its old bytes.
//! - **Ack.** Bundle id, then status in the low bits of a byte whose high bits say
//!   whether a bitmap of the pieces received (issue 65) or delivery receipts follow. The
//!   router sends the bitmap with [`AckStatus::Pieces`].
//! - **Delivery receipts.** Where an ack speaks for one hop, a [`WireReceipt`] proves to
//!   anyone who holds the bundle that its destination has it. Kind byte 0: a 16-byte
//!   secret whose check is in the bundle's payload. Kind byte 1, when the bundle carries
//!   no check: the bundle's id and the destination's key and signature. They follow an
//!   ack (count, then each) or go in a `Receipts` frame. Neither needs a seal.
//! - **Seal.** A frame may be sealed by its sender (issue 67): kind bit [`SEALED`],
//!   then a counter and a MAC tag or a signature before the body. See [`Sealing`].
//!   The router seals hellos, acks and slot moves.
//! - **Batch.** Several bundles for one neighbour in one frame (cut into pieces like any
//!   other if it is longer than the MTU), answered with one ack ([`AckStatus::Batch`])
//!   that gives a status for each: batch number (2 bytes), count, then each bundle's
//!   length and encoding. Sent on radio links only, and only to a neighbour whose
//!   hello carries [`BATCH_TAG`] in place of a view tag, so an older router never gets
//!   one; it reads the tag as one more view it does not know.
//! - **Frag.** Message number (2 bytes), index (1), count (1): 4 bytes, not 8.
//! - **Later fields.** A receiver skips bytes after the fields that it knows, in every
//!   frame and in each bundle of a batch, so a later version can add fields at the end
//!   and still be understood. The seal covers them too. `Beacon` and `Gateway` leave
//!   this to what they carry, and a `Frag` is all piece. A frame of a kind that the
//!   receiver does not know is dropped; an ack status it does not know is a no, and a
//!   receipt of a kind it does not know ends the list. Relays do not pass on later fields
//!   of a bundle: what must travel with a message goes in its payload, which is signed.
//!   (v0.2.0 does this for hellos only, v0.1.0 for no frame.)
//!
//! - **Summary salt.** The first later field of a hello, 1 byte: the salt its Bloom
//!   summary was hashed with (`dtn_core::bloom`), another in each hello, or 0 for the
//!   plain hash of v0.1.0. With it the sender also says that it reads salted summaries.
//!   A router without it knows the plain hash only, and would take a salted summary for
//!   an almost empty one, so while such a neighbour is in contact, hellos on its carrier
//!   use the plain hash.
//!
//! The bundle payload is the router's business, not this module's: the router writes
//! version 3 payloads in CBOR and version 1 and 2 payloads in JSON.

use am_crypto::{PUBLIC_LEN, SIGNATURE_LEN};

/// Frame magic.
pub const MAGIC: [u8; 2] = *b"AR";
/// Wire version.
pub const VERSION: u8 = 3;
/// Oldest wire version still read.
pub const MIN_VERSION: u8 = 1;
/// Header length in versions 1 and 2, and in version 3 with [`LONG_IDS`].
pub const HEADER: usize = 2 + 1 + 1 + 16 + 16;
/// Header length in version 3 with short ids.
pub const HEADER_SHORT: usize = 2 + 1 + 1 + 4 + 4;
/// `Frag` body header length in versions 1 and 2.
pub const FRAG_HEADER: usize = 4 + 2 + 2;
/// `Frag` body header length in version 3.
pub const FRAG_HEADER_V3: usize = 2 + 1 + 1;
/// Version 3 kind bit: the header carries full 16-byte node ids.
pub const LONG_IDS: u8 = 0x80;
/// Version 3 kind bit: the frame is sealed (issue 67): a counter and a MAC tag or a
/// signature follow the header. See [`Sealing`].
pub const SEALED: u8 = 0x40;
/// Most pieces one frame may be split into.
pub const MAX_PIECES: u16 = 128;
/// Recipient meaning "everyone on the link".
pub const EVERYONE: [u8; 16] = [0; 16];

const K_IDENT: u8 = 1;
const K_HELLO: u8 = 2;
const K_BUNDLE: u8 = 3;
const K_ACK: u8 = 4;
const K_FRAG: u8 = 5;
const K_NAME: u8 = 6;
const K_BEACON: u8 = 7;
const K_GATEWAY: u8 = 8;
const K_QSY: u8 = 9;
const K_BATCH: u8 = 10;
const K_RECEIPTS: u8 = 11;
const K_SHARED: u8 = 12;
const K_WAYS: u8 = 13;
/// Most delivery receipts in one frame.
pub const RECEIPTS_MAX: usize = dtn_core::RECEIPTS;
/// Most bundles read from one batch.
pub const BATCH_MAX: usize = 16;
/// Longest gateway record carried, in bytes (a record with a full credential chain is
/// under 3 KB).
pub const GATEWAY_MAX_BYTES: usize = 4096;
/// Longest list of tickets in one frame, in bytes.
pub const WAYS_MAX_BYTES: usize = 2048;
/// Longest backbone beacon carried, in bytes.
pub const BEACON_MAX_BYTES: usize = 320;

const BUNDLE_CONTEXT: &[u8] = b"aegismanet bundle v1";
const BUNDLE_CONTEXT_V2: &[u8] = b"aegismanet bundle v2";

const B_BACKBONED: u8 = 1;
const B_REGION: u8 = 2;
const B_FROM_REGION: u8 = 4;

const BUNDLE_CONTEXT_V3: &[u8] = b"aegismanet bundle v3";
/// Version 3 bundle flag: the originator's public key follows.
const BF_KEY: u8 = 0x01;
const BF_REGION: u8 = 0x02;
const BF_FROM_REGION: u8 = 0x04;
const BF_BACKBONED: u8 = 0x08;
const BF_CHANNEL: u8 = 0x10;
const BF_HOP_LIMIT: u8 = 0x20;
/// Version 3 bundle flag: the destination is the frame's recipient (not repeated).
const BF_DST_TO: u8 = 0x40;
/// Version 3 bundle flag: a version 1 or 2 bundle follows, in its own encoding.
pub const BF_LEGACY: u8 = 0x80;

/// Version 3 ack flag: a bitmap of the pieces received follows (length, bytes).
const AF_HAVE: u8 = 0x40;
/// Version 3 ack flag: delivery receipts follow (count, then each).
const AF_RECEIPTS: u8 = 0x80;
const AF_STATUS: u8 = 0x0f;
/// Longest piece bitmap in an ack: one bit per piece.
pub const HAVE_MAX_BYTES: usize = (MAX_PIECES as usize).div_ceil(8);

const RECEIPT_CONTEXT: &[u8] = b"aegismanet receipt v1";
const TOMB_CONTEXT: &[u8] = b"aegismanet cancel v1";
const SEAL_CONTEXT: &[u8] = b"aegismanet seal v1";
const NAME_CONTEXT: &[u8] = b"aegismanet name v1";
/// Longest name, in bytes.
pub const NAME_MAX_BYTES: usize = 255;

/// A decoded frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Sender node id.
    pub from: [u8; 16],
    /// Recipient node id, or [`EVERYONE`].
    pub to: [u8; 16],
    /// Content.
    pub body: Body,
}

/// Frame content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// Announce presence.
    Ident {
        /// Sender's public key.
        public: [u8; PUBLIC_LEN],
        /// Random per router start; a new value means the sender restarted.
        session: u32,
    },
    /// Contact start or refresh.
    Hello(WireHello),
    /// A bundle.
    Bundle(Box<WireBundle>),
    /// Version 3 only: one bundle for the station the frame is addressed to and for the
    /// others it names. Each answers with its own ack, the addressed station first and
    /// the others in the order named.
    Shared {
        /// The other stations' short ids, and the copies each may make (the bundle's own
        /// count is for the addressed station). At most [`ALSO_MAX`].
        also: Vec<(u32, u16)>,
        /// The bundle.
        bundle: Box<WireBundle>,
    },
    /// Version 3 only: several bundles for one neighbour, answered with one ack.
    Batch {
        /// Sender-local number, echoed in the ack.
        num: u16,
        /// The bundles, in order. The decoder gives an `Err` for one that cannot be
        /// read, with the status to answer; one is never sent.
        bundles: Vec<Result<WireBundle, AckStatus>>,
    },
    /// Receipt for a bundle.
    Ack {
        /// Originator node id.
        src: [u8; 16],
        /// Sequence number.
        seq: u32,
        /// Outcome.
        status: AckStatus,
        /// Version 3: which pieces of a fragmented bundle arrived, one bit per piece,
        /// lowest index in the lowest bit of the first byte (for selective repeat).
        /// With [`AckStatus::Batch`]: one status code per bundle.
        have: Option<Vec<u8>>,
        /// Version 3: proof that bundles named here have reached their destination
        /// (at most [`RECEIPTS_MAX`]).
        receipts: Vec<WireReceipt>,
    },
    /// Version 3 only: delivery receipts for bundles that the recipient still carries
    /// (at most [`RECEIPTS_MAX`]).
    Receipts(Vec<WireReceipt>),
    /// Version 3 only, made by the decoder, never sent: a bundle whose originator is
    /// the sender left its key out, and the receiver does not hold that key. The
    /// receiver answers [`AckStatus::UnknownKey`].
    NeedKey {
        /// The bundle's sequence number.
        seq: u32,
    },
    /// A piece of a larger frame.
    Frag {
        /// Sender-local message number.
        msg: u32,
        /// Piece index.
        index: u16,
        /// Number of pieces.
        count: u16,
        /// The piece.
        piece: Vec<u8>,
    },
    /// The sender's display name, signed with its node key.
    Name(WireName),
    /// A gateway's backbone beacon (`am_catalog::beacon`), from the gateway itself or
    /// carried by the sender. Opaque here; gateways verify it.
    Beacon(Vec<u8>),
    /// One gateway's signed catalog record (`am_catalog::Record`), handed on over local
    /// links for the gateway map. Opaque here; the router verifies it.
    Gateway(Vec<u8>),
    /// Tickets of nodes on the internet, for a neighbour that has internet but knows
    /// nobody there. Empty: the sender is such a one, and asks. Opaque here; the
    /// backbone driver checks them.
    Ways(Vec<u8>),
    /// Calling channel and working slots (issue 36): sent on the calling channel, a
    /// proposal (`ok` false) to move the exchange with the recipient to `slot`, or the
    /// recipient's answer (`ok` true: both move). `slot` 0 says "not now" to a
    /// proposal, or, sent on the slot, "done, back to the calling channel".
    Qsy {
        /// Working slot, 1 or more; 0 for the calling channel.
        slot: u8,
        /// An acceptance rather than a proposal.
        ok: bool,
        /// Hash of the sender's slot table (see `slot_table_hash` in the router), in
        /// proposals and acceptances, so two stations only move when their slot
        /// numbers name the same frequencies (issue 70). Flags bit 1, then 4 bytes.
        table: Option<u32>,
    },
}

/// What a receiver did with a bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckStatus {
    /// Taken: delivered here or stored for forwarding.
    Accepted,
    /// Already held or delivered.
    Duplicate,
    /// Refused (store full, cancelled, a leaf that carries nothing).
    Rejected,
    /// Arrived expired.
    Expired,
    /// Signature or encoding invalid.
    Invalid,
    /// Version 3: the bundle left out its originator's key and the receiver does not
    /// hold it; send it again with the key.
    UnknownKey,
    /// Version 3, not a receipt for a bundle: a report on a fragmented frame that has
    /// not arrived whole (selective repeat, issue 65). `src` is the frame's sender,
    /// `seq` its message number, and `have` the pieces held; the sender sends the
    /// others again.
    Pieces,
    /// Version 3: the receipt for a batch. `src` is the batch's sender, `seq` its
    /// number, and `have` one status code per bundle, in order.
    Batch,
}

impl AckStatus {
    /// The sender's copy has done its job on this hop.
    #[must_use]
    pub const fn taken(self) -> bool {
        matches!(self, Self::Accepted | Self::Duplicate)
    }

    /// The code on the wire.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Accepted => 0,
            Self::Duplicate => 1,
            Self::Rejected => 2,
            Self::Expired => 3,
            Self::Invalid => 4,
            Self::UnknownKey => 5,
            Self::Pieces => 6,
            Self::Batch => 7,
        }
    }

    /// The status with this code.
    #[must_use]
    pub const fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            0 => Self::Accepted,
            1 => Self::Duplicate,
            2 => Self::Rejected,
            3 => Self::Expired,
            4 => Self::Invalid,
            5 => Self::UnknownKey,
            6 => Self::Pieces,
            7 => Self::Batch,
            _ => return None,
        })
    }
}

/// Hello content.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WireHello {
    /// Sender's session.
    pub session: u32,
    /// Version 3: the sender's public key, in a first hello (not a refresh).
    pub public: Option<[u8; PUBLIC_LEN]>,
    /// A periodic refresh on an open contact.
    pub refresh: bool,
    /// The sender is a leaf.
    pub leaf: bool,
    /// Sender holds an amateur licence (self-declared, amateur profile active).
    pub amateur: bool,
    /// Sender is a Mode 2 bridge.
    pub bridge: bool,
    /// Sender is in emergency mode.
    pub emergency: bool,
    /// Sender says it is an internet gateway (a backbone "super node"). Unverified: a
    /// claim until gateway credentials are exchanged over radio.
    pub gateway: bool,
    /// A designated gateway that is not serving now (no uplink, or no published
    /// record): neighbours list it but do not hand it distant bundles.
    pub out_of_service: bool,
    /// The sender's backbone predictability, 0 to 255 for 0 to 1 (gateways send 255).
    pub backbone_p: u8,
    /// Bloom summary bytes.
    pub summary: Vec<u8>,
    /// Version 3: the salt the summary was hashed with, 0 for the plain hash. `None`
    /// from a router that reads the plain hash only (v0.1.0).
    pub salt: Option<u8>,
    /// Channels the sender subscribes to.
    pub channels: Vec<u32>,
    /// Cancels the sender knows of.
    pub tombstones: Vec<WireTombstone>,
    /// Tags of the backbone views whose beacons the sender carries (at most
    /// [`HELLO_VIEWS`]), so that neighbours hand it only beacons of other views.
    pub views: Vec<[u8; 4]>,
    /// Version 3: the area (a cell at resolution 5, about 17 km across) a serving
    /// gateway says it is in. It takes the room of two view tags.
    pub area: Option<am_geo::Cell>,
    /// Version 3: the sender reads batches ([`Body::Batch`]). It takes the room of one
    /// view tag.
    pub batches: bool,
    /// Version 3, in a hello to one station on a link with per-contact hellos: whether
    /// the sender hears that station on this link. `None` from a router that predates
    /// it, and on radio channels. It takes the room of one view tag.
    pub hears: Option<bool>,
}

/// Most view tags in a hello.
pub const HELLO_VIEWS: usize = 4;
/// In place of a view tag in a hello: the next and last one is the sender's area.
pub const AREA_TAG: [u8; 4] = *b"area";
/// In place of a view tag in a hello: the sender reads batches and frames for several
/// stations.
pub const BATCH_TAG: [u8; 4] = *b"bshr";
/// In place of a view tag in a hello: the sender hears the station it is addressed to on
/// this link.
pub const HEARS_TAG: [u8; 4] = *b"hear";
/// In place of a view tag in a hello: it does not.
pub const DEAF_TAG: [u8; 4] = *b"deaf";
/// Most stations besides the one it is addressed to that a [`Body::Shared`] names.
pub const ALSO_MAX: usize = 3;

/// The bits of an H3 index that every cell at [`am_geo::Cell::AREA_RES`] shares: mode 1,
/// resolution 5, and the unused digits 6 to 15 all set.
const AREA_BITS: u64 = 0x0850_0000_3fff_ffff;

/// A cell at [`am_geo::Cell::AREA_RES`] in 4 bytes: its base cell and five digits (22
/// bits). `None` at another resolution.
fn pack_area(c: am_geo::Cell) -> Option<[u8; 4]> {
    let v = u32::try_from((c.to_u64() & !AREA_BITS) >> 30).ok()?;
    (c.resolution() == am_geo::Cell::AREA_RES).then(|| v.to_be_bytes())
}

/// The cell [`pack_area`] packed; `None` if the bytes name none.
fn unpack_area(b: [u8; 4]) -> Option<am_geo::Cell> {
    let v = u64::from(u32::from_be_bytes(b));
    if v >> 22 != 0 {
        return None;
    }
    am_geo::Cell::from_u64(AREA_BITS | v << 30).ok()
}

/// A node's signed display name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireName {
    /// The node's public key (its first 16 bytes are the node id).
    pub public: [u8; PUBLIC_LEN],
    /// The name, at most [`NAME_MAX_BYTES`] bytes of UTF-8.
    pub name: String,
    /// The node's signature.
    pub sig: [u8; SIGNATURE_LEN],
}

impl WireName {
    /// Bytes the node signs.
    #[must_use]
    pub fn signed_bytes(public: &[u8; PUBLIC_LEN], name: &str) -> Vec<u8> {
        let mut w = NAME_CONTEXT.to_vec();
        w.extend_from_slice(public);
        w.extend_from_slice(name.as_bytes());
        w
    }

    /// Sign `name` with `key`.
    #[must_use]
    pub fn sign(key: &am_crypto::NodeKey, name: &str) -> Self {
        let public = key.public();
        Self {
            sig: key.sign(&Self::signed_bytes(&public, name)),
            public,
            name: name.to_string(),
        }
    }

    /// The signature is good.
    #[must_use]
    pub fn verify(&self) -> bool {
        am_crypto::verify(
            &self.public,
            &Self::signed_bytes(&self.public, &self.name),
            &self.sig,
        )
    }
}

/// A signed cancel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireTombstone {
    /// Originator's public key (its first 16 bytes are the bundle's source id).
    pub public: [u8; PUBLIC_LEN],
    /// Bundle sequence number.
    pub seq: u32,
    /// When the cancel lapses, ms since the Unix epoch.
    pub expires_ms: u64,
    /// Originator's signature.
    pub sig: [u8; SIGNATURE_LEN],
}

impl WireTombstone {
    /// Bytes the originator signs.
    #[must_use]
    pub fn signed_bytes(public: &[u8; PUBLIC_LEN], seq: u32, expires_ms: u64) -> Vec<u8> {
        let mut w = TOMB_CONTEXT.to_vec();
        w.extend_from_slice(public);
        w.extend_from_slice(&seq.to_be_bytes());
        w.extend_from_slice(&expires_ms.to_be_bytes());
        w
    }

    /// Whether the signature is the originator's.
    #[must_use]
    pub fn verify(&self) -> bool {
        am_crypto::verify(
            &self.public,
            &Self::signed_bytes(&self.public, self.seq, self.expires_ms),
            &self.sig,
        )
    }

    /// The cancelled bundle's source node id.
    #[must_use]
    pub fn src(&self) -> [u8; 16] {
        am_crypto::node_id_of(&self.public)
    }
}

/// Proof that a bundle reached the node it was for. Anyone who holds the bundle can
/// check it, and no node in between can make it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireReceipt {
    /// The secret whose check ([`am_crypto::receipt_check`]) is in the bundle's payload.
    /// It names the bundle by itself.
    Secret([u8; am_crypto::RECEIPT_LEN]),
    /// The destination's signature, for a bundle without a check: its originator did not
    /// hold the destination's key yet.
    Signed {
        /// The bundle's originator.
        src: [u8; 16],
        /// The bundle's sequence number.
        seq: u32,
        /// The destination's public key.
        public: [u8; PUBLIC_LEN],
        /// Its signature.
        sig: [u8; SIGNATURE_LEN],
    },
}

impl WireReceipt {
    /// Bytes the destination signs.
    #[must_use]
    pub fn signed_bytes(src: &[u8; 16], seq: u32) -> Vec<u8> {
        let mut w = RECEIPT_CONTEXT.to_vec();
        w.extend_from_slice(src);
        w.extend_from_slice(&seq.to_be_bytes());
        w
    }

    /// The receipt of the destination, whose key is `key`, for bundle `seq` of `src`.
    #[must_use]
    pub fn sign(key: &am_crypto::NodeKey, src: [u8; 16], seq: u32) -> Self {
        Self::Signed {
            src,
            seq,
            public: key.public(),
            sig: key.sign(&Self::signed_bytes(&src, seq)),
        }
    }

    /// Bytes on the wire (at most, for a signed one).
    #[must_use]
    pub const fn wire_len(&self) -> usize {
        match self {
            Self::Secret(_) => 1 + am_crypto::RECEIPT_LEN,
            Self::Signed { .. } => 1 + 16 + 5 + PUBLIC_LEN + SIGNATURE_LEN,
        }
    }

    fn put(&self, w: &mut Vec<u8>) {
        match self {
            Self::Secret(s) => {
                w.push(0);
                w.extend_from_slice(s);
            }
            Self::Signed {
                src,
                seq,
                public,
                sig,
            } => {
                w.push(1);
                w.extend_from_slice(src);
                put_var(w, u64::from(*seq));
                w.extend_from_slice(public);
                w.extend_from_slice(sig);
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Option<Self> {
        Some(match r.u8()? {
            0 => Self::Secret(r.arr()?),
            1 => Self::Signed {
                src: r.arr()?,
                seq: u32::try_from(r.var()?).ok()?,
                public: r.arr()?,
                sig: r.arr()?,
            },
            _ => return None,
        })
    }
}

fn put_receipts(w: &mut Vec<u8>, receipts: &[WireReceipt]) {
    let n = receipts.len().min(RECEIPTS_MAX);
    w.push(u8::try_from(n).unwrap_or(0));
    for x in &receipts[..n] {
        x.put(w);
    }
}

/// The receipts up to the first of a kind that this version does not know: how long that
/// one is, and so where the next begins, cannot be told.
fn read_receipts(r: &mut Reader<'_>) -> Option<Vec<WireReceipt>> {
    let n = usize::from(r.u8()?);
    if n == 0 || n > RECEIPTS_MAX {
        return None;
    }
    let mut out = Vec::new();
    for _ in 0..n {
        if r.0.first().is_some_and(|kind| *kind > 1) {
            r.0 = &[];
            break;
        }
        out.push(WireReceipt::read(r)?);
    }
    Some(out)
}

/// The other stations a [`Body::Shared`] names.
fn read_also(r: &mut Reader<'_>) -> Option<Vec<(u32, u16)>> {
    let n = usize::from(r.u8()?);
    if n == 0 || n > ALSO_MAX {
        return None;
    }
    (0..n)
        .map(|_| Some((r.u32()?, u16::try_from(r.var()?).ok()?)))
        .collect()
}

/// Whether `piece`, the first piece of a longer frame, begins a [`Body::Shared`] that
/// names the station `me` besides the one it is addressed to.
#[must_use]
pub fn shares_with(piece: &[u8], me: u32) -> bool {
    let named = || {
        let mut r = Reader(piece);
        if r.arr::<2>()? != MAGIC || r.u8()? != VERSION {
            return None;
        }
        let k = r.u8()?;
        if k & !LONG_IDS != K_SHARED {
            return None;
        }
        r.take(if k & LONG_IDS != 0 { 32 } else { 8 })?;
        read_also(&mut r)
    };
    named().is_some_and(|also| also.iter().any(|(s, _)| *s == me))
}

/// Where a bundle goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireDst {
    /// One node.
    Node([u8; 16]),
    /// A channel.
    Channel(u32),
}

/// A bundle on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireBundle {
    /// Originator's public key.
    pub public: [u8; PUBLIC_LEN],
    /// Originator's sequence number.
    pub seq: u32,
    /// Destination.
    pub dst: WireDst,
    /// Message class code.
    pub class: u8,
    /// Tier the originator gave it.
    pub orig_tier: u8,
    /// Protection code.
    pub protection: u8,
    /// Creation, ms since the Unix epoch.
    pub created_ms: u64,
    /// Lifetime from creation, ms.
    pub lifetime_ms: u64,
    /// Most hops (0 = no limit).
    pub hop_limit: u8,
    /// Payload.
    pub payload: Vec<u8>,
    /// Region hint: the H3 resolution-3 cell where the destination is believed to be.
    pub region: Option<u64>,
    /// The originator's own region when it sent the bundle, so a reply can find it.
    pub from_region: Option<u64>,
    /// Originator's signature over the fields above.
    pub sig: [u8; SIGNATURE_LEN],
    /// Current tier (relays may lower it, never raise it above `orig_tier`).
    pub tier: u8,
    /// Replication tokens carried by this copy.
    pub copies: u16,
    /// Hops travelled.
    pub hops: u8,
    /// Crossed the backbone (set by the gateway that sent it over; never cleared).
    pub backboned: bool,
    /// Which encoding the signature is over.
    pub form: Form,
}

/// The encoding a bundle was signed in. A bundle keeps its form for life, because its
/// signature is over that form's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Form {
    /// Version 1 or 2: millisecond times, JSON payload.
    Legacy,
    /// Version 3: second times, CBOR payload (see the module notes). Creation and
    /// lifetime must be whole seconds.
    #[default]
    V3,
}

impl WireBundle {
    /// The originator's node id.
    #[must_use]
    pub fn src(&self) -> [u8; 16] {
        am_crypto::node_id_of(&self.public)
    }

    fn put_signed(&self, w: &mut Vec<u8>) {
        w.extend_from_slice(&self.public);
        w.extend_from_slice(&self.seq.to_be_bytes());
        match self.dst {
            WireDst::Node(n) => {
                w.push(0);
                w.extend_from_slice(&n);
            }
            WireDst::Channel(c) => {
                w.push(1);
                w.extend_from_slice(&c.to_be_bytes());
            }
        }
        w.extend_from_slice(&[self.class, self.orig_tier, self.protection]);
        w.extend_from_slice(&self.created_ms.to_be_bytes());
        w.extend_from_slice(&self.lifetime_ms.to_be_bytes());
        w.push(self.hop_limit);
        w.extend_from_slice(
            &u32::try_from(self.payload.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        w.extend_from_slice(&self.payload);
    }

    /// Bytes the originator signs. In the legacy form without region hints, the version
    /// 1 bytes.
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        if self.form == Form::V3 {
            return self.signed_bytes_v3();
        }
        if self.region.is_none() && self.from_region.is_none() {
            let mut w = BUNDLE_CONTEXT.to_vec();
            self.put_signed(&mut w);
            return w;
        }
        let mut w = BUNDLE_CONTEXT_V2.to_vec();
        self.put_signed(&mut w);
        w.extend_from_slice(&self.region.unwrap_or(0).to_be_bytes());
        w.extend_from_slice(&self.from_region.unwrap_or(0).to_be_bytes());
        w
    }

    /// Sign with the originator's key (whose public key must be `self.public`).
    pub fn sign(&mut self, key: &am_crypto::NodeKey) {
        self.sig = key.sign(&self.signed_bytes());
    }

    /// Whether the signature is the originator's.
    #[must_use]
    pub fn verify(&self) -> bool {
        am_crypto::verify(&self.public, &self.signed_bytes(), &self.sig)
    }

    /// Version 3 signed bytes: a fixed layout, independent of how the fields are packed
    /// on the wire.
    fn signed_bytes_v3(&self) -> Vec<u8> {
        let mut w = BUNDLE_CONTEXT_V3.to_vec();
        w.extend_from_slice(&self.public);
        w.extend_from_slice(&self.seq.to_be_bytes());
        match self.dst {
            WireDst::Node(n) => {
                w.push(0);
                w.extend_from_slice(&n);
            }
            WireDst::Channel(c) => {
                w.push(1);
                w.extend_from_slice(&c.to_be_bytes());
            }
        }
        w.extend_from_slice(&[self.class, self.orig_tier, self.protection]);
        w.extend_from_slice(&secs(self.created_ms).to_be_bytes());
        w.extend_from_slice(&secs(self.lifetime_ms).to_be_bytes());
        w.push(self.hop_limit);
        w.push(u8::from(self.region.is_some()) | u8::from(self.from_region.is_some()) << 1);
        w.extend_from_slice(&self.region.unwrap_or(0).to_be_bytes());
        w.extend_from_slice(&self.from_region.unwrap_or(0).to_be_bytes());
        w.extend_from_slice(
            &u32::try_from(self.payload.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        w.extend_from_slice(&self.payload);
        w
    }

    /// Encode in version 3 (a legacy-form bundle is wrapped behind [`BF_LEGACY`]).
    /// With `with_key` false the originator's key is left out; the reader must then
    /// know it (it is the frame's sender). This, with the key, is the on-disk format.
    #[must_use]
    pub fn encode_v3(&self, with_key: bool) -> Vec<u8> {
        self.encode_v3_to(with_key, None)
    }

    /// [`WireBundle::encode_v3`], leaving the destination out when it is `recipient`,
    /// the node the frame is addressed to.
    pub(crate) fn encode_v3_to(&self, with_key: bool, recipient: Option<[u8; 16]>) -> Vec<u8> {
        if self.form == Form::Legacy {
            let mut w = vec![BF_LEGACY];
            w.extend_from_slice(&self.encode());
            return w;
        }
        let mut w = Vec::with_capacity(self.payload.len() + 120);
        let dst_to = matches!(self.dst, WireDst::Node(n) if Some(n) == recipient);
        let mut flags = 0;
        for (on, bit) in [
            (with_key, BF_KEY),
            (dst_to, BF_DST_TO),
            (self.region.is_some(), BF_REGION),
            (self.from_region.is_some(), BF_FROM_REGION),
            (self.backboned, BF_BACKBONED),
            (matches!(self.dst, WireDst::Channel(_)), BF_CHANNEL),
            (self.hop_limit != 0, BF_HOP_LIMIT),
        ] {
            if on {
                flags |= bit;
            }
        }
        w.push(flags);
        if with_key {
            w.extend_from_slice(&self.public);
        }
        put_var(&mut w, u64::from(self.seq));
        match self.dst {
            WireDst::Node(_) if dst_to => {}
            WireDst::Node(n) => w.extend_from_slice(&n),
            WireDst::Channel(c) => put_var(&mut w, u64::from(c)),
        }
        w.extend_from_slice(&[self.class, self.orig_tier, self.protection]);
        w.extend_from_slice(&secs(self.created_ms).to_be_bytes());
        put_var(&mut w, u64::from(secs(self.lifetime_ms)));
        if self.hop_limit != 0 {
            w.push(self.hop_limit);
        }
        put_var(&mut w, self.payload.len() as u64);
        w.extend_from_slice(&self.payload);
        for r in [self.region, self.from_region].into_iter().flatten() {
            w.extend_from_slice(&r.to_be_bytes());
        }
        w.extend_from_slice(&self.sig);
        w.push(self.tier);
        put_var(&mut w, u64::from(self.copies));
        w.push(self.hops);
        w
    }

    /// Decode a bundle encoded by [`WireBundle::encode_v3`] with its key.
    #[must_use]
    pub fn decode_v3(b: &[u8]) -> Option<Self> {
        let mut r = Reader(b);
        let out = Self::read_v3_or_need_key(&mut r, None, None)?.ok()?;
        r.0.is_empty().then_some(out)
    }

    /// Read a version 3 bundle; `sender_key` stands in for a key left out, and
    /// `recipient` for a destination left out. `Err(seq)` when the key was left out and
    /// `sender_key` is `None`.
    fn read_v3_or_need_key(
        r: &mut Reader<'_>,
        sender_key: Option<[u8; PUBLIC_LEN]>,
        recipient: Option<[u8; 16]>,
    ) -> Option<Result<Self, u32>> {
        let flags = r.u8()?;
        if flags == BF_LEGACY {
            let rest = r.0;
            r.0 = &[];
            return Some(Ok(Self::decode(rest)?));
        }
        if flags
            & !(BF_KEY
                | BF_REGION
                | BF_FROM_REGION
                | BF_BACKBONED
                | BF_CHANNEL
                | BF_HOP_LIMIT
                | BF_DST_TO)
            != 0
            || flags & (BF_CHANNEL | BF_DST_TO) == BF_CHANNEL | BF_DST_TO
        {
            return None;
        }
        let public = if flags & BF_KEY != 0 {
            Some(r.arr::<PUBLIC_LEN>()?)
        } else {
            sender_key
        };
        let seq = u32::try_from(r.var()?).ok()?;
        let Some(public) = public else {
            // Skip the rest: the caller only needs the sequence number.
            r.0 = &[];
            return Some(Err(seq));
        };
        let dst = if flags & BF_CHANNEL != 0 {
            WireDst::Channel(u32::try_from(r.var()?).ok()?)
        } else if flags & BF_DST_TO != 0 {
            WireDst::Node(recipient?)
        } else {
            WireDst::Node(r.arr()?)
        };
        let class = r.u8()?;
        let orig_tier = r.u8()?;
        let protection = r.u8()?;
        let created_ms = u64::from(r.u32()?) * 1000;
        let lifetime_ms = u64::from(u32::try_from(r.var()?).ok()?) * 1000;
        let hop_limit = if flags & BF_HOP_LIMIT != 0 {
            r.u8()?
        } else {
            0
        };
        let len = usize::try_from(r.var()?).ok()?;
        let payload = r.take(len)?.to_vec();
        let mut hint = |bit: u8| -> Option<Option<u64>> {
            if flags & bit == 0 {
                return Some(None);
            }
            Some(Some(r.u64()?))
        };
        let region = hint(BF_REGION)?;
        let from_region = hint(BF_FROM_REGION)?;
        let sig = r.arr::<SIGNATURE_LEN>()?;
        let tier = r.u8()?;
        let copies = u16::try_from(r.var()?).ok()?;
        let hops = r.u8()?;
        Some(Ok(Self {
            public,
            seq,
            dst,
            class,
            orig_tier,
            protection,
            created_ms,
            lifetime_ms,
            hop_limit,
            payload,
            region,
            from_region,
            sig,
            tier,
            copies,
            hops,
            backboned: flags & BF_BACKBONED != 0,
            form: Form::V3,
        }))
    }

    /// Encode in the legacy (version 1 and 2) layout: the on-disk format of routers
    /// before version 3, and how a legacy-form bundle travels inside a version 3 frame.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Vec::with_capacity(self.payload.len() + 160);
        self.put_signed(&mut w);
        w.extend_from_slice(&self.sig);
        w.push(self.tier);
        w.extend_from_slice(&self.copies.to_be_bytes());
        w.push(self.hops);
        let mut flags = 0;
        for (on, bit) in [
            (self.backboned, B_BACKBONED),
            (self.region.is_some(), B_REGION),
            (self.from_region.is_some(), B_FROM_REGION),
        ] {
            if on {
                flags |= bit;
            }
        }
        w.push(flags);
        for r in [self.region, self.from_region].into_iter().flatten() {
            w.extend_from_slice(&r.to_be_bytes());
        }
        w
    }

    /// Decode a bundle encoded by [`WireBundle::encode`].
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Reader(b);
        let out = Self::read(&mut r)?;
        r.0.is_empty().then_some(out)
    }

    fn read(r: &mut Reader<'_>) -> Option<Self> {
        let public = r.arr::<PUBLIC_LEN>()?;
        let seq = r.u32()?;
        let dst = match r.u8()? {
            0 => WireDst::Node(r.arr()?),
            1 => WireDst::Channel(r.u32()?),
            _ => return None,
        };
        let class = r.u8()?;
        let orig_tier = r.u8()?;
        let protection = r.u8()?;
        let created_ms = r.u64()?;
        let lifetime_ms = r.u64()?;
        let hop_limit = r.u8()?;
        let len = r.u32()? as usize;
        let payload = r.take(len)?.to_vec();
        let sig = r.arr::<SIGNATURE_LEN>()?;
        let tier = r.u8()?;
        let copies = r.u16()?;
        let hops = r.u8()?;
        // Version 1 ends here.
        let flags = if r.0.is_empty() { 0 } else { r.u8()? };
        if flags & !(B_BACKBONED | B_REGION | B_FROM_REGION) != 0 {
            return None;
        }
        let mut hint = |bit: u8| -> Option<Option<u64>> {
            if flags & bit == 0 {
                return Some(None);
            }
            let v = r.u64()?;
            (v != 0).then_some(Some(v))
        };
        let region = hint(B_REGION)?;
        let from_region = hint(B_FROM_REGION)?;
        Some(Self {
            public,
            seq,
            dst,
            class,
            orig_tier,
            protection,
            created_ms,
            lifetime_ms,
            hop_limit,
            payload,
            region,
            from_region,
            sig,
            tier,
            copies,
            hops,
            backboned: flags & B_BACKBONED != 0,
            form: Form::Legacy,
        })
    }
}

/// Whole seconds of a millisecond count, saturating at `u32::MAX`.
fn secs(ms: u64) -> u32 {
    u32::try_from(ms / 1000).unwrap_or(u32::MAX)
}

/// Append `v` as an unsigned LEB128 varint.
fn put_var(w: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            w.push(b);
            return;
        }
        w.push(b | 0x80);
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.arr()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.arr()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.arr()?))
    }
    /// An unsigned LEB128 varint of at most 64 bits, in its shortest form.
    fn var(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for i in 0..10 {
            let b = self.u8()?;
            let bits = u64::from(b & 0x7f);
            if i == 9 && bits > 1 {
                return None;
            }
            v |= bits << (7 * i);
            if b & 0x80 == 0 {
                // Refuse padded forms, so that every value has one encoding.
                return (i == 0 || b != 0).then_some(v);
            }
        }
        None
    }
}

/// How to encode a version 3 frame.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Enc {
    /// Put 4-byte short ids in the header rather than full node ids. Ignored, and full
    /// ids sent, when either id's short form is 0.
    pub short: bool,
    /// Leave out of a bundle what the receiver knows: the originator's key when the
    /// frame's sender originated it, and the destination when it is the frame's
    /// recipient.
    pub elide: bool,
}

impl Enc {
    /// Short ids, key left out of the sender's own bundles: for a peer that knows us.
    pub const COMPACT: Self = Self {
        short: true,
        elide: true,
    };
}

/// What seals a frame (issue 67).
#[derive(Clone, Copy)]
pub enum Seal<'a> {
    /// A [`am_crypto::MAC_LEN`]-byte tag under the key the sender shares with the
    /// recipient ([`am_crypto::NodeKey::pair_key`]).
    Mac(&'a [u8; 32]),
    /// The sender's Ed25519 signature: for frames to everyone, and to a recipient
    /// whose key the sender does not hold yet.
    Sign(&'a am_crypto::NodeKey),
}

/// How to seal a version 3 frame: the seal, the sender's session and a counter that
/// grows with every sealed frame the sender sends in that session.
///
/// A sealed frame sets [`SEALED`] in its kind byte and carries, after the header, a
/// varint of `counter << 1` (plus 1 for a signature) and then the tag (8 bytes) or
/// the signature (64). Both cover a fixed layout: a context string, the full sender
/// and recipient ids, the kind, the session, the counter and the body as sent. The
/// session is not sent: the receiver takes it from the hello it is in, or from the
/// sender's last hello. Bundles, names and the like are signed by whoever made them
/// and need no seal; fragments are not sealed, the frame they carry is.
#[derive(Clone, Copy)]
pub struct Sealing<'a> {
    /// MAC or signature.
    pub seal: Seal<'a>,
    /// The sender's session.
    pub session: u32,
    /// The sender's seal counter.
    pub counter: u64,
}

/// A seal's tag as received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tag {
    /// A MAC tag under the pair key.
    Mac([u8; am_crypto::MAC_LEN]),
    /// The sender's signature.
    Sig([u8; SIGNATURE_LEN]),
}

/// The seal a frame arrived with, for the receiver to check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The sender's counter.
    pub counter: u64,
    /// The tag or signature.
    pub tag: Tag,
    kind: u8,
    body: Vec<u8>,
}

impl Opened {
    fn message(&self, f: &Frame, session: u32) -> Vec<u8> {
        seal_message(&f.from, &f.to, self.kind, session, self.counter, &self.body)
    }

    /// Whether the frame `f` it came with is sealed with a MAC under `key` in the
    /// sender's `session`.
    #[must_use]
    pub fn check_mac(&self, f: &Frame, session: u32, key: &[u8; 32]) -> bool {
        match &self.tag {
            Tag::Mac(t) => am_crypto::mac_ok(key, &self.message(f, session), t),
            Tag::Sig(_) => false,
        }
    }

    /// Whether the frame `f` it came with is signed by `public` in the sender's
    /// `session`.
    #[must_use]
    pub fn check_sig(&self, f: &Frame, session: u32, public: &[u8; PUBLIC_LEN]) -> bool {
        match &self.tag {
            Tag::Sig(s) => am_crypto::verify(public, &self.message(f, session), s),
            Tag::Mac(_) => false,
        }
    }
}

/// The bytes a seal covers.
fn seal_message(
    from: &[u8; 16],
    to: &[u8; 16],
    kind: u8,
    session: u32,
    counter: u64,
    body: &[u8],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(SEAL_CONTEXT.len() + 45 + body.len());
    m.extend_from_slice(SEAL_CONTEXT);
    m.extend_from_slice(from);
    m.extend_from_slice(to);
    m.push(kind);
    m.extend_from_slice(&session.to_be_bytes());
    m.extend_from_slice(&counter.to_be_bytes());
    m.extend_from_slice(body);
    m
}

/// What a receiver knows about the stations on a link, to read version 3 frames.
pub trait Directory {
    /// The node id whose short id this is, if exactly one such node is known.
    fn node(&self, short: u32) -> Option<[u8; 16]>;
    /// A node's public key, if known.
    fn key(&self, node: &[u8; 16]) -> Option<[u8; PUBLIC_LEN]>;
}

/// Knows nobody: short ids stay unresolved and left-out keys are missing.
impl Directory for () {
    fn node(&self, _: u32) -> Option<[u8; 16]> {
        None
    }
    fn key(&self, _: &[u8; 16]) -> Option<[u8; PUBLIC_LEN]> {
        None
    }
}

/// A node's short id: the first 4 bytes of its node id.
#[must_use]
pub fn short_id(id: &[u8; 16]) -> u32 {
    u32::from_be_bytes([id[0], id[1], id[2], id[3]])
}

/// The stand-in node id for a short id the receiver could not resolve: the 4 bytes
/// followed by zeroes ([`EVERYONE`] for 0). See [`is_unresolved`].
#[must_use]
pub fn unresolved(short: u32) -> [u8; 16] {
    let mut id = [0; 16];
    id[..4].copy_from_slice(&short.to_be_bytes());
    id
}

/// Whether `id` is a stand-in from [`unresolved`] rather than a node id. (A real node
/// id ends in 12 zero bytes with probability 2^-96.)
#[must_use]
pub fn is_unresolved(id: &[u8; 16]) -> bool {
    *id != EVERYONE && id[4..] == [0; 12]
}

impl Frame {
    /// Encode in version 3 with full ids and every key: readable without a
    /// [`Directory`].
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with(Enc::default())
    }

    fn long_ids(&self, enc: Enc) -> bool {
        !enc.short || short_id(&self.from) == 0 || (self.to != EVERYONE && short_id(&self.to) == 0)
    }

    /// Encode in version 3.
    #[must_use]
    pub fn encode_with(&self, enc: Enc) -> Vec<u8> {
        self.encode_sealed(enc, None)
    }

    /// Encode in version 3, sealed if `sealing` says how.
    #[must_use]
    pub fn encode_sealed(&self, enc: Enc, sealing: Option<&Sealing<'_>>) -> Vec<u8> {
        let long = self.long_ids(enc);
        let mut w = Vec::with_capacity(HEADER + 64);
        w.extend_from_slice(&MAGIC);
        w.push(VERSION);
        let kind = match &self.body {
            Body::Ident { .. } => K_IDENT,
            Body::Hello(_) => K_HELLO,
            Body::Bundle(_) => K_BUNDLE,
            Body::Batch { .. } => K_BATCH,
            Body::Ack { .. } => K_ACK,
            Body::Frag { .. } => K_FRAG,
            Body::Name(_) => K_NAME,
            Body::Beacon(_) => K_BEACON,
            Body::Gateway(_) => K_GATEWAY,
            Body::Ways(_) => K_WAYS,
            Body::Qsy { .. } => K_QSY,
            Body::Receipts(_) => K_RECEIPTS,
            Body::Shared { .. } => K_SHARED,
            // Never sent; kind 0 is refused by every reader.
            Body::NeedKey { .. } => 0,
        };
        let flags = if long { LONG_IDS } else { 0 } | if sealing.is_some() { SEALED } else { 0 };
        w.push(kind | flags);
        if long {
            w.extend_from_slice(&self.from);
            w.extend_from_slice(&self.to);
        } else {
            w.extend_from_slice(&short_id(&self.from).to_be_bytes());
            w.extend_from_slice(&short_id(&self.to).to_be_bytes());
        }
        let body_at = w.len();
        match &self.body {
            Body::Ident { public, session } => {
                w.extend_from_slice(public);
                w.extend_from_slice(&session.to_be_bytes());
            }
            Body::Hello(h) => {
                w.extend_from_slice(&h.session.to_be_bytes());
                let flags = u8::from(h.refresh)
                    | u8::from(h.leaf) << 1
                    | u8::from(h.amateur) << 2
                    | u8::from(h.bridge) << 3
                    | u8::from(h.emergency) << 4
                    | u8::from(h.gateway) << 5
                    | u8::from(h.out_of_service) << 6
                    | u8::from(h.public.is_some()) << 7;
                w.push(flags);
                if let Some(p) = &h.public {
                    w.extend_from_slice(p);
                }
                put_var(&mut w, h.summary.len() as u64);
                w.extend_from_slice(&h.summary);
                let nc = h.channels.len().min(usize::from(u8::MAX));
                w.push(u8::try_from(nc).unwrap_or(0));
                for c in &h.channels[..nc] {
                    w.extend_from_slice(&c.to_be_bytes());
                }
                let nt = h.tombstones.len().min(usize::from(u8::MAX));
                w.push(u8::try_from(nt).unwrap_or(0));
                for t in &h.tombstones[..nt] {
                    w.extend_from_slice(&t.public);
                    w.extend_from_slice(&t.seq.to_be_bytes());
                    w.extend_from_slice(&t.expires_ms.to_be_bytes());
                    w.extend_from_slice(&t.sig);
                }
                w.push(h.backbone_p);
                let area = h.area.and_then(pack_area);
                let extra = usize::from(h.batches)
                    + usize::from(h.hears.is_some())
                    + if area.is_some() { 2 } else { 0 };
                let nv = h.views.len().min(HELLO_VIEWS - extra);
                w.push(u8::try_from(nv + extra).unwrap_or(0));
                for v in &h.views[..nv] {
                    w.extend_from_slice(v);
                }
                if let Some(hears) = h.hears {
                    w.extend_from_slice(if hears { &HEARS_TAG } else { &DEAF_TAG });
                }
                if h.batches {
                    w.extend_from_slice(&BATCH_TAG);
                }
                if let Some(a) = area {
                    w.extend_from_slice(&AREA_TAG);
                    w.extend_from_slice(&a);
                }
                w.extend(h.salt);
            }
            Body::Bundle(b) => {
                let elide_key = enc.elide && b.src() == self.from;
                let to = (enc.elide && self.to != EVERYONE).then_some(self.to);
                w.extend_from_slice(&b.encode_v3_to(!elide_key, to));
            }
            Body::Shared { also, bundle } => {
                let also = &also[..also.len().min(ALSO_MAX)];
                w.push(u8::try_from(also.len()).unwrap_or(0));
                for (station, copies) in also {
                    w.extend_from_slice(&station.to_be_bytes());
                    put_var(&mut w, u64::from(*copies));
                }
                // The destination stays: it is not the same station for every reader.
                let elide_key = enc.elide && bundle.src() == self.from;
                w.extend_from_slice(&bundle.encode_v3_to(!elide_key, None));
            }
            Body::Batch { num, bundles } => {
                let to = (enc.elide && self.to != EVERYONE).then_some(self.to);
                w.extend_from_slice(&num.to_be_bytes());
                let bundles: Vec<_> = bundles.iter().flatten().take(BATCH_MAX).collect();
                w.push(u8::try_from(bundles.len()).unwrap_or(0));
                for b in bundles {
                    let elide_key = enc.elide && b.src() == self.from;
                    let e = b.encode_v3_to(!elide_key, to);
                    put_var(&mut w, e.len() as u64);
                    w.extend_from_slice(&e);
                }
            }
            Body::Ack {
                src,
                seq,
                status,
                have,
                receipts,
            } => {
                w.extend_from_slice(src);
                put_var(&mut w, u64::from(*seq));
                let have = have.as_deref().filter(|h| h.len() <= HAVE_MAX_BYTES);
                let mut b = status.code();
                if have.is_some() {
                    b |= AF_HAVE;
                }
                if !receipts.is_empty() {
                    b |= AF_RECEIPTS;
                }
                w.push(b);
                if let Some(h) = have {
                    w.push(u8::try_from(h.len()).unwrap_or(0));
                    w.extend_from_slice(h);
                }
                if !receipts.is_empty() {
                    put_receipts(&mut w, receipts);
                }
            }
            Body::Frag {
                msg,
                index,
                count,
                piece,
            } => {
                // The message number is sent modulo 2^16; index and count fit a byte
                // because count is at most `MAX_PIECES`.
                #[allow(clippy::cast_possible_truncation)]
                w.extend_from_slice(&(*msg as u16).to_be_bytes());
                w.push(u8::try_from(*index).unwrap_or(u8::MAX));
                w.push(u8::try_from(*count).unwrap_or(0));
                w.extend_from_slice(piece);
            }
            Body::Name(n) => {
                let bytes = &n.name.as_bytes()[..n.name.len().min(NAME_MAX_BYTES)];
                w.extend_from_slice(&n.public);
                w.push(u8::try_from(bytes.len()).unwrap_or(0));
                w.extend_from_slice(bytes);
                w.extend_from_slice(&n.sig);
            }
            Body::Beacon(b) => w.extend_from_slice(&b[..b.len().min(BEACON_MAX_BYTES)]),
            Body::Gateway(b) => w.extend_from_slice(&b[..b.len().min(GATEWAY_MAX_BYTES)]),
            Body::Ways(b) => w.extend_from_slice(&b[..b.len().min(WAYS_MAX_BYTES)]),
            Body::Qsy { slot, ok, table } => {
                w.push(*slot);
                w.push(u8::from(*ok) | if table.is_some() { 2 } else { 0 });
                if let Some(t) = table {
                    w.extend_from_slice(&t.to_be_bytes());
                }
            }
            Body::Receipts(rs) => put_receipts(&mut w, rs),
            Body::NeedKey { .. } => {}
        }
        if let Some(s) = sealing {
            let m = seal_message(
                &self.from,
                &self.to,
                kind,
                s.session,
                s.counter,
                &w[body_at..],
            );
            let mut seal = Vec::with_capacity(10 + SIGNATURE_LEN);
            match s.seal {
                Seal::Mac(key) => {
                    put_var(&mut seal, s.counter << 1);
                    seal.extend_from_slice(&am_crypto::mac(key, &m));
                }
                Seal::Sign(key) => {
                    put_var(&mut seal, s.counter << 1 | 1);
                    seal.extend_from_slice(&key.sign(&m));
                }
            }
            w.splice(body_at..body_at, seal);
        }
        w
    }

    /// Decode a frame of any version still read, with no [`Directory`]: short ids
    /// stay unresolved and a bundle without its key reads as [`Body::NeedKey`].
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        Self::decode_with(b, &())
    }

    /// Decode a frame of any version still read; `None` if it is not a valid router
    /// frame. Short ids that `dir` cannot resolve become [`unresolved`] stand-ins.
    #[must_use]
    pub fn decode_with(b: &[u8], dir: &impl Directory) -> Option<Self> {
        Self::decode_sealed(b, dir).map(|(f, _)| f)
    }

    /// As [`Frame::decode_with`], with the frame's seal, if it has one, for the
    /// receiver to check ([`Opened::check_mac`], [`Opened::check_sig`]).
    #[must_use]
    pub fn decode_sealed(b: &[u8], dir: &impl Directory) -> Option<(Self, Option<Opened>)> {
        let mut r = Reader(b);
        if r.arr::<2>()? != MAGIC {
            return None;
        }
        match r.u8()? {
            v if (MIN_VERSION..VERSION).contains(&v) => Self::decode_legacy(r).map(|f| (f, None)),
            VERSION => Self::decode_v3(r, dir),
            _ => None,
        }
    }

    fn decode_v3(mut r: Reader<'_>, dir: &impl Directory) -> Option<(Self, Option<Opened>)> {
        let k = r.u8()?;
        let long = k & LONG_IDS != 0;
        let sealed = k & SEALED != 0;
        let kind = k & !(LONG_IDS | SEALED);
        let resolve = |s: u32| {
            if s == 0 {
                EVERYONE
            } else {
                dir.node(s).unwrap_or_else(|| unresolved(s))
            }
        };
        let (mut from, to, from_short) = if long {
            let from: [u8; 16] = r.arr()?;
            (from, r.arr()?, short_id(&from))
        } else {
            let f = r.u32()?;
            let t = r.u32()?;
            (resolve(f), resolve(t), f)
        };
        let seal = if sealed {
            let v = r.var()?;
            let tag = if v & 1 == 1 {
                Tag::Sig(r.arr()?)
            } else {
                Tag::Mac(r.arr()?)
            };
            Some((v >> 1, tag))
        } else {
            None
        };
        let body_bytes = r.0;
        // A frame that carries the sender's key names the sender exactly.
        let mut keyed = |public: &[u8; PUBLIC_LEN]| -> Option<()> {
            let id = am_crypto::node_id_of(public);
            if long {
                return Some(());
            }
            (short_id(&id) == from_short).then(|| from = id)
        };
        let body = match kind {
            K_IDENT => {
                let public = r.arr()?;
                keyed(&public)?;
                Body::Ident {
                    public,
                    session: r.u32()?,
                }
            }
            K_HELLO => {
                let session = r.u32()?;
                let flags = r.u8()?;
                let public = if flags & 0x80 != 0 {
                    let p = r.arr()?;
                    keyed(&p)?;
                    Some(p)
                } else {
                    None
                };
                let n = usize::try_from(r.var()?).ok()?;
                let summary = r.take(n)?.to_vec();
                let nc = r.u8()? as usize;
                let channels = (0..nc).map(|_| r.u32()).collect::<Option<Vec<_>>>()?;
                let nt = r.u8()? as usize;
                let tombstones = (0..nt)
                    .map(|_| {
                        Some(WireTombstone {
                            public: r.arr()?,
                            seq: r.u32()?,
                            expires_ms: r.u64()?,
                            sig: r.arr()?,
                        })
                    })
                    .collect::<Option<Vec<_>>>()?;
                let backbone_p = r.u8()?;
                let nv = usize::from(r.u8()?);
                if nv > HELLO_VIEWS {
                    return None;
                }
                let mut views = (0..nv).map(|_| r.arr()).collect::<Option<Vec<[u8; 4]>>>()?;
                let mut area = None;
                if let [.., AREA_TAG, packed] = views[..] {
                    // An area that names no cell is dropped, not the hello.
                    area = unpack_area(packed);
                    views.truncate(views.len() - 2);
                }
                let batches = views.last() == Some(&BATCH_TAG);
                if batches {
                    views.pop();
                }
                let hears = match views.last() {
                    Some(&HEARS_TAG) => Some(true),
                    Some(&DEAF_TAG) => Some(false),
                    _ => None,
                };
                if hears.is_some() {
                    views.pop();
                }
                // Absent from a router that predates it.
                let salt = r.u8();
                Body::Hello(WireHello {
                    session,
                    public,
                    refresh: flags & 1 != 0,
                    leaf: flags & 2 != 0,
                    amateur: flags & 4 != 0,
                    bridge: flags & 8 != 0,
                    emergency: flags & 16 != 0,
                    gateway: flags & 32 != 0,
                    out_of_service: flags & 64 != 0,
                    backbone_p,
                    summary,
                    salt,
                    channels,
                    tombstones,
                    views,
                    area,
                    batches,
                    hears,
                })
            }
            K_BATCH => {
                let key = (!is_unresolved(&from)).then(|| dir.key(&from)).flatten();
                let recipient = (to != EVERYONE).then_some(to);
                let num = r.u16()?;
                let n = usize::from(r.u8()?);
                if n == 0 || n > BATCH_MAX {
                    return None;
                }
                let bundles = (0..n)
                    .map(|_| {
                        let len = usize::try_from(r.var()?).ok()?;
                        let mut one = Reader(r.take(len)?);
                        let b = WireBundle::read_v3_or_need_key(&mut one, key, recipient);
                        Some(match b {
                            Some(Ok(b)) => Ok(b),
                            Some(Err(_)) => Err(AckStatus::UnknownKey),
                            _ => Err(AckStatus::Invalid),
                        })
                    })
                    .collect::<Option<Vec<_>>>()?;
                Body::Batch { num, bundles }
            }
            K_BUNDLE => {
                let key = (!is_unresolved(&from)).then(|| dir.key(&from)).flatten();
                let recipient = (to != EVERYONE).then_some(to);
                match WireBundle::read_v3_or_need_key(&mut r, key, recipient)? {
                    Ok(b) => Body::Bundle(Box::new(b)),
                    Err(seq) => Body::NeedKey { seq },
                }
            }
            K_SHARED => {
                let also = read_also(&mut r)?;
                let key = (!is_unresolved(&from)).then(|| dir.key(&from)).flatten();
                match WireBundle::read_v3_or_need_key(&mut r, key, None)? {
                    Ok(b) => Body::Shared {
                        also,
                        bundle: Box::new(b),
                    },
                    Err(seq) => Body::NeedKey { seq },
                }
            }
            K_ACK => {
                let src = r.arr()?;
                let seq = u32::try_from(r.var()?).ok()?;
                let b = r.u8()?;
                // One we do not know is a no; what flags we do not know say is later fields.
                let status = AckStatus::from_code(b & AF_STATUS).unwrap_or(AckStatus::Rejected);
                let have = if b & AF_HAVE != 0 {
                    let n = usize::from(r.u8()?);
                    if n > HAVE_MAX_BYTES {
                        return None;
                    }
                    Some(r.take(n)?.to_vec())
                } else {
                    None
                };
                let receipts = if b & AF_RECEIPTS != 0 {
                    read_receipts(&mut r)?
                } else {
                    Vec::new()
                };
                Body::Ack {
                    src,
                    seq,
                    status,
                    have,
                    receipts,
                }
            }
            K_RECEIPTS => Body::Receipts(read_receipts(&mut r)?),
            K_FRAG => {
                let msg = u32::from(r.u16()?);
                let index = u16::from(r.u8()?);
                let count = u16::from(r.u8()?);
                if count == 0 || count > MAX_PIECES || index >= count {
                    return None;
                }
                let piece = r.0.to_vec();
                Body::Frag {
                    msg,
                    index,
                    count,
                    piece,
                }
            }
            K_NAME => {
                let public = r.arr()?;
                keyed(&public)?;
                let n = r.u8()? as usize;
                let name = String::from_utf8(r.take(n)?.to_vec()).ok()?;
                Body::Name(WireName {
                    public,
                    name,
                    sig: r.arr()?,
                })
            }
            K_BEACON => {
                if r.0.is_empty() || r.0.len() > BEACON_MAX_BYTES {
                    return None;
                }
                let b = r.0.to_vec();
                Body::Beacon(b)
            }
            K_GATEWAY => {
                if r.0.is_empty() || r.0.len() > GATEWAY_MAX_BYTES {
                    return None;
                }
                let b = r.0.to_vec();
                Body::Gateway(b)
            }
            K_WAYS => {
                if r.0.len() > WAYS_MAX_BYTES {
                    return None;
                }
                let b = r.0.to_vec();
                Body::Ways(b)
            }
            K_QSY => {
                let slot = r.u8()?;
                let flags = r.u8()?;
                let table = if flags & 2 != 0 {
                    Some(u32::from_be_bytes(r.take(4)?.try_into().ok()?))
                } else {
                    None
                };
                Body::Qsy {
                    slot,
                    ok: flags & 1 != 0,
                    table,
                }
            }
            _ => return None,
        };
        // Bytes after the fields are from a later version (see "Later fields").
        let opened = seal.map(|(counter, tag)| Opened {
            counter,
            tag,
            kind,
            body: body_bytes.to_vec(),
        });
        Some((Self { from, to, body }, opened))
    }

    /// Encode in version 3, split into `Frag` frames when longer than `mtu`. Empty if
    /// the frame cannot fit even in [`MAX_PIECES`] pieces.
    #[must_use]
    pub fn encode_for(&self, mtu: usize, msg: u32, enc: Enc) -> Vec<Vec<u8>> {
        self.encode_for_sealed(mtu, msg, enc, None)
    }

    /// As [`Frame::encode_for`], sealed if `sealing` says how. The pieces are not
    /// sealed; the frame they carry is.
    #[must_use]
    pub fn encode_for_sealed(
        &self,
        mtu: usize,
        msg: u32,
        enc: Enc,
        sealing: Option<&Sealing<'_>>,
    ) -> Vec<Vec<u8>> {
        let whole = self.encode_sealed(enc, sealing);
        if whole.len() <= mtu {
            return vec![whole];
        }
        let header = if self.long_ids(enc) {
            HEADER
        } else {
            HEADER_SHORT
        };
        let room = mtu.saturating_sub(header + FRAG_HEADER_V3);
        if room == 0 {
            return Vec::new();
        }
        let count = whole.len().div_ceil(room);
        let Ok(count) = u16::try_from(count) else {
            return Vec::new();
        };
        if count > MAX_PIECES {
            return Vec::new();
        }
        whole
            .chunks(room)
            .enumerate()
            .map(|(i, c)| {
                Self {
                    from: self.from,
                    to: self.to,
                    body: Body::Frag {
                        msg,
                        index: u16::try_from(i).unwrap_or(0),
                        count,
                        piece: c.to_vec(),
                    },
                }
                .encode_with(enc)
            })
            .collect()
    }

    /// Decode a version 1 or 2 frame after its version byte.
    fn decode_legacy(mut r: Reader<'_>) -> Option<Self> {
        let kind = r.u8()?;
        let from = r.arr()?;
        let to = r.arr()?;
        let body = match kind {
            K_IDENT => Body::Ident {
                public: r.arr()?,
                session: r.u32()?,
            },
            K_HELLO => {
                let session = r.u32()?;
                let flags = r.u8()?;
                let n = r.u16()? as usize;
                let summary = r.take(n)?.to_vec();
                let nc = r.u8()? as usize;
                let channels = (0..nc).map(|_| r.u32()).collect::<Option<Vec<_>>>()?;
                let nt = r.u8()? as usize;
                let tombstones = (0..nt)
                    .map(|_| {
                        Some(WireTombstone {
                            public: r.arr()?,
                            seq: r.u32()?,
                            expires_ms: r.u64()?,
                            sig: r.arr()?,
                        })
                    })
                    .collect::<Option<Vec<_>>>()?;
                let backbone_p = if r.0.is_empty() { 0 } else { r.u8()? };
                let mut views = Vec::new();
                if !r.0.is_empty() {
                    let n = usize::from(r.u8()?);
                    if n > HELLO_VIEWS {
                        return None;
                    }
                    for _ in 0..n {
                        views.push(r.arr()?);
                    }
                }
                Body::Hello(WireHello {
                    session,
                    public: None,
                    refresh: flags & 1 != 0,
                    leaf: flags & 2 != 0,
                    amateur: flags & 4 != 0,
                    bridge: flags & 8 != 0,
                    emergency: flags & 16 != 0,
                    gateway: flags & 32 != 0,
                    out_of_service: flags & 64 != 0,
                    backbone_p,
                    views,
                    area: None,
                    batches: false,
                    hears: None,
                    summary,
                    salt: None,
                    channels,
                    tombstones,
                })
            }
            K_BUNDLE => Body::Bundle(Box::new(WireBundle::read(&mut r)?)),
            K_ACK => Body::Ack {
                src: r.arr()?,
                seq: r.u32()?,
                status: AckStatus::from_code(r.u8()?).filter(|s| *s != AckStatus::UnknownKey)?,
                have: None,
                receipts: Vec::new(),
            },
            K_FRAG => {
                let msg = r.u32()?;
                let index = r.u16()?;
                let count = r.u16()?;
                if count == 0 || count > MAX_PIECES || index >= count {
                    return None;
                }
                let piece = r.0.to_vec();
                r.0 = &[];
                Body::Frag {
                    msg,
                    index,
                    count,
                    piece,
                }
            }
            K_NAME => {
                let public = r.arr()?;
                let n = r.u8()? as usize;
                let name = String::from_utf8(r.take(n)?.to_vec()).ok()?;
                Body::Name(WireName {
                    public,
                    name,
                    sig: r.arr()?,
                })
            }
            K_BEACON => {
                if r.0.is_empty() || r.0.len() > BEACON_MAX_BYTES {
                    return None;
                }
                let b = r.0.to_vec();
                r.0 = &[];
                Body::Beacon(b)
            }
            K_GATEWAY => {
                if r.0.is_empty() || r.0.len() > GATEWAY_MAX_BYTES {
                    return None;
                }
                let b = r.0.to_vec();
                r.0 = &[];
                Body::Gateway(b)
            }
            K_WAYS => {
                if r.0.len() > WAYS_MAX_BYTES {
                    return None;
                }
                let b = r.0.to_vec();
                r.0 = &[];
                Body::Ways(b)
            }
            K_QSY => {
                let slot = r.u8()?;
                let flags = r.u8()?;
                let table = if flags & 2 != 0 {
                    Some(u32::from_be_bytes(r.take(4)?.try_into().ok()?))
                } else {
                    None
                };
                Body::Qsy {
                    slot,
                    ok: flags & 1 != 0,
                    table,
                }
            }
            _ => return None,
        };
        r.0.is_empty().then_some(Self { from, to, body })
    }

    /// Encode in version 2, for tests of reading old frames. Version 3 fields are
    /// dropped.
    #[cfg(test)]
    #[must_use]
    pub fn encode_legacy(&self) -> Vec<u8> {
        let mut w = Vec::with_capacity(HEADER + 64);
        w.extend_from_slice(&MAGIC);
        w.push(2);
        w.push(match &self.body {
            Body::Ident { .. } => K_IDENT,
            Body::Hello(_) => K_HELLO,
            Body::Bundle(_) => K_BUNDLE,
            Body::Ack { .. } => K_ACK,
            Body::Frag { .. } => K_FRAG,
            Body::Name(_) => K_NAME,
            Body::Beacon(_) => K_BEACON,
            Body::Gateway(_) => K_GATEWAY,
            Body::Ways(_) => K_WAYS,
            Body::Qsy { .. } => K_QSY,
            // Version 3 only.
            Body::Batch { .. } | Body::Shared { .. } | Body::Receipts(_) | Body::NeedKey { .. } => {
                0
            }
        });
        w.extend_from_slice(&self.from);
        w.extend_from_slice(&self.to);
        match &self.body {
            Body::Ident { public, session } => {
                w.extend_from_slice(public);
                w.extend_from_slice(&session.to_be_bytes());
            }
            Body::Hello(h) => {
                w.extend_from_slice(&h.session.to_be_bytes());
                let flags = u8::from(h.refresh)
                    | u8::from(h.leaf) << 1
                    | u8::from(h.amateur) << 2
                    | u8::from(h.bridge) << 3
                    | u8::from(h.emergency) << 4
                    | u8::from(h.gateway) << 5
                    | u8::from(h.out_of_service) << 6;
                w.push(flags);
                w.extend_from_slice(&u16::try_from(h.summary.len()).unwrap_or(0).to_be_bytes());
                w.extend_from_slice(&h.summary);
                w.push(u8::try_from(h.channels.len()).unwrap_or(0));
                for c in &h.channels {
                    w.extend_from_slice(&c.to_be_bytes());
                }
                w.push(u8::try_from(h.tombstones.len()).unwrap_or(0));
                for t in &h.tombstones {
                    w.extend_from_slice(&t.public);
                    w.extend_from_slice(&t.seq.to_be_bytes());
                    w.extend_from_slice(&t.expires_ms.to_be_bytes());
                    w.extend_from_slice(&t.sig);
                }
                w.push(h.backbone_p);
                if !h.views.is_empty() {
                    let n = h.views.len().min(HELLO_VIEWS);
                    w.push(u8::try_from(n).unwrap_or(0));
                    for v in &h.views[..n] {
                        w.extend_from_slice(v);
                    }
                }
            }
            Body::Bundle(b) => w.extend_from_slice(&b.encode()),
            Body::Ack {
                src, seq, status, ..
            } => {
                w.extend_from_slice(src);
                w.extend_from_slice(&seq.to_be_bytes());
                w.push(status.code());
            }
            Body::Frag {
                msg,
                index,
                count,
                piece,
            } => {
                w.extend_from_slice(&msg.to_be_bytes());
                w.extend_from_slice(&index.to_be_bytes());
                w.extend_from_slice(&count.to_be_bytes());
                w.extend_from_slice(piece);
            }
            Body::Name(n) => {
                let bytes = &n.name.as_bytes()[..n.name.len().min(NAME_MAX_BYTES)];
                w.extend_from_slice(&n.public);
                w.push(u8::try_from(bytes.len()).unwrap_or(0));
                w.extend_from_slice(bytes);
                w.extend_from_slice(&n.sig);
            }
            Body::Beacon(b) => w.extend_from_slice(&b[..b.len().min(BEACON_MAX_BYTES)]),
            Body::Gateway(b) => w.extend_from_slice(&b[..b.len().min(GATEWAY_MAX_BYTES)]),
            Body::Ways(b) => w.extend_from_slice(&b[..b.len().min(WAYS_MAX_BYTES)]),
            Body::Qsy { slot, ok, table } => {
                w.push(*slot);
                w.push(u8::from(*ok) | if table.is_some() { 2 } else { 0 });
                if let Some(t) = table {
                    w.extend_from_slice(&t.to_be_bytes());
                }
            }
            Body::Batch { .. } | Body::Shared { .. } | Body::Receipts(_) | Body::NeedKey { .. } => {
            }
        }
        w
    }
}

/// Joins `Frag` pieces, per sender. A partial frame is dropped once no piece of it has
/// come for the time-to-live; each piece restarts it (issue 65).
#[derive(Debug, Default)]
pub struct Reassembly {
    partial: std::collections::HashMap<([u8; 16], u32), Partial>,
}

#[derive(Debug)]
struct Partial {
    pieces: Vec<Option<Vec<u8>>>,
    last_ms: u64,
    /// Addressed to this node (not to everyone), so a gap report may be sent.
    to_me: bool,
    /// A gap report went since the last piece came.
    reported: bool,
}

impl Partial {
    /// One bit per piece held, lowest index in the lowest bit of the first byte.
    fn have(&self) -> Vec<u8> {
        let mut b = vec![0u8; self.pieces.len().div_ceil(8)];
        for (i, p) in self.pieces.iter().enumerate() {
            if p.is_some() {
                b[i / 8] |= 1 << (i % 8);
            }
        }
        b
    }
}

/// The piece indices of a frame of `count` pieces that a `have` bitmap lacks.
#[must_use]
pub fn missing_pieces(have: &[u8], count: usize) -> Vec<usize> {
    (0..count)
        .filter(|&i| have.get(i / 8).is_none_or(|b| b & (1 << (i % 8)) == 0))
        .collect()
}

/// Most partial frames held at once (from all senders on a link).
const MAX_PARTIAL: usize = 64;

impl Reassembly {
    /// Add a piece; returns the whole frame's bytes when the last piece arrives.
    #[allow(clippy::too_many_arguments)]
    pub fn add(
        &mut self,
        from: [u8; 16],
        msg: u32,
        index: u16,
        count: u16,
        piece: Vec<u8>,
        to_me: bool,
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        if self.partial.len() >= MAX_PARTIAL && !self.partial.contains_key(&(from, msg)) {
            // Drop the partial frame heard from longest ago, one for another station first.
            let oldest = self
                .partial
                .iter()
                .min_by_key(|(_, p)| (p.to_me, p.last_ms))
                .map(|(k, _)| *k)?;
            self.partial.remove(&oldest);
        }
        let p = self.partial.entry((from, msg)).or_insert_with(|| Partial {
            pieces: vec![None; count as usize],
            last_ms: now_ms,
            to_me,
            reported: false,
        });
        if p.pieces.len() != count as usize {
            self.partial.remove(&(from, msg));
            return None;
        }
        p.pieces[index as usize] = Some(piece);
        p.last_ms = now_ms;
        p.reported = false;
        if p.pieces.iter().all(Option::is_some) {
            let p = self.partial.remove(&(from, msg))?;
            return Some(p.pieces.into_iter().flatten().flatten().collect());
        }
        None
    }

    /// Whether pieces of message `msg` from `from` are held.
    #[must_use]
    pub fn holds(&self, from: [u8; 16], msg: u32) -> bool {
        self.partial.contains_key(&(from, msg))
    }

    /// The pieces held of a partial frame addressed to this node, for a gap report
    /// once its last piece has come and others are missing. Marks it reported.
    pub fn report(&mut self, from: [u8; 16], msg: u32) -> Option<Vec<u8>> {
        let p = self.partial.get_mut(&(from, msg)).filter(|p| p.to_me)?;
        p.reported = true;
        Some(p.have())
    }

    /// Gap reports for partial frames addressed to this node that no piece has come
    /// for in `idle_ms` (the last piece may be the one lost), once per quiet spell:
    /// (sender, message number, pieces held).
    pub fn idle_reports(&mut self, now_ms: u64, idle_ms: u64) -> Vec<([u8; 16], u32, Vec<u8>)> {
        self.partial
            .iter_mut()
            .filter(|(_, p)| p.to_me && !p.reported && now_ms.saturating_sub(p.last_ms) >= idle_ms)
            .map(|(&(from, msg), p)| {
                p.reported = true;
                (from, msg, p.have())
            })
            .collect()
    }

    /// Forget partial frames that no piece has come for in `ttl_ms`. Returns how many.
    pub fn expire(&mut self, now_ms: u64, ttl_ms: u64) -> usize {
        let before = self.partial.len();
        self.partial
            .retain(|_, p| now_ms.saturating_sub(p.last_ms) < ttl_ms);
        before - self.partial.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(key: &am_crypto::NodeKey, payload: &[u8]) -> WireBundle {
        bundle_in(Form::V3, key, payload)
    }

    fn bundle_in(form: Form, key: &am_crypto::NodeKey, payload: &[u8]) -> WireBundle {
        let mut b = WireBundle {
            public: key.public(),
            seq: 7,
            dst: WireDst::Channel(42),
            class: 7,
            orig_tier: 2,
            protection: 0,
            created_ms: 1_700_000_000_000,
            lifetime_ms: 3_600_000,
            hop_limit: 0,
            payload: payload.to_vec(),
            region: None,
            from_region: None,
            sig: [0; 64],
            tier: 2,
            copies: 32,
            hops: 0,
            backboned: false,
            form,
        };
        b.sign(key);
        b
    }

    #[test]
    fn bundle_round_trip_and_signature() {
        let key = am_crypto::NodeKey::from_seed(&[1; 32]);
        let mut b = bundle(&key, b"hello");
        assert!(b.verify());
        let f = Frame {
            from: key.node_id(),
            to: EVERYONE,
            body: Body::Bundle(Box::new(b.clone())),
        };
        assert_eq!(Frame::decode(&f.encode()), Some(f));
        // Relays may change copies and hops without breaking the signature...
        b.copies = 3;
        b.hops = 4;
        assert!(b.verify());
        // ...but not the content, destination or lifetime.
        let mut t = b.clone();
        t.payload[0] ^= 1;
        assert!(!t.verify());
        let mut t = b.clone();
        t.lifetime_ms += 1000;
        assert!(!t.verify());
        let mut t = b;
        t.dst = WireDst::Channel(43);
        assert!(!t.verify());
    }

    #[test]
    fn region_hints_are_signed_and_version_1_still_reads() {
        let key = am_crypto::NodeKey::from_seed(&[5; 32]);
        let v1 = bundle_in(Form::Legacy, &key, b"old");
        // A version 1 bundle: no trailer at all.
        let mut old = v1.encode();
        old.pop();
        let back = WireBundle::decode(&old).unwrap();
        assert_eq!(back, v1);
        assert!(back.verify());
        let mut b = bundle_in(Form::Legacy, &key, b"new");
        b.region = Some(0x0831_aa5f_ffff_ffff);
        b.from_region = Some(0x0831_ab5f_ffff_ffff);
        b.sign(&key);
        b.backboned = true;
        let f = Frame {
            from: key.node_id(),
            to: EVERYONE,
            body: Body::Bundle(Box::new(b.clone())),
        };
        assert_eq!(Frame::decode(&f.encode()), Some(f));
        // Crossing the backbone does not touch the signature; moving the hint does.
        assert!(b.verify());
        let mut t = b.clone();
        t.region = Some(1);
        assert!(!t.verify());
        let mut t = b;
        t.from_region = None;
        assert!(!t.verify());
        // A version 1 frame (version byte 1, hello without predictability) still reads.
        let h = Frame {
            from: key.node_id(),
            to: EVERYONE,
            body: Body::Hello(WireHello {
                session: 1,
                summary: vec![1; 8],
                ..WireHello::default()
            }),
        };
        let mut e = h.encode_legacy();
        e[2] = 1;
        e.pop();
        assert_eq!(Frame::decode(&e), Some(h));
    }

    #[test]
    fn hello_round_trip() {
        let key = am_crypto::NodeKey::from_seed(&[2; 32]);
        let sig = key.sign(&WireTombstone::signed_bytes(&key.public(), 3, 99));
        let t = WireTombstone {
            public: key.public(),
            seq: 3,
            expires_ms: 99,
            sig,
        };
        assert!(t.verify());
        assert!(!WireTombstone { seq: 4, ..t }.verify());
        let f = Frame {
            from: key.node_id(),
            to: [9; 16],
            body: Body::Hello(WireHello {
                session: 5,
                refresh: true,
                emergency: true,
                gateway: true,
                out_of_service: true,
                backbone_p: 200,
                views: vec![[1, 2, 3, 4], [5, 6, 7, 8]],
                summary: vec![0xa5; 64],
                channels: vec![1, 2, 3],
                tombstones: vec![t],
                ..WireHello::default()
            }),
        };
        assert_eq!(Frame::decode(&f.encode()), Some(f));
    }

    #[test]
    fn a_hello_may_end_with_fields_this_version_does_not_know() {
        let key = am_crypto::NodeKey::from_seed(&[2; 32]);
        let f = Frame {
            from: key.node_id(),
            to: EVERYONE,
            body: Body::Hello(WireHello {
                session: 5,
                gateway: true,
                summary: vec![0xa5; 64],
                views: vec![[1, 2, 3, 4]],
                salt: Some(9),
                ..WireHello::default()
            }),
        };
        let mut later = f.encode();
        later.extend_from_slice(&[1, 2, 3, 4, 5]);
        assert_eq!(Frame::decode(&later), Some(f.clone()));
        // Cut short before the salt, it is still no hello.
        assert_eq!(Frame::decode(&f.encode()[..f.encode().len() - 2]), None);
        // The seal covers the later fields: nobody can add some to another's hello.
        let sealing = Sealing {
            seal: Seal::Sign(&key),
            session: 5,
            counter: 1,
        };
        let mut sealed = f.encode_sealed(Enc::default(), Some(&sealing));
        let (_, o) = Frame::decode_sealed(&sealed, &()).unwrap();
        assert!(o.unwrap().check_sig(&f, 5, &key.public()));
        sealed.push(1);
        let (g, o) = Frame::decode_sealed(&sealed, &()).unwrap();
        assert_eq!(g, f);
        assert!(!o.unwrap().check_sig(&f, 5, &key.public()));
        // So may every other frame with fields of its own.
        let ident = Frame {
            from: key.node_id(),
            to: EVERYONE,
            body: Body::Ident {
                public: key.public(),
                session: 5,
            },
        };
        let ack = |status, receipts| Frame {
            from: key.node_id(),
            to: [2; 16],
            body: Body::Ack {
                src: [3; 16],
                seq: 1,
                status,
                have: None,
                receipts,
            },
        };
        let bundle = Frame {
            from: key.node_id(),
            to: [2; 16],
            body: Body::Bundle(Box::new(bundle(&key, b"hi"))),
        };
        for f in [ident, ack(AckStatus::Accepted, Vec::new()), bundle] {
            let mut b = f.encode();
            b.extend_from_slice(&[1, 2, 3]);
            assert_eq!(Frame::decode(&b), Some(f));
        }
        // An ack status of a later version is a no, so the sender does not ask forever.
        let mut b = ack(AckStatus::Accepted, Vec::new()).encode();
        let last = b.len() - 1;
        b[last] = AF_STATUS;
        assert!(AckStatus::from_code(AF_STATUS).is_none());
        assert_eq!(
            Frame::decode(&b),
            Some(ack(AckStatus::Rejected, Vec::new()))
        );
        // A receipt of a later kind ends the list; those before it count.
        let known = WireReceipt::Secret([7; 16]);
        let mut b = ack(AckStatus::Accepted, vec![known, known]).encode();
        let second = b.len() - 17;
        b[second] = 9;
        assert_eq!(
            Frame::decode(&b),
            Some(ack(AckStatus::Accepted, vec![known]))
        );
    }

    #[test]
    fn ways_round_trip_and_may_be_empty() {
        for b in [Vec::new(), vec![9; 400]] {
            let f = Frame {
                from: [1; 16],
                to: [2; 16],
                body: Body::Ways(b),
            };
            assert_eq!(Frame::decode(&f.encode()), Some(f));
        }
    }

    #[test]
    fn beacon_round_trip() {
        let f = Frame {
            from: [1; 16],
            to: [2; 16],
            body: Body::Beacon(vec![9; 160]),
        };
        let e = f.encode();
        assert_eq!(e.len(), HEADER + 160);
        assert_eq!(Frame::decode(&e), Some(f));
        let mut empty = e[..HEADER].to_vec();
        assert_eq!(Frame::decode(&empty), None);
        empty.extend_from_slice(&[0; BEACON_MAX_BYTES + 1]);
        assert_eq!(Frame::decode(&empty), None);
    }

    #[test]
    fn gateway_round_trip() {
        let f = Frame {
            from: [1; 16],
            to: [2; 16],
            body: Body::Gateway(vec![9; 400]),
        };
        let e = f.encode();
        assert_eq!(e.len(), HEADER + 400);
        assert_eq!(Frame::decode(&e), Some(f));
        let mut empty = e[..HEADER].to_vec();
        assert_eq!(Frame::decode(&empty), None);
        empty.extend_from_slice(&[0; GATEWAY_MAX_BYTES + 1]);
        assert_eq!(Frame::decode(&empty), None);
    }

    #[test]
    fn name_round_trip() {
        let key = am_crypto::NodeKey::from_seed(&[4; 32]);
        let n = WireName::sign(&key, "Clinic north");
        assert!(n.verify());
        assert!(!WireName {
            name: "Clinic south".into(),
            ..n.clone()
        }
        .verify());
        let f = Frame {
            from: key.node_id(),
            to: [7; 16],
            body: Body::Name(n),
        };
        let e = f.encode();
        assert_eq!(e.len(), HEADER + 32 + 1 + 12 + 64);
        assert_eq!(Frame::decode(&e), Some(f));
        // Not UTF-8: dropped.
        let mut bad = e;
        bad[HEADER + 33] = 0xff;
        assert_eq!(Frame::decode(&bad), None);
    }

    #[test]
    fn a_hello_carries_the_area_where_older_routers_read_view_tags() {
        let valencia = am_geo::Cell::from_lat_lng(39.47, -0.38, am_geo::Cell::AREA_RES).unwrap();
        let hello = |views: Vec<[u8; 4]>, area| Frame {
            from: [1; 16],
            to: [9; 16],
            body: Body::Hello(WireHello {
                gateway: true,
                views,
                area,
                ..WireHello::default()
            }),
        };
        let plain = hello(vec![[1, 2, 3, 4]], None).encode();
        let f = hello(vec![[1, 2, 3, 4]], Some(valencia));
        let e = f.encode();
        assert_eq!(Frame::decode(&e), Some(f));
        // The layout before the area: a count of tags, at most HELLO_VIEWS, then the
        // tags, then nothing.
        let mut tags = vec![3, 1, 2, 3, 4];
        tags.extend_from_slice(&AREA_TAG);
        tags.extend_from_slice(&pack_area(valencia).unwrap());
        assert_eq!(e[..plain.len() - 5], plain[..plain.len() - 5]);
        assert_eq!(e[plain.len() - 5..], tags);
        // The area comes before tags that no longer fit.
        let full = hello(vec![[7; 4]; HELLO_VIEWS], Some(valencia)).encode();
        assert_eq!(
            Frame::decode(&full),
            Some(hello(vec![[7; 4]; HELLO_VIEWS - 2], Some(valencia)))
        );
        // Bytes that name no cell cost the area, not the hello.
        let mut bad = e;
        let n = bad.len();
        bad[n - 4] = 0xff;
        assert_eq!(Frame::decode(&bad), Some(hello(vec![[1, 2, 3, 4]], None)));
    }

    #[test]
    fn areas_pack_into_four_bytes() {
        for (lat, lng) in [(39.47, -0.38), (-33.9, 151.2), (64.1, -21.9), (0.0, 179.9)] {
            let c = am_geo::Cell::from_lat_lng(lat, lng, am_geo::Cell::AREA_RES).unwrap();
            assert_eq!(unpack_area(pack_area(c).unwrap()), Some(c));
            assert_eq!(pack_area(c.parent(am_geo::Cell::REGION_RES).unwrap()), None);
        }
        assert_eq!(unpack_area([0xff; 4]), None);
    }

    #[test]
    fn fragments_rejoin_in_any_order() {
        let key = am_crypto::NodeKey::from_seed(&[3; 32]);
        let b = bundle(&key, &[0x5a; 3000]);
        let f = Frame {
            from: key.node_id(),
            to: EVERYONE,
            body: Body::Bundle(Box::new(b)),
        };
        let pieces = f.encode_for(500, 77, Enc::default());
        assert!(pieces.len() > 6);
        assert!(pieces.iter().all(|p| p.len() <= 500));
        let mut r = Reassembly::default();
        let mut out = None;
        for p in pieces.iter().rev() {
            let Some(Frame {
                from,
                body:
                    Body::Frag {
                        msg,
                        index,
                        count,
                        piece,
                    },
                ..
            }) = Frame::decode(p)
            else {
                panic!("not a fragment");
            };
            out = r.add(from, msg, index, count, piece, true, 0);
        }
        assert_eq!(Frame::decode(&out.unwrap()), Some(f));
    }

    #[test]
    fn junk_is_refused() {
        assert!(Frame::decode(b"AMT0{}").is_none());
        assert!(Frame::decode(&[]).is_none());
        let key = am_crypto::NodeKey::from_seed(&[4; 32]);
        let e = Frame {
            from: key.node_id(),
            to: EVERYONE,
            body: Body::Ack {
                src: [1; 16],
                seq: 1,
                status: AckStatus::Accepted,
                have: None,
                receipts: Vec::new(),
            },
        }
        .encode();
        assert!(Frame::decode(&e[..e.len() - 1]).is_none());
        // Version 4 is not read, nor is a padded varint.
        let mut v = e.clone();
        v[2] = 4;
        assert!(Frame::decode(&v).is_none());
        let mut r = Reader(&[0x81, 0x00]);
        assert_eq!(r.var(), None);
        let mut r = Reader(&[0x80, 0x01]);
        assert_eq!(r.var(), Some(128));
    }

    /// Knows a fixed set of stations.
    struct Known(Vec<(am_crypto::NodeKey, bool)>);

    impl Directory for Known {
        fn node(&self, short: u32) -> Option<[u8; 16]> {
            let mut it = self
                .0
                .iter()
                .map(|(k, _)| k.node_id())
                .filter(|id| short_id(id) == short);
            let one = it.next()?;
            it.next().is_none().then_some(one)
        }
        fn key(&self, node: &[u8; 16]) -> Option<[u8; PUBLIC_LEN]> {
            self.0
                .iter()
                .find(|(k, with_key)| *with_key && k.node_id() == *node)
                .map(|(k, _)| k.public())
        }
    }

    #[test]
    fn short_ids_resolve_from_the_directory() {
        let a = am_crypto::NodeKey::from_seed(&[10; 32]);
        let b = am_crypto::NodeKey::from_seed(&[11; 32]);
        let dir = Known(vec![(a.clone(), true), (b.clone(), true)]);
        let f = Frame {
            from: a.node_id(),
            to: b.node_id(),
            body: Body::Ack {
                src: [3; 16],
                seq: 300,
                status: AckStatus::Duplicate,
                have: None,
                receipts: Vec::new(),
            },
        };
        let e = f.encode_with(Enc::COMPACT);
        // 12-byte header, 16-byte id, 2-byte sequence, status: 31 bytes, not 57.
        assert_eq!(e.len(), HEADER_SHORT + 16 + 2 + 1);
        assert_eq!(Frame::decode_with(&e, &dir), Some(f.clone()));
        // Without a directory the ids stay stand-ins.
        let g = Frame::decode(&e).unwrap();
        assert!(is_unresolved(&g.from) && is_unresolved(&g.to));
        assert_eq!(short_id(&g.from), short_id(&a.node_id()));
        // To everyone: short id 0.
        let e = Frame {
            to: EVERYONE,
            ..f.clone()
        }
        .encode_with(Enc::COMPACT);
        assert_eq!(Frame::decode_with(&e, &dir).unwrap().to, EVERYONE);
        // An ident names its sender exactly, directory or not.
        let i = Frame {
            from: a.node_id(),
            to: EVERYONE,
            body: Body::Ident {
                public: a.public(),
                session: 9,
            },
        };
        let e = i.encode_with(Enc::COMPACT);
        assert_eq!(e.len(), HEADER_SHORT + 32 + 4);
        assert_eq!(Frame::decode(&e), Some(i.clone()));
        // An ident whose key does not match the header's short id is refused.
        let mut bad = e.clone();
        bad[4] ^= 1;
        assert_eq!(Frame::decode(&bad), None);
        // A sender whose short id is 0 sends full ids.
        let mut z = f.clone();
        z.from[..4].copy_from_slice(&[0; 4]);
        let e = z.encode_with(Enc::COMPACT);
        assert_eq!(e[3] & LONG_IDS, LONG_IDS);
        assert_eq!(Frame::decode(&e), Some(z));
    }

    #[test]
    fn a_bundle_from_its_originator_leaves_the_key_out() {
        let a = am_crypto::NodeKey::from_seed(&[12; 32]);
        let b = am_crypto::NodeKey::from_seed(&[13; 32]);
        let w = bundle(&a, &[0x42; 100]);
        let f = Frame {
            from: a.node_id(),
            to: b.node_id(),
            body: Body::Bundle(Box::new(w.clone())),
        };
        let full = f.encode_with(Enc {
            short: true,
            elide: false,
        });
        let compact = f.encode_with(Enc::COMPACT);
        // Key, and the destination: it is the recipient.
        assert_eq!(full.len() - compact.len(), PUBLIC_LEN);
        let mut direct = f.clone();
        if let Body::Bundle(w) = &mut direct.body {
            w.dst = WireDst::Node(b.node_id());
            w.sign(&a);
        }
        let full_direct = direct.encode_with(Enc {
            short: true,
            elide: false,
        });
        let compact_direct = direct.encode_with(Enc::COMPACT);
        assert_eq!(full_direct.len() - compact_direct.len(), PUBLIC_LEN + 16);
        let dir = Known(vec![(a.clone(), true), (b.clone(), true)]);
        assert_eq!(Frame::decode_with(&compact_direct, &dir), Some(direct));
        let dir = Known(vec![(a.clone(), true), (b.clone(), true)]);
        let back = Frame::decode_with(&compact, &dir).unwrap();
        assert_eq!(back, f);
        let Body::Bundle(got) = back.body else {
            panic!("not a bundle")
        };
        assert!(got.verify());
        // A receiver without the key says so.
        let dir = Known(vec![(a.clone(), false), (b.clone(), true)]);
        assert_eq!(
            Frame::decode_with(&compact, &dir).unwrap().body,
            Body::NeedKey { seq: 7 }
        );
        // A relay's frame keeps the originator's key.
        let c = am_crypto::NodeKey::from_seed(&[16; 32]);
        let relayed = Frame {
            from: c.node_id(),
            ..f
        };
        assert_eq!(relayed.encode_with(Enc::COMPACT).len(), full.len());
    }

    #[test]
    fn version_3_bundle_fields_and_signature() {
        let key = am_crypto::NodeKey::from_seed(&[14; 32]);
        let mut b = bundle(&key, b"payload");
        b.dst = WireDst::Node([5; 16]);
        b.hop_limit = 4;
        b.region = Some(0x0831_aa5f_ffff_ffff);
        b.from_region = Some(0);
        b.sign(&key);
        b.backboned = true;
        b.copies = 1000;
        let e = b.encode_v3(true);
        let back = WireBundle::decode_v3(&e).unwrap();
        assert_eq!(back, b);
        assert!(back.verify());
        // Relays may change tier, copies and hops; not the content or times.
        let mut t = back.clone();
        t.copies = 1;
        t.hops = 3;
        t.tier = 2;
        assert!(t.verify());
        for f in [
            |t: &mut WireBundle| t.created_ms += 1000,
            |t: &mut WireBundle| t.lifetime_ms += 1000,
            |t: &mut WireBundle| t.hop_limit = 5,
            |t: &mut WireBundle| t.from_region = None,
            |t: &mut WireBundle| t.payload[0] ^= 1,
            |t: &mut WireBundle| t.form = Form::Legacy,
        ] {
            let mut t = back.clone();
            f(&mut t);
            assert!(!t.verify());
        }
        // A legacy bundle travels whole in a version 3 frame and keeps its signature.
        let old = bundle_in(Form::Legacy, &key, b"old");
        let e = old.encode_v3(true);
        assert_eq!(e[0], BF_LEGACY);
        let back = WireBundle::decode_v3(&e).unwrap();
        assert_eq!(back, old);
        assert!(back.verify());
        // Unknown flags are refused.
        let mut e = b.encode_v3(true);
        e[0] |= 0x40;
        assert_eq!(WireBundle::decode_v3(&e), None);
    }

    #[test]
    fn ack_extensions_round_trip() {
        let key = am_crypto::NodeKey::from_seed(&[4; 32]);
        let signed = WireReceipt::sign(&key, [3; 16], 300);
        for (have, receipts) in [
            (None, vec![]),
            (Some(vec![0b1011]), vec![]),
            (None, vec![WireReceipt::Secret([7; 16])]),
            (Some(vec![0xff; HAVE_MAX_BYTES]), vec![signed; RECEIPTS_MAX]),
        ] {
            let f = Frame {
                from: [1; 16],
                to: [2; 16],
                body: Body::Ack {
                    src: [3; 16],
                    seq: u32::MAX,
                    status: AckStatus::UnknownKey,
                    have,
                    receipts: receipts.clone(),
                },
            };
            assert_eq!(Frame::decode(&f.encode()), Some(f));
            let f = Frame {
                from: [1; 16],
                to: [2; 16],
                body: Body::Receipts(receipts.clone()),
            };
            // A receipts frame without any is refused.
            let back = (!receipts.is_empty()).then(|| f.clone());
            assert_eq!(Frame::decode(&f.encode()), back);
        }
        // A version 2 ack cannot say UnknownKey.
        let f = Frame {
            from: [1; 16],
            to: [2; 16],
            body: Body::Ack {
                src: [3; 16],
                seq: 1,
                status: AckStatus::UnknownKey,
                have: None,
                receipts: Vec::new(),
            },
        };
        assert_eq!(Frame::decode(&f.encode_legacy()), None);
    }

    #[test]
    fn version_2_frames_still_read() {
        let key = am_crypto::NodeKey::from_seed(&[15; 32]);
        let b = bundle_in(Form::Legacy, &key, b"from an older router");
        for body in [
            Body::Bundle(Box::new(b)),
            Body::Ack {
                src: [3; 16],
                seq: 9,
                status: AckStatus::Accepted,
                have: None,
                receipts: Vec::new(),
            },
            Body::Frag {
                msg: 70_000,
                index: 1,
                count: 2,
                piece: vec![1, 2, 3],
            },
            Body::Qsy {
                slot: 2,
                ok: true,
                table: Some(0xdead_beef),
            },
            Body::Qsy {
                slot: 0,
                ok: false,
                table: None,
            },
        ] {
            let f = Frame {
                from: key.node_id(),
                to: [4; 16],
                body,
            };
            assert_eq!(Frame::decode(&f.encode_legacy()), Some(f));
        }
    }

    /// Fixed bytes for other implementations to check against (the phone core, tools).
    #[test]
    fn sealed_frames_check_only_with_the_right_key_session_and_bytes() {
        let a = am_crypto::NodeKey::from_seed(&[20; 32]);
        let b = am_crypto::NodeKey::from_seed(&[21; 32]);
        let c = am_crypto::NodeKey::from_seed(&[22; 32]);
        let dir = Known(vec![(a.clone(), true), (b.clone(), true)]);
        let pair = a.pair_key(&b.public()).unwrap();
        let ack = Frame {
            from: a.node_id(),
            to: b.node_id(),
            body: Body::Ack {
                src: [3; 16],
                seq: 300,
                status: AckStatus::Accepted,
                have: None,
                receipts: Vec::new(),
            },
        };
        let sealing = Sealing {
            seal: Seal::Mac(&pair),
            session: 77,
            counter: 5,
        };
        let plain = ack.encode_with(Enc::COMPACT);
        let e = ack.encode_sealed(Enc::COMPACT, Some(&sealing));
        // A one-byte counter and an 8-byte tag.
        assert_eq!(e.len(), plain.len() + 1 + am_crypto::MAC_LEN);
        assert_eq!(e[3] & SEALED, SEALED);
        let (g, o) = Frame::decode_sealed(&e, &dir).unwrap();
        assert_eq!(g, ack);
        let o = o.unwrap();
        assert_eq!(o.counter, 5);
        let b_pair = b.pair_key(&a.public()).unwrap();
        assert!(o.check_mac(&g, 77, &b_pair));
        // Another session, another key, or a signature check: no.
        assert!(!o.check_mac(&g, 78, &b_pair));
        assert!(!o.check_mac(&g, 77, &c.pair_key(&a.public()).unwrap()));
        assert!(!o.check_sig(&g, 77, &a.public()));
        // Any byte changed: no (a changed tag byte, a changed status, a changed counter).
        for i in [HEADER_SHORT, HEADER_SHORT + 3, e.len() - 1] {
            let mut bad = e.clone();
            bad[i] ^= 2;
            if let Some((g, Some(o))) = Frame::decode_sealed(&bad, &dir) {
                assert!(!o.check_mac(&g, 77, &b_pair), "byte {i}");
            }
        }
        // The same frame with full ids carries the same seal.
        let long = ack.encode_sealed(Enc::default(), Some(&sealing));
        let (g, o) = Frame::decode_sealed(&long, &()).unwrap();
        assert!(o.unwrap().check_mac(&g, 77, &b_pair));
        // Unsealed frames read as before, with no seal.
        assert_eq!(Frame::decode_sealed(&plain, &dir).unwrap().1, None);

        // A hello to everyone is signed; it survives being cut into pieces.
        let hello = Frame {
            from: a.node_id(),
            to: EVERYONE,
            body: Body::Hello(WireHello {
                session: 77,
                summary: vec![0x5a; 200],
                ..WireHello::default()
            }),
        };
        let signed = Sealing {
            seal: Seal::Sign(&a),
            session: 77,
            counter: 300,
        };
        let pieces = hello.encode_for_sealed(120, 9, Enc::COMPACT, Some(&signed));
        assert!(pieces.len() > 1);
        let mut r = Reassembly::default();
        let mut whole = None;
        for p in &pieces {
            let Some(Frame {
                body:
                    Body::Frag {
                        msg,
                        index,
                        count,
                        piece,
                    },
                ..
            }) = Frame::decode_with(p, &dir)
            else {
                panic!("pieces are frags");
            };
            whole = whole.or(r.add(a.node_id(), msg, index, count, piece, false, 0));
        }
        let (g, o) = Frame::decode_sealed(&whole.unwrap(), &dir).unwrap();
        assert_eq!(g, hello);
        let o = o.unwrap();
        assert_eq!(o.counter, 300);
        assert!(o.check_sig(&g, 77, &a.public()));
        assert!(!o.check_sig(&g, 77, &b.public()));
        assert!(!o.check_sig(&g, 76, &a.public()));
    }

    #[test]
    fn conformance_vectors() {
        let hexs = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let a = am_crypto::NodeKey::from_seed(&[1; 32]);
        let mut to = [0u8; 16];
        to[..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        to[4] = 1;
        let ack = Frame {
            from: a.node_id(),
            to,
            body: Body::Ack {
                src: a.node_id(),
                seq: 200,
                status: AckStatus::Accepted,
                have: None,
                receipts: Vec::new(),
            },
        };
        let id = hexs(&a.node_id());
        assert_eq!(
            hexs(&ack.encode_with(Enc::COMPACT)),
            format!("41520304{}deadbeef{id}c80100", &id[..8])
        );
        // One receipt by its secret: count, kind, secret.
        let receipts = Frame {
            from: a.node_id(),
            to,
            body: Body::Receipts(vec![WireReceipt::Secret([0x5a; 16])]),
        };
        assert_eq!(
            hexs(&receipts.encode_with(Enc::COMPACT)),
            format!("4152030b{}deadbeef0100{}", &id[..8], "5a".repeat(16))
        );
        let frag = Frame {
            from: a.node_id(),
            to: EVERYONE,
            body: Body::Frag {
                msg: 0x1_0203,
                index: 1,
                count: 3,
                piece: vec![0xaa, 0xbb],
            },
        };
        assert_eq!(
            hexs(&frag.encode_with(Enc::COMPACT)),
            format!("41520305{}000000000203 0103aabb", &id[..8]).replace(' ', "")
        );
        // A channel bundle, key included: flags, key, seq, channel, class, tier,
        // protection, created (s), lifetime (s), payload, signature, tier, copies, hops.
        let mut b = bundle(&a, b"hi");
        b.seq = 1;
        b.sign(&a);
        let e = b.encode_v3(true);
        let head = format!(
            "11{}012a070200{:08x}{}02{}",
            hexs(&a.public()),
            1_700_000_000u32,
            "901c",
            "6869"
        );
        assert_eq!(hexs(&e[..head.len() / 2]), head);
        assert_eq!(hexs(&e[head.len() / 2 + SIGNATURE_LEN..]), "022000");
    }

    #[test]
    fn a_partial_frame_reports_its_gaps_and_lives_while_pieces_come() {
        let mut r = Reassembly::default();
        let from = [9; 16];
        assert!(r.add(from, 5, 0, 4, vec![0], true, 0).is_none());
        assert!(r.add(from, 5, 3, 4, vec![3], true, 25_000).is_none());
        // Each piece restarts the time-to-live.
        r.expire(50_000, 30_000);
        let have = r.report(from, 5).unwrap();
        assert_eq!(have, [0b1001]);
        assert_eq!(missing_pieces(&have, 4), [1, 2]);
        // Reported once per quiet spell.
        assert!(r.idle_reports(60_000, 5_000).is_empty());
        assert!(r.add(from, 5, 1, 4, vec![1], true, 61_000).is_none());
        let idle = r.idle_reports(70_000, 5_000);
        assert_eq!(idle, [(from, 5, vec![0b1011])]);
        assert_eq!(
            r.add(from, 5, 2, 4, vec![2], true, 71_000),
            Some(vec![0, 1, 2, 3])
        );
        // A frame to everyone is never reported.
        assert!(r.add(from, 6, 0, 2, vec![0], false, 0).is_none());
        assert!(r.report(from, 6).is_none());
        assert!(r.idle_reports(100_000, 5_000).is_empty());
    }

    #[test]
    fn a_batch_round_trips_and_one_bad_bundle_does_not_spoil_it() {
        let me = am_crypto::NodeKey::from_seed(&[1; 32]);
        let other = am_crypto::NodeKey::from_seed(&[2; 32]);
        let to = am_crypto::NodeKey::from_seed(&[3; 32]);
        let bundles = vec![Ok(bundle(&me, b"one")), Ok(bundle(&other, b"two"))];
        let f = Frame {
            from: me.node_id(),
            to: to.node_id(),
            body: Body::Batch { num: 513, bundles },
        };
        let b = f.encode_with(Enc::COMPACT);
        // Kind, short ids, number, count.
        assert_eq!(b[3], 10);
        assert_eq!(b[HEADER_SHORT..HEADER_SHORT + 3], [2, 1, 2]);
        let both = Known(vec![(me, true), (to, true)]);
        assert_eq!(Frame::decode_with(&b, &both), Some(f.clone()));
        // The sender's key is not known: its own bundle needs it, the other carries its
        // originator's.
        let Body::Batch { bundles, .. } = Frame::decode(&b).unwrap().body else {
            panic!("a batch");
        };
        assert_eq!(bundles[0], Err(AckStatus::UnknownKey));
        assert!(bundles[1].is_ok());
        // One that cannot be read is answered as invalid, the rest are taken.
        let mut bad = b.clone();
        bad[HEADER_SHORT + 4] |= BF_CHANNEL | BF_DST_TO;
        let Body::Batch { bundles, .. } = Frame::decode_with(&bad, &both).unwrap().body else {
            panic!("a batch");
        };
        assert_eq!(bundles[0], Err(AckStatus::Invalid));
        assert!(bundles[1].is_ok());
        // Cut short, empty or too many: not a frame.
        for cut in HEADER_SHORT..b.len() {
            assert_eq!(Frame::decode_with(&b[..cut], &both), None, "{cut}");
        }
        for n in [0, 3, 255] {
            let mut bad = b.clone();
            bad[HEADER_SHORT + 2] = n;
            assert_eq!(Frame::decode_with(&bad, &both), None);
        }
        let ack = Frame {
            from: [1; 16],
            to: [2; 16],
            body: Body::Ack {
                src: [2; 16],
                seq: 513,
                status: AckStatus::Batch,
                have: Some(vec![0, 5]),
                receipts: Vec::new(),
            },
        };
        assert_eq!(Frame::decode(&ack.encode_with(Enc::default())), Some(ack));
    }

    #[test]
    fn a_hello_ends_with_the_salt_of_its_summary() {
        let hello = |salt| Frame {
            from: [1; 16],
            to: [9; 16],
            body: Body::Hello(WireHello {
                summary: vec![5; 8],
                salt,
                ..WireHello::default()
            }),
        };
        // As v0.1.0 sends it, and as it reads the others: it skips what follows.
        let old = hello(None).encode();
        assert_eq!(Frame::decode(&old), Some(hello(None)));
        for salt in [0, 7] {
            let e = hello(Some(salt)).encode();
            assert_eq!(e, [&old[..], &[salt]].concat());
            assert_eq!(Frame::decode(&e), Some(hello(Some(salt))));
            // A still later field.
            assert_eq!(
                Frame::decode(&[&e[..], &[1, 2, 3]].concat()),
                Some(hello(Some(salt)))
            );
        }
    }

    #[test]
    fn a_frame_for_several_stations_round_trips() {
        let me = am_crypto::NodeKey::from_seed(&[1; 32]);
        let to = am_crypto::NodeKey::from_seed(&[3; 32]);
        let known = Known(vec![(me.clone(), true), (to.clone(), true)]);
        let mut b = bundle(&me, b"for all of you");
        // Its destination is the addressed station: still named, for the others.
        b.dst = WireDst::Node(to.node_id());
        b.sign(&me);
        let f = Frame {
            from: me.node_id(),
            to: to.node_id(),
            body: Body::Shared {
                also: vec![(0x0102_0304, 2), (0x0506_0708, 300)],
                bundle: Box::new(b),
            },
        };
        let e = f.encode_with(Enc::COMPACT);
        assert_eq!(e[3], 12);
        assert_eq!(Frame::decode_with(&e, &known), Some(f.clone()));
        // A reader that does not know the addressed station reads the same bundle.
        let Some(Frame {
            body: Body::Shared { bundle, .. },
            ..
        }) = Frame::decode_with(&e, &Known(vec![(me, true)]))
        else {
            panic!("a shared frame");
        };
        assert!(bundle.verify());
        // The first piece says whom it names, with short and with full ids.
        for enc in [Enc::COMPACT, Enc::default()] {
            let first = &f.encode_with(enc)[..60];
            assert!(shares_with(first, 0x0506_0708));
            assert!(!shares_with(first, 0x0506_0709));
            assert!(!shares_with(&first[..HEADER_SHORT + 3], 0x0506_0708));
        }
        // Nobody or too many named: not a frame.
        for n in [0, 4, 255] {
            let mut bad = e.clone();
            bad[HEADER_SHORT] = n;
            assert_eq!(Frame::decode_with(&bad, &known), None);
        }
    }

    #[test]
    fn a_hello_says_it_reads_batches_as_one_more_view_tag() {
        let hello = |views: Vec<[u8; 4]>, batches| Frame {
            from: [1; 16],
            to: EVERYONE,
            body: Body::Hello(WireHello {
                session: 1,
                views,
                area: am_geo::Cell::from_lat_lng(39.47, -0.38, am_geo::Cell::AREA_RES).ok(),
                batches,
                ..WireHello::default()
            }),
        };
        let f = hello(vec![[7; 4]], true);
        let b = f.encode();
        assert_eq!(Frame::decode(&b), Some(f));
        // What a router that predates it reads: a tag count within bounds.
        let plain = hello(vec![[7; 4]], false).encode();
        assert_eq!(b.len(), plain.len() + 4);
        let at = plain.len() - 4 * 3 - 1;
        assert_eq!((plain[at], b[at]), (3, 4));
        assert_eq!(b[at + 5..at + 9], BATCH_TAG);
    }

    #[test]
    fn a_hello_says_whether_it_hears_the_station_as_one_more_view_tag() {
        let hello = |hears| Frame {
            from: [1; 16],
            to: [2; 16],
            body: Body::Hello(WireHello {
                session: 1,
                views: vec![[7; 4]],
                batches: true,
                area: None,
                hears,
                ..WireHello::default()
            }),
        };
        let plain = hello(None).encode();
        for (hears, tag) in [(true, HEARS_TAG), (false, DEAF_TAG)] {
            let f = hello(Some(hears));
            let b = f.encode();
            assert_eq!(Frame::decode(&b), Some(f));
            // What a router that predates it reads: a tag count within bounds.
            assert_eq!(b.len(), plain.len() + 4);
            let at = plain.len() - 4 * 2 - 1;
            assert_eq!((plain[at], b[at]), (2, 3));
            assert_eq!(b[at + 5..at + 9], tag);
        }
        // Never more tags than an older router takes.
        let mut full = hello(Some(true));
        if let Body::Hello(h) = &mut full.body {
            h.views = vec![[7; 4]; 4];
        }
        let Some(Body::Hello(h)) = Frame::decode(&full.encode()).map(|f| f.body) else {
            panic!("not a hello");
        };
        assert_eq!((h.views.len(), h.hears, h.batches), (2, Some(true), true));
    }

    #[test]
    fn a_pieces_report_round_trips() {
        let f = Frame {
            from: [1; 16],
            to: [2; 16],
            body: Body::Ack {
                src: [2; 16],
                seq: 77,
                status: AckStatus::Pieces,
                have: Some(vec![0b1011, 0x01]),
                receipts: Vec::new(),
            },
        };
        let b = f.encode_with(Enc::default());
        assert_eq!(Frame::decode(&b), Some(f));
    }
}
