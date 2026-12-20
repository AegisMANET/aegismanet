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
//! | `Qsy` | slot (1), flags (1, bit 0: accepted): move to a working slot with the recipient, or (slot 0) back to the calling channel |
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

use am_crypto::{PUBLIC_LEN, SIGNATURE_LEN};

/// Frame magic.
pub const MAGIC: [u8; 2] = *b"AR";
/// Wire version.
pub const VERSION: u8 = 2;
/// Oldest wire version still read.
pub const MIN_VERSION: u8 = 1;
/// Header length.
pub const HEADER: usize = 2 + 1 + 1 + 16 + 16;
/// `Frag` body header length.
pub const FRAG_HEADER: usize = 4 + 2 + 2;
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
/// Longest gateway record carried, in bytes (a record with a full credential chain is
/// under 3 KB).
pub const GATEWAY_MAX_BYTES: usize = 4096;
/// Longest backbone beacon carried, in bytes.
pub const BEACON_MAX_BYTES: usize = 320;

const BUNDLE_CONTEXT: &[u8] = b"aegismanet bundle v1";
const BUNDLE_CONTEXT_V2: &[u8] = b"aegismanet bundle v2";

const B_BACKBONED: u8 = 1;
const B_REGION: u8 = 2;
const B_FROM_REGION: u8 = 4;
const TOMB_CONTEXT: &[u8] = b"aegismanet cancel v1";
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
    /// Receipt for a bundle.
    Ack {
        /// Originator node id.
        src: [u8; 16],
        /// Sequence number.
        seq: u32,
        /// Outcome.
        status: AckStatus,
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
    /// Calling channel and working slots (issue 36): sent on the calling channel, a
    /// proposal (`ok` false) to move the exchange with the recipient to `slot`, or the
    /// recipient's answer (`ok` true: both move). `slot` 0 says "not now" to a
    /// proposal, or, sent on the slot, "done, back to the calling channel".
    Qsy {
        /// Working slot, 1 or more; 0 for the calling channel.
        slot: u8,
        /// An acceptance rather than a proposal.
        ok: bool,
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
}

impl AckStatus {
    /// The sender's copy has done its job on this hop.
    #[must_use]
    pub const fn taken(self) -> bool {
        matches!(self, Self::Accepted | Self::Duplicate)
    }

    const fn code(self) -> u8 {
        match self {
            Self::Accepted => 0,
            Self::Duplicate => 1,
            Self::Rejected => 2,
            Self::Expired => 3,
            Self::Invalid => 4,
        }
    }

    const fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            0 => Self::Accepted,
            1 => Self::Duplicate,
            2 => Self::Rejected,
            3 => Self::Expired,
            4 => Self::Invalid,
            _ => return None,
        })
    }
}

/// Hello content.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WireHello {
    /// Sender's session.
    pub session: u32,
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
    /// Channels the sender subscribes to.
    pub channels: Vec<u32>,
    /// Cancels the sender knows of.
    pub tombstones: Vec<WireTombstone>,
    /// Tags of the backbone views whose beacons the sender carries (at most
    /// [`HELLO_VIEWS`]), so that neighbours hand it only beacons of other views.
    pub views: Vec<[u8; 4]>,
}

/// Most view tags in a hello.
pub const HELLO_VIEWS: usize = 4;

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

    /// Bytes the originator signs. Without region hints, the version 1 bytes.
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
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

    /// Encode the bundle alone (also the on-disk format).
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
        })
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
}

impl Frame {
    /// Encode.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Vec::with_capacity(HEADER + 64);
        w.extend_from_slice(&MAGIC);
        w.push(VERSION);
        w.push(match &self.body {
            Body::Ident { .. } => K_IDENT,
            Body::Hello(_) => K_HELLO,
            Body::Bundle(_) => K_BUNDLE,
            Body::Ack { .. } => K_ACK,
            Body::Frag { .. } => K_FRAG,
            Body::Name(_) => K_NAME,
            Body::Beacon(_) => K_BEACON,
            Body::Gateway(_) => K_GATEWAY,
            Body::Qsy { .. } => K_QSY,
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
            Body::Ack { src, seq, status } => {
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
            Body::Qsy { slot, ok } => {
                w.push(*slot);
                w.push(u8::from(*ok));
            }
        }
        w
    }

    /// Decode; `None` if it is not a valid router frame of this version.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Reader(b);
        if r.arr::<2>()? != MAGIC || !(MIN_VERSION..=VERSION).contains(&r.u8()?) {
            return None;
        }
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
                    refresh: flags & 1 != 0,
                    leaf: flags & 2 != 0,
                    amateur: flags & 4 != 0,
                    bridge: flags & 8 != 0,
                    emergency: flags & 16 != 0,
                    gateway: flags & 32 != 0,
                    out_of_service: flags & 64 != 0,
                    backbone_p,
                    views,
                    summary,
                    channels,
                    tombstones,
                })
            }
            K_BUNDLE => Body::Bundle(Box::new(WireBundle::read(&mut r)?)),
            K_ACK => Body::Ack {
                src: r.arr()?,
                seq: r.u32()?,
                status: AckStatus::from_code(r.u8()?)?,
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
            K_QSY => {
                let slot = r.u8()?;
                let flags = r.u8()?;
                Body::Qsy {
                    slot,
                    ok: flags & 1 != 0,
                }
            }
            _ => return None,
        };
        r.0.is_empty().then_some(Self { from, to, body })
    }

    /// Encode, split into `Frag` frames when longer than `mtu`. Empty if the frame
    /// cannot fit even in [`MAX_PIECES`] pieces.
    #[must_use]
    pub fn encode_for(&self, mtu: usize, msg: u32) -> Vec<Vec<u8>> {
        let whole = self.encode();
        if whole.len() <= mtu {
            return vec![whole];
        }
        let room = mtu.saturating_sub(HEADER + FRAG_HEADER);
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
                .encode()
            })
            .collect()
    }
}

/// Joins `Frag` pieces, per sender. Partial frames are dropped after `ttl_ms`.
#[derive(Debug, Default)]
pub struct Reassembly {
    partial: std::collections::HashMap<([u8; 16], u32), Partial>,
}

#[derive(Debug)]
struct Partial {
    pieces: Vec<Option<Vec<u8>>>,
    first_ms: u64,
}

/// Most partial frames held at once (from all senders on a link).
const MAX_PARTIAL: usize = 64;

impl Reassembly {
    /// Add a piece; returns the whole frame's bytes when the last piece arrives.
    pub fn add(
        &mut self,
        from: [u8; 16],
        msg: u32,
        index: u16,
        count: u16,
        piece: Vec<u8>,
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        if self.partial.len() >= MAX_PARTIAL && !self.partial.contains_key(&(from, msg)) {
            // Drop the oldest partial frame.
            let oldest = self
                .partial
                .iter()
                .min_by_key(|(_, p)| p.first_ms)
                .map(|(k, _)| *k)?;
            self.partial.remove(&oldest);
        }
        let p = self.partial.entry((from, msg)).or_insert_with(|| Partial {
            pieces: vec![None; count as usize],
            first_ms: now_ms,
        });
        if p.pieces.len() != count as usize {
            self.partial.remove(&(from, msg));
            return None;
        }
        p.pieces[index as usize] = Some(piece);
        if p.pieces.iter().all(Option::is_some) {
            let p = self.partial.remove(&(from, msg))?;
            return Some(p.pieces.into_iter().flatten().flatten().collect());
        }
        None
    }

    /// Forget partial frames older than `ttl_ms`.
    pub fn expire(&mut self, now_ms: u64, ttl_ms: u64) {
        self.partial
            .retain(|_, p| now_ms.saturating_sub(p.first_ms) < ttl_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(key: &am_crypto::NodeKey, payload: &[u8]) -> WireBundle {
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
        t.lifetime_ms += 1;
        assert!(!t.verify());
        let mut t = b;
        t.dst = WireDst::Channel(43);
        assert!(!t.verify());
    }

    #[test]
    fn region_hints_are_signed_and_version_1_still_reads() {
        let key = am_crypto::NodeKey::from_seed(&[5; 32]);
        let v1 = bundle(&key, b"old");
        // A version 1 bundle: no trailer at all.
        let mut old = v1.encode();
        old.pop();
        let back = WireBundle::decode(&old).unwrap();
        assert_eq!(back, v1);
        assert!(back.verify());
        let mut b = bundle(&key, b"new");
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
        let mut e = h.encode();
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
    fn fragments_rejoin_in_any_order() {
        let key = am_crypto::NodeKey::from_seed(&[3; 32]);
        let b = bundle(&key, &[0x5a; 3000]);
        let f = Frame {
            from: key.node_id(),
            to: EVERYONE,
            body: Body::Bundle(Box::new(b)),
        };
        let pieces = f.encode_for(500, 77);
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
            out = r.add(from, msg, index, count, piece, 0);
        }
        assert_eq!(Frame::decode(&out.unwrap()), Some(f));
    }

    #[test]
    fn junk_is_refused() {
        assert!(Frame::decode(b"AMT0{}").is_none());
        assert!(Frame::decode(&[]).is_none());
        let key = am_crypto::NodeKey::from_seed(&[4; 32]);
        let mut e = Frame {
            from: key.node_id(),
            to: EVERYONE,
            body: Body::Ack {
                src: [1; 16],
                seq: 1,
                status: AckStatus::Accepted,
            },
        }
        .encode();
        e.push(0);
        assert!(Frame::decode(&e).is_none());
    }
}
