//! The two router frames a leaf needs: a signed `Bundle` it originates, and the `Ack`
//! the router answers with. This module repeats only those kinds of the live router's
//! frame format (`am-router::wire`) so the phone does not link the host daemon.
//! `tests/against_node.rs` checks that the router accepts what this module writes and
//! that this module reads what the router sends.
//!
//! Bundles go out in the router's compact version 3 form (CBOR payload, second times),
//! so that a message from a phone costs no more airtime on the mesh's radio links than
//! one typed at a node; they always carry the phone's key and full 16-byte ids. Idents
//! and acks go out in version 1, which routers still read. The phone reads bundles and
//! acks of versions 1 to 3; on a leaf link a router sends full ids and keys.
//!
//! Until `am-wire` defines the mesh-wide bundle format, the payload layout is the
//! router's (see `am-router`'s `payload` module): CBOR in version 3, JSON before.

use am_crypto::{NodeKey, PUBLIC_LEN, SIGNATURE_LEN};
use serde::{Deserialize, Serialize};

const MAGIC: [u8; 2] = *b"AR";
const VERSION: u8 = 1;
const K_IDENT: u8 = 1;
const K_BUNDLE: u8 = 3;
const K_ACK: u8 = 4;
const BUNDLE_CONTEXT: &[u8] = b"aegismanet bundle v1";
const BUNDLE_CONTEXT_V2: &[u8] = b"aegismanet bundle v2";
const BUNDLE_CONTEXT_V3: &[u8] = b"aegismanet bundle v3";
/// Router wire version 3.
const V3: u8 = 3;
/// Version 3 kind bit: full 16-byte ids in the header.
const LONG_IDS: u8 = 0x80;
const BF_KEY: u8 = 0x01;
const BF_REGION: u8 = 0x02;
const BF_FROM_REGION: u8 = 0x04;
const BF_BACKBONED: u8 = 0x08;
const BF_CHANNEL: u8 = 0x10;
const BF_HOP_LIMIT: u8 = 0x20;
const BF_LEGACY: u8 = 0x80;
const DEFAULT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
/// Content types a version 3 payload names by code (the router's public dictionary).
const CONTENT_TYPES: [&str; 3] = [
    DEFAULT_CONTENT_TYPE,
    "text/plain",
    "text/vnd.aegis.form; charset=utf-8",
];
/// Host class names, in the order of their wire codes.
const CLASS_NAMES: [&str; 9] = [
    "sos",
    "sos-ack",
    "responder-ops",
    "triage",
    "bulletin",
    "reunification",
    "status",
    "chat",
    "experiment",
];
/// Frame header length: magic, version, kind, sender, recipient.
pub const HEADER: usize = 2 + 1 + 1 + 16 + 16;
/// Recipient meaning "whoever is on the link".
pub const EVERYONE: [u8; 16] = [0; 16];
/// Replication tokens for a fan-out to the neighbourhood (no limit).
pub const UNLIMITED_COPIES: u16 = u16::MAX;
/// The neighbourhood channel id.
pub const NEIGHBOURHOOD: u32 = 0;

/// Message classes a leaf may originate. Each maps to the host's class of the same name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LeafClass {
    /// Person-to-person and group text.
    Chat,
    /// "I am safe" / "looking for".
    Reunification,
    /// Distress call (256 bytes at most).
    Sos,
}

impl LeafClass {
    /// Code on the wire: the class's index in the host's class list.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Sos => 0,
            Self::Reunification => 5,
            Self::Chat => 7,
        }
    }

    /// Name in the payload.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sos => "sos",
            Self::Reunification => "reunification",
            Self::Chat => "chat",
        }
    }

    /// The class rules shared with every node.
    #[must_use]
    pub const fn rules(self) -> am_types::ClassRules {
        match self {
            Self::Sos => am_types::MessageClass::Sos,
            Self::Reunification => am_types::MessageClass::Reunification,
            Self::Chat => am_types::MessageClass::Chat,
        }
        .rules()
    }

    fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "sos" => Self::Sos,
            "reunification" => Self::Reunification,
            "chat" => Self::Chat,
            _ => return None,
        })
    }
}

/// Where a leaf's message goes.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum LeafDestination {
    /// One node, by its 32-digit hex id.
    Node {
        /// Node id.
        id: String,
    },
    /// An open channel, by name.
    Channel {
        /// Channel name.
        name: String,
    },
    /// Every node within `hops` hops.
    Neighbourhood {
        /// Hop limit (at least 1).
        hops: u8,
    },
}

/// Channel id of an open channel: FNV-1a of the trimmed, lower-cased name, never the
/// neighbourhood id. Must match `am_router::router::channel_id`.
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

/// The router's payload: the message as the originator's user wrote it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payload {
    /// Message id, 32 hex digits.
    pub mid: String,
    /// Sender's display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_name: Option<String>,
    /// The message.
    pub message: Submission,
    /// Creation, ms since the Unix epoch.
    pub created_ms: u64,
}

/// The fields of `am_host::message::Submission` a leaf fills in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Submission {
    /// Class name.
    pub class: String,
    /// Destination, in the host's tagged form.
    pub destination: serde_json::Value,
    /// Protection: always `signed` from a leaf for now.
    #[serde(default = "signed")]
    pub protection: String,
    /// MIME type of `body`.
    pub content_type: String,
    /// Text.
    pub body: String,
}

fn signed() -> String {
    "signed".into()
}

/// What a leaf is sending.
#[derive(Debug, Clone)]
pub struct Outgoing<'a> {
    /// Message id.
    pub mid: [u8; 16],
    /// Router sequence number for this leaf's node key; never reused.
    pub seq: u32,
    /// Class.
    pub class: LeafClass,
    /// Destination.
    pub destination: &'a LeafDestination,
    /// Text.
    pub body: &'a str,
    /// Sender's display name.
    pub sender_name: Option<&'a str>,
    /// Now, ms since the Unix epoch.
    pub now_ms: u64,
    /// Replication tokens for unicast and channel messages.
    pub copies: u16,
    /// Label for amateur links: an amateur's message, or emergency traffic.
    pub label: am_types::OriginLabel,
}

/// Why a message cannot be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    /// The node id is not 32 hex digits.
    BadNodeId,
    /// Larger than the class allows.
    TooLarge {
        /// The class limit in bytes.
        limit: u32,
    },
}

pub(crate) fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

pub(crate) fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.trim();
    if s.len() != N * 2 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// A signed `Bundle` frame from `key` to the node `to` (or [`EVERYONE`]).
///
/// # Errors
/// A malformed node id, or a body over the class limit.
pub fn bundle_frame(key: &NodeKey, to: [u8; 16], m: &Outgoing<'_>) -> Result<Vec<u8>, BuildError> {
    let rules = m.class.rules();
    if m.body.len() > rules.max_size as usize {
        return Err(BuildError::TooLarge {
            limit: rules.max_size,
        });
    }
    // The destination in the signed layout, whether the bundle's destination is a
    // channel id on the wire, the hop limit, the copies, and the payload's destination
    // field (absent for a node: the bundle says it).
    let mut e = minicbor::Encoder::new(Vec::with_capacity(m.body.len() + 32));
    let (dst, channel, hop_limit, copies, dest_field) = match m.destination {
        LeafDestination::Node { id } => {
            let n = unhex::<16>(id).ok_or(BuildError::BadNodeId)?;
            let mut d = vec![0u8];
            d.extend_from_slice(&n);
            (d, None, 0, m.copies, false)
        }
        LeafDestination::Channel { name } => {
            let c = channel_id(name);
            let mut d = vec![1u8];
            d.extend_from_slice(&c.to_be_bytes());
            (d, Some(c), 0, m.copies, true)
        }
        LeafDestination::Neighbourhood { hops } => {
            let mut d = vec![1u8];
            d.extend_from_slice(&NEIGHBOURHOOD.to_be_bytes());
            let hops = (*hops).max(1);
            (d, Some(NEIGHBOURHOOD), hops, UNLIMITED_COPIES, true)
        }
    };
    // CBOR into a Vec cannot fail.
    let _ = (|| -> Result<(), minicbor::encode::Error<core::convert::Infallible>> {
        let label = m.label.code();
        e.map(
            2 + u64::from(m.sender_name.is_some())
                + u64::from(dest_field)
                + u64::from(label.is_some()),
        )?;
        e.u8(0)?.bytes(&m.mid)?;
        e.u8(1)?.str(m.body)?;
        if let Some(n) = m.sender_name {
            e.u8(2)?.str(n)?;
        }
        match m.destination {
            LeafDestination::Node { .. } => {}
            LeafDestination::Channel { name } => {
                e.u8(4)?.array(2)?.u8(3)?.str(name)?;
            }
            LeafDestination::Neighbourhood { .. } => {
                e.u8(4)?.array(2)?.u8(1)?.u8(hop_limit)?;
            }
        }
        if let Some(c) = label {
            e.u8(9)?.u8(c)?;
        }
        Ok(())
    })();
    let payload = e.into_writer();
    let tier = rules.default_tier as u8;
    let created_s = u32::try_from(m.now_ms / 1000).unwrap_or(u32::MAX);
    let lifetime_s = u32::try_from(rules.default_lifetime_ms / 1000).unwrap_or(u32::MAX);

    // What the originator signs, in the router's fixed version 3 layout.
    let mut msg = BUNDLE_CONTEXT_V3.to_vec();
    msg.extend_from_slice(&key.public());
    msg.extend_from_slice(&m.seq.to_be_bytes());
    msg.extend_from_slice(&dst);
    msg.extend_from_slice(&[m.class.code(), tier, 0 /* signed only */]);
    msg.extend_from_slice(&created_s.to_be_bytes());
    msg.extend_from_slice(&lifetime_s.to_be_bytes());
    msg.push(hop_limit);
    msg.push(0); // no region hints
    msg.extend_from_slice(&[0; 16]);
    msg.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    msg.extend_from_slice(&payload);
    let sig = key.sign(&msg);

    let mut w = Vec::with_capacity(HEADER + payload.len() + 140);
    w.extend_from_slice(&MAGIC);
    w.push(V3);
    w.push(K_BUNDLE | LONG_IDS);
    w.extend_from_slice(&key.node_id());
    w.extend_from_slice(&to);
    let mut flags = BF_KEY;
    if channel.is_some() {
        flags |= BF_CHANNEL;
    }
    if hop_limit != 0 {
        flags |= BF_HOP_LIMIT;
    }
    w.push(flags);
    w.extend_from_slice(&key.public());
    put_var(&mut w, u64::from(m.seq));
    match channel {
        Some(c) => put_var(&mut w, u64::from(c)),
        None => w.extend_from_slice(&dst[1..]),
    }
    w.extend_from_slice(&[m.class.code(), tier, 0]);
    w.extend_from_slice(&created_s.to_be_bytes());
    put_var(&mut w, u64::from(lifetime_s));
    if hop_limit != 0 {
        w.push(hop_limit);
    }
    put_var(&mut w, payload.len() as u64);
    w.extend_from_slice(&payload);
    w.extend_from_slice(&sig);
    w.push(tier);
    put_var(&mut w, u64::from(copies));
    w.push(0); // hops travelled
    Ok(w)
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

/// Read a shortest-form unsigned LEB128 varint at `*pos`.
fn get_var(b: &[u8], pos: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..10 {
        let x = *b.get(*pos)?;
        *pos += 1;
        let bits = u64::from(x & 0x7f);
        if i == 9 && bits > 1 {
            return None;
        }
        v |= bits << (7 * i);
        if x & 0x80 == 0 {
            return (i == 0 || x != 0).then_some(v);
        }
    }
    None
}

fn header(kind: u8, from: [u8; 16], to: [u8; 16]) -> Vec<u8> {
    let mut w = Vec::with_capacity(HEADER + 40);
    w.extend_from_slice(&MAGIC);
    w.push(VERSION);
    w.push(kind);
    w.extend_from_slice(&from);
    w.extend_from_slice(&to);
    w
}

/// An `Ident` frame: "this node is here". The node opens a contact for the leaf when it
/// hears it, so the leaf can receive without having sent anything.
#[must_use]
pub fn ident_frame(key: &NodeKey, to: [u8; 16], session: u32) -> Vec<u8> {
    let mut w = header(K_IDENT, key.node_id(), to);
    w.extend_from_slice(&key.public());
    w.extend_from_slice(&session.to_be_bytes());
    w
}

/// An `Ack` frame telling the node what the leaf did with bundle (`src`, `seq`).
#[must_use]
pub fn ack_frame(
    from: [u8; 16],
    to: [u8; 16],
    src: [u8; 16],
    seq: u32,
    status: RouterAck,
) -> Vec<u8> {
    let mut w = header(K_ACK, from, to);
    w.extend_from_slice(&src);
    w.extend_from_slice(&seq.to_be_bytes());
    w.push(match status {
        RouterAck::Accepted => 0,
        RouterAck::Duplicate => 1,
        RouterAck::Rejected => 2,
        RouterAck::Expired => 3,
        RouterAck::Invalid => 4,
    });
    w
}

/// What the router did with a bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RouterAck {
    /// Stored or delivered.
    Accepted,
    /// It already had it.
    Duplicate,
    /// Its policy or store refused it.
    Rejected,
    /// It had expired.
    Expired,
    /// Bad signature or encoding.
    Invalid,
}

impl RouterAck {
    /// The node took the bundle into the mesh.
    #[must_use]
    pub const fn taken(self) -> bool {
        matches!(self, Self::Accepted | Self::Duplicate)
    }
}

/// A frame from the node, as far as a leaf cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    /// The router's answer for one of our bundles.
    Ack {
        /// Originator node id.
        src: [u8; 16],
        /// Sequence number.
        seq: u32,
        /// Outcome.
        status: RouterAck,
    },
    /// A bundle; signature checked.
    Bundle {
        /// Originator node id.
        src: [u8; 16],
        /// Originator's sequence number.
        seq: u32,
        /// Destination node id, if unicast.
        dst_node: Option<[u8; 16]>,
        /// Payload.
        payload: Box<Payload>,
        /// Class, if one a leaf knows.
        class: Option<LeafClass>,
    },
    /// Anything else (idents, hellos, fragments, other versions).
    Other,
}

/// Parse a frame from the node.
#[must_use]
pub fn parse(frame: &[u8]) -> Incoming {
    if frame.len() < 4 || frame[..2] != MAGIC {
        return Incoming::Other;
    }
    if frame[2] == V3 {
        return parse_v3(frame).unwrap_or(Incoming::Other);
    }
    // Version 2 adds backbone fields the phone reads past (see `parse_bundle`).
    if frame.len() < HEADER || !(VERSION..=2).contains(&frame[2]) {
        return Incoming::Other;
    }
    let body = &frame[HEADER..];
    match frame[3] {
        K_ACK if body.len() == 16 + 4 + 1 => {
            let mut src = [0u8; 16];
            src.copy_from_slice(&body[..16]);
            let seq = u32::from_be_bytes([body[16], body[17], body[18], body[19]]);
            match ack_status(body[20]) {
                Some(status) => Incoming::Ack { src, seq, status },
                None => Incoming::Other,
            }
        }
        K_BUNDLE => parse_bundle(body).unwrap_or(Incoming::Other),
        _ => Incoming::Other,
    }
}

fn ack_status(code: u8) -> Option<RouterAck> {
    Some(match code {
        0 => RouterAck::Accepted,
        1 => RouterAck::Duplicate,
        2 => RouterAck::Rejected,
        3 => RouterAck::Expired,
        4 => RouterAck::Invalid,
        _ => return None,
    })
}

/// A version 3 frame with full ids (what a router sends on a leaf link).
fn parse_v3(frame: &[u8]) -> Option<Incoming> {
    if frame[3] & LONG_IDS == 0 || frame.len() < HEADER {
        return None;
    }
    let b = &frame[HEADER..];
    match frame[3] & !LONG_IDS {
        K_ACK => {
            let src: [u8; 16] = b.get(..16)?.try_into().ok()?;
            let mut pos = 16;
            let seq = u32::try_from(get_var(b, &mut pos)?).ok()?;
            let flags = *b.get(pos)?;
            // Bitmap or signature extensions are not used on leaf links yet.
            if pos + 1 != b.len() || flags & 0xf0 != 0 {
                return None;
            }
            Some(Incoming::Ack {
                src,
                seq,
                status: ack_status(flags)?,
            })
        }
        K_BUNDLE => match *b.first()? {
            BF_LEGACY => parse_bundle(&b[1..]),
            _ => parse_bundle_v3(b),
        },
        _ => None,
    }
}

fn parse_bundle_v3(b: &[u8]) -> Option<Incoming> {
    let mut pos = 0usize;
    let take = |n: usize, pos: &mut usize| -> Option<&[u8]> {
        let s = b.get(*pos..pos.checked_add(n)?)?;
        *pos += n;
        Some(s)
    };
    let flags = take(1, &mut pos)?[0];
    if flags & !(BF_KEY | BF_REGION | BF_FROM_REGION | BF_BACKBONED | BF_CHANNEL | BF_HOP_LIMIT)
        != 0
        || flags & BF_KEY == 0
    {
        return None;
    }
    let public: [u8; PUBLIC_LEN] = take(PUBLIC_LEN, &mut pos)?.try_into().ok()?;
    let seq = u32::try_from(get_var(b, &mut pos)?).ok()?;
    let mut msg = BUNDLE_CONTEXT_V3.to_vec();
    msg.extend_from_slice(&public);
    msg.extend_from_slice(&seq.to_be_bytes());
    let (dst_node, channel) = if flags & BF_CHANNEL != 0 {
        let c = u32::try_from(get_var(b, &mut pos)?).ok()?;
        msg.push(1);
        msg.extend_from_slice(&c.to_be_bytes());
        (None, Some(c))
    } else {
        let n: [u8; 16] = take(16, &mut pos)?.try_into().ok()?;
        msg.push(0);
        msg.extend_from_slice(&n);
        (Some(n), None)
    };
    let ctp = take(3, &mut pos)?;
    let class_code = ctp[0];
    msg.extend_from_slice(ctp);
    let created = take(4, &mut pos)?;
    let created_s = u32::from_be_bytes(created.try_into().ok()?);
    msg.extend_from_slice(created);
    let lifetime_s = u32::try_from(get_var(b, &mut pos)?).ok()?;
    msg.extend_from_slice(&lifetime_s.to_be_bytes());
    let hop_limit = if flags & BF_HOP_LIMIT != 0 {
        take(1, &mut pos)?[0]
    } else {
        0
    };
    msg.push(hop_limit);
    let len = usize::try_from(get_var(b, &mut pos)?).ok()?;
    let payload = take(len, &mut pos)?;
    let mut regions = [0u64; 2];
    for (i, bit) in [BF_REGION, BF_FROM_REGION].into_iter().enumerate() {
        if flags & bit != 0 {
            regions[i] = u64::from_be_bytes(take(8, &mut pos)?.try_into().ok()?);
        }
    }
    msg.push(u8::from(flags & BF_REGION != 0) | u8::from(flags & BF_FROM_REGION != 0) << 1);
    msg.extend_from_slice(&regions[0].to_be_bytes());
    msg.extend_from_slice(&regions[1].to_be_bytes());
    msg.extend_from_slice(&u32::try_from(len).ok()?.to_be_bytes());
    msg.extend_from_slice(payload);
    let sig: [u8; SIGNATURE_LEN] = take(SIGNATURE_LEN, &mut pos)?.try_into().ok()?;
    take(1, &mut pos)?; // tier
    get_var(b, &mut pos)?; // copies
    take(1, &mut pos)?; // hops
    if pos != b.len() || !am_crypto::verify(&public, &msg, &sig) {
        return None;
    }
    let class_name = CLASS_NAMES.get(usize::from(class_code))?;
    let payload = payload_v3(payload, class_name, dst_node, channel, created_s)?;
    let class = LeafClass::from_name(class_name).filter(|c| c.code() == class_code);
    Some(Incoming::Bundle {
        src: am_crypto::node_id_of(&public),
        seq,
        dst_node,
        payload: Box::new(payload),
        class,
    })
}

/// A version 3 CBOR payload, in the JSON payload's shape.
fn payload_v3(
    b: &[u8],
    class: &str,
    dst_node: Option<[u8; 16]>,
    channel: Option<u32>,
    created_s: u32,
) -> Option<Payload> {
    use serde_json::json;
    let mut d = minicbor::Decoder::new(b);
    let n = d.map().ok()??;
    let mut mid = None;
    let mut body = None;
    let mut sender_name = None;
    let mut content_type = None;
    let mut destination = None;
    let mut encrypted = false;
    for _ in 0..n {
        match d.u8().ok()? {
            0 => mid = Some(hex(<&[u8; 16]>::try_from(d.bytes().ok()?).ok()?)),
            1 => body = Some(d.str().ok()?.to_string()),
            2 => sender_name = Some(d.str().ok()?.to_string()),
            3 => {
                content_type = Some(match d.datatype().ok()? {
                    minicbor::data::Type::String => d.str().ok()?.to_string(),
                    _ => (*CONTENT_TYPES.get(usize::from(d.u8().ok()?))?).to_string(),
                });
            }
            4 => {
                let k = d.array().ok()??;
                destination = Some(match (d.u8().ok()?, k) {
                    (0, 2) => json!({"kind": "node", "id": d.str().ok()?}),
                    (1, 2) => json!({"kind": "neighbourhood", "hops": d.u8().ok()?}),
                    (2, 2) => json!({"kind": "area", "cell": d.str().ok()?}),
                    (3, 2) => json!({"kind": "channel", "name": d.str().ok()?}),
                    (4, 2) => json!({"kind": "role", "role": d.str().ok()?}),
                    (4, 3) => {
                        let role = d.str().ok()?.to_string();
                        json!({"kind": "role", "role": role, "area": d.str().ok()?})
                    }
                    _ => return None,
                });
            }
            8 => encrypted = d.bool().ok()?,
            _ => d.skip().ok()?,
        }
    }
    if d.position() != b.len() {
        return None;
    }
    let destination = match (destination, dst_node, channel) {
        (Some(v), _, _) => v,
        (None, Some(n), _) => json!({"kind": "node", "id": hex(&n)}),
        (None, None, _) => return None,
    };
    Some(Payload {
        mid: mid?,
        sender_name,
        message: Submission {
            class: class.to_string(),
            destination,
            protection: if encrypted { "encrypted" } else { "signed" }.into(),
            content_type: content_type.unwrap_or_else(|| DEFAULT_CONTENT_TYPE.into()),
            body: body?,
        },
        created_ms: u64::from(created_s) * 1000,
    })
}

fn parse_bundle(b: &[u8]) -> Option<Incoming> {
    let mut pos = 0usize;
    let mut take = |n: usize| -> Option<(usize, &[u8])> {
        let s = b.get(pos..pos.checked_add(n)?)?;
        pos += n;
        Some((pos, s))
    };
    let public: [u8; PUBLIC_LEN] = take(PUBLIC_LEN)?.1.try_into().ok()?;
    let seq = u32::from_be_bytes(take(4)?.1.try_into().ok()?);
    let dst_node = match take(1)?.1[0] {
        0 => Some(<[u8; 16]>::try_from(take(16)?.1).ok()?),
        1 => {
            take(4)?;
            None
        }
        _ => return None,
    };
    let class_code = take(3)?.1[0];
    take(8 + 8 + 1)?;
    let len = u32::from_be_bytes(take(4)?.1.try_into().ok()?) as usize;
    let (signed_len, payload) = take(len)?;
    let sig: [u8; SIGNATURE_LEN] = take(SIGNATURE_LEN)?.1.try_into().ok()?;
    let (mut end, _) = take(1 + 2 + 1)?;
    // Version 2: a flag byte (bit 0 crossed the backbone, bit 1 destination region,
    // bit 2 origin region) and the regions present, which are signed.
    let mut regions: Option<[u64; 2]> = None;
    if end < b.len() {
        let (e, f) = take(1)?;
        let flags = f[0];
        if flags & !7 != 0 {
            return None;
        }
        end = e;
        let mut r = [0u64; 2];
        for (i, bit) in [2u8, 4].into_iter().enumerate() {
            if flags & bit != 0 {
                let (e, v) = take(8)?;
                end = e;
                r[i] = u64::from_be_bytes(v.try_into().ok()?);
                if r[i] == 0 {
                    return None;
                }
            }
        }
        if r != [0, 0] {
            regions = Some(r);
        }
    }
    if end != b.len() {
        return None;
    }
    let mut msg = if regions.is_some() {
        BUNDLE_CONTEXT_V2.to_vec()
    } else {
        BUNDLE_CONTEXT.to_vec()
    };
    msg.extend_from_slice(&b[..signed_len]);
    if let Some([to, from]) = regions {
        msg.extend_from_slice(&to.to_be_bytes());
        msg.extend_from_slice(&from.to_be_bytes());
    }
    if !am_crypto::verify(&public, &msg, &sig) {
        return None;
    }
    let payload: Payload = serde_json::from_slice(payload).ok()?;
    let class = LeafClass::from_name(&payload.message.class).filter(|c| c.code() == class_code);
    Some(Incoming::Bundle {
        src: am_crypto::node_id_of(&public),
        seq,
        dst_node,
        payload: Box::new(payload),
        class,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_parses_back_and_checks_its_signature() {
        let key = NodeKey::from_seed(&[3; 32]);
        let dst = LeafDestination::Node { id: hex(&[9; 16]) };
        let m = Outgoing {
            mid: [1; 16],
            seq: 42,
            class: LeafClass::Chat,
            destination: &dst,
            body: "hello",
            sender_name: Some("Ana"),
            now_ms: 1_765_000_000_000,
            copies: 4,
            label: am_types::OriginLabel::Unlabelled,
        };
        let mut f = bundle_frame(&key, EVERYONE, &m).unwrap();
        match parse(&f) {
            Incoming::Bundle {
                src,
                seq,
                dst_node,
                payload,
                class,
            } => {
                assert_eq!(src, key.node_id());
                assert_eq!(seq, 42);
                assert_eq!(dst_node, Some([9; 16]));
                assert_eq!(payload.message.body, "hello");
                assert_eq!(class, Some(LeafClass::Chat));
            }
            other => panic!("{other:?}"),
        }
        // Flip a payload byte: the signature no longer holds.
        let i = f.len() - 80;
        f[i] ^= 1;
        assert_eq!(parse(&f), Incoming::Other);
    }

    #[test]
    fn the_router_reads_a_phone_bundle() {
        let key = NodeKey::from_seed(&[4; 32]);
        for dst in [
            LeafDestination::Node { id: hex(&[9; 16]) },
            LeafDestination::Channel {
                name: "general".into(),
            },
            LeafDestination::Neighbourhood { hops: 2 },
        ] {
            let m = Outgoing {
                mid: [2; 16],
                seq: 300,
                class: LeafClass::Chat,
                destination: &dst,
                body: "hello",
                sender_name: Some("Ana"),
                now_ms: 1_765_000_000_123,
                copies: 4,
                label: am_types::OriginLabel::Unlabelled,
            };
            let f = bundle_frame(&key, EVERYONE, &m).unwrap();
            let Some(am_router::wire::Frame {
                body: am_router::wire::Body::Bundle(b),
                ..
            }) = am_router::wire::Frame::decode(&f)
            else {
                panic!("the router cannot read it");
            };
            assert!(b.verify());
            assert_eq!(b.seq, 300);
            assert_eq!(b.created_ms, 1_765_000_000_000);
            assert!(matches!(parse(&f), Incoming::Bundle { .. }));
        }
    }

    #[test]
    fn sos_is_limited_to_its_class_size() {
        let key = NodeKey::from_seed(&[3; 32]);
        let dst = LeafDestination::Neighbourhood { hops: 3 };
        let body = "x".repeat(300);
        let m = Outgoing {
            mid: [1; 16],
            seq: 1,
            class: LeafClass::Sos,
            destination: &dst,
            body: &body,
            sender_name: None,
            now_ms: 0,
            copies: 1,
            label: am_types::OriginLabel::Unlabelled,
        };
        assert_eq!(
            bundle_frame(&key, EVERYONE, &m),
            Err(BuildError::TooLarge { limit: 256 })
        );
    }

    #[test]
    fn channel_ids_match_the_router() {
        // Values from am-router's FNV-1a; the integration test checks them end to end.
        assert_eq!(channel_id(" General "), channel_id("general"));
        assert_ne!(channel_id("general"), NEIGHBOURHOOD);
    }
}
