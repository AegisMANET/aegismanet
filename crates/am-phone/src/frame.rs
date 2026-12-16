//! The two router frames a leaf needs: a signed `Bundle` it originates, and the `Ack`
//! the router answers with. The layout is the live router's frame format version 1
//! (`am-router::wire`), which routers still accept; it reads version 2 frames too,
//! skipping the backbone fields. This module repeats only those two kinds so the phone does not
//! link the host daemon. `tests/against_node.rs` checks that the router accepts what this
//! module writes.
//!
//! Until `am-wire` defines the mesh-wide bundle format, the payload is the router's JSON
//! payload: the message as `am-host` stores it.

use am_crypto::{NodeKey, PUBLIC_LEN, SIGNATURE_LEN};
use serde::{Deserialize, Serialize};

const MAGIC: [u8; 2] = *b"AR";
const VERSION: u8 = 1;
const K_IDENT: u8 = 1;
const K_BUNDLE: u8 = 3;
const K_ACK: u8 = 4;
const BUNDLE_CONTEXT: &[u8] = b"aegismanet bundle v1";
const BUNDLE_CONTEXT_V2: &[u8] = b"aegismanet bundle v2";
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
    let (dst, hop_limit, copies, json_dst) = match m.destination {
        LeafDestination::Node { id } => {
            let n = unhex::<16>(id).ok_or(BuildError::BadNodeId)?;
            let mut d = vec![0u8];
            d.extend_from_slice(&n);
            (
                d,
                0,
                m.copies,
                serde_json::json!({"kind": "node", "id": hex(&n)}),
            )
        }
        LeafDestination::Channel { name } => {
            let mut d = vec![1u8];
            d.extend_from_slice(&channel_id(name).to_be_bytes());
            (
                d,
                0,
                m.copies,
                serde_json::json!({"kind": "channel", "name": name}),
            )
        }
        LeafDestination::Neighbourhood { hops } => {
            let mut d = vec![1u8];
            d.extend_from_slice(&NEIGHBOURHOOD.to_be_bytes());
            let hops = (*hops).max(1);
            (
                d,
                hops,
                UNLIMITED_COPIES,
                serde_json::json!({"kind": "neighbourhood", "hops": hops}),
            )
        }
    };
    let payload = Payload {
        mid: hex(&m.mid),
        sender_name: m.sender_name.map(str::to_string),
        message: Submission {
            class: m.class.name().into(),
            destination: json_dst,
            protection: signed(),
            content_type: "text/plain; charset=utf-8".into(),
            body: m.body.to_string(),
        },
        created_ms: m.now_ms,
    };
    let payload = serde_json::to_vec(&payload).unwrap_or_default();
    let tier = rules.default_tier as u8;

    // The signed part, in the router's order.
    let mut signed = Vec::with_capacity(payload.len() + 96);
    signed.extend_from_slice(&key.public());
    signed.extend_from_slice(&m.seq.to_be_bytes());
    signed.extend_from_slice(&dst);
    signed.extend_from_slice(&[m.class.code(), tier, 0 /* signed only */]);
    signed.extend_from_slice(&m.now_ms.to_be_bytes());
    signed.extend_from_slice(&rules.default_lifetime_ms.to_be_bytes());
    signed.push(hop_limit);
    signed.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    signed.extend_from_slice(&payload);
    let mut msg = BUNDLE_CONTEXT.to_vec();
    msg.extend_from_slice(&signed);
    let sig = key.sign(&msg);

    let mut w = Vec::with_capacity(HEADER + signed.len() + SIGNATURE_LEN + 4);
    w.extend_from_slice(&MAGIC);
    w.push(VERSION);
    w.push(K_BUNDLE);
    w.extend_from_slice(&key.node_id());
    w.extend_from_slice(&to);
    w.extend_from_slice(&signed);
    w.extend_from_slice(&sig);
    w.push(tier);
    w.extend_from_slice(&copies.to_be_bytes());
    w.push(0); // hops travelled
    Ok(w)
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
    // Version 2 adds backbone fields the phone reads past (see `parse_bundle`).
    if frame.len() < HEADER || frame[..2] != MAGIC || !(VERSION..=2).contains(&frame[2]) {
        return Incoming::Other;
    }
    let body = &frame[HEADER..];
    match frame[3] {
        K_ACK if body.len() == 16 + 4 + 1 => {
            let mut src = [0u8; 16];
            src.copy_from_slice(&body[..16]);
            let seq = u32::from_be_bytes([body[16], body[17], body[18], body[19]]);
            let status = match body[20] {
                0 => RouterAck::Accepted,
                1 => RouterAck::Duplicate,
                2 => RouterAck::Rejected,
                3 => RouterAck::Expired,
                4 => RouterAck::Invalid,
                _ => return Incoming::Other,
            };
            Incoming::Ack { src, seq, status }
        }
        K_BUNDLE => parse_bundle(body).unwrap_or(Incoming::Other),
        _ => Incoming::Other,
    }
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
