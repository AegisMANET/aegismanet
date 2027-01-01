//! What a bundle's payload holds: the host message, as the originator's user sent it.
//!
//! A version 3 bundle ([`Form::V3`]) carries it in CBOR (RFC 8949): a definite-length
//! map with small unsigned integer keys, holding only what the bundle's own signed
//! fields do not already say. Class, creation time and, for a node destination, the
//! destination come from the bundle. A reader skips keys it does not know.
//!
//! | Key | Value | When absent |
//! | --- | --- | --- |
//! | 0 | message id, 16-byte string | required |
//! | 1 | body, text | required |
//! | 2 | sender's display name, text | no name |
//! | 3 | content type: text, or a code (below) | `text/plain; charset=utf-8` |
//! | 4 | destination, array (below) | the bundle's node destination |
//! | 5 | requested priority: 0 SOS, 1 responder, 2 civilian; null for none | the bundle's tier |
//! | 6 | requested lifetime, seconds; null for none | the bundle's lifetime |
//! | 7 | destination region hint (H3 cell, hex), text | none |
//! | 8 | `true`: end-to-end encrypted | signed only |
//! | 9 | originator's label for amateur links: 1 written by a licensed amateur, 2 emergency traffic | neither |
//! | 10 | check of the delivery receipt, 12-byte string (`am_crypto::receipt_check`) | the destination signs its receipt |
//!
//! | 11 | a bundle sent on to the node where its reader is now, as it was signed: byte string | an ordinary message |
//! | 12 | handle of the person who wrote it (`name-123456`), text | not listed in the directory |
//!
//! **Mail sent on.** Mail for a person who has moved goes on from the node (or gateway) it
//! was addressed to in a new bundle to the person's node. That carries the whole first
//! bundle (key 11, wire version 3 with the originator's key), so the author's signature
//! still proves who wrote it, and an empty body. A bundle inside another never holds a
//! third: each node that sends it on wraps the first one again. The class, tier and label
//! are those of the mail, so every link treats it alike. It is as readable as any other.
//!
//! Destinations: `[0, id]` a node, `[1, hops]` the neighbourhood, `[2, cell]` an area,
//! `[3, name]` a channel, `[4, role]` or `[4, role, cell]` a role,
//! `[5, tag]` a person at the bundle's node destination, by their recipient tag for the
//! day the message was written (8 bytes). The address of the person stays out, but
//! the body of a mail to several recipients names them (see `am_mail::address`).
//!
//! Content type codes (a public dictionary; new codes are only ever added): 0
//! `text/plain; charset=utf-8`, 1 `text/plain`, 2 `text/vnd.aegis.form; charset=utf-8`.
//!
//! The label costs two bytes when there is one. A router from before it skips the key and
//! relays the bundle with its signature intact, carrying it as it always did. A label code
//! that a reader does not know counts as no label.
//!
//! **From a later version.** A class, content type code, priority or kind of destination
//! that this version does not know does not spoil the message ([`Payload::newer`]): it is
//! carried on as it is, and shown with what can be read. So a later version can add any of
//! these, as long as keys 0 and 1 stay what they are. Only bytes that are no such map are
//! refused.
//!
//! A legacy bundle ([`Form::Legacy`]) carries the same message as JSON.

use am_crypto::RECEIPT_CHECK_LEN;
use am_host::am_identity::Handle;
use am_host::message::{
    Destination, MessageClass as HostClass, MessageId, OriginLabel, Protection as HostProtection,
    Submission,
};
use am_types::Priority;
use minicbor::data::Type;
use serde::{Deserialize, Serialize};

use crate::wire::{Form, WireBundle, WireDst};

/// The host message a bundle carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Payload {
    pub mid: MessageId,
    #[serde(default)]
    pub sender_name: Option<String>,
    pub message: Submission,
    #[serde(default, skip_serializing_if = "am_host::message::is_unlabelled")]
    pub label: OriginLabel,
    pub created_ms: u64,
    /// What the secret in the delivery receipt must hash to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<[u8; RECEIPT_CHECK_LEN]>,
    /// The bundle sent on in this one; empty for an ordinary message.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sent_on: Vec<u8>,
    /// Handle of the person who wrote it.
    #[serde(skip)]
    pub writer: Option<Handle>,
    /// What a later version put in it that this one does not know.
    #[serde(skip)]
    pub newer: Newer,
}

/// The parts of a payload that only a later version can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Newer {
    /// The class: the message stands as a chat here.
    pub class: bool,
    /// The kind of destination: the message is for the bundle's own destination, and
    /// whom it is for there is not known.
    pub destination: bool,
}

const DEFAULT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";
/// Content types sent as a code, by code.
const CONTENT_TYPES: [&str; 3] = [
    DEFAULT_CONTENT_TYPE,
    "text/plain",
    am_host::message::FORM_CONTENT_TYPE,
];

/// Bytes of a person's recipient tag.
const TAG_LEN: usize = 8;

const P_MID: u8 = 0;
const P_BODY: u8 = 1;
const P_SENDER: u8 = 2;
const P_CONTENT_TYPE: u8 = 3;
const P_DEST: u8 = 4;
const P_PRIORITY: u8 = 5;
const P_LIFETIME: u8 = 6;
const P_REGION: u8 = 7;
const P_ENCRYPTED: u8 = 8;
const P_LABEL: u8 = 9;
const P_RECEIPT: u8 = 10;
const P_SENT_ON: u8 = 11;
const P_WRITER: u8 = 12;

/// Encode `p` as the payload of `w` (whose form, destination, tier and lifetime are
/// set).
pub(crate) fn encode(p: &Payload, w: &WireBundle) -> Vec<u8> {
    match w.form {
        Form::Legacy => serde_json::to_vec(p).unwrap_or_default(),
        Form::V3 => encode_cbor(p, w).unwrap_or_default(),
    }
}

fn priority_of(code: u8) -> Option<Priority> {
    Some(match code {
        0 => Priority::Sos,
        1 => Priority::Responder,
        2 => Priority::Civilian,
        _ => return None,
    })
}

fn lifetime_of(w: &WireBundle) -> Option<u32> {
    u32::try_from(w.lifetime_ms / 1000).ok()
}

/// Decode the payload of `w`; `None` if it does not read, or its class does not exist.
pub(crate) fn decode(w: &WireBundle) -> Option<Payload> {
    match w.form {
        Form::Legacy => serde_json::from_slice(&w.payload).ok(),
        Form::V3 => decode_cbor(w).ok().flatten(),
    }
}

fn node_hex(n: &[u8; 16]) -> String {
    am_host::util::hex(n)
}

type EncError = minicbor::encode::Error<core::convert::Infallible>;

fn encode_cbor(p: &Payload, w: &WireBundle) -> Result<Vec<u8>, EncError> {
    let m = &p.message;
    let dest_implied = matches!(
        (&m.destination, w.dst),
        (Destination::Node { id }, WireDst::Node(n)) if *id == node_hex(&n)
    );
    let ct = (m.content_type != DEFAULT_CONTENT_TYPE).then_some(m.content_type.as_str());
    let priority = (m.priority != priority_of(w.orig_tier)).then_some(m.priority);
    let lifetime = (m.lifetime_s != lifetime_of(w)).then_some(m.lifetime_s);
    let fields = 2
        + u64::from(p.sender_name.is_some())
        + u64::from(ct.is_some())
        + u64::from(!dest_implied)
        + u64::from(priority.is_some())
        + u64::from(lifetime.is_some())
        + u64::from(m.region.is_some())
        + u64::from(m.protection == HostProtection::Encrypted)
        + u64::from(p.label.code().is_some())
        + u64::from(p.receipt.is_some())
        + u64::from(!p.sent_on.is_empty())
        + u64::from(p.writer.is_some());
    let mut e = minicbor::Encoder::new(Vec::with_capacity(m.body.len() + 32));
    e.map(fields)?;
    e.u8(P_MID)?.bytes(&p.mid.0)?;
    e.u8(P_BODY)?.str(&m.body)?;
    if let Some(n) = &p.sender_name {
        e.u8(P_SENDER)?.str(n)?;
    }
    if let Some(ct) = ct {
        e.u8(P_CONTENT_TYPE)?;
        match CONTENT_TYPES.iter().position(|c| *c == ct) {
            Some(code) => e.u8(u8::try_from(code).unwrap_or(0))?,
            None => e.str(ct)?,
        };
    }
    if !dest_implied {
        e.u8(P_DEST)?;
        match &m.destination {
            Destination::Node { id } => {
                e.array(2)?.u8(0)?.str(id)?;
            }
            Destination::Neighbourhood { hops } => {
                e.array(2)?.u8(1)?.u8(*hops)?;
            }
            Destination::Area { cell } => {
                e.array(2)?.u8(2)?.str(cell)?;
            }
            Destination::Channel { name } => {
                e.array(2)?.u8(3)?.str(name)?;
            }
            Destination::Role { role, area } => {
                e.array(if area.is_some() { 3 } else { 2 })?
                    .u8(4)?
                    .str(role)?;
                if let Some(a) = area {
                    e.str(a)?;
                }
            }
            Destination::Person { tag, .. } => {
                let tag = am_host::util::unhex::<TAG_LEN>(tag).unwrap_or_default();
                e.array(2)?.u8(5)?.bytes(&tag)?;
            }
        }
    }
    match priority {
        None => {}
        Some(None) => {
            e.u8(P_PRIORITY)?.null()?;
        }
        Some(Some(pr)) => {
            e.u8(P_PRIORITY)?.u8(pr as u8)?;
        }
    }
    match lifetime {
        None => {}
        Some(None) => {
            e.u8(P_LIFETIME)?.null()?;
        }
        Some(Some(l)) => {
            e.u8(P_LIFETIME)?.u32(l)?;
        }
    }
    if let Some(r) = &m.region {
        e.u8(P_REGION)?.str(r)?;
    }
    if m.protection == HostProtection::Encrypted {
        e.u8(P_ENCRYPTED)?.bool(true)?;
    }
    if let Some(c) = p.label.code() {
        e.u8(P_LABEL)?.u8(c)?;
    }
    if let Some(c) = &p.receipt {
        e.u8(P_RECEIPT)?.bytes(c)?;
    }
    if !p.sent_on.is_empty() {
        e.u8(P_SENT_ON)?.bytes(&p.sent_on)?;
    }
    if let Some(h) = &p.writer {
        e.u8(P_WRITER)?.str(h.as_str())?;
    }
    Ok(e.into_writer())
}

fn decode_cbor(w: &WireBundle) -> Result<Option<Payload>, minicbor::decode::Error> {
    let known_class = HostClass::ALL.get(usize::from(w.class)).copied();
    let class = known_class.unwrap_or(HostClass::Chat);
    let mut d = minicbor::Decoder::new(&w.payload);
    let Some(n) = d.map()? else {
        return Ok(None);
    };
    let mut mid = None;
    let mut body = None;
    let mut sender_name = None;
    let mut content_type = None;
    let mut destination = None;
    let mut priority = priority_of(w.orig_tier);
    let mut lifetime_s = lifetime_of(w);
    let mut region = None;
    let mut protection = HostProtection::Signed;
    let mut label = OriginLabel::Unlabelled;
    let mut receipt = None;
    let mut sent_on = Vec::new();
    let mut writer = None;
    for _ in 0..n {
        match d.u8()? {
            P_MID => mid = <[u8; 16]>::try_from(d.bytes()?).ok().map(MessageId),
            P_BODY => body = Some(d.str()?.to_string()),
            P_SENDER => sender_name = Some(d.str()?.to_string()),
            P_CONTENT_TYPE => {
                content_type = Some(if d.datatype()? == Type::String {
                    d.str()?.to_string()
                } else {
                    let code = d.u8()?;
                    CONTENT_TYPES.get(usize::from(code)).map_or_else(
                        || format!("application/vnd.aegis.type-{code}"),
                        |c| (*c).into(),
                    )
                });
            }
            P_DEST => destination = Some(destination_of(&mut d)?),
            P_PRIORITY => {
                priority = if d.datatype()? == Type::Null {
                    d.null()?;
                    None
                } else {
                    priority_of(d.u8()?).or(priority)
                };
            }
            P_LIFETIME => {
                lifetime_s = if d.datatype()? == Type::Null {
                    d.null()?;
                    None
                } else {
                    Some(d.u32()?)
                };
            }
            P_REGION => region = Some(d.str()?.to_string()),
            P_ENCRYPTED => {
                if d.bool()? {
                    protection = HostProtection::Encrypted;
                }
            }
            P_LABEL => {
                label = if d.datatype()? == Type::U8 {
                    OriginLabel::from_code(d.u8()?)
                } else {
                    d.skip()?;
                    OriginLabel::Unlabelled
                };
            }
            P_RECEIPT => receipt = <[u8; RECEIPT_CHECK_LEN]>::try_from(d.bytes()?).ok(),
            P_SENT_ON => sent_on = d.bytes()?.to_vec(),
            P_WRITER => writer = Handle::parse(d.str()?).ok(),
            _ => d.skip()?,
        }
    }
    if d.position() != w.payload.len() {
        return Ok(None);
    }
    let unknown_destination = matches!(destination, Some(None));
    let destination = match (destination.flatten(), w.dst) {
        (Some(Destination::Person { tag, .. }), WireDst::Node(n)) => Destination::Person {
            address: String::new(),
            node: node_hex(&n),
            tag,
        },
        (Some(Destination::Person { .. }), _) => return Ok(None),
        (Some(dst), _) => dst,
        (None, WireDst::Node(n)) => Destination::Node { id: node_hex(&n) },
        (None, WireDst::Channel(_)) if unknown_destination => Destination::Channel {
            name: String::new(),
        },
        (None, WireDst::Channel(_)) => return Ok(None),
    };
    let (Some(mid), Some(body)) = (mid, body) else {
        return Ok(None);
    };
    Ok(Some(Payload {
        mid,
        sender_name,
        message: Submission {
            class,
            priority,
            destination,
            lifetime_s,
            protection,
            content_type: content_type.unwrap_or_else(|| DEFAULT_CONTENT_TYPE.into()),
            body,
            region,
        },
        label,
        created_ms: w.created_ms,
        receipt,
        sent_on,
        writer,
        newer: Newer {
            class: known_class.is_none(),
            destination: unknown_destination,
        },
    }))
}

/// A destination array; `Ok(None)` for one this version does not know.
fn destination_of(
    d: &mut minicbor::Decoder<'_>,
) -> Result<Option<Destination>, minicbor::decode::Error> {
    let Some(n) = d.array()? else {
        return Ok(None);
    };
    if n < 2 {
        return Ok(None);
    }
    let kind = d.u8()?;
    let out = match (kind, n) {
        (0, 2) => Destination::Node {
            id: d.str()?.to_string(),
        },
        (1, 2) => Destination::Neighbourhood { hops: d.u8()? },
        (2, 2) => Destination::Area {
            cell: d.str()?.to_string(),
        },
        (3, 2) => Destination::Channel {
            name: d.str()?.to_string(),
        },
        (4, 2 | 3) => Destination::Role {
            role: d.str()?.to_string(),
            area: if n == 3 {
                Some(d.str()?.to_string())
            } else {
                None
            },
        },
        (5, 2) => {
            let tag = d.bytes()?;
            if tag.len() != TAG_LEN {
                return Ok(None);
            }
            Destination::Person {
                address: String::new(),
                node: String::new(),
                tag: am_host::util::hex(tag),
            }
        }
        _ => {
            for _ in 1..n {
                d.skip()?;
            }
            return Ok(None);
        }
    };
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(dst: WireDst, payload: Vec<u8>, class: u8) -> WireBundle {
        WireBundle {
            public: [1; 32],
            seq: 1,
            dst,
            class,
            orig_tier: 2,
            protection: 0,
            created_ms: 1_765_000_000_000,
            lifetime_ms: 86_400_000,
            hop_limit: 0,
            payload,
            region: None,
            from_region: None,
            sig: [0; 64],
            tier: 2,
            copies: 1,
            hops: 0,
            backboned: false,
            form: Form::V3,
        }
    }

    fn round_trip(p: &Payload, dst: WireDst) -> usize {
        let class = HostClass::ALL
            .iter()
            .position(|c| *c == p.message.class)
            .unwrap() as u8;
        let mut w = bundle(dst, Vec::new(), class);
        w.payload = encode(p, &w);
        assert_eq!(decode(&w).as_ref(), Some(p));
        w.payload.len()
    }

    fn chat(destination: Destination) -> Payload {
        Payload {
            mid: MessageId([7; 16]),
            sender_name: Some("Ana".into()),
            message: Submission {
                class: HostClass::Chat,
                // As `Submission::normalise` leaves them: the bundle's own values.
                priority: Some(Priority::Civilian),
                destination,
                lifetime_s: Some(86_400),
                protection: HostProtection::Signed,
                content_type: DEFAULT_CONTENT_TYPE.into(),
                body: "x".repeat(100),
                region: None,
            },
            label: OriginLabel::Unlabelled,
            created_ms: 1_765_000_000_000,
            receipt: None,
            sent_on: Vec::new(),
            writer: None,
            newer: Newer::default(),
        }
    }

    #[test]
    fn a_unicast_chat_carries_little_more_than_its_text() {
        let n = [0xab; 16];
        let len = round_trip(
            &chat(Destination::Node { id: node_hex(&n) }),
            WireDst::Node(n),
        );
        // Map header; key and id (1 + 1 + 16); key and body (1 + 2 + 100); key and name
        // (1 + 1 + 3). As JSON it was about 330 bytes.
        assert_eq!(len, 1 + 18 + 103 + 5);
    }

    /// Pinned bytes: the label is key 9 and one byte, and nothing when there is none.
    #[test]
    fn a_label_costs_two_bytes_and_unknown_ones_count_as_none() {
        let n = [0xab; 16];
        let mut p = chat(Destination::Node { id: node_hex(&n) });
        let plain = round_trip(&p, WireDst::Node(n));
        for (label, code) in [(OriginLabel::Amateur, 1), (OriginLabel::Emergency, 2)] {
            p.label = label;
            assert_eq!(round_trip(&p, WireDst::Node(n)), plain + 2);
            let mut w = bundle(WireDst::Node(n), Vec::new(), 7);
            w.payload = encode(&p, &w);
            assert_eq!(w.payload[0], 0xa4, "a map of four");
            assert!(w.payload.ends_with(&[0x09, code]));
            let last = w.payload.len() - 1;
            w.payload[last] = 23;
            assert_eq!(decode(&w).unwrap().label, OriginLabel::Unlabelled);
        }
    }

    #[test]
    fn the_check_of_a_receipt_costs_fourteen_bytes() {
        let n = [0xab; 16];
        let mut p = chat(Destination::Node { id: node_hex(&n) });
        let plain = round_trip(&p, WireDst::Node(n));
        p.receipt = Some([9; RECEIPT_CHECK_LEN]);
        assert_eq!(round_trip(&p, WireDst::Node(n)), plain + 14);
    }

    #[test]
    fn the_writer_costs_their_handle_and_two_bytes() {
        let n = [0xab; 16];
        let mut p = chat(Destination::Node { id: node_hex(&n) });
        let plain = round_trip(&p, WireDst::Node(n));
        p.writer = Some(Handle::parse("jane-123456").unwrap());
        assert_eq!(round_trip(&p, WireDst::Node(n)), plain + 2 + 11);
        // Not a handle: the message counts, its writer does not.
        let mut w = bundle(WireDst::Node(n), Vec::new(), 7);
        w.payload = encode(&p, &w);
        *w.payload.last_mut().unwrap() = b'<';
        let got = decode(&w).unwrap();
        assert_eq!((got.writer, got.message.body), (None, p.message.body));
    }

    #[test]
    fn every_destination_and_option_reads_back() {
        let n = [0xab; 16];
        for (d, w) in [
            (
                Destination::Node {
                    id: "AB".repeat(16),
                },
                WireDst::Node(n),
            ),
            (
                Destination::Person {
                    address: String::new(),
                    node: node_hex(&n),
                    tag: "0123456789abcdef".into(),
                },
                WireDst::Node(n),
            ),
            (Destination::Neighbourhood { hops: 3 }, WireDst::Channel(0)),
            (
                Destination::Area {
                    cell: "831aa5fffffffff".into(),
                },
                WireDst::Channel(9),
            ),
            (
                Destination::Channel {
                    name: "general".into(),
                },
                WireDst::Channel(9),
            ),
            (
                Destination::Role {
                    role: "medical".into(),
                    area: None,
                },
                WireDst::Channel(9),
            ),
            (
                Destination::Role {
                    role: "medical".into(),
                    area: Some("831aa5fffffffff".into()),
                },
                WireDst::Channel(9),
            ),
        ] {
            let mut p = chat(d);
            round_trip(&p, w);
            p.sender_name = None;
            p.message.content_type = "text/plain".into();
            round_trip(&p, w);
            p.message.priority = None;
            p.message.lifetime_s = None;
            round_trip(&p, w);
            p.message.priority = Some(Priority::Responder);
            p.message.lifetime_s = Some(600);
            p.message.region = Some("831aa5fffffffff".into());
            p.message.protection = HostProtection::Encrypted;
            p.message.content_type = "text/vnd.aegis.form; charset=utf-8".into();
            p.message.class = HostClass::Triage;
            round_trip(&p, w);
        }
    }

    #[test]
    fn unknown_keys_are_skipped_and_junk_refused() {
        let n = [0xab; 16];
        let p = chat(Destination::Node { id: node_hex(&n) });
        let mut e = minicbor::Encoder::new(Vec::new());
        e.map(4).unwrap();
        e.u8(P_MID).unwrap().bytes(&p.mid.0).unwrap();
        e.u8(P_BODY).unwrap().str(&p.message.body).unwrap();
        e.u8(P_SENDER).unwrap().str("Ana").unwrap();
        e.u8(99)
            .unwrap()
            .array(2)
            .unwrap()
            .u8(1)
            .unwrap()
            .str("later")
            .unwrap();
        let w = bundle(WireDst::Node(n), e.into_writer(), 7);
        assert_eq!(decode(&w), Some(p));
        // A channel bundle must say which channel.
        let mut e = minicbor::Encoder::new(Vec::new());
        e.map(2).unwrap();
        e.u8(P_MID).unwrap().bytes(&[1; 16]).unwrap();
        e.u8(P_BODY).unwrap().str("hi").unwrap();
        assert_eq!(
            decode(&bundle(WireDst::Channel(5), e.into_writer(), 7)),
            None
        );
        // Trailing bytes and plain junk.
        let mut w = bundle(WireDst::Node(n), Vec::new(), 7);
        w.payload = encode(&chat(Destination::Node { id: node_hex(&n) }), &w);
        let mut t = w.clone();
        t.payload.push(0);
        assert_eq!(decode(&t), None);
        assert_eq!(decode(&bundle(WireDst::Node(n), vec![0xff, 1, 2], 7)), None);
    }

    /// A class, content type code, priority and destination of a later version.
    #[test]
    fn what_a_later_version_adds_does_not_spoil_the_message() {
        let n = [0xab; 16];
        let of = |dst, class, key: u8, put: &dyn Fn(&mut minicbor::Encoder<Vec<u8>>)| {
            let mut e = minicbor::Encoder::new(Vec::new());
            e.map(3).unwrap();
            e.u8(P_MID).unwrap().bytes(&[1; 16]).unwrap();
            e.u8(P_BODY).unwrap().str("hi").unwrap();
            e.u8(key).unwrap();
            put(&mut e);
            decode(&bundle(dst, e.into_writer(), class)).unwrap()
        };
        let node = WireDst::Node(n);
        let p = of(node, 200, 99, &|e| drop(e.u8(1)));
        assert_eq!(p.message.class, HostClass::Chat);
        assert!(p.newer.class && !p.newer.destination);
        let p = of(node, 7, P_CONTENT_TYPE, &|e| drop(e.u8(200)));
        assert_eq!(p.message.content_type, "application/vnd.aegis.type-200");
        let p = of(node, 7, P_PRIORITY, &|e| drop(e.u8(9)));
        assert_eq!(p.message.priority, Some(Priority::Civilian));
        for dst in [node, WireDst::Channel(5)] {
            let p = of(dst, 7, P_DEST, &|e| {
                e.array(3).unwrap().u8(77).unwrap();
                e.str("x").unwrap().bool(true).unwrap();
            });
            assert!(p.newer.destination && !p.newer.class);
            assert_eq!(p.message.body, "hi");
        }
    }
}
