//! Leaf protocol messages, version 1, in CBOR (RFC 8949).
//!
//! Each message is one frame: a definite-length CBOR array whose first element is the
//! message type, followed by that type's fields in order. Integers use CBOR's
//! shortest form, ids and bundles are byte strings, endpoints are text strings.
//!
//! | Type | Message | Fields after the type |
//! | --- | --- | --- |
//! | 1 | `Hello` | version, flags, max frame, PHY, id (bytes, up to 32) |
//! | 2 | `Submit` | seq, bundle (bytes) |
//! | 3 | `Accepted` | seq, custody (bool), bundle id (bytes) |
//! | 4 | `Refused` | seq, reason |
//! | 5 | `Fetch` | cursor, endpoints (array of text) |
//! | 6 | `Deliver` | cursor, bundle (bytes) |
//! | 7 | `Ack` | cursor |
//! | 8 | `Bye` | reason |
//!
//! A frame must hold exactly one array. Later versions add flag bits, and fields at the
//! end of an array: a reader ignores those it does not know. A message of an unknown type
//! is [`DecodeError::UnknownType`], which a session passes over. Encoding uses `minicbor` (Blue Oak Model License 1.0.0).

use alloc::string::String;
use alloc::vec::Vec;

use crate::MAX_FRAME;

/// `Hello` flag: the sender can use LE Coded PHY.
pub const FLAG_CODED: u8 = 0x01;
/// `Hello` flag: the sender is a node with a path into the mesh beyond this link.
pub const FLAG_UPLINK: u8 = 0x02;
/// `Hello` flag: the sender is a node (not a leaf).
pub const FLAG_NODE: u8 = 0x04;
/// `Hello` flag: the sender is a node in emergency mode, so what a leaf writes there is
/// emergency traffic. A leaf from before this flag ignores it.
pub const FLAG_EMERGENCY: u8 = 0x08;

/// Longest id in a `Hello`.
pub const MAX_ID: usize = 32;

/// The radio PHY a BLE link is on, as far as the sender knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phy {
    /// Not known, or not BLE.
    Unknown,
    /// LE 1M.
    Le1M,
    /// LE 2M.
    Le2M,
    /// LE Coded, S=2 (500 kbit/s).
    CodedS2,
    /// LE Coded, S=8 (125 kbit/s).
    CodedS8,
}

impl Phy {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Le1M => 1,
            Self::Le2M => 2,
            Self::CodedS2 => 3,
            Self::CodedS8 => 4,
        }
    }

    const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Le1M,
            2 => Self::Le2M,
            3 => Self::CodedS2,
            4 => Self::CodedS8,
            _ => Self::Unknown,
        }
    }
}

/// First message from each side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// Protocol version.
    pub version: u8,
    /// `FLAG_*` bits.
    pub flags: u8,
    /// Largest frame the sender accepts.
    pub max_frame: u16,
    /// PHY the sender sees the link on.
    pub phy: Phy,
    /// Node id or leaf id, up to [`MAX_ID`] bytes.
    pub id: Vec<u8>,
}

/// Why a submission was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Larger than the node accepts.
    TooLarge,
    /// The message class or destination is not allowed from this leaf.
    NotAllowed,
    /// Too many submissions; try later.
    RateLimited,
    /// The node's store is full.
    StoreFull,
    /// Malformed bundle.
    Malformed,
    /// A reason this version does not know.
    Other(u8),
}

impl Refusal {
    const fn to_u8(self) -> u8 {
        match self {
            Self::TooLarge => 1,
            Self::NotAllowed => 2,
            Self::RateLimited => 3,
            Self::StoreFull => 4,
            Self::Malformed => 5,
            Self::Other(v) => v,
        }
    }

    const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::TooLarge,
            2 => Self::NotAllowed,
            3 => Self::RateLimited,
            4 => Self::StoreFull,
            5 => Self::Malformed,
            v => Self::Other(v),
        }
    }
}

/// Why a side is closing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bye {
    /// Normal close.
    Done,
    /// Protocol versions do not match.
    Version,
    /// The peer broke the protocol.
    Protocol,
    /// The node is shutting down or leaving.
    Leaving,
    /// A reason this version does not know.
    Other(u8),
}

impl Bye {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Done => 0,
            Self::Version => 1,
            Self::Protocol => 2,
            Self::Leaving => 3,
            Self::Other(v) => v,
        }
    }

    const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Done,
            1 => Self::Version,
            2 => Self::Protocol,
            3 => Self::Leaving,
            v => Self::Other(v),
        }
    }
}

/// A leaf protocol message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// First message from each side.
    Hello(Hello),
    /// Leaf to node: please carry this bundle.
    Submit {
        /// Leaf-local sequence number, echoed in the answer.
        seq: u32,
        /// Bundle bytes.
        bundle: Vec<u8>,
    },
    /// Node to leaf: the bundle was taken.
    Accepted {
        /// Sequence number of the submission.
        seq: u32,
        /// The node took custody: the leaf may delete its copy.
        custody: bool,
        /// The node's id for the bundle, for later status queries.
        bundle_id: Vec<u8>,
    },
    /// Node to leaf: the bundle was not taken.
    Refused {
        /// Sequence number of the submission.
        seq: u32,
        /// Why.
        reason: Refusal,
    },
    /// Leaf to node: send me bundles for these endpoints after this cursor.
    Fetch {
        /// Last cursor the leaf has acknowledged (0 for none).
        cursor: u64,
        /// Endpoints the leaf wants (its own id, channels it follows).
        endpoints: Vec<String>,
    },
    /// Node to leaf: a bundle for the leaf.
    Deliver {
        /// Position in the node's queue for this leaf.
        cursor: u64,
        /// Bundle bytes.
        bundle: Vec<u8>,
    },
    /// Leaf to node: everything up to this cursor arrived.
    Ack {
        /// Cursor.
        cursor: u64,
    },
    /// Either side: closing.
    Bye(Bye),
}

/// Why a frame could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Empty frame.
    Empty,
    /// Unknown message type.
    UnknownType(u8),
    /// The frame ends inside a field.
    Truncated,
    /// A field is out of range (an id too long, text not UTF-8, bytes after the end).
    Invalid,
    /// Larger than [`MAX_FRAME`].
    TooLarge,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => f.write_str("empty frame"),
            Self::UnknownType(t) => write!(f, "unknown message type 0x{t:02x}"),
            Self::Truncated => f.write_str("frame ends inside a field"),
            Self::Invalid => f.write_str("field out of range"),
            Self::TooLarge => f.write_str("frame too large"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for DecodeError {}

type Enc = minicbor::Encoder<Vec<u8>>;
type EncResult = Result<(), minicbor::encode::Error<core::convert::Infallible>>;

fn put(e: &mut Enc, m: &Message) -> EncResult {
    match m {
        Message::Hello(h) => {
            e.array(6)?
                .u8(1)?
                .u8(h.version)?
                .u8(h.flags)?
                .u16(h.max_frame)?
                .u8(h.phy.to_u8())?
                .bytes(&h.id[..h.id.len().min(MAX_ID)])?;
        }
        Message::Submit { seq, bundle } => {
            e.array(3)?.u8(2)?.u32(*seq)?.bytes(bundle)?;
        }
        Message::Accepted {
            seq,
            custody,
            bundle_id,
        } => {
            e.array(4)?
                .u8(3)?
                .u32(*seq)?
                .bool(*custody)?
                .bytes(bundle_id)?;
        }
        Message::Refused { seq, reason } => {
            e.array(3)?.u8(4)?.u32(*seq)?.u8(reason.to_u8())?;
        }
        Message::Fetch { cursor, endpoints } => {
            e.array(3)?.u8(5)?.u64(*cursor)?;
            e.array(endpoints.len() as u64)?;
            for ep in endpoints {
                e.str(ep)?;
            }
        }
        Message::Deliver { cursor, bundle } => {
            e.array(3)?.u8(6)?.u64(*cursor)?.bytes(bundle)?;
        }
        Message::Ack { cursor } => {
            e.array(2)?.u8(7)?.u64(*cursor)?;
        }
        Message::Bye(r) => {
            e.array(2)?.u8(8)?.u8(r.to_u8())?;
        }
    }
    Ok(())
}

fn err(e: &minicbor::decode::Error) -> DecodeError {
    if e.is_end_of_input() {
        DecodeError::Truncated
    } else {
        DecodeError::Invalid
    }
}

/// Fields after the type, per message type. A later version may add more.
const fn fields(t: u8) -> Option<u64> {
    match t {
        1 => Some(5),
        2 | 4 | 5 | 6 => Some(2),
        3 => Some(3),
        7 | 8 => Some(1),
        _ => None,
    }
}

fn take(d: &mut minicbor::Decoder<'_>) -> Result<Message, minicbor::decode::Error> {
    use minicbor::decode::Error;
    let n = d
        .array()?
        .ok_or_else(|| Error::message("indefinite array"))?;
    let t = d.u8()?;
    let known = fields(t).map_or(0, |f| f + 1);
    if n < known {
        return Err(Error::message("too few fields"));
    }
    let m = match t {
        1 => {
            let version = d.u8()?;
            let flags = d.u8()?;
            let max_frame = d.u16()?;
            let phy = Phy::from_u8(d.u8()?);
            let id = d.bytes()?;
            if id.len() > MAX_ID {
                return Err(Error::message("id too long"));
            }
            Message::Hello(Hello {
                version,
                flags,
                max_frame,
                phy,
                id: id.to_vec(),
            })
        }
        2 => Message::Submit {
            seq: d.u32()?,
            bundle: d.bytes()?.to_vec(),
        },
        3 => Message::Accepted {
            seq: d.u32()?,
            custody: d.bool()?,
            bundle_id: d.bytes()?.to_vec(),
        },
        4 => Message::Refused {
            seq: d.u32()?,
            reason: Refusal::from_u8(d.u8()?),
        },
        5 => {
            let cursor = d.u64()?;
            let n = d
                .array()?
                .ok_or_else(|| Error::message("indefinite array"))?;
            let mut endpoints = Vec::new();
            for _ in 0..n {
                endpoints.push(String::from(d.str()?));
            }
            Message::Fetch { cursor, endpoints }
        }
        6 => Message::Deliver {
            cursor: d.u64()?,
            bundle: d.bytes()?.to_vec(),
        },
        7 => Message::Ack { cursor: d.u64()? },
        8 => Message::Bye(Bye::from_u8(d.u8()?)),
        _ => unreachable!("checked by fields()"),
    };
    // Every item takes a byte or more, so a large `n` ends with the frame.
    for _ in known..n {
        d.skip()?;
    }
    Ok(m)
}

impl Message {
    /// Encode to one frame.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut e = minicbor::Encoder::new(Vec::new());
        put(&mut e, self).unwrap_or_else(|_| unreachable!("writing to a Vec cannot fail"));
        e.into_writer()
    }

    /// Decode one frame.
    ///
    /// # Errors
    /// [`DecodeError`] for a malformed or unknown frame.
    pub fn decode(frame: &[u8]) -> Result<Self, DecodeError> {
        if frame.len() > MAX_FRAME {
            return Err(DecodeError::TooLarge);
        }
        if frame.is_empty() {
            return Err(DecodeError::Empty);
        }
        // Report an unknown type as such, before the field count check.
        let mut peek = minicbor::Decoder::new(frame);
        if let (Ok(Some(_)), Ok(t)) = (peek.array(), peek.u8()) {
            if fields(t).is_none() {
                return Err(DecodeError::UnknownType(t));
            }
        }
        let mut d = minicbor::Decoder::new(frame);
        let m = take(&mut d).map_err(|e| err(&e))?;
        if d.position() != frame.len() {
            return Err(DecodeError::Invalid);
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn all() -> Vec<Message> {
        vec![
            Message::Hello(Hello {
                version: 1,
                flags: FLAG_CODED | FLAG_NODE,
                max_frame: 4096,
                phy: Phy::CodedS8,
                id: vec![0xab; 16],
            }),
            Message::Submit {
                seq: 7,
                bundle: b"bundle".to_vec(),
            },
            Message::Submit {
                seq: 8,
                bundle: Vec::new(),
            },
            Message::Accepted {
                seq: 7,
                custody: true,
                bundle_id: b"id".to_vec(),
            },
            Message::Refused {
                seq: 9,
                reason: Refusal::RateLimited,
            },
            Message::Refused {
                seq: 9,
                reason: Refusal::Other(200),
            },
            Message::Fetch {
                cursor: 3,
                endpoints: vec!["me".into(), "channel/lab".into()],
            },
            Message::Deliver {
                cursor: 4,
                bundle: b"for you".to_vec(),
            },
            Message::Ack { cursor: 4 },
            Message::Bye(Bye::Leaving),
        ]
    }

    #[test]
    fn round_trips() {
        for m in all() {
            assert_eq!(Message::decode(&m.encode()), Ok(m.clone()), "{m:?}");
        }
    }

    /// Fixed vectors for the Swift and Kotlin implementations.
    #[test]
    fn vectors() {
        let hello = Message::Hello(Hello {
            version: 1,
            flags: FLAG_NODE,
            max_frame: 512,
            phy: Phy::Le1M,
            id: vec![0xa1, 0xb2],
        });
        assert_eq!(
            hello.encode(),
            [0x86, 0x01, 0x01, 0x04, 0x19, 0x02, 0x00, 0x01, 0x42, 0xa1, 0xb2]
        );
        let submit = Message::Submit {
            seq: 0x0102_0304,
            bundle: vec![0xee],
        };
        assert_eq!(
            submit.encode(),
            [0x83, 0x02, 0x1a, 0x01, 0x02, 0x03, 0x04, 0x41, 0xee]
        );
        let fetch = Message::Fetch {
            cursor: 0,
            endpoints: vec!["me".into()],
        };
        assert_eq!(fetch.encode(), [0x83, 0x05, 0x00, 0x81, 0x62, b'm', b'e']);
        assert_eq!(Message::Ack { cursor: 1 }.encode(), [0x82, 0x07, 0x01]);
    }

    #[test]
    fn fields_of_a_later_version_are_skipped() {
        for m in all() {
            let mut b = m.encode();
            b[0] += 2;
            b.extend_from_slice(&[0x07, 0x82, 0x01, 0x61, b'x']);
            assert_eq!(Message::decode(&b), Ok(m));
            b.pop();
            assert_eq!(Message::decode(&b), Err(DecodeError::Truncated));
        }
    }

    #[test]
    fn rejects_bad_frames() {
        assert_eq!(Message::decode(&[]), Err(DecodeError::Empty));
        assert_eq!(
            Message::decode(&[0x81, 0x18, 0x99]),
            Err(DecodeError::UnknownType(0x99))
        );
        assert_eq!(Message::decode(&[0x82, 0x07]), Err(DecodeError::Truncated));
        assert_eq!(
            Message::decode(&[0x82, 0x08, 0x00, 0x00]),
            Err(DecodeError::Invalid),
            "trailing bytes"
        );
        assert_eq!(
            Message::decode(&[0x82, 0x02, 0x01]),
            Err(DecodeError::Invalid),
            "too few fields"
        );
        assert_eq!(
            Message::decode(&[0x84, 0x03, 0x01, 0x02, 0x40]),
            Err(DecodeError::Invalid),
            "custody must be a bool"
        );
        assert_eq!(
            Message::decode(&[0x9f, 0x07, 0x01, 0xff]),
            Err(DecodeError::Invalid),
            "indefinite arrays are refused"
        );
        let mut long_id = vec![0x86, 0x01, 0x01, 0x00, 0x00, 0x00, 0x58, 33];
        long_id.extend_from_slice(&[0; 33]);
        assert_eq!(Message::decode(&long_id), Err(DecodeError::Invalid));
        assert_eq!(
            Message::decode(&vec![0x02; MAX_FRAME + 1]),
            Err(DecodeError::TooLarge)
        );
    }
}
