//! Range-based set reconciliation between two catalog replicas (after Meyer, 2022, as in
//! the Negentropy protocol), over `(key, seq)` items sorted by key.
//!
//! Each side describes ranges of the key space either by a 16-byte fingerprint or, when
//! small, by listing its items. Matching fingerprints end a range; differing ones are
//! split. Listing a range lets the receiver work out, for that range, which records it
//! should send (it holds them and the peer does not, or holds a newer one) and which it
//! needs (the peer's are newer or missing here). Records themselves travel outside this
//! module, as [`crate::Record`] encodings.
//!
//! Cost is one 16-byte fingerprint when the replicas agree, and about `O(d log n)` for
//! `d` differences among `n` records.

use alloc::vec::Vec;

use crate::{Catalog, PublicKey};

/// Ranges with at most this many items are listed rather than split.
pub const LIST_THRESHOLD: usize = 8;
/// A differing range is split into this many parts.
pub const FANOUT: usize = 4;

/// What one range of a message says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    /// Nothing more to say about this range.
    Skip,
    /// The fingerprint of the sender's items in the range.
    Fingerprint([u8; 16]),
    /// The sender's items in the range.
    Items(Vec<(PublicKey, u64)>),
}

/// One range: from the previous range's end (or the start of the key space), up to but
/// not including `upper` (`None`: to the end).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Range {
    /// Exclusive upper bound.
    pub upper: Option<PublicKey>,
    /// What the sender says about it.
    pub payload: Payload,
}

/// One reconciliation message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    /// Contiguous ranges covering the key space.
    pub ranges: Vec<Range>,
    /// Keys whose records the sender asks for.
    pub want: Vec<PublicKey>,
}

/// The result of handling a message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Step {
    /// The reply, or `None` when there is nothing left to say.
    pub reply: Option<Message>,
    /// Keys whose records this side should send to the peer.
    pub send: Vec<PublicKey>,
}

fn item_hash(key: &PublicKey, seq: u64) -> u128 {
    let mut h = blake3::Hasher::new();
    h.update(b"aegis-catalog-item");
    h.update(key);
    h.update(&seq.to_be_bytes());
    let out = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&out.as_bytes()[..16]);
    u128::from_le_bytes(b)
}

/// Fingerprint of a set of items: a hash of the sum of item hashes and the count, so it
/// does not depend on order and can be updated item by item.
#[must_use]
pub fn fingerprint(items: &[(PublicKey, u64)]) -> [u8; 16] {
    let sum = items
        .iter()
        .fold(0u128, |a, (k, s)| a.wrapping_add(item_hash(k, *s)));
    let mut h = blake3::Hasher::new();
    h.update(&sum.to_le_bytes());
    h.update(&(items.len() as u64).to_le_bytes());
    let mut fp = [0u8; 16];
    fp.copy_from_slice(&h.finalize().as_bytes()[..16]);
    fp
}

impl Catalog {
    /// The first message of a session.
    #[must_use]
    pub fn sync_start(&self) -> Message {
        start(&self.items().collect::<Vec<_>>())
    }

    /// Handle a peer's message.
    #[must_use]
    pub fn sync_step(&self, msg: &Message) -> Step {
        step(&self.items().collect::<Vec<_>>(), msg)
    }
}

fn range_items(
    items: &[(PublicKey, u64)],
    lower: Option<&PublicKey>,
    upper: Option<&PublicKey>,
) -> Vec<(PublicKey, u64)> {
    items
        .iter()
        .filter(|(k, _)| lower.is_none_or(|l| k >= l) && upper.is_none_or(|u| k < u))
        .copied()
        .collect()
}

/// The first message of a session over any set of `(key, seq)` items (the catalog, or
/// another replicated set such as the person directory). `items` must be sorted by key.
#[must_use]
pub fn start(items: &[(PublicKey, u64)]) -> Message {
    Message {
        ranges: alloc::vec![Range {
            upper: None,
            payload: if items.len() <= LIST_THRESHOLD {
                Payload::Items(items.to_vec())
            } else {
                Payload::Fingerprint(fingerprint(items))
            },
        }],
        want: Vec::new(),
    }
}

/// Handle a peer's message over `items` (sorted by key): the reply, and which keys'
/// records to send.
#[must_use]
pub fn step(items: &[(PublicKey, u64)], msg: &Message) -> Step {
    let has = |k: &PublicKey| items.iter().any(|(m, _)| m == k);
    let mut out = Message::default();
    let mut send: Vec<PublicKey> = msg.want.iter().filter(|k| has(k)).copied().collect();
    let mut lower: Option<PublicKey> = None;
    let mut said = false;
    for r in &msg.ranges {
        let mine = range_items(items, lower.as_ref(), r.upper.as_ref());
        match &r.payload {
            Payload::Skip => out.ranges.push(Range {
                upper: r.upper,
                payload: Payload::Skip,
            }),
            Payload::Fingerprint(fp) if *fp == fingerprint(&mine) => out.ranges.push(Range {
                upper: r.upper,
                payload: Payload::Skip,
            }),
            Payload::Fingerprint(_) => {
                said = true;
                if mine.len() <= LIST_THRESHOLD {
                    out.ranges.push(Range {
                        upper: r.upper,
                        payload: Payload::Items(mine),
                    });
                } else {
                    let per = mine.len().div_ceil(FANOUT);
                    let chunks: Vec<&[(PublicKey, u64)]> = mine.chunks(per).collect();
                    for (i, c) in chunks.iter().enumerate() {
                        let upper = chunks.get(i + 1).map_or(r.upper, |n| Some(n[0].0));
                        out.ranges.push(Range {
                            upper,
                            payload: Payload::Fingerprint(fingerprint(c)),
                        });
                    }
                }
            }
            Payload::Items(theirs) => {
                for (k, s) in theirs {
                    match mine.iter().find(|(m, _)| m == k) {
                        Some((_, ms)) if ms >= s => {}
                        _ => out.want.push(*k),
                    }
                }
                for (k, s) in &mine {
                    match theirs.iter().find(|(t, _)| t == k) {
                        Some((_, ts)) if ts >= s => {}
                        _ => send.push(*k),
                    }
                }
                out.ranges.push(Range {
                    upper: r.upper,
                    payload: Payload::Skip,
                });
            }
        }
        lower = r.upper;
    }
    send.sort_unstable();
    send.dedup();
    let reply = (said || !out.want.is_empty()).then_some(out);
    Step { reply, send }
}

impl Message {
    /// Encoded size in bytes (the format is a plain length-prefixed list; this is for
    /// accounting).
    #[must_use]
    pub fn wire_len(&self) -> usize {
        let ranges: usize = self
            .ranges
            .iter()
            .map(|r| {
                1 + r.upper.map_or(0, |_| 32)
                    + match &r.payload {
                        Payload::Skip => 1,
                        Payload::Fingerprint(_) => 17,
                        Payload::Items(v) => 3 + v.len() * 40,
                    }
            })
            .sum();
        4 + ranges + self.want.len() * 32
    }

    /// Wire form: range count (u16), each range as a flag byte (bit 0: has upper,
    /// bits 1-2: payload kind), the upper key, then the payload (fingerprint, or an
    /// item count u16 and `(key, seq)` items); then the want count (u16) and keys.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.wire_len());
        v.extend_from_slice(&(self.ranges.len() as u16).to_be_bytes());
        for r in &self.ranges {
            let kind = match r.payload {
                Payload::Skip => 0u8,
                Payload::Fingerprint(_) => 1,
                Payload::Items(_) => 2,
            };
            v.push(u8::from(r.upper.is_some()) | kind << 1);
            if let Some(u) = &r.upper {
                v.extend_from_slice(u);
            }
            match &r.payload {
                Payload::Skip => {}
                Payload::Fingerprint(f) => v.extend_from_slice(f),
                Payload::Items(items) => {
                    v.extend_from_slice(&(items.len() as u16).to_be_bytes());
                    for (k, s) in items {
                        v.extend_from_slice(k);
                        v.extend_from_slice(&s.to_be_bytes());
                    }
                }
            }
        }
        v.extend_from_slice(&(self.want.len() as u16).to_be_bytes());
        for k in &self.want {
            v.extend_from_slice(k);
        }
        v
    }

    /// Decode [`Message::encode`]'s form.
    ///
    /// # Errors
    /// [`crate::RecordError::Malformed`] for anything that does not decode exactly.
    pub fn decode(b: &[u8]) -> Result<Self, crate::RecordError> {
        let mut r = b;
        let mut take = |n: usize| -> Result<&[u8], crate::RecordError> {
            if r.len() < n {
                return Err(crate::RecordError::Malformed);
            }
            let (a, rest) = r.split_at(n);
            r = rest;
            Ok(a)
        };
        let key = |b: &[u8]| -> PublicKey {
            let mut k = [0u8; 32];
            k.copy_from_slice(b);
            k
        };
        let u16_of = |b: &[u8]| usize::from(u16::from_be_bytes([b[0], b[1]]));
        let n = u16_of(take(2)?);
        let mut ranges = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            let flag = take(1)?[0];
            let upper = if flag & 1 == 1 {
                Some(key(take(32)?))
            } else {
                None
            };
            let payload = match flag >> 1 {
                0 => Payload::Skip,
                1 => {
                    let mut f = [0u8; 16];
                    f.copy_from_slice(take(16)?);
                    Payload::Fingerprint(f)
                }
                2 => {
                    let m = u16_of(take(2)?);
                    let mut items = Vec::with_capacity(m.min(1024));
                    for _ in 0..m {
                        let k = key(take(32)?);
                        let mut s = [0u8; 8];
                        s.copy_from_slice(take(8)?);
                        items.push((k, u64::from_be_bytes(s)));
                    }
                    Payload::Items(items)
                }
                _ => return Err(crate::RecordError::Malformed),
            };
            ranges.push(Range { upper, payload });
        }
        let m = u16_of(take(2)?);
        let mut want = Vec::with_capacity(m.min(1024));
        for _ in 0..m {
            want.push(key(take(32)?));
        }
        if !r.is_empty() {
            return Err(crate::RecordError::Malformed);
        }
        Ok(Self { ranges, want })
    }
}
