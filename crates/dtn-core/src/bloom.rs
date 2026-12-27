//! Bloom-filter summary of the bundles a node knows about.
//!
//! Hellos carry this instead of a list of digests: about 10 bits per bundle rather than
//! 64, which matters on duty-cycled links. A false positive means the peer is not
//! offered a bundle it lacks during this contact (from under 1 % to about 9 %, most when
//! it holds a few bundles in a row from the same sender); it never causes a send the law
//! forbids. The engine ignores the summary for its own bundles until they are first sent.

use heapless::Vec;

/// Largest filter in bytes.
pub const MAX_BYTES: usize = 512;
const MIN_BITS: usize = 64;
const BITS_PER_ITEM: usize = 10;
const HASHES: u32 = 7;

/// A Bloom filter over 64-bit bundle digests, sized when built.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Summary {
    bits: Vec<u8, MAX_BYTES>,
}

impl Summary {
    /// Build a filter sized for `n` items and holding `digests`.
    pub fn build(n: usize, digests: impl IntoIterator<Item = u64>) -> Self {
        let want = (n * BITS_PER_ITEM).max(MIN_BITS).next_power_of_two();
        let bits = want.min(MAX_BYTES * 8);
        let mut s = Self { bits: Vec::new() };
        // Cannot fail: bits / 8 <= MAX_BYTES.
        let _ = s.bits.resize(bits / 8, 0);
        for d in digests {
            s.insert(d);
        }
        s
    }

    /// A filter that matches everything: what a node lying about its holdings sends.
    #[must_use]
    pub fn saturated() -> Self {
        let mut bits = Vec::new();
        let _ = bits.resize(MIN_BITS / 8, 0xff);
        Self { bits }
    }

    fn positions(&self, d: u64) -> impl Iterator<Item = usize> {
        let m = (self.bits.len() * 8) as u64;
        let h1 = d;
        let h2 = d.rotate_left(32) | 1;
        (0..HASHES)
            .map(move |i| (h1.wrapping_add(u64::from(i).wrapping_mul(h2)) % m.max(1)) as usize)
    }

    fn insert(&mut self, d: u64) {
        if self.bits.is_empty() {
            return;
        }
        for p in self.positions(d).collect::<Vec<usize, 8>>() {
            self.bits[p / 8] |= 1 << (p % 8);
        }
    }

    /// Whether `d` may be in the set (false positives possible, no false negatives).
    #[must_use]
    pub fn contains(&self, d: u64) -> bool {
        !self.bits.is_empty()
            && self
                .positions(d)
                .all(|p| self.bits[p / 8] & (1 << (p % 8)) != 0)
    }

    /// Size on the wire in bytes.
    #[must_use]
    pub fn wire_len(&self) -> usize {
        self.bits.len()
    }

    /// The filter's bits, as sent on the wire.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bits
    }

    /// A filter received on the wire. `None` unless the length is a power of two of at
    /// least 8 bytes and at most [`MAX_BYTES`] (the sizes [`Summary::build`] makes), so a
    /// peer cannot make positions wrap oddly.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let n = bytes.len();
        if !(MIN_BITS / 8..=MAX_BYTES).contains(&n) || !n.is_power_of_two() {
            return None;
        }
        let mut bits = Vec::new();
        bits.extend_from_slice(bytes).ok()?;
        Some(Self { bits })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mix(i: u64) -> u64 {
        // Spread small integers like real digests.
        let mut z = i.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z ^ (z >> 31)
    }

    #[test]
    fn no_false_negatives_and_low_false_positives() {
        let s = Summary::build(256, (0..256).map(mix));
        assert!((0..256).map(mix).all(|d| s.contains(d)));
        let fp = (1000..21000).map(mix).filter(|d| s.contains(*d)).count();
        assert!(fp < 400, "false-positive rate too high: {fp}/20000");
        assert_eq!(s.wire_len(), 512);
    }

    #[test]
    fn bytes_round_trip() {
        let s = Summary::build(40, (0..40).map(mix));
        let t = Summary::from_bytes(s.as_bytes()).unwrap();
        assert_eq!(s, t);
        assert!(Summary::from_bytes(&[0; 7]).is_none());
        assert!(Summary::from_bytes(&[0; 24]).is_none());
        assert!(Summary::from_bytes(&[0; 1024]).is_none());
    }

    #[test]
    fn empty_summary_is_small() {
        let s = Summary::build(0, core::iter::empty());
        assert_eq!(s.wire_len(), 8);
        assert!(!s.contains(5));
    }
}
