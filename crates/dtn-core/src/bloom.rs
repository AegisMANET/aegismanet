//! Bloom-filter summary of the bundles a node knows about.
//!
//! Hellos carry this instead of a list of digests: about 10 bits per bundle rather than
//! 64, which matters on duty-cycled links. A false positive means the peer is not
//! offered a bundle it lacks until its next hello (under 2 %); it never causes a send the
//! law forbids. The engine ignores the summary for its own bundles until they are first
//! sent.
//!
//! Each hello hashes with another *salt*, so a bundle matched falsely in one hello is very
//! unlikely to be matched in the next as well. Salt 0 is the *plain* hash of v0.1.0, kept
//! for stations that know no other: it matches falsely up to about 9 % of the time (most
//! when the peer holds a few bundles in a row from the same sender), and the same bundle
//! every time.

use heapless::Vec;

use crate::list::List;

/// Largest filter in bytes that a node sends on a slow link, and that a node without
/// `std` can read.
pub const SLOW_BYTES: usize = 512;
/// Largest filter in bytes: enough for a computer's store of 8192 bundles.
#[cfg(feature = "std")]
pub const MAX_BYTES: usize = 16 * 1024;
/// Largest filter in bytes.
#[cfg(not(feature = "std"))]
pub const MAX_BYTES: usize = SLOW_BYTES;
const MIN_BITS: usize = 64;
const BITS_PER_ITEM: usize = 10;
const HASHES: u32 = 7;
/// A filter with fewer bits than this for each item matches falsely too often (over 6 %).
const LEAST_BITS_PER_ITEM: usize = 6;

/// Most items worth listing in a filter of at most `max` bytes.
#[must_use]
pub const fn room(max: usize) -> usize {
    max * 8 / LEAST_BITS_PER_ITEM
}

/// A Bloom filter over 64-bit bundle digests, sized when built.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Summary {
    /// 0 for the plain hash.
    salt: u8,
    bits: List<u8, MAX_BYTES>,
}

/// Spread a digest and salt over 64 bits (the SplitMix64 finaliser). Digests of
/// consecutive bundles from one sender differ in a few bits only.
fn mix(d: u64, salt: u8) -> u64 {
    let mut z = d.wrapping_add(u64::from(salt).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

impl Summary {
    /// Build a filter sized for `n` items and holding `digests`, hashed with `salt` (0 for
    /// the plain hash).
    pub fn build(salt: u8, n: usize, digests: impl IntoIterator<Item = u64>) -> Self {
        Self::build_within(MAX_BYTES, salt, n, digests)
    }

    /// [`Summary::build`], in at most `max` bytes (a power of two).
    pub fn build_within(
        max: usize,
        salt: u8,
        n: usize,
        digests: impl IntoIterator<Item = u64>,
    ) -> Self {
        let want = (n * BITS_PER_ITEM).max(MIN_BITS).next_power_of_two();
        let bits = want.min(max.min(MAX_BYTES) * 8);
        let mut s = Self {
            salt,
            bits: List::new(),
        };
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
        let mut bits = List::new();
        let _ = bits.resize(MIN_BITS / 8, 0xff);
        Self { salt: 0, bits }
    }

    fn positions(&self, d: u64) -> impl Iterator<Item = usize> {
        let m = (self.bits.len() * 8) as u64;
        let h1 = if self.salt == 0 { d } else { mix(d, self.salt) };
        let h2 = h1.rotate_left(32) | 1;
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

    /// The salt its digests were hashed with; 0 for the plain hash.
    #[must_use]
    pub fn salt(&self) -> u8 {
        self.salt
    }

    /// The filter's bits, as sent on the wire.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bits
    }

    /// A filter received on the wire, hashed with `salt`. `None` unless the length is a power of two of at
    /// least 8 bytes and at most [`MAX_BYTES`] (the sizes [`Summary::build`] makes), so a
    /// peer cannot make positions wrap oddly.
    #[must_use]
    pub fn from_bytes(salt: u8, bytes: &[u8]) -> Option<Self> {
        let n = bytes.len();
        if !(MIN_BITS / 8..=MAX_BYTES).contains(&n) || !n.is_power_of_two() {
            return None;
        }
        let mut bits = List::new();
        bits.extend_from_slice(bytes).ok()?;
        Some(Self { salt, bits })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mix(i: u64) -> u64 {
        // Spread small integers like real digests.
        super::mix(i, 1)
    }

    /// Digests of `n` bundles in a row from sender `src`, from sequence number `first`.
    fn in_a_row(src: u8, first: u32, n: u32) -> impl Iterator<Item = u64> {
        (first..first + n).map(move |seq| {
            crate::bundle::BundleId {
                src: am_types::NodeId([src; 16]),
                seq,
            }
            .digest()
        })
    }

    #[test]
    fn few_false_matches_for_bundles_in_a_row_from_one_sender() {
        for held in 1..=24 {
            let (mut wrong, mut tried) = (0, 0);
            for src in 0..=255 {
                let salt = src.max(1);
                let s = Summary::build(salt, held as usize, in_a_row(src, 1, held));
                assert!(in_a_row(src, 1, held).all(|d| s.contains(d)));
                for d in in_a_row(src, held + 1, 40) {
                    tried += 1;
                    wrong += usize::from(s.contains(d));
                }
            }
            assert!(wrong * 1000 < tried * 25, "held {held}: {wrong} of {tried}");
        }
    }

    #[test]
    fn a_false_match_does_not_last_into_the_next_hello() {
        let (mut plain, mut once, mut twice) = (0, 0, 0);
        for src in 0..=255 {
            let next = |salt| {
                let s = Summary::build(salt, 6, in_a_row(src, 1, 6));
                in_a_row(src, 7, 40).map(move |d| s.contains(d))
            };
            plain += next(0).filter(|m| *m).count();
            once += next(1).filter(|m| *m).count();
            twice += next(1).zip(next(2)).filter(|(a, b)| *a && *b).count();
        }
        // Of 10240 tries. The plain hash repeats all of its false matches.
        assert!(plain > 400, "{plain}");
        assert!(once < 250, "{once}");
        assert!(twice < 15, "{twice}");
    }

    #[test]
    fn no_false_negatives_and_low_false_positives() {
        let s = Summary::build(1, 256, (0..256).map(mix));
        assert!((0..256).map(mix).all(|d| s.contains(d)));
        let fp = (1000..21000).map(mix).filter(|d| s.contains(*d)).count();
        assert!(fp < 400, "false-positive rate too high: {fp}/20000");
        assert_eq!(s.wire_len(), 512);
    }

    #[test]
    fn bytes_round_trip() {
        let s = Summary::build(7, 40, (0..40).map(mix));
        let t = Summary::from_bytes(7, s.as_bytes()).unwrap();
        assert_eq!(s, t);
        assert!(Summary::from_bytes(0, &[0; 7]).is_none());
        assert!(Summary::from_bytes(0, &[0; 24]).is_none());
        assert!(Summary::from_bytes(0, &[0; 2 * MAX_BYTES]).is_none());
    }

    #[test]
    fn a_full_store_fits_the_largest_filter_and_a_slow_link_gets_a_small_one() {
        let false_matches =
            |s: &Summary, held: u64| (0..10_000).filter(|i| s.contains(mix(held + i))).count();
        let s = Summary::build(1, 8192, (0..8192).map(mix));
        assert_eq!(s.wire_len(), MAX_BYTES);
        #[cfg(feature = "std")]
        assert!(false_matches(&s, 8192) < 100);
        let n = room(SLOW_BYTES) as u64;
        let s = Summary::build_within(SLOW_BYTES, 1, n as usize, (0..n).map(mix));
        assert_eq!(s.wire_len(), SLOW_BYTES);
        assert!(false_matches(&s, n) < 800);
    }

    #[test]
    fn empty_summary_is_small() {
        let s = Summary::build(1, 0, core::iter::empty());
        assert_eq!(s.wire_len(), 8);
        assert!(!s.contains(5));
    }
}
