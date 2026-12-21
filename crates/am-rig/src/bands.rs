//! Amateur band edges common to all three ITU regions, for the rig check when the
//! operator gave no segments of their own (issue 76).
//!
//! Each entry is the part of an amateur allocation that the ITU Radio Regulations
//! (Article 5) give the amateur service in Regions 1, 2 and 3 alike, or, where the
//! regions differ, the intersection of their allocations. Bands with no such common
//! part (60 m, 4 m, 220 MHz) are left out. National rules are often narrower (power,
//! modes, sub-bands, secondary status), so these edges are a backstop against a dial
//! outside any amateur band, not a band plan: operators set `allowed` for that.

use crate::Segment;

/// The common amateur bands, low to high.
pub const COMMON_AMATEUR: &[Segment] = &[
    seg(1_810_000, 1_850_000),         // 160 m
    seg(3_500_000, 3_800_000),         // 80 m
    seg(7_000_000, 7_200_000),         // 40 m
    seg(10_100_000, 10_150_000),       // 30 m
    seg(14_000_000, 14_350_000),       // 20 m
    seg(18_068_000, 18_168_000),       // 17 m
    seg(21_000_000, 21_450_000),       // 15 m
    seg(24_890_000, 24_990_000),       // 12 m
    seg(28_000_000, 29_700_000),       // 10 m
    seg(50_000_000, 52_000_000),       // 6 m
    seg(144_000_000, 146_000_000),     // 2 m
    seg(430_000_000, 440_000_000),     // 70 cm
    seg(1_240_000_000, 1_300_000_000), // 23 cm
];

const fn seg(low_hz: u64, high_hz: u64) -> Segment {
    Segment { low_hz, high_hz }
}

/// The common amateur band that contains `hz`, if any.
#[must_use]
pub fn amateur_band(hz: u64) -> Option<Segment> {
    COMMON_AMATEUR
        .iter()
        .copied()
        .find(|s| s.low_hz <= hz && hz <= s.high_hz)
}

/// Below this, a link is HF, where operators must give their segments (`allowed`):
/// automatic and data sub-bands differ too much between countries to guess.
pub const HF_TOP_HZ: u64 = 30_000_000;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bands_are_sorted_and_found() {
        assert!(COMMON_AMATEUR
            .windows(2)
            .all(|w| w[0].high_hz < w[1].low_hz && w[0].low_hz < w[0].high_hz));
        assert_eq!(amateur_band(144_800_000).unwrap().low_hz, 144_000_000);
        assert_eq!(amateur_band(433_775_000).unwrap().high_hz, 440_000_000);
        assert!(amateur_band(146_520_000).is_none(), "not in Region 1");
        assert!(amateur_band(5_357_000).is_none(), "60 m differs by region");
        assert!(amateur_band(869_525_000).is_none());
    }
}
