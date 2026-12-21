//! Routing preferences per mesh mode, carrier class and priority tier.
//!
//! These say what the mesh prefers within what the law permits; the legal side is
//! [`crate::law::LegalMatrix`], applied first. A [`RoutingMatrix`] can switch a carrier
//! off for a tier or rank carriers, but it cannot make the engine send anything the
//! legal envelope refuses. A mode switch selects the other mode's rows.

use am_types::{CarrierClass, MeshMode, Priority};

/// Preferences for one tier on one carrier class in one mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RouteRule {
    /// Use this carrier for this tier at all.
    pub enabled: bool,
    /// Lower is preferred. Among bundles of the same tier offered on a link, those
    /// whose rule for that link ranks it better go first.
    pub preference: u8,
    /// Largest bundle, in bytes, offered on this carrier (0: no cap). A bundle over
    /// the cap is not refused: it stays in the store for a contact on a carrier whose
    /// cap it fits.
    #[cfg_attr(feature = "serde", serde(default))]
    pub max_bytes: u32,
    /// Longest airtime one bundle may take on the link, in ms at the link's bit rate
    /// (0: no cap; ignored on links whose bit rate is unknown). Bundles over it are
    /// held as for [`Self::max_bytes`].
    #[cfg_attr(feature = "serde", serde(default))]
    pub max_airtime_ms: u32,
    /// Largest bundle, in bytes, on links of this carrier that report no bit rate, so
    /// that the airtime cap cannot be checked (0: no cap). Applies besides
    /// [`Self::max_bytes`] (issue 77).
    #[cfg_attr(feature = "serde", serde(default))]
    pub max_bytes_unknown_rate: u32,
}

impl RouteRule {
    /// Enabled with neutral preference and no size cap.
    pub const ON: Self = Self {
        enabled: true,
        preference: 0,
        max_bytes: 0,
        max_airtime_ms: 0,
        max_bytes_unknown_rate: 0,
    };

    /// The largest bundle body this rule lets onto a link of `bitrate_bps` (0:
    /// unknown) whose frames cost `air` beyond their bits, or `None` for no cap. The
    /// airtime cap counts the whole estimated time on air (issue 77): the bundle's
    /// own fields, every frame it is cut into with its header and framing, and each
    /// frame's key-up.
    #[must_use]
    pub fn size_cap(&self, bitrate_bps: u32, air: &AirCost) -> Option<u32> {
        let by_air = (self.max_airtime_ms != 0 && bitrate_bps != 0)
            .then(|| air.largest_within(u64::from(self.max_airtime_ms), bitrate_bps));
        let unknown = if bitrate_bps == 0 && self.max_bytes_unknown_rate != 0 {
            self.max_bytes_unknown_rate
        } else {
            u32::MAX
        };
        let by_size = match (self.max_bytes, unknown) {
            (0, u32::MAX) => None,
            (0, u) => Some(u),
            (b, u) => Some(b.min(u)),
        };
        match (by_size, by_air) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

/// What a bundle costs on a link beyond the bits of its body, for estimating its
/// airtime (issue 77).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AirCost {
    /// Bytes a bundle adds to its body: fields, signature, encoding.
    pub per_bundle_bytes: u16,
    /// Largest frame on the link (0: bundles are not cut into frames).
    pub mtu: u16,
    /// Bytes each frame adds: frame and piece headers, link framing.
    pub per_frame_bytes: u16,
    /// Time each frame costs besides its bits (key-up, turnaround), ms.
    pub per_frame_ms: u16,
}

impl AirCost {
    /// No cost beyond the body's bits.
    pub const NONE: Self = Self {
        per_bundle_bytes: 0,
        mtu: 0,
        per_frame_bytes: 0,
        per_frame_ms: 0,
    };

    /// Frames a body of `size` bytes takes.
    #[must_use]
    pub fn frames(&self, size: u32) -> u64 {
        let total = u64::from(size) + u64::from(self.per_bundle_bytes);
        let room = u64::from(self.mtu).saturating_sub(u64::from(self.per_frame_bytes));
        if self.mtu == 0 || room == 0 {
            1
        } else {
            total.div_ceil(room).max(1)
        }
    }

    /// Estimated airtime of a bundle with a body of `size` bytes at `bitrate_bps`, ms.
    #[must_use]
    pub fn airtime_ms(&self, size: u32, bitrate_bps: u32) -> u64 {
        let frames = self.frames(size);
        let bytes = u64::from(size)
            + u64::from(self.per_bundle_bytes)
            + frames * u64::from(self.per_frame_bytes);
        frames * u64::from(self.per_frame_ms) + bytes * 8_000 / u64::from(bitrate_bps.max(1))
    }

    /// The largest body whose estimated airtime is within `limit_ms` (0 if none is).
    #[must_use]
    pub fn largest_within(&self, limit_ms: u64, bitrate_bps: u32) -> u32 {
        // Airtime grows with size, so search: no larger than the raw bit budget.
        let mut hi = u32::try_from(limit_ms * u64::from(bitrate_bps) / 8_000).unwrap_or(u32::MAX);
        let mut lo = 0u32;
        if self.airtime_ms(0, bitrate_bps) > limit_ms {
            return 0;
        }
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            if self.airtime_ms(mid, bitrate_bps) <= limit_ms {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        lo
    }
}

/// Routing preferences, indexed `[mode][carrier][tier]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RoutingMatrix {
    /// Rules per mode, then carrier class index, then tier (`Priority as usize`).
    pub rules: [[[RouteRule; 3]; CarrierClass::COUNT]; 2],
}

impl RoutingMatrix {
    /// Everything enabled, no preferences: routing as without a matrix.
    pub const NEUTRAL: Self = Self {
        rules: [[[RouteRule::ON; 3]; CarrierClass::COUNT]; 2],
    };

    /// The rule for `tier` on `carrier` in `mode`.
    #[must_use]
    pub fn rule(&self, mode: MeshMode, carrier: CarrierClass, tier: Priority) -> &RouteRule {
        &self.rules[mode as usize][carrier.index()][tier as usize]
    }

    /// Mutable rule, for building a profile.
    pub fn rule_mut(
        &mut self,
        mode: MeshMode,
        carrier: CarrierClass,
        tier: Priority,
    ) -> &mut RouteRule {
        &mut self.rules[mode as usize][carrier.index()][tier as usize]
    }
}

impl Default for RoutingMatrix {
    fn default() -> Self {
        Self::NEUTRAL
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_caps_take_the_tighter_of_bytes_and_airtime() {
        let r = RouteRule {
            max_bytes: 10_000,
            max_airtime_ms: 60_000,
            ..RouteRule::ON
        };
        let none = AirCost::NONE;
        // 1200 bit/s for 60 s is 9,000 bytes; under the byte cap.
        assert_eq!(r.size_cap(1_200, &none), Some(9_000));
        // Fast links stop at the byte cap; unknown rates use it alone.
        assert_eq!(r.size_cap(1_000_000, &none), Some(10_000));
        assert_eq!(r.size_cap(0, &none), Some(10_000));
        assert_eq!(RouteRule::ON.size_cap(1_200, &none), None);
        let air = RouteRule {
            max_airtime_ms: 60_000,
            ..RouteRule::ON
        };
        assert_eq!(air.size_cap(0, &none), None);
        // A cap for links whose rate is unknown binds only there.
        let unknown = RouteRule {
            max_airtime_ms: 60_000,
            max_bytes_unknown_rate: 2_048,
            ..RouteRule::ON
        };
        assert_eq!(unknown.size_cap(0, &none), Some(2_048));
        assert_eq!(unknown.size_cap(1_200, &none), Some(9_000));
    }

    #[test]
    fn the_airtime_cap_counts_frames_headers_and_key_ups() {
        let r = RouteRule {
            max_airtime_ms: 60_000,
            ..RouteRule::ON
        };
        // A 1200 bit/s packet radio: 240-byte frames, 64 bytes of headers and framing
        // each, 300 ms key-up, 200 bytes of bundle fields.
        let air = AirCost {
            per_bundle_bytes: 200,
            mtu: 240,
            per_frame_bytes: 64,
            per_frame_ms: 300,
        };
        let cap = r.size_cap(1_200, &air).unwrap();
        // Far below the 9,000 bytes the bits alone allow.
        assert!(cap < 6_000, "{cap}");
        assert!(air.airtime_ms(cap, 1_200) <= 60_000);
        assert!(air.airtime_ms(cap + 1, 1_200) > 60_000);
        // A 100-byte chat: two frames, about 3 s on air.
        assert_eq!(air.frames(100), 2);
        assert_eq!(
            air.airtime_ms(100, 1_200),
            600 + (300 + 128) * 8_000 / 1_200
        );
        // A limit no bundle fits under.
        assert_eq!(air.largest_within(100, 1_200), 0);
    }
}
