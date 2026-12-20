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
}

impl RouteRule {
    /// Enabled with neutral preference and no size cap.
    pub const ON: Self = Self {
        enabled: true,
        preference: 0,
        max_bytes: 0,
        max_airtime_ms: 0,
    };

    /// The largest bundle this rule lets onto a link of `bitrate_bps` (0: unknown),
    /// or `None` for no cap.
    #[must_use]
    pub fn size_cap(&self, bitrate_bps: u32) -> Option<u32> {
        let by_air = (self.max_airtime_ms != 0 && bitrate_bps != 0).then(|| {
            let bytes = u64::from(self.max_airtime_ms) * u64::from(bitrate_bps) / 8_000;
            u32::try_from(bytes).unwrap_or(u32::MAX)
        });
        let by_size = (self.max_bytes != 0).then_some(self.max_bytes);
        match (by_size, by_air) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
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
        // 1200 bit/s for 60 s is 9,000 bytes; under the byte cap.
        assert_eq!(r.size_cap(1_200), Some(9_000));
        // Fast links stop at the byte cap; unknown rates use it alone.
        assert_eq!(r.size_cap(1_000_000), Some(10_000));
        assert_eq!(r.size_cap(0), Some(10_000));
        assert_eq!(RouteRule::ON.size_cap(1_200), None);
        let air = RouteRule {
            max_airtime_ms: 60_000,
            ..RouteRule::ON
        };
        assert_eq!(air.size_cap(0), None);
    }
}
