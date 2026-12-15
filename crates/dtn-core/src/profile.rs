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
}

impl RouteRule {
    /// Enabled with neutral preference.
    pub const ON: Self = Self {
        enabled: true,
        preference: 0,
    };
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
