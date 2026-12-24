//! Abuse resistance for the priority tiers (see the "SOS protection" section of
//! `docs/design/message-classes-and-addressing.md`).
//!
//! - SOS-tier bundles must be validly signed and small, or they are lowered to Civilian.
//! - Responder-only classes (`responder-ops`, `sos-ack`, `bulletin`) need a responder
//!   credential, or they are lowered to Civilian.
//! - Each sender key may introduce at most `sos_per_hour` new SOS bundles per hour as
//!   seen by this node; excess ones are lowered to Civilian, never dropped, because a
//!   real person in distress may press the button repeatedly.
//! - Each sender key may hold at most a share of this node's store per tier; beyond
//!   it, that sender's own oldest bundle of the tier makes room.
//!
//! Lowering rather than dropping keeps false positives survivable.

use am_types::{MessageClass, NodeId, Priority, Timestamp};
use heapless::Vec;

use crate::bundle::{Auth, BundleMeta};

const HOUR_MS: u64 = 3_600_000;

/// Policing settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Policing {
    /// Master switch (off only to measure what the defences are worth).
    pub enabled: bool,
    /// New SOS bundles accepted per sender key per hour before lowering.
    pub sos_per_hour: u8,
    /// Share of the store one sender may fill per tier, in permille.
    pub sender_quota_permille: u16,
    /// The same for credentialed (responder) senders.
    pub credentialed_quota_permille: u16,
    /// Evict by fair share per radio neighbour, so self-made keys behind one radio
    /// share one neighbour's share of the store.
    pub per_neighbour: bool,
}

impl Default for Policing {
    fn default() -> Self {
        Self {
            enabled: true,
            sos_per_hour: 3,
            sender_quota_permille: 50,
            credentialed_quota_permille: 200,
            per_neighbour: true,
        }
    }
}

/// What policing did, for metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PoliceStats {
    /// Lowered for a missing or invalid signature, or for size.
    pub demoted_unsigned: u32,
    /// Lowered for a missing responder credential.
    pub demoted_uncredentialed: u32,
    /// Lowered by the per-sender SOS rate cap.
    pub demoted_rate: u32,
    /// Bundles evicted to enforce per-sender quotas.
    pub quota_evictions: u32,
}

/// Per-node policing state, tracking up to `S` sender keys.
#[derive(Debug, Clone)]
pub struct Police<const S: usize> {
    /// Settings.
    pub cfg: Policing,
    /// Counters.
    pub stats: PoliceStats,
    windows: Vec<(NodeId, u64, u8), S>,
    /// The same windows, keyed by the radio neighbour an uncredentialed SOS came from
    /// directly (first hop), so self-made keys behind one radio share one cap.
    neighbours: Vec<(NodeId, u64, u8), S>,
}

impl<const S: usize> Default for Police<S> {
    fn default() -> Self {
        Self {
            cfg: Policing::default(),
            stats: PoliceStats::default(),
            windows: Vec::new(),
            neighbours: Vec::new(),
        }
    }
}

fn needs_credential(class: MessageClass) -> bool {
    matches!(
        class,
        MessageClass::ResponderOps | MessageClass::SosAck | MessageClass::Bulletin
    )
}

impl<const S: usize> Police<S> {
    /// Apply tier rules to a bundle new to this node, received from radio neighbour
    /// `from` (`None` if originated here), lowering its tier if needed.
    pub fn check(&mut self, meta: &mut BundleMeta, from: Option<NodeId>, now: Timestamp) {
        meta.tier = meta.class.clamp_tier(meta.tier);
        if !self.cfg.enabled {
            return;
        }
        if needs_credential(meta.class)
            && meta.auth != Auth::Credentialed
            && meta.tier < Priority::Civilian
        {
            meta.tier = Priority::Civilian;
            self.stats.demoted_uncredentialed += 1;
            return;
        }
        if meta.tier != Priority::Sos {
            return;
        }
        if meta.auth == Auth::Unsigned || meta.size > meta.class.rules().max_size.min(256) {
            meta.tier = Priority::Civilian;
            self.stats.demoted_unsigned += 1;
            return;
        }
        let first_hop = from.filter(|_| {
            self.cfg.per_neighbour && meta.hops <= 1 && meta.auth != Auth::Credentialed
        });
        if !self.within_rate(false, meta.id.src, now)
            || first_hop.is_some_and(|n| !self.within_rate(true, n, now))
        {
            meta.tier = Priority::Civilian;
            self.stats.demoted_rate += 1;
        }
    }

    /// Count one SOS from `src` (a sender key, or a neighbour if `by_neighbour`) in its
    /// hourly window; false once over the cap.
    fn within_rate(&mut self, by_neighbour: bool, src: NodeId, now: Timestamp) -> bool {
        let cap = self.cfg.sos_per_hour;
        let windows = if by_neighbour {
            &mut self.neighbours
        } else {
            &mut self.windows
        };
        if let Some(w) = windows.iter_mut().find(|w| w.0 == src) {
            if now.0.saturating_sub(w.1) >= HOUR_MS {
                *w = (src, now.0, 0);
            }
            w.2 = w.2.saturating_add(1);
            return w.2 <= cap;
        }
        let entry = (src, now.0, 1);
        if windows.push(entry).is_err() {
            // Replace the stalest window.
            if let Some(oldest) = windows.iter_mut().min_by_key(|w| w.1) {
                *oldest = entry;
            }
        }
        cap >= 1
    }

    /// Most bundles one sender may hold here at one tier, for a store of `limit`.
    #[must_use]
    pub fn quota(&self, auth: Auth, limit: usize) -> usize {
        let permille = if auth == Auth::Credentialed {
            self.cfg.credentialed_quota_permille
        } else {
            self.cfg.sender_quota_permille
        };
        (limit * usize::from(permille) / 1000).max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{BundleId, Destination};
    use am_types::Protection;

    fn sos(src: u32, seq: u32, auth: Auth) -> BundleMeta {
        BundleMeta {
            id: BundleId {
                src: NodeId::from_index(src),
                seq,
            },
            dst: Destination::Node(NodeId::from_index(99)),
            class: MessageClass::Sos,
            tier: Priority::Sos,
            protection: Protection::SignedOnly,
            created: Timestamp(0),
            lifetime_ms: 1000,
            size: 100,
            copies: 1,
            hops: 0,
            hop_limit: 0,
            region: None,
            backboned: false,
            label: Default::default(),
            auth,
        }
    }

    #[test]
    fn unsigned_sos_is_lowered() {
        let mut p: Police<4> = Police::default();
        let mut m = sos(1, 0, Auth::Unsigned);
        p.check(&mut m, None, Timestamp(0));
        assert_eq!(m.tier, Priority::Civilian);
    }

    #[test]
    fn rate_cap_lowers_fourth_sos_then_resets() {
        let mut p: Police<4> = Police::default();
        for seq in 0..3 {
            let mut m = sos(1, seq, Auth::Signed);
            p.check(&mut m, None, Timestamp(0));
            assert_eq!(m.tier, Priority::Sos);
        }
        let mut m = sos(1, 3, Auth::Signed);
        p.check(&mut m, None, Timestamp(10));
        assert_eq!(m.tier, Priority::Civilian);
        let mut m = sos(1, 4, Auth::Signed);
        p.check(&mut m, None, Timestamp(HOUR_MS + 1));
        assert_eq!(m.tier, Priority::Sos);
    }

    #[test]
    fn bulletin_needs_credential() {
        let mut p: Police<4> = Police::default();
        let mut m = sos(1, 0, Auth::Signed);
        m.class = MessageClass::Bulletin;
        m.tier = Priority::Responder;
        p.check(&mut m, None, Timestamp(0));
        assert_eq!(m.tier, Priority::Civilian);
        let mut m = sos(1, 1, Auth::Credentialed);
        m.class = MessageClass::Bulletin;
        m.tier = Priority::Responder;
        p.check(&mut m, None, Timestamp(0));
        assert_eq!(m.tier, Priority::Responder);
    }

    #[test]
    fn disabled_only_clamps() {
        let mut p: Police<4> = Police::default();
        p.cfg.enabled = false;
        let mut m = sos(1, 0, Auth::Unsigned);
        p.check(&mut m, None, Timestamp(0));
        assert_eq!(m.tier, Priority::Sos);
    }

    #[test]
    fn sybil_keys_behind_one_radio_share_one_sos_cap() {
        let mut p: Police<64> = Police::default();
        let radio = Some(NodeId::from_index(50));
        let mut kept = 0;
        for k in 0..10 {
            let mut m = sos(100 + k, 0, Auth::Signed);
            m.hops = 1;
            p.check(&mut m, radio, Timestamp(0));
            kept += usize::from(m.tier == Priority::Sos);
        }
        assert_eq!(
            kept, 3,
            "ten fresh keys, one radio: the per-hour cap applies once"
        );
        // Relayed SOS (more than one hop) is not charged to the relay.
        let mut m = sos(200, 0, Auth::Signed);
        m.hops = 2;
        p.check(&mut m, radio, Timestamp(0));
        assert_eq!(m.tier, Priority::Sos);
    }
}
