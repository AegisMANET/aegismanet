//! Encounter-weighted spraying, after Encounter-Based Routing (Nelson, Bakht and
//! Kravets, 2009).
//!
//! Each node keeps an encounter value: distinct peers met per window, smoothed over
//! windows. When a spray policy would hand over half of a bundle's tokens, this wrapper
//! splits them in proportion to the two nodes' encounter values instead, so a node that
//! meets few others (a parked node, a phone in a pocket at home) receives few copies.
//! It still receives bundles addressed to it and single-copy handoffs, so it keeps its
//! role as a collection point.
//!
//! Two additions to plain EBR:
//! - **Self-knowledge.** A node that knows it is not moving (from GNSS, say) can scale
//!   down the value it advertises ([`ForwardingPolicy::set_mobility_hint`]).
//! - **Plausibility cap.** Encounter values are self-reported, so a liar can inflate its
//!   own. A claim is capped at twice the highest value this node has measured for
//!   itself. This blunts simple lying; it does not stop a Sybil attacker.

use am_types::{NodeId, Timestamp};
use heapless::Vec;

use super::{Ctx, Forward, ForwardingPolicy};
use crate::bundle::BundleMeta;
use crate::law::Envelope;
use crate::UNLIMITED_COPIES;

/// Distinct peers remembered per window.
const WINDOW_PEERS: usize = 64;

/// Encounter-value parameters.
#[derive(Debug, Clone, Copy)]
pub struct EncounterParams {
    /// Window length.
    pub window_ms: u64,
    /// Weight of the newest window (EBR's alpha).
    pub alpha: f32,
}

impl Default for EncounterParams {
    fn default() -> Self {
        Self {
            window_ms: 30 * 60_000,
            alpha: 0.85,
        }
    }
}

/// Wraps a spray policy `S`, weighting the tokens it gives by encounter value. Keeps
/// claims from up to `P` peers.
#[derive(Debug, Clone)]
pub struct EncounterWeighted<S, const P: usize> {
    /// The wrapped spray policy.
    pub inner: S,
    params: EncounterParams,
    ev: f32,
    max_ev: f32,
    window_start: Timestamp,
    seen: Vec<NodeId, WINDOW_PEERS>,
    mobility: f32,
    overclaim: bool,
    claims: Vec<(NodeId, f32), P>,
    name: &'static str,
}

impl<S: ForwardingPolicy, const P: usize> EncounterWeighted<S, P> {
    /// Wrap `inner`; `name` labels results.
    pub fn new(inner: S, params: EncounterParams, name: &'static str) -> Self {
        Self {
            inner,
            params,
            ev: 0.0,
            max_ev: 0.0,
            window_start: Timestamp(0),
            seen: Vec::new(),
            mobility: 1.0,
            overclaim: false,
            claims: Vec::new(),
            name,
        }
    }

    /// This node's current encounter value.
    #[must_use]
    pub fn encounter_value(&self) -> f32 {
        self.ev
    }

    fn roll(&mut self, now: Timestamp) {
        let w = self.params.window_ms.max(1);
        let a = self.params.alpha;
        let mut n = 0u32;
        while now.0 >= self.window_start.0 + w {
            let count = self.seen.len() as f32;
            self.ev = a * count + (1.0 - a) * self.ev;
            self.max_ev = self.max_ev.max(self.ev);
            self.seen.clear();
            self.window_start = Timestamp(self.window_start.0 + w);
            n += 1;
            if n >= 32 {
                // Long silence: the value has decayed to nothing anyway.
                self.ev = 0.0;
                self.window_start = Timestamp(now.0 - now.0 % w);
                break;
            }
        }
    }

    fn advertised(&self) -> f32 {
        if self.overclaim {
            f32::MAX / 4.0
        } else {
            self.ev * self.mobility
        }
    }
}

impl<S: ForwardingPolicy, const P: usize> ForwardingPolicy for EncounterWeighted<S, P> {
    type Gossip = (f32, Option<S::Gossip>);

    fn name(&self) -> &'static str {
        self.name
    }

    fn initial_copies(&self, meta: &BundleMeta) -> u16 {
        self.inner.initial_copies(meta)
    }

    fn gossip(&mut self, now: Timestamp) -> Option<Self::Gossip> {
        self.roll(now);
        Some((self.advertised(), self.inner.gossip(now)))
    }

    fn gossip_wire_len(&self, g: &Self::Gossip) -> usize {
        // Encounter value as a 2-byte fixed-point number.
        2 + g.1.as_ref().map_or(0, |i| self.inner.gossip_wire_len(i))
    }

    fn on_contact_up(
        &mut self,
        peer: NodeId,
        env: &Envelope,
        before: Option<&Envelope>,
        now: Timestamp,
    ) {
        self.roll(now);
        if before.is_none() && !self.seen.contains(&peer) {
            let _ = self.seen.push(peer);
        }
        self.inner.on_contact_up(peer, env, before, now);
    }

    fn on_gossip(&mut self, peer: NodeId, g: &Self::Gossip, now: Timestamp) {
        self.roll(now);
        let cap = (2.0 * self.max_ev).max(1.0);
        let claim = g.0.clamp(0.0, cap);
        if let Some(slot) = self.claims.iter_mut().find(|(n, _)| *n == peer) {
            slot.1 = claim;
        } else if self.claims.push((peer, claim)).is_err() {
            self.claims.swap_remove(0);
            let _ = self.claims.push((peer, claim));
        }
        if let Some(inner) = &g.1 {
            self.inner.on_gossip(peer, inner, now);
        }
    }

    fn on_contact_down(&mut self, peer: NodeId, now: Timestamp) {
        if let Some(pos) = self.claims.iter().position(|(n, _)| *n == peer) {
            self.claims.swap_remove(pos);
        }
        self.inner.on_contact_down(peer, now);
    }

    fn overclaim(&mut self) {
        self.overclaim = true;
        self.inner.overclaim();
    }

    /// Scale the advertised value: below 1 when the node knows it is parked.
    fn set_mobility_hint(&mut self, factor: f32) {
        self.mobility = factor.clamp(0.0, 1.0);
        self.inner.set_mobility_hint(factor);
    }

    fn decide(&self, meta: &BundleMeta, ctx: &Ctx<'_>) -> Forward {
        let d = self.inner.decide(meta, ctx);
        let n = meta.copies;
        match d {
            Forward::Replicate { .. } if n > 1 && n != UNLIMITED_COPIES => {
                let mine = self.ev * self.mobility;
                let Some(&(_, theirs)) = self.claims.iter().find(|(p, _)| *p == ctx.peer) else {
                    return d;
                };
                let total = mine + theirs;
                let give = if total <= 0.0 {
                    n / 2
                } else {
                    ((f32::from(n) * theirs / total) as u16).min(n - 1)
                };
                if give == 0 {
                    Forward::No
                } else {
                    Forward::Replicate { give }
                }
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::{Auth, BundleId, Destination};
    use crate::law::{envelope, LinkProfile, RegProfile};
    use crate::policy::SprayAndWait;
    use am_types::{CarrierClass, MessageClass, Priority, Protection};

    fn meta(copies: u16) -> BundleMeta {
        BundleMeta {
            id: BundleId {
                src: NodeId::from_index(1),
                seq: 0,
            },
            dst: Destination::Node(NodeId::from_index(99)),
            class: MessageClass::Chat,
            tier: Priority::Civilian,
            protection: Protection::SignedOnly,
            created: Timestamp(0),
            lifetime_ms: 10_000_000,
            size: 100,
            copies,
            hops: 0,
            hop_limit: 0,
            region: None,
            backboned: false,
            label: Default::default(),
            auth: Auth::Signed,
        }
    }

    #[test]
    fn copies_follow_encounter_values_and_claims_are_capped() {
        let link = LinkProfile {
            carrier: CarrierClass::LicenceFree,
            bitrate_bps: 5000,
            duty_cycle_permille: 1000,
            air: crate::profile::AirCost::NONE,
        };
        let reg = RegProfile::default();
        let env = envelope(&link, &reg, &reg);
        let mut me: EncounterWeighted<SprayAndWait, 8> = EncounterWeighted::new(
            SprayAndWait { copies: 8 },
            EncounterParams {
                window_ms: 1000,
                alpha: 1.0,
            },
            "t",
        );
        // Meet four peers in the first window: my value becomes 4.
        for i in 10..14 {
            me.on_contact_up(NodeId::from_index(i), &env, None, Timestamp(10));
        }
        me.roll(Timestamp(1000));
        assert_eq!(me.encounter_value(), 4.0);
        let ctx = |p: u32| Ctx {
            me: NodeId::from_index(1),
            peer: NodeId::from_index(p),
            env: &env,
            now: Timestamp(1000),
        };
        // A parked peer (value 0) gets nothing; an equal one gets half.
        me.on_gossip(NodeId::from_index(20), &(0.0, None), Timestamp(1000));
        me.on_gossip(NodeId::from_index(21), &(4.0, None), Timestamp(1000));
        assert_eq!(me.decide(&meta(8), &ctx(20)), Forward::No);
        assert_eq!(
            me.decide(&meta(8), &ctx(21)),
            Forward::Replicate { give: 4 }
        );
        // A liar claiming a huge value is capped at 2 x 4 = 8: gets 8 * 8/12 = 5.
        me.on_gossip(NodeId::from_index(22), &(1e9, None), Timestamp(1000));
        assert_eq!(
            me.decide(&meta(8), &ctx(22)),
            Forward::Replicate { give: 5 }
        );
        // Unknown peers fall back to the wrapped policy.
        assert_eq!(
            me.decide(&meta(8), &ctx(23)),
            Forward::Replicate { give: 4 }
        );
    }
}
