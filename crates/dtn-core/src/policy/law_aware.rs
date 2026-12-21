//! Law-aware PRoPHET: delivery predictability learned separately for each bundle
//! protection state, over only the contacts that state may legally use.
//!
//! Plain PRoPHET learns one predictability per destination from every contact. Under
//! the admission filter that misleads it: a node that meets the destination often over
//! amateur links looks like a good carrier for an end-to-end encrypted bundle, which
//! may never use those links, so the bundle is handed into a dead end. Here each state
//! (signed-only, bridge-encrypted, end-to-end) has its own table, updated only by
//! encounters over links that carry that state (see [`crate::law::carries`]), and the
//! GRTR rule compares predictabilities in the bundle's own state. Routing thus runs on
//! (node, bundle state) pairs, as the legal-envelope model requires.

use am_types::{NodeId, Protection, Timestamp};
use heapless::Vec;

use super::prophet::{powi, PredTable, ProphetParams};
use super::{Ctx, Forward, ForwardingPolicy};
use crate::bundle::BundleMeta;
use crate::law::{carries, Envelope};
use crate::UNLIMITED_COPIES;

const STATES: [Protection; 3] = [
    Protection::SignedOnly,
    Protection::BridgeEncrypted,
    Protection::EndToEnd,
];

fn state_index(p: Protection) -> usize {
    match p {
        Protection::SignedOnly => 0,
        Protection::BridgeEncrypted => 1,
        Protection::EndToEnd => 2,
    }
}

/// One predictability table per protection state.
pub type StateTables<const T: usize> = [PredTable<T>; 3];

/// Law-aware PRoPHET with `T`-entry tables and up to `P` cached peer tables.
#[derive(Debug, Clone)]
pub struct LawAwareProphet<const T: usize, const P: usize> {
    me: NodeId,
    params: ProphetParams,
    tables: StateTables<T>,
    last_aged: Timestamp,
    overclaim: bool,
    peers: Vec<(NodeId, StateTables<T>), P>,
}

impl<const T: usize, const P: usize> LawAwareProphet<T, P> {
    /// New router for node `me`.
    #[must_use]
    pub fn new(me: NodeId, params: ProphetParams) -> Self {
        Self {
            me,
            params,
            tables: Default::default(),
            last_aged: Timestamp(0),
            overclaim: false,
            peers: Vec::new(),
        }
    }

    /// This node's table for one protection state.
    #[must_use]
    pub fn table(&self, p: Protection) -> &PredTable<T> {
        &self.tables[state_index(p)]
    }

    fn age(&mut self, now: Timestamp) {
        let unit = self.params.time_unit_ms.max(1);
        let k = now.0.saturating_sub(self.last_aged.0) / unit;
        if k > 0 {
            let f = powi(self.params.gamma, k);
            for t in &mut self.tables {
                t.scale(f);
            }
            self.last_aged = Timestamp(self.last_aged.0 + k * unit);
        }
    }
}

impl<const T: usize, const P: usize> ForwardingPolicy for LawAwareProphet<T, P> {
    type Gossip = StateTables<T>;

    fn name(&self) -> &'static str {
        "law-aware-prophet"
    }

    fn gossip(&mut self, now: Timestamp) -> Option<Self::Gossip> {
        self.age(now);
        let mut g = self.tables.clone();
        // Send one id list, led by the signed-only table. An encrypted state is carried
        // by a subset of the links that carry signed-only bundles, so its entries are
        // (apart from table eviction) a subset of the signed-only ones, with lower
        // predictability. Each is sent as a 4-bit fraction of the signed-only value,
        // so both encrypted states fit in one byte per entry. Receivers see only the
        // quantised values.
        let (signed, encrypted) = g.split_at_mut(1);
        for t in encrypted {
            t.entries.retain_mut(|(n, v)| {
                let Some(&(_, ps)) = signed[0].entries.iter().find(|(m, _)| m == n) else {
                    return false;
                };
                // No float rounding in core; values are non-negative.
                let level = ((*v / ps).min(1.0) * 15.0 + 0.5) as u8;
                *v = ps * f32::from(level) / 15.0;
                level > 0
            });
        }
        if self.overclaim {
            for t in &mut g {
                for e in &mut t.entries {
                    e.1 = 1.0;
                }
            }
        }
        Some(g)
    }

    fn overclaim(&mut self) {
        self.overclaim = true;
    }

    fn gossip_wire_len(&self, g: &Self::Gossip) -> usize {
        // 2-byte count; per signed-only entry a 4-byte short id, a 1-byte quantised
        // predictability, and one byte holding both encrypted states as 4-bit
        // fractions of it (see `gossip`).
        2 + g[0].len() * (4 + 1 + 1)
    }

    fn on_contact_up(
        &mut self,
        peer: NodeId,
        env: &Envelope,
        before: Option<&Envelope>,
        now: Timestamp,
    ) {
        self.age(now);
        for (k, state) in STATES.iter().enumerate() {
            // Count an encounter in a state once, when the first link carrying it opens.
            if carries(env, *state) && !before.is_some_and(|b| carries(b, *state)) {
                let t = &mut self.tables[k];
                let old = t.get(peer);
                t.set(peer, old + (1.0 - old) * self.params.p_init);
            }
        }
    }

    fn on_gossip(&mut self, peer: NodeId, g: &Self::Gossip, now: Timestamp) {
        self.age(now);
        for (k, theirs) in g.iter().enumerate() {
            let t = &mut self.tables[k];
            let p_ab = t.get(peer);
            if p_ab == 0.0 {
                continue;
            }
            for &(c, p_bc) in theirs.iter() {
                if c == self.me || c == peer {
                    continue;
                }
                let old = t.get(c);
                let new = old + (1.0 - old) * p_ab * p_bc * self.params.beta;
                if new > old {
                    t.set(c, new);
                }
            }
        }
        if let Some(slot) = self.peers.iter_mut().find(|(n, _)| *n == peer) {
            slot.1 = g.clone();
        } else {
            let _ = self.peers.push((peer, g.clone()));
        }
    }

    fn on_contact_down(&mut self, peer: NodeId, _now: Timestamp) {
        if let Some(pos) = self.peers.iter().position(|(n, _)| *n == peer) {
            self.peers.swap_remove(pos);
        }
    }

    fn decide(&self, meta: &BundleMeta, ctx: &Ctx<'_>) -> Forward {
        let Some(dst) = meta.dst.node() else {
            return Forward::No;
        };
        let Some((_, theirs)) = self.peers.iter().find(|(n, _)| *n == ctx.peer) else {
            return Forward::No;
        };
        let k = state_index(meta.protection);
        if theirs[k].get(dst) > self.tables[k].get(dst) {
            Forward::Replicate {
                give: UNLIMITED_COPIES,
            }
        } else {
            Forward::No
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::law::{envelope, LinkProfile, RegProfile};
    use am_types::CarrierClass;

    #[test]
    fn amateur_encounters_do_not_teach_encrypted_state() {
        let me = NodeId::from_index(1);
        let peer = NodeId::from_index(2);
        let mut r: LawAwareProphet<8, 4> = LawAwareProphet::new(me, ProphetParams::default());
        let licensed = RegProfile {
            amateur_licensed: true,
            ..RegProfile::default()
        };
        let ham = LinkProfile {
            carrier: CarrierClass::Amateur,
            bitrate_bps: 1200,
            duty_cycle_permille: 1000,
            air: crate::profile::AirCost::NONE,
        };
        let env = envelope(&ham, &licensed, &licensed);
        r.on_contact_up(peer, &env, None, Timestamp(0));
        assert!(r.table(Protection::SignedOnly).get(peer) > 0.7);
        assert_eq!(r.table(Protection::EndToEnd).get(peer), 0.0);
        assert_eq!(r.table(Protection::BridgeEncrypted).get(peer), 0.0);

        let bridge = RegProfile {
            bridge: true,
            ..licensed
        };
        let env = envelope(&ham, &licensed, &bridge);
        r.on_contact_up(peer, &env, None, Timestamp(0));
        assert!(r.table(Protection::BridgeEncrypted).get(peer) > 0.7);
        assert_eq!(r.table(Protection::EndToEnd).get(peer), 0.0);
    }
}
