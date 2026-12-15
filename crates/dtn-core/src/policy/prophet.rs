//! PRoPHET (Lindgren, Doria and Schelén, 2003) with the GRTR forwarding strategy.
//!
//! Delivery predictabilities are kept in a fixed-size table of `T` entries; when the
//! table is full the weakest entry is replaced. Peer tables arriving in hellos are kept
//! for at most `P` concurrent peers. Parameters default to the values used by the ONE
//! simulator's `ProphetRouter`, so results can be compared with published work.

use am_types::{NodeId, Timestamp};
use heapless::Vec;

use super::{Ctx, Forward, ForwardingPolicy};
use crate::bundle::BundleMeta;
use crate::law::Envelope;
use crate::UNLIMITED_COPIES;

/// PRoPHET parameters.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProphetParams {
    /// Encounter increment, `P_init`.
    pub p_init: f32,
    /// Transitivity scaling, `beta`.
    pub beta: f32,
    /// Ageing factor per time unit, `gamma`.
    pub gamma: f32,
    /// Length of one ageing time unit in milliseconds.
    pub time_unit_ms: u64,
}

impl Default for ProphetParams {
    fn default() -> Self {
        Self {
            p_init: 0.75,
            beta: 0.25,
            gamma: 0.98,
            time_unit_ms: 30_000,
        }
    }
}

/// A fixed-size delivery-predictability table.
#[derive(Debug, Clone, Default)]
pub struct PredTable<const T: usize> {
    pub(crate) entries: Vec<(NodeId, f32), T>,
}

impl<const T: usize> PredTable<T> {
    /// Predictability for `node` (0 if unknown).
    #[must_use]
    pub fn get(&self, node: NodeId) -> f32 {
        self.entries
            .iter()
            .find(|(n, _)| *n == node)
            .map_or(0.0, |(_, p)| *p)
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterate entries.
    pub fn iter(&self) -> impl Iterator<Item = &(NodeId, f32)> {
        self.entries.iter()
    }

    pub(crate) fn set(&mut self, node: NodeId, p: f32) {
        if let Some(e) = self.entries.iter_mut().find(|(n, _)| *n == node) {
            e.1 = p;
            return;
        }
        if self.entries.push((node, p)).is_ok() {
            return;
        }
        if let Some(weakest) = self.entries.iter_mut().min_by(|a, b| a.1.total_cmp(&b.1)) {
            if weakest.1 < p {
                *weakest = (node, p);
            }
        }
    }

    pub(crate) fn scale(&mut self, factor: f32) {
        for e in &mut self.entries {
            e.1 *= factor;
        }
    }
}

/// `base^exp` for integer `exp`, without `std` float functions.
pub(crate) fn powi(mut base: f32, mut exp: u64) -> f32 {
    let mut acc = 1.0f32;
    while exp > 0 {
        if exp & 1 == 1 {
            acc *= base;
        }
        base *= base;
        exp >>= 1;
        if acc == 0.0 {
            break;
        }
    }
    acc
}

/// PRoPHET routing with a `T`-entry table and up to `P` cached peer tables.
#[derive(Debug, Clone)]
pub struct Prophet<const T: usize, const P: usize> {
    me: NodeId,
    params: ProphetParams,
    table: PredTable<T>,
    last_aged: Timestamp,
    overclaim: bool,
    peers: Vec<(NodeId, PredTable<T>), P>,
}

impl<const T: usize, const P: usize> Prophet<T, P> {
    /// New router for node `me`.
    #[must_use]
    pub fn new(me: NodeId, params: ProphetParams) -> Self {
        Self {
            me,
            params,
            table: PredTable::default(),
            last_aged: Timestamp(0),
            overclaim: false,
            peers: Vec::new(),
        }
    }

    /// This node's predictability table.
    #[must_use]
    pub fn table(&self) -> &PredTable<T> {
        &self.table
    }

    fn age(&mut self, now: Timestamp) {
        let unit = self.params.time_unit_ms.max(1);
        let k = now.0.saturating_sub(self.last_aged.0) / unit;
        if k > 0 {
            self.table.scale(powi(self.params.gamma, k));
            self.last_aged = Timestamp(self.last_aged.0 + k * unit);
        }
    }

    fn peer_table(&self, peer: NodeId) -> Option<&PredTable<T>> {
        self.peers.iter().find(|(n, _)| *n == peer).map(|(_, t)| t)
    }
}

impl<const T: usize, const P: usize> ForwardingPolicy for Prophet<T, P> {
    type Gossip = PredTable<T>;

    fn name(&self) -> &'static str {
        "prophet"
    }

    fn gossip(&mut self, now: Timestamp) -> Option<Self::Gossip> {
        self.age(now);
        let mut g = self.table.clone();
        if self.overclaim {
            for e in &mut g.entries {
                e.1 = 1.0;
            }
        }
        Some(g)
    }

    fn overclaim(&mut self) {
        self.overclaim = true;
    }

    fn gossip_wire_len(&self, g: &Self::Gossip) -> usize {
        // 4-byte short node id + 1-byte quantised predictability per entry, 2-byte count.
        2 + g.len() * 5
    }

    fn on_contact_up(
        &mut self,
        peer: NodeId,
        _env: &Envelope,
        before: Option<&Envelope>,
        now: Timestamp,
    ) {
        if before.is_some() {
            return; // Same encounter over another link.
        }
        self.age(now);
        let old = self.table.get(peer);
        self.table.set(peer, old + (1.0 - old) * self.params.p_init);
    }

    fn on_gossip(&mut self, peer: NodeId, g: &Self::Gossip, now: Timestamp) {
        self.age(now);
        let p_ab = self.table.get(peer);
        for &(c, p_bc) in g.iter() {
            if c == self.me || c == peer {
                continue;
            }
            let old = self.table.get(c);
            let new = old + (1.0 - old) * p_ab * p_bc * self.params.beta;
            if new > old {
                self.table.set(c, new);
            }
        }
        if let Some(slot) = self.peers.iter_mut().find(|(n, _)| *n == peer) {
            slot.1 = g.clone();
        } else {
            // When more than P peers are in contact, the extra ones get no forwarding
            // by predictability (direct delivery still works).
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
        let Some(theirs) = self.peer_table(ctx.peer) else {
            return Forward::No;
        };
        if theirs.get(dst) > self.table.get(dst) {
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

    #[test]
    fn powi_matches_repeated_multiplication() {
        let mut x = 1.0f32;
        for _ in 0..13 {
            x *= 0.98;
        }
        assert!((powi(0.98, 13) - x).abs() < 1e-6);
        assert_eq!(powi(0.5, 0), 1.0);
    }

    #[test]
    fn table_replaces_weakest_when_full() {
        let mut t: PredTable<2> = PredTable::default();
        t.set(NodeId::from_index(1), 0.1);
        t.set(NodeId::from_index(2), 0.5);
        t.set(NodeId::from_index(3), 0.3);
        assert_eq!(t.get(NodeId::from_index(1)), 0.0);
        assert_eq!(t.get(NodeId::from_index(3)), 0.3);
    }
}
