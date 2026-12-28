//! Fixed-capacity bundle metadata store with priority-aware eviction.
//!
//! Eviction order follows `docs/design/message-classes-and-addressing.md`: expired first,
//! then bundles known to be delivered, then lowest tier, then oldest. An SOS bundle is
//! evicted only when it has expired or when nothing but SOS remains.
//!
//! Fair share by radio neighbour: within the tier being evicted, the victim comes from
//! the neighbour that delivered the most bundles of that tier still held, so a node
//! flooding with many self-made keys displaces only its own share, however many keys
//! it uses.

use am_types::{NodeId, Priority, Timestamp};
use heapless::Vec;

use crate::bundle::{BundleId, BundleMeta};
use crate::list::List;

/// Result of offering a bundle to the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Insert {
    /// Stored in free space.
    Stored,
    /// Stored after evicting the returned bundle.
    StoredEvicting(BundleMeta),
    /// Already held.
    Duplicate,
    /// Store full and every held bundle outranks the newcomer.
    Rejected,
}

/// Eviction key: larger means "evict sooner".
fn evict_key(m: &BundleMeta, now: Timestamp) -> (bool, u8, core::cmp::Reverse<Timestamp>) {
    (
        m.is_expired(now),
        m.tier as u8,
        core::cmp::Reverse(m.created),
    )
}

/// Fixed-capacity store of `N` bundles.
#[derive(Debug, Clone)]
pub struct Store<const N: usize> {
    items: List<BundleMeta, N>,
    digests: List<u64, N>,
    /// The radio neighbour each bundle came from (`None` = originated here).
    via: List<Option<NodeId>, N>,
    limit: usize,
    fair: bool,
}

impl<const N: usize> Default for Store<N> {
    fn default() -> Self {
        Self {
            items: List::new(),
            digests: List::new(),
            via: List::new(),
            limit: N,
            fair: true,
        }
    }
}

impl<const N: usize> Store<N> {
    /// Limit the store to `limit` bundles (at most `N`), for example to fit a storage
    /// budget or to sweep buffer size in simulation. Excess bundles are evicted.
    pub fn set_limit(&mut self, limit: usize, now: Timestamp) {
        self.limit = limit.min(N);
        while self.items.len() > self.limit {
            if let Some(pos) = self.victim(now) {
                self.take(pos);
            }
        }
    }

    /// Evict by fair share per radio neighbour (default) or by the plain order alone
    /// (to measure what fairness is worth).
    pub fn set_fair(&mut self, fair: bool) {
        self.fair = fair;
    }

    fn take(&mut self, pos: usize) -> BundleMeta {
        self.digests.swap_remove(pos);
        self.via.swap_remove(pos);
        self.items.swap_remove(pos)
    }

    /// Bundles of `tier` held that came from `via`.
    fn share(&self, tier: Priority, via: Option<NodeId>) -> usize {
        self.items
            .iter()
            .zip(self.via.iter())
            .filter(|(m, v)| m.tier == tier && **v == via)
            .count()
    }

    /// The bundle to evict for `newcomer` (from `via`), or `None` to refuse it.
    fn fair_victim(
        &self,
        newcomer: &BundleMeta,
        via: Option<NodeId>,
        now: Timestamp,
    ) -> Option<usize> {
        let plain = self.victim(now)?;
        let worst = self.items[plain];
        if worst.is_expired(now) {
            return Some(plain);
        }
        if (newcomer.tier as u8) > (worst.tier as u8) {
            return None;
        }
        let tier = worst.tier;
        // The heaviest neighbour in this tier, counting the newcomer.
        let mut heaviest = (0usize, None);
        // Each neighbour is counted once, unless there are very many.
        let mut counted: Vec<Option<NodeId>, 64> = Vec::new();
        for v in self.via.iter() {
            if counted.contains(v) {
                continue;
            }
            let _ = counted.push(*v);
            let n = self.share(tier, *v) + usize::from(newcomer.tier == tier && *v == via);
            if n > heaviest.0 {
                heaviest = (n, *v);
            }
        }
        if newcomer.tier == tier && self.share(tier, via) + 1 > heaviest.0 {
            heaviest = (self.share(tier, via) + 1, via);
        }
        let pos = self
            .items
            .iter()
            .zip(self.via.iter())
            .enumerate()
            .filter(|(_, (m, v))| m.tier == tier && **v == heaviest.1)
            .min_by_key(|(_, (m, _))| m.created)
            .map(|(i, _)| i)?;
        if newcomer.tier == tier && heaviest.1 == via && newcomer.created < self.items[pos].created
        {
            return None;
        }
        Some(pos)
    }

    /// Capacity in bundles.
    #[must_use]
    pub fn limit(&self) -> usize {
        self.limit
    }

    fn victim(&self, now: Timestamp) -> Option<usize> {
        self.items
            .iter()
            .enumerate()
            .max_by_key(|(_, m)| evict_key(m, now))
            .map(|(i, _)| i)
    }

    /// Number of bundles held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the store is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Iterate over held bundles.
    pub fn iter(&self) -> impl Iterator<Item = &BundleMeta> {
        self.items.iter()
    }

    /// Iterate mutably over held bundles. Their identity must stay as it is.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut BundleMeta> {
        self.items.iter_mut()
    }

    /// Iterate over held bundles with their summary digests.
    pub fn iter_with_digest(&self) -> impl Iterator<Item = (&BundleMeta, u64)> {
        self.items.iter().zip(self.digests.iter().copied())
    }

    /// The radio neighbour each held bundle came from (`None` = originated here), in
    /// the same order as [`Store::iter`].
    pub fn vias(&self) -> impl Iterator<Item = Option<NodeId>> + '_ {
        self.via.iter().copied()
    }

    /// Look up a bundle.
    #[must_use]
    pub fn get(&self, id: &BundleId) -> Option<&BundleMeta> {
        self.items.iter().find(|m| m.id == *id)
    }

    /// Look up a bundle mutably.
    pub fn get_mut(&mut self, id: &BundleId) -> Option<&mut BundleMeta> {
        self.items.iter_mut().find(|m| m.id == *id)
    }

    /// Whether a bundle is held.
    #[must_use]
    pub fn contains(&self, id: &BundleId) -> bool {
        self.get(id).is_some()
    }

    /// Remove a bundle.
    pub fn remove(&mut self, id: &BundleId) -> Option<BundleMeta> {
        let pos = self.items.iter().position(|m| m.id == *id)?;
        Some(self.take(pos))
    }

    /// Offer a bundle originated here, evicting the least valuable one if full.
    pub fn insert(&mut self, meta: BundleMeta, now: Timestamp) -> Insert {
        self.insert_via(meta, None, now)
    }

    /// Offer a bundle that arrived from radio neighbour `via` (`None` = originated
    /// here), evicting the least valuable one if full.
    pub fn insert_via(&mut self, meta: BundleMeta, via: Option<NodeId>, now: Timestamp) -> Insert {
        if self.contains(&meta.id) {
            return Insert::Duplicate;
        }
        if self.items.len() < self.limit && self.items.push(meta).is_ok() {
            // Same capacity as `items`, so these cannot fail.
            let _ = self.digests.push(meta.id.digest());
            let _ = self.via.push(via);
            return Insert::Stored;
        }
        let pos = if self.fair {
            self.fair_victim(&meta, via, now)
        } else {
            self.victim(now)
                .filter(|&p| evict_key(&meta, now) < evict_key(&self.items[p], now))
        };
        let Some(pos) = pos else {
            return Insert::Rejected;
        };
        let victim = self.items[pos];
        self.items[pos] = meta;
        self.digests[pos] = meta.id.digest();
        self.via[pos] = via;
        Insert::StoredEvicting(victim)
    }

    /// Drop expired bundles, calling `f` on each.
    pub fn purge_expired(&mut self, now: Timestamp, mut f: impl FnMut(&BundleMeta)) {
        let mut i = 0;
        while i < self.items.len() {
            if self.items[i].is_expired(now) {
                f(&self.items[i]);
                self.take(i);
            } else {
                i += 1;
            }
        }
    }

    /// With more than `n` bundles held, the tier and expiry that at most `n` of them come
    /// up to, taken in the order of tier, then earliest expiry; `None` if all do.
    #[must_use]
    pub fn last_offered(&self, n: usize) -> Option<(u8, Timestamp)> {
        if self.items.len() <= n {
            return None;
        }
        let up_to = |k: (u8, Timestamp)| {
            self.items
                .iter()
                .filter(|m| (m.tier as u8, m.expires()) <= k)
                .count()
        };
        // The last tier that does not fit whole; those before it do.
        let tier = (0..=u8::MAX).find(|t| up_to((*t, Timestamp(u64::MAX))) > n)?;
        let (mut fits, mut over) = (0, u64::MAX);
        while over - fits > 1 {
            let mid = fits + (over - fits) / 2;
            if up_to((tier, Timestamp(mid))) > n {
                over = mid;
            } else {
                fits = mid;
            }
        }
        Some((tier, Timestamp(fits)))
    }

    /// Number of held bundles at the given tier.
    #[must_use]
    pub fn count_tier(&self, tier: Priority) -> usize {
        self.items.iter().filter(|m| m.tier == tier).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_offered_cuts_by_tier_then_expiry() {
        let mut s: Store<16> = Store::default();
        for i in 0..6 {
            let tier = if i < 2 {
                Priority::Sos
            } else {
                Priority::Civilian
            };
            let mut m = b(i, tier, u64::from(i) * 1000);
            m.lifetime_ms = 60_000;
            s.insert(m, Timestamp(0));
        }
        let listed = |s: &Store<16>, n| {
            let last = s.last_offered(n);
            s.iter()
                .filter(|m| last.is_none_or(|l| (m.tier as u8, m.expires()) <= l))
                .count()
        };
        assert_eq!(s.last_offered(6), None);
        for n in 0..=6 {
            assert_eq!(listed(&s, n), n);
        }
        let last = s.last_offered(3).unwrap();
        assert_eq!(last.0, Priority::Civilian as u8);
        assert!(last.1 >= Timestamp(62_000) && last.1 < Timestamp(63_000));
    }
    use crate::bundle::Destination;
    use am_types::{MessageClass, NodeId, Protection};

    fn b(seq: u32, tier: Priority, created: u64) -> BundleMeta {
        BundleMeta {
            id: BundleId {
                src: NodeId::from_index(1),
                seq,
            },
            dst: Destination::Node(NodeId::from_index(2)),
            class: MessageClass::Chat,
            tier,
            protection: Protection::SignedOnly,
            created: Timestamp(created),
            lifetime_ms: 10_000,
            size: 10,
            copies: 1,
            hops: 0,
            hop_limit: 0,
            region: None,
            backboned: false,
            label: Default::default(),
            auth: crate::bundle::Auth::Signed,
        }
    }

    #[test]
    fn evicts_lowest_tier_then_oldest() {
        let mut s: Store<3> = Store::default();
        let now = Timestamp(100);
        assert_eq!(s.insert(b(0, Priority::Civilian, 5), now), Insert::Stored);
        assert_eq!(s.insert(b(1, Priority::Civilian, 1), now), Insert::Stored);
        assert_eq!(s.insert(b(2, Priority::Responder, 0), now), Insert::Stored);
        let r = s.insert(b(3, Priority::Sos, 50), now);
        assert!(matches!(r, Insert::StoredEvicting(v) if v.id.seq == 1));
    }

    #[test]
    fn sos_survives_civilian_flood() {
        let mut s: Store<2> = Store::default();
        let now = Timestamp(0);
        s.insert(b(0, Priority::Sos, 0), now);
        s.insert(b(1, Priority::Sos, 0), now);
        assert_eq!(s.insert(b(2, Priority::Civilian, 1), now), Insert::Rejected);
        assert_eq!(s.count_tier(Priority::Sos), 2);
    }

    #[test]
    fn a_flooding_neighbour_displaces_only_its_own_share() {
        let mut s: Store<4> = Store::default();
        let now = Timestamp(0);
        let honest = Some(NodeId::from_index(7));
        let flooder = Some(NodeId::from_index(8));
        s.insert_via(b(0, Priority::Civilian, 1), honest, now);
        s.insert_via(b(1, Priority::Civilian, 2), honest, now);
        for seq in 10..30 {
            let mut m = b(seq, Priority::Civilian, u64::from(seq));
            m.id.src = NodeId::from_index(100 + seq); // a fresh key each time
            s.insert_via(m, flooder, now);
        }
        assert_eq!(
            s.share(Priority::Civilian, honest),
            2,
            "honest bundles kept"
        );
        // Without fairness the flood would have pushed out the two oldest.
        let mut p: Store<4> = Store::default();
        p.set_fair(false);
        p.insert_via(b(0, Priority::Civilian, 1), honest, now);
        p.insert_via(b(1, Priority::Civilian, 2), honest, now);
        for seq in 10..30 {
            p.insert_via(b(seq, Priority::Civilian, u64::from(seq)), flooder, now);
        }
        assert_eq!(p.share(Priority::Civilian, honest), 0);
    }

    #[test]
    fn expired_go_first() {
        let mut s: Store<1> = Store::default();
        s.insert(b(0, Priority::Sos, 0), Timestamp(0));
        let r = s.insert(b(1, Priority::Civilian, 20_000), Timestamp(20_000));
        assert!(matches!(r, Insert::StoredEvicting(v) if v.id.seq == 0));
    }
}
