//! The address book: every gateway this one has known, kept long after its record
//! expires, so that the backbone heals by itself after a cut.
//!
//! The catalog answers "which gateways are usable now" and forgets a gateway 30
//! minutes after its last record. That is right for choosing exits, but after a cut
//! longer than the TTL each side would also forget how to reach the other, and the two
//! halves would only meet again by chance. The address book keeps the last known
//! endpoints of every key for [`RETAIN_DAYS`] and says when to try each one again, with
//! a backoff from 1 to 15 minutes. Peers added by hand are pinned: kept and retried for
//! as long as they are configured.
//!
//! Endpoints here are hints. Whoever dials one proves the key in the handshake, so a
//! wrong or stale hint costs one failed dial and nothing else.
//!
//! Sans-IO and `no_std`: the host decides how to dial and where to save it. The size is
//! capped ([`AddressBook::new`]), so the same code fits a microcontroller's few dozen
//! entries and a PC's thousands.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::record::Record;
use crate::{Minutes, PublicKey, MAX_ENDPOINTS};
use am_geo::Cell;

/// Days an unpinned entry is kept after it was last seen.
pub const RETAIN_DAYS: u32 = 14;
/// Entries kept for good: those known for longest.
pub const KEPT_FOR_GOOD: usize = 32;
/// First retry after a failed dial (minutes).
pub const BACKOFF_MIN: Minutes = 1;
/// Longest pause between retries (minutes).
pub const BACKOFF_MAX: Minutes = 15;

/// What the book holds for one gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BookEntry {
    /// Last known endpoints, in the catalog's text form, best first.
    pub endpoints: Vec<Vec<u8>>,
    /// When a record or hint for it last arrived (unix minutes).
    pub seen: Minutes,
    /// When a connection to it last worked.
    pub reached: Option<Minutes>,
    /// When a connection to it first worked.
    pub since: Option<Minutes>,
    /// Failed attempts since it was last reached.
    pub fails: u8,
    /// Not to be tried again before this time.
    pub next_try: Minutes,
    /// Added by hand: never dropped, never evicted.
    pub pinned: bool,
    /// Its home region ([`Cell::REGION_RES`]), from a ticket or a catalog record.
    pub region: Option<Cell>,
}

impl BookEntry {
    fn new(endpoints: Vec<Vec<u8>>, now: Minutes, pinned: bool) -> Self {
        Self {
            endpoints,
            seen: now,
            reached: None,
            since: None,
            fails: 0,
            next_try: now,
            pinned,
            region: None,
        }
    }
}

/// The book.
#[derive(Debug, Clone, Default)]
pub struct AddressBook {
    cap: usize,
    entries: BTreeMap<PublicKey, BookEntry>,
}

fn clip(mut endpoints: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    endpoints.truncate(MAX_ENDPOINTS);
    endpoints
}

impl AddressBook {
    /// An empty book holding at most `cap` unpinned entries (pinned ones do not count).
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            entries: BTreeMap::new(),
        }
    }

    /// Entries held, pinned ones included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the book is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entry for a key.
    #[must_use]
    pub fn get(&self, key: &PublicKey) -> Option<&BookEntry> {
        self.entries.get(key)
    }

    /// Every entry, in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&PublicKey, &BookEntry)> {
        self.entries.iter()
    }

    /// Learn where a gateway is from its catalog record.
    pub fn learn_record(&mut self, record: &Record, now: Minutes) {
        self.learn(record.key, record.endpoints.clone(), now);
        self.set_region(&record.key, record.home.parent(Cell::REGION_RES));
    }

    /// Note a gateway's home region (any resolution down to [`Cell::REGION_RES`]; finer
    /// cells are taken to their region). `None` leaves what is known.
    pub fn set_region(&mut self, key: &PublicKey, region: Option<Cell>) {
        let Some(c) = region.and_then(|c| c.parent(Cell::REGION_RES)) else {
            return;
        };
        if let Some(e) = self.entries.get_mut(key) {
            e.region = Some(c);
        }
    }

    /// Known gateways (not `except`) with a region, ordered by distance from `home`
    /// in whole km between region centres, nearest first.
    #[must_use]
    pub fn nearest(
        &self,
        home: Cell,
        except: impl Fn(&PublicKey) -> bool,
    ) -> Vec<(u32, PublicKey)> {
        let mut v: Vec<(u32, PublicKey)> = self
            .entries
            .iter()
            .filter(|(k, _)| !except(k))
            .filter_map(|(k, e)| {
                // Whole km is plenty to rank regions ~120 km across.
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let km = home.distance_km(e.region?) as u32;
                Some((km, *k))
            })
            .collect();
        v.sort_unstable();
        v
    }

    /// Learn where a gateway is from any source (a record, a radio hello, a seed list,
    /// a lookup). Empty `endpoints` only refresh `seen`. A newly learned gateway may be
    /// tried at once.
    pub fn learn(&mut self, key: PublicKey, endpoints: Vec<Vec<u8>>, now: Minutes) {
        let endpoints = clip(endpoints);
        if let Some(e) = self.entries.get_mut(&key) {
            if !endpoints.is_empty() && e.endpoints != endpoints {
                e.endpoints = endpoints;
                // New addresses are worth a try now.
                e.next_try = now;
            }
            e.seen = e.seen.max(now);
            return;
        }
        self.entries
            .insert(key, BookEntry::new(endpoints, now, false));
        self.evict();
    }

    /// Add or update a gateway configured by hand. Pinned entries are never dropped.
    pub fn pin(&mut self, key: PublicKey, endpoints: Vec<Vec<u8>>, now: Minutes) {
        let endpoints = clip(endpoints);
        match self.entries.get_mut(&key) {
            Some(e) => {
                e.pinned = true;
                if !endpoints.is_empty() {
                    e.endpoints = endpoints;
                }
            }
            None => {
                self.entries
                    .insert(key, BookEntry::new(endpoints, now, true));
            }
        }
    }

    /// Unpin a gateway (no longer configured). It stays as an ordinary entry.
    pub fn unpin(&mut self, key: &PublicKey) {
        if let Some(e) = self.entries.get_mut(key) {
            e.pinned = false;
        }
        self.evict();
    }

    /// A connection to `key` works.
    pub fn reached(&mut self, key: &PublicKey, now: Minutes) {
        if let Some(e) = self.entries.get_mut(key) {
            e.reached = Some(now);
            e.since.get_or_insert(now);
            e.seen = e.seen.max(now);
            e.fails = 0;
            e.next_try = now;
        }
    }

    /// An attempt to reach `key` failed: wait 1, 2, 4, 8, then 15 minutes.
    pub fn failed(&mut self, key: &PublicKey, now: Minutes) {
        if let Some(e) = self.entries.get_mut(key) {
            e.fails = e.fails.saturating_add(1);
            let shift = u32::from(e.fails.saturating_sub(1)).min(4);
            let wait = (BACKOFF_MIN << shift).min(BACKOFF_MAX);
            e.next_try = now.saturating_add(wait);
        }
    }

    /// Keys due for another attempt, at most `n`: ones a connection once worked with
    /// and others in turn, each oldest due first. So many that never answer can't keep
    /// the known ones waiting.
    #[must_use]
    pub fn due(&self, now: Minutes, n: usize) -> Vec<PublicKey> {
        let (mut known, mut others) = (Vec::new(), Vec::new());
        for (k, e) in &self.entries {
            if e.next_try <= now && !e.endpoints.is_empty() {
                let v = if e.reached.is_some() {
                    &mut known
                } else {
                    &mut others
                };
                v.push((e.next_try, *k));
            }
        }
        known.sort_unstable();
        others.sort_unstable();
        let (mut known, mut others) = (known.into_iter(), others.into_iter());
        let mut due = Vec::new();
        while due.len() < n {
            let (a, b) = (known.next(), others.next());
            if a.is_none() && b.is_none() {
                break;
            }
            due.extend(a.into_iter().chain(b).map(|(_, k)| k));
        }
        due.truncate(n);
        due
    }

    /// Drop unpinned entries not seen for [`RETAIN_DAYS`], except the [`KEPT_FOR_GOOD`]
    /// known for longest: a node that was off for months has those to start from.
    /// Returns how many.
    pub fn expire(&mut self, now: Minutes) -> usize {
        let keep = RETAIN_DAYS * 24 * 60;
        let before = self.entries.len();
        let old = |e: &BookEntry| !e.pinned && now.saturating_sub(e.seen) >= keep;
        if !self.entries.values().any(old) {
            return 0;
        }
        let mut known: Vec<(Minutes, PublicKey)> = self
            .entries
            .iter()
            .filter_map(|(k, e)| Some((e.reached?.saturating_sub(e.since?), *k)))
            .collect();
        known.sort_unstable_by(|a, b| b.cmp(a));
        known.truncate(KEPT_FOR_GOOD);
        self.entries
            .retain(|k, e| !old(e) || known.iter().any(|(_, x)| x == k));
        before - self.entries.len()
    }

    /// Over the cap: drop the unpinned entries seen longest ago, first those that no
    /// connection ever worked with. Anyone can make up any number of those.
    fn evict(&mut self) {
        let unpinned = self.entries.values().filter(|e| !e.pinned).count();
        if unpinned <= self.cap {
            return;
        }
        let mut v: Vec<(bool, Minutes, PublicKey)> = self
            .entries
            .iter()
            .filter(|(_, e)| !e.pinned)
            .map(|(k, e)| (e.reached.is_some(), e.seen, *k))
            .collect();
        v.sort_unstable();
        for (_, _, k) in v.into_iter().take(unpinned - self.cap) {
            self.entries.remove(&k);
        }
    }

    /// Put back an entry saved earlier (for example from disk at start).
    pub fn restore(&mut self, key: PublicKey, mut entry: BookEntry) {
        entry.endpoints = clip(entry.endpoints);
        self.entries.insert(key, entry);
        self.evict();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn k(n: u8) -> PublicKey {
        [n; 32]
    }

    fn ep(s: &str) -> Vec<Vec<u8>> {
        vec![s.as_bytes().to_vec()]
    }

    #[test]
    fn backoff_grows_to_fifteen_minutes_and_resets() {
        let mut b = AddressBook::new(8);
        b.learn(k(1), ep("203.0.113.5:7400"), 100);
        assert_eq!(b.due(100, 9), vec![k(1)]);
        let mut now = 100;
        let mut waits = Vec::new();
        for _ in 0..7 {
            b.failed(&k(1), now);
            let next = b.get(&k(1)).unwrap().next_try;
            waits.push(next - now);
            now = next;
        }
        assert_eq!(waits, vec![1, 2, 4, 8, 15, 15, 15]);
        assert!(b.due(now - 1, 9).is_empty());
        b.reached(&k(1), now);
        assert_eq!(b.get(&k(1)).unwrap().fails, 0);
        assert_eq!(b.due(now, 9), vec![k(1)]);
    }

    #[test]
    fn new_addresses_are_tried_at_once() {
        let mut b = AddressBook::new(8);
        b.learn(k(1), ep("203.0.113.5:7400"), 100);
        b.failed(&k(1), 100);
        b.failed(&k(1), 101);
        assert!(b.due(102, 9).is_empty());
        b.learn(k(1), ep("[2001:db8::7]:7400"), 102);
        assert_eq!(b.due(102, 9), vec![k(1)]);
        // The same addresses again do not cut the wait short.
        b.failed(&k(1), 102);
        b.learn(k(1), ep("[2001:db8::7]:7400"), 102);
        assert!(b.due(102, 9).is_empty());
    }

    #[test]
    fn kept_for_fourteen_days_pinned_for_ever() {
        let mut b = AddressBook::new(8);
        b.learn(k(1), ep("203.0.113.5:7400"), 0);
        b.pin(k(2), ep("203.0.113.6:7400"), 0);
        let day = 24 * 60;
        assert_eq!(b.expire(RETAIN_DAYS * day - 1), 0);
        assert_eq!(b.expire(RETAIN_DAYS * day), 1);
        assert!(b.get(&k(1)).is_none());
        assert_eq!(b.expire(1000 * day), 0);
        assert!(b.get(&k(2)).is_some());
    }

    #[test]
    fn the_longest_known_are_kept_for_good() {
        let mut b = AddressBook::new(200);
        for n in 1..=100 {
            b.learn(k(n), ep("a"), 0);
            b.reached(&k(n), 0);
            b.reached(&k(n), u32::from(n));
        }
        b.learn(k(200), ep("a"), 0);
        let year = 365 * 24 * 60;
        assert_eq!(b.expire(year), 101 - KEPT_FOR_GOOD);
        assert!(b.get(&k(100)).is_some() && b.get(&k(69)).is_some());
        assert!(b.get(&k(68)).is_none() && b.get(&k(200)).is_none());
    }

    #[test]
    fn cap_evicts_the_oldest_unpinned() {
        let mut b = AddressBook::new(2);
        b.pin(k(9), ep("a"), 0);
        b.learn(k(1), ep("b"), 10);
        b.learn(k(2), ep("c"), 20);
        b.learn(k(3), ep("d"), 30);
        assert_eq!(b.len(), 3);
        assert!(b.get(&k(1)).is_none());
        assert!(b.get(&k(9)).is_some());
    }

    #[test]
    fn made_up_gateways_push_out_no_known_one_and_do_not_go_first() {
        let mut b = AddressBook::new(4);
        b.learn(k(1), ep("a"), 10);
        b.reached(&k(1), 10);
        for n in 2..200 {
            b.learn(k(n), ep("b"), 20 + u32::from(n));
        }
        assert_eq!(b.len(), 4);
        assert!(b.get(&k(1)).is_some());
        // Due last, but taken first.
        b.failed(&k(1), 900);
        let due = b.due(1000, 2);
        assert_eq!(due[0], k(1));
        assert_eq!(due.len(), 2);
    }

    #[test]
    fn entries_without_endpoints_are_not_due() {
        let mut b = AddressBook::new(4);
        b.learn(k(1), Vec::new(), 0);
        assert!(b.due(0, 9).is_empty());
    }

    #[test]
    fn regions_come_from_records_or_tickets_and_order_the_nearest() {
        let mut b = AddressBook::new(8);
        let madrid = Cell::from_lat_lng(40.4, -3.7, Cell::AREA_RES).unwrap();
        let toledo = Cell::from_lat_lng(39.86, -4.02, Cell::REGION_RES).unwrap();
        let oslo = Cell::from_lat_lng(59.9, 10.7, Cell::REGION_RES).unwrap();
        for n in 1..=4 {
            b.learn(k(n), ep("203.0.113.5:7400"), 100);
        }
        b.set_region(&k(1), Some(oslo));
        b.set_region(&k(2), Some(madrid));
        b.set_region(&k(3), Some(toledo));
        assert_eq!(
            b.get(&k(2)).unwrap().region.unwrap().resolution(),
            Cell::REGION_RES
        );
        assert_eq!(b.get(&k(4)).unwrap().region, None);
        b.set_region(&k(3), None);
        assert_eq!(b.get(&k(3)).unwrap().region, Some(toledo));
        let home = madrid.parent(Cell::REGION_RES).unwrap();
        let near: Vec<_> = b
            .nearest(home, |_| false)
            .into_iter()
            .map(|(_, k)| k)
            .collect();
        assert_eq!(near, vec![k(2), k(3), k(1)]);
        let near: Vec<_> = b
            .nearest(home, |x| *x == k(2))
            .into_iter()
            .map(|(_, k)| k)
            .collect();
        assert_eq!(near[0], k(3));
    }
}
