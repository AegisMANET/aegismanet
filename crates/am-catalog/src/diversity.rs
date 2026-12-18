//! Choosing sync peers so that no gateway's view of the backbone rests on one
//! neighbourhood, and checking that view against those peers.
//!
//! Every gateway reconciles its catalog with a few others besides its seeds and exits.
//! If each one picked only the gateways nearest it by key, groups of gateways could keep
//! reconciling among themselves and drift apart unnoticed. [`pick`] instead takes one
//! stable neighbour (nearest by key) and fills the other places with gateways from
//! organisations and areas not yet covered, breaking ties by a hash that changes every
//! `epoch`. Over a few epochs every gateway reconciles with a changing spread of others,
//! so a group that only knows itself meets the rest.
//!
//! Reconciliation should leave two connected gateways with the same catalog. A
//! [`CrossCheck`] records the catalog summary each peer reports and flags peers whose
//! summary stays different from ours for longer than a grace period: either one side is
//! missing records the other has (a sign of a cut or of a peer that withholds), or a
//! peer reports a catalog it does not hold.
//!
//! No I/O; the caller supplies time and sends summaries.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use am_geo::Cell;

use crate::{Minutes, PublicKey};

/// H3 resolution at which areas count as different for [`pick`] (about 600,000 km²
/// a cell, roughly a large country).
pub const AREA_RES: u8 = 1;

/// A gateway that could be a sync peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// Its node key.
    pub key: PublicKey,
    /// Organisation of its valid credential, if any. Gateways without one form a group
    /// of their own.
    pub org: Option<[u8; 4]>,
    /// Its home cell, if known.
    pub home: Option<Cell>,
}

fn area(c: &Candidate) -> Option<u64> {
    c.home.and_then(|h| h.parent(AREA_RES)).map(Cell::to_u64)
}

fn xor(a: &PublicKey, b: &PublicKey) -> [u8; 32] {
    let mut d = [0u8; 32];
    for (i, x) in d.iter_mut().enumerate() {
        *x = a[i] ^ b[i];
    }
    d
}

fn rotation(me: &PublicKey, key: &PublicKey, epoch: u32) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"aegis-sync-peer");
    h.update(me);
    h.update(key);
    h.update(&epoch.to_be_bytes());
    *h.finalize().as_bytes()
}

/// Up to `n` sync peers among `candidates` (which should not include `me` or gateways
/// already kept connected for other reasons). The first is the nearest by key, so every
/// gateway keeps one stable partner. Each further one is the candidate that adds the
/// most: a new organisation counts more than a new area; ties go by a hash of `me`,
/// the candidate and `epoch`, so the choice turns over when `epoch` changes.
#[must_use]
pub fn pick(me: &PublicKey, candidates: &[Candidate], n: usize, epoch: u32) -> Vec<PublicKey> {
    let mut left: Vec<&Candidate> = candidates.iter().filter(|c| c.key != *me).collect();
    left.sort_by_key(|c| c.key);
    left.dedup_by_key(|c| c.key);
    let mut chosen: Vec<&Candidate> = Vec::new();
    if n == 0 || left.is_empty() {
        return Vec::new();
    }
    let first = left
        .iter()
        .enumerate()
        .min_by_key(|(_, c)| xor(&c.key, me))
        .map(|(i, _)| i)
        .unwrap_or_default();
    chosen.push(left.swap_remove(first));
    while chosen.len() < n && !left.is_empty() {
        let best = left
            .iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| {
                let score = |c: &Candidate| {
                    let new_org = chosen.iter().all(|x| x.org != c.org);
                    let new_area = chosen.iter().all(|x| area(x) != area(c));
                    u8::from(new_org) * 2 + u8::from(new_area)
                };
                score(a)
                    .cmp(&score(b))
                    // Lower rotation hash wins the tie, so reverse it for max_by.
                    .then_with(|| rotation(me, &b.key, epoch).cmp(&rotation(me, &a.key, epoch)))
            })
            .map(|(i, _)| i)
            .unwrap_or_default();
        chosen.push(left.swap_remove(best));
    }
    chosen.into_iter().map(|c| c.key).collect()
}

/// A summary of one catalog: which gateways it holds, and how many. Sequence numbers
/// are left out: every gateway refreshes its record every few minutes, so on a large
/// backbone two catalogs would almost never match on them at any one moment, while the
/// set of gateways changes only when one appears or lapses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    /// [`crate::sync::fingerprint`] of the gateway keys (each with sequence 0).
    pub fingerprint: [u8; 16],
    /// How many records it holds.
    pub count: u32,
}

impl Summary {
    /// Encoded length.
    pub const LEN: usize = 20;

    /// The summary of a catalog holding records for `keys` (sorted or not).
    #[must_use]
    pub fn of(keys: impl IntoIterator<Item = PublicKey>) -> Self {
        let items: Vec<(PublicKey, u64)> = keys.into_iter().map(|k| (k, 0)).collect();
        Self {
            fingerprint: crate::sync::fingerprint(&items),
            count: u32::try_from(items.len()).unwrap_or(u32::MAX),
        }
    }

    /// Fixed 20-byte form: fingerprint, then count big-endian.
    #[must_use]
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut b = [0u8; Self::LEN];
        b[..16].copy_from_slice(&self.fingerprint);
        b[16..].copy_from_slice(&self.count.to_be_bytes());
        b
    }

    /// Read the 20-byte form; extra bytes are ignored, so later versions can add to it.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let fingerprint: [u8; 16] = b.get(..16)?.try_into().ok()?;
        let count = u32::from_be_bytes(b.get(16..20)?.try_into().ok()?);
        Some(Self { fingerprint, count })
    }
}

/// What one peer last reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerView {
    /// Its last summary.
    pub summary: Summary,
    /// When it arrived.
    pub at: Minutes,
    /// Since when its summaries have differed from ours without a break, if they do.
    pub differs_since: Option<Minutes>,
}

/// Peers' catalog summaries, compared with ours.
#[derive(Debug, Clone, Default)]
pub struct CrossCheck {
    peers: BTreeMap<PublicKey, PeerView>,
    cap: usize,
}

/// A peer whose catalog has differed from ours for longer than the grace period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mismatch {
    /// The peer.
    pub key: PublicKey,
    /// Its record count.
    pub theirs: u32,
    /// For how many minutes it has differed.
    pub minutes: Minutes,
}

impl CrossCheck {
    /// Remember at most `cap` peers (the oldest report goes first).
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            peers: BTreeMap::new(),
            cap,
        }
    }

    /// Note `peer`'s summary, compared with `ours` as it is now.
    pub fn note(&mut self, peer: PublicKey, theirs: Summary, ours: &Summary, now: Minutes) {
        let differs = theirs.fingerprint != ours.fingerprint;
        let since = self.peers.get(&peer).and_then(|v| v.differs_since);
        let differs_since = differs.then(|| since.unwrap_or(now));
        self.peers.insert(
            peer,
            PeerView {
                summary: theirs,
                at: now,
                differs_since,
            },
        );
        while self.peers.len() > self.cap {
            let Some(oldest) = self.peers.iter().min_by_key(|(_, v)| v.at).map(|(k, _)| *k) else {
                break;
            };
            self.peers.remove(&oldest);
        }
    }

    /// Our catalog changed: a peer that now reports what we hold agrees again. Call
    /// with our new summary; peers already noted as matching it are cleared.
    pub fn ours_changed(&mut self, ours: &Summary) {
        for v in self.peers.values_mut() {
            if v.summary.fingerprint == ours.fingerprint {
                v.differs_since = None;
            }
        }
    }

    /// Forget a peer (it went away).
    pub fn forget(&mut self, peer: &PublicKey) {
        self.peers.remove(peer);
    }

    /// What `peer` last reported.
    #[must_use]
    pub fn get(&self, peer: &PublicKey) -> Option<&PeerView> {
        self.peers.get(peer)
    }

    /// Peers whose catalog has differed from ours for at least `grace` minutes and
    /// that reported within the last `grace` minutes.
    pub fn mismatches(&self, now: Minutes, grace: Minutes) -> impl Iterator<Item = Mismatch> + '_ {
        self.peers.iter().filter_map(move |(k, v)| {
            let since = v.differs_since?;
            let minutes = now.saturating_sub(since);
            (minutes >= grace && now.saturating_sub(v.at) <= grace).then_some(Mismatch {
                key: *k,
                theirs: v.summary.count,
                minutes,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> PublicKey {
        let mut k = [0u8; 32];
        k[0] = b;
        k[31] = b.wrapping_mul(7);
        k
    }

    fn cand(b: u8, org: Option<&[u8; 4]>, at: Option<(f64, f64)>) -> Candidate {
        Candidate {
            key: key(b),
            org: org.copied(),
            home: at.map(|(lat, lng)| Cell::from_lat_lng(lat, lng, 5).unwrap()),
        }
    }

    #[test]
    fn first_pick_is_the_nearest_by_key() {
        let me = key(0x10);
        let c = [
            cand(0x11, None, None),
            cand(0x80, None, None),
            cand(0xF0, None, None),
        ];
        assert_eq!(pick(&me, &c, 1, 0), [key(0x11)]);
        assert!(pick(&me, &c, 0, 0).is_empty());
        assert!(pick(&me, &[], 3, 0).is_empty());
    }

    #[test]
    fn later_picks_prefer_new_organisations_then_new_areas() {
        let me = key(0x10);
        let madrid = Some((40.4, -3.7));
        let berlin = Some((52.5, 13.4));
        let c = [
            cand(0x11, Some(b"AMNT"), madrid),
            cand(0x12, Some(b"AMNT"), madrid),
            cand(0x13, Some(b"AMNT"), berlin),
            cand(0x90, Some(b"REDX"), madrid),
        ];
        let p = pick(&me, &c, 3, 0);
        assert_eq!(p[0], key(0x11));
        // A new organisation first, then the new area.
        assert_eq!(p[1], key(0x90));
        assert_eq!(p[2], key(0x13));
    }

    #[test]
    fn ties_turn_over_with_the_epoch() {
        let me = key(0x10);
        let c: Vec<Candidate> = (0x20..0x40).map(|b| cand(b, None, None)).collect();
        let mut seen = alloc::collections::BTreeSet::new();
        for epoch in 0..24 {
            let p = pick(&me, &c, 3, epoch);
            assert_eq!(p.len(), 3);
            assert_eq!(p[0], pick(&me, &c, 1, epoch)[0], "stable first pick");
            seen.extend(p[1..].iter().copied());
        }
        // Over a day of hourly epochs, most of the 31 others get a turn.
        assert!(seen.len() >= 16, "only {} distinct peers", seen.len());
    }

    #[test]
    fn summary_round_trips() {
        let s = Summary::of([key(1), key(2)]);
        assert_eq!(s.count, 2);
        assert_eq!(s, Summary::of([key(2), key(1)]), "order does not matter");
        assert_eq!(Summary::decode(&s.encode()), Some(s));
        assert_eq!(Summary::decode(&s.encode()[..19]), None);
    }

    #[test]
    fn a_lasting_difference_is_a_mismatch() {
        let ours = Summary::of([key(1)]);
        let other = Summary::of([key(1), key(2)]);
        let mut x = CrossCheck::new(8);
        x.note(key(9), other, &ours, 100);
        assert_eq!(x.mismatches(105, 10).count(), 0, "within grace");
        x.note(key(9), other, &ours, 112);
        let m: Vec<_> = x.mismatches(112, 10).collect();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].minutes, 12);
        assert_eq!(m[0].theirs, 2);
        // Once we hold the same, it clears.
        x.ours_changed(&other);
        assert_eq!(x.mismatches(113, 10).count(), 0);
        // A matching report clears it too.
        x.note(key(9), other, &ours, 120);
        x.note(key(9), ours, &ours, 121);
        assert_eq!(x.mismatches(140, 10).count(), 0);
    }

    #[test]
    fn stale_reports_are_not_mismatches_and_the_cap_holds() {
        let ours = Summary::of([]);
        let other = Summary::of([key(2)]);
        let mut x = CrossCheck::new(2);
        x.note(key(7), other, &ours, 0);
        x.note(key(7), other, &ours, 20);
        assert_eq!(x.mismatches(25, 10).count(), 1);
        assert_eq!(x.mismatches(60, 10).count(), 0, "report too old");
        x.note(key(8), other, &ours, 30);
        x.note(key(9), other, &ours, 31);
        assert!(x.get(&key(7)).is_none(), "oldest evicted");
        x.forget(&key(8));
        assert!(x.get(&key(8)).is_none());
    }
}
