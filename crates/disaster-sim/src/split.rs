//! Backbone splits and how they heal (`[backbone.split]`).
//!
//! The rest of the simulator lets every gateway reconcile its catalog with every other
//! one it has an internet link to. Real gateways can only dial gateways they know of.
//! This module adds that knowledge, splits it, and measures how long the backbone takes
//! to become one again:
//!
//! - **Disjoint discovery** (`cut_until_s = 0`): the gateways are bootstrapped in
//!   `groups` groups (by position, west to east), each knowing only its own group. The
//!   internet works between groups, but nothing tells one group about the other. Only
//!   radio beacons can join them.
//! - **Internet cut** (`cut_until_s > cut_from_s`): every gateway learns every other at
//!   the start, then the internet between groups is cut. When it comes back, a gateway
//!   dials only the ones it still knows: with the address book, every one it met in the
//!   last 14 days; without it (as before the book), only its own group's seeds and
//!   whatever is still in its catalog, which loses the far side's records once they
//!   expire during the cut.
//!
//! With `beacons`, every gateway with an uplink signs a backbone beacon every ten
//! minutes (`am_catalog::beacon`), radio nodes carry them in a real
//! `am_catalog::beacon::BeaconCache` with the router's rules (newest beacon of each of
//! 4 views; own beacon and up to 2 carried ones to every neighbour, leaving out views
//! the neighbour's hello lists, where a serving gateway lists only its own; the same
//! view to the same neighbour at most every 30 minutes, or 3 hours while only one view
//! is in sight, and never straight back), and a gateway that receives one from a
//! gateway it is not in step with learns it and dials it at once.
//!
//! The backbone counts as one when every gateway with an uplink holds a record of every
//! other gateway with an uplink. Heal time is measured from the end of the cut, or from
//! the start for disjoint discovery.

use std::collections::{BTreeSet, HashMap};

use am_catalog::beacon::{peek, Beacon, BeaconCache};
use serde::{Deserialize, Serialize};

/// `[backbone.split]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplitCfg {
    /// Groups the gateways are split into, by position from west to east.
    #[serde(default = "two")]
    pub groups: u32,
    /// Start of the internet cut between groups (s).
    #[serde(default)]
    pub cut_from_s: u64,
    /// End of the cut (s); 0: no cut, the groups never knew each other.
    #[serde(default)]
    pub cut_until_s: u64,
    /// Gateways keep an address book (14 days) instead of forgetting a gateway when
    /// its record expires.
    #[serde(default = "yes")]
    pub book: bool,
    /// Radio nodes carry backbone beacons.
    #[serde(default = "yes")]
    pub beacons: bool,
}

const fn two() -> u32 {
    2
}

const fn yes() -> bool {
    true
}

/// Views whose newest beacon a node carries (as `am_router::BEACONS_CARRIED`).
const CARRIED: usize = 4;
/// Carried beacons handed to a neighbour per meeting.
const PER_MEETING: usize = 2;
/// The same view to the same neighbour at most this often (ms), while the sender
/// carries more than one fresh view (a split is in sight)...
const RESEND_MS: u64 = 30 * 60_000;
/// ...and while it carries one.
const RESEND_CALM_MS: u64 = 3 * 3_600_000;
/// A gateway signs a new beacon this often (ms).
const BEACON_EVERY_MS: u64 = 10 * 60_000;
/// Address book retention (ms).
const BOOK_MS: u64 = 14 * 24 * 3_600_000;

/// Split state for one run.
pub struct Split {
    cfg: SplitCfg,
    /// Group of each gateway.
    group: HashMap<u32, u32>,
    /// Pinned seeds: the gateway's own group.
    seeds: HashMap<u32, BTreeSet<u32>>,
    /// What each gateway knows of other gateways, with when it last saw each (ms).
    book: HashMap<u32, HashMap<u32, u64>>,
    /// How long a book entry lasts (ms).
    keep_ms: u64,
    /// Per node: beacons carried.
    caches: Vec<BeaconCache>,
    /// When each view last went from one node to another.
    sent: HashMap<(u32, u32, [u8; 16]), u64>,
    /// Each gateway's current beacon and when it was made.
    own: HashMap<u32, (Vec<u8>, u64)>,
    /// Reference time for healing (ms).
    from_ms: u64,
    /// When the backbone became one after `from_ms`.
    pub healed_ms: Option<u64>,
    /// Minutes after `from_ms` during which it was not one.
    pub split_minutes: u64,
    /// Beacon frames sent over radio, and their bytes.
    pub beacons_sent: u64,
    /// Bytes of those frames.
    pub beacon_bytes: u64,
    /// Beacons that showed a gateway a split, and made it dial.
    pub splits_seen: u64,
    /// Per gateway: gateways a beacon showed on another part, with when that beacon
    /// was made and when they were last dialed (ms), as the backbone driver keeps them.
    healing: HashMap<(u32, u32), (u64, u64)>,
}

/// A split-off gateway is dialed again this often (ms), as `HEAL_RETRY` in the driver.
const HEAL_RETRY_MS: u64 = 5 * 60_000;
/// ...until its beacon is this old (ms), as `MAX_BEACON_AGE`.
const HEAL_FOR_MS: u64 = 6 * 3_600_000;

impl Split {
    /// Set up for `gateways` at positions `pos` (x is used to form groups), on `n`
    /// nodes, with record lifetime `ttl_min`.
    #[must_use]
    pub fn new(
        cfg: SplitCfg,
        gateways: &[u32],
        pos: impl Fn(u32) -> [f64; 2],
        n: usize,
        ttl_min: u32,
    ) -> Self {
        let mut by_x: Vec<u32> = gateways.to_vec();
        by_x.sort_by(|a, b| pos(*a)[0].total_cmp(&pos(*b)[0]).then(a.cmp(b)));
        let groups = cfg.groups.max(1) as usize;
        let per = by_x.len().div_ceil(groups).max(1);
        let group: HashMap<u32, u32> = by_x
            .iter()
            .enumerate()
            .map(|(k, &g)| (g, (k / per) as u32))
            .collect();
        let seeds: HashMap<u32, BTreeSet<u32>> = gateways
            .iter()
            .map(|&g| {
                (
                    g,
                    gateways
                        .iter()
                        .copied()
                        .filter(|&o| o != g && group[&o] == group[&g])
                        .collect(),
                )
            })
            .collect();
        let cut = cfg.cut_until_s > cfg.cut_from_s;
        // Before a cut, every gateway has met every other.
        let book: HashMap<u32, HashMap<u32, u64>> = gateways
            .iter()
            .map(|&g| {
                let known = gateways
                    .iter()
                    .copied()
                    .filter(|&o| o != g && (cut || group[&o] == group[&g]))
                    .map(|o| (o, 0))
                    .collect();
                (g, known)
            })
            .collect();
        let keep_ms = if cfg.book {
            BOOK_MS
        } else {
            u64::from(ttl_min) * 60_000
        };
        let cap = if cfg.beacons { CARRIED } else { 0 };
        Self {
            from_ms: if cut { cfg.cut_until_s * 1000 } else { 0 },
            cfg,
            group,
            seeds,
            book,
            keep_ms,
            caches: (0..n).map(|_| BeaconCache::new(cap)).collect(),
            sent: HashMap::new(),
            own: HashMap::new(),
            healed_ms: None,
            split_minutes: 0,
            beacons_sent: 0,
            beacon_bytes: 0,
            splits_seen: 0,
            healing: HashMap::new(),
        }
    }

    fn cut(&self, a: u32, b: u32, now_ms: u64) -> bool {
        let s = &self.cfg;
        s.cut_until_s > s.cut_from_s
            && now_ms >= s.cut_from_s * 1000
            && now_ms < s.cut_until_s * 1000
            && self.group.get(&a) != self.group.get(&b)
    }

    fn knows(&self, a: u32, b: u32) -> bool {
        self.seeds.get(&a).is_some_and(|s| s.contains(&b))
            || self.book.get(&a).is_some_and(|k| k.contains_key(&b))
            || self.healing.contains_key(&(a, b))
    }

    /// Whether gateways `a` and `b` can reconcile now: the internet joins them and at
    /// least one knows the other.
    #[must_use]
    pub fn may_sync(&self, a: u32, b: u32, now_ms: u64) -> bool {
        !self.cut(a, b, now_ms) && (self.knows(a, b) || self.knows(b, a))
    }

    /// Every minute: note what each gateway's catalog holds, forget what is too old,
    /// and check whether the backbone is one. `holds(i)` is the gateways in `i`'s
    /// catalog; `live` the gateways with an uplink now. Returns the (gateway, gateway)
    /// pairs to dial again because a beacon showed a split that has not healed.
    pub fn tick(
        &mut self,
        now_ms: u64,
        live: &[u32],
        holds: impl Fn(u32) -> Vec<u32>,
    ) -> Vec<(u32, u32)> {
        let keep = self.keep_ms;
        let mut held: HashMap<u32, BTreeSet<u32>> = HashMap::new();
        for (&g, book) in &mut self.book {
            let h: BTreeSet<u32> = holds(g).into_iter().collect();
            for &o in &h {
                if o != g {
                    book.insert(o, now_ms);
                }
            }
            book.retain(|_, seen| now_ms.saturating_sub(*seen) <= keep);
            held.insert(g, h);
        }
        let mut redial = Vec::new();
        self.healing.retain(|(g, src), (made, tried)| {
            if held.get(g).is_some_and(|h| h.contains(src))
                || now_ms.saturating_sub(*made) > HEAL_FOR_MS
            {
                return false;
            }
            if now_ms.saturating_sub(*tried) >= HEAL_RETRY_MS {
                *tried = now_ms;
                redial.push((*g, *src));
            }
            true
        });
        redial.retain(|(g, src)| !self.cut(*g, *src, now_ms));
        if now_ms < self.from_ms {
            return redial;
        }
        let one = live.iter().all(|g| {
            held.get(g)
                .is_some_and(|h| live.iter().all(|o| o == g || h.contains(o)))
        });
        if one {
            self.healed_ms.get_or_insert(now_ms);
        } else {
            self.split_minutes += 1;
        }
        redial
    }

    /// Gateway `g`'s beacon, made again every ten minutes with `make`.
    pub fn refresh_beacon(&mut self, g: u32, now_ms: u64, make: impl FnOnce() -> Option<Vec<u8>>) {
        if !self.cfg.beacons {
            return;
        }
        if self
            .own
            .get(&g)
            .is_some_and(|(_, at)| now_ms.saturating_sub(*at) < BEACON_EVERY_MS)
        {
            return;
        }
        if let Some(b) = make() {
            self.own.insert(g, (b, now_ms));
        }
    }

    /// Gateway `g` lost its uplink: it stops beaconing.
    pub fn drop_beacon(&mut self, g: u32) {
        self.own.remove(&g);
    }

    /// One direction of a radio meeting: what `from` hands `to`. `serving(i)` says
    /// whether node `i` is a gateway with an uplink. Returns the gateways `to` should
    /// dial now (it is a gateway, and a beacon showed it a split).
    pub fn meet(
        &mut self,
        from: u32,
        to: u32,
        now_ms: u64,
        serving: impl Fn(u32) -> bool,
        node_of: impl Fn(&[u8; 32]) -> Option<u32>,
        summary_of: impl Fn(u32) -> am_catalog::diversity::Summary,
    ) -> Vec<u32> {
        if !self.cfg.beacons {
            return Vec::new();
        }
        let minute = crate::backbone::minutes(now_ms);
        let mut give: Vec<Vec<u8>> = Vec::new();
        if serving(from) {
            if let Some((b, _)) = self.own.get(&from) {
                give.push(b.clone());
            }
        }
        {
            let mut id = [0u8; 16];
            if let Some((b, _)) = self.own.get(&to) {
                if let Some(p) = peek(b) {
                    id.copy_from_slice(&p.key[..16]);
                }
            }
            give.extend(
                self.caches[from as usize]
                    .for_peer(&id, PER_MEETING, minute, serving(to))
                    .into_iter()
                    .map(|c| c.bytes.clone()),
            );
        }
        // What `to`'s hellos list: a serving gateway only its own view, any other node
        // the views it carries.
        let own_view = serving(to)
            .then(|| self.own.get(&to).and_then(|(b, _)| peek(b)))
            .flatten();
        let has: Vec<am_catalog::beacon::ViewTag> = match own_view {
            Some(p) => vec![am_catalog::beacon::tag(&p.view)],
            None => self.caches[to as usize].view_tags(4, minute),
        };
        let resend = if self.caches[from as usize].views(minute) > 1 {
            RESEND_MS
        } else {
            RESEND_CALM_MS
        };
        let mut dial = Vec::new();
        for b in give {
            let Some(p) = peek(&b) else { continue };
            if has.contains(&am_catalog::beacon::tag(&p.view)) {
                continue;
            }
            let k = (from, to, p.view);
            if self
                .sent
                .get(&k)
                .is_some_and(|t| now_ms.saturating_sub(*t) < resend)
            {
                continue;
            }
            self.sent.insert(k, now_ms);
            self.beacons_sent += 1;
            self.beacon_bytes += b.len() as u64 + 36;
            let Some(src) = node_of(&p.key) else { continue };
            // `to` will not hand it straight back.
            self.sent.insert((to, from, p.view), now_ms);
            if src == to || !self.caches[to as usize].offer(&b, minute) {
                continue;
            }
            if !serving(to) || !self.book.contains_key(&to) {
                continue;
            }
            let Ok(beacon) = Beacon::decode(&b) else {
                continue;
            };
            let in_step = beacon.summary == summary_of(to);
            self.book.get_mut(&to).expect("gateway").insert(src, now_ms);
            if !in_step {
                let made = u64::from(p.issued.saturating_sub(crate::backbone::minutes(0))) * 60_000;
                match self.healing.get_mut(&(to, src)) {
                    Some(h) => h.0 = h.0.max(made),
                    None => {
                        self.splits_seen += 1;
                        self.healing.insert((to, src), (made, now_ms));
                        if !self.cut(to, src, now_ms) {
                            dial.push(src);
                        }
                    }
                }
            }
        }
        dial
    }

    /// Reference time for healing (ms).
    #[must_use]
    pub fn from_ms(&self) -> u64 {
        self.from_ms
    }

    /// Forget meetings older than the resend interval.
    pub fn gc(&mut self, now_ms: u64) {
        self.sent
            .retain(|_, t| now_ms.saturating_sub(*t) < RESEND_CALM_MS);
        let minute = crate::backbone::minutes(now_ms);
        for c in &mut self.caches {
            c.expire(minute);
        }
    }
}
