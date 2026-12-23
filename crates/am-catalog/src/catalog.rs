//! One gateway's replica of the catalog.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use am_geo::Cell;
use am_trust::{verify_chain, Request, Revocations, Role, TrustConfig};
use am_types::Protection;

use crate::record::{Egress, Record};
use crate::{Minutes, PublicKey};

/// How far ahead of the receiver's clock a record's `issued` may be, by default
/// (minutes). Gateways' clocks are rarely exact; without slack, a gateway whose clock is
/// a little behind refuses every fresh record until its own clock catches up.
pub const DEFAULT_MAX_SKEW: Minutes = 5;

/// How a replica admits records.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Never choose a gateway without a valid `gateway.operate` chain as an exit.
    /// Such records are still stored and synced either way, so that replicas with
    /// different policies hold the same catalog (a policy that refused to store them
    /// would split the backbone into one catalog per policy). When false, they are
    /// ranked after credentialed records, and never chosen as the only exit for SOS
    /// and Responder traffic.
    pub require_credential: bool,
    /// Roots for credential chains.
    pub trust: TrustConfig,
    /// Revoked credentials and suspect keys.
    pub revocations: Revocations,
    /// How far in the future `issued` may be (minutes; trusted-time slew bound).
    pub max_skew: Minutes,
    /// Longest validity a record may claim (minutes); longer records are refused.
    pub max_ttl: Minutes,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            require_credential: false,
            trust: TrustConfig::default(),
            revocations: Revocations::default(),
            max_skew: DEFAULT_MAX_SKEW,
            max_ttl: 0,
        }
    }
}

/// Why a record was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Already expired, or issued too far in the future.
    Time,
    /// Validity longer than the policy allows.
    TooLong,
    /// Not newer than the record held for that key.
    Stale,
    /// Regions are not region cells, or lie outside the home region's ring.
    Regions,
    /// `home` is not an area cell.
    Home,
}

/// What a replica holds for one gateway.
#[derive(Debug, Clone)]
pub struct Entry {
    /// The record.
    pub record: Record,
    /// Organisation of a valid credential chain, if there is one.
    pub org: Option<[u8; 4]>,
}

/// One replica.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    policy: Policy,
    entries: BTreeMap<PublicKey, Entry>,
}

impl Catalog {
    /// An empty replica.
    #[must_use]
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            entries: BTreeMap::new(),
        }
    }

    /// The admission policy.
    #[must_use]
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Records held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no records are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entry for a gateway key.
    #[must_use]
    pub fn get(&self, key: &PublicKey) -> Option<&Entry> {
        self.entries.get(key)
    }

    /// Every entry, in key order.
    pub fn iter(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values()
    }

    /// `(key, seq)` of every record, in key order: what reconciliation compares.
    pub fn items(&self) -> impl Iterator<Item = (PublicKey, u64)> + '_ {
        self.entries.iter().map(|(k, e)| (*k, e.record.seq))
    }

    /// Take in a record whose signature has been checked (as [`Record::decode`] and
    /// [`crate::RecordBody::sign`] do). Returns whether it replaced or added an entry.
    ///
    /// # Errors
    /// [`Refused`].
    pub fn insert(&mut self, record: Record, now: Minutes) -> Result<(), Refused> {
        if record.expires <= now || record.issued > now.saturating_add(self.policy.max_skew) {
            return Err(Refused::Time);
        }
        if self.policy.max_ttl > 0 && record.expires - record.issued > self.policy.max_ttl {
            return Err(Refused::TooLong);
        }
        // An expired entry no longer blocks a lower sequence number, so a key whose
        // records were pushed to a huge `seq` (for example with a stolen key, since
        // revoked) is usable again once that record lapses.
        if let Some(e) = self.entries.get(&record.key) {
            if e.record.expires > now && e.record.seq >= record.seq {
                return Err(Refused::Stale);
            }
        }
        if record.home.resolution() != Cell::AREA_RES {
            return Err(Refused::Home);
        }
        let home_region = record.home.parent(Cell::REGION_RES).ok_or(Refused::Home)?;
        if !record.regions.iter().all(|r| {
            r.resolution() == Cell::REGION_RES && home_region.distance(*r).is_some_and(|d| d <= 1)
        }) {
            return Err(Refused::Regions);
        }
        let org = if record.credential.is_empty() {
            None
        } else {
            let req = Request {
                role: Role::GatewayOperate,
                cell: Some(record.home),
                incident: None,
                now,
            };
            verify_chain(
                &self.policy.trust,
                &record.credential,
                &req,
                &self.policy.revocations,
            )
            .ok()
            .filter(|v| v.subject == record.key)
            .map(|v| v.org)
        };
        self.entries.insert(record.key, Entry { record, org });
        Ok(())
    }

    /// Drop expired records. Returns how many were dropped.
    pub fn expire(&mut self, now: Minutes) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, e| e.record.expires > now);
        before - self.entries.len()
    }

    /// Forget a gateway (for example one this node has evidence against).
    pub fn remove(&mut self, key: &PublicKey) -> Option<Entry> {
        self.entries.remove(key)
    }

    /// Up to `n` exit gateways for a bundle bound for `region`, best first, excluding
    /// `me`.
    ///
    /// Only gateways whose egress can legally carry the bundle are eligible:
    /// end-to-end encrypted bundles need a licence-free radio at the exit (they may not
    /// take an amateur hop), others any radio. Ranking: credentialed before not, then
    /// gateways serving the region before ones in nearer regions (by H3 grid distance
    /// to the record's home region), then how it can be reached ([`crate::Reach::rank`]), then newer
    /// records. Under [`Policy::require_credential`] only credentialed gateways are
    /// eligible. The second exit comes from
    /// another organisation than the first when an equally ranked one exists. When `responder` is set (SOS and Responder
    /// tiers), an uncredentialed gateway is used only alongside a credentialed one.
    #[must_use]
    pub fn exits(
        &self,
        region: Cell,
        protection: Protection,
        responder: bool,
        n: usize,
        me: &PublicKey,
        now: Minutes,
    ) -> Vec<&Entry> {
        let need = match protection {
            Protection::EndToEnd => Egress::LICENCE_FREE,
            _ => Egress(0),
        };
        let mut c: Vec<(bool, u32, u8, Minutes, &Entry)> = self
            .entries
            .values()
            .filter(|e| e.record.key != *me && e.record.expires > now)
            .filter(|e| need.0 == 0 || e.record.egress.has(need))
            .filter(|e| e.record.egress.0 != 0)
            .filter(|e| !self.policy.require_credential || e.org.is_some())
            .filter_map(|e| {
                let d = if e.record.regions.contains(&region) {
                    0
                } else {
                    // Served regions are next to home, so distance from home's region
                    // is a fair "how close is this gateway".
                    let home = e.record.home.parent(Cell::REGION_RES)?;
                    home.distance(region)?.max(1)
                };
                Some((
                    e.org.is_none(),
                    d,
                    e.record.reach.rank(),
                    Minutes::MAX - e.record.issued,
                    e,
                ))
            })
            .collect();
        c.sort_by_key(|a| (a.0, a.1, a.2, a.3, a.4.record.key));
        // The second exit comes from another organisation when an equally ranked one
        // exists, so one operator cannot hold both copies.
        if c.len() > 2 && c[0].4.org.is_some() {
            let tier = (c[1].0, c[1].1);
            if c[1].4.org == c[0].4.org {
                if let Some(j) =
                    (2..c.len()).find(|&j| (c[j].0, c[j].1) == tier && c[j].4.org != c[0].4.org)
                {
                    let x = c.remove(j);
                    c.insert(1, x);
                }
            }
        }
        let out: Vec<&Entry> = c.into_iter().take(n).map(|x| x.4).collect();
        if responder && out.iter().all(|e| e.org.is_none()) {
            return Vec::new();
        }
        out
    }
}
