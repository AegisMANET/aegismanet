//! Neighbour discovery by periodic beacons (`[discovery]`).
//!
//! Without `[discovery]` a contact comes up as soon as two radios are in range: the
//! simulator tells both nodes (an oracle), and the first hello is the only cost. On
//! air a node learns of a neighbour only by hearing something from it. With
//! `[discovery]`, every node sends a small beacon on each of its radios (internet links
//! excepted) at an interval set by an airtime budget, whether or not anybody listens. A
//! pair in range becomes a contact only once one side has heard the other: its beacon,
//! or any frame it sends, when `overhear` is on (every frame carries the sender id).
//!
//! Model, stated so results can be read correctly:
//! - A beacon is heard by every node in range when it is sent; no collisions.
//! - Suppression: a node skips a beacon if it sent any frame on that radio within the
//!   interval, since neighbours that heard the frame already know it.
//! - The emergency factor scales the interval while the node holds an emergency mode.
//! - Hint (`hint = true`): beacons also carry up to `hint_slots` node ids the sender
//!   holds bundles addressed to ("mail waiting"); on costly radios (`lazy_bps` or
//!   slower) a heard beacon opens an exchange only when a hint names the other side,
//!   either side holds SOS-tier traffic newer than the pair's last exchange, or the
//!   pair has not exchanged for `lazy_refresh_s`.

use std::collections::{BTreeMap, BTreeSet};

use am_types::CarrierClass;
use serde::{Deserialize, Serialize};

use crate::config::Radio;

/// `[discovery]` settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryCfg {
    /// Beacon size on air in bytes, framing included.
    #[serde(default = "forty")]
    pub beacon_bytes: u32,
    /// Fixed beacon interval in seconds for every radio; absent: from `budget`.
    #[serde(default)]
    pub interval_s: Option<f64>,
    /// Share of a radio's airtime allowance spent on beacons.
    #[serde(default = "tenth")]
    pub budget: f64,
    /// Allowance assumed for radios with no duty-cycle limit (a polite share of a
    /// channel others use too).
    #[serde(default = "one_percent")]
    pub open_share: f64,
    /// Shortest interval in seconds.
    #[serde(default = "ten")]
    pub min_s: f64,
    /// Longest interval in seconds.
    #[serde(default = "nine_hundred")]
    pub max_s: f64,
    /// Skip a beacon when the node sent another frame on that radio within the
    /// interval.
    #[serde(default)]
    pub suppress: bool,
    /// Any frame a node sends makes it known to every node in range.
    #[serde(default = "yes")]
    pub overhear: bool,
    /// Interval multiplier while the node holds an emergency mode (below 1: faster).
    #[serde(default = "one")]
    pub emergency_factor: f64,
    /// Random spread of each interval, as a fraction.
    #[serde(default = "tenth")]
    pub jitter: f64,
    /// The first hello to a newly heard neighbour is a directed reply sent at once,
    /// rather than the shared broadcast every new contact in the interval waits for.
    #[serde(default)]
    pub direct_hello: bool,
    /// Beacons carry "mail waiting" hints.
    #[serde(default)]
    pub hint: bool,
    /// Node ids a hint names at most (4 bytes each).
    #[serde(default = "four")]
    pub hint_slots: u32,
    /// Radios at or below this bit rate are costly: exchanges there are lazy when
    /// `hint` is on. 0: no radio is.
    #[serde(default)]
    pub lazy_bps: u32,
    /// On a costly radio, exchange anyway when the pair has not for this long.
    #[serde(default = "thirty_min")]
    pub lazy_refresh_s: f64,
}

fn forty() -> u32 {
    40
}
fn four() -> u32 {
    4
}
fn tenth() -> f64 {
    0.1
}
fn one_percent() -> f64 {
    0.01
}
fn ten() -> f64 {
    10.0
}
fn nine_hundred() -> f64 {
    900.0
}
fn one() -> f64 {
    1.0
}
fn yes() -> bool {
    true
}
fn thirty_min() -> f64 {
    1800.0
}

impl DiscoveryCfg {
    /// Whether radio `r` uses beacons (internet links are found by address).
    pub fn applies(r: &Radio) -> bool {
        r.carrier != CarrierClass::Internet
    }

    /// Beacon size in bytes, hints included.
    pub fn bytes(&self) -> u32 {
        self.beacon_bytes
            + if self.hint {
                1 + 4 * self.hint_slots
            } else {
                0
            }
    }

    /// Beacon interval on `r` in milliseconds, before emergency factor and jitter.
    pub fn interval_ms(&self, r: &Radio) -> f64 {
        let s = match self.interval_s {
            Some(s) => s,
            None => {
                let air_s = f64::from(self.bytes()) * 8.0 / f64::from(r.bitrate_bps.max(1));
                let allowance = if r.duty_cycle_permille < 1000 {
                    f64::from(r.duty_cycle_permille) / 1000.0
                } else {
                    self.open_share
                };
                (air_s / (self.budget * allowance).max(1e-9)).clamp(self.min_s, self.max_s)
            }
        };
        s * 1000.0
    }

    /// Whether exchanges on `r` are lazy.
    pub fn lazy(&self, r: &Radio) -> bool {
        self.hint && r.bitrate_bps <= self.lazy_bps
    }
}

/// Discovery state of a run.
#[derive(Debug, Default)]
pub struct Discovery {
    /// Pairs in range on a radio that neither side has heard yet: since when (ms).
    pub pending: BTreeMap<(u32, u32, usize), u64>,
    /// The same pairs keyed by (b, a, radio), to find them from either end.
    pub by_b: BTreeSet<(u32, u32, usize)>,
    /// Per node and radio: when it last sent any frame (ms).
    pub last_tx: Vec<Vec<Option<u64>>>,
    /// Per pair and radio: when it last exchanged hellos (ms), for lazy refresh.
    pub last_exchange: BTreeMap<(u32, u32, usize), u64>,
    /// Pairs on lazy radios that heard each other but did not open an exchange.
    pub heard: BTreeSet<(u32, u32, usize)>,
    /// Discovery latencies (ms) of pairs found.
    pub latencies: Vec<u64>,
}

impl Discovery {
    /// State for `nodes` nodes with `radios` radios each.
    pub fn new(nodes: usize, radios: usize) -> Self {
        Self {
            last_tx: vec![vec![None; radios]; nodes],
            ..Self::default()
        }
    }

    /// Start waiting for a pair to hear each other.
    pub fn wait(&mut self, k: (u32, u32, usize), now: u64) {
        if self.pending.insert(k, now).is_none() {
            self.by_b.insert((k.1, k.0, k.2));
        }
    }

    /// Stop waiting for a pair; returns since when it was waiting.
    pub fn forget(&mut self, k: (u32, u32, usize)) -> Option<u64> {
        let since = self.pending.remove(&k)?;
        self.by_b.remove(&(k.1, k.0, k.2));
        Some(since)
    }

    /// Pairs waiting that include node `x` on radio `r`.
    pub fn waiting_for(&self, x: u32, r: usize) -> Vec<(u32, u32, usize)> {
        let mut out: Vec<(u32, u32, usize)> = self
            .pending
            .range((x, 0, 0)..(x + 1, 0, 0))
            .map(|(k, _)| *k)
            .filter(|k| k.2 == r)
            .collect();
        out.extend(
            self.by_b
                .range((x, 0, 0)..(x + 1, 0, 0))
                .filter(|k| k.2 == r)
                .map(|&(b, a, r)| (a, b, r)),
        );
        out.sort_unstable();
        out
    }

    /// Mean, median and 90th percentile of discovery latency in seconds.
    pub fn latency_stats(&mut self) -> Option<[f64; 3]> {
        if self.latencies.is_empty() {
            return None;
        }
        self.latencies.sort_unstable();
        let n = self.latencies.len();
        let mean = self.latencies.iter().sum::<u64>() as f64 / n as f64 / 1000.0;
        let q = |p: f64| self.latencies[((n as f64 * p) as usize).min(n - 1)] as f64 / 1000.0;
        Some([mean, q(0.5), q(0.9)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn radio(bps: u32, duty: u16) -> Radio {
        toml::from_str(&format!(
            "carrier = \"licence-free\"\nrange_m = 1.0\nbitrate_bps = {bps}\nduty_cycle_permille = {duty}"
        ))
        .unwrap()
    }

    #[test]
    fn budget_interval() {
        let c: DiscoveryCfg = toml::from_str("").unwrap();
        // 40 B at 5470 bit/s = 58.5 ms; 10 % of a 1 % duty cycle -> 58.5 s.
        let i = c.interval_ms(&radio(5470, 10));
        assert!((i - 58_500.0).abs() < 100.0, "{i}");
        // No duty cycle: 1 % open share. 40 B at 1200 bit/s = 267 ms -> 267 s.
        let i = c.interval_ms(&radio(1200, 1000));
        assert!((i - 266_667.0).abs() < 100.0, "{i}");
        // Fast radios clamp to the floor.
        assert_eq!(c.interval_ms(&radio(500_000, 100)), 10_000.0);
    }

    #[test]
    fn pending_both_ends() {
        let mut d = Discovery::new(4, 1);
        d.wait((1, 3, 0), 5);
        d.wait((0, 1, 0), 7);
        assert_eq!(d.waiting_for(1, 0), vec![(0, 1, 0), (1, 3, 0)]);
        assert_eq!(d.forget((0, 1, 0)), Some(7));
        assert_eq!(d.waiting_for(1, 0), vec![(1, 3, 0)]);
        assert!(d.waiting_for(1, 1).is_empty());
    }
}
