//! The radio log: a station list and a timeline of what went over the air.
//!
//! Operators of radio nodes keep a log of whom they worked, as ham operators keep a QSO
//! log. On licence-free and amateur links the router notes, for every other mesh node:
//!
//! - **Station list:** when this node first and last heard it, last sent to it, how many
//!   frames went each way, and how far the exchange got. A station is *heard* when only
//!   its frames reached us (sent to everyone, or overheard), *called* when we sent to it
//!   and nothing of it reached us, *two-way* (a QSO) when it sent a frame addressed to
//!   this node (so it heard us) and we heard it, and *confirmed* (a QSL) once it
//!   acknowledged a bundle this node sent it.
//! - **Timeline:** every frame sent or heard on a radio link, newest last, with link,
//!   station, direction, frame kind and size. Runs of the same frame between the same
//!   stations within [`MERGE_MS`] fold into one entry with a count, so idents do not
//!   push out everything else.
//!
//! Only mesh nodes appear, by the node id their frames carry: no message content, no
//! signal bearings or positions, and nothing about transmitters that are not part of
//! the mesh. Both lists are bounded ([`STATIONS`], [`TIMELINE`]) and kept in the
//! router's state folder, so the log survives restarts.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use am_types::{CarrierClass, NodeId};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Most stations kept; the longest unheard are forgotten first.
pub const STATIONS: usize = 4096;
/// Most timeline entries kept; the oldest go first.
pub const TIMELINE: usize = 2000;
/// Repeats of the same frame between the same stations on the same link within this
/// long of the last one fold into one timeline entry.
pub const MERGE_MS: u64 = 10 * 60_000;
/// The log is written to disk at most this often while it changes.
const SAVE_MS: u64 = 60_000;

/// Whether a carrier is radio for the log: licence-free (ISM/SRD) and amateur links.
#[must_use]
pub const fn is_radio(c: CarrierClass) -> bool {
    matches!(c, CarrierClass::LicenceFree | CarrierClass::Amateur)
}

/// Which way a frame went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dir {
    /// Sent by this node.
    Sent,
    /// Received: addressed to this node or to everyone.
    Received,
    /// Overheard: addressed to another node.
    Overheard,
}

/// One station, as this node has worked it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Station {
    first_ms: u64,
    #[serde(default)]
    last_rx_ms: Option<u64>,
    #[serde(default)]
    last_tx_ms: Option<u64>,
    /// Last frame it addressed to this node.
    #[serde(default)]
    last_directed_ms: Option<u64>,
    /// Last bundle of ours it acknowledged.
    #[serde(default)]
    last_confirmed_ms: Option<u64>,
    #[serde(default)]
    frames_rx: u64,
    #[serde(default)]
    frames_tx: u64,
    #[serde(default)]
    overheard: u64,
    #[serde(default)]
    bundles_rx: u64,
    #[serde(default)]
    bundles_tx: u64,
    #[serde(default)]
    confirmed: u64,
    #[serde(default)]
    carriers: BTreeSet<String>,
    #[serde(default)]
    last_link: String,
}

impl Station {
    fn last_ms(&self) -> u64 {
        self.first_ms
            .max(self.last_rx_ms.unwrap_or(0))
            .max(self.last_tx_ms.unwrap_or(0))
    }

    fn status(&self) -> &'static str {
        if self.confirmed > 0 {
            "confirmed"
        } else if self.last_directed_ms.is_some() {
            "two-way"
        } else if self.last_rx_ms.is_some() {
            "heard"
        } else {
            "called"
        }
    }
}

/// One timeline entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    at_ms: u64,
    last_ms: u64,
    link: String,
    carrier: String,
    dir: Dir,
    /// The other station; `None` for frames this node sent to everyone.
    peer: Option<String>,
    kind: String,
    bytes: u64,
    count: u32,
}

/// The log.
#[derive(Debug, Default)]
pub struct RadioLog {
    stations: BTreeMap<NodeId, Station>,
    timeline: VecDeque<Entry>,
    dir: Option<PathBuf>,
    dirty: bool,
    last_save_ms: u64,
}

fn hex(n: NodeId) -> String {
    am_host::util::hex(&n.0)
}

fn carrier_name(c: CarrierClass) -> &'static str {
    match c {
        CarrierClass::LicenceFree => "licence-free",
        CarrierClass::Amateur => "amateur",
        CarrierClass::Internet => "internet",
        CarrierClass::Telephony => "telephony",
        CarrierClass::Wired => "wired",
        CarrierClass::Proximity => "proximity",
    }
}

impl RadioLog {
    /// A log kept in `dir` (`radio-stations.json`, `radio-timeline.json`), or in memory
    /// only. What is on disk is loaded; unreadable files start an empty log.
    #[must_use]
    pub fn new(dir: Option<&Path>) -> Self {
        let mut log = Self {
            dir: dir.map(Path::to_path_buf),
            ..Self::default()
        };
        if let Some(d) = dir {
            log.stations = std::fs::read(d.join("radio-stations.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<BTreeMap<String, Station>>(&b).ok())
                .map(|m| {
                    m.into_iter()
                        .filter_map(|(k, v)| Some((NodeId(am_host::util::unhex::<16>(&k)?), v)))
                        .collect()
                })
                .unwrap_or_default();
            log.timeline = std::fs::read(d.join("radio-timeline.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<VecDeque<Entry>>(&b).ok())
                .unwrap_or_default();
            log.timeline.truncate(TIMELINE);
        }
        log
    }

    /// Note a frame this node sent on a radio link; `peer` is `None` for broadcasts.
    pub fn sent(
        &mut self,
        now: u64,
        link: &str,
        carrier: CarrierClass,
        peer: Option<NodeId>,
        kind: &'static str,
        bytes: usize,
    ) {
        if let Some(p) = peer {
            let s = self.station(p, now, link, carrier);
            s.last_tx_ms = Some(now);
            s.frames_tx += 1;
            if kind == "bundle" {
                s.bundles_tx += 1;
            }
        }
        self.entry(now, link, carrier, Dir::Sent, peer, kind, bytes);
    }

    /// Note a frame heard from `peer` on a radio link. `to_us` is whether it was
    /// addressed to this node itself (not to everyone, not to another node).
    #[allow(clippy::too_many_arguments)]
    pub fn heard(
        &mut self,
        now: u64,
        link: &str,
        carrier: CarrierClass,
        peer: NodeId,
        dir: Dir,
        to_us: bool,
        kind: &'static str,
        bytes: usize,
    ) {
        let s = self.station(peer, now, link, carrier);
        s.last_rx_ms = Some(now);
        if dir == Dir::Overheard {
            s.overheard += 1;
        } else {
            s.frames_rx += 1;
        }
        if to_us {
            s.last_directed_ms = Some(now);
        }
        if kind == "bundle" && dir != Dir::Overheard {
            s.bundles_rx += 1;
        }
        self.entry(now, link, carrier, dir, Some(peer), kind, bytes);
    }

    /// `peer` acknowledged a bundle this node sent it: the exchange is confirmed.
    pub fn confirmed(&mut self, now: u64, peer: NodeId) {
        if let Some(s) = self.stations.get_mut(&peer) {
            s.confirmed += 1;
            s.last_confirmed_ms = Some(now);
            self.dirty = true;
        }
    }

    fn station(&mut self, p: NodeId, now: u64, link: &str, carrier: CarrierClass) -> &mut Station {
        if !self.stations.contains_key(&p) && self.stations.len() >= STATIONS {
            if let Some(old) = self
                .stations
                .iter()
                .min_by_key(|(_, s)| s.last_ms())
                .map(|(id, _)| *id)
            {
                self.stations.remove(&old);
            }
        }
        self.dirty = true;
        let s = self.stations.entry(p).or_insert_with(|| Station {
            first_ms: now,
            ..Station::default()
        });
        if !s.carriers.contains(carrier_name(carrier)) {
            s.carriers.insert(carrier_name(carrier).to_string());
        }
        if s.last_link != link {
            s.last_link = link.to_string();
        }
        s
    }

    #[allow(clippy::too_many_arguments)]
    fn entry(
        &mut self,
        now: u64,
        link: &str,
        carrier: CarrierClass,
        dir: Dir,
        peer: Option<NodeId>,
        kind: &'static str,
        bytes: usize,
    ) {
        self.dirty = true;
        let peer = peer.map(hex);
        if let Some(last) = self.timeline.back_mut() {
            if last.dir == dir
                && last.kind == kind
                && last.link == link
                && last.peer == peer
                && now.saturating_sub(last.last_ms) <= MERGE_MS
            {
                last.last_ms = now;
                last.count = last.count.saturating_add(1);
                last.bytes += bytes as u64;
                return;
            }
        }
        self.timeline.push_back(Entry {
            at_ms: now,
            last_ms: now,
            link: link.to_string(),
            carrier: carrier_name(carrier).to_string(),
            dir,
            peer,
            kind: kind.to_string(),
            bytes: bytes as u64,
            count: 1,
        });
        while self.timeline.len() > TIMELINE {
            self.timeline.pop_front();
        }
    }

    /// Write the log to disk if it changed and the last write is old enough, or now if
    /// `force`.
    pub fn save(&mut self, now: u64, force: bool) {
        if !self.dirty || (!force && now.saturating_sub(self.last_save_ms) < SAVE_MS) {
            return;
        }
        self.last_save_ms = now;
        self.dirty = false;
        let Some(dir) = &self.dir else {
            return;
        };
        let stations: BTreeMap<String, &Station> =
            self.stations.iter().map(|(k, v)| (hex(*k), v)).collect();
        let r = serde_json::to_vec(&stations)
            .map_err(std::io::Error::other)
            .and_then(|b| crate::router::write_atomic(&dir.join("radio-stations.json"), &b))
            .and_then(|()| {
                serde_json::to_vec(&self.timeline)
                    .map_err(std::io::Error::other)
                    .and_then(|b| crate::router::write_atomic(&dir.join("radio-timeline.json"), &b))
            });
        if let Err(e) = r {
            tracing::warn!(error = %e, "could not save the radio log");
        }
    }

    /// Stations in the log.
    #[must_use]
    pub fn station_count(&self) -> usize {
        self.stations.len()
    }

    /// The log for the management UI: stations most recently active first, and the
    /// newest `limit` timeline entries, newest first. `name` gives a node's display name
    /// where this node knows one.
    pub fn view(&self, now: u64, limit: usize, name: impl Fn(&NodeId) -> Option<String>) -> Value {
        let ago = |ms: u64| now.saturating_sub(ms) / 1000;
        let mut stations: Vec<_> = self.stations.iter().collect();
        stations.sort_by_key(|(_, s)| std::cmp::Reverse(s.last_ms()));
        let stations: Vec<Value> = stations
            .into_iter()
            .map(|(id, s)| {
                json!({
                    "peer": hex(*id),
                    "name": name(id),
                    "status": s.status(),
                    "carriers": s.carriers,
                    "last_link": s.last_link,
                    "first_ms": s.first_ms,
                    "first_s": ago(s.first_ms),
                    "last_heard_ms": s.last_rx_ms,
                    "last_heard_s": s.last_rx_ms.map(ago),
                    "last_sent_ms": s.last_tx_ms,
                    "last_sent_s": s.last_tx_ms.map(ago),
                    "last_confirmed_ms": s.last_confirmed_ms,
                    "frames_received": s.frames_rx,
                    "frames_sent": s.frames_tx,
                    "overheard": s.overheard,
                    "bundles_received": s.bundles_rx,
                    "bundles_sent": s.bundles_tx,
                    "confirmed": s.confirmed,
                })
            })
            .collect();
        let timeline: Vec<Value> = self
            .timeline
            .iter()
            .rev()
            .take(limit)
            .map(|e| {
                let peer = e.peer.as_deref();
                let peer_name = peer
                    .and_then(am_host::util::unhex::<16>)
                    .and_then(|p| name(&NodeId(p)));
                json!({
                    "at_ms": e.at_ms,
                    "last_ms": e.last_ms,
                    "ago_s": ago(e.last_ms),
                    "link": e.link,
                    "carrier": e.carrier,
                    "dir": e.dir,
                    "peer": peer,
                    "name": peer_name,
                    "kind": e.kind,
                    "bytes": e.bytes,
                    "count": e.count,
                })
            })
            .collect();
        json!({
            "stations": stations,
            "timeline": timeline,
            "timeline_kept": self.timeline.len(),
            "timeline_limit": TIMELINE,
            "stations_limit": STATIONS,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: NodeId = NodeId([1; 16]);
    const B: NodeId = NodeId([2; 16]);
    const R: CarrierClass = CarrierClass::Amateur;

    fn status(log: &RadioLog, p: NodeId) -> &'static str {
        log.stations[&p].status()
    }

    #[test]
    fn stations_climb_from_heard_to_confirmed() {
        let mut log = RadioLog::new(None);
        log.heard(1_000, "kiss0", R, A, Dir::Received, false, "ident", 80);
        assert_eq!(status(&log, A), "heard");
        log.sent(2_000, "kiss0", R, Some(B), "hello", 60);
        assert_eq!(status(&log, B), "called");
        log.heard(3_000, "kiss0", R, A, Dir::Received, true, "hello", 60);
        assert_eq!(status(&log, A), "two-way");
        log.sent(4_000, "kiss0", R, Some(A), "bundle", 300);
        log.confirmed(5_000, A);
        assert_eq!(status(&log, A), "confirmed");
        let s = &log.stations[&A];
        assert_eq!((s.frames_rx, s.frames_tx, s.bundles_tx), (2, 1, 1));
    }

    #[test]
    fn overheard_counts_apart_and_never_makes_two_way() {
        let mut log = RadioLog::new(None);
        log.heard(1_000, "lora0", R, A, Dir::Overheard, false, "bundle", 200);
        let s = &log.stations[&A];
        assert_eq!((s.overheard, s.frames_rx, s.bundles_rx), (1, 0, 0));
        assert_eq!(status(&log, A), "heard");
    }

    #[test]
    fn repeats_fold_and_the_timeline_is_bounded() {
        let mut log = RadioLog::new(None);
        for i in 0..5 {
            log.sent(i * 1_000, "kiss0", R, None, "ident", 80);
        }
        assert_eq!(log.timeline.len(), 1);
        assert_eq!(log.timeline[0].count, 5);
        assert_eq!(log.timeline[0].bytes, 400);
        // A gap longer than the merge window starts a new entry.
        log.sent(4_000 + MERGE_MS + 1, "kiss0", R, None, "ident", 80);
        assert_eq!(log.timeline.len(), 2);
        for i in 0..(TIMELINE as u64 + 10) {
            let p = NodeId([(i % 2) as u8 + 3; 16]);
            log.heard(
                MERGE_MS * 2 + i,
                "kiss0",
                R,
                p,
                Dir::Received,
                false,
                "ident",
                80,
            );
        }
        assert_eq!(log.timeline.len(), TIMELINE);
        let v = log.view(MERGE_MS * 3, 50, |_| None);
        assert_eq!(v["timeline"].as_array().unwrap().len(), 50);
    }

    #[test]
    fn the_log_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("am-radiolog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut log = RadioLog::new(Some(&dir));
        log.heard(1_000, "kiss0", R, A, Dir::Received, true, "hello", 60);
        log.save(1_000, true);
        let back = RadioLog::new(Some(&dir));
        assert_eq!(back.station_count(), 1);
        assert_eq!(back.stations[&A].status(), "two-way");
        assert_eq!(back.timeline.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
