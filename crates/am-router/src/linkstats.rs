//! What each link carries, for the operator (issue 72): frames and bytes by kind both
//! ways, so overhead can be set against payload; airtime sent and heard over the last
//! minute and hour; and the losses that point at a poor channel (ack time-outs,
//! resends, partial frames that never completed).
//!
//! Counters start when the router starts; a metrics scraper sees the reset.

use std::collections::{BTreeMap, VecDeque};

use serde::Serialize;
use serde_json::{json, Value};

/// Airtime is kept in buckets this long.
const BUCKET_MS: u64 = 10_000;
/// One hour of buckets.
const HOUR_MS: u64 = 3_600_000;
const MINUTE_MS: u64 = 60_000;

/// Airtime over a sliding hour, in [`BUCKET_MS`] buckets.
#[derive(Debug, Default, Clone)]
pub struct AirWindow {
    buckets: VecDeque<(u64, u64)>,
    total_ms: u64,
}

impl AirWindow {
    /// Add `ms` of airtime at `now`.
    pub fn add(&mut self, now: u64, ms: u64) {
        if ms == 0 {
            return;
        }
        self.total_ms += ms;
        let b = now / BUCKET_MS;
        match self.buckets.back_mut() {
            Some((at, v)) if *at == b => *v += ms,
            _ => self.buckets.push_back((b, ms)),
        }
        while self
            .buckets
            .front()
            .is_some_and(|(at, _)| (at + 1) * BUCKET_MS + HOUR_MS <= now)
        {
            self.buckets.pop_front();
        }
    }

    /// Airtime in the last `window_ms` (to bucket resolution).
    #[must_use]
    pub fn last(&self, now: u64, window_ms: u64) -> u64 {
        self.buckets
            .iter()
            .filter(|(at, _)| (at + 1) * BUCKET_MS + window_ms > now)
            .map(|(_, v)| v)
            .sum()
    }

    /// Airtime since the router started.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.total_ms
    }
}

/// Frames and bytes.
#[derive(Debug, Default, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct Count {
    /// Frames.
    pub frames: u64,
    /// Bytes on the link (without link-layer framing).
    pub bytes: u64,
}

/// One link's statistics.
#[derive(Debug, Default, Clone)]
pub struct LinkStats {
    /// Sent (on radio links: confirmed on air), by frame kind.
    pub sent: BTreeMap<&'static str, Count>,
    /// Heard, by frame kind (pieces as `fragment`, frames for other stations included).
    pub heard: BTreeMap<&'static str, Count>,
    /// Airtime this node used here (radio links with a known bit rate).
    pub air_sent: AirWindow,
    /// Airtime of the frames heard here, by estimate.
    pub air_heard: AirWindow,
    /// Bundles not acknowledged in time.
    pub ack_timeouts: u64,
    /// Bundles sent again in the same flight.
    pub resends: u64,
    /// Pieces sent again because a receiver reported them missing.
    pub pieces_resent: u64,
    /// Flights given up.
    pub flights_given_up: u64,
    /// Frames cut into pieces that never completed here.
    pub partials_expired: u64,
    /// Frames the driver dropped instead of sending, and the last reason.
    pub not_sent: u64,
    /// See `not_sent`.
    pub last_not_sent: Option<String>,
}

impl LinkStats {
    /// Count a unit that went out.
    pub fn sent(&mut self, now: u64, kind: &'static str, frames: usize, bytes: usize, air_ms: u64) {
        let c = self.sent.entry(kind).or_default();
        c.frames += frames as u64;
        c.bytes += bytes as u64;
        self.air_sent.add(now, air_ms);
    }

    /// Count a frame heard.
    pub fn heard(&mut self, now: u64, kind: &'static str, bytes: usize, air_ms: u64) {
        let c = self.heard.entry(kind).or_default();
        c.frames += 1;
        c.bytes += bytes as u64;
        self.air_heard.add(now, air_ms);
    }

    /// For the router's status.
    #[must_use]
    pub fn view(&self, now: u64) -> Value {
        let total = |m: &BTreeMap<&'static str, Count>| {
            m.values().fold(Count::default(), |a, c| Count {
                frames: a.frames + c.frames,
                bytes: a.bytes + c.bytes,
            })
        };
        // Bundles (whole or in pieces) are payload; everything else is overhead.
        let payload = |m: &BTreeMap<&'static str, Count>| {
            ["bundle", "batch", "fragment"]
                .iter()
                .filter_map(|k| m.get(k))
                .map(|c| c.bytes)
                .sum::<u64>()
        };
        let sent_total = total(&self.sent);
        json!({
            "sent": self.sent,
            "heard": self.heard,
            "sent_total": sent_total,
            "heard_total": total(&self.heard),
            "sent_payload_bytes": payload(&self.sent),
            "sent_overhead_bytes": sent_total.bytes - payload(&self.sent),
            "air_sent_ms": {
                "minute": self.air_sent.last(now, MINUTE_MS),
                "hour": self.air_sent.last(now, HOUR_MS),
                "total": self.air_sent.total(),
            },
            "air_heard_ms": {
                "minute": self.air_heard.last(now, MINUTE_MS),
                "hour": self.air_heard.last(now, HOUR_MS),
                "total": self.air_heard.total(),
            },
            "ack_timeouts": self.ack_timeouts,
            "resends": self.resends,
            "pieces_resent": self.pieces_resent,
            "flights_given_up": self.flights_given_up,
            "partials_expired": self.partials_expired,
            "not_sent": self.not_sent,
            "last_not_sent": self.last_not_sent,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn airtime_slides_out_of_the_minute_and_the_hour() {
        let mut w = AirWindow::default();
        w.add(0, 500);
        w.add(30_000, 700);
        assert_eq!(w.last(30_000, MINUTE_MS), 1200);
        assert_eq!(w.last(71_000, MINUTE_MS), 700);
        assert_eq!(w.last(71_000, HOUR_MS), 1200);
        w.add(HOUR_MS + 20_000, 100);
        assert_eq!(w.last(HOUR_MS + 20_000, HOUR_MS), 800);
        assert_eq!(w.total(), 1300);
    }

    #[test]
    fn overhead_is_everything_but_bundles() {
        let mut s = LinkStats::default();
        s.sent(0, "hello", 1, 60, 0);
        s.sent(0, "fragment", 2, 400, 0);
        s.sent(0, "ack", 1, 50, 0);
        let v = s.view(0);
        assert_eq!(v["sent_payload_bytes"], 400);
        assert_eq!(v["sent_overhead_bytes"], 110);
        assert_eq!(v["sent_total"]["frames"], 4);
    }
}
