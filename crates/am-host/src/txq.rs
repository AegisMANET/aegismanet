//! Each link's transmit queue (issue 63).
//!
//! The runtime, not the driver, holds what is waiting to be sent, so that it can put
//! urgent frames first, replace or withdraw frames that went stale, and see how far
//! behind a link is. A driver takes frames from it only as fast as it can send them: a
//! paced radio driver takes the next frame only when its modem is nearly done with the
//! last, so frames wait here, in priority order, and not in the modem.
//!
//! A unit is one or more frames that go out together, such as the pieces of one
//! fragmented frame: it is queued whole or refused whole, and once its first piece has
//! gone, nothing of its own class or lower goes out before its last. Only a more
//! urgent unit (an ack, an SOS) may go between its pieces, which reassembly allows.

use std::collections::VecDeque;

use serde::Serialize;

/// How urgent a unit is. Lower goes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TxClass {
    /// Acknowledgements and SOS traffic.
    Urgent,
    /// Small control frames: presence, contact, retune.
    Control,
    /// Responder traffic.
    Priority,
    /// Everything else.
    #[default]
    Bulk,
}

impl TxClass {
    /// Every class, most urgent first.
    pub const ALL: [Self; 4] = [Self::Urgent, Self::Control, Self::Priority, Self::Bulk];

    fn lane(self) -> usize {
        self as usize
    }
}

/// How much a link's queue may hold before it refuses more of a class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxLimits {
    /// Estimated airtime (ms) already queued above which bulk and responder units are
    /// refused. `None` when the link's bit rate is unknown.
    pub bulk_air_ms: Option<u64>,
    /// The same for control units.
    pub control_air_ms: Option<u64>,
    /// Bytes queued above which anything but an urgent unit is refused.
    pub bytes: usize,
    /// Bytes queued above which even an urgent unit is refused.
    pub urgent_bytes: usize,
}

impl TxLimits {
    /// Limits for a link with this bit rate (`None`: unknown, so assumed fast).
    #[must_use]
    pub fn for_bitrate(bitrate_bps: Option<u64>) -> Self {
        let slow = bitrate_bps.is_some();
        Self {
            bulk_air_ms: slow.then_some(BULK_AIR_MS),
            control_air_ms: slow.then_some(CONTROL_AIR_MS),
            bytes: 1 << 20,
            urgent_bytes: 4 << 20,
        }
    }
}

/// Queued airtime above which bulk and responder units are refused on a link with a
/// known bit rate: past this, a new bundle would wait longer than any ack time-out.
pub const BULK_AIR_MS: u64 = 30_000;
/// The same for control frames, which are small and replace each other.
pub const CONTROL_AIR_MS: u64 = 60_000;
/// Key-up and framing allowance per frame in the airtime estimate, ms.
pub const FRAME_OVERHEAD_MS: u64 = 300;

/// One or more frames that go out together.
#[derive(Debug, Clone)]
pub struct TxUnit {
    /// The frames, in order.
    pub frames: Vec<Vec<u8>>,
    /// How urgent.
    pub class: TxClass,
    /// A unit queued with the same key on the same link replaces this one, and
    /// [`TxQueue::withdraw`] removes it. The runtime reports when a keyed unit has
    /// been handed to the driver.
    pub key: Option<u64>,
    /// When it was queued, ms.
    pub queued_ms: u64,
    seq: u64,
    /// Pieces already handed to the driver.
    next: usize,
}

impl TxUnit {
    /// A unit of `frames`.
    #[must_use]
    pub fn new(frames: Vec<Vec<u8>>, class: TxClass, key: Option<u64>, queued_ms: u64) -> Self {
        Self {
            frames,
            class,
            key,
            queued_ms,
            seq: 0,
            next: 0,
        }
    }

    fn bytes(&self) -> usize {
        self.frames[self.next..].iter().map(Vec::len).sum()
    }

    fn left(&self) -> usize {
        self.frames.len() - self.next
    }
}

/// What the driver should be given next.
#[derive(Debug)]
pub enum TxNext {
    /// This frame.
    Frame {
        /// Bytes.
        frame: Vec<u8>,
        /// The unit it belongs to is done with it.
        last: bool,
        /// The unit's key.
        key: Option<u64>,
        /// The unit's class.
        class: TxClass,
    },
    /// A retune to this slot, after everything queued before it.
    Tune(u8),
}

/// A link's queue, as shown to the operator and the forwarder.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct QueueView {
    /// Units waiting.
    pub units: usize,
    /// Frames waiting.
    pub frames: usize,
    /// Bytes waiting.
    pub bytes: usize,
    /// Estimated airtime of what is waiting, ms (0 when the bit rate is unknown).
    pub air_ms: u64,
    /// When the oldest waiting unit was queued, ms (0: none waiting).
    pub oldest_ms: u64,
    /// Units refused because the queue was full, since the link came up.
    pub refused: u64,
    /// Units replaced by a newer one with the same key, or withdrawn.
    pub dropped_stale: u64,
    /// Units handed to the driver.
    pub sent: u64,
}

/// A link's transmit queue.
#[derive(Debug)]
pub struct TxQueue {
    lanes: [VecDeque<TxUnit>; 4],
    /// Retunes waiting: each goes out once every unit queued before it has.
    tunes: VecDeque<(u64, u8)>,
    seq: u64,
    bitrate_bps: Option<u64>,
    limits: TxLimits,
    refused: u64,
    dropped_stale: u64,
    sent: u64,
}

impl TxQueue {
    /// An empty queue for a link with this bit rate.
    #[must_use]
    pub fn new(bitrate_bps: Option<u64>) -> Self {
        Self {
            lanes: Default::default(),
            tunes: VecDeque::new(),
            seq: 0,
            bitrate_bps: bitrate_bps.filter(|b| *b > 0),
            limits: TxLimits::for_bitrate(bitrate_bps.filter(|b| *b > 0)),
            refused: 0,
            dropped_stale: 0,
            sent: 0,
        }
    }

    /// Estimated airtime of `bytes` in `frames` frames, ms (0 if the bit rate is
    /// unknown).
    #[must_use]
    pub fn airtime_ms(&self, bytes: usize, frames: usize) -> u64 {
        self.bitrate_bps.map_or(0, |bps| {
            bytes as u64 * 8 * 1000 / bps + frames as u64 * FRAME_OVERHEAD_MS
        })
    }

    /// Queue a unit. A queued unit with the same key is replaced: in place if it has
    /// the same class (it keeps its turn), otherwise removed. Refused if the queue holds
    /// more than the unit's class allows.
    ///
    /// # Errors
    /// Why the unit was refused.
    pub fn push(&mut self, mut unit: TxUnit) -> Result<(), String> {
        if let Some(k) = unit.key {
            for lane in &mut self.lanes {
                // A unit already part sent is left to finish.
                if let Some(i) = lane.iter().position(|u| u.key == Some(k) && u.next == 0) {
                    let old = &mut lane[i];
                    self.dropped_stale += 1;
                    if old.class == unit.class {
                        unit.seq = old.seq;
                        *old = unit;
                        return Ok(());
                    }
                    lane.remove(i);
                    break;
                }
            }
        }
        let view = self.view();
        let (air_limit, byte_limit) = match unit.class {
            TxClass::Urgent => (None, self.limits.urgent_bytes),
            TxClass::Control => (self.limits.control_air_ms, self.limits.bytes),
            TxClass::Priority | TxClass::Bulk => (self.limits.bulk_air_ms, self.limits.bytes),
        };
        if view.bytes + unit.bytes() > byte_limit || air_limit.is_some_and(|l| view.air_ms > l) {
            self.refused += 1;
            return Err(format!(
                "link queue full ({} frames, about {} s of airtime waiting)",
                view.frames,
                view.air_ms / 1000
            ));
        }
        self.seq += 1;
        unit.seq = self.seq;
        self.lanes[unit.class.lane()].push_back(unit);
        Ok(())
    }

    /// Remove the queued unit with this key, if any.
    pub fn withdraw(&mut self, key: u64) -> bool {
        for lane in &mut self.lanes {
            if let Some(i) = lane.iter().position(|u| u.key == Some(key)) {
                lane.remove(i);
                self.dropped_stale += 1;
                return true;
            }
        }
        false
    }

    /// Retune to `slot` once everything queued so far has gone out. Units queued after
    /// this wait for the retune.
    pub fn tune(&mut self, slot: u8) {
        self.tunes.push_back((self.seq, slot));
    }

    /// The next thing for the driver: the next piece of the most urgent unit (oldest
    /// first within a class, a part-sent one before any other) that may go before the
    /// next retune, else that retune.
    pub fn pop(&mut self) -> Option<TxNext> {
        let barrier = self.tunes.front().map(|&(seq, _)| seq);
        for lane in &mut self.lanes {
            let started = lane.iter().position(|u| u.next > 0);
            let i = started.or_else(|| match barrier {
                Some(b) => lane.iter().position(|u| u.seq <= b),
                None => (!lane.is_empty()).then_some(0),
            });
            let Some(i) = i else { continue };
            let u = &mut lane[i];
            let frame = std::mem::take(&mut u.frames[u.next]);
            u.next += 1;
            let (last, key, class) = (u.next == u.frames.len(), u.key, u.class);
            if last {
                lane.remove(i);
                self.sent += 1;
            }
            return Some(TxNext::Frame {
                frame,
                last,
                key,
                class,
            });
        }
        self.tunes.pop_front().map(|(_, slot)| TxNext::Tune(slot))
    }

    /// What is waiting.
    #[must_use]
    pub fn view(&self) -> QueueView {
        let units = self.lanes.iter().map(VecDeque::len).sum();
        let frames = self.lanes.iter().flatten().map(TxUnit::left).sum();
        let bytes = self.lanes.iter().flatten().map(TxUnit::bytes).sum();
        let oldest_ms = self
            .lanes
            .iter()
            .flatten()
            .map(|u| u.queued_ms)
            .min()
            .unwrap_or(0);
        QueueView {
            units,
            frames,
            bytes,
            air_ms: self.airtime_ms(bytes, frames),
            oldest_ms,
            refused: self.refused,
            dropped_stale: self.dropped_stale,
            sent: self.sent,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unit(tag: u8, class: TxClass, key: Option<u64>) -> TxUnit {
        TxUnit::new(vec![vec![tag; 10]], class, key, u64::from(tag))
    }

    fn tags(q: &mut TxQueue) -> Vec<String> {
        let mut out = Vec::new();
        while let Some(n) = q.pop() {
            out.push(match n {
                TxNext::Frame { frame, .. } => frame[0].to_string(),
                TxNext::Tune(s) => format!("tune{s}"),
            });
        }
        out
    }

    #[test]
    fn only_a_more_urgent_unit_goes_between_the_pieces_of_a_unit() {
        let mut q = TxQueue::new(None);
        q.push(TxUnit::new(
            vec![vec![1], vec![2], vec![3]],
            TxClass::Bulk,
            None,
            0,
        ))
        .unwrap();
        assert!(matches!(q.pop(), Some(TxNext::Frame { last: false, .. })));
        q.push(unit(7, TxClass::Bulk, None)).unwrap();
        q.push(unit(8, TxClass::Urgent, None)).unwrap();
        assert_eq!(q.view().frames, 4);
        assert_eq!(tags(&mut q), ["8", "2", "3", "7"]);
        assert_eq!(q.view().sent, 3);
    }

    #[test]
    fn urgent_frames_go_first_and_order_holds_within_a_class() {
        let mut q = TxQueue::new(Some(1200));
        q.push(unit(1, TxClass::Bulk, None)).unwrap();
        q.push(unit(2, TxClass::Control, None)).unwrap();
        q.push(unit(3, TxClass::Bulk, None)).unwrap();
        q.push(unit(4, TxClass::Urgent, None)).unwrap();
        q.push(unit(5, TxClass::Priority, None)).unwrap();
        assert_eq!(tags(&mut q), ["4", "2", "5", "1", "3"]);
    }

    #[test]
    fn a_newer_unit_with_the_same_key_replaces_the_queued_one_in_its_turn() {
        let mut q = TxQueue::new(None);
        q.push(unit(1, TxClass::Control, Some(7))).unwrap();
        q.push(unit(2, TxClass::Control, None)).unwrap();
        q.push(unit(3, TxClass::Control, Some(7))).unwrap();
        assert_eq!(q.view().units, 2);
        assert_eq!(tags(&mut q), ["3", "2"]);
        assert_eq!(q.view().dropped_stale, 1);
    }

    #[test]
    fn a_withdrawn_unit_never_goes_out() {
        let mut q = TxQueue::new(None);
        q.push(unit(1, TxClass::Bulk, Some(9))).unwrap();
        q.push(unit(2, TxClass::Bulk, None)).unwrap();
        assert!(q.withdraw(9));
        assert!(!q.withdraw(9));
        assert_eq!(tags(&mut q), ["2"]);
    }

    #[test]
    fn a_retune_waits_for_what_was_queued_before_it() {
        let mut q = TxQueue::new(None);
        q.push(unit(1, TxClass::Bulk, None)).unwrap();
        q.tune(3);
        q.push(unit(2, TxClass::Urgent, None)).unwrap();
        q.push(unit(4, TxClass::Control, None)).unwrap();
        q.tune(0);
        q.push(unit(5, TxClass::Urgent, None)).unwrap();
        assert_eq!(tags(&mut q), ["1", "tune3", "2", "4", "tune0", "5"]);
    }

    #[test]
    fn a_slow_link_refuses_bulk_when_backed_up_but_takes_acks() {
        let mut q = TxQueue::new(Some(1200));
        // 240-byte frames at 1200 bit/s: 1.6 s plus key-up each, about 1.9 s.
        let big = |c| TxUnit::new(vec![vec![0; 240]], c, None, 0);
        let mut n = 0;
        while q.push(big(TxClass::Bulk)).is_ok() {
            n += 1;
        }
        assert!((15..=18).contains(&n), "{n} bulk frames taken");
        assert!(q.view().air_ms > BULK_AIR_MS);
        assert!(q.push(big(TxClass::Urgent)).is_ok());
        assert_eq!(q.view().refused, 1);
        // The ack still goes first.
        assert!(matches!(
            q.pop(),
            Some(TxNext::Frame {
                class: TxClass::Urgent,
                ..
            })
        ));
    }
}
