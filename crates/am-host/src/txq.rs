//! Each link's transmit queue (issue 63).
//!
//! The runtime, not the driver, holds what is waiting to be sent, so that it can put
//! urgent frames first, replace or withdraw frames that went stale, and see how far
//! behind a link is. A driver takes frames from it only as fast as it can send them: a
//! paced radio driver takes the next frame only when its modem is nearly done with the
//! last, so frames wait here, in priority order, and not in the modem.
//!
//! Where the band limits the duty cycle, the queue also meters airtime over the
//! regulatory window (an hour) and holds frames back once the budget is spent (issue
//! 62). Acks and SOS traffic may use all of it; control frames 90 %, everything else
//! 80 %, so that bulk traffic can never take the airtime an SOS needs.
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
/// The window a duty-cycle limit is measured over, ms (ETSI EN 300 220: one hour).
pub const DUTY_WINDOW_MS: u64 = 3_600_000;
/// Airtime is counted in buckets of this many ms.
const DUTY_BUCKET_MS: u64 = 60_000;
/// Bit rate assumed for metering a duty-cycle-limited link whose rate is unknown.
const DUTY_FALLBACK_BPS: u64 = 1200;

/// Estimated airtime of `frames` frames of `bytes` in all, ms, as the duty-cycle
/// meter counts it (an unknown bit rate is taken as 1200 bit/s).
#[must_use]
pub fn metered_air_ms(bitrate_bps: Option<u64>, bytes: usize, frames: usize) -> u64 {
    let bps = bitrate_bps.filter(|b| *b > 0).unwrap_or(DUTY_FALLBACK_BPS);
    bytes as u64 * 8 * 1000 / bps + frames as u64 * FRAME_OVERHEAD_MS
}

/// Airtime spent on one link over the last [`DUTY_WINDOW_MS`].
#[derive(Debug, Clone, Default)]
pub struct DutyMeter {
    /// (bucket start, airtime in it), oldest first.
    buckets: VecDeque<(u64, u64)>,
}

impl DutyMeter {
    fn expire(&mut self, now_ms: u64) {
        // A bucket counts until the window has passed its end, so that no frame is
        // forgotten early.
        while self
            .buckets
            .front()
            .is_some_and(|(start, _)| start + DUTY_BUCKET_MS + DUTY_WINDOW_MS <= now_ms)
        {
            self.buckets.pop_front();
        }
    }

    /// Airtime spent in the window, ms.
    pub fn used(&mut self, now_ms: u64) -> u64 {
        self.expire(now_ms);
        self.buckets.iter().map(|(_, a)| a).sum()
    }

    fn charge(&mut self, now_ms: u64, air_ms: u64) {
        let start = now_ms - now_ms % DUTY_BUCKET_MS;
        match self.buckets.back_mut() {
            Some((s, a)) if *s == start => *a += air_ms,
            _ => self.buckets.push_back((start, air_ms)),
        }
    }

    /// When the oldest airtime still counted stops counting, ms.
    fn frees_at(&self) -> Option<u64> {
        self.buckets
            .front()
            .map(|(start, _)| start + DUTY_BUCKET_MS + DUTY_WINDOW_MS)
    }
}

impl TxClass {
    /// The share of the duty-cycle budget this class may use, permille.
    const fn duty_share_permille(self) -> u64 {
        match self {
            Self::Urgent => 1000,
            Self::Control => 900,
            Self::Priority | Self::Bulk => 800,
        }
    }
}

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
    /// Units the operator flushed (issue 72).
    pub flushed: u64,
    /// Duty-cycle limit in force, permille (1000: none).
    pub duty_permille: u16,
    /// Airtime spent in the last hour, ms (counted only under a duty-cycle limit).
    pub air_used_ms: u64,
    /// Airtime allowed per hour, ms (0: no limit).
    pub air_budget_ms: u64,
    /// Frames are waiting for airtime budget; it next frees at this time, ms.
    pub budget_frees_ms: Option<u64>,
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
    flushed: u64,
    duty_permille: u16,
    meter: DutyMeter,
    /// The last pop found frames waiting but no budget for them.
    starved: bool,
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
            flushed: 0,
            duty_permille: 1000,
            meter: DutyMeter::default(),
            starved: false,
        }
    }

    /// Set the duty-cycle limit, permille (1000 or more: none).
    pub fn set_duty(&mut self, permille: u16) {
        self.duty_permille = permille.min(1000);
    }

    /// Take the airtime meter, to keep it while the link is down.
    pub fn take_meter(&mut self) -> DutyMeter {
        std::mem::take(&mut self.meter)
    }

    /// Put back a meter kept while the link was down.
    pub fn restore_meter(&mut self, m: DutyMeter) {
        self.meter = m;
    }

    fn duty_limited(&self) -> bool {
        self.duty_permille < 1000
    }

    /// Airtime allowed per window, ms, under a duty-cycle limit.
    fn budget_ms(&self) -> Option<u64> {
        self.duty_limited()
            .then(|| u64::from(self.duty_permille) * DUTY_WINDOW_MS / 1000)
    }

    /// Estimated airtime for metering, ms.
    fn metered_air_ms(&self, bytes: usize, frames: usize) -> u64 {
        metered_air_ms(self.bitrate_bps, bytes, frames)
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
        let view = self.view(0);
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

    /// Drop everything waiting (the rest of a part-sent unit too), keeping retunes.
    /// Returns the dropped units' keys, `None` for units without one (issue 72).
    pub fn flush(&mut self) -> Vec<Option<u64>> {
        let keys: Vec<_> = self
            .lanes
            .iter_mut()
            .flat_map(|l| l.drain(..))
            .map(|u| u.key)
            .collect();
        self.flushed += keys.len() as u64;
        keys
    }

    /// Retune to `slot` once everything queued so far has gone out. Units queued after
    /// this wait for the retune.
    pub fn tune(&mut self, slot: u8) {
        self.tunes.push_back((self.seq, slot));
    }

    /// The next thing for the driver at `now_ms`: the next piece of the most urgent
    /// unit (oldest first within a class, a part-sent one before any other) that may go
    /// before the next retune and that the duty-cycle budget allows, else that retune.
    /// A unit is checked against the budget whole, before its first piece.
    pub fn pop(&mut self, now_ms: u64) -> Option<TxNext> {
        let barrier = self.tunes.front().map(|&(seq, _)| seq);
        let budget = self.budget_ms();
        let used = if budget.is_some() {
            self.meter.used(now_ms)
        } else {
            0
        };
        let mut starved = false;
        for li in 0..self.lanes.len() {
            let lane = &self.lanes[li];
            let started = lane.iter().position(|u| u.next > 0);
            // Otherwise the oldest unit allowed before the next retune that the budget
            // has room for (a smaller one may pass a larger one that must wait).
            let i = started.or_else(|| {
                lane.iter().position(|u| {
                    if barrier.is_some_and(|b| u.seq > b) {
                        return false;
                    }
                    let Some(b) = budget else { return true };
                    let need = self.metered_air_ms(u.bytes(), u.left());
                    let fits = used + need <= b * u.class.duty_share_permille() / 1000;
                    starved |= !fits;
                    fits
                })
            });
            let Some(i) = i else { continue };
            let air = if budget.is_some() {
                let u = &self.lanes[li][i];
                self.metered_air_ms(u.frames[u.next].len(), 1)
            } else {
                0
            };
            let u = &mut self.lanes[li][i];
            let frame = std::mem::take(&mut u.frames[u.next]);
            u.next += 1;
            let (last, key, class) = (u.next == u.frames.len(), u.key, u.class);
            if last {
                self.lanes[li].remove(i);
                self.sent += 1;
            }
            if budget.is_some() {
                self.meter.charge(now_ms, air);
            }
            self.starved = false;
            return Some(TxNext::Frame {
                frame,
                last,
                key,
                class,
            });
        }
        self.starved = starved;
        if starved {
            // A retune behind frames still waiting for budget waits too.
            return None;
        }
        self.tunes.pop_front().map(|(_, slot)| TxNext::Tune(slot))
    }

    /// When frames that are waiting for duty-cycle budget may next go, ms (`None`
    /// when nothing waits for budget).
    #[must_use]
    pub fn budget_frees_ms(&self) -> Option<u64> {
        if self.starved {
            self.meter.frees_at()
        } else {
            None
        }
    }

    /// What is waiting, at `now_ms`.
    #[must_use]
    pub fn view(&self, now_ms: u64) -> QueueView {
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
        let mut meter = self.meter.clone();
        QueueView {
            units,
            frames,
            bytes,
            air_ms: self.airtime_ms(bytes, frames),
            oldest_ms,
            refused: self.refused,
            dropped_stale: self.dropped_stale,
            sent: self.sent,
            flushed: self.flushed,
            duty_permille: self.duty_permille,
            air_used_ms: meter.used(now_ms),
            air_budget_ms: self.budget_ms().unwrap_or(0),
            budget_frees_ms: self.budget_frees_ms(),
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
        while let Some(n) = q.pop(0) {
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
        assert!(matches!(q.pop(0), Some(TxNext::Frame { last: false, .. })));
        q.push(unit(7, TxClass::Bulk, None)).unwrap();
        q.push(unit(8, TxClass::Urgent, None)).unwrap();
        assert_eq!(q.view(0).frames, 4);
        assert_eq!(tags(&mut q), ["8", "2", "3", "7"]);
        assert_eq!(q.view(0).sent, 3);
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
        assert_eq!(q.view(0).units, 2);
        assert_eq!(tags(&mut q), ["3", "2"]);
        assert_eq!(q.view(0).dropped_stale, 1);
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
    fn a_flush_drops_every_unit_and_keeps_the_retune() {
        let mut q = TxQueue::new(None);
        q.push(unit(1, TxClass::Bulk, Some(9))).unwrap();
        q.tune(2);
        q.push(unit(2, TxClass::Urgent, None)).unwrap();
        let mut keys = q.flush();
        keys.sort();
        assert_eq!(keys, [None, Some(9)]);
        assert_eq!(q.view(0).flushed, 2);
        assert!(matches!(q.pop(0), Some(TxNext::Tune(2))));
        assert!(q.pop(0).is_none());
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
        assert!(q.view(0).air_ms > BULK_AIR_MS);
        assert!(q.push(big(TxClass::Urgent)).is_ok());
        assert_eq!(q.view(0).refused, 1);
        // The ack still goes first.
        assert!(matches!(
            q.pop(0),
            Some(TxNext::Frame {
                class: TxClass::Urgent,
                ..
            })
        ));
    }

    #[test]
    fn a_duty_cycle_budget_holds_bulk_back_but_keeps_room_for_acks() {
        // 1 % of an hour is 36 s of airtime; bulk may use 80 % of it, 28.8 s.
        let mut q = TxQueue::new(Some(1200));
        q.set_duty(10);
        let t = 10 * DUTY_WINDOW_MS;
        let frame = |c| TxUnit::new(vec![vec![0; 240]], c, None, t);
        // About 1.9 s each: 15 fit in 28.8 s.
        let mut n = 0;
        for _ in 0..20 {
            q.push(frame(TxClass::Bulk)).unwrap();
            if q.pop(t).is_some() {
                n += 1;
            }
        }
        assert_eq!(n, 15);
        let v = q.view(t);
        assert_eq!(v.units, 5);
        assert_eq!(v.air_budget_ms, 36_000);
        assert!(v.air_used_ms > 28_000 && v.air_used_ms <= 28_800, "{v:?}");
        let frees = v.budget_frees_ms.unwrap();
        assert_eq!(frees, t + DUTY_WINDOW_MS + 60_000);
        // An ack still goes, from the reserve.
        q.push(TxUnit::new(vec![vec![0; 40]], TxClass::Urgent, None, t))
            .unwrap();
        assert!(matches!(
            q.pop(t),
            Some(TxNext::Frame {
                class: TxClass::Urgent,
                ..
            })
        ));
        assert!(q.pop(t + 1000).is_none());
        // Once the window has passed, the rest goes.
        assert!(q.pop(frees).is_some());
        // The meter survives the link going down and up.
        let m = q.take_meter();
        let mut q2 = TxQueue::new(Some(1200));
        q2.set_duty(10);
        q2.restore_meter(m);
        assert!(q2.view(frees).air_used_ms > 0);
    }

    #[test]
    fn a_unit_is_checked_against_the_budget_whole() {
        let mut q = TxQueue::new(Some(1200));
        q.set_duty(1); // 3.6 s an hour, 2.88 s for bulk.
        q.push(TxUnit::new(
            vec![vec![0; 240], vec![0; 240]],
            TxClass::Bulk,
            None,
            0,
        ))
        .unwrap();
        assert!(q.pop(0).is_none(), "two pieces need about 3.8 s");
        q.push(TxUnit::new(vec![vec![0; 100]], TxClass::Bulk, None, 0))
            .unwrap();
        assert!(matches!(q.pop(0), Some(TxNext::Frame { last: true, .. })));
    }
}
