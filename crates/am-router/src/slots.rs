//! Calling channel and working slots (issue 36), per radio link.
//!
//! A radio link whose driver can retune (its capabilities offer `slots`) has a calling
//! channel, slot 0, where idents, hellos, acks and proposals go, and a few working
//! slots. When this node has a bundle for one neighbour, it proposes a slot to it on
//! the calling channel ([`Body::Qsy`](crate::wire::Body::Qsy)); once the neighbour
//! accepts, both move there, exchange, and come back when the exchange goes quiet or
//! has held the slot long enough. The simulator showed that a pair should stick to the
//! slot it used last and send its hellos there (docs/testing/sticky-slots-ham-density.md),
//! so that is what this does.
//!
//! - **Picking a slot:** the slot last used with that neighbour, unless a proposal or
//!   acceptance overheard on the calling channel says another pair holds it; then a
//!   free slot, starting from a random one.
//! - **While on a slot:** frames for the neighbour go out there; frames for other
//!   nodes and for everyone (idents, beacons, refresh hellos) wait until the pair
//!   returns, since only the neighbour would hear them on the slot (issue 69).
//! - **Listen first:** on arriving at a slot the pair sends nothing for the listen
//!   time ([`listen_ms`]). A frame heard there from any other station means the slot
//!   is in use: the node says so to its neighbour, marks the slot busy and returns
//!   (issue 70). Users of the frequency that are not mesh stations are left to the
//!   TNC's carrier sense.
//! - **Same table:** proposals and acceptances carry a hash of the sender's slot
//!   frequencies; the router refuses a move with a station whose table differs and
//!   tells the operator (issue 70).
//! - **Held frames:** at most one copy of each (by the router's queue key); a newer
//!   copy replaces the one held (issue 69).
//! - **Not now:** a neighbour that turns a proposal down is not asked again for
//!   [`NOT_NOW_MS`]; the frames go on the calling channel.
//! - **No answer:** after [`ASK_MS`] the frames go out on the calling channel after
//!   all, and the neighbour is not asked again for [`NO_QSY_MS`] (it may run a router
//!   that predates slots, which drops the proposal as an unknown frame kind).
//! - **Back:** after [`idle_ms`] without a frame either way, or the stint's hold time
//!   on the slot, the node says so on the slot and returns; the neighbour returns on
//!   that word or on its own timer. The hold time is [`HOLD_MS`], or longer (up to
//!   [`MAX_HOLD_MS`]) when the router has more queued for the neighbour than fits
//!   (issue 69).
//! - **Calling channel first:** after a stint on a slot the node turns down
//!   proposals for half as long as the stint lasted, so that proposals, however
//!   many, keep it on the calling channel at least a third of the time (issue 67).
//!   Its own proposals are not held back. Proposals and acceptances to this node
//!   count only when sealed by their sender; the router checks that before they get
//!   here. An overheard one only marks a slot busy for [`BUSY_MS`].
//!
//! This module only decides. The router sends the frames and the driver retunes
//! ([`am_host::forwarder::Action::Tune`]). Slots are fixed channels from the driver's
//! configuration, chosen by listening, not a hopping pattern.

use std::collections::{BTreeMap, VecDeque};

use am_types::NodeId;

/// How long to wait for an answer to a proposal.
pub const ASK_MS: u64 = 15_000;
/// How long a neighbour that did not answer is not asked again.
pub const NO_QSY_MS: u64 = 10 * 60_000;
/// Longest a pair holds a slot in one go: well inside the time after which a silent
/// contact is dropped (three 30 s hello refreshes and 10 s), since other neighbours
/// hear nothing from this node meanwhile.
pub const HOLD_MS: u64 = 60_000;
/// Longest stint the router may ask for when much is queued for the neighbour (see
/// [`Slots::set_hold`]). A bundle that does not finish in one stint carries on in the
/// next with the pieces the neighbour lacks.
pub const MAX_HOLD_MS: u64 = 2 * HOLD_MS;
/// How long a neighbour that said "not now" is not asked again.
pub const NOT_NOW_MS: u64 = HOLD_MS;
/// How long an overheard proposal or acceptance marks a slot busy: the longest stint.
pub const BUSY_MS: u64 = MAX_HOLD_MS;
/// Most frames waiting for a slot exchange or for the return to the calling channel.
pub const HELD: usize = 64;

/// How long a pair stays on its slot with nothing sent or heard: eight full frames at
/// the link's rate, at least 20 s (a 1200 bit/s channel with 240-byte frames).
#[must_use]
pub fn idle_ms(mtu: usize, bitrate_bps: u32) -> u64 {
    let frame_ms = if bitrate_bps == 0 {
        0
    } else {
        (mtu as u64 * 8 * 1000) / u64::from(bitrate_bps)
    };
    (8 * frame_ms).max(20_000)
}

/// How long a pair listens on a slot before sending there: two full frames at the
/// link's rate, from 1 s to 5 s.
#[must_use]
pub fn listen_ms(mtu: usize, bitrate_bps: u32) -> u64 {
    let frame_ms = if bitrate_bps == 0 {
        0
    } else {
        (mtu as u64 * 8 * 1000) / u64::from(bitrate_bps)
    };
    (2 * frame_ms).clamp(1_000, 5_000)
}

/// What the router should do with a frame it wants to send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// Send it now, where the link is.
    Now,
    /// Keep it (see [`Slots::hold`]) and try again after the next change.
    Hold,
    /// Keep it, and propose `slot` to the frame's recipient on the calling channel.
    Ask(u8),
}

/// What the router should do after an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Send a `Qsy` frame to `to`.
    Say {
        /// Recipient.
        to: NodeId,
        /// Slot named.
        slot: u8,
        /// Acceptance.
        ok: bool,
    },
    /// Retune the link.
    Tune(u8),
    /// Offer the held frames again.
    Flush,
}

/// A frame waiting for a slot exchange or for the return to the calling channel,
/// kept in whatever form the router sends it from.
#[derive(Debug, Clone)]
pub struct Held<T> {
    /// Recipient (`None`: everyone).
    pub to: Option<NodeId>,
    /// The frame.
    pub frame: T,
    /// A held frame with the same key is replaced by this one, so that only one copy
    /// of each waits.
    pub key: Option<u64>,
}

/// Slot state for one link.
#[derive(Debug)]
pub struct Slots<T> {
    me: NodeId,
    count: u8,
    idle_ms: u64,
    /// Where the link is: 0, or the slot of the current pair.
    here: u8,
    /// The neighbour this node is on a slot with, since when, and the last frame
    /// either way.
    pair: Option<(NodeId, u64, u64)>,
    /// An open proposal: to whom, which slot, when.
    asking: Option<(NodeId, u8, u64)>,
    /// The slot last used with each neighbour.
    sticky: BTreeMap<NodeId, u8>,
    /// Neighbours that did not answer, until when.
    no_qsy: BTreeMap<NodeId, u64>,
    /// Slots other pairs hold, until when (index 0 unused).
    busy: Vec<u64>,
    held: VecDeque<Held<T>>,
    rng: u64,
    /// Proposals are turned down until then: a stint on a slot ended recently.
    calling_until: u64,
    /// The current stint's hold time.
    hold_ms: u64,
    /// How long to listen on a slot before sending there.
    listen_ms: u64,
    /// Listening on the slot until then.
    listen_until: Option<u64>,
}

impl<T> Slots<T> {
    /// State for this node (`me`) on a link with `count` working slots (1 or more) and
    /// the given idle time.
    #[must_use]
    pub fn new(me: NodeId, count: u8, idle_ms: u64, seed: u64) -> Self {
        Self {
            me,
            count,
            idle_ms,
            here: 0,
            pair: None,
            asking: None,
            sticky: BTreeMap::new(),
            no_qsy: BTreeMap::new(),
            busy: vec![0; usize::from(count) + 1],
            held: VecDeque::new(),
            rng: seed | 1,
            calling_until: 0,
            hold_ms: HOLD_MS,
            listen_ms: 0,
            listen_until: None,
        }
    }

    /// Change the number of slots (the driver reported new capabilities). Anything in
    /// progress carries on if its slot still exists.
    pub fn set_count(&mut self, count: u8, idle_ms: u64) {
        self.count = count;
        self.idle_ms = idle_ms;
        self.busy.resize(usize::from(count) + 1, 0);
        self.sticky.retain(|_, s| *s <= count);
    }

    /// Working slots.
    #[must_use]
    pub const fn count(&self) -> u8 {
        self.count
    }

    /// Where the link is now: 0 for the calling channel.
    #[must_use]
    pub const fn here(&self) -> u8 {
        self.here
    }

    /// The neighbour this node is on a slot with.
    #[must_use]
    pub fn pair(&self) -> Option<NodeId> {
        self.pair.map(|p| p.0)
    }

    /// Frames waiting.
    #[must_use]
    pub fn held_count(&self) -> usize {
        self.held.len()
    }

    /// Decide about a frame to `to` (`None`: everyone). `bulk` frames (bundles and
    /// their pieces) are worth moving for; others go on the calling channel.
    pub fn gate(&mut self, now: u64, to: Option<NodeId>, bulk: bool) -> Gate {
        if let Some((p, _, _)) = self.pair {
            return if to == Some(p) && self.listen_until.is_none() {
                Gate::Now
            } else {
                Gate::Hold
            };
        }
        let Some(peer) = to else { return Gate::Now };
        if !bulk {
            return Gate::Now;
        }
        if let Some((p, _, _)) = self.asking {
            // One proposal at a time; frames for that neighbour wait for its answer,
            // others go now.
            return if p == peer { Gate::Hold } else { Gate::Now };
        }
        if self.no_qsy.get(&peer).is_some_and(|&t| now < t) {
            return Gate::Now;
        }
        let slot = self.pick(now, peer);
        self.asking = Some((peer, slot, now));
        Gate::Ask(slot)
    }

    /// Keep a frame the gate held. A held frame with the same key is replaced in its
    /// place. The oldest goes if too many wait; it is returned (as is a replaced one).
    pub fn hold(&mut self, h: Held<T>) -> Option<Held<T>> {
        if let Some(k) = h.key {
            if let Some(old) = self.held.iter_mut().find(|o| o.key == Some(k)) {
                return Some(std::mem::replace(old, h));
            }
        }
        self.held.push_back(h);
        (self.held.len() > HELD)
            .then(|| self.held.pop_front())
            .flatten()
    }

    /// The frames held, oldest first.
    pub fn held(&self) -> impl Iterator<Item = &Held<T>> {
        self.held.iter()
    }

    /// Hold the current (or next) stint on a slot for `ms`, between [`HOLD_MS`] and
    /// [`MAX_HOLD_MS`]: the router asks for longer when it has more queued for the
    /// neighbour than [`HOLD_MS`] of airtime.
    pub fn set_hold(&mut self, ms: u64) {
        self.hold_ms = ms.clamp(HOLD_MS, MAX_HOLD_MS);
    }

    /// Listen this long on a slot before sending there (see [`listen_ms`]).
    pub fn set_listen(&mut self, ms: u64) {
        self.listen_ms = ms;
    }

    /// Still listening on the slot before sending.
    #[must_use]
    pub const fn listening(&self) -> bool {
        self.listen_until.is_some()
    }

    /// Do not move with `peer` for [`NO_QSY_MS`] (its slot table differs).
    pub fn refuse(&mut self, now: u64, peer: NodeId) {
        self.no_qsy.insert(peer, now + NO_QSY_MS);
        if self.asking.is_some_and(|a| a.0 == peer) {
            self.asking = None;
        }
    }

    /// The radio could not be moved to the slot: give the stint up and mark the slot
    /// busy so it is not picked again soon.
    pub fn abort(&mut self, now: u64) -> Vec<Effect> {
        if self.pair.is_none() {
            return Vec::new();
        }
        if let Some(b) = self.busy.get_mut(usize::from(self.here)) {
            *b = now + BUSY_MS;
        }
        self.back(now)
    }

    /// The current stint's hold time.
    #[must_use]
    pub const fn hold_ms(&self) -> u64 {
        self.hold_ms
    }

    /// Take the held frames, to offer them to [`Slots::gate`] again.
    pub fn take_held(&mut self) -> Vec<Held<T>> {
        self.held.drain(..).collect()
    }

    fn pick(&mut self, now: u64, peer: NodeId) -> u8 {
        let free = |s: u8, busy: &[u64]| busy[usize::from(s)] <= now;
        if let Some(&s) = self.sticky.get(&peer) {
            if s >= 1 && s <= self.count && free(s, &self.busy) {
                return s;
            }
        }
        // xorshift: only to spread pairs over the slots.
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        let n = self.count.max(1);
        let off = (self.rng % u64::from(n)) as u8;
        let at = |i: u8| 1 + (off + i) % n;
        (0..n)
            .map(at)
            .find(|&s| free(s, &self.busy))
            .unwrap_or_else(|| at(0))
    }

    /// A frame came from `from`; `to_me` when it was addressed to this node. `qsy` is
    /// its `Qsy` body, if it was one.
    pub fn heard(
        &mut self,
        now: u64,
        from: NodeId,
        to_me: bool,
        qsy: Option<(u8, bool)>,
    ) -> Vec<Effect> {
        if let Some((p, since, _)) = self.pair {
            if p == from {
                self.pair = Some((p, since, now));
            } else if self.listen_until.is_some() {
                // Another station is on this slot: it is in use. Tell the neighbour
                // here, keep off it for a while and go back.
                if let Some(b) = self.busy.get_mut(usize::from(self.here)) {
                    *b = now + BUSY_MS;
                }
                let mut out = vec![Effect::Say {
                    to: p,
                    slot: 0,
                    ok: false,
                }];
                out.extend(self.back(now));
                return out;
            }
        }
        let Some((slot, ok)) = qsy else {
            return Vec::new();
        };
        if !to_me {
            // Another pair is moving: keep off its slot for a while.
            if (1..=self.count).contains(&slot) && self.here == 0 {
                self.busy[usize::from(slot)] = now + BUSY_MS;
            }
            return Vec::new();
        }
        match (slot, ok) {
            // "Done" or "not now".
            (0, _) => {
                if self.pair.is_some_and(|p| p.0 == from) {
                    return self.back(now);
                }
                if self.asking.is_some_and(|a| a.0 == from) {
                    // "Not now": the held frames go on the calling channel, and the
                    // neighbour is not asked again for a while.
                    self.asking = None;
                    let until = self.no_qsy.get(&from).copied().unwrap_or(0);
                    self.no_qsy.insert(from, until.max(now + NOT_NOW_MS));
                    return vec![Effect::Flush];
                }
                Vec::new()
            }
            // Our proposal accepted.
            (s, true) => match self.asking {
                Some((p, want, _)) if p == from && want == s && self.pair.is_none() => {
                    self.asking = None;
                    self.join(now, from, s);
                    vec![Effect::Tune(s), Effect::Flush]
                }
                _ => Vec::new(),
            },
            // A proposal to us.
            (s, false) => {
                if s > self.count || self.pair.is_some() || now < self.calling_until {
                    return vec![Effect::Say {
                        to: from,
                        slot: 0,
                        ok: false,
                    }];
                }
                if let Some((p, _, _)) = self.asking {
                    // Both asked each other at once: the lower node id's proposal
                    // wins, so the higher one accepts and the lower one waits for that.
                    if p == from && self.me.0 < from.0 {
                        return Vec::new();
                    }
                    if p != from {
                        return vec![Effect::Say {
                            to: from,
                            slot: 0,
                            ok: false,
                        }];
                    }
                    self.asking = None;
                }
                self.join(now, from, s);
                vec![
                    Effect::Say {
                        to: from,
                        slot: s,
                        ok: true,
                    },
                    Effect::Tune(s),
                    Effect::Flush,
                ]
            }
        }
    }

    /// A frame went to `to` (`None`: everyone).
    pub fn sent(&mut self, now: u64, to: Option<NodeId>) {
        if let Some((p, since, _)) = self.pair {
            if to == Some(p) {
                self.pair = Some((p, since, now));
            }
        }
    }

    fn join(&mut self, now: u64, peer: NodeId, slot: u8) {
        self.here = slot;
        self.pair = Some((peer, now, now));
        self.listen_until = (self.listen_ms > 0).then_some(now + self.listen_ms);
        self.sticky.insert(peer, slot);
    }

    fn back(&mut self, now: u64) -> Vec<Effect> {
        if let Some((_, since, _)) = self.pair {
            self.calling_until = now + now.saturating_sub(since) / 2;
        }
        self.here = 0;
        self.pair = None;
        self.hold_ms = HOLD_MS;
        self.listen_until = None;
        vec![Effect::Tune(0), Effect::Flush]
    }

    /// Time passes: unanswered proposals give up, quiet or long pairs return.
    pub fn tick(&mut self, now: u64) -> Vec<Effect> {
        let mut out = Vec::new();
        if let (Some(t), Some((p, since, _))) = (self.listen_until, self.pair) {
            if now >= t {
                // The slot stayed quiet: the stint starts now.
                self.listen_until = None;
                self.pair = Some((p, since.max(t), now));
                out.push(Effect::Flush);
            }
        }
        if let Some((p, _, at)) = self.asking {
            if now.saturating_sub(at) >= ASK_MS {
                self.asking = None;
                self.no_qsy.insert(p, now + NO_QSY_MS);
                out.push(Effect::Flush);
            }
        }
        if let Some((p, since, last)) = self.pair {
            if now.saturating_sub(last) >= self.idle_ms || now.saturating_sub(since) >= self.hold_ms
            {
                out.push(Effect::Say {
                    to: p,
                    slot: 0,
                    ok: false,
                });
                out.extend(self.back(now));
            }
        }
        self.no_qsy.retain(|_, t| *t > now);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: NodeId = NodeId([1; 16]);
    const B: NodeId = NodeId([2; 16]);
    const C: NodeId = NodeId([3; 16]);

    fn slots(me: NodeId) -> Slots<&'static str> {
        Slots::new(me, 4, 20_000, 7)
    }

    #[test]
    fn a_pair_moves_exchanges_and_comes_back() {
        let mut a = slots(A);
        let mut b = slots(B);
        // A has a bundle for B: it asks, holding the bundle.
        let Gate::Ask(s) = a.gate(0, Some(B), true) else {
            panic!("should ask")
        };
        assert!((1..=4).contains(&s));
        assert!(a
            .hold(Held {
                to: Some(B),
                frame: "bundle",
                key: None,
            })
            .is_none());
        // Small frames and frames for others still go on the calling channel.
        assert_eq!(a.gate(0, Some(B), false), Gate::Now);
        assert_eq!(a.gate(0, Some(C), true), Gate::Now);
        // B accepts and moves.
        let e = b.heard(100, A, true, Some((s, false)));
        assert_eq!(
            e,
            vec![
                Effect::Say {
                    to: A,
                    slot: s,
                    ok: true
                },
                Effect::Tune(s),
                Effect::Flush
            ]
        );
        assert_eq!(b.here(), s);
        // A hears the acceptance, moves and sends what it held.
        assert_eq!(
            a.heard(200, B, true, Some((s, true))),
            vec![Effect::Tune(s), Effect::Flush]
        );
        assert_eq!(a.take_held().len(), 1);
        assert_eq!(a.gate(200, Some(B), true), Gate::Now);
        assert_eq!(
            a.gate(200, None, false),
            Gate::Hold,
            "frames for everyone wait for the calling channel"
        );
        assert_eq!(a.gate(200, Some(C), false), Gate::Hold, "others wait");
        // Quiet: A says done and returns; B returns on that word.
        a.sent(1_000, Some(B));
        assert!(a.tick(15_000).is_empty());
        let e = a.tick(21_000);
        assert_eq!(
            e[0],
            Effect::Say {
                to: B,
                slot: 0,
                ok: false
            }
        );
        assert_eq!(&e[1..], &[Effect::Tune(0), Effect::Flush]);
        assert_eq!(a.here(), 0);
        assert_eq!(
            b.heard(21_100, A, true, Some((0, false))),
            vec![Effect::Tune(0), Effect::Flush]
        );
        // Sticky: next time A proposes the same slot.
        assert_eq!(a.gate(30_000, Some(B), true), Gate::Ask(s));
    }

    #[test]
    fn no_answer_falls_back_to_the_calling_channel() {
        let mut a = slots(A);
        assert!(matches!(a.gate(0, Some(B), true), Gate::Ask(_)));
        assert_eq!(a.gate(1, Some(B), true), Gate::Hold);
        assert_eq!(a.tick(ASK_MS), vec![Effect::Flush]);
        // Not asked again for a while: frames go on the calling channel.
        assert_eq!(a.gate(ASK_MS + 1, Some(B), true), Gate::Now);
        assert!(matches!(
            a.gate(ASK_MS + NO_QSY_MS + 1, Some(B), true),
            Gate::Ask(_)
        ));
    }

    #[test]
    fn overheard_moves_mark_slots_busy() {
        let mut a = Slots::<()>::new(A, 2, 20_000, 3);
        a.heard(0, B, false, Some((1, true)));
        a.heard(0, C, false, Some((2, false)));
        // Both busy: it still has to pick one.
        assert!(matches!(a.gate(1, Some(B), true), Gate::Ask(1 | 2)));
        let mut a = Slots::<()>::new(A, 2, 20_000, 3);
        a.heard(0, B, false, Some((1, true)));
        assert_eq!(a.gate(1, Some(C), true), Gate::Ask(2));
    }

    #[test]
    fn crossing_proposals_settle_on_the_lower_id() {
        let mut a = slots(A);
        let mut b = slots(B);
        let Gate::Ask(sa) = a.gate(0, Some(B), true) else {
            panic!()
        };
        let Gate::Ask(sb) = b.gate(0, Some(A), true) else {
            panic!()
        };
        // A (lower) ignores B's proposal; B accepts A's.
        assert!(a.heard(10, B, true, Some((sb, false))).is_empty());
        let e = b.heard(10, A, true, Some((sa, false)));
        assert_eq!(
            e[0],
            Effect::Say {
                to: A,
                slot: sa,
                ok: true
            }
        );
        assert_eq!(
            a.heard(20, B, true, Some((sa, true))),
            vec![Effect::Tune(sa), Effect::Flush]
        );
        assert_eq!((a.here(), b.here()), (sa, sa));
    }

    #[test]
    fn a_busy_node_declines() {
        let mut b = slots(B);
        b.heard(0, A, true, Some((1, false)));
        assert_eq!(
            b.heard(1, C, true, Some((2, false))),
            vec![Effect::Say {
                to: C,
                slot: 0,
                ok: false
            }]
        );
        let mut c = slots(C);
        assert!(matches!(c.gate(0, Some(B), true), Gate::Ask(_)));
        assert_eq!(c.heard(5, B, true, Some((0, false))), vec![Effect::Flush]);
        assert_eq!(c.here(), 0);
    }

    #[test]
    fn after_a_stint_on_a_slot_proposals_wait_half_as_long() {
        let mut b = slots(B);
        let no = |to| {
            vec![Effect::Say {
                to,
                slot: 0,
                ok: false,
            }]
        };
        // A takes B to slot 1 at 0, and B comes back at its hold limit.
        assert_eq!(b.heard(0, A, true, Some((1, false))).len(), 3);
        b.heard(HOLD_MS - 1, A, true, None);
        assert!(b.tick(HOLD_MS).contains(&Effect::Tune(0)));
        // Proposals from anyone are turned down for half the stint...
        assert_eq!(b.heard(HOLD_MS + 1, A, true, Some((1, false))), no(A));
        assert_eq!(
            b.heard(HOLD_MS + HOLD_MS / 2 - 1, C, true, Some((2, false))),
            no(C)
        );
        // ...and taken after that.
        assert_eq!(
            b.heard(HOLD_MS + HOLD_MS / 2, C, true, Some((2, false)))
                .len(),
            3
        );
        assert_eq!(b.here(), 2);
    }

    #[test]
    fn idle_time_scales_with_the_link() {
        assert_eq!(idle_ms(240, 1200), 20_000);
        assert_eq!(idle_ms(240, 300), 51_200);
        assert_eq!(idle_ms(240, 0), 20_000);
    }

    #[test]
    fn held_frames_keep_one_copy_per_key() {
        let mut a = slots(A);
        let h = |frame, key| Held {
            to: Some(B),
            frame,
            key,
        };
        assert!(a.hold(h("bundle 1", Some(7))).is_none());
        assert!(a.hold(h("ident", Some(9))).is_none());
        // A second copy of the bundle replaces the first in its place.
        let old = a.hold(h("bundle 1 again", Some(7))).unwrap();
        assert_eq!(old.frame, "bundle 1");
        assert!(a.hold(h("ack", None)).is_none());
        assert!(
            a.hold(h("ack", None)).is_none(),
            "unkeyed frames are all kept"
        );
        let held: Vec<_> = a.take_held().into_iter().map(|h| h.frame).collect();
        assert_eq!(held, vec!["bundle 1 again", "ident", "ack", "ack"]);
    }

    #[test]
    fn a_stint_holds_longer_when_asked_within_the_ceiling() {
        let mut a = slots(A);
        let Gate::Ask(s) = a.gate(0, Some(B), true) else {
            panic!("should ask")
        };
        a.heard(100, B, true, Some((s, true)));
        a.set_hold(10 * MAX_HOLD_MS);
        assert_eq!(a.hold_ms(), MAX_HOLD_MS);
        // Busy all along: the stint ends at the ceiling, not at HOLD_MS.
        for t in (1_000..MAX_HOLD_MS).step_by(5_000) {
            a.sent(t, Some(B));
            assert!(a.tick(t).is_empty(), "at {t}");
        }
        assert!(a.tick(MAX_HOLD_MS + 100).contains(&Effect::Tune(0)));
        // The next stint starts from the default again.
        assert_eq!(a.hold_ms(), HOLD_MS);
        a.set_hold(1);
        assert_eq!(a.hold_ms(), HOLD_MS);
    }

    #[test]
    fn a_pair_listens_before_sending_and_leaves_a_busy_slot() {
        let mut a = slots(A);
        a.set_listen(2_000);
        let Gate::Ask(s) = a.gate(0, Some(B), true) else {
            panic!("should ask")
        };
        assert_eq!(
            a.heard(100, B, true, Some((s, true))),
            vec![Effect::Tune(s), Effect::Flush]
        );
        assert!(a.listening());
        assert_eq!(
            a.gate(500, Some(B), true),
            Gate::Hold,
            "quiet while listening"
        );
        // Quiet slot: after the listen time the held frames go.
        assert_eq!(a.tick(2_100), vec![Effect::Flush]);
        assert!(!a.listening());
        assert_eq!(a.gate(2_200, Some(B), true), Gate::Now);
        a.tick(100_000);

        // Next stint: C is heard on the slot while listening.
        let mut a = slots(A);
        a.set_listen(2_000);
        let Gate::Ask(s) = a.gate(0, Some(B), true) else {
            panic!("should ask")
        };
        a.heard(100, B, true, Some((s, true)));
        let e = a.heard(500, C, false, None);
        assert_eq!(
            e,
            vec![
                Effect::Say {
                    to: B,
                    slot: 0,
                    ok: false
                },
                Effect::Tune(0),
                Effect::Flush
            ]
        );
        assert_eq!(a.here(), 0);
        // The slot is busy now: the next proposal names another one.
        a.calling_until = 0;
        let Gate::Ask(s2) = a.gate(1_000, Some(B), true) else {
            panic!("should ask")
        };
        assert_ne!(s2, s);
    }

    #[test]
    fn a_failed_retune_gives_the_slot_up_and_a_refused_peer_is_not_asked() {
        let mut a = slots(A);
        let Gate::Ask(s) = a.gate(0, Some(B), true) else {
            panic!("should ask")
        };
        a.heard(100, B, true, Some((s, true)));
        assert_eq!(a.abort(200), vec![Effect::Tune(0), Effect::Flush]);
        assert_eq!(a.here(), 0);
        assert!(a.abort(300).is_empty());
        let mut b = slots(B);
        b.refuse(0, A);
        assert_eq!(b.gate(1, Some(A), true), Gate::Now);
        assert!(matches!(b.gate(NO_QSY_MS + 1, Some(A), true), Gate::Ask(_)));
    }
}
