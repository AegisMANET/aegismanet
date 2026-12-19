//! Shared radio channels: collisions, carrier sense, and a calling channel with
//! working slots (`[air]`).
//!
//! Without `[air]`, links never interfere (as in the ONE simulator). With it, on
//! every radio except internet and Bluetooth LE / Wi-Fi links:
//! - A frame occupies its channel for its airtime around its sender (unit disc).
//! - **Collisions.** A frame is lost at a receiver if another sender within range of
//!   that receiver was on the same channel at any time during it, hidden terminals
//!   included. Beacons are lost per listener the same way.
//! - **Half duplex.** A node can't hear while it sends, nor while it is on another
//!   channel (receiving on a working slot). It sends one frame at a time per radio.
//! - **Carrier sense** (`carrier_sense`): a sender waits while it hears its channel
//!   busy, then backs off for a random time.
//! - **Calling channel and slots** (`slots` > 0): beacons and hellos stay on the calling
//!   channel (channel 0). A pair moves its data to the first working slot that both
//!   ends hear free, after a short QSY request on the calling channel (`qsy_bytes`). It
//!   stays on that slot while the slot remains free. Both ends miss calling-channel
//!   traffic while they are on a slot.
//! - **Sticky slots** (`sticky`): a pair keeps its slot for the whole contact.
//! - **Hellos on the slot** (`hello_on_slot`): a new contact starts with a QSY request
//!   on the calling channel; both hellos and their refreshes then go on the pair's slot
//!   as directed frames.
//!
//! Hellos are taken to get through (as if retried by the link layer). They occupy the
//! channel and can cause other frames to collide.

use am_types::CarrierClass;
use serde::{Deserialize, Serialize};

use crate::config::Radio;

/// `[air]` settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelCfg {
    /// Frames that overlap at a receiver are lost.
    #[serde(default = "yes")]
    pub collisions: bool,
    /// Listen before talk.
    #[serde(default = "yes")]
    pub carrier_sense: bool,
    /// Working slots besides the calling channel; 0: one shared channel.
    #[serde(default)]
    pub slots: u8,
    /// Size of a QSY request on the calling channel, in bytes.
    #[serde(default = "twenty")]
    pub qsy_bytes: u32,
    /// Use slots on duty-cycled radios too. When false, radios with a duty-cycle limit
    /// keep one shared channel and only the others get slots.
    #[serde(default = "yes")]
    pub slots_on_duty_cycled: bool,
    /// A pair keeps its working slot for the whole contact, waiting for it when busy,
    /// rather than choosing again for every frame.
    #[serde(default)]
    pub sticky: bool,
    /// When a contact comes up, the pair calls on the calling channel (a QSY request),
    /// picks a slot and sends its hellos there as directed frames, instead of
    /// broadcasting them on the calling channel. Needs `slots` > 0.
    #[serde(default)]
    pub hello_on_slot: bool,
    /// Largest random back-off after the channel was busy, in milliseconds.
    #[serde(default = "backoff")]
    pub backoff_ms: f64,
}

fn yes() -> bool {
    true
}
fn twenty() -> u32 {
    20
}
fn backoff() -> f64 {
    500.0
}

impl ChannelCfg {
    /// Whether radio `r` shares channels (internet and BLE / Wi-Fi links do not here).
    pub fn applies(r: &Radio) -> bool {
        !matches!(r.carrier, CarrierClass::Internet | CarrierClass::Proximity)
    }
}

/// One frame on the air.
#[derive(Debug, Clone, Copy)]
pub struct Tx {
    /// Sender.
    pub sender: u32,
    /// Receiver of a directed frame; `None` for broadcasts.
    pub receiver: Option<u32>,
    /// Channel: 0 calling, 1.. working slots.
    pub ch: u8,
    /// Start and end, ms.
    pub start: u64,
    /// End, ms.
    pub end: u64,
}

/// Why a reception failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lost {
    /// Another sender in range of the receiver was on the channel.
    Collision,
    /// The receiver was sending, or on another channel.
    Deaf,
}

/// Frames on the air, per radio, kept a while after they end.
#[derive(Debug, Default)]
pub struct Air {
    per_radio: Vec<Vec<Tx>>,
}

/// Frames are kept this long after they end, longer than any frame lasts.
const KEEP_MS: u64 = 30_000;

impl Air {
    /// Empty air for `radios` radios.
    pub fn new(radios: usize) -> Self {
        Self {
            per_radio: vec![Vec::new(); radios],
        }
    }

    /// A frame starts on radio `r`.
    pub fn push(&mut self, r: usize, tx: Tx) {
        let v = &mut self.per_radio[r];
        if v.len() > 64 {
            let now = tx.start;
            v.retain(|t| t.end + KEEP_MS >= now);
        }
        v.push(tx);
    }

    /// When the channel `ch` on radio `r`, as heard where `near` says, is free again:
    /// `None` if it is free at `now`.
    pub fn busy_until(
        &self,
        r: usize,
        ch: u8,
        now: u64,
        near: impl Fn(u32) -> bool,
    ) -> Option<u64> {
        self.per_radio[r]
            .iter()
            .filter(|t| t.ch == ch && t.start <= now && t.end > now && near(t.sender))
            .map(|t| t.end)
            .max()
    }

    /// When node `x` is done sending or receiving on radio `r`: `None` if idle.
    pub fn node_busy_until(&self, r: usize, x: u32, now: u64) -> Option<u64> {
        self.per_radio[r]
            .iter()
            .filter(|t| t.start <= now && t.end > now && (t.sender == x || t.receiver == Some(x)))
            .map(|t| t.end)
            .max()
    }

    /// Whether `y` heard a frame `(sender, ch, start, end)` on radio `r`; `near_y` says
    /// which senders are in range of `y`.
    pub fn heard(
        &self,
        r: usize,
        frame: (u32, u8, u64, u64),
        y: u32,
        near_y: impl Fn(u32) -> bool,
    ) -> Result<(), Lost> {
        let (sender, ch, start, end) = frame;
        let mut lost = None;
        for t in &self.per_radio[r] {
            if t.end <= start || t.start >= end || (t.sender == sender && t.ch == ch) {
                continue;
            }
            if t.sender == y || (t.receiver == Some(y) && t.sender != sender && t.ch != ch) {
                return Err(Lost::Deaf);
            }
            if t.ch == ch && t.sender != sender && near_y(t.sender) {
                lost = Some(Lost::Collision);
            }
        }
        lost.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tx(sender: u32, receiver: Option<u32>, ch: u8, start: u64, end: u64) -> Tx {
        Tx {
            sender,
            receiver,
            ch,
            start,
            end,
        }
    }

    #[test]
    fn hidden_terminal_collides_only_near_the_receiver() {
        let mut air = Air::new(1);
        air.push(0, tx(1, Some(2), 0, 0, 100));
        air.push(0, tx(3, None, 0, 50, 150));
        // 3 is in range of 2: lost.
        assert_eq!(
            air.heard(0, (1, 0, 0, 100), 2, |z| z == 3),
            Err(Lost::Collision)
        );
        // 3 is not in range of 2: heard.
        assert_eq!(air.heard(0, (1, 0, 0, 100), 2, |_| false), Ok(()));
        // On another channel: no collision.
        let mut air = Air::new(1);
        air.push(0, tx(1, Some(2), 0, 0, 100));
        air.push(0, tx(3, None, 1, 50, 150));
        assert_eq!(air.heard(0, (1, 0, 0, 100), 2, |_| true), Ok(()));
    }

    #[test]
    fn senders_and_nodes_on_slots_are_deaf() {
        let mut air = Air::new(1);
        air.push(0, tx(1, None, 0, 0, 100));
        air.push(0, tx(2, Some(4), 0, 90, 200));
        assert_eq!(air.heard(0, (1, 0, 0, 100), 2, |_| false), Err(Lost::Deaf));
        let mut air = Air::new(1);
        air.push(0, tx(1, None, 0, 0, 100));
        air.push(0, tx(5, Some(2), 1, 20, 300));
        assert_eq!(air.heard(0, (1, 0, 0, 100), 2, |_| false), Err(Lost::Deaf));
    }

    #[test]
    fn busy_and_idle() {
        let mut air = Air::new(1);
        air.push(0, tx(1, Some(2), 0, 0, 100));
        assert_eq!(air.busy_until(0, 0, 50, |_| true), Some(100));
        assert_eq!(air.busy_until(0, 0, 50, |_| false), None);
        assert_eq!(air.busy_until(0, 1, 50, |_| true), None);
        assert_eq!(air.node_busy_until(0, 2, 50), Some(100));
        assert_eq!(air.node_busy_until(0, 2, 100), None);
    }
}
