//! Station identification for amateur links (issue 75).
//!
//! The callsign a link sends on air comes from the operator's declaration
//! (`[operator] callsign`, amateur mode), never from a driver setting on its own: a
//! driver may add a link-layer suffix (an AX.25 SSID) or name the callsign itself, but
//! then its base must be the operator's, or the link does not transmit.
//!
//! Link layers that carry a short callsign in every frame (AX.25: six characters, no
//! `/`) cannot carry a portable form such as `EA/W1ABC` or `W1ABC/P`. For those, and for
//! link layers with no callsign field at all, [`IdTimer`] says when to send a plain-text
//! identification frame with the full form: before the first transmission, at least
//! every [`ID_EVERY`] while transmitting, and once an exchange has been quiet for
//! [`ID_AFTER_QUIET`] (as US 47 CFR 97.119(a) and CEPT administrations ask).

use std::time::Duration;

use tokio::time::Instant;

/// Longest time between identifications while transmitting.
pub const ID_EVERY: Duration = Duration::from_secs(10 * 60);
/// An exchange counts as ended after this long without a transmission.
pub const ID_AFTER_QUIET: Duration = Duration::from_secs(30);

/// The home callsign in an operator's callsign: the `/`-separated part that holds a
/// digit and is longest (`W1ABC` in `EA/W1ABC` and `W1ABC/P`).
#[must_use]
pub fn home_call(full: &str) -> &str {
    full.split('/')
        .filter(|p| p.chars().any(|c| c.is_ascii_digit()))
        .max_by_key(|p| p.len())
        .unwrap_or(full)
}

/// Whether a driver's own callsign setting (`CALL` or `CALL-SSID`) belongs to the
/// operator's callsign: its base equals the operator's home call.
#[must_use]
pub fn matches_operator(driver_call: &str, operator: &str) -> bool {
    let base = driver_call.split('-').next().unwrap_or_default().trim();
    base.eq_ignore_ascii_case(home_call(operator))
}

/// When a link without a full callsign in every frame should identify.
#[derive(Debug, Default, Clone)]
pub struct IdTimer {
    last_id: Option<Instant>,
    last_tx: Option<Instant>,
    sent_since_id: bool,
}

impl IdTimer {
    /// A timer that has not identified yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An identification is due before the frame about to go out.
    #[must_use]
    pub fn due_before_tx(&self, now: Instant) -> bool {
        self.last_id.is_none_or(|t| now - t >= ID_EVERY)
    }

    /// When the end-of-exchange identification is due, if one is owed.
    #[must_use]
    pub fn due_at(&self) -> Option<Instant> {
        self.sent_since_id
            .then_some(self.last_tx?)
            .map(|t| t + ID_AFTER_QUIET)
    }

    /// A frame (not an identification) went out.
    pub fn note_tx(&mut self, now: Instant) {
        self.last_tx = Some(now);
        self.sent_since_id = true;
    }

    /// An identification went out.
    pub fn note_id(&mut self, now: Instant) {
        self.last_id = Some(now);
        self.sent_since_id = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_calls_and_matching() {
        assert_eq!(home_call("EA/W1ABC"), "W1ABC");
        assert_eq!(home_call("W1ABC/P"), "W1ABC");
        assert_eq!(home_call("EA4XX"), "EA4XX");
        assert!(matches_operator("w1abc-7", "EA/W1ABC"));
        assert!(matches_operator("EA4XX", "EA4XX"));
        assert!(!matches_operator("EA4YY-1", "EA4XX"));
    }

    #[test]
    fn identifies_first_every_ten_minutes_and_after_an_exchange() {
        let t0 = Instant::now();
        let mut t = IdTimer::new();
        assert!(t.due_before_tx(t0));
        assert_eq!(t.due_at(), None);
        t.note_id(t0);
        t.note_tx(t0);
        assert!(!t.due_before_tx(t0 + Duration::from_secs(60)));
        assert!(t.due_before_tx(t0 + ID_EVERY));
        assert_eq!(t.due_at(), Some(t0 + ID_AFTER_QUIET));
        t.note_id(t0 + ID_AFTER_QUIET);
        assert_eq!(t.due_at(), None);
    }
}
