//! # am-rig
//!
//! Control of a real transceiver for HF and VHF links, and contact logs for operators.
//!
//! - [`Rigctld`]: a client for Hamlib's `rigctld` network protocol (plain text over
//!   TCP, port 4532 by default).
//! - [`Flrig`]: a client for FLRig's XML-RPC interface (HTTP, port 12345 by default).
//! - [`check_dial`]: read the rig back before keying up, and refuse if it is not on the
//!   expected frequency and mode, or outside every segment the active licence profile
//!   and band plan allow. Law-aware routing then works from what the rig reports, not
//!   only from what the configuration claims.
//! - [`adif`]: write link contacts as ADIF records for logging programs.
//!
//! Hamlib's `rigctld` and FLRig are GPL programs; this crate talks to them across a
//! process boundary and links neither. OmniRig (a Windows COM server) is not supported.
//!
//! The clients are blocking with timeouts; async drivers call them from a blocking
//! task.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod adif;
mod flrig;
mod rigctld;

pub use flrig::Flrig;
pub use rigctld::Rigctld;

use std::fmt;

/// A failure talking to a rig.
#[derive(Debug)]
pub enum RigError {
    /// Network or I/O failure.
    Io(std::io::Error),
    /// The rig control program answered with an error.
    Refused(String),
    /// An answer that could not be understood.
    Protocol(String),
}

impl fmt::Display for RigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "rig control I/O: {e}"),
            Self::Refused(m) => write!(f, "rig control refused: {m}"),
            Self::Protocol(m) => write!(f, "rig control protocol: {m}"),
        }
    }
}

impl std::error::Error for RigError {}

impl From<std::io::Error> for RigError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// What a rig control program can do for a link driver.
pub trait Rig {
    /// The dial frequency of the active VFO, in hertz.
    fn frequency(&mut self) -> Result<u64, RigError>;
    /// Tune the active VFO.
    fn set_frequency(&mut self, hz: u64) -> Result<(), RigError>;
    /// The mode name as the program reports it (for example `USB`, `PKTUSB`, `FM`).
    fn mode(&mut self) -> Result<String, RigError>;
    /// Set the mode, by the name the program uses for it.
    fn set_mode(&mut self, mode: &str) -> Result<(), RigError>;
    /// Key or unkey the transmitter.
    fn set_ptt(&mut self, on: bool) -> Result<(), RigError>;
    /// Whether the transmitter is keyed, so a driver can wait for a transmission to
    /// end before it retunes.
    fn ptt(&mut self) -> Result<bool, RigError>;
}

/// A band segment, inclusive, in hertz.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    /// Lowest frequency.
    pub low_hz: u64,
    /// Highest frequency.
    pub high_hz: u64,
}

/// What a link expects of the rig before it transmits.
#[derive(Debug, Clone)]
pub struct DialPlan {
    /// The dial frequency the link tuned, in hertz.
    pub dial_hz: u64,
    /// How far the dial may be from it, in hertz (rigs round to their tuning step).
    pub tolerance_hz: u64,
    /// The occupied signal, as offsets from the dial in hertz (for an upper-sideband
    /// data mode, for example 300 to 2,700).
    pub signal_hz: (i64, i64),
    /// Mode names the link accepts, compared without regard to case. Empty: any.
    pub modes: Vec<String>,
    /// Segments the active licence profile and band plan allow for this traffic.
    pub allowed: Vec<Segment>,
}

/// Why a transmission was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The rig could not be read; never transmit blind.
    Unreadable(String),
    /// The dial is not where the link tuned it.
    OffFrequency {
        /// Expected dial, Hz.
        expected_hz: u64,
        /// Dial read back, Hz.
        actual_hz: u64,
    },
    /// The rig is in a mode the link does not use.
    WrongMode(String),
    /// The occupied signal would fall outside every allowed segment.
    OutsideAllowed {
        /// Lowest frequency the signal occupies, Hz.
        low_hz: u64,
        /// Highest, Hz.
        high_hz: u64,
    },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(e) => write!(f, "rig could not be read back: {e}"),
            Self::OffFrequency {
                expected_hz,
                actual_hz,
            } => write!(f, "rig dial at {actual_hz} Hz, expected {expected_hz} Hz"),
            Self::WrongMode(m) => write!(f, "rig in mode {m}"),
            Self::OutsideAllowed { low_hz, high_hz } => write!(
                f,
                "signal {low_hz}-{high_hz} Hz is outside every allowed segment"
            ),
        }
    }
}

/// Read the rig back and decide whether the link may transmit now. Returns the dial
/// frequency read. Any failure to read the rig refuses: a link never transmits blind.
pub fn check_dial(rig: &mut dyn Rig, plan: &DialPlan) -> Result<u64, Refusal> {
    let hz = rig
        .frequency()
        .map_err(|e| Refusal::Unreadable(e.to_string()))?;
    if hz.abs_diff(plan.dial_hz) > plan.tolerance_hz {
        return Err(Refusal::OffFrequency {
            expected_hz: plan.dial_hz,
            actual_hz: hz,
        });
    }
    if !plan.modes.is_empty() {
        let mode = rig.mode().map_err(|e| Refusal::Unreadable(e.to_string()))?;
        if !plan.modes.iter().any(|m| m.eq_ignore_ascii_case(&mode)) {
            return Err(Refusal::WrongMode(mode));
        }
    }
    let low = hz.saturating_add_signed(plan.signal_hz.0);
    let high = hz.saturating_add_signed(plan.signal_hz.1);
    if !plan
        .allowed
        .iter()
        .any(|s| s.low_hz <= low && high <= s.high_hz)
    {
        return Err(Refusal::OutsideAllowed {
            low_hz: low,
            high_hz: high,
        });
    }
    Ok(hz)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        hz: Option<u64>,
        mode: &'static str,
    }

    impl Rig for Fake {
        fn frequency(&mut self) -> Result<u64, RigError> {
            self.hz.ok_or_else(|| RigError::Refused("no rig".into()))
        }
        fn set_frequency(&mut self, hz: u64) -> Result<(), RigError> {
            self.hz = Some(hz);
            Ok(())
        }
        fn mode(&mut self) -> Result<String, RigError> {
            Ok(self.mode.into())
        }
        fn set_mode(&mut self, _mode: &str) -> Result<(), RigError> {
            Ok(())
        }
        fn set_ptt(&mut self, _on: bool) -> Result<(), RigError> {
            Ok(())
        }
        fn ptt(&mut self) -> Result<bool, RigError> {
            Ok(false)
        }
    }

    fn plan(dial_hz: u64) -> DialPlan {
        DialPlan {
            dial_hz,
            tolerance_hz: 10,
            signal_hz: (300, 2_700),
            modes: vec!["PKTUSB".into(), "USB".into()],
            // An unattended data segment on 20 m (illustrative).
            allowed: vec![Segment {
                low_hz: 14_101_000,
                high_hz: 14_112_000,
            }],
        }
    }

    #[test]
    fn on_frequency_in_segment_passes() {
        let mut r = Fake {
            hz: Some(14_105_000),
            mode: "pktusb",
        };
        assert_eq!(check_dial(&mut r, &plan(14_105_000)), Ok(14_105_000));
    }

    #[test]
    fn refusals() {
        let mut r = Fake {
            hz: None,
            mode: "USB",
        };
        assert!(matches!(
            check_dial(&mut r, &plan(14_105_000)),
            Err(Refusal::Unreadable(_))
        ));
        let mut r = Fake {
            hz: Some(14_106_000),
            mode: "USB",
        };
        assert!(matches!(
            check_dial(&mut r, &plan(14_105_000)),
            Err(Refusal::OffFrequency { .. })
        ));
        let mut r = Fake {
            hz: Some(14_105_000),
            mode: "LSB",
        };
        assert_eq!(
            check_dial(&mut r, &plan(14_105_000)),
            Err(Refusal::WrongMode("LSB".into()))
        );
        // Dial inside the segment, but the signal spills over its top edge.
        let mut r = Fake {
            hz: Some(14_110_000),
            mode: "USB",
        };
        assert_eq!(
            check_dial(&mut r, &plan(14_110_000)),
            Err(Refusal::OutsideAllowed {
                low_hz: 14_110_300,
                high_hz: 14_112_700
            })
        );
    }
}
