//! # am-platform
//!
//! Platform abstraction traits only: Transport, Storage, Clock, Rng, PowerState.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

// Placeholder: keep declared dependencies linked until real code uses them.
use am_crypto as _;
use am_wire as _;
#[cfg(feature = "defmt")]
use defmt as _;
#[cfg(feature = "log")]
use log as _;
#[cfg(feature = "serde")]
use serde as _;

/// A link-layer transport (radio, serial, UDP, ...).
pub trait Transport {}

/// Persistent bundle storage.
pub trait Storage {}

/// Monotonic / wall-clock time source.
pub trait Clock {
    /// Current time.
    fn now(&self) -> am_types::Timestamp;
}

/// Cryptographically secure random number source.
pub trait Rng {}

/// Battery / power-state reporting used for forwarding decisions.
pub trait PowerState {}
