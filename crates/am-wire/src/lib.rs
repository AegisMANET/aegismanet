//! # am-wire
//!
//! Bundle format and link framing for the AegisMANET delay-tolerant mesh.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

// Placeholder: keep declared dependencies linked until real code uses them.
#[cfg(feature = "defmt")]
use defmt as _;
use heapless as _;
#[cfg(feature = "log")]
use log as _;
#[cfg(feature = "serde")]
use serde as _;

pub use am_types;

/// Placeholder for an encoded bundle header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleHeader {
    /// Delivery priority of the bundle.
    pub priority: am_types::Priority,
}
