//! # dtn-core
//!
//! Heapless, sans-IO store-carry-forward engine for the AegisMANET delay-tolerant mesh.
//!
//! - [`engine`]: the engine the simulator and the firmware both drive.
//! - [`law`]: the legal envelope of a link and the admission check every bundle passes
//!   before any routing policy is consulted.
//! - [`policy`]: pluggable forwarding policies (epidemic, spray-and-wait, PRoPHET).
//! - [`store`]: fixed-capacity store with priority-aware eviction.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use am_platform as _;
use am_wire as _;
#[cfg(feature = "log")]
use log as _;

pub mod bloom;
pub mod bundle;
pub mod engine;
pub mod law;
mod list;
pub mod mode;
pub mod police;
pub mod policy;
pub mod profile;
pub mod store;

pub use bundle::{Auth, BundleId, BundleMeta, Destination, UNLIMITED_COPIES};
pub use engine::{
    Deferred, Engine, Error, Failure, Hello, Offer, Originate, Received, Tombstone, BATCH,
    CHANNELS, DEFERRED, DEFER_BASE_MS, DEFER_MAX_MS, RECEIPTS, TOMBSTONES,
};
pub use law::{
    admit, carries, envelope, envelope_in, Admission, Envelope, LegalMatrix, LegalRule,
    LinkProfile, Refusal, RegProfile,
};
pub use mode::{Declaration, ModeConfig, ModeSource, ModeState};
pub use police::{PoliceStats, Policing};
pub use policy::{Ctx, Forward, ForwardingPolicy};
pub use profile::{AirCost, RouteRule, RoutingMatrix};
