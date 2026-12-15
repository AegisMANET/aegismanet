//! # am-leaf
//!
//! The leaf protocol: how a leaf (a phone app at first) hands bundles to an AegisMANET
//! node and fetches bundles addressed to it. It runs over BLE GATT today, and over any
//! link that carries whole frames. See docs/design/link-drivers.md.
//!
//! - [`msg`]: the messages and their CBOR encoding (version 1).
//! - [`frag`]: splitting frames into GATT-sized fragments and joining them again.
//! - [`session`]: the node side of a connection as a sans-IO state machine.
//! - [`client`]: the leaf side, the same way.
//!
//! `no_std` with `alloc`; its one dependency is `minicbor`, so the reference node
//! firmware can use the same code. The phone app uses it through its shared Rust core
//! (`am-phone`); the test vectors in [`msg`] pin the encoding for any other implementation.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod client;
pub mod frag;
pub mod msg;
pub mod session;

pub use client::{LeafEvent, LeafSession};
pub use frag::{Fragmenter, Reassembler};
pub use msg::{Bye, DecodeError, Hello, Message, Phy, Refusal};
pub use session::{Event, NodeSession};

/// Protocol version spoken by this crate.
pub const VERSION: u8 = 1;

/// Largest frame (one encoded message) carried over a leaf link, after reassembly.
pub const MAX_FRAME: usize = 4096;

/// Bytes a `Submit` or `Deliver` adds around its bundle, at most (array and type
/// header, a 64-bit cursor, a byte-string header).
pub const FRAME_OVERHEAD: usize = 16;
