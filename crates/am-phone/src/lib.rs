//! # am-phone
//!
//! The shared core of the AegisMANET phone app. iOS (Swift) and Android (Kotlin) call it
//! through bindings that UniFFI generates; the apps keep Bluetooth, key storage,
//! notifications and the UI native. See docs/design/phone-app.md.
//!
//! - [`LeafClient`]: the phone side of a BLE leaf link (`am-leaf`) with an outbox, from
//!   GATT fragments in to GATT fragments out.
//! - [`frame`]: signed bundles in the live router's frame format, and its answers.
//! - [`identity`]: the phone's node key and the person identity (`am-identity`).
//! - [`qr`]: QR codes of the person's address, to show for scanning.
//!
//! The phone is a leaf: it originates and receives, never relays.

pub mod client;
pub mod frame;
pub mod identity;
pub mod qr;

pub use client::{ClientEvent, LeafClient, OutboxEntry, OutboxState, Step};
pub use frame::{LeafClass, LeafDestination, RouterAck};
pub use identity::{
    create_person, new_node_seed, node_id_of_seed, renew_device_cert, suggest_handle_name,
    NewPerson,
};
pub use qr::{qr_code, QrCode};

uniffi::setup_scaffolding!();

/// Errors the app can show.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum PhoneError {
    /// A key or seed has the wrong length or does not decode.
    BadKey,
    /// The platform gave no randomness.
    NoRandomness,
    /// A node id is not 32 hex digits.
    BadNodeId,
    /// The text is longer than its class allows.
    TooLarge {
        /// The limit in bytes.
        limit: u32,
    },
    /// The name cannot make a handle (letters and digits).
    BadName,
}

impl std::fmt::Display for PhoneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadKey => f.write_str("bad key"),
            Self::NoRandomness => f.write_str("no randomness"),
            Self::BadNodeId => f.write_str("not a 32-digit hex node id"),
            Self::TooLarge { limit } => write!(f, "longer than {limit} bytes"),
            Self::BadName => f.write_str("the name cannot make a handle"),
        }
    }
}

impl std::error::Error for PhoneError {}
