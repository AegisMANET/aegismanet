//! The backbone gateway catalog (see `docs/design/backbone-super-nodes.md`).
//!
//! A gateway is a node with mesh radios and a working internet uplink. It publishes a
//! signed [`Record`] every few minutes while its uplink works; records expire on their
//! own, so the catalog follows gateways coming and going without anyone reporting them.
//! The [`book`] keeps every gateway's last known endpoints for much longer, so that the
//! two sides of a cut keep trying to reach each other after their records lapse.
//! Every gateway holds the whole catalog ([`Catalog`]) and keeps it in step with the
//! gateways it talks to through range-based reconciliation ([`sync`]). Radio nodes
//! never hold it.
//!
//! The crate is sans-IO and `no_std` (with `alloc`): moving messages and records over
//! TLS is the host's job.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod beacon;
pub mod book;
mod catalog;
pub mod diversity;
mod endpoint;
mod record;
pub mod seeds;
pub mod sync;
pub mod ticket;

pub use am_trust::{Credential, PublicKey, Signature, MAX_CHAIN};
pub use book::{AddressBook, BookEntry};
pub use catalog::{Catalog, Entry, Policy, Refused, DEFAULT_MAX_SKEW};
pub use endpoint::{endpoints, BadEndpoint, Endpoint, Reach};
pub use record::{
    Egress, Record, RecordBody, RecordError, MAX_ENDPOINTS, MAX_ENDPOINT_LEN, MAX_RECORD_LEN,
    MAX_REGIONS,
};
pub use seeds::{Seed, SeedList, SeedListBody, SeedsError};
pub use ticket::{Ticket, TicketBody, TicketError};

/// Unix minutes.
pub type Minutes = u32;

/// Default record validity (minutes).
pub const DEFAULT_TTL: Minutes = 30;
/// Default interval between a gateway's records (minutes).
pub const DEFAULT_REFRESH: Minutes = 10;

/// Most bytes of fields that a later version adds to a signed ticket or seed list.
pub const LATER_MAX: usize = 256;

/// The signed bytes of an encoded record, and the signature after them.
pub(crate) fn split_sig(b: &[u8]) -> Option<(&[u8], Signature)> {
    b.split_last_chunk::<64>()
        .map(|(signed, sig)| (signed, *sig))
}

#[cfg(test)]
mod tests;
