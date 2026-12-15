//! # am-mail
//!
//! Mail adapters so people keep their mail client: SMTP submission in, IMAP out. Both
//! only create and read [`am_host::Submission`]s, so the class, size, tier and law rules
//! apply exactly as for the REST API.
//!
//! ## Addresses
//!
//! With mail domain `D` (default `aegis.mesh`):
//!
//! | Address | Destination |
//! | --- | --- |
//! | `<32 hex digits>@D` or `@node.D` | one node |
//! | `<name>@channel.D` | a channel |
//! | `<h3 cell>@area.D` | an area (an H3 cell in hex, such as `8539540bfffffff`) |
//! | `<role>@role.D`, `<role>+<h3 cell>@role.D` | a role, optionally in an area |
//! | `<n>@hops.D` | the neighbourhood within n hops |
//!
//! The class comes from an `X-Aegis-Class` header (default `chat`). Mail to one node is
//! marked for end-to-end encryption unless `X-Aegis-Protection: signed`; group mail is
//! signed and readable unless `Sensitivity: private` or `X-Aegis-Protection: encrypted`.
//! Only plain text is accepted: a radio mesh cannot carry attachments, so they are
//! refused at submission with a clear error instead of being queued for days.
//!
//! Delivery state shows in the IMAP `Sent` folder as an `X-Aegis-State` header.
//! Neither server has TLS yet, so both refuse to start on a non-loopback address unless
//! the operator opted in (see `am_host::config`).

#![forbid(unsafe_code)]

pub mod address;
pub mod imap;
pub mod render;
pub mod smtp;
