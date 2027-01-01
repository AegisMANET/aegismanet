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
//! | `admin@<32 hex digits>.D` | a node's admin (to that node) |
//! | `<name>-<6 digits>@user.D` | one person, if they are listed in the directory |
//! | `<name>@channel.D` | a channel |
//! | `<h3 cell>@area.D` | an area (an H3 cell in hex, such as `8539540bfffffff`) |
//! | `<role>@role.D`, `<role>+<h3 cell>@role.D` | a role, optionally in an area |
//! | `<n>@hops.D` | the neighbourhood within n hops |
//!
//! The class comes from a tag at the start of the subject, such as `[bulletin] Water at
//! noon`, or from an `X-Aegis-Class` header; without either it is `chat`. The tag is taken
//! off for the journey, and IMAP shows it on every message that is not `chat`.
//!
//! Each recipient gets a message of their own. If one of them would be refused, nobody gets
//! the mail. Mail to several carries the `To` and `Cc` lists, never `Bcc`, so that the
//! reader can answer everyone.
//!
//! Mail is signed and readable, like a message from the web page. Nothing encrypts it, so
//! mail that asks for that with `X-Aegis-Protection: encrypted` is refused.
//! Only plain text is accepted: a radio mesh cannot carry attachments, so they are
//! refused at submission with a clear error instead of being queued for days. Text in any
//! character set that web browsers know is turned into UTF-8, and so are encoded subjects
//! and names; mail in another one is refused.
//!
//! Drafts, deleted mail and read marks are kept per person: see [`folders`].
//!
//! Delivery state shows in the IMAP `Sent` folder as an `X-Aegis-State` header.
//! Neither server has TLS yet, so both refuse to start on a non-loopback address unless
//! the operator opted in (see `am_host::config`).

#![forbid(unsafe_code)]

pub mod address;
pub mod folders;
pub mod imap;
pub mod mime;
pub mod render;
pub mod smtp;

/// Log a mail client in: user name (handle, address or `admin`) and password (the
/// archive password, or a session token). Opening a kept archive takes about a second,
/// so it runs off the async workers.
pub(crate) async fn log_in(
    node: &am_host::Node,
    user: String,
    password: String,
) -> Option<am_host::Principal> {
    if let Some(p) = node.auth().by_password(&user, &password) {
        return Some(p);
    }
    let node = node.clone();
    tokio::task::spawn_blocking(move || node.log_in(&user, &password))
        .await
        .ok()
        .flatten()
}
