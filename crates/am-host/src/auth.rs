//! Who is calling: bearer tokens for REST and the web UI, and user name plus password
//! (or session token) for SMTP and IMAP. Everyone is a person signed in at this node
//! (see [`crate::persons`] and [`crate::vault`]); there are no local accounts.

use serde::{Deserialize, Serialize};

use crate::util;

/// An authenticated caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// User name; also the mailbox name.
    pub name: String,
    /// The person's full name, for people to read. Optional; not unique.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub full_name: String,
    /// May change configuration, drivers, profiles and components.
    pub admin: bool,
    /// Holds a responder credential (may send responder-only classes).
    pub responder: bool,
    /// The person: who they are. `None` only for the node's own internal senders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<crate::persons::PersonRef>,
}

impl Principal {
    /// An ordinary user.
    #[must_use]
    pub fn user(name: &str) -> Self {
        Self {
            name: name.into(),
            full_name: String::new(),
            admin: false,
            responder: false,
            person: None,
        }
    }
}

/// Checks credentials.
pub trait Authenticator: Send + Sync {
    /// Short name of the implementation.
    fn kind(&self) -> &'static str;

    /// Look up a bearer token.
    fn by_token(&self, token: &str) -> Option<Principal>;

    /// Check a user name and password without opening an archive: a session token as
    /// the password, or the archive password of a person whose session is live. Use
    /// [`crate::Node::log_in`] to also sign the person in from their kept archive.
    fn by_password(&self, user: &str, password: &str) -> Option<Principal> {
        self.by_token(password).filter(|p| p.name == user)
    }
}

/// A new random token.
#[must_use]
pub fn new_token() -> String {
    util::hex(&util::random_bytes::<24>())
}
