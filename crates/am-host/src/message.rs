//! The host-side message model: what applications submit and what the store keeps.
//!
//! It follows docs/design/message-classes-and-addressing.md. Adapters (REST, SMTP, IMAP,
//! web) only ever create [`Submission`]s, so they all share the same class, size, tier
//! and credential rules. The on-air bundle format is `am-wire`'s job, not this module's.

use std::fmt;

pub use am_types::{OriginLabel, Priority};
use serde::{Deserialize, Serialize};

use crate::auth::Principal;
use crate::error::HostError;
use crate::util;

/// What a message is. Each class has a default and a maximum tier, a size limit and a
/// default lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MessageClass {
    /// Distress call.
    Sos,
    /// "Help is coming".
    SosAck,
    /// Responder tasking and coordination.
    ResponderOps,
    /// Casualty records.
    Triage,
    /// Official public information.
    Bulletin,
    /// "I am safe" / "looking for".
    Reunification,
    /// Node health and beacons.
    Status,
    /// Person-to-person and group text.
    Chat,
    /// Test traffic.
    Experiment,
}

impl MessageClass {
    /// Every class.
    pub const ALL: [Self; 9] = [
        Self::Sos,
        Self::SosAck,
        Self::ResponderOps,
        Self::Triage,
        Self::Bulletin,
        Self::Reunification,
        Self::Status,
        Self::Chat,
        Self::Experiment,
    ];

    /// Tier used when the sender does not ask for one.
    #[must_use]
    pub const fn default_tier(self) -> Priority {
        match self {
            Self::Sos | Self::SosAck => Priority::Sos,
            Self::ResponderOps | Self::Triage | Self::Bulletin => Priority::Responder,
            Self::Reunification | Self::Status | Self::Chat | Self::Experiment => {
                Priority::Civilian
            }
        }
    }

    /// Most urgent tier this class may carry.
    #[must_use]
    pub const fn max_tier(self) -> Priority {
        match self {
            Self::Reunification => Priority::Responder,
            other => other.default_tier(),
        }
    }

    /// Largest payload, in bytes.
    #[must_use]
    pub const fn max_size(self) -> usize {
        match self {
            Self::Sos | Self::Status => 256,
            Self::SosAck => 128,
            Self::ResponderOps => 4096,
            Self::Triage | Self::Bulletin => 2048,
            Self::Reunification | Self::Chat => 1024,
            Self::Experiment => 512,
        }
    }

    /// Default lifetime, in seconds.
    #[must_use]
    pub const fn default_lifetime_s(self) -> u32 {
        const H: u32 = 3600;
        match self {
            Self::Sos | Self::SosAck | Self::ResponderOps | Self::Triage | Self::Chat => 7 * 24 * H,
            Self::Bulletin => 48 * H,
            Self::Reunification => 14 * 24 * H,
            Self::Status | Self::Experiment => H,
        }
    }

    /// Whether the sender must hold a responder credential.
    #[must_use]
    pub const fn needs_credential(self) -> bool {
        matches!(self, Self::SosAck | Self::ResponderOps | Self::Bulletin)
    }

    /// Emergency traffic by its nature (see [`am_types::MessageClass::is_emergency`]).
    #[must_use]
    pub const fn is_emergency(self) -> bool {
        matches!(self, Self::Sos | Self::SosAck | Self::Triage)
    }

    /// The class name as used in addresses, headers and JSON.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sos => "sos",
            Self::SosAck => "sos-ack",
            Self::ResponderOps => "responder-ops",
            Self::Triage => "triage",
            Self::Bulletin => "bulletin",
            Self::Reunification => "reunification",
            Self::Status => "status",
            Self::Chat => "chat",
            Self::Experiment => "experiment",
        }
    }

    /// Parse a class name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|c| c.name().eq_ignore_ascii_case(s.trim()))
    }
}

/// Who a message is for.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Destination {
    /// One node, by node id (hex).
    Node {
        /// Node id.
        id: String,
    },
    /// Every node within `hops` hops.
    Neighbourhood {
        /// Hop limit.
        hops: u8,
    },
    /// Every node inside an H3 cell (see `am-geo`).
    Area {
        /// H3 cell index in hex.
        cell: String,
    },
    /// Everyone on a channel.
    Channel {
        /// Channel name (open channel) or id (closed channel).
        name: String,
    },
    /// Every node holding a role credential, optionally inside an area.
    Role {
        /// Role name, for example `medical`.
        role: String,
        /// Optional H3 cell index in hex.
        #[serde(default)]
        area: Option<String>,
    },
    /// One person, at the node where they are believed to be. Only that person can read
    /// the message there, once they sign in. The sender gives the address; the node fills
    /// in the rest from the directory.
    Person {
        /// `name-NNNNNN@user.aegis.mesh`. Never goes on the air: empty at every node but
        /// the sender's.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        address: String,
        /// Node id (hex) the message goes to.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        node: String,
        /// The person's recipient tag for the day the message was written, 16 hex digits
        /// (see [`person_tag`]).
        #[serde(default, skip_serializing_if = "String::is_empty")]
        tag: String,
    },
}

/// The tag that names the person `identity_id` (hex) in a message written at
/// `created_ms`. It changes every day, so that it is no lasting name for them.
#[must_use]
pub fn person_tag(identity_id: &str, created_ms: u64) -> Option<String> {
    let id = am_identity::IdentityId(util::unhex(identity_id)?);
    let day = am_identity::utc_day(created_ms / 1000);
    Some(util::hex(&am_identity::recipient_tag(&id, day).0))
}

impl Destination {
    /// The message goes to a group rather than one node or person.
    #[must_use]
    pub const fn is_group(&self) -> bool {
        !matches!(self, Self::Node { .. } | Self::Person { .. })
    }

    /// The one node (hex id) the message goes to, if it does not go to a group.
    #[must_use]
    pub fn node(&self) -> Option<&str> {
        match self {
            Self::Node { id } => Some(id),
            Self::Person { node, .. } => Some(node),
            _ => None,
        }
    }

    /// As it leaves this node: without a person's address.
    #[must_use]
    pub fn on_air(self) -> Self {
        match self {
            Self::Person { node, tag, .. } => Self::Person {
                address: String::new(),
                node,
                tag,
            },
            d => d,
        }
    }
}

/// How the payload is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protection {
    /// Signed, readable by anyone: may cross amateur links.
    #[default]
    Signed,
    /// Marked as encrypted: never crosses an amateur hop. Nothing encrypts messages, so
    /// [`Submission::normalise`] refuses it; an older node may still send one.
    Encrypted,
}

/// A message as an application submits it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Submission {
    /// Message class.
    pub class: MessageClass,
    /// Requested tier; defaults to the class's default, capped at its maximum.
    #[serde(default)]
    pub priority: Option<Priority>,
    /// Destination.
    pub destination: Destination,
    /// Lifetime in seconds; defaults to the class's default.
    #[serde(default)]
    pub lifetime_s: Option<u32>,
    /// Payload protection.
    #[serde(default)]
    pub protection: Protection,
    /// MIME type of `body`.
    #[serde(default = "default_content_type")]
    pub content_type: String,
    /// Payload text.
    pub body: String,
    /// Where a node destination is believed to be: an H3 cell (hex) of resolution 3 or
    /// finer. Lets the router send the message over the internet backbone to that
    /// region. Without it the router uses the region the recipient last sent from, if
    /// it knows one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

/// Content type of a typed form (see `am-forms`): the body is the form's text
/// rendering, which reads back into the form. Readable as it stands on every hop.
pub const FORM_CONTENT_TYPE: &str = "text/vnd.aegis.form; charset=utf-8";

fn default_content_type() -> String {
    "text/plain; charset=utf-8".into()
}

impl Submission {
    /// A submission carrying a typed form; the body is the form's text rendering.
    #[must_use]
    pub fn with_form(class: MessageClass, destination: Destination, form: &am_forms::Form) -> Self {
        Self {
            class,
            priority: None,
            destination,
            lifetime_s: None,
            protection: Protection::Signed,
            content_type: FORM_CONTENT_TYPE.into(),
            body: form.to_text(),
            region: None,
        }
    }

    /// The typed form this message carries, if it is one and reads back.
    #[must_use]
    pub fn form(&self) -> Option<am_forms::Form> {
        is_form(&self.content_type)
            .then(|| am_forms::Form::from_text(&self.body).ok())
            .flatten()
    }

    /// Apply the class rules for a local sender: size limit, credential, tier cap, default
    /// lifetime. A local submission that breaks a rule is refused with a reason rather
    /// than silently lowered, so the user can fix it.
    ///
    /// # Errors
    /// [`HostError::Refused`] with a user-readable reason.
    pub fn normalise(mut self, by: &Principal) -> Result<Self, HostError> {
        let max = self.class.max_size();
        if self.body.len() > max {
            return Err(HostError::Refused(format!(
                "{} messages are limited to {max} bytes; this one is {}",
                self.class.name(),
                self.body.len()
            )));
        }
        if self.protection == Protection::Encrypted {
            return Err(HostError::Refused(
                "messages can't be encrypted; every node that carries one can read it".into(),
            ));
        }
        if self.class.needs_credential() && !by.responder {
            return Err(HostError::Refused(format!(
                "{} messages need a responder credential",
                self.class.name()
            )));
        }
        if is_form(&self.content_type) {
            let form = am_forms::Form::from_text(&self.body)
                .map_err(|e| HostError::Refused(format!("form: {e}")))?;
            form.complete()
                .map_err(|e| HostError::Refused(format!("form: {e}")))?;
            // One rendering per form, whatever the sender typed.
            self.body = form.to_text();
            self.content_type = FORM_CONTENT_TYPE.into();
        }
        self.destination = self
            .destination
            .checked()
            .map_err(|e| HostError::Refused(format!("destination: {e}")))?;
        let wanted = self.priority.unwrap_or(self.class.default_tier());
        // Lower discriminant is more urgent, so the cap is a max().
        self.priority = Some(wanted.max(self.class.max_tier()));
        let lifetime = self.lifetime_s.unwrap_or(self.class.default_lifetime_s());
        self.lifetime_s = Some(lifetime.min(self.class.default_lifetime_s()));
        Ok(self)
    }
}

impl Destination {
    /// The destination with its fields trimmed (hex lower-cased), or why it cannot be
    /// addressed: a node id that is not 32 hex digits, an empty channel or role, an area
    /// that is not an H3 cell index in hex, or a hop count of 0.
    ///
    /// # Errors
    /// What is wrong, for the sender.
    pub fn checked(self) -> Result<Self, String> {
        let hex = |s: &str, what: &str, len: std::ops::RangeInclusive<usize>| {
            let t = s.trim().to_ascii_lowercase();
            if len.contains(&t.len()) && t.chars().all(|c| c.is_ascii_hexdigit()) {
                Ok(t)
            } else if t.is_empty() {
                Err(format!("no {what} given"))
            } else {
                Err(format!("'{}' is not a {what}", s.trim()))
            }
        };
        let named = |s: &str, what: &str| {
            let t = s.trim();
            if t.is_empty() {
                Err(format!("no {what} given"))
            } else {
                Ok(t.to_string())
            }
        };
        Ok(match self {
            Self::Node { id } => Self::Node {
                id: hex(&id, "node id (32 hex digits)", 32..=32)?,
            },
            Self::Channel { name } => Self::Channel {
                name: named(&name, "channel name")?,
            },
            Self::Role { role, area } => Self::Role {
                role: named(&role, "role")?,
                area: match area.as_deref().map(str::trim) {
                    None | Some("") => None,
                    Some(a) => Some(hex(a, "H3 cell index in hex", 1..=16)?),
                },
            },
            Self::Area { cell } => Self::Area {
                cell: hex(&cell, "H3 cell index in hex", 1..=16)?,
            },
            Self::Neighbourhood { hops: 0 } => {
                return Err("a neighbourhood needs at least 1 hop".into())
            }
            d @ Self::Neighbourhood { .. } => d,
            // The node and the tag are for this node to find.
            Self::Person { address, .. } => Self::Person {
                address: am_identity::Handle::parse_address(&address)
                    .map_err(|_| {
                        format!(
                            "'{}' is not a person's address (name-123456@{})",
                            address.trim(),
                            am_identity::PERSON_DOMAIN
                        )
                    })?
                    .address(),
                node: String::new(),
                tag: String::new(),
            },
        })
    }
}

/// Whether a content type names a typed form (parameters ignored).
#[must_use]
pub fn is_form(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("text/vnd.aegis.form"))
}

/// Message identifier: 16 random bytes, shown as hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MessageId(pub [u8; 16]);

impl MessageId {
    /// A new random id.
    #[must_use]
    pub fn random() -> Self {
        Self(util::random_bytes())
    }

    /// Parse from hex.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        util::unhex(s).map(Self)
    }
}

impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&util::hex(&self.0))
    }
}

impl Serialize for MessageId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MessageId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s).ok_or_else(|| serde::de::Error::custom("message id must be 32 hex digits"))
    }
}

/// Delivery lifecycle. The mesh is asynchronous: success is never synchronous.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum Lifecycle {
    /// Accepted and waiting for a contact.
    Queued,
    /// Handed to at least one link.
    Forwarded {
        /// Links it left on so far.
        links: u32,
    },
    /// A delivery receipt came back, or it was delivered locally.
    Delivered,
    /// Lifetime ran out.
    Expired,
    /// The node will not send it.
    Refused {
        /// Why.
        reason: String,
    },
    /// Received from the mesh (inbound messages only).
    Received,
    /// Withdrawn by its sender: a signed cancel is spreading through the mesh. Copies
    /// that were already delivered stay delivered.
    Cancelled,
}

impl Lifecycle {
    /// Still waiting to be sent or delivered.
    #[must_use]
    pub const fn is_pending(&self) -> bool {
        matches!(self, Self::Queued | Self::Forwarded { .. })
    }
}

/// Which way a message travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Flow {
    /// Submitted on this node.
    Outbound,
    /// Arrived from the mesh.
    Inbound,
}

/// A stored message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageRecord {
    /// Id, the same on every node.
    pub id: MessageId,
    /// Local insertion order, assigned by the store; stable, so IMAP can use it as UID.
    #[serde(default)]
    pub seq: u64,
    /// Direction.
    pub flow: Flow,
    /// Sending node id (hex).
    pub source_node: String,
    /// Local user who sent it (outbound) or nothing (inbound: visible to the node's users).
    #[serde(default)]
    pub owner: Option<String>,
    /// Sender display name, if the sender gave one.
    #[serde(default)]
    pub sender_name: Option<String>,
    /// Address of the person who wrote it, if they are listed in the directory. The
    /// sending node vouches for it, not the person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_person: Option<String>,
    /// The normalised submission.
    pub message: Submission,
    /// The originator's label for amateur links: set by the node where the message was
    /// written, and signed with it. Never taken from the application.
    #[serde(default, skip_serializing_if = "is_unlabelled")]
    pub label: OriginLabel,
    /// Creation time, ms since the Unix epoch.
    pub created_ms: u64,
    /// Last state change.
    pub updated_ms: u64,
    /// Lifecycle state.
    pub state: Lifecycle,
}

/// Nothing to store or send for this label.
#[must_use]
pub fn is_unlabelled(l: &OriginLabel) -> bool {
    *l == OriginLabel::Unlabelled
}

/// What a message counts as on an amateur link: its label, or without one what its
/// (signed) type says by itself. Directory records are the mesh's own, and distress calls
/// and casualty records are emergency traffic, also from nodes that send no labels.
#[must_use]
pub fn effective_label(label: OriginLabel, m: &Submission) -> OriginLabel {
    match label {
        OriginLabel::Unlabelled if m.content_type == crate::dirmsg::CONTENT_TYPE => {
            OriginLabel::Service
        }
        OriginLabel::Unlabelled if m.class.is_emergency() => OriginLabel::Emergency,
        l => l,
    }
}

impl MessageRecord {
    /// When the message expires, ms since the Unix epoch.
    #[must_use]
    pub fn expires_ms(&self) -> u64 {
        let life = u64::from(self.message.lifetime_s.unwrap_or(0));
        self.created_ms.saturating_add(life * 1000)
    }

    /// Whether this record is addressed to the given node.
    #[must_use]
    pub fn is_for_node(&self, node_id: &str) -> bool {
        self.message
            .destination
            .node()
            .is_some_and(|id| id.eq_ignore_ascii_case(node_id))
    }

    /// Whether this is mail for one person rather than for everyone at a node.
    #[must_use]
    pub const fn is_personal(&self) -> bool {
        matches!(self.message.destination, Destination::Person { .. })
    }

    /// Whether this is mail for the person behind `who`.
    #[must_use]
    pub fn is_for_person(&self, who: &Principal) -> bool {
        let Destination::Person { tag, .. } = &self.message.destination else {
            return false;
        };
        who.person
            .as_ref()
            .and_then(|p| person_tag(&p.identity_id, self.created_ms))
            .is_some_and(|t| t == *tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user() -> Principal {
        Principal::user("alice")
    }

    #[test]
    fn destinations_are_checked_and_tidied() {
        let node = |id: &str| Destination::Node { id: id.into() }.checked();
        assert_eq!(
            node(" 00112233445566778899AABBCCDDEEFF ").unwrap(),
            Destination::Node {
                id: "00112233445566778899aabbccddeeff".into()
            }
        );
        assert!(node("").unwrap_err().contains("no node id"));
        assert!(node("00112233").is_err());
        assert!(Destination::Channel { name: " ".into() }.checked().is_err());
        assert!(Destination::Role {
            role: "medical".into(),
            area: Some(String::new())
        }
        .checked()
        .is_ok_and(|d| d
            == Destination::Role {
                role: "medical".into(),
                area: None
            }));
        assert!(Destination::Area {
            cell: "nothex".into()
        }
        .checked()
        .is_err());
        assert!(Destination::Neighbourhood { hops: 0 }.checked().is_err());
        assert!(Destination::Neighbourhood { hops: 2 }.checked().is_ok());
    }

    fn chat(body: &str) -> Submission {
        Submission {
            class: MessageClass::Chat,
            priority: None,
            destination: Destination::Channel {
                name: "village".into(),
            },
            lifetime_s: None,
            protection: Protection::Signed,
            content_type: default_content_type(),
            body: body.into(),
            region: None,
        }
    }

    #[test]
    fn defaults_applied() {
        let s = chat("hi").normalise(&user()).unwrap();
        assert_eq!(s.priority, Some(Priority::Civilian));
        assert_eq!(s.lifetime_s, Some(7 * 24 * 3600));
    }

    #[test]
    fn a_message_cannot_claim_to_be_encrypted() {
        let mut s = chat("hi");
        s.protection = Protection::Encrypted;
        let e = s.normalise(&user()).unwrap_err().to_string();
        assert!(e.contains("can't be encrypted"), "{e}");
    }

    #[test]
    fn tier_capped_by_class() {
        let mut s = chat("hi");
        s.priority = Some(Priority::Sos);
        assert_eq!(
            s.normalise(&user()).unwrap().priority,
            Some(Priority::Civilian)
        );
    }

    #[test]
    fn oversize_refused() {
        let big = "x".repeat(2000);
        assert!(matches!(
            chat(&big).normalise(&user()),
            Err(HostError::Refused(_))
        ));
    }

    #[test]
    fn credential_needed_for_bulletin() {
        let mut s = chat("water at the school");
        s.class = MessageClass::Bulletin;
        assert!(s.clone().normalise(&user()).is_err());
        let mut r = Principal::user("medic");
        r.responder = true;
        assert_eq!(s.normalise(&r).unwrap().priority, Some(Priority::Responder));
    }

    #[test]
    fn class_names_parse() {
        for c in MessageClass::ALL {
            assert_eq!(MessageClass::parse(c.name()), Some(c));
        }
    }

    #[test]
    fn forms_are_checked_and_rendered_once() {
        let mut f = am_forms::Form::new(am_forms::FormKind::Welfare);
        f.text("name", "Ana").unwrap();
        f.choose("status", "safe").unwrap();
        f.set("time", am_forms::Value::Time(1_797_690_600)).unwrap();
        let mut s = Submission::with_form(
            MessageClass::Reunification,
            Destination::Channel { name: "x".into() },
            &f,
        );
        s.content_type = "TEXT/vnd.aegis.form".into();
        // Extra blank lines are tidied away.
        s.body = s.body.replace('\n', "\n\n");
        let n = s.normalise(&user()).unwrap();
        assert_eq!(n.content_type, FORM_CONTENT_TYPE);
        assert_eq!(n.body, f.to_text());
        assert_eq!(n.form(), Some(f.clone()));

        let mut incomplete = am_forms::Form::new(am_forms::FormKind::Welfare);
        incomplete.text("name", "Ana").unwrap();
        let s = Submission::with_form(
            MessageClass::Reunification,
            Destination::Channel { name: "x".into() },
            &incomplete,
        );
        assert!(matches!(s.normalise(&user()), Err(HostError::Refused(m)) if m.contains("status")));
        assert!(
            chat("WELFARE REPORT\nName: x\n").form().is_none(),
            "plain text is not a form"
        );
    }
}
