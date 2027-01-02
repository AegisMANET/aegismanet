//! # am-types
//!
//! Core shared types: node and person identifiers, trust-model roles, priority tiers (SOS / Responder / Civilian), time, and errors.
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

#[cfg(feature = "defmt")]
use defmt as _;
#[cfg(feature = "log")]
use log as _;
#[cfg(feature = "serde")]
use serde as _;

/// Opaque identifier of a mesh node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NodeId(pub [u8; 16]);

/// A person's identity id: the first 16 bytes of
/// `BLAKE3("aegis-person-id" ‖ root public key)` (see `docs/design/person-identity.md`).
/// It is the identity; the handle is only for display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct IdentityId(pub [u8; 16]);

/// The 8-byte blinded tag that a person-addressed bundle carries in its header instead
/// of the person's address. It rotates every UTC day.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RecipientTag(pub [u8; 8]);

/// Reference to a credential chain: the hash of the leaf credential's serial and issuer.
/// Bundles carry this instead of the chain (see `docs/design/trust-model.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CredentialRef(pub [u8; 8]);

/// Reference to a device certificate: the hash of the certificate. Carried by statements
/// that a person's device key signed, so verifiers can find the certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DeviceRef(pub [u8; 8]);

/// A level 2 role from the trust model's registry. The discriminant is the bit in a
/// [`RoleSet`]; it is part of the wire format and never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum Role {
    /// `mode.declare`: sign emergency mode declarations for an area.
    ModeDeclare = 0,
    /// `responder`: Responder tier for `responder-ops` and `sos-ack`.
    Responder = 1,
    /// `bulletin.issue`: sign bulletins for an area.
    BulletinIssue = 2,
    /// `triage`: write triage records.
    Triage = 3,
    /// `reunif.report.care`: board reports of `in-care` or `unable-to-respond`.
    ReunifReportCare = 4,
    /// `reunif.report.death`: co-sign a verified `deceased` report.
    ReunifReportDeath = 5,
    /// `reunif.desk`: hold a desk key, mediate, withdraw reports, attest successions.
    ReunifDesk = 6,
    /// `credential.issue`: issue credentials for the other roles listed with it.
    CredentialIssue = 7,
    /// `time.anchor`: sign time beacons. Its subject is a node key.
    TimeAnchor = 8,
    /// `gateway.operate`: publish a backbone gateway record for sites in the
    /// credential's cells. Its subject is a node key.
    GatewayOperate = 9,
    /// `backbone.seeds`: sign seed lists of long-lived gateways, which gateways read
    /// when they cannot find the backbone any other way. Held by roots, not delegated.
    BackboneSeeds = 10,
}

impl Role {
    /// Every role, in registry order.
    pub const ALL: [Self; 11] = [
        Self::ModeDeclare,
        Self::Responder,
        Self::BulletinIssue,
        Self::Triage,
        Self::ReunifReportCare,
        Self::ReunifReportDeath,
        Self::ReunifDesk,
        Self::CredentialIssue,
        Self::TimeAnchor,
        Self::GatewayOperate,
        Self::BackboneSeeds,
    ];

    /// The registry name, as written in the design notes.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ModeDeclare => "mode.declare",
            Self::Responder => "responder",
            Self::BulletinIssue => "bulletin.issue",
            Self::Triage => "triage",
            Self::ReunifReportCare => "reunif.report.care",
            Self::ReunifReportDeath => "reunif.report.death",
            Self::ReunifDesk => "reunif.desk",
            Self::CredentialIssue => "credential.issue",
            Self::TimeAnchor => "time.anchor",
            Self::GatewayOperate => "gateway.operate",
            Self::BackboneSeeds => "backbone.seeds",
        }
    }

    /// Whether the credential's subject is a node key rather than a person key.
    #[must_use]
    pub const fn names_node(self) -> bool {
        matches!(self, Self::TimeAnchor | Self::GatewayOperate)
    }
}

/// A set of [`Role`]s, as the `u32` bitmask that credentials carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RoleSet(pub u32);

impl RoleSet {
    /// No roles.
    pub const EMPTY: Self = Self(0);

    /// The set holding `roles`.
    #[must_use]
    pub const fn of(roles: &[Role]) -> Self {
        let mut bits = 0u32;
        let mut i = 0;
        while i < roles.len() {
            bits |= 1 << roles[i] as u32;
            i += 1;
        }
        Self(bits)
    }

    /// Whether `role` is in the set.
    #[must_use]
    pub const fn has(self, role: Role) -> bool {
        self.0 & (1 << role as u32) != 0
    }

    /// Whether every role in `self` is also in `other`.
    #[must_use]
    pub const fn within(self, other: Self) -> bool {
        self.0 & !other.0 == 0
    }

    /// The set without `role`.
    #[must_use]
    pub const fn without(self, role: Role) -> Self {
        Self(self.0 & !(1 << role as u32))
    }

    /// The roles of the set that this version knows.
    #[must_use]
    pub const fn known(self) -> Self {
        Self(self.0 & ((1 << Role::ALL.len()) - 1))
    }

    /// Whether the set names a bit outside the registry.
    #[must_use]
    pub const fn has_unknown(self) -> bool {
        self.0 >> Role::ALL.len() != 0
    }
}

/// Delivery priority tier. Lower discriminant = more urgent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum Priority {
    /// Life-safety distress traffic.
    Sos = 0,
    /// Traffic from or to registered responders.
    Responder = 1,
    /// General civilian traffic.
    Civilian = 2,
}

/// Milliseconds since an epoch agreed by the deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Timestamp(pub u64);

/// Crate-wide error type (placeholder).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// Not yet implemented.
    Unimplemented,
}

impl Timestamp {
    /// Time `ms` milliseconds after `self`, saturating.
    #[must_use]
    pub const fn plus_ms(self, ms: u64) -> Self {
        Self(self.0.saturating_add(ms))
    }
}

impl NodeId {
    /// A deterministic id built from a small integer, for simulations and tests.
    #[must_use]
    pub const fn from_index(i: u32) -> Self {
        let b = i.to_be_bytes();
        let mut id = [0u8; 16];
        id[12] = b[0];
        id[13] = b[1];
        id[14] = b[2];
        id[15] = b[3];
        Self(id)
    }

    /// Inverse of [`NodeId::from_index`] (the last four bytes, big-endian).
    #[must_use]
    pub const fn index(&self) -> u32 {
        u32::from_be_bytes([self.0[12], self.0[13], self.0[14], self.0[15]])
    }
}

/// What a message is. Each class has a default tier, a maximum tier, a maximum size
/// and a default lifetime (see `docs/design/message-classes-and-addressing.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum MessageClass {
    /// Distress call.
    Sos,
    /// Responder acknowledgement of an SOS.
    SosAck,
    /// Responder tasking and coordination.
    ResponderOps,
    /// Casualty records.
    Triage,
    /// Official public information.
    Bulletin,
    /// "I am safe" / "looking for" records.
    Reunification,
    /// Node health, position beacons, link metrics.
    Status,
    /// Person-to-person and group text.
    Chat,
    /// Test traffic.
    Experiment,
}

/// Static properties of a [`MessageClass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassRules {
    /// Tier assigned when the sender does not choose one.
    pub default_tier: Priority,
    /// Most urgent tier the class may claim.
    pub max_tier: Priority,
    /// Largest permitted payload in bytes.
    pub max_size: u32,
    /// Default lifetime in milliseconds.
    pub default_lifetime_ms: u64,
}

const HOUR_MS: u64 = 3_600_000;

impl MessageClass {
    /// Emergency traffic by its nature, whatever its label says: distress calls, their
    /// answers and casualty records.
    #[must_use]
    pub const fn is_emergency(self) -> bool {
        matches!(self, Self::Sos | Self::SosAck | Self::Triage)
    }

    /// Proposal values from the message-classes design document.
    #[must_use]
    pub const fn rules(self) -> ClassRules {
        use Priority::{Civilian, Responder, Sos};
        let (default_tier, max_tier, max_size, hours) = match self {
            Self::Sos => (Sos, Sos, 256, 7 * 24),
            Self::SosAck => (Sos, Sos, 128, 7 * 24),
            Self::ResponderOps => (Responder, Responder, 4096, 7 * 24),
            Self::Triage => (Responder, Responder, 2048, 7 * 24),
            Self::Bulletin => (Responder, Responder, 2048, 48),
            Self::Reunification => (Civilian, Responder, 1024, 14 * 24),
            Self::Status => (Civilian, Civilian, 256, 1),
            Self::Chat => (Civilian, Civilian, 1024, 7 * 24),
            Self::Experiment => (Civilian, Civilian, 512, 1),
        };
        ClassRules {
            default_tier,
            max_tier,
            max_size,
            default_lifetime_ms: hours * HOUR_MS,
        }
    }

    /// Clamp a requested tier to what this class may claim.
    #[must_use]
    pub fn clamp_tier(self, requested: Priority) -> Priority {
        // Lower discriminant = more urgent, so the clamp is a max().
        core::cmp::max(requested, self.rules().max_tier)
    }
}

/// How a bundle's payload is protected (see `docs/design/carriers-and-encryption.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum Protection {
    /// Signed, readable. May use every carrier.
    SignedOnly,
    /// Mode 2: encrypted between bridges, decrypted to signed-only before an amateur hop.
    BridgeEncrypted,
    /// Mode 1: end-to-end encrypted. Never crosses an amateur hop.
    EndToEnd,
}

/// Carrier class of a link (see `docs/design/carriers-and-encryption.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum CarrierClass {
    /// UDP, TCP or MQTT over fixed or mobile data.
    Internet,
    /// Voice-band modem, SMS gateway.
    Telephony,
    /// ISM / SRD bands at licence-free power.
    LicenceFree,
    /// Amateur bands under a licence.
    Amateur,
    /// UART, CAN, SPI.
    Wired,
    /// Short-range licence-free personal links between handsets and nodes: Bluetooth
    /// LE, Wi-Fi Direct, Wi-Fi Aware.
    Proximity,
}

impl CarrierClass {
    /// Number of carrier classes (for fixed-size per-class tables).
    pub const COUNT: usize = 6;

    /// Dense index in `0..COUNT`.
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Whether law permits payloads encrypted to obscure their meaning on this carrier.
    #[must_use]
    pub const fn permits_encryption(self) -> bool {
        !matches!(self, Self::Amateur)
    }
}

/// Whose message this is, as far as amateur radio is concerned: the originator's signed
/// label. It is the sender's own declaration, never verified. The recipient is not
/// labelled, because the sender often cannot know whether they hold a licence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum OriginLabel {
    /// Neither of the below, or the originator did not say. On an amateur link this is a
    /// message carried on behalf of someone without a licence.
    #[default]
    Unlabelled,
    /// Written by a person who declared an amateur callsign.
    Amateur,
    /// Emergency traffic: written at a node in emergency mode (a distress call needs no
    /// label, see [`MessageClass::is_emergency`]).
    Emergency,
    /// The mesh's own service records (person directory), not a message from a person.
    /// Recognised from the content, not sent as a label.
    Service,
}

impl OriginLabel {
    /// The code on the wire; `None` when nothing is sent.
    #[must_use]
    pub const fn code(self) -> Option<u8> {
        match self {
            Self::Unlabelled | Self::Service => None,
            Self::Amateur => Some(1),
            Self::Emergency => Some(2),
        }
    }

    /// The label for a wire code. A code from a later version counts as unlabelled.
    #[must_use]
    pub const fn from_code(c: u8) -> Self {
        match c {
            1 => Self::Amateur,
            2 => Self::Emergency,
            _ => Self::Unlabelled,
        }
    }
}

/// The operator's choice: whether this station's amateur links carry messages for people
/// without a licence (third-party traffic). Each relay applies its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum ThirdPartyTraffic {
    /// Only emergency traffic, and everything while this node is in emergency mode. The
    /// ITU Radio Regulations (25.3) allow third-party traffic between countries only in
    /// emergencies, and some countries apply the same rule at home.
    #[default]
    Emergency,
    /// Always, as for example US rules allow within the country (47 CFR 97.115).
    Always,
    /// Never, not even in an emergency.
    Never,
}

impl ThirdPartyTraffic {
    /// Whether an amateur link may carry a message with this label. `emergency`: this
    /// node is in emergency mode.
    #[must_use]
    pub const fn carries(self, label: OriginLabel, emergency: bool) -> bool {
        match label {
            OriginLabel::Amateur | OriginLabel::Service => true,
            OriginLabel::Emergency => !matches!(self, Self::Never),
            OriginLabel::Unlabelled => match self {
                Self::Always => true,
                Self::Emergency => emergency,
                Self::Never => false,
            },
        }
    }
}

/// Mesh operating mode for message handling (not the radio licensing override).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum MeshMode {
    /// Ordinary day.
    #[default]
    Normal,
    /// Declared or locally detected emergency.
    Emergency,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn third_party_choices() {
        use OriginLabel::{Amateur, Emergency, Service, Unlabelled};
        use ThirdPartyTraffic as T;
        for (choice, label, normal, emergency) in [
            (T::Emergency, Amateur, true, true),
            (T::Emergency, Service, true, true),
            (T::Emergency, Emergency, true, true),
            (T::Emergency, Unlabelled, false, true),
            (T::Always, Unlabelled, true, true),
            (T::Never, Amateur, true, true),
            (T::Never, Service, true, true),
            (T::Never, Emergency, false, false),
            (T::Never, Unlabelled, false, false),
        ] {
            assert_eq!(choice.carries(label, false), normal, "{choice:?} {label:?}");
            assert_eq!(
                choice.carries(label, true),
                emergency,
                "{choice:?} {label:?} in an emergency"
            );
        }
        for l in [Unlabelled, Amateur, Emergency] {
            assert_eq!(OriginLabel::from_code(l.code().unwrap_or(0)), l);
        }
        assert_eq!(OriginLabel::from_code(9), Unlabelled);
    }

    #[test]
    fn clamp_lowers_overclaimed_tier() {
        assert_eq!(
            MessageClass::Chat.clamp_tier(Priority::Sos),
            Priority::Civilian
        );
        assert_eq!(
            MessageClass::Reunification.clamp_tier(Priority::Sos),
            Priority::Responder
        );
        assert_eq!(
            MessageClass::Sos.clamp_tier(Priority::Civilian),
            Priority::Civilian
        );
    }

    #[test]
    fn node_index_round_trip() {
        assert_eq!(NodeId::from_index(4_999).index(), 4_999);
    }

    #[test]
    fn role_sets() {
        let s = RoleSet::of(&[Role::Responder, Role::Triage]);
        assert!(s.has(Role::Responder) && !s.has(Role::ReunifDesk));
        assert!(RoleSet::of(&[Role::Triage]).within(s));
        assert!(!s.within(RoleSet::of(&[Role::Triage])));
        assert_eq!(s.without(Role::Responder), RoleSet::of(&[Role::Triage]));
        assert!(!s.has_unknown() && RoleSet(1 << 20).has_unknown());
        assert_eq!(Role::ALL.len(), 11);
        assert!(Role::TimeAnchor.names_node() && !Role::ReunifDesk.names_node());
    }

    #[test]
    fn amateur_forbids_encryption() {
        assert!(!CarrierClass::Amateur.permits_encryption());
        assert!(CarrierClass::LicenceFree.permits_encryption());
    }
}
