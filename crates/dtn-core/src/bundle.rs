//! Bundle identity and the metadata the engine routes on.
//!
//! The engine never holds payloads. A platform stores payloads by [`BundleId`] (in NAND
//! on the reference node, nowhere at all in the simulator) and the engine decides what
//! moves where.

use am_types::{MessageClass, NodeId, OriginLabel, Priority, Protection, Timestamp};

/// Globally unique bundle identity: the originating node and its sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BundleId {
    /// Originating node.
    pub src: NodeId,
    /// Per-originator sequence number.
    pub seq: u32,
}

impl BundleId {
    /// Compact 64-bit digest used in summary vectors (FNV-1a over the id bytes).
    #[must_use]
    pub fn digest(&self) -> u64 {
        const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const PRIME: u64 = 0x0000_0100_0000_01b3;
        let mut h = OFFSET;
        for b in self.src.0.iter().chain(self.seq.to_be_bytes().iter()) {
            h ^= u64::from(*b);
            h = h.wrapping_mul(PRIME);
        }
        h
    }
}

/// Where a bundle is going. Unicast and channels so far; neighbourhood, area and role
/// destinations from the addressing design come later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum Destination {
    /// One node key.
    Node(NodeId),
    /// Everyone subscribed to a channel (or role). Fan-out: delivery to one member does
    /// not end the bundle's journey; it lives until it expires or is cancelled.
    Channel(u32),
}

impl Destination {
    /// Whether `node` is (one of) the final recipients.
    #[must_use]
    pub fn is(&self, node: NodeId) -> bool {
        match self {
            Self::Node(n) => *n == node,
            Self::Channel(_) => false,
        }
    }

    /// The single unicast node, if any.
    #[must_use]
    pub fn node(&self) -> Option<NodeId> {
        match self {
            Self::Node(n) => Some(*n),
            Self::Channel(_) => None,
        }
    }

    /// The channel, for a fan-out destination.
    #[must_use]
    pub fn channel(&self) -> Option<u32> {
        match self {
            Self::Channel(c) => Some(*c),
            Self::Node(_) => None,
        }
    }
}

/// What the receive path verified about a bundle's origin. Signature and credential
/// checks happen in the crypto layer; the engine only sees the result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Auth {
    /// No valid signature by the claimed source.
    Unsigned,
    /// Validly signed by the source's node key.
    Signed,
    /// Signed by a key holding a responder credential from a trusted issuer.
    Credentialed,
}

/// Copies value meaning "unlimited" (epidemic-style replication).
pub const UNLIMITED_COPIES: u16 = u16::MAX;

/// Routing metadata of one bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BundleMeta {
    /// Identity.
    pub id: BundleId,
    /// Final destination.
    pub dst: Destination,
    /// Message class.
    pub class: MessageClass,
    /// Priority tier, already clamped to the class maximum.
    pub tier: Priority,
    /// Payload protection.
    pub protection: Protection,
    /// Creation time at the originator.
    pub created: Timestamp,
    /// Lifetime from `created`, in milliseconds.
    pub lifetime_ms: u64,
    /// Payload size in bytes.
    pub size: u32,
    /// Replication tokens held by this copy ([`UNLIMITED_COPIES`] = no limit).
    pub copies: u16,
    /// Hops travelled so far.
    pub hops: u8,
    /// Most hops the bundle may travel (0 = no limit). Bounds fan-out floods.
    pub hop_limit: u8,
    /// Verified origin.
    pub auth: Auth,
    /// Region hint: the H3 resolution-3 cell (as its 64-bit index) where the
    /// destination is believed to be, if the originator knew one. Routing uses it to
    /// send distant bundles toward the backbone.
    pub region: Option<u64>,
    /// The bundle has crossed the internet backbone once; it never enters it again.
    pub backboned: bool,
    /// The originator's signed label, which decides whether an amateur link may carry
    /// the bundle (see [`crate::law::admit`]).
    #[cfg_attr(feature = "serde", serde(default))]
    pub label: OriginLabel,
}

impl BundleMeta {
    /// Absolute expiry time.
    #[must_use]
    pub fn expires(&self) -> Timestamp {
        self.created.plus_ms(self.lifetime_ms)
    }

    /// Whether the bundle has expired at `now`.
    #[must_use]
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now >= self.expires()
    }
}
