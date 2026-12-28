//! Forwarding policies: who gets a copy of what.
//!
//! The engine handles everything that is not a routing choice: admission against the
//! legal envelope, direct delivery to the destination, ordering by tier, and copy
//! accounting. A policy only answers "should this peer get a copy, and how many
//! replication tokens should go with it?".

use am_types::{CarrierClass, NodeId, Timestamp};

use crate::bundle::BundleMeta;
use crate::law::Envelope;

pub mod backbone;
pub mod encounter;
pub mod epidemic;
pub mod law_aware;
pub mod prophet;
pub mod spray;
pub mod spray_focus;

pub use backbone::{Backbone, BackboneGossip, BackboneParams, ExitRoute};
pub use encounter::{EncounterParams, EncounterWeighted};
pub use epidemic::Epidemic;
pub use law_aware::LawAwareProphet;
pub use prophet::{Prophet, ProphetParams};
pub use spray::{SprayAndRenew, SprayAndWait};
pub use spray_focus::SprayAndFocus;

/// Context for one forwarding decision.
#[derive(Debug, Clone, Copy)]
pub struct Ctx<'a> {
    /// This node.
    pub me: NodeId,
    /// The peer being considered.
    pub peer: NodeId,
    /// Legal envelope of the link to the peer.
    pub env: &'a Envelope,
    /// Current time.
    pub now: Timestamp,
}

/// A policy's verdict for one bundle and one peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forward {
    /// Do not send.
    No,
    /// Send a copy carrying `give` replication tokens
    /// ([`crate::UNLIMITED_COPIES`] for unlimited replication).
    Replicate {
        /// Tokens handed to the peer.
        give: u16,
    },
    /// Move this copy, with all its tokens, to the peer and drop it here once sent
    /// (single-copy forwarding, as in the focus phase of spray-and-focus).
    Handoff,
}

/// Giving copies again to a bundle that is still under way: when it is `every_ms` old,
/// then at twice, four times and eight times that age, and so on. The mesh drops a bundle
/// once word of its delivery arrives, so one that is still held has probably not arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Renewal {
    /// Age at the first renewal (ms, at least 1).
    pub every_ms: u64,
    /// Copies the bundle may be given again on this node. 0: none, but the node still
    /// offers bundles renewed less often first.
    pub copies: u16,
}

impl Renewal {
    /// Renewals due by `now` for a bundle created at `created`.
    #[must_use]
    pub fn count(&self, created: Timestamp, now: Timestamp) -> u8 {
        let periods = now.0.saturating_sub(created.0) / self.every_ms.max(1);
        // At most 64, so the cast is exact.
        #[allow(clippy::cast_possible_truncation)]
        let n = (u64::BITS - periods.leading_zeros()) as u8;
        n
    }
}

/// A routing scheme plugged into the engine.
pub trait ForwardingPolicy {
    /// Routing state exchanged in the hello at contact start.
    type Gossip: Clone;

    /// Short name for logs and result files.
    fn name(&self) -> &'static str;

    /// Replication tokens a newly originated bundle starts with.
    fn initial_copies(&self, _meta: &BundleMeta) -> u16 {
        crate::UNLIMITED_COPIES
    }

    /// How this node gives copies again to a bundle for one node that is still under way.
    /// `None`: never.
    fn renewal(&self) -> Option<Renewal> {
        None
    }

    /// Routing state to put in the hello, if any.
    fn gossip(&mut self, _now: Timestamp) -> Option<Self::Gossip> {
        None
    }

    /// Encoded size of `gossip` in bytes, for overhead accounting.
    fn gossip_wire_len(&self, _gossip: &Self::Gossip) -> usize {
        0
    }

    /// A link to `peer` opened. `env` is the union of the envelopes of all open links
    /// to that peer and `before` the union before this link opened (`None` if it is
    /// the first). Called only when that union changes, so an encounter is counted
    /// once however many parallel links it uses.
    fn on_contact_up(
        &mut self,
        _peer: NodeId,
        _env: &Envelope,
        _before: Option<&Envelope>,
        _now: Timestamp,
    ) {
    }

    /// The peer's hello carried this routing state (first link to the peer only).
    fn on_gossip(&mut self, _peer: NodeId, _gossip: &Self::Gossip, _now: Timestamp) {}

    /// The last link to `peer` closed.
    fn on_contact_down(&mut self, _peer: NodeId, _now: Timestamp) {}

    /// Turn this node into a misbehaving one that advertises maximal routing utility
    /// (simulation of a lying node; policies without utility ignore it).
    fn overclaim(&mut self) {}

    /// The node's own estimate of how much it moves, in `0..=1` (below 1 when it knows
    /// it is parked). Policies that do not use it ignore it.
    fn set_mobility_hint(&mut self, _factor: f32) {}

    /// This node's region (H3 resolution-3 cell index) and whether it is a backbone
    /// gateway with a working uplink. Policies without backbone routing ignore it.
    fn set_backbone(&mut self, _region: Option<u64>, _gateway: bool) {}

    /// Exit gateways per region, from the host's catalog (gateways only). Policies
    /// without backbone routing ignore it.
    fn set_exits(&mut self, _routes: &[backbone::ExitRoute]) {}

    /// A copy of bundle `id` reached `peer` over `carrier`. Policies that do not need
    /// to remember what they sent ignore it.
    fn on_sent(
        &mut self,
        _id: &crate::bundle::BundleId,
        _peer: NodeId,
        _carrier: CarrierClass,
        _now: Timestamp,
    ) {
    }

    /// Whether a copy sent to `peer` over `carrier` crosses the backbone (and is marked
    /// [`BundleMeta::backboned`](crate::bundle::BundleMeta::backboned)). By default any
    /// internet link; backbone routing narrows it to gateway-to-gateway links, so an IP
    /// LAN between radio nodes is an ordinary link.
    fn backbone_hop(&self, _peer: NodeId, carrier: CarrierClass) -> bool {
        carrier == CarrierClass::Internet
    }

    /// Should `peer` get a copy of `meta`? Called only for admissible bundles the peer
    /// does not already hold and is not the destination of.
    fn decide(&self, meta: &BundleMeta, ctx: &Ctx<'_>) -> Forward;
}
