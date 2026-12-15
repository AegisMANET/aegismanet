//! Spray-and-focus (Spyropoulos, Psounis and Raghavendra, 2007) over any utility router.
//!
//! The spray phase is binary spray-and-wait. A copy left with one token does not wait
//! for the destination: it is handed off to a peer that the inner router judges a
//! better carrier for that destination. With [`super::Prophet`] inside this is the
//! classic algorithm with PRoPHET utilities; with [`super::LawAwareProphet`] the
//! utility is learned per bundle protection state, so a single remaining copy of an
//! encrypted bundle moves towards carriers that can legally take it the rest of the
//! way.

use am_types::{NodeId, Timestamp};

use super::{Ctx, Forward, ForwardingPolicy};
use crate::bundle::BundleMeta;
use crate::law::Envelope;

/// Binary spray with `copies` tokens, then focus using the inner router `R`.
#[derive(Debug, Clone)]
pub struct SprayAndFocus<R> {
    /// Initial number of tokens, `L`.
    pub copies: u16,
    /// Utility router consulted in the focus phase.
    pub inner: R,
    /// Spray only to peers the inner router rates better carriers (utility-gated
    /// spraying), so copies are not left with peers unlikely to deliver them.
    pub gated: bool,
    name: &'static str,
}

impl<R: ForwardingPolicy> SprayAndFocus<R> {
    /// Wrap `inner`; `name` labels results.
    pub fn new(copies: u16, inner: R, name: &'static str) -> Self {
        Self {
            copies,
            inner,
            gated: false,
            name,
        }
    }

    /// Turn utility-gated spraying on or off.
    #[must_use]
    pub fn gated(mut self, gated: bool) -> Self {
        self.gated = gated;
        self
    }
}

impl<R: ForwardingPolicy> ForwardingPolicy for SprayAndFocus<R> {
    type Gossip = R::Gossip;

    fn name(&self) -> &'static str {
        self.name
    }

    fn initial_copies(&self, _meta: &BundleMeta) -> u16 {
        self.copies.max(1)
    }

    fn gossip(&mut self, now: Timestamp) -> Option<Self::Gossip> {
        self.inner.gossip(now)
    }

    fn gossip_wire_len(&self, g: &Self::Gossip) -> usize {
        self.inner.gossip_wire_len(g)
    }

    fn on_contact_up(
        &mut self,
        peer: NodeId,
        env: &Envelope,
        before: Option<&Envelope>,
        now: Timestamp,
    ) {
        self.inner.on_contact_up(peer, env, before, now);
    }

    fn on_gossip(&mut self, peer: NodeId, g: &Self::Gossip, now: Timestamp) {
        self.inner.on_gossip(peer, g, now);
    }

    fn on_contact_down(&mut self, peer: NodeId, now: Timestamp) {
        self.inner.on_contact_down(peer, now);
    }

    fn overclaim(&mut self) {
        self.inner.overclaim();
    }

    fn decide(&self, meta: &BundleMeta, ctx: &Ctx<'_>) -> Forward {
        if meta.copies > 1 {
            if self.gated && self.inner.decide(meta, ctx) == Forward::No {
                return Forward::No;
            }
            return Forward::Replicate {
                give: meta.copies / 2,
            };
        }
        match self.inner.decide(meta, ctx) {
            Forward::No => Forward::No,
            _ => Forward::Handoff,
        }
    }
}
