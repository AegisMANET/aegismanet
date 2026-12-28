//! Binary spray-and-wait (Spyropoulos, Psounis and Raghavendra, 2005).
//!
//! A bundle starts with `L` tokens. A holder with `n > 1` tokens hands `floor(n/2)` to a
//! peer that lacks the bundle and keeps the rest. A holder with one token waits for the
//! destination (direct delivery is handled by the engine).

use super::{Ctx, Forward, ForwardingPolicy, Renewal};
use crate::bundle::BundleMeta;

/// Binary spray-and-wait with `copies` initial tokens.
#[derive(Debug, Clone, Copy)]
pub struct SprayAndWait {
    /// Initial number of tokens, `L`.
    pub copies: u16,
}

impl ForwardingPolicy for SprayAndWait {
    type Gossip = ();

    fn name(&self) -> &'static str {
        "spray-and-wait"
    }

    fn initial_copies(&self, _meta: &BundleMeta) -> u16 {
        self.copies.max(1)
    }

    fn decide(&self, meta: &BundleMeta, _ctx: &Ctx<'_>) -> Forward {
        if meta.copies > 1 {
            Forward::Replicate {
                give: meta.copies / 2,
            }
        } else {
            Forward::No
        }
    }
}

/// Binary spray-and-wait whose copies are renewed while a bundle is under way. Where nodes
/// hardly move, the first copies run out a few hops from the source; renewing them carries
/// the bundle on, at far less airtime than copying it to everyone.
#[derive(Debug, Clone, Copy)]
pub struct SprayAndRenew {
    /// The spray phase.
    pub spray: SprayAndWait,
    /// Age of a bundle at its first renewal (ms).
    pub every_ms: u64,
}

impl ForwardingPolicy for SprayAndRenew {
    type Gossip = ();

    fn name(&self) -> &'static str {
        "spray-and-renew"
    }

    fn initial_copies(&self, meta: &BundleMeta) -> u16 {
        self.spray.initial_copies(meta)
    }

    fn renewal(&self) -> Option<Renewal> {
        Some(Renewal {
            every_ms: self.every_ms,
            copies: self.spray.copies.max(1),
        })
    }

    fn decide(&self, meta: &BundleMeta, ctx: &Ctx<'_>) -> Forward {
        self.spray.decide(meta, ctx)
    }
}
