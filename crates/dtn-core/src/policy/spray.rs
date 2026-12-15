//! Binary spray-and-wait (Spyropoulos, Psounis and Raghavendra, 2005).
//!
//! A bundle starts with `L` tokens. A holder with `n > 1` tokens hands `floor(n/2)` to a
//! peer that lacks the bundle and keeps the rest. A holder with one token waits for the
//! destination (direct delivery is handled by the engine).

use super::{Ctx, Forward, ForwardingPolicy};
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
