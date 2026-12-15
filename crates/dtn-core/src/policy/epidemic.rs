//! Epidemic routing (Vahdat and Becker, 2000): every peer gets a copy.

use super::{Ctx, Forward, ForwardingPolicy};
use crate::bundle::BundleMeta;
use crate::UNLIMITED_COPIES;

/// Flood to every peer that lacks the bundle.
#[derive(Debug, Clone, Copy, Default)]
pub struct Epidemic;

impl ForwardingPolicy for Epidemic {
    type Gossip = ();

    fn name(&self) -> &'static str {
        "epidemic"
    }

    fn decide(&self, _meta: &BundleMeta, _ctx: &Ctx<'_>) -> Forward {
        Forward::Replicate {
            give: UNLIMITED_COPIES,
        }
    }
}
