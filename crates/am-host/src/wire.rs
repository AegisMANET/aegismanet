//! A stand-in frame format so test forwarders can move messages between hosts before
//! `am-wire` defines the real bundle format. Not for use on air: it is JSON, unsigned and
//! uncompressed.

use serde::{Deserialize, Serialize};

use crate::message::{MessageId, Submission};

const MAGIC: &[u8; 4] = b"AMT0";

/// A message in transit between test forwarders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestBundle {
    /// Message id.
    pub id: MessageId,
    /// Originating node.
    pub source_node: String,
    /// Sender display name.
    #[serde(default)]
    pub sender_name: Option<String>,
    /// Content and addressing.
    pub message: Submission,
    /// Creation time.
    pub created_ms: u64,
    /// Remaining hops.
    pub hops_left: u8,
}

impl TestBundle {
    /// Encode as a frame.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend(serde_json::to_vec(self).unwrap_or_default());
        out
    }

    /// Decode a frame; `None` if it is not a test bundle.
    #[must_use]
    pub fn decode(frame: &[u8]) -> Option<Self> {
        frame
            .strip_prefix(MAGIC)
            .and_then(|b| serde_json::from_slice(b).ok())
    }
}
