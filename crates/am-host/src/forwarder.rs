//! The routing seam. Like `dtn-core`, a forwarder is sans-IO: the runtime feeds it inputs
//! and carries out the actions it returns, after checking every transmission against the
//! link's legal envelope. The live router (`dtn`, a `dtn-core` engine) is in the
//! `am-router` crate and registers itself like any other component.
//!
//! The two builtins exist for testing the host, not as routing proposals:
//! `local-only` never transmits; `flood-test` floods every link with a hop limit.

use std::collections::{HashSet, VecDeque};

use crate::caps::LinkCapabilities;
use crate::driver::LinkId;
use crate::message::{Destination, Flow, Lifecycle, MessageId, MessageRecord};
use crate::policy::Envelope;
use crate::profile::ModeProfile;
use crate::wire::TestBundle;

/// A link as the forwarder sees it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LinkView {
    /// Id.
    pub id: LinkId,
    /// Capabilities reported by the driver.
    pub caps: LinkCapabilities,
    /// Current legal envelope.
    pub envelope: Envelope,
    /// What is waiting in the link's transmit queue.
    pub queue: crate::txq::QueueView,
}

/// What the forwarder can see when it handles an input.
#[derive(Debug)]
pub struct ForwarderCtx<'a> {
    /// This node's id.
    pub local_node: &'a str,
    /// This node's display name (`[node] name`).
    pub node_name: &'a str,
    /// Links that are up.
    pub links: &'a [LinkView],
    /// Active mode profile (its `routing` table is for the forwarder).
    pub profile: &'a ModeProfile,
    /// Whether amateur links carry messages for people without a licence.
    pub third_party: am_types::ThirdPartyTraffic,
    /// Now, ms since the Unix epoch.
    pub now_ms: u64,
    /// What this node's backbone driver and router share about its gateway role.
    pub gateway: &'a crate::gateway::GatewayDirectory,
}

/// Inputs to a forwarder.
#[derive(Debug)]
pub enum ForwarderInput<'a> {
    /// A local user submitted a message (already stored, state `Queued`).
    Submitted(&'a MessageRecord),
    /// The person whom a message held at this node is for has moved: send it on to the
    /// node where they are now. The message is one that arrived here, or one written here.
    SendOn {
        /// The message.
        message: &'a MessageRecord,
        /// That node (hex id).
        node: &'a str,
    },
    /// A frame arrived on a link.
    Frame {
        /// Link.
        link: &'a LinkId,
        /// Bytes.
        data: &'a [u8],
        /// Signal quality and sender details, where the driver knows them.
        meta: &'a crate::driver::FrameMeta,
    },
    /// A link came up.
    LinkUp(&'a LinkId),
    /// A link went down.
    LinkDown {
        /// Link.
        link: &'a LinkId,
        /// Why, in words for the operator's log.
        reason: &'a str,
    },
    /// Periodic tick (about once a second).
    Tick,
    /// The mode profile changed (also after the policy changed).
    ProfileChanged,
    /// The runtime did not send a frame the forwarder asked for: the envelope or the
    /// policy refused it, it was larger than the MTU, or the link's queue was full.
    Refused {
        /// Link.
        link: &'a LinkId,
        /// Why.
        reason: &'a str,
    },
    /// A keyed [`Action::Transmit`] left the link's queue and was handed to the driver.
    /// A paced radio driver puts it on air within about one frame's airtime.
    Sent {
        /// Link.
        link: &'a LinkId,
        /// The unit's key.
        key: u64,
        /// The frequency it went out on, where the driver reported one. From drivers
        /// that confirm transmission this input comes once the unit is on air, not at
        /// hand-off.
        frequency_hz: Option<u64>,
    },
    /// A link moved to a slot after [`Action::Tune`], or could not (`error`).
    Tuned {
        /// Link.
        link: &'a LinkId,
        /// The slot asked for.
        slot: u8,
        /// Why it could not move; `None`: it did.
        error: Option<&'a str>,
    },
    /// The operator asked for something on a link (issue 72).
    Operator {
        /// Link.
        link: &'a LinkId,
        /// What.
        command: OperatorCommand,
    },
    /// A keyed [`Action::Transmit`] was handed to a driver that dropped it (a frame of
    /// it) instead of sending it: the rig was off frequency, there was no callsign, or
    /// the frame was too large.
    NotSent {
        /// Link.
        link: &'a LinkId,
        /// The unit's key.
        key: u64,
        /// Why.
        reason: &'a str,
    },
}

/// What a forwarder asks the runtime to do.
#[derive(Debug, Clone)]
pub enum Action {
    /// Queue frames on a link. They go out together, in order, with nothing between
    /// them (the pieces of one fragmented frame), or not at all. The runtime drops them
    /// if the link's envelope refuses them, if the policy does not admit every one of
    /// `messages` to the link, or if the link's queue is too full for
    /// `class`.
    Transmit {
        /// Link.
        link: LinkId,
        /// The frames, each within the link's MTU.
        frames: Vec<Vec<u8>>,
        /// The messages the frames carry, for admission and lifecycle (none for control
        /// frames, several when they go out together).
        messages: Vec<MessageRecord>,
        /// How urgent: the queue sends urgent units first.
        class: crate::txq::TxClass,
        /// A unit still queued with the same key is replaced by this one. Keyed units
        /// are reported with [`ForwarderInput::Sent`] when they leave the queue.
        key: Option<u64>,
    },
    /// Take the unit with this key out of the link's queue, if it is still there (for
    /// example a resend whose ack came in the meantime).
    Withdraw {
        /// Link.
        link: LinkId,
        /// Key.
        key: u64,
    },
    /// Move a link to working slot `slot` (0: its calling channel), after the frames
    /// already given for it. Only for links whose capabilities offer slots.
    Tune {
        /// Link.
        link: LinkId,
        /// Slot.
        slot: u8,
    },
    /// Store a message received for this node or one of its groups.
    Deliver(Box<MessageRecord>),
    /// Change a stored message's state (for example on a delivery receipt).
    SetState {
        /// Message.
        id: MessageId,
        /// New state.
        state: Lifecycle,
    },
    /// Tell the operator about a condition (issue 72).
    Notify(Notice),
}

/// What an operator can ask a forwarder to do on a link (issue 72).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OperatorCommand {
    /// Identify the station on the link now.
    SendIdent,
    /// Leave any working slot and go back to the calling channel.
    CallingChannel,
}

/// A condition the operator should know about, raised by a forwarder (issue 72).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Notice {
    /// The link concerned, if one is.
    pub link: Option<LinkId>,
    /// A short fixed name for the condition, such as `no-acks` or `stuck-bundle`.
    pub condition: &'static str,
    /// For the operator.
    pub detail: String,
    /// The condition has ended (raised earlier with the same link and name).
    pub cleared: bool,
}

/// A pluggable forwarding strategy.
pub trait Forwarder: Send {
    /// Short name.
    fn kind(&self) -> &'static str;

    /// Handle one input.
    fn handle(&mut self, ctx: &ForwarderCtx<'_>, input: ForwarderInput<'_>) -> Vec<Action>;

    /// Whether this forwarder can route to a destination, checked before a submitted
    /// message is accepted, so that nothing is queued that could never be sent.
    ///
    /// # Errors
    /// Why it cannot, for the sender.
    fn check_destination(
        &self,
        _ctx: &ForwarderCtx<'_>,
        _d: &crate::message::Destination,
    ) -> Result<(), String> {
        Ok(())
    }

    /// Withdraw a message this node sent (see [`crate::Node::cancel`]).
    ///
    /// # Errors
    /// A reason for the user when the message cannot be cancelled.
    fn cancel(
        &mut self,
        _ctx: &ForwarderCtx<'_>,
        _rec: &MessageRecord,
    ) -> Result<Vec<Action>, String> {
        Err(format!(
            "the '{}' forwarder cannot cancel messages",
            self.kind()
        ))
    }

    /// The radio log for the management UI: stations worked on radio links and a
    /// timeline of the newest `limit` frames sent or heard there. `null` if the
    /// forwarder keeps none.
    fn radio_log(&self, _ctx: &ForwarderCtx<'_>, _limit: usize) -> serde_json::Value {
        serde_json::Value::Null
    }

    /// The forwarder's state for the management UI. `null` if it has none to show.
    fn status(&self, _ctx: &ForwarderCtx<'_>) -> serde_json::Value {
        serde_json::Value::Null
    }
}

/// Never transmits. Messages to this node are delivered locally; everything else waits.
#[derive(Debug, Default)]
pub struct LocalOnly;

impl Forwarder for LocalOnly {
    fn kind(&self) -> &'static str {
        "local-only"
    }

    fn handle(&mut self, ctx: &ForwarderCtx<'_>, input: ForwarderInput<'_>) -> Vec<Action> {
        match input {
            ForwarderInput::Submitted(rec) if rec.is_for_node(ctx.local_node) => {
                vec![Action::SetState {
                    id: rec.id,
                    state: Lifecycle::Delivered,
                }]
            }
            _ => Vec::new(),
        }
    }
}

/// Floods every message to every link, with a hop limit and duplicate suppression.
/// For testing adapters, drivers and policies end to end. Not a routing proposal.
#[derive(Debug)]
pub struct FloodTest {
    hops: u8,
    seen: HashSet<MessageId>,
    order: VecDeque<MessageId>,
    waiting: Vec<TestBundle>,
}

const SEEN_CAP: usize = 4096;

impl FloodTest {
    /// A flooder with the given hop limit.
    #[must_use]
    pub fn new(hops: u8) -> Self {
        Self {
            hops,
            seen: HashSet::new(),
            order: VecDeque::new(),
            waiting: Vec::new(),
        }
    }

    fn remember(&mut self, id: MessageId) -> bool {
        if !self.seen.insert(id) {
            return false;
        }
        self.order.push_back(id);
        if self.order.len() > SEEN_CAP {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }

    fn to_record(b: &TestBundle, flow: Flow, state: Lifecycle) -> MessageRecord {
        MessageRecord {
            id: b.id,
            seq: 0,
            flow,
            source_node: b.source_node.clone(),
            owner: None,
            sender_name: b.sender_name.clone(),
            from_person: None,
            message: b.message.clone(),
            label: Default::default(),
            created_ms: b.created_ms,
            updated_ms: b.created_ms,
            state,
        }
    }

    fn send(b: &TestBundle, links: &[LinkView], except: Option<&LinkId>) -> Vec<Action> {
        let frame = b.encode();
        let rec = Self::to_record(b, Flow::Outbound, Lifecycle::Queued);
        links
            .iter()
            .filter(|l| Some(&l.id) != except && l.envelope.may_transmit)
            .map(|l| Action::Transmit {
                link: l.id.clone(),
                frames: vec![frame.clone()],
                messages: vec![rec.clone()],
                class: crate::txq::TxClass::Bulk,
                key: None,
            })
            .collect()
    }
}

impl Default for FloodTest {
    fn default() -> Self {
        Self::new(4)
    }
}

impl Forwarder for FloodTest {
    fn kind(&self) -> &'static str {
        "flood-test"
    }

    fn handle(&mut self, ctx: &ForwarderCtx<'_>, input: ForwarderInput<'_>) -> Vec<Action> {
        match input {
            ForwarderInput::Submitted(rec) => {
                self.remember(rec.id);
                if rec.is_for_node(ctx.local_node) {
                    return vec![Action::SetState {
                        id: rec.id,
                        state: Lifecycle::Delivered,
                    }];
                }
                let b = TestBundle {
                    id: rec.id,
                    source_node: rec.source_node.clone(),
                    sender_name: rec.sender_name.clone(),
                    message: rec.message.clone(),
                    created_ms: rec.created_ms,
                    hops_left: self.hops,
                };
                let out = Self::send(&b, ctx.links, None);
                if out.is_empty() {
                    self.waiting.push(b);
                }
                out
            }
            ForwarderInput::LinkUp(_) => {
                let waiting = std::mem::take(&mut self.waiting);
                let mut out = Vec::new();
                for b in waiting {
                    let sent = Self::send(&b, ctx.links, None);
                    if sent.is_empty() {
                        self.waiting.push(b);
                    }
                    out.extend(sent);
                }
                out
            }
            ForwarderInput::Frame { link, data, .. } => {
                let Some(mut b) = TestBundle::decode(data) else {
                    return Vec::new();
                };
                if b.source_node == ctx.local_node || !self.remember(b.id) {
                    return Vec::new();
                }
                let mut out = Vec::new();
                let for_us = match &b.message.destination {
                    Destination::Node { id: node } | Destination::Person { node, .. } => {
                        node.eq_ignore_ascii_case(ctx.local_node)
                    }
                    _ => true,
                };
                if for_us {
                    let rec = Self::to_record(&b, Flow::Inbound, Lifecycle::Received);
                    out.push(Action::Deliver(Box::new(rec)));
                }
                let unicast_done = for_us && !b.message.destination.is_group();
                if !unicast_done && b.hops_left > 1 {
                    b.hops_left -= 1;
                    out.extend(Self::send(&b, ctx.links, Some(link)));
                }
                out
            }
            _ => Vec::new(),
        }
    }
}
