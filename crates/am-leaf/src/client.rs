//! The leaf side of one connection, without I/O: the counterpart of
//! [`crate::NodeSession`], used by the phone app's shared core and by tests.
//!
//! Send the `Hello` that [`LeafSession::new`] returns as soon as the link is up, feed
//! each decoded [`Message`] from the node to [`LeafSession::on_message`], and act on the
//! [`LeafEvent`]s it returns. The session does not keep bundles: the caller's outbox does,
//! until the node (or the mesh behind it) has taken them.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::msg::{Bye, Hello, Message, Refusal};
use crate::{FRAME_OVERHEAD, VERSION};

/// What the leaf must do or know after a message from the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeafEvent {
    /// Send this to the node.
    Send(Message),
    /// The node said hello; bundles can flow.
    Ready(Hello),
    /// The node took submission `seq`.
    Accepted {
        /// Sequence number from [`LeafSession::submit`].
        seq: u32,
        /// The node took custody: the leaf may delete its copy.
        custody: bool,
        /// The node's id for the bundle.
        bundle_id: Vec<u8>,
    },
    /// The node did not take submission `seq`.
    Refused {
        /// Sequence number.
        seq: u32,
        /// Why.
        reason: Refusal,
    },
    /// A bundle for the leaf. Answer with [`LeafSession::ack`] once it is stored.
    Delivered {
        /// Cursor to acknowledge.
        cursor: u64,
        /// Bundle bytes.
        bundle: Vec<u8>,
    },
    /// The connection is over (after any `Send` before it).
    Closed(Bye),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    AwaitHello,
    Ready,
    Closed,
}

/// The leaf side of one connection.
#[derive(Debug)]
pub struct LeafSession {
    state: State,
    me: Hello,
    node: Option<Hello>,
    next_seq: u32,
    /// Submissions not yet answered.
    open: Vec<u32>,
}

impl LeafSession {
    /// A session for a leaf that introduces itself with `me`. Returns the session and the
    /// leaf's `Hello`, which the leaf sends first.
    #[must_use]
    pub fn new(me: Hello) -> (Self, Message) {
        let hello = Message::Hello(me.clone());
        (
            Self {
                state: State::AwaitHello,
                me,
                node: None,
                next_seq: 1,
                open: Vec::new(),
            },
            hello,
        )
    }

    /// The node's hello, once received.
    #[must_use]
    pub const fn node(&self) -> Option<&Hello> {
        self.node.as_ref()
    }

    /// The connection can carry bundles.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.state == State::Ready
    }

    /// Submissions sent and not yet answered.
    #[must_use]
    pub fn unanswered(&self) -> &[u32] {
        &self.open
    }

    /// Largest bundle either side accepts.
    #[must_use]
    pub fn max_bundle(&self) -> usize {
        let theirs = self.node.as_ref().map_or(0, |h| usize::from(h.max_frame));
        usize::from(self.me.max_frame)
            .min(theirs)
            .saturating_sub(FRAME_OVERHEAD)
    }

    fn close(&mut self, why: Bye) -> Vec<LeafEvent> {
        self.state = State::Closed;
        vec![LeafEvent::Send(Message::Bye(why)), LeafEvent::Closed(why)]
    }

    fn answered(&mut self, seq: u32) -> bool {
        match self.open.iter().position(|s| *s == seq) {
            Some(i) => {
                self.open.swap_remove(i);
                true
            }
            None => false,
        }
    }

    /// Handle one message from the node.
    pub fn on_message(&mut self, m: Message) -> Vec<LeafEvent> {
        match (self.state, m) {
            (State::Closed, _) => Vec::new(),
            (_, Message::Bye(why)) => {
                self.state = State::Closed;
                vec![LeafEvent::Closed(why)]
            }
            (State::AwaitHello, Message::Hello(h)) => {
                if h.version != VERSION {
                    return self.close(Bye::Version);
                }
                self.state = State::Ready;
                self.node = Some(h.clone());
                vec![LeafEvent::Ready(h)]
            }
            (State::AwaitHello, _) | (State::Ready, Message::Hello(_)) => self.close(Bye::Protocol),
            (
                State::Ready,
                Message::Accepted {
                    seq,
                    custody,
                    bundle_id,
                },
            ) => {
                if !self.answered(seq) {
                    return Vec::new();
                }
                vec![LeafEvent::Accepted {
                    seq,
                    custody,
                    bundle_id,
                }]
            }
            (State::Ready, Message::Refused { seq, reason }) => {
                if !self.answered(seq) {
                    return Vec::new();
                }
                vec![LeafEvent::Refused { seq, reason }]
            }
            (State::Ready, Message::Deliver { cursor, bundle }) => {
                vec![LeafEvent::Delivered { cursor, bundle }]
            }
            // Leaf-to-node messages coming from the node.
            (
                State::Ready,
                Message::Submit { .. } | Message::Fetch { .. } | Message::Ack { .. },
            ) => self.close(Bye::Protocol),
        }
    }

    /// Submit a bundle. Returns its sequence number and the message to send, or `None`
    /// if the link is not ready or the bundle is too large for it.
    pub fn submit(&mut self, bundle: Vec<u8>) -> Option<(u32, Message)> {
        if !self.is_ready() || bundle.len() > self.max_bundle() {
            return None;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        self.open.push(seq);
        Some((seq, Message::Submit { seq, bundle }))
    }

    /// Ask for bundles for `endpoints` after `cursor` (0 for all held).
    #[must_use]
    pub fn fetch(&self, cursor: u64, endpoints: Vec<String>) -> Option<Message> {
        self.is_ready()
            .then_some(Message::Fetch { cursor, endpoints })
    }

    /// Acknowledge everything up to `cursor`.
    #[must_use]
    pub fn ack(&self, cursor: u64) -> Option<Message> {
        self.is_ready().then_some(Message::Ack { cursor })
    }

    /// Close from the leaf side.
    pub fn bye(&mut self, why: Bye) -> Vec<LeafEvent> {
        if self.state == State::Closed {
            return Vec::new();
        }
        self.close(why)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::{Phy, FLAG_NODE};
    use crate::session::{Event, NodeSession};

    fn hello(flags: u8, max_frame: u16) -> Hello {
        Hello {
            version: VERSION,
            flags,
            max_frame,
            phy: Phy::Le1M,
            id: vec![7; 16],
        }
    }

    /// Run a message through encode and decode, as the link would.
    fn wire(m: &Message) -> Message {
        Message::decode(&m.encode()).unwrap()
    }

    #[test]
    fn leaf_and_node_sessions_talk() {
        let (mut node, node_hello) = NodeSession::new(hello(FLAG_NODE, 4096));
        let (mut leaf, leaf_hello) = LeafSession::new(hello(0, 1024));
        assert!(leaf.submit(b"early".to_vec()).is_none(), "not ready");

        assert!(matches!(
            node.on_message(wire(&leaf_hello)).as_slice(),
            [Event::Ready(_)]
        ));
        assert!(matches!(
            leaf.on_message(wire(&node_hello)).as_slice(),
            [LeafEvent::Ready(_)]
        ));
        assert_eq!(leaf.max_bundle(), 1024 - FRAME_OVERHEAD);

        let (seq, sub) = leaf.submit(b"hello mesh".to_vec()).unwrap();
        assert_eq!(leaf.unanswered(), &[seq]);
        let ev = node.on_message(wire(&sub));
        assert_eq!(
            ev,
            vec![Event::Submitted {
                seq,
                bundle: b"hello mesh".to_vec()
            }]
        );
        let ans = node.accept(seq, false, vec![1]);
        assert_eq!(
            leaf.on_message(wire(&ans)),
            vec![LeafEvent::Accepted {
                seq,
                custody: false,
                bundle_id: vec![1]
            }]
        );
        assert!(leaf.unanswered().is_empty());
        assert!(
            leaf.on_message(wire(&ans)).is_empty(),
            "a second answer for the same seq is ignored"
        );

        let f = leaf.fetch(0, vec!["me".into()]).unwrap();
        node.on_message(wire(&f));
        let d = node.deliver(b"for you".to_vec()).unwrap();
        assert_eq!(
            leaf.on_message(wire(&d)),
            vec![LeafEvent::Delivered {
                cursor: 1,
                bundle: b"for you".to_vec()
            }]
        );
        let a = leaf.ack(1).unwrap();
        assert_eq!(node.on_message(wire(&a)), vec![Event::Acked(1)]);
    }

    #[test]
    fn refusals_and_protocol_errors() {
        let (mut leaf, _) = LeafSession::new(hello(0, 512));
        assert_eq!(
            leaf.on_message(Message::Ack { cursor: 1 }).last(),
            Some(&LeafEvent::Closed(Bye::Protocol)),
            "anything before hello"
        );

        let (mut leaf, _) = LeafSession::new(hello(0, 512));
        let mut h = hello(FLAG_NODE, 512);
        h.version = 9;
        assert_eq!(
            leaf.on_message(Message::Hello(h)),
            vec![
                LeafEvent::Send(Message::Bye(Bye::Version)),
                LeafEvent::Closed(Bye::Version)
            ]
        );

        let (mut leaf, _) = LeafSession::new(hello(0, 512));
        leaf.on_message(Message::Hello(hello(FLAG_NODE, 512)));
        assert!(leaf.submit(vec![0; 600]).is_none(), "too large");
        let (seq, _) = leaf.submit(vec![0; 10]).unwrap();
        assert_eq!(
            leaf.on_message(Message::Refused {
                seq,
                reason: Refusal::StoreFull
            }),
            vec![LeafEvent::Refused {
                seq,
                reason: Refusal::StoreFull
            }]
        );
        assert_eq!(
            leaf.on_message(Message::Submit {
                seq: 1,
                bundle: Vec::new()
            })
            .last(),
            Some(&LeafEvent::Closed(Bye::Protocol)),
            "node-bound message from the node"
        );
    }
}
