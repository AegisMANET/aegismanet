//! The node side of one leaf connection, without I/O.
//!
//! Feed it each decoded [`Message`] from the leaf with [`NodeSession::on_message`] and
//! act on the [`Event`]s it returns. Whether to take a submission, and with custody, is
//! the node's decision ([`NodeSession::accept`] or [`NodeSession::refuse`]); bundles for
//! the leaf go out through [`NodeSession::deliver`] once the leaf has asked with `Fetch`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::msg::{Bye, Hello, Message, Refusal};
use crate::VERSION;

/// What the node must do after a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Send this to the leaf.
    Send(Message),
    /// The leaf said hello; the link is ready.
    Ready(Hello),
    /// The leaf submitted a bundle. Answer with [`NodeSession::accept`] or
    /// [`NodeSession::refuse`].
    Submitted {
        /// Sequence number to answer.
        seq: u32,
        /// Bundle bytes.
        bundle: Vec<u8>,
    },
    /// The leaf wants bundles for these endpoints, after this cursor.
    Wants {
        /// Endpoints.
        endpoints: Vec<String>,
        /// Last cursor the leaf has.
        cursor: u64,
    },
    /// The leaf has everything up to this cursor; the node may release those copies.
    Acked(u64),
    /// The connection is over (after any `Send` before it).
    Closed(Bye),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    AwaitHello,
    Ready,
    Closed,
}

/// The node side of one leaf connection.
#[derive(Debug)]
pub struct NodeSession {
    state: State,
    me: Hello,
    leaf: Option<Hello>,
    fetching: bool,
    next_cursor: u64,
}

impl NodeSession {
    /// A session for a node that introduces itself with `me`. Returns the session and
    /// the node's `Hello`, which the node sends first.
    #[must_use]
    pub fn new(me: Hello) -> (Self, Message) {
        let hello = Message::Hello(me.clone());
        (
            Self {
                state: State::AwaitHello,
                me,
                leaf: None,
                fetching: false,
                next_cursor: 1,
            },
            hello,
        )
    }

    /// The leaf's hello, once received.
    #[must_use]
    pub const fn leaf(&self) -> Option<&Hello> {
        self.leaf.as_ref()
    }

    /// The connection can carry bundles.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.state == State::Ready
    }

    /// The leaf has asked for bundles with `Fetch`.
    #[must_use]
    pub const fn is_fetching(&self) -> bool {
        self.fetching
    }

    /// Largest bundle the leaf accepts in a `Deliver`, and the node in a `Submit`
    /// (header bytes taken off).
    #[must_use]
    pub fn max_bundle(&self) -> usize {
        let theirs = self.leaf.as_ref().map_or(0, |h| usize::from(h.max_frame));
        usize::from(self.me.max_frame)
            .min(theirs)
            .saturating_sub(crate::FRAME_OVERHEAD)
    }

    fn close(&mut self, why: Bye) -> Vec<Event> {
        self.state = State::Closed;
        vec![Event::Send(Message::Bye(why)), Event::Closed(why)]
    }

    /// Handle one message from the leaf.
    pub fn on_message(&mut self, m: Message) -> Vec<Event> {
        match (self.state, m) {
            (State::Closed, _) => Vec::new(),
            (_, Message::Bye(why)) => {
                self.state = State::Closed;
                vec![Event::Closed(why)]
            }
            (State::AwaitHello, Message::Hello(h)) => {
                if h.version != VERSION {
                    return self.close(Bye::Version);
                }
                self.state = State::Ready;
                self.leaf = Some(h.clone());
                vec![Event::Ready(h)]
            }
            (State::AwaitHello, _) | (State::Ready, Message::Hello(_)) => self.close(Bye::Protocol),
            (State::Ready, Message::Submit { seq, bundle }) => {
                if bundle.len() > self.max_bundle() {
                    return vec![Event::Send(Message::Refused {
                        seq,
                        reason: Refusal::TooLarge,
                    })];
                }
                vec![Event::Submitted { seq, bundle }]
            }
            (State::Ready, Message::Fetch { cursor, endpoints }) => {
                self.fetching = true;
                vec![Event::Wants { endpoints, cursor }]
            }
            (State::Ready, Message::Ack { cursor }) => vec![Event::Acked(cursor)],
            // Node-to-leaf messages coming from the leaf.
            (
                State::Ready,
                Message::Accepted { .. } | Message::Refused { .. } | Message::Deliver { .. },
            ) => self.close(Bye::Protocol),
        }
    }

    /// Take a submission.
    #[must_use]
    pub const fn accept(&self, seq: u32, custody: bool, bundle_id: Vec<u8>) -> Message {
        Message::Accepted {
            seq,
            custody,
            bundle_id,
        }
    }

    /// Refuse a submission.
    #[must_use]
    pub const fn refuse(&self, seq: u32, reason: Refusal) -> Message {
        Message::Refused { seq, reason }
    }

    /// A bundle for the leaf, if it has asked for bundles and the bundle fits. Cursors
    /// count up from 1 within this connection.
    pub fn deliver(&mut self, bundle: Vec<u8>) -> Option<Message> {
        if !self.is_ready() || !self.fetching || bundle.len() > self.max_bundle() {
            return None;
        }
        let cursor = self.next_cursor;
        self.next_cursor += 1;
        Some(Message::Deliver { cursor, bundle })
    }

    /// Close from the node side.
    pub fn bye(&mut self, why: Bye) -> Vec<Event> {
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

    fn hello(version: u8, flags: u8) -> Hello {
        Hello {
            version,
            flags,
            max_frame: 512,
            phy: Phy::Le1M,
            id: vec![1, 2],
        }
    }

    #[test]
    fn hand_off_and_fetch() {
        let (mut s, first) = NodeSession::new(hello(1, FLAG_NODE));
        assert!(matches!(first, Message::Hello(_)));
        assert!(s.deliver(b"early".to_vec()).is_none(), "not ready");
        assert_eq!(
            s.on_message(Message::Hello(hello(1, 0))),
            vec![Event::Ready(hello(1, 0))]
        );
        let ev = s.on_message(Message::Submit {
            seq: 5,
            bundle: b"sos".to_vec(),
        });
        assert_eq!(
            ev,
            vec![Event::Submitted {
                seq: 5,
                bundle: b"sos".to_vec()
            }]
        );
        assert_eq!(
            s.accept(5, true, vec![9]),
            Message::Accepted {
                seq: 5,
                custody: true,
                bundle_id: vec![9]
            }
        );
        assert!(s.deliver(b"x".to_vec()).is_none(), "leaf has not fetched");
        let ev = s.on_message(Message::Fetch {
            cursor: 0,
            endpoints: vec!["me".into()],
        });
        assert_eq!(
            ev,
            vec![Event::Wants {
                endpoints: vec!["me".into()],
                cursor: 0
            }]
        );
        assert_eq!(
            s.deliver(b"hi".to_vec()),
            Some(Message::Deliver {
                cursor: 1,
                bundle: b"hi".to_vec()
            })
        );
        assert_eq!(
            s.on_message(Message::Ack { cursor: 1 }),
            vec![Event::Acked(1)]
        );
    }

    #[test]
    fn oversized_submission_is_refused() {
        let (mut s, _) = NodeSession::new(hello(1, FLAG_NODE));
        s.on_message(Message::Hello(hello(1, 0)));
        let ev = s.on_message(Message::Submit {
            seq: 1,
            bundle: vec![0; 600],
        });
        assert_eq!(
            ev,
            vec![Event::Send(Message::Refused {
                seq: 1,
                reason: Refusal::TooLarge
            })]
        );
    }

    #[test]
    fn wrong_version_and_protocol_errors_close() {
        let (mut s, _) = NodeSession::new(hello(1, FLAG_NODE));
        assert_eq!(
            s.on_message(Message::Hello(hello(2, 0))),
            vec![
                Event::Send(Message::Bye(Bye::Version)),
                Event::Closed(Bye::Version)
            ]
        );
        assert!(s.on_message(Message::Ack { cursor: 1 }).is_empty());

        let (mut s, _) = NodeSession::new(hello(1, FLAG_NODE));
        let ev = s.on_message(Message::Submit {
            seq: 1,
            bundle: Vec::new(),
        });
        assert_eq!(
            ev.last(),
            Some(&Event::Closed(Bye::Protocol)),
            "submit before hello"
        );
    }
}
