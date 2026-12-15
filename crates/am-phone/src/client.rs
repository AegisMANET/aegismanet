//! [`LeafClient`]: the phone's side of a BLE leaf link, with the outbox.
//!
//! The native layer owns Bluetooth. It tells the client when the TX subscription is up
//! ([`LeafClient::connected`]), passes every notified fragment to
//! [`LeafClient::received`], writes every fragment the client returns to RX (write
//! without response, in order), and reports the end of the link
//! ([`LeafClient::disconnected`]). Everything else (hello, submission, fetch, acks,
//! retries after a broken link) happens here.
//!
//! A message moves through [`OutboxState`]: `Queued` until a link is ready, `Sent` once
//! submitted, `HandedOff` when the node has received it, `InMesh` when the node's router
//! has signed for it. A link that breaks before `InMesh` puts it back to `Queued`; the
//! router drops the duplicate if the first copy did arrive.

use std::sync::Mutex;

use am_crypto::NodeKey;
use am_leaf::msg::{Phy, FLAG_CODED};
use am_leaf::{Fragmenter, Hello, LeafEvent, LeafSession, Message, Reassembler};

use crate::frame::{self, hex, Incoming, LeafClass, LeafDestination, Outgoing, RouterAck};
use crate::PhoneError;

/// Largest frame the phone accepts after reassembly.
pub const PHONE_MAX_FRAME: u16 = 4096;
/// Replication tokens the phone gives unicast and channel messages. The node may restamp
/// them: they are outside the signature.
pub const LEAF_COPIES: u16 = 8;

/// Where an outgoing message is.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum OutboxState {
    /// Waiting for a node.
    Queued,
    /// Submitted on the current link, no answer yet.
    Sent,
    /// The node received it; its router has not answered yet.
    HandedOff,
    /// The node's router stored or delivered it. The phone may forget it.
    InMesh,
    /// Refused; it will not be retried.
    Refused {
        /// Why, for the person.
        reason: String,
    },
}

/// One outgoing message.
#[derive(Debug, Clone, uniffi::Record)]
pub struct OutboxEntry {
    /// Message id, 32 hex digits.
    pub mid: String,
    /// Router sequence number.
    pub seq: u32,
    /// Class.
    pub class: LeafClass,
    /// Destination.
    pub destination: LeafDestination,
    /// Text.
    pub body: String,
    /// Creation, ms since the Unix epoch.
    pub created_ms: u64,
    /// State.
    pub state: OutboxState,
}

/// What the native layer should show or store.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum ClientEvent {
    /// A node greeted us; the link is ready.
    Ready {
        /// The node's id, hex.
        node_id: String,
        /// The node has a path into the mesh beyond this link.
        uplink: bool,
    },
    /// An outgoing message changed state.
    Outbox {
        /// Message id.
        mid: String,
        /// New state.
        state: OutboxState,
    },
    /// A message for this phone.
    Message {
        /// Message id.
        mid: String,
        /// Originating node, hex.
        from_node: String,
        /// Sender's display name.
        sender_name: Option<String>,
        /// Class name.
        class: String,
        /// Text.
        body: String,
        /// Creation, ms since the Unix epoch.
        created_ms: u64,
    },
    /// The link closed (by either side, or broken).
    Closed {
        /// Why, for logs.
        reason: String,
    },
}

/// Fragments to write to RX, and what happened.
#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct Step {
    /// Fragments to write in order (write without response).
    pub writes: Vec<Vec<u8>>,
    /// Events for the app.
    pub events: Vec<ClientEvent>,
}

struct Link {
    session: LeafSession,
    frag: Fragmenter,
    reasm: Reassembler,
    att_mtu: usize,
    node: [u8; 16],
}

struct Inner {
    key: NodeKey,
    sender_name: Option<String>,
    phy: Phy,
    coded: bool,
    next_seq: u32,
    outbox: Vec<(OutboxEntry, Vec<u8>, Option<u32>)>,
    link: Option<Link>,
    /// Random per client; tells the node's router this leaf restarted.
    session: u32,
    /// Fragments notified before `connected` (a node greets as soon as the phone
    /// subscribes, which can beat the platform's subscription callback).
    early: Vec<Vec<u8>>,
    seen: Vec<String>,
}

/// Most fragments kept from before `connected`.
const EARLY: usize = 64;

/// The phone side of the leaf link. Thread-safe; call from any thread.
#[derive(uniffi::Object)]
pub struct LeafClient(Mutex<Inner>);

fn state_name(s: &OutboxState) -> OutboxState {
    s.clone()
}

impl Inner {
    fn send(&mut self, m: &Message, step: &mut Step) {
        let Some(l) = self.link.as_mut() else { return };
        let bytes = m.encode();
        step.writes.extend(l.frag.split(&bytes, l.att_mtu));
    }

    fn set(&mut self, i: usize, state: OutboxState, step: &mut Step) {
        let e = &mut self.outbox[i].0;
        if e.state != state {
            e.state = state.clone();
            step.events.push(ClientEvent::Outbox {
                mid: e.mid.clone(),
                state: state_name(&state),
            });
        }
    }

    /// Submit everything queued, if the link is ready.
    fn pump(&mut self, step: &mut Step) {
        let ready = self.link.as_ref().is_some_and(|l| l.session.is_ready());
        if !ready {
            return;
        }
        for i in 0..self.outbox.len() {
            if self.outbox[i].0.state != OutboxState::Queued {
                continue;
            }
            let Some(l) = self.link.as_mut() else { return };
            let frame = self.outbox[i].1.clone();
            match l.session.submit(frame) {
                Some((leaf_seq, m)) => {
                    self.outbox[i].2 = Some(leaf_seq);
                    self.send(&m, step);
                    self.set(i, OutboxState::Sent, step);
                }
                None => self.set(
                    i,
                    OutboxState::Refused {
                        reason: "too large for this node".into(),
                    },
                    step,
                ),
            }
        }
    }

    /// Submit a router control frame (ident, ack); its leaf answer is not tracked.
    fn control(&mut self, frame: Vec<u8>, step: &mut Step) {
        let Some(l) = self.link.as_mut() else { return };
        if let Some((_, m)) = l.session.submit(frame) {
            self.send(&m, step);
        }
    }

    fn by_leaf_seq(&self, seq: u32) -> Option<usize> {
        self.outbox.iter().position(|(_, _, s)| *s == Some(seq))
    }

    fn on_frame(&mut self, bytes: &[u8], step: &mut Step) {
        let Ok(m) = Message::decode(bytes) else {
            if let Some(l) = self.link.as_mut() {
                let ev = l.session.bye(am_leaf::Bye::Protocol);
                self.events(ev, step);
            }
            return;
        };
        let Some(l) = self.link.as_mut() else { return };
        let ev = l.session.on_message(m);
        self.events(ev, step);
    }

    fn events(&mut self, ev: Vec<LeafEvent>, step: &mut Step) {
        for e in ev {
            match e {
                LeafEvent::Send(m) => self.send(&m, step),
                LeafEvent::Ready(h) => {
                    let node = <[u8; 16]>::try_from(h.id.as_slice()).unwrap_or(frame::EVERYONE);
                    if let Some(l) = self.link.as_mut() {
                        l.node = node;
                    }
                    step.events.push(ClientEvent::Ready {
                        node_id: hex(&h.id),
                        uplink: h.flags & am_leaf::msg::FLAG_UPLINK != 0,
                    });
                    // Ask for what the node holds for us: router answers and messages.
                    let me = hex(&self.key.node_id());
                    if let Some(f) = self
                        .link
                        .as_ref()
                        .and_then(|l| l.session.fetch(0, vec![me]))
                    {
                        self.send(&f, step);
                    }
                    // Say who we are, so the node's router opens a contact for us and
                    // delivers what it holds for this phone.
                    let ident = frame::ident_frame(&self.key, node, self.session);
                    self.control(ident, step);
                    // Frames already built for "everyone" stay valid; the router reads
                    // its own id or the broadcast id.
                    self.pump(step);
                }
                LeafEvent::Accepted { seq, custody, .. } => {
                    if let Some(i) = self.by_leaf_seq(seq) {
                        let s = if custody {
                            OutboxState::InMesh
                        } else {
                            OutboxState::HandedOff
                        };
                        self.set(i, s, step);
                    }
                }
                LeafEvent::Refused { seq, reason } => {
                    if let Some(i) = self.by_leaf_seq(seq) {
                        self.set(
                            i,
                            OutboxState::Refused {
                                reason: format!("{reason:?}"),
                            },
                            step,
                        );
                    }
                }
                LeafEvent::Delivered { cursor, bundle } => {
                    self.on_delivered(&bundle, step);
                    if let Some(a) = self.link.as_ref().and_then(|l| l.session.ack(cursor)) {
                        self.send(&a, step);
                    }
                }
                LeafEvent::Closed(why) => {
                    step.events.push(ClientEvent::Closed {
                        reason: format!("{why:?}"),
                    });
                }
            }
        }
    }

    fn on_delivered(&mut self, bundle: &[u8], step: &mut Step) {
        let me = self.key.node_id();
        match frame::parse(bundle) {
            Incoming::Ack { src, seq, status } if src == me => {
                if let Some(i) = self.outbox.iter().position(|(e, _, _)| e.seq == seq) {
                    let s = if status.taken() {
                        OutboxState::InMesh
                    } else {
                        OutboxState::Refused {
                            reason: match status {
                                RouterAck::Rejected => "the node's router refused it".into(),
                                RouterAck::Expired => "expired".into(),
                                _ => "the node could not read it".into(),
                            },
                        }
                    };
                    self.set(i, s, step);
                }
            }
            Incoming::Bundle {
                src,
                seq,
                dst_node,
                payload,
                ..
            } if dst_node.is_none_or(|d| d == me) => {
                let node = self.link.as_ref().map_or(frame::EVERYONE, |l| l.node);
                let dup = self.seen.contains(&payload.mid);
                let status = if dup {
                    RouterAck::Duplicate
                } else {
                    RouterAck::Accepted
                };
                self.control(frame::ack_frame(me, node, src, seq, status), step);
                if dup {
                    return;
                }
                self.seen.push(payload.mid.clone());
                if self.seen.len() > 1024 {
                    self.seen.remove(0);
                }
                step.events.push(ClientEvent::Message {
                    mid: payload.mid,
                    from_node: hex(&src),
                    sender_name: payload.sender_name,
                    class: payload.message.class,
                    body: payload.message.body,
                    created_ms: payload.created_ms,
                });
            }
            _ => {}
        }
    }

    fn drop_link(&mut self, step: &mut Step) {
        if self.link.take().is_none() {
            return;
        }
        for i in 0..self.outbox.len() {
            if matches!(
                self.outbox[i].0.state,
                OutboxState::Sent | OutboxState::HandedOff
            ) {
                self.outbox[i].2 = None;
                self.set(i, OutboxState::Queued, step);
            }
        }
    }
}

impl LeafClient {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[uniffi::export]
impl LeafClient {
    /// A client for the node key `node_seed`. `first_seq` is the next unused router
    /// sequence number for that key: the app stores [`LeafClient::next_seq`] and passes
    /// it back, since the mesh drops a bundle whose (key, seq) it has seen. `coded`: the
    /// phone can use LE Coded PHY.
    ///
    /// # Errors
    /// The seed is not 32 bytes.
    #[uniffi::constructor]
    pub fn new(
        node_seed: Vec<u8>,
        first_seq: u32,
        sender_name: Option<String>,
        coded: bool,
    ) -> Result<Self, PhoneError> {
        let seed: [u8; 32] = node_seed
            .as_slice()
            .try_into()
            .map_err(|_| PhoneError::BadKey)?;
        Ok(Self(Mutex::new(Inner {
            key: NodeKey::from_seed(&seed),
            sender_name,
            phy: Phy::Le1M,
            coded,
            next_seq: first_seq.max(1),
            outbox: Vec::new(),
            link: None,
            session: {
                let mut b = [0u8; 4];
                getrandom::fill(&mut b).map_err(|_| PhoneError::NoRandomness)?;
                u32::from_be_bytes(b)
            },
            early: Vec::new(),
            seen: Vec::new(),
        })))
    }

    /// This phone's node id, hex.
    #[must_use]
    pub fn node_id(&self) -> String {
        hex(&self.lock().key.node_id())
    }

    /// The next router sequence number; store it.
    #[must_use]
    pub fn next_seq(&self) -> u32 {
        self.lock().next_seq
    }

    /// The link is up: TX notifications are subscribed. `att_mtu` is the negotiated ATT
    /// MTU (iOS: `maximumWriteValueLength(for: .withoutResponse)` + 3).
    #[must_use]
    pub fn connected(&self, att_mtu: u32) -> Step {
        let mut g = self.lock();
        let mut step = Step::default();
        g.drop_link(&mut step);
        let me = Hello {
            version: am_leaf::VERSION,
            flags: if g.coded { FLAG_CODED } else { 0 },
            max_frame: PHONE_MAX_FRAME,
            phy: g.phy,
            id: g.key.node_id().to_vec(),
        };
        let (session, hello) = LeafSession::new(me);
        g.link = Some(Link {
            session,
            frag: Fragmenter::default(),
            reasm: Reassembler::default(),
            att_mtu: (att_mtu as usize).max(23),
            node: frame::EVERYONE,
        });
        g.send(&hello, &mut step);
        for f in std::mem::take(&mut g.early) {
            let whole = g.link.as_mut().and_then(|l| l.reasm.push(&f));
            if let Some(f) = whole {
                g.on_frame(&f, &mut step);
            }
        }
        step
    }

    /// A fragment notified on TX.
    #[must_use]
    pub fn received(&self, fragment: Vec<u8>) -> Step {
        let mut g = self.lock();
        let mut step = Step::default();
        if g.link.is_none() {
            if g.early.len() < EARLY {
                g.early.push(fragment);
            }
            return step;
        }
        let whole = g.link.as_mut().and_then(|l| l.reasm.push(&fragment));
        if let Some(f) = whole {
            g.on_frame(&f, &mut step);
        }
        let closed = g.link.as_ref().is_some_and(|l| !l.session.is_ready())
            && step
                .events
                .iter()
                .any(|e| matches!(e, ClientEvent::Closed { .. }));
        if closed {
            g.drop_link(&mut step);
        }
        step
    }

    /// The link went down.
    #[must_use]
    pub fn disconnected(&self) -> Step {
        let mut g = self.lock();
        let mut step = Step::default();
        g.early.clear();
        g.drop_link(&mut step);
        step
    }

    /// Close the link politely; write the fragments, then disconnect.
    #[must_use]
    pub fn leave(&self) -> Step {
        let mut g = self.lock();
        let mut step = Step::default();
        if let Some(l) = g.link.as_mut() {
            let ev = l.session.bye(am_leaf::Bye::Done);
            g.events(ev, &mut step);
        }
        step
    }

    /// Queue a text message; it goes out now if a node is connected. Returns the message
    /// id in `Outbox` events, and the fragments to write.
    ///
    /// # Errors
    /// A bad node id, a body over the class limit, or no randomness for the id.
    pub fn send_text(
        &self,
        class: LeafClass,
        destination: LeafDestination,
        body: String,
        now_ms: u64,
    ) -> Result<Step, PhoneError> {
        let mut g = self.lock();
        let mut mid = [0u8; 16];
        getrandom::fill(&mut mid).map_err(|_| PhoneError::NoRandomness)?;
        let seq = g.next_seq;
        let frame = frame::bundle_frame(
            &g.key,
            frame::EVERYONE,
            &Outgoing {
                mid,
                seq,
                class,
                destination: &destination,
                body: &body,
                sender_name: g.sender_name.as_deref(),
                now_ms,
                copies: LEAF_COPIES,
            },
        )
        .map_err(|e| match e {
            frame::BuildError::BadNodeId => PhoneError::BadNodeId,
            frame::BuildError::TooLarge { limit } => PhoneError::TooLarge { limit },
        })?;
        g.next_seq = seq.wrapping_add(1).max(1);
        let entry = OutboxEntry {
            mid: hex(&mid),
            seq,
            class,
            destination,
            body,
            created_ms: now_ms,
            state: OutboxState::Queued,
        };
        let mut step = Step::default();
        step.events.push(ClientEvent::Outbox {
            mid: entry.mid.clone(),
            state: OutboxState::Queued,
        });
        g.outbox.push((entry, frame, None));
        g.pump(&mut step);
        Ok(step)
    }

    /// The outbox, oldest first.
    #[must_use]
    pub fn outbox(&self) -> Vec<OutboxEntry> {
        self.lock()
            .outbox
            .iter()
            .map(|(e, _, _)| e.clone())
            .collect()
    }

    /// Forget messages that are in the mesh or refused.
    pub fn prune(&self) {
        self.lock().outbox.retain(|(e, _, _)| {
            !matches!(e.state, OutboxState::InMesh | OutboxState::Refused { .. })
        });
    }
}
