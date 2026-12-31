//! The phone core against a real `am-node`: the node side of the BLE leaf endpoint
//! (`am_host_iface::ble::LeafLinks`, exactly as the CoreBluetooth and BlueZ backends
//! drive it) and the live `dtn` router, with only the radio replaced by channels.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use am_host::caps::InterfaceKind;
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::driver::{Driver, DriverContext, DriverState};
use am_host::message::Flow;
use am_host::store::Query;
use am_host::{HostError, MessageRecord, Node, Registry};
use am_host_iface::ble::{phone_link_caps, LeafAction, LeafLinks, MAX_BUNDLE};
use am_phone::{ClientEvent, LeafClass, LeafClient, LeafDestination, OutboxState, Step};
use tokio::sync::mpsc;

const CENTRAL: &str = "phone-1";
/// A typical iPhone ATT MTU.
const ATT_MTU: u32 = 185;

type Air = (
    mpsc::UnboundedReceiver<Vec<u8>>,
    mpsc::UnboundedSender<Vec<u8>>,
);

/// A `ble` driver with the adapter replaced by two channels: fragments the phone wrote,
/// and fragments the node notifies.
struct FakeBle(Arc<Mutex<Option<Air>>>);

impl Driver for FakeBle {
    fn start(self: Box<Self>, ctx: DriverContext) -> Result<(), HostError> {
        let (mut writes, notify) = self.0.lock().unwrap().take().expect("one phone link");
        tokio::spawn(async move {
            let mut leaves = LeafLinks::new(ctx.node_id, am_leaf::Phy::Le1M);
            leaves.set_emergency(ctx.operator.borrow().emergency);
            let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
            let mut link = None;
            ctx.sink.status(DriverState::Running, "fake BLE").await;
            let mut actions = leaves.subscribed(CENTRAL, ATT_MTU as usize - 3);
            loop {
                for a in std::mem::take(&mut actions) {
                    match a {
                        LeafAction::Notify { fragment, .. } => {
                            let _ = notify.send(fragment);
                        }
                        LeafAction::Up { central } => {
                            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
                            let fwd = out_tx.clone();
                            tokio::spawn(async move {
                                while let Some(f) = rx.recv().await {
                                    if fwd.send(f).await.is_err() {
                                        break;
                                    }
                                }
                            });
                            link =
                                Some(ctx.sink.up(&central, phone_link_caps(MAX_BUNDLE), tx).await);
                        }
                        LeafAction::Down { .. } => {
                            if let Some(id) = link.take() {
                                ctx.sink.down(&id).await;
                            }
                        }
                        LeafAction::Frame { bundle, .. } => {
                            if let Some(id) = &link {
                                ctx.sink.frame(id, bundle).await;
                            }
                        }
                    }
                }
                actions = tokio::select! {
                    () = ctx.cancel.cancelled() => break,
                    Some(f) = writes.recv() => if f.is_empty() {
                        // Test signal: the phone dropped and subscribed again.
                        let mut a = leaves.unsubscribed(CENTRAL);
                        a.extend(leaves.subscribed(CENTRAL, ATT_MTU as usize - 3));
                        a
                    } else {
                        leaves.write(CENTRAL, &f)
                    },
                    Some(b) = out_rx.recv() => leaves.outbound(CENTRAL, b),
                };
            }
        });
        Ok(())
    }
}

fn temp_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "am-phone-test-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn node(medium: &str, phone: Option<Air>) -> Node {
    node_in("unlicensed", medium, phone).await
}

async fn node_in(profile: &str, medium: &str, phone: Option<Air>) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.mode.profile = profile.into();
    cfg.node.state_dir = temp_dir();
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::Table::new(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    cfg.drivers.push(DriverConfig {
        name: "air".into(),
        kind: "sim".into(),
        enabled: true.into(),
        config: toml::from_str(&format!("medium = '{medium}'")).unwrap(),
    });
    let mut r = Registry::with_builtins();
    am_router::register(&mut r);
    if let Some(air) = phone {
        let slot = Arc::new(Mutex::new(Some(air)));
        r.add_driver(
            "fake-ble",
            InterfaceKind::Ble,
            "BLE leaf endpoint with channels for a radio",
            Arc::new(move |_| Ok(Box::new(FakeBle(slot.clone())) as Box<dyn Driver>)),
        );
        cfg.drivers.push(DriverConfig {
            name: "ble".into(),
            kind: "fake-ble".into(),
            enabled: true.into(),
            config: toml::Table::new(),
        });
    }
    Node::start(cfg, r, None).await.unwrap()
}

/// The phone: a client and the native layer's job of moving fragments.
struct Phone {
    client: Arc<LeafClient>,
    events: Arc<Mutex<Vec<ClientEvent>>>,
    write: mpsc::UnboundedSender<Vec<u8>>,
}

impl Phone {
    /// The link is up. The phone's hello must be the first thing written: without the lock,
    /// the task in `phone` could answer the node's hello, with waiting messages, before it.
    fn connect(&self) {
        let mut events = self.events.lock().unwrap();
        let s = self.client.connected(ATT_MTU);
        for w in s.writes {
            let _ = self.write.send(w);
        }
        events.extend(s.events);
    }

    fn apply(&self, s: Step) {
        for w in s.writes {
            let _ = self.write.send(w);
        }
        self.events.lock().unwrap().extend(s.events);
    }

    fn state_of(&self, mid: &str) -> Option<OutboxState> {
        self.client
            .outbox()
            .into_iter()
            .find(|e| e.mid == mid)
            .map(|e| e.state)
    }
}

fn phone() -> (Phone, Air) {
    let (w_tx, w_rx) = mpsc::unbounded_channel();
    let (n_tx, mut n_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let seed = am_phone::new_node_seed().unwrap();
    let client = Arc::new(LeafClient::new(seed, 1, Some("Ana".into()), false).unwrap());
    let p = Phone {
        client: client.clone(),
        events: Arc::new(Mutex::new(Vec::new())),
        write: w_tx.clone(),
    };
    let events = p.events.clone();
    tokio::spawn(async move {
        while let Some(f) = n_rx.recv().await {
            // Held until the writes are sent, so that they go out in the client's order.
            let mut events = events.lock().unwrap();
            let s = client.received(f);
            for w in s.writes {
                let _ = w_tx.send(w);
            }
            events.extend(s.events);
        }
    });
    (p, (w_rx, n_tx))
}

async fn until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..400 {
        if let Some(v) = f() {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn inbox(n: &Node) -> Vec<MessageRecord> {
    n.messages(&Query {
        flow: Some(Flow::Inbound),
        ..Query::default()
    })
}

fn open_contacts(n: &Node) -> usize {
    n.forwarder_status()["contacts"]
        .as_array()
        .map_or(0, |a| a.iter().filter(|c| c["state"] == "open").count())
}

fn mid_of(s: &Step) -> String {
    s.events
        .iter()
        .find_map(|e| match e {
            ClientEvent::Outbox { mid, .. } => Some(mid.clone()),
            _ => None,
        })
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_composed_offline_reaches_a_node_beyond_the_one_in_reach() {
    let medium = format!(
        "phone-{}",
        am_host::util::hex(&am_host::util::random_bytes::<4>())
    );
    let (p, air) = phone();

    // Composed before any node is in reach: it waits in the outbox.
    let far = node(&medium, None).await;
    let s = p
        .client
        .send_text(
            LeafClass::Chat,
            LeafDestination::Node {
                id: far.node_id().into(),
            },
            "safe at the school gym".into(),
            now_ms(),
        )
        .unwrap();
    assert!(s.writes.is_empty(), "no link yet");
    let mid = mid_of(&s);
    assert_eq!(p.state_of(&mid), Some(OutboxState::Queued));

    // The phone reaches a node; that node has the far node as a mesh neighbour.
    let near = node(&medium, Some(air)).await;
    until("mesh contact", || {
        (open_contacts(&near) >= 1 && open_contacts(&far) >= 1).then_some(())
    })
    .await;
    p.connect();

    let got = until("delivery at the far node", || {
        inbox(&far).into_iter().next()
    })
    .await;
    assert_eq!(got.id.to_string(), mid);
    assert_eq!(got.message.body, "safe at the school gym");
    assert_eq!(got.sender_name.as_deref(), Some("Ana"));
    assert_eq!(
        got.source_node,
        p.client.node_id(),
        "signed by the phone's node key"
    );

    // The near node's router signed for it, and the phone heard so over the leaf link.
    until("in mesh", || {
        (p.state_of(&mid) == Some(OutboxState::InMesh)).then_some(())
    })
    .await;
    let ready = p
        .events
        .lock()
        .unwrap()
        .iter()
        .any(|e| matches!(e, ClientEvent::Ready { node_id, .. } if node_id == near.node_id()));
    assert!(ready, "the phone saw the near node's hello");

    // The same text again is a new message; a re-sent copy of the old one is a duplicate
    // the router absorbs.
    let s = p
        .client
        .send_text(
            LeafClass::Chat,
            LeafDestination::Node {
                id: near.node_id().into(),
            },
            "and to you".into(),
            now_ms() + 1000,
        )
        .unwrap();
    let mid2 = mid_of(&s);
    p.apply(s);
    let got = until("delivery at the near node", || {
        inbox(&near).into_iter().find(|m| m.id.to_string() == mid2)
    })
    .await;
    assert_eq!(got.message.body, "and to you");
    until("second in mesh", || {
        (p.state_of(&mid2) == Some(OutboxState::InMesh)).then_some(())
    })
    .await;
    assert_eq!(p.client.next_seq(), 3);

    near.shutdown();
    far.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_broken_link_requeues_and_the_retry_gets_through() {
    let medium = format!(
        "phone-{}",
        am_host::util::hex(&am_host::util::random_bytes::<4>())
    );
    let (p, air) = phone();
    let near = node(&medium, Some(air)).await;
    p.connect();
    until("ready", || {
        p.events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, ClientEvent::Ready { .. }))
            .then_some(())
    })
    .await;
    let s = p
        .client
        .send_text(
            LeafClass::Reunification,
            LeafDestination::Channel {
                name: "reunification".into(),
            },
            "looking for Luis".into(),
            now_ms(),
        )
        .unwrap();
    let mid = mid_of(&s);
    p.apply(s);
    until("in mesh", || {
        (p.state_of(&mid) == Some(OutboxState::InMesh)).then_some(())
    })
    .await;

    // A link that breaks after hand-off but before the router's answer puts the message
    // back in the queue (simulated by disconnecting before anything is answered).
    let s = p
        .client
        .send_text(
            LeafClass::Chat,
            LeafDestination::Node {
                id: near.node_id().into(),
            },
            "battery low".into(),
            now_ms() + 2000,
        )
        .unwrap();
    let mid2 = mid_of(&s);
    // The writes were lost with the link.
    drop(s);
    let s = p.client.disconnected();
    assert!(s.events.iter().any(
        |e| matches!(e, ClientEvent::Outbox { mid, state: OutboxState::Queued } if *mid == mid2)
    ));
    // The phone comes back: the adapter sees a new subscription, the client greets again
    // and resubmits.
    let _ = p.write.send(Vec::new());
    p.connect();
    let got = until("delivery after the retry", || {
        inbox(&near).into_iter().find(|m| m.id.to_string() == mid2)
    })
    .await;
    assert_eq!(got.message.body, "battery low");
    until("second in mesh", || {
        (p.state_of(&mid2) == Some(OutboxState::InMesh)).then_some(())
    })
    .await;
    near.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_for_the_phone_reaches_it_through_the_node_it_is_on() {
    use am_host::auth::Principal;
    use am_host::message::{Destination, MessageClass, Protection};
    use am_host::Submission;

    let medium = format!(
        "phone-{}",
        am_host::util::hex(&am_host::util::random_bytes::<4>())
    );
    let (p, air) = phone();
    let far = node(&medium, None).await;
    let near = node(&medium, Some(air)).await;
    until("mesh contact", || {
        (open_contacts(&near) >= 1 && open_contacts(&far) >= 1).then_some(())
    })
    .await;

    // Written at the far node for the phone, before the phone is on any node.
    let rec = far
        .submit(
            &Principal::user("luis"),
            Submission {
                class: MessageClass::Chat,
                priority: None,
                destination: Destination::Node {
                    id: p.client.node_id(),
                },
                lifetime_s: None,
                protection: Protection::Signed,
                content_type: "text/plain".into(),
                body: "we are at the north gate".into(),
                region: None,
            },
            Some("Luis".into()),
        )
        .unwrap();

    // The phone comes on the near node: it says who it is and the message follows.
    p.connect();
    let got = until("message on the phone", || {
        p.events.lock().unwrap().iter().find_map(|e| match e {
            ClientEvent::Message {
                mid,
                body,
                sender_name,
                from_node,
                ..
            } => Some((
                mid.clone(),
                body.clone(),
                sender_name.clone(),
                from_node.clone(),
            )),
            _ => None,
        })
    })
    .await;
    assert_eq!(got.0, rec.id.to_string());
    assert_eq!(got.1, "we are at the north gate");
    assert_eq!(got.2.as_deref(), Some("Luis"));
    assert_eq!(got.3, far.node_id());

    // The phone acknowledged it, so the near node released its copy.
    let to_phone = format!("node {}", p.client.node_id());
    until("released at the near node", || {
        let st = near.forwarder_status();
        let held = st["store"]["bundles"]
            .as_array()?
            .iter()
            .any(|b| b["to"] == to_phone.as_str());
        (!held).then_some(())
    })
    .await;
    let leaf = near.forwarder_status()["contacts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["peer"] == p.client.node_id().as_str() && c["peer_is_leaf"] == true);
    assert!(leaf, "the near node keeps a leaf contact for the phone");

    // A channel message from the phone takes the node's copy budget, not the phone's.
    let s = p
        .client
        .send_text(
            LeafClass::Chat,
            LeafDestination::Channel {
                name: "north-gate".into(),
            },
            "two more coming".into(),
            now_ms(),
        )
        .unwrap();
    let mid = mid_of(&s);
    p.apply(s);
    until("in mesh", || {
        (p.state_of(&mid) == Some(OutboxState::InMesh)).then_some(())
    })
    .await;
    // The near node may already have given half to the far node (binary spray), so
    // check the budget is the node's (32 by default, halved per hand-over), not the
    // phone's 8.
    let st = near.forwarder_status();
    let fanout = st["fanout_copies"].as_u64().unwrap();
    let held = st["store"]["bundles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["to"] == "channel north-gate")
        .cloned()
        .expect("the near node holds the channel message");
    let copies = held["copies"].as_u64().unwrap();
    assert!(
        copies > u64::from(am_phone::client::LEAF_COPIES) && fanout % copies == 0,
        "{held}"
    );

    near.shutdown();
    far.shutdown();
}

/// A phone signs its own messages, so it labels them itself: with the person's callsign, or
/// as emergency traffic when the node it meets is in emergency mode.
#[tokio::test(flavor = "multi_thread")]
async fn a_phone_labels_its_messages_for_amateur_links() {
    use am_host::message::OriginLabel;
    for (callsign, emergency, want) in [
        (None, false, OriginLabel::Unlabelled),
        (None, true, OriginLabel::Emergency),
        (Some("N0CALL"), true, OriginLabel::Amateur),
    ] {
        let (p, air) = phone();
        let profile = if emergency { "emergency" } else { "unlicensed" };
        let near = node_in(profile, "phone-label", Some(air)).await;
        p.client.set_callsign(callsign.map(Into::into));
        // Written before the phone knows the node, so labelled again when it meets it.
        let s = p
            .client
            .send_text(
                LeafClass::Chat,
                LeafDestination::Node {
                    id: near.node_id().into(),
                },
                "hi".into(),
                now_ms(),
            )
            .unwrap();
        p.apply(s);
        p.connect();
        let got = until("delivery", || inbox(&near).into_iter().next()).await;
        assert_eq!(got.label, want);
        near.shutdown();
    }
}
