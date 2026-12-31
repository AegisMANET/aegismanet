//! Two nodes with a LAN link and a backbone link between them, where the LAN link carries
//! frames one way only (a firewall on one side drops them).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use am_host::caps::{InterfaceKind, LinkCapabilities};
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::driver::{Driver, DriverContext};
use am_host::message::{Destination, MessageClass, Protection, Submission};
use am_host::{HostError, Node, Principal, Registry};
use serde_json::Value;
use tokio::sync::{broadcast, mpsc};

/// One wire between the two nodes; frames from node 0 are lost while `cut` is set.
#[derive(Clone)]
struct Wire {
    frames: broadcast::Sender<(usize, Vec<u8>)>,
    cut: Arc<AtomicBool>,
}

impl Wire {
    fn new() -> Self {
        Self {
            frames: broadcast::channel(256).0,
            cut: Arc::default(),
        }
    }
}

struct End {
    wire: Wire,
    me: usize,
    interface: InterfaceKind,
}

impl Driver for End {
    fn start(self: Box<Self>, ctx: DriverContext) -> Result<(), HostError> {
        let mut rx = self.wire.frames.subscribe();
        tokio::spawn(async move {
            let (tx, mut out) = mpsc::channel::<Vec<u8>>(64);
            let caps = LinkCapabilities::ip_lan(self.interface);
            let id = ctx.sink.up("peer", caps, tx).await;
            loop {
                tokio::select! {
                    () = ctx.cancel.cancelled() => break,
                    Some(f) = out.recv() => {
                        if self.me != 0 || !self.wire.cut.load(Ordering::SeqCst) {
                            let _ = self.wire.frames.send((self.me, f));
                        }
                    }
                    Ok((from, f)) = rx.recv() => {
                        if from != self.me {
                            ctx.sink.frame(&id, f).await;
                        }
                    }
                }
            }
            ctx.sink.down(&id).await;
        });
        Ok(())
    }
}

/// Seconds between refresh hellos: a link counts as failed 16 s after the last word that
/// it works. Longer than the 2 s in which a router does not repeat a hello.
const REFRESH_S: u64 = 3;

async fn node(me: usize, lan: &Wire, backbone: &Wire) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-one-way-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    std::fs::create_dir_all(&cfg.node.state_dir).unwrap();
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::from_str(&format!("persist = false\nhello_refresh_s = {REFRESH_S}")).unwrap(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    let mut reg = Registry::with_builtins();
    for (name, wire, interface) in [
        ("lan", lan, InterfaceKind::Ethernet),
        ("backbone", backbone, InterfaceKind::Backbone),
    ] {
        cfg.drivers.push(DriverConfig {
            name: name.into(),
            kind: name.into(),
            enabled: true.into(),
            config: toml::Table::new(),
        });
        let wire = wire.clone();
        reg.add_driver(
            name,
            interface,
            "test wire",
            Arc::new(move |_: &toml::Table| {
                Ok(Box::new(End {
                    wire: wire.clone(),
                    me,
                    interface,
                }) as Box<dyn Driver>)
            }),
        );
    }
    am_router::register(&mut reg);
    Node::start(cfg, reg, None).await.unwrap()
}

/// The link of the node's one contact, once it is open.
fn link(n: &Node) -> Option<String> {
    let s = n.forwarder_status();
    let c = s["contacts"].as_array()?.first()?.clone();
    (c["state"] == "open").then(|| c["link"].as_str().unwrap_or_default().to_string())
}

fn on(n: &Node, driver: &str) -> bool {
    link(n).is_some_and(|l| l.starts_with(driver))
}

async fn until(what: &str, secs: u64, mut f: impl FnMut() -> bool, show: impl Fn() -> Value) {
    for _ in 0..secs * 10 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}: {}", show());
}

fn send(from: &Node, to: &Node, body: &str) {
    from.submit(
        &Principal::user("ana"),
        Submission {
            class: MessageClass::Chat,
            priority: None,
            destination: Destination::Node {
                id: to.node_id().to_string(),
            },
            lifetime_s: None,
            protection: Protection::Signed,
            content_type: "text/plain".into(),
            body: body.into(),
            region: None,
        },
        None,
    )
    .unwrap();
}

fn delivered(n: &Node) -> u64 {
    n.forwarder_status()["counters"]["delivered_here"]
        .as_u64()
        .unwrap()
}

/// Both contacts stay on `driver` for `secs`.
async fn stays(nodes: [&Node; 2], driver: &str, secs: u64) {
    for _ in 0..secs * 10 {
        for n in nodes {
            assert!(on(n, driver), "{:?}", n.forwarder_status()["contacts"]);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn both_on(nodes: [&Node; 2], driver: &str, secs: u64) {
    until(
        driver,
        secs,
        || nodes.iter().all(|n| on(n, driver)),
        || {
            nodes
                .map(|n| n.forwarder_status()["contacts"].clone())
                .into()
        },
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lan_link_that_works_both_ways_is_used() {
    let (lan, backbone) = (Wire::new(), Wire::new());
    let a = node(0, &lan, &backbone).await;
    let b = node(1, &lan, &backbone).await;
    both_on([&a, &b], "lan", 20).await;
    stays([&a, &b], "lan", 20).await;
    assert_eq!(
        a.forwarder_status()["links"][1]["not_heard_by"],
        serde_json::json!([])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lan_link_that_works_one_way_is_left_for_the_backbone() {
    let (lan, backbone) = (Wire::new(), Wire::new());
    lan.cut.store(true, Ordering::SeqCst);
    let a = node(0, &lan, &backbone).await;
    let b = node(1, &lan, &backbone).await;
    both_on([&a, &b], "backbone", 30).await;
    // Neither is a gateway, but each is what the other's message is for.
    send(&a, &b, "to b");
    send(&b, &a, "to a");
    until(
        "both messages",
        10,
        || delivered(&a) == 1 && delivered(&b) == 1,
        || a.forwarder_status()["counters"].clone(),
    )
    .await;
    stays([&a, &b], "backbone", 5).await;
    a.shutdown();
    b.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lan_link_that_fails_is_taken_again_only_when_it_lasts() {
    let (lan, backbone) = (Wire::new(), Wire::new());
    let a = node(0, &lan, &backbone).await;
    let b = node(1, &lan, &backbone).await;
    both_on([&a, &b], "lan", 20).await;
    lan.cut.store(true, Ordering::SeqCst);
    // It goes out on the dead link first, and must not hold the contact there.
    send(&a, &b, "sent into the void");
    both_on([&a, &b], "backbone", 40).await;
    until(
        "the message",
        10,
        || delivered(&b) == 1,
        || a.forwarder_status()["contacts"].clone(),
    )
    .await;
    until(
        "the status to say who does not hear us",
        5,
        || {
            a.forwarder_status()["links"]
                .as_array()
                .unwrap()
                .iter()
                .any(|l| l["not_heard_by"] == serde_json::json!([b.node_id()]))
        },
        || a.forwarder_status()["links"].clone(),
    )
    .await;
    lan.cut.store(false, Ordering::SeqCst);
    // Not at once: a frame now and then is no working link.
    stays([&a, &b], "backbone", 5).await;
    both_on([&a, &b], "lan", 40).await;
}
