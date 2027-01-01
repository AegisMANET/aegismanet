//! A node without internet gets and sends mail through a neighbour that has it.
//!
//! Lou has only a local link, to Pat. Pat and Ana have internet, and both know a hub that
//! holds mail. Ana knows only Lou's short id, as in a mail address. No node is a gateway or
//! has a position.
#![cfg(feature = "backbone")]

use std::sync::Arc;
use std::time::Duration;

use am_host::auth::Principal;
use am_host::caps::{InterfaceKind, LinkCapabilities};
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::driver::{Driver, DriverContext};
use am_host::identity::NodeKey;
use am_host::message::{Destination, MessageClass, Protection};
use am_host::{HostError, Node, Registry, Submission};
use tokio::sync::{broadcast, mpsc};

/// The local link between two nodes.
type Wire = broadcast::Sender<(u8, Vec<u8>)>;

struct End {
    wire: Wire,
    me: u8,
}

impl Driver for End {
    fn start(self: Box<Self>, ctx: DriverContext) -> Result<(), HostError> {
        let mut rx = self.wire.subscribe();
        tokio::spawn(async move {
            let (tx, mut out) = mpsc::channel::<Vec<u8>>(64);
            let caps = LinkCapabilities::ip_lan(InterfaceKind::Ethernet);
            let id = ctx.sink.up("peer", caps, tx).await;
            loop {
                tokio::select! {
                    () = ctx.cancel.cancelled() => break,
                    Some(f) = out.recv() => {
                        let _ = self.wire.send((self.me, f));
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

/// A node with the backbone on `port`, if any, knowing the hub unless it is the hub, and
/// on `wire`, if any.
async fn node(seed: u8, port: Option<u16>, wire: Option<&Wire>) -> Node {
    const HUB: (u8, u16) = (101, 47_381);
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-bbn-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    std::fs::create_dir_all(&cfg.node.state_dir).unwrap();
    std::fs::write(
        cfg.node.state_dir.join("node-key"),
        am_host::util::hex(&[seed; 32]),
    )
    .unwrap();
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::from_str("persist = false\nhello_refresh_s = 5").unwrap(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    let mut reg = Registry::with_builtins();
    am_host_iface::register(&mut reg);
    am_router::register(&mut reg);
    if let Some(port) = port {
        let hub = seed == HUB.0;
        let mut text = format!(
            "port = {port}\nport_mapping = false\nloopback_only = true\nhold_mail = {hub}\n"
        );
        if !hub {
            text.push_str(&format!(
                "[[peers]]\nkey = '{}'\nendpoints = ['127.0.0.1:{}']\n",
                am_host::util::hex(&NodeKey::from_seed(&[HUB.0; 32]).public()),
                HUB.1
            ));
        }
        cfg.drivers.push(DriverConfig {
            name: "backbone".into(),
            kind: "backbone".into(),
            enabled: true.into(),
            config: toml::from_str(&text).unwrap(),
        });
    }
    if let Some(wire) = wire.cloned() {
        cfg.drivers.push(DriverConfig {
            name: "wire".into(),
            kind: "wire".into(),
            enabled: true.into(),
            config: toml::Table::new(),
        });
        reg.add_driver(
            "wire",
            InterfaceKind::Ethernet,
            "test wire",
            Arc::new(move |_: &toml::Table| {
                Ok(Box::new(End {
                    wire: wire.clone(),
                    me: seed,
                }) as Box<dyn Driver>)
            }),
        );
    }
    Node::start(cfg, reg, None).await.unwrap()
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let t0 = tokio::time::Instant::now();
    while !done() {
        assert!(t0.elapsed() < Duration::from_secs(60), "never: {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn send(from: &Node, to: &Node) {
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
            body: "hello".into(),
            region: None,
        },
        None,
    )
    .unwrap();
}

fn delivered(n: &Node) -> bool {
    n.forwarder_status()["counters"]["delivered_here"] == 1
}

#[tokio::test(flavor = "multi_thread")]
async fn mail_reaches_a_node_without_internet_through_its_neighbour() {
    let wire: Wire = broadcast::channel(256).0;
    let hub = node(101, Some(47_381), None).await;
    let pat = node(102, Some(47_383), Some(&wire)).await;
    let ana = node(103, Some(47_385), None).await;
    let lou = node(104, None, Some(&wire)).await;
    until("the hub holds mail for Lou", || {
        format!("{:?}", hub.drivers()).contains("and 1 without internet")
    })
    .await;
    send(&ana, &lou);
    until("Lou has Ana's message", || delivered(&lou)).await;
    send(&lou, &ana);
    until("Ana has Lou's message", || delivered(&ana)).await;
    // The receipts came back the same way: nobody carries anything any more.
    until("no copies are left", || {
        [&hub, &pat, &ana, &lou]
            .iter()
            .all(|n| n.forwarder_status()["store"]["held"] == 0)
    })
    .await;
    for n in [hub, pat, ana, lou] {
        n.shutdown();
    }
}
