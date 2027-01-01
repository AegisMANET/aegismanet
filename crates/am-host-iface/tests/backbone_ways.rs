//! Ways into the mesh without DNS, the DHT or any server: through a neighbour, and with
//! an invitation. All nodes have neither seeds nor a DHT here, and the newcomers know no
//! address.
#![cfg(feature = "backbone")]

use std::sync::Arc;
use std::time::Duration;

use am_host::auth::Principal;
use am_host::caps::{CarrierClass, InterfaceKind, LinkCapabilities};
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
    radio: bool,
}

impl Driver for End {
    fn start(self: Box<Self>, ctx: DriverContext) -> Result<(), HostError> {
        let mut rx = self.wire.subscribe();
        tokio::spawn(async move {
            let (tx, mut out) = mpsc::channel::<Vec<u8>>(64);
            let caps = if self.radio {
                radio()
            } else {
                LinkCapabilities::ip_lan(InterfaceKind::Ethernet)
            };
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

const HUB: (u8, u16) = (111, 47_461);

/// A node with the backbone on `port`, which knows the hub if `knows`, and on `wire`, if
/// any, as a radio link if `radio`.
async fn node(seed: u8, port: u16, knows: bool, wire: Option<&Wire>, radio: bool) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-bbw-{}",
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
    {
        let hub = seed == HUB.0;
        let mut text = format!(
            "port = {port}\nport_mapping = false\nloopback_only = true\nhold_mail = {hub}\n\
             seed_domains = []\n"
        );
        if knows {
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
                    radio,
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

/// Connected: the hub holds its mail.
fn joined(n: &Node) -> bool {
    format!("{:?}", n.drivers()).contains("1 node(s) hold mail for this one")
}

async fn joins_through_a_neighbour(seed: u8, port: u16, radio: bool) {
    let wire: Wire = broadcast::channel(256).0;
    let hub = node(HUB.0, HUB.1, false, None, false).await;
    let pat = node(seed, port, true, Some(&wire), radio).await;
    let ana = node(seed + 1, port + 2, true, None, false).await;
    until("Pat and Ana joined", || joined(&pat) && joined(&ana)).await;
    let new = node(seed + 2, port + 4, false, Some(&wire), radio).await;
    until("the new node joined", || joined(&new)).await;
    send(&ana, &new);
    until("the new node has Ana's message", || delivered(&new)).await;
    for n in [hub, pat, ana, new] {
        n.shutdown();
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_node_joins_with_neither_dns_nor_the_dht() {
    joins_through_a_neighbour(112, 47_463, false).await;
    joins_through_a_neighbour(116, 47_471, true).await;

    // No neighbour: with an invitation, from a node that is not the one in it.
    let hub = node(HUB.0, HUB.1, false, None, false).await;
    let pat = node(120, 47_481, true, None, false).await;
    until("Pat joined", || joined(&pat)).await;
    let text = || pat.gateway().lock().unwrap().invitation.clone();
    let names_hub = || {
        am_host_iface::invite::Invitation::from_text(&text()).is_ok_and(|i| {
            i.tickets
                .iter()
                .any(|t| t.key == NodeKey::from_seed(&[HUB.0; 32]).public())
        })
    };
    until("Pat's invitation names the hub", names_hub).await;
    let new = node(121, 47_483, false, None, false).await;
    new.gateway().lock().unwrap().join = Some(text());
    until("the new node joined", || joined(&new)).await;
    send(&pat, &new);
    until("the new node has Pat's message", || delivered(&new)).await;
    for n in [hub, pat, new] {
        n.shutdown();
    }
}

/// A slow licence-free radio link with small frames.
fn radio() -> LinkCapabilities {
    LinkCapabilities {
        carrier: CarrierClass::LicenceFree,
        mtu: 200,
        bitrate_bps: Some(4_800),
        ..LinkCapabilities::ip_lan(InterfaceKind::AttachedRadio)
    }
}
