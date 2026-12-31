//! Two LAN drivers on loopback with fixed peers carry a message end to end.

use std::time::Duration;

use am_host::auth::Principal;
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::message::{Destination, MessageClass, Protection};
use am_host::node::NodeEvent;
use am_host::{Node, Registry, Submission};

async fn node(port: u16, peer: u16) -> Node {
    node_with(&format!(
        "port = {port}\ndiscovery = false\nbind = '127.0.0.1'\npeers = ['127.0.0.1:{peer}']"
    ))
    .await
}

async fn node_with(driver_config: &str) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-lan-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    cfg.components.forwarder = ComponentRef {
        kind: "flood-test".into(),
        config: toml::Table::new(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    let config: toml::Table = toml::from_str(driver_config).unwrap();
    cfg.drivers.push(DriverConfig {
        name: "lan".into(),
        kind: "lan-udp".into(),
        enabled: true.into(),
        config,
    });
    let mut reg = Registry::with_builtins();
    am_host_iface::register(&mut reg);
    Node::start(cfg, reg, None).await.unwrap()
}

#[tokio::test]
async fn udp_peers_exchange_messages() {
    let a = node(47_171, 47_172).await;
    let b = node(47_172, 47_171).await;
    let mut ev = b.subscribe();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(a.links().len(), 1, "{:?}", a.drivers());
    let sub = Submission {
        class: MessageClass::Chat,
        priority: None,
        destination: Destination::Channel { name: "lab".into() },
        lifetime_s: None,
        protection: Protection::Signed,
        content_type: "text/plain".into(),
        body: "over udp".into(),
        region: None,
    };
    a.submit(&Principal::user("ana"), sub, None).unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(NodeEvent::Message { record }) = ev.recv().await {
                return record;
            }
        }
    })
    .await
    .expect("message arrives");
    assert_eq!(got.message.body, "over udp");
    a.shutdown();
    b.shutdown();
}

fn chat(body: &str) -> Submission {
    Submission {
        class: MessageClass::Chat,
        priority: None,
        destination: Destination::Channel { name: "lab".into() },
        lifetime_s: None,
        protection: Protection::Signed,
        content_type: "text/plain".into(),
        body: body.into(),
        region: None,
    }
}

/// Wait for a message with this body (a node also sees its own submissions).
async fn arrives(ev: &mut tokio::sync::broadcast::Receiver<NodeEvent>, body: &str) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(NodeEvent::Message { record }) = ev.recv().await {
                if record.message.body == body {
                    return;
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("'{body}' arrives"));
}

/// IPv6 only, as on a bare cable with no IPv4 at all. `a` knows `b`'s address; `b`
/// learns `a` from its beacon and links to it by node id, not address, then both
/// directions carry messages.
#[tokio::test]
async fn ipv6_only_peer_is_learned_by_node_id() {
    let b = node_with("port = 47181\ndiscovery = false\nipv4 = false").await;
    let a =
        node_with("port = 47182\ndiscovery = false\nipv4 = false\npeers = ['[::1]:47181']").await;
    let mut at_b = b.subscribe();
    let mut at_a = a.subscribe();
    let learned = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(l) = b.links().into_iter().next() {
                return l;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("b learns a from its beacon");
    assert_eq!(learned.id, format!("lan/{}", a.node_id()));

    a.submit(&Principal::user("ana"), chat("a to b"), None)
        .unwrap();
    arrives(&mut at_b, "a to b").await;
    b.submit(&Principal::user("bea"), chat("b to a"), None)
        .unwrap();
    arrives(&mut at_a, "b to a").await;
    a.shutdown();
    b.shutdown();
}

/// A peer added by address that does not list this node back (a node across a VPN):
/// its answers reach the ephemeral socket, and the driver reports it answering with its
/// node id. A peer with nothing behind its port stays waiting.
#[tokio::test]
async fn peer_by_address_reports_answering() {
    use am_host::driver::PeerState;
    let b = node_with("port = 47191\ndiscovery = false\nbind = '127.0.0.1'").await;
    let a = node_with(
        "port = 47192\ndiscovery = false\nbind = '127.0.0.1'\nbeacon_s = 1\n\
         peers = ['127.0.0.1:47191', 'localhost:47199']",
    )
    .await;
    let peers = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let p = a.drivers()[0].status.peers.clone();
            if p.len() == 2 && p[0].state == PeerState::Answering {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("a hears b: {:?}", a.drivers()));
    assert_eq!(peers[0].address, "127.0.0.1:47191");
    assert_eq!(
        peers[0].node.as_deref(),
        Some(b.node_id().to_string().as_str())
    );
    assert_eq!(peers[0].link.as_deref(), Some("lan/peer-127.0.0.1:47191"));
    assert_eq!(peers[1].address, "localhost:47199");
    assert_eq!(peers[1].state, PeerState::Waiting, "{:?}", peers[1]);
    assert!(peers[1].resolved.is_some());
    // One link per peer at a, no second one for b's answers.
    assert_eq!(a.links().len(), 2, "{:?}", a.links());
    a.shutdown();
    b.shutdown();
}

#[test]
fn platform_info_reports() {
    let v = am_host_iface::platform_info();
    assert!(v["interfaces"].as_array().is_some_and(|a| !a.is_empty()));
}

/// With no interface named, nodes find each other on whatever networks there are, over
/// each address family alone. Both are on this computer, which hears its own multicast.
#[tokio::test]
async fn nodes_discover_each_other_on_any_interface() {
    let on: Vec<_> = am_host_iface::netif::list()
        .into_iter()
        .filter(|i| i.on_a_network() && i.up)
        .collect();
    for (port, off, there) in [
        (47_201, "ipv6", on.iter().any(|i| i.ipv4().is_some())),
        (47_202, "ipv4", on.iter().any(|i| i.has_ipv6_link_local())),
    ] {
        if !there {
            eprintln!("skipped with {off} off: no interface has an address");
            continue;
        }
        let cfg = format!("port = {port}\nbeacon_s = 1\n{off} = false");
        let (a, b) = (node_with(&cfg).await, node_with(&cfg).await);
        let id = format!("lan/{}", b.node_id());
        tokio::time::timeout(Duration::from_secs(10), async {
            while !a.links().iter().any(|l| l.id == id) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("found with {off} off: {:?}", a.drivers()[0].status));
        assert!(a.drivers()[0].status.detail.ends_with(", discovering"));
        a.shutdown();
        b.shutdown();
    }
}
