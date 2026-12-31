//! Two nodes with `backbone` drivers on loopback, each configured with the other's key
//! and address, carry a message end to end.
#![cfg(feature = "backbone")]

use std::time::Duration;

use am_host::auth::Principal;
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::identity::NodeKey;
use am_host::message::{Destination, MessageClass, Protection};
use am_host::node::NodeEvent;
use am_host::{Node, Registry, Submission};

async fn node(seed: u8, port: u16, peer_seed: u8, peer_port: u16) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-bb-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    std::fs::create_dir_all(&cfg.node.state_dir).unwrap();
    std::fs::write(
        cfg.node.state_dir.join("node-key"),
        am_host::util::hex(&[seed; 32]),
    )
    .unwrap();
    cfg.components.forwarder = ComponentRef {
        kind: "flood-test".into(),
        config: toml::Table::new(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    let peer = am_host::util::hex(&NodeKey::from_seed(&[peer_seed; 32]).public());
    let config: toml::Table = toml::from_str(&format!(
        "port = {port}\nport_mapping = false\nloopback_only = true\nticket_port = 0\n\
         [[peers]]\nkey = '{peer}'\nendpoints = ['[::1]:{peer_port}', '127.0.0.1:{peer_port}']"
    ))
    .unwrap();
    cfg.drivers.push(DriverConfig {
        name: "backbone".into(),
        kind: "backbone".into(),
        enabled: true.into(),
        config,
    });
    let mut reg = Registry::with_builtins();
    am_host_iface::register(&mut reg);
    Node::start(cfg, reg, None).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn gateways_exchange_messages_over_the_backbone() {
    let a = node(21, 47_291, 22, 47_292).await;
    let b = node(22, 47_292, 21, 47_291).await;
    let mut ev = b.subscribe();
    let t0 = tokio::time::Instant::now();
    while a.links().is_empty() || b.links().is_empty() {
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "no link: {:?} {:?}",
            a.drivers(),
            b.drivers()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let sub = Submission {
        class: MessageClass::Chat,
        priority: None,
        destination: Destination::Channel { name: "lab".into() },
        lifetime_s: None,
        protection: Protection::Signed,
        content_type: "text/plain".into(),
        body: "over the backbone".into(),
        region: None,
    };
    a.submit(&Principal::user("ana"), sub, None).unwrap();
    let got = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(NodeEvent::Message { record }) = ev.recv().await {
                if record.message.body == "over the backbone" {
                    return record;
                }
            }
        }
    })
    .await
    .expect("message arrives");
    assert_eq!(got.message.body, "over the backbone");
    a.shutdown();
    b.shutdown();
}

/// Once `drivers_stopped` resolves the backbone is really closed: the address book is on
/// disk, and the other gateway was told rather than left to time out.
#[tokio::test(flavor = "multi_thread")]
async fn shutdown_waits_for_the_backbone_to_close() {
    let a = node(23, 47_293, 24, 47_294).await;
    let b = node(24, 47_294, 23, 47_293).await;
    let t0 = tokio::time::Instant::now();
    while a.links().is_empty() || b.links().is_empty() {
        assert!(t0.elapsed() < Duration::from_secs(20), "no link");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let book = a.state_dir().join("backbone-book.json");
    let _ = std::fs::remove_file(&book);
    a.shutdown();
    tokio::time::timeout(Duration::from_secs(10), a.drivers_stopped())
        .await
        .expect("the backbone driver finishes");
    assert!(book.exists(), "address book saved");
    // The driver looks at its connections every 2 s; an idle timeout takes far longer.
    let t0 = tokio::time::Instant::now();
    while !b.links().is_empty() {
        assert!(t0.elapsed() < Duration::from_secs(6), "no goodbye");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    b.shutdown();
}
