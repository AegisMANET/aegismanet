//! A gateway configured with nothing but another gateway's address learns its key from
//! the ticket it answers with, connects, and remembers the key for that address.
#![cfg(feature = "backbone")]

use std::path::PathBuf;
use std::time::Duration;

use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::identity::NodeKey;
use am_host::{Node, Registry};

fn state_dir(seed: u8) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "am-bb-addr-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("node-key"), am_host::util::hex(&[seed; 32])).unwrap();
    d
}

async fn node(dir: PathBuf, port: u16, peer_address: Option<&str>) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = dir;
    cfg.components.forwarder = ComponentRef {
        kind: "flood-test".into(),
        config: toml::Table::new(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    let mut text = format!("port = {port}\nport_mapping = false\nloopback_only = true\n");
    if let Some(a) = peer_address {
        text.push_str(&format!("[[peers]]\naddress = '{a}'\n"));
    }
    cfg.drivers.push(DriverConfig {
        name: "backbone".into(),
        kind: "backbone".into(),
        enabled: true.into(),
        config: toml::from_str(&text).unwrap(),
    });
    let mut reg = Registry::with_builtins();
    am_host_iface::register(&mut reg);
    Node::start(cfg, reg, None).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_added_by_address_alone_connects() {
    let b_key = am_host::util::hex(&NodeKey::from_seed(&[42; 32]).public());
    let b = node(state_dir(42), 47_312, None).await;
    let a_dir = state_dir(41);
    let a = node(a_dir.clone(), 47_310, Some("127.0.0.1:47312")).await;
    let t0 = tokio::time::Instant::now();
    while a.links().is_empty() {
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "no link from an address: {:?}",
            a.drivers()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let tofu = std::fs::read_to_string(a_dir.join("backbone-tofu.json")).unwrap();
    assert!(
        tofu.contains("127.0.0.1:47312") && tofu.contains(&b_key),
        "{tofu}"
    );
    a.shutdown();
    b.shutdown();
}
