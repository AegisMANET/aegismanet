//! Two nodes with internet that never met exchange a message directly.
//!
//! Both know only a third node. Neither is a gateway, has a radio or a position, and the
//! sender has only the short node id of the other, as in a mail address. It asks the
//! third node, gets the other's signed ticket and connects.
#![cfg(feature = "backbone")]

use std::time::Duration;

use am_host::auth::Principal;
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::identity::NodeKey;
use am_host::message::{Destination, MessageClass, Protection};
use am_host::node::NodeEvent;
use am_host::{Node, Registry, Submission};

async fn node(seed: u8, port: u16, peer: Option<(u8, u16)>) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-bbd-{}",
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
    let mut text = format!("port = {port}\nport_mapping = false\nloopback_only = true\n");
    if let Some((seed, port)) = peer {
        text.push_str(&format!(
            "[[peers]]\nkey = '{}'\nendpoints = ['[::1]:{port}', '127.0.0.1:{port}']\n",
            am_host::util::hex(&NodeKey::from_seed(&[seed; 32]).public())
        ));
    }
    cfg.drivers.push(DriverConfig {
        name: "backbone".into(),
        kind: "backbone".into(),
        enabled: true.into(),
        config: toml::from_str(&text).unwrap(),
    });
    let mut reg = Registry::with_builtins();
    am_host_iface::register(&mut reg);
    am_router::register(&mut reg);
    Node::start(cfg, reg, None).await.unwrap()
}

async fn linked(n: &Node, links: usize) {
    let t0 = tokio::time::Instant::now();
    while n.links().len() < links {
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "no link: {:?}",
            n.drivers()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_reaches_a_node_known_only_by_its_id() {
    let hub = node(91, 47_361, None).await;
    let ana = node(92, 47_363, Some((91, 47_361))).await;
    let ben = node(93, 47_365, Some((91, 47_361))).await;
    linked(&ana, 1).await;
    linked(&ben, 1).await;
    let mut inbox = ben.subscribe();
    ana.submit(
        &Principal::user("ana"),
        Submission {
            class: MessageClass::Chat,
            priority: None,
            destination: Destination::Node {
                id: ben.node_id().to_string(),
            },
            lifetime_s: None,
            protection: Protection::Signed,
            content_type: "text/plain".into(),
            body: "hello Ben".into(),
            region: None,
        },
        None,
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Ok(NodeEvent::Message { record }) = inbox.recv().await {
                if record.message.body == "hello Ben" {
                    return;
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("did not arrive: {:?}", ana.drivers()));
    for n in [&hub, &ana, &ben] {
        assert!(!n.gateway().lock().unwrap().serving);
        n.shutdown();
    }
}
