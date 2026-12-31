//! A message for a node that is offline waits at the node that holds its mail.
//!
//! The sender knows only the short id of the other node, which is off already when it
//! writes. It leaves a copy with the hub that holds the other's mail and goes off too.
//! The hub restarts. When the other node comes back, it collects the message there.
#![cfg(feature = "backbone")]

use std::path::{Path, PathBuf};
use std::time::Duration;

use am_host::auth::Principal;
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::identity::NodeKey;
use am_host::message::{Destination, MessageClass, Protection};
use am_host::node::NodeEvent;
use am_host::{Node, Registry, Submission};

fn state() -> PathBuf {
    std::env::temp_dir().join(format!(
        "am-bbh-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ))
}

async fn node(state: &Path, seed: u8, port: u16, hub: Option<(u8, u16)>) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = state.to_path_buf();
    std::fs::create_dir_all(&cfg.node.state_dir).unwrap();
    std::fs::write(
        cfg.node.state_dir.join("node-key"),
        am_host::util::hex(&[seed; 32]),
    )
    .unwrap();
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::from_str("persist = true\nhello_refresh_s = 5").unwrap(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    let mut text = format!(
        "port = {port}\nport_mapping = false\nloopback_only = true\nhold_mail = {}\n",
        hub.is_none()
    );
    if let Some((seed, port)) = hub {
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

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let t0 = tokio::time::Instant::now();
    while !done() {
        assert!(t0.elapsed() < Duration::from_secs(60), "never: {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn says(n: &Node, text: &str) -> bool {
    format!("{:?}", n.drivers()).contains(text)
}

/// Stop it and give it time to save and to free its port.
async fn stop(n: Node) {
    n.shutdown();
    drop(n);
    tokio::time::sleep(Duration::from_secs(3)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_waits_for_an_offline_node_where_its_mail_is_held() {
    let (at_hub, at_ana, at_ben) = (state(), state(), state());
    let hub = node(&at_hub, 94, 47_371, None).await;
    let ben = node(&at_ben, 96, 47_375, Some((94, 47_371))).await;
    until("the hub holds Ben's mail", || {
        says(&hub, "holds mail for 1 node(s)")
    })
    .await;
    let ben_id = ben.node_id().to_string();
    stop(ben).await;

    let ana = node(&at_ana, 95, 47_373, Some((94, 47_371))).await;
    ana.submit(
        &Principal::user("ana"),
        Submission {
            class: MessageClass::Chat,
            priority: None,
            destination: Destination::Node { id: ben_id },
            lifetime_s: None,
            protection: Protection::Signed,
            content_type: "text/plain".into(),
            body: "hello Ben".into(),
            region: None,
        },
        None,
    )
    .unwrap();
    until("the hub has the message", || {
        hub.forwarder_status()["store"]["held"] == 1
    })
    .await;
    stop(ana).await;
    stop(hub).await;

    let hub = node(&at_hub, 94, 47_371, None).await;
    until("the hub still knows whose mail it holds", || {
        says(&hub, "holds mail for 2 node(s)")
    })
    .await;
    let ben = node(&at_ben, 96, 47_375, Some((94, 47_371))).await;
    let mut inbox = ben.subscribe();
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
    .unwrap_or_else(|_| panic!("did not arrive: {:?}", hub.drivers()));
    hub.shutdown();
    ben.shutdown();
    for dir in [at_hub, at_ana, at_ben] {
        let _ = std::fs::remove_dir_all(dir);
    }
}
