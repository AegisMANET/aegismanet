//! A message is left with all three nodes that hold the addressee's mail, so it arrives
//! even if two of them lose it. No seed is involved.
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
        "am-bb3-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ))
}

async fn node(state: &Path, seed: u8, port: u16, hub: bool, peers: &[(u8, u16)]) -> Node {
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
        hub
    );
    for (seed, port) in peers {
        text.push_str(&format!(
            "[[peers]]\nkey = '{}'\nendpoints = ['[::1]:{port}', '127.0.0.1:{port}']\n",
            am_host::util::hex(&NodeKey::from_seed(&[*seed; 32]).public())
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
async fn mail_survives_two_of_the_three_nodes_that_hold_it() {
    let ports = [(84, 47_451), (85, 47_453), (86, 47_455)];
    let dirs: Vec<PathBuf> = (0..5).map(|_| state()).collect();
    let mut hubs = Vec::new();
    for (i, (seed, port)) in ports.iter().enumerate() {
        hubs.push(node(&dirs[i], *seed, *port, true, &ports[..i]).await);
    }
    let ben = node(&dirs[3], 87, 47_457, false, &ports).await;
    until("three nodes hold Ben's mail", || {
        says(&ben, "3 node(s) hold mail for this one")
            && hubs.iter().all(|h| !says(h, "holds mail for 0 node(s)"))
    })
    .await;
    let ben_id = ben.node_id().to_string();
    stop(ben).await;

    // Ana knows one of them, and learns the others from Ben's ticket.
    let ana = node(&dirs[4], 88, 47_459, false, &ports[..1]).await;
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
    until("all three have the message", || {
        hubs.iter()
            .all(|h| h.forwarder_status()["store"]["held"] == 1)
    })
    .await;
    stop(ana).await;
    // The one that Ana knew, and another, are gone for good.
    stop(hubs.remove(0)).await;
    stop(hubs.remove(0)).await;

    let ben = node(&dirs[3], 87, 47_457, false, &ports).await;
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
    .expect("arrives from the last one");
    hubs[0].shutdown();
    ben.shutdown();
    for dir in dirs {
        let _ = std::fs::remove_dir_all(dir);
    }
}
