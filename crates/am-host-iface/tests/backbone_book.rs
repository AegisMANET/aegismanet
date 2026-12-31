//! A gateway with no seeds reconnects to a gateway it knew before, from the address
//! book saved in its state directory: after a restart, or after a cut longer than the
//! catalog's record lifetime, nobody has to configure the peer again.
#![cfg(feature = "backbone")]

use std::path::PathBuf;
use std::time::Duration;

use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::identity::NodeKey;
use am_host::{Node, Registry};

fn state_dir(seed: u8) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "am-bb-book-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("node-key"), am_host::util::hex(&[seed; 32])).unwrap();
    d
}

async fn node(dir: PathBuf, port: u16) -> Node {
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
    let config: toml::Table = toml::from_str(&format!(
        "port = {port}\nport_mapping = false\nloopback_only = true\nticket_port = 0\n"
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
async fn a_gateway_redials_its_address_book_without_seeds() {
    let b_key = am_host::util::hex(&NodeKey::from_seed(&[32; 32]).public());
    let a_dir = state_dir(31);
    // Saved by an earlier run: B was known, its record lapsed long ago.
    std::fs::write(
        a_dir.join("backbone-book.json"),
        format!(
            r#"[{{"key":"{b_key}","endpoints":["127.0.0.1:47302"],"seen":{}}}]"#,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                / 60
                - 600
        ),
    )
    .unwrap();
    let b = node(state_dir(32), 47_302).await;
    let a = node(a_dir.clone(), 47_301).await;
    let t0 = tokio::time::Instant::now();
    while a.links().is_empty() {
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "no link from the address book: {:?}",
            a.drivers()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    a.shutdown();
    b.shutdown();
    // The book is saved again on the way out, B still in it.
    let t0 = tokio::time::Instant::now();
    loop {
        let saved = std::fs::read_to_string(a_dir.join("backbone-book.json")).unwrap();
        if saved.contains(&b_key)
            && saved.contains("\"reached\":")
            && !saved.contains("\"reached\":null")
        {
            break;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "book not saved: {saved}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
