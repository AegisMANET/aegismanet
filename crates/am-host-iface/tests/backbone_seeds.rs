//! A signed seed list is passed from node to node.
//!
//! A kept a list from an earlier run (its `seed-lists.txt`); B never read one (no
//! domains, nothing pasted) and is configured with A only. Once they connect, B holds
//! the list too, and keeps it for its own next run. C trusts no one for seed lists and
//! refuses the same list.
#![cfg(feature = "backbone")]

use std::path::PathBuf;
use std::time::Duration;

use am_catalog::{Seed, SeedListBody};
use am_host::config::{ComponentRef, DriverConfig, NodeConfig, TrustRoot};
use am_host::identity::NodeKey;
use am_host::{Node, Registry};
use am_host_iface::discovery::{seeds_to_text, SEEDS_FILE};
use ed25519_dalek::{Signer as _, SigningKey};

fn key(seed: u8) -> [u8; 32] {
    NodeKey::from_seed(&[seed; 32]).public()
}

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}

fn list_text() -> String {
    let sk = signer();
    let issued = u32::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            / 60,
    )
    .unwrap();
    let l = SeedListBody {
        signer: sk.verifying_key().to_bytes(),
        issued,
        expires: issued + 60 * 24,
        seeds: vec![Seed {
            key: [7; 32],
            endpoints: vec![b"192.0.2.9:7400".to_vec()],
        }],
    }
    .sign(|m| sk.sign(m).to_bytes())
    .unwrap();
    seeds_to_text(&l)
}

async fn node(
    seed: u8,
    port: u16,
    peer: Option<(u8, u16)>,
    trusts: bool,
    kept: Option<&str>,
) -> (Node, PathBuf) {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-bb-seeds-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    std::fs::create_dir_all(&cfg.node.state_dir).unwrap();
    std::fs::write(
        cfg.node.state_dir.join("node-key"),
        am_host::util::hex(&[seed; 32]),
    )
    .unwrap();
    if let Some(text) = kept {
        std::fs::write(cfg.node.state_dir.join(SEEDS_FILE), format!("{text}\n")).unwrap();
    }
    if trusts {
        cfg.trust.roots.push(TrustRoot {
            name: "seed lists".into(),
            key: am_host::util::hex(&signer().verifying_key().to_bytes()),
            roles: vec!["backbone.seeds".into()],
        });
    }
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::from_str("persist = false").unwrap(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    let mut text =
        format!("port = {port}\nport_mapping = false\nloopback_only = true\nseed_domains = []\n");
    if let Some((peer_seed, peer_port)) = peer {
        text.push_str(&format!(
            "[[peers]]\nkey = '{}'\nendpoints = ['[::1]:{peer_port}', '127.0.0.1:{peer_port}']\n",
            am_host::util::hex(&key(peer_seed))
        ));
    }
    cfg.drivers.push(DriverConfig {
        name: "backbone".into(),
        kind: "backbone".into(),
        enabled: true.into(),
        config: toml::from_str(&text).unwrap(),
    });
    let dir = cfg.node.state_dir.clone();
    let mut reg = Registry::with_builtins();
    am_host_iface::register(&mut reg);
    am_router::register(&mut reg);
    (Node::start(cfg, reg, None).await.unwrap(), dir)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_seed_list_is_passed_between_connected_nodes() {
    let text = list_text();
    // Not adjacent: each driver also binds the port after its own (ticket requests).
    let (a, _) = node(81, 47_511, None, true, Some(&text)).await;
    let (b, b_dir) = node(82, 47_513, Some((81, 47_511)), true, None).await;
    let (c, c_dir) = node(83, 47_515, Some((81, 47_511)), false, None).await;
    let t0 = tokio::time::Instant::now();
    loop {
        let got = std::fs::read_to_string(b_dir.join(SEEDS_FILE)).unwrap_or_default();
        if got.trim() == text {
            break;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "B did not get the list: {got:?} / B {:?}",
            b.drivers()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // C was sent it too, but does not trust the signer.
    while c.links().is_empty() {
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "C not connected: {:?}",
            c.drivers()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(!c_dir.join(SEEDS_FILE).exists());
    a.shutdown();
    b.shutdown();
    c.shutdown();
}
