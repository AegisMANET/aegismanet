//! A gateway that knows nothing of another one dials it as soon as a radio beacon from
//! it shows a different view of the backbone: the split is healed through the radio.
#![cfg(feature = "backbone")]

use std::path::PathBuf;
use std::time::Duration;

use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::identity::NodeKey;
use am_host::{Node, Registry};

fn state_dir(seed: u8) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "am-bb-beacon-{}",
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
    cfg.drivers.push(DriverConfig {
        name: "backbone".into(),
        kind: "backbone".into(),
        enabled: true.into(),
        config: toml::from_str(&format!(
            "port = {port}\nport_mapping = false\nloopback_only = true\nticket_port = 0\n"
        ))
        .unwrap(),
    });
    let mut reg = Registry::with_builtins();
    am_host_iface::register(&mut reg);
    Node::start(cfg, reg, None).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_radio_beacon_heals_a_split() {
    let b_key = NodeKey::from_seed(&[52; 32]);
    let b = node(state_dir(52), 47_322).await;
    let a = node(state_dir(51), 47_320).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(a.links().is_empty(), "A has no way to know B yet");
    // B's beacon as a radio neighbour would hand it to A: B knows a gateway A does not.
    let now = u32::try_from(am_host::util::now_ms() / 60_000).unwrap();
    let beacon = am_catalog::beacon::BeaconBody {
        key: b_key.public(),
        issued: now,
        summary: am_catalog::diversity::Summary::of([[9; 32]]),
        endpoints: vec![b"127.0.0.1:47322".to_vec()],
    }
    .sign(|m| b_key.sign(m))
    .unwrap()
    .encode();
    a.gateway().lock().unwrap().beacons_in.push(beacon);
    let t0 = tokio::time::Instant::now();
    while a.links().is_empty() {
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "no link after the beacon: {:?}",
            a.drivers()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    a.shutdown();
    b.shutdown();
}
