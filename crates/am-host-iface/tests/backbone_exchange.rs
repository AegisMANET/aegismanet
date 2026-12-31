//! Gateways without radio find each other through peer exchange.
//!
//! Three backbone relays with positions but no radio exit (router `gateway = false`),
//! so none of them publishes a catalog record. B (Madrid) and C (Toledo, the next region) are each configured with A
//! only. A learns both when they connect, and passes each one's signed ticket, with its
//! region, to the other. B and C then connect to each other directly, as each other's
//! nearest regional peer, and the region is kept in the saved address book.
#![cfg(feature = "backbone")]

use std::path::PathBuf;
use std::time::Duration;

use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::identity::NodeKey;
use am_host::{Node, Registry};

const MADRID: [f64; 2] = [40.42, -3.70];
const TOLEDO: [f64; 2] = [39.86, -4.02];

fn key(seed: u8) -> [u8; 32] {
    NodeKey::from_seed(&[seed; 32]).public()
}

async fn node(seed: u8, port: u16, position: [f64; 2], peer: Option<(u8, u16)>) -> (Node, PathBuf) {
    relay(seed, port, position, peer, false).await
}

async fn relay(
    seed: u8,
    port: u16,
    position: [f64; 2],
    peer: Option<(u8, u16)>,
    gateway: bool,
) -> (Node, PathBuf) {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-bb-pex-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    std::fs::create_dir_all(&cfg.node.state_dir).unwrap();
    std::fs::write(
        cfg.node.state_dir.join("node-key"),
        am_host::util::hex(&[seed; 32]),
    )
    .unwrap();
    let [lat, lng] = position;
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::from_str(&format!(
            "persist = false\nposition = [{lat}, {lng}]\ngateway = {gateway}"
        ))
        .unwrap(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    let mut text = format!("port = {port}\nport_mapping = false\nloopback_only = true\n");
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
async fn radioless_gateways_meet_through_peer_exchange() {
    // Not adjacent: each driver also binds the port after its own (ticket requests).
    let (a, _) = node(61, 47_311, MADRID, None).await;
    let (b, b_dir) = node(62, 47_313, MADRID, Some((61, 47_311))).await;
    let (c, _) = node(63, 47_315, TOLEDO, Some((61, 47_311))).await;
    let t0 = tokio::time::Instant::now();
    // B ends up with two links: A, and C found through A.
    while b.links().len() < 2 || c.links().len() < 2 {
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "B and C did not meet: B {:?} / C {:?}",
            b.drivers(),
            c.drivers()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // None of them is in a catalog: not radio exits, so nothing to publish.
    assert!(!b.gateway().lock().unwrap().serving);
    a.shutdown();
    b.shutdown();
    c.shutdown();
    let c_hex = am_host::util::hex(&key(63));
    let toledo = am_geo::Cell::from_lat_lng(TOLEDO[0], TOLEDO[1], am_geo::Cell::REGION_RES)
        .unwrap()
        .to_string();
    let t0 = tokio::time::Instant::now();
    loop {
        let saved = std::fs::read_to_string(b_dir.join("backbone-book.json")).unwrap_or_default();
        if saved.contains(&c_hex) && saved.contains(&toledo) {
            break;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "C and its region not in B's saved book: {saved}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_without_radio_claims_no_egress() {
    // Designated a gateway, with a position and an uplink, but no radio driver: it
    // must not publish a catalog record claiming it can reach radio.
    let (a, _) = relay(71, 47_341, MADRID, None, true).await;
    let (b, _) = relay(72, 47_343, MADRID, Some((71, 47_341)), true).await;
    let t0 = tokio::time::Instant::now();
    while b.links().is_empty() {
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "no link: {:?}",
            b.drivers()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // Several driver rounds (every 2 s) after the link came up.
    tokio::time::sleep(Duration::from_secs(8)).await;
    for n in [&a, &b] {
        let g = n.gateway().lock().unwrap().clone();
        assert!(g.designated);
        assert_eq!(g.egress, 0, "egress claimed without a radio");
        assert!(!g.serving, "serving without a radio");
    }
    a.shutdown();
    b.shutdown();
}
