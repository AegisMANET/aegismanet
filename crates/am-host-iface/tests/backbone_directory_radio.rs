//! A node without the backbone, on the radio only, is part of the shared directory.
//!
//! A person created at the desk of a field node that is cut off is registered with the
//! gateways once the node's radio reaches one: the Lisbon gateway hears it over the
//! air and shares it with Madrid over the backbone. A lookup at the field node goes to
//! the gateways over the air, and the answer shows in the next lookup there. When the
//! person later unlists herself there, the registration alone (no document) reaches
//! the gateways and they stop finding her.
#![cfg(feature = "backbone")]

use std::time::Duration;

use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::identity::NodeKey;
use am_host::{NewPerson, Node, Registry};

const LISBON: [f64; 2] = [38.72, -9.14];
const MADRID: [f64; 2] = [40.42, -3.70];

async fn gateway(
    seed: u8,
    position: [f64; 2],
    port: u16,
    peer_seed: u8,
    peer_port: u16,
    medium: &str,
) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-bdr-{}",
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
            "persist = false\nhello_refresh_s = 5\nposition = [{lat}, {lng}]"
        ))
        .unwrap(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    // A radio, shared with the field node.
    cfg.drivers.push(DriverConfig {
        name: "air".into(),
        kind: "sim".into(),
        enabled: true.into(),
        config: toml::from_str(&format!("medium = '{medium}'\ncarrier = 'licence-free'")).unwrap(),
    });
    let peer = am_host::util::hex(&NodeKey::from_seed(&[peer_seed; 32]).public());
    cfg.drivers.push(DriverConfig {
        name: "backbone".into(),
        kind: "backbone".into(),
        enabled: true.into(),
        config: toml::from_str(&format!(
            "port = {port}\nport_mapping = false\nloopback_only = true\nticket_port = 0\n\
             [[peers]]\nkey = '{peer}'\nendpoints = ['[::1]:{peer_port}', '127.0.0.1:{peer_port}']"
        ))
        .unwrap(),
    });
    let mut reg = Registry::with_builtins();
    am_host_iface::register(&mut reg);
    am_router::register(&mut reg);
    Node::start(cfg, reg, None).await.unwrap()
}

async fn until(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let t0 = tokio::time::Instant::now();
    while !f() {
        assert!(
            t0.elapsed() < Duration::from_secs(secs),
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn radio(medium: &str) -> DriverConfig {
    DriverConfig {
        name: "air".into(),
        kind: "sim".into(),
        enabled: true.into(),
        config: toml::from_str(&format!("medium = '{medium}'\ncarrier = 'licence-free'")).unwrap(),
    }
}

/// A field node: radio only, not a gateway, and no radio yet (cut off).
async fn field_node() -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-bdr-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::from_str("persist = false\nhello_refresh_s = 5").unwrap(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    let mut reg = Registry::with_builtins();
    am_host_iface::register(&mut reg);
    am_router::register(&mut reg);
    Node::start(cfg, reg, None).await.unwrap()
}

fn create(node: &Node, full_name: &'static str, name: &'static str) -> am_host::CreatedPerson {
    node.create_person(&NewPerson {
        full_name,
        name,
        password: "correct horse",
        card_factor: false,
        list_in_directory: true,
        keep: false,
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_radio_only_node_joins_the_shared_directory() {
    let air = format!(
        "dra-{}",
        am_host::util::hex(&am_host::util::random_bytes::<4>())
    );
    let elsewhere = format!(
        "drb-{}",
        am_host::util::hex(&am_host::util::random_bytes::<4>())
    );
    let lisbon = gateway(45, LISBON, 47_495, 46, 47_496, &air).await;
    let madrid = gateway(46, MADRID, 47_496, 45, 47_495, &elsewhere).await;
    for gw in [&lisbon, &madrid] {
        until("a serving gateway", 60, || {
            gw.forwarder_status()["backbone"]["serving"] == true
        })
        .await;
    }
    let field = field_node().await;
    assert!(!field.is_gateway() && lisbon.is_gateway());

    // Created at the field node while it is cut off.
    let f = field.clone();
    let carla = tokio::task::spawn_blocking(move || create(&f, "Carla Mendes", "carla"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(madrid.directory().lookup("carla").is_empty());

    // The radio comes up: Lisbon hears the registration, Madrid gets it over the backbone.
    field.add_driver(radio(&air)).unwrap();
    until("Lisbon takes Carla's registration", 60, || {
        lisbon
            .directory()
            .entries()
            .iter()
            .any(|e| e.address == carla.address && e.via == field.node_id())
    })
    .await;
    until("Madrid finds Carla", 30, || {
        madrid
            .directory()
            .lookup("carla mendes")
            .first()
            .is_some_and(|e| e.address == carla.address && e.fingerprint == carla.fingerprint)
    })
    .await;

    // Someone created at Madrid's desk, looked up at the field node: the lookup goes to
    // the gateways over the air and the answer shows in a later lookup.
    let m = madrid.clone();
    let dina = tokio::task::spawn_blocking(move || create(&m, "Dina Costa", "dina"))
        .await
        .unwrap();
    until("Lisbon finds Dina", 30, || {
        !lisbon.directory().lookup("dina").is_empty()
    })
    .await;
    let (found, asked) = field.lookup("dina");
    assert!(found.is_empty() && asked);
    // The same question is not sent again at once.
    assert!(!field.lookup("dina").1);
    until("the field node hears about Dina", 60, || {
        field
            .directory()
            .lookup("dina")
            .first()
            .is_some_and(|e| e.address == dina.address && e.fingerprint == dina.fingerprint)
    })
    .await;
    assert_eq!(field.directory().lookup("dina costa").len(), 1);

    // The field node's admin unlists Carla there: Madrid stops finding her.
    assert!(field.directory().set_listed(&carla.identity_id, false));
    until("Madrid drops Carla for the admin", 60, || {
        madrid.directory().lookup("carla").is_empty()
    })
    .await;

    // Carla signs in at the field node (document and registration go out), then
    // unlists herself from her Me page (the registration alone, signed with her session
    // key): Madrid stops finding her.
    let f = field.clone();
    let archive = carla.archive.clone();
    let signed = tokio::task::spawn_blocking(move || {
        f.sign_in(&am_host::SignIn {
            archive: &archive,
            password: b"correct horse",
            card: None,
            list_in_directory: true,
            keep: false,
        })
    })
    .await
    .unwrap()
    .unwrap();
    let person = signed.principal.person.clone().unwrap();
    until("Madrid finds Carla again", 60, || {
        !madrid.directory().lookup("carla").is_empty()
    })
    .await;
    field
        .set_own_listing(&signed.token, &person, false)
        .unwrap();
    until("Madrid drops Carla", 60, || {
        madrid.directory().lookup("carla").is_empty()
    })
    .await;
}
