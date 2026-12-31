//! Two gateways share their person directories over the backbone.
//!
//! A person created at the Lisbon gateway's desk is found by name at the Madrid
//! gateway, which says where they were listed. An admin unlisting them in Lisbon
//! takes them out of Madrid's lookups too. When they sign in at Madrid later, the
//! newer listing wins at both gateways.
#![cfg(feature = "backbone")]

use std::time::Duration;

use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::identity::NodeKey;
use am_host::{NewPerson, Node, Registry, SignIn};

const LISBON: [f64; 2] = [38.72, -9.14];
const MADRID: [f64; 2] = [40.42, -3.70];

async fn gateway(seed: u8, position: [f64; 2], port: u16, peer_seed: u8, peer_port: u16) -> Node {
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
    let [lat, lng] = position;
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::from_str(&format!(
            "persist = false\nhello_refresh_s = 5\nposition = [{lat}, {lng}]\ngateway = true"
        ))
        .unwrap(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    // A radio, so the gateway has egress and serves.
    let medium = format!(
        "dir-{}",
        am_host::util::hex(&am_host::util::random_bytes::<4>())
    );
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
        // No ticket responder: it would take the next port, which is the other node's.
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

#[tokio::test(flavor = "multi_thread")]
async fn gateways_share_their_directories() {
    let lisbon = gateway(41, LISBON, 47_491, 42, 47_492).await;
    let madrid = gateway(42, MADRID, 47_492, 41, 47_491).await;
    for gw in [&lisbon, &madrid] {
        until("a serving gateway", 60, || {
            gw.forwarder_status()["backbone"]["serving"] == true
        })
        .await;
    }
    let lisbon_key = am_host::util::hex(&NodeKey::from_seed(&[41; 32]).public());
    let madrid_key = am_host::util::hex(&NodeKey::from_seed(&[42; 32]).public());

    // Created at the Lisbon desk, listed.
    let l = lisbon.clone();
    let ana = tokio::task::spawn_blocking(move || {
        l.create_person(&NewPerson {
            full_name: "Ana Lopez",
            name: "ana.lopez",
            password: "correct horse",
            card_factor: false,
            list_in_directory: true,
            keep: false,
        })
    })
    .await
    .unwrap()
    .unwrap();

    until("Madrid finds Ana", 30, || {
        madrid
            .directory()
            .lookup("ana.lopez")
            .first()
            .is_some_and(|e| {
                e.address == ana.address && e.at == lisbon_key && e.full_name == "Ana Lopez"
            })
    })
    .await;
    assert_eq!(madrid.directory().lookup("ana lopez").len(), 1);
    // At Lisbon she is a local entry.
    assert_eq!(lisbon.directory().lookup("ana.lopez")[0].at, "");

    // An admin unlists her in Lisbon: Madrid stops finding her.
    assert!(lisbon.directory().set_listed(&ana.identity_id, false));
    until("Madrid drops Ana", 30, || {
        madrid.directory().lookup("ana.lopez").is_empty()
    })
    .await;

    // She signs in at Madrid, box ticked: both gateways find her, listed at Madrid.
    let m = madrid.clone();
    let archive = ana.archive.clone();
    tokio::task::spawn_blocking(move || {
        m.sign_in(&SignIn {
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
    until("Lisbon finds Ana at Madrid", 30, || {
        lisbon
            .directory()
            .lookup("ana.lopez")
            .first()
            .is_some_and(|e| e.at == madrid_key)
    })
    .await;
    // Unlisting in Lisbon cleared the full name it had shared, so none followed her.
    assert_eq!(lisbon.directory().lookup("ana.lopez")[0].full_name, "");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_name_follows_the_person() {
    let lisbon = gateway(43, LISBON, 47_493, 44, 47_494).await;
    let madrid = gateway(44, MADRID, 47_494, 43, 47_493).await;
    for gw in [&lisbon, &madrid] {
        until("a serving gateway", 60, || {
            gw.forwarder_status()["backbone"]["serving"] == true
        })
        .await;
    }
    let l = lisbon.clone();
    let bea = tokio::task::spawn_blocking(move || {
        l.create_person(&NewPerson {
            full_name: "Beatriz Silva",
            name: "bea",
            password: "correct horse",
            card_factor: false,
            list_in_directory: true,
            keep: false,
        })
    })
    .await
    .unwrap()
    .unwrap();
    until("Madrid finds Bea", 30, || {
        !madrid.directory().lookup("bea").is_empty()
    })
    .await;
    let m = madrid.clone();
    let archive = bea.archive.clone();
    tokio::task::spawn_blocking(move || {
        m.sign_in(&SignIn {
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
    let madrid_key = am_host::util::hex(&NodeKey::from_seed(&[44; 32]).public());
    until("Lisbon finds Bea at Madrid, full name kept", 30, || {
        lisbon
            .directory()
            .lookup("beatriz silva")
            .first()
            .is_some_and(|e| e.at == madrid_key)
    })
    .await;
}
