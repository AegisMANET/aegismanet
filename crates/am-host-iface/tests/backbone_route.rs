//! Radio to gateway to backbone to gateway to radio, with the live router.
//!
//! Two regions far apart (Lisbon and Madrid). Each has a radio node and a gateway on a
//! simulated radio medium of its own; the gateways also run `backbone` drivers on
//! loopback, seeded with each other. The gateways publish catalog records, sync them,
//! choose each other as exits, and start serving. A message from the Lisbon radio node
//! to the Madrid one, with Madrid's region as its hint, climbs to the Lisbon gateway,
//! crosses the backbone and is delivered by radio in Madrid. The reply needs no hint:
//! the Madrid node learnt Lisbon's region from the signed origin hint.
#![cfg(feature = "backbone")]

use std::time::Duration;

use am_host::auth::Principal;
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::identity::NodeKey;
use am_host::message::{Destination, MessageClass, Protection};
use am_host::node::NodeEvent;
use am_host::{Node, Registry, Submission};
use serde_json::Value;

const LISBON: [f64; 2] = [38.72, -9.14];
const MADRID: [f64; 2] = [40.42, -3.70];

struct Spec<'a> {
    seed: u8,
    medium: &'a str,
    position: [f64; 2],
    /// (own port, peer seed, peer port) for a gateway.
    backbone: Option<(u16, u8, u16)>,
}

async fn node(s: Spec<'_>) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-bbr-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    std::fs::create_dir_all(&cfg.node.state_dir).unwrap();
    std::fs::write(
        cfg.node.state_dir.join("node-key"),
        am_host::util::hex(&[s.seed; 32]),
    )
    .unwrap();
    let [lat, lng] = s.position;
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::from_str(&format!(
            "persist = false\nhello_refresh_s = 5\nposition = [{lat}, {lng}]\ngateway = {}",
            s.backbone.is_some()
        ))
        .unwrap(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    cfg.drivers.push(DriverConfig {
        name: "air".into(),
        kind: "sim".into(),
        enabled: true.into(),
        config: toml::from_str(&format!(
            "medium = '{}'\ncarrier = 'licence-free'",
            s.medium
        ))
        .unwrap(),
    });
    if let Some((port, peer_seed, peer_port)) = s.backbone {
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
    }
    let mut reg = Registry::with_builtins();
    am_host_iface::register(&mut reg);
    am_router::register(&mut reg);
    Node::start(cfg, reg, None).await.unwrap()
}

fn region(p: [f64; 2]) -> String {
    let c = am_geo::Cell::from_lat_lng(p[0], p[1], am_geo::Cell::REGION_RES).unwrap();
    format!("{:x}", c.to_u64())
}

fn chat(to: &Node, body: &str, region: Option<String>) -> Submission {
    Submission {
        class: MessageClass::Chat,
        priority: None,
        destination: Destination::Node {
            id: to.node_id().to_string(),
        },
        lifetime_s: None,
        protection: Protection::Signed,
        content_type: "text/plain".into(),
        body: body.into(),
        region,
    }
}

async fn until(what: &str, secs: u64, mut f: impl FnMut() -> bool, show: impl Fn() -> Value) {
    let t0 = tokio::time::Instant::now();
    while !f() {
        assert!(
            t0.elapsed() < Duration::from_secs(secs),
            "timed out waiting for {what}: {}",
            show()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn arrives(ev: &mut tokio::sync::broadcast::Receiver<NodeEvent>, body: &str) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Ok(NodeEvent::Message { record }) = ev.recv().await {
                if record.message.body == body {
                    return;
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("'{body}' did not arrive"));
}

#[tokio::test(flavor = "multi_thread")]
async fn radio_to_radio_across_the_backbone() {
    let tag = am_host::util::hex(&am_host::util::random_bytes::<4>());
    let (west, east) = (format!("lisbon-{tag}"), format!("madrid-{tag}"));
    let ana = node(Spec {
        seed: 31,
        medium: &west,
        position: LISBON,
        backbone: None,
    })
    .await;
    let gw_west = node(Spec {
        seed: 32,
        medium: &west,
        position: LISBON,
        backbone: Some((47_391, 33, 47_392)),
    })
    .await;
    let gw_east = node(Spec {
        seed: 33,
        medium: &east,
        position: MADRID,
        backbone: Some((47_392, 32, 47_391)),
    })
    .await;
    let bea = node(Spec {
        seed: 34,
        medium: &east,
        position: MADRID,
        backbone: None,
    })
    .await;

    // Both gateways serve, each has the other as its exit for the other's region, and
    // each radio node has heard its gateway say so.
    for (gw, other) in [(&gw_west, MADRID), (&gw_east, LISBON)] {
        let r = region(other);
        until(
            "a serving gateway with an exit",
            60,
            || {
                let s = gw.forwarder_status();
                s["backbone"]["serving"] == true
                    && s["backbone"]["exits"]
                        .as_array()
                        .is_some_and(|e| e.iter().any(|x| x["region"] == r.as_str()))
            },
            || gw.forwarder_status()["backbone"].clone(),
        )
        .await;
    }
    for (n, gw) in [(&ana, &gw_west), (&bea, &gw_east)] {
        until(
            "the radio node hears its gateway",
            30,
            || {
                n.forwarder_status()["gateways"]
                    .as_array()
                    .is_some_and(|a| {
                        a.iter()
                            .any(|g| g["peer"] == gw.node_id() && g["serving"] == true)
                    })
            },
            || n.forwarder_status()["gateways"].clone(),
        )
        .await;
    }

    // Without a hint nothing says the message is distant, so it stays in Lisbon: it
    // reaches the Lisbon gateway by radio but never crosses the backbone.
    let mut bea_ev = bea.subscribe();
    ana.submit(&Principal::user("ana"), chat(&bea, "no hint", None), None)
        .unwrap();
    until(
        "the Lisbon gateway to hold the hint-less message",
        20,
        || gw_west.forwarder_status()["counters"]["stored_for_others"] == 1,
        || gw_west.forwarder_status()["counters"].clone(),
    )
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        gw_east.forwarder_status()["counters"]["stored_for_others"],
        0
    );

    ana.submit(
        &Principal::user("ana"),
        chat(&bea, "across the backbone", Some(region(MADRID))),
        None,
    )
    .unwrap();
    arrives(&mut bea_ev, "across the backbone").await;

    // The reply carries no hint from the user: Bea's router learnt Ana's region.
    let mut ana_ev = ana.subscribe();
    bea.submit(&Principal::user("bea"), chat(&ana, "and back", None), None)
        .unwrap();
    arrives(&mut ana_ev, "and back").await;

    assert_eq!(bea.forwarder_status()["backbone"]["known_regions"], 1);
    // The hint-less message never left Lisbon.
    assert_eq!(bea.forwarder_status()["counters"]["delivered_here"], 1);
    for n in [ana, gw_west, gw_east, bea] {
        n.shutdown();
    }
}
