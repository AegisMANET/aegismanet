//! Issue 73: in unattended operation, an amateur link set to respond-only sends nothing to
//! everyone and nothing unprompted. Once a radio may transmit, its node says so at once.

use std::time::Duration;

use am_host::config::{ComponentRef, DriverConfig, NodeConfig, UnattendedMode};
use am_host::{Node, Registry};

async fn ham_node(medium: &str, unattended: UnattendedMode) -> Node {
    ham_node_at(medium, unattended, "").await
}

/// As [`ham_node`], with more settings for its radio.
async fn ham_node_at(medium: &str, unattended: UnattendedMode, radio: &str) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-unattended-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::Table::new(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    cfg.operator.unattended = unattended;
    cfg.drivers.push(DriverConfig {
        name: "air".into(),
        kind: "sim".into(),
        enabled: true.into(),
        config: toml::from_str(&format!(
            "medium = '{medium}'\ncarrier = 'amateur'\ncertification = 'amateur'\nstation_id = true\n{radio}"
        ))
        .unwrap(),
    });
    let mut r = Registry::with_builtins();
    am_router::register(&mut r);
    let n = Node::start(cfg, r, None).await.unwrap();
    n.enable_amateur("ea4xx", true, "licensed").unwrap();
    n
}

/// Bring the link up again. A node introduces itself when a link comes up, and here the
/// first time may have been before amateur mode was on, when it could not transmit.
fn link_up_again(n: &Node) {
    let d = n.config().drivers[0].clone();
    n.replace_driver("air", d).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_respond_only_node_sends_nothing_unprompted() {
    let m = format!(
        "unattended-{}",
        am_host::util::hex(&am_host::util::random_bytes::<4>())
    );
    // b: unattended, respond-only.
    let b = ham_node(&m, UnattendedMode::RespondOnly).await;
    link_up_again(&b);
    tokio::time::sleep(Duration::from_millis(100)).await;
    // a: attended, sending as usual.
    let a = ham_node(&m, UnattendedMode::Off).await;
    a.set_attended(true);
    link_up_again(&a);
    tokio::time::sleep(Duration::from_millis(3_000)).await;

    let link = &b.links()[0];
    assert!(
        link.envelope.may_transmit && link.envelope.respond_only,
        "{link:?}"
    );
    let c = &b.forwarder_status()["counters"];
    assert_eq!(c["frames_out"], 0, "{c}");
    assert!(c["respond_only_withheld"].as_u64().unwrap() > 0, "{c}");
    assert_eq!(b.radio_log(0)["radio_links"][0]["respond_only"], true);
    a.shutdown();
    b.shutdown();
}

/// A radio comes up before its operator allows it to transmit. The node introduces itself
/// as soon as it may, not at the next regular ident, which on packet radio can be 15
/// minutes later.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_introduces_itself_once_it_may_transmit() {
    let m = format!(
        "allowed-{}",
        am_host::util::hex(&am_host::util::random_bytes::<4>())
    );
    let n = ham_node_at(&m, UnattendedMode::Off, "bitrate_bps = 1200").await;
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let sent = |n: &Node| n.forwarder_status()["counters"]["frames_out"].clone();
    assert_eq!(sent(&n), 0);
    n.set_attended(true);
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    assert_eq!(sent(&n), 1);
    // Off and on again: no other ident was lost meanwhile.
    n.set_attended(false);
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    n.set_attended(true);
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    assert_eq!(sent(&n), 1);
    n.shutdown();
}
