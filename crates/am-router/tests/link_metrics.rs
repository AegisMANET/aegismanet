//! Issue 72: per-link statistics in the router's status, and the operator's radio
//! silence and "ident now" controls.

use std::time::Duration;

use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::forwarder::OperatorCommand;
use am_host::{Node, Registry};

async fn radio_node(medium: &str) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-metrics-{}",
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
    cfg.drivers.push(DriverConfig {
        name: "air".into(),
        kind: "sim".into(),
        enabled: true,
        config: toml::from_str(&format!("medium = '{medium}'\ncarrier = 'licence-free'")).unwrap(),
    });
    let mut r = Registry::with_builtins();
    am_router::register(&mut r);
    Node::start(cfg, r, None).await.unwrap()
}

fn frames_out(n: &Node) -> u64 {
    n.forwarder_status()["counters"]["frames_out"]
        .as_u64()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn links_report_what_they_carry_and_radio_silence_stops_them() {
    let m = format!(
        "metrics-{}",
        am_host::util::hex(&am_host::util::random_bytes::<4>())
    );
    let b = radio_node(&m).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let a = radio_node(&m).await;
    tokio::time::sleep(Duration::from_millis(2_500)).await;

    let st = a.forwarder_status();
    let s = &st["links"][0]["stats"];
    assert!(s["sent"]["ident"]["frames"].as_u64().unwrap() >= 1, "{s}");
    assert!(s["heard_total"]["frames"].as_u64().unwrap() >= 1, "{s}");
    assert!(s["sent_overhead_bytes"].as_u64().unwrap() > 0, "{s}");

    // Radio silence: even an ident on request stays off the air.
    a.set_radio_silence(true).unwrap();
    let link = a.links()[0].id.clone();
    let before = frames_out(&a);
    a.link_command(&link, OperatorCommand::SendIdent).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(frames_out(&a), before);
    assert_eq!(a.forwarder_status()["links"][0]["transmit"], false);

    // Lifted: the ident goes.
    a.set_radio_silence(false).unwrap();
    let before = frames_out(&a);
    a.link_command(&link, OperatorCommand::SendIdent).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(frames_out(&a) > before);
    a.shutdown();
    b.shutdown();
}
