//! Messages for people without a licence on amateur links: the origin labels, each relay
//! applies its own operator's choice, and what may not go stays held.

use std::time::Duration;

use am_host::auth::Principal;
use am_host::config::{ComponentRef, DriverConfig, NodeConfig, ThirdPartyTraffic};
use am_host::message::{Destination, Flow, MessageClass, OriginLabel, Protection};
use am_host::profile::MeshMode;
use am_host::store::Query;
use am_host::{Node, Registry, Submission};

const HAM: &str = "carrier = 'amateur'\ncertification = 'amateur'\nstation_id = true";

async fn node(links: &[(&str, &str)]) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-third-party-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::from_str("channels = ['village']").unwrap(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    cfg.operator.attended = true;
    for (i, (medium, more)) in links.iter().enumerate() {
        cfg.drivers.push(DriverConfig {
            name: format!("air{i}"),
            kind: "sim".into(),
            enabled: true.into(),
            config: toml::from_str(&format!("medium = '{medium}'\n{more}")).unwrap(),
        });
    }
    let mut r = Registry::with_builtins();
    am_router::register(&mut r);
    Node::start(cfg, r, None).await.unwrap()
}

fn medium(m: &str) -> String {
    format!(
        "{m}-{}",
        am_host::util::hex(&am_host::util::random_bytes::<4>())
    )
}

fn chat(destination: Destination, body: &str) -> Submission {
    Submission {
        class: MessageClass::Chat,
        priority: None,
        destination,
        lifetime_s: None,
        protection: Protection::Signed,
        content_type: "text/plain".into(),
        body: body.into(),
        region: None,
    }
}

fn got(n: &Node) -> Vec<String> {
    n.messages(&Query {
        flow: Some(Flow::Inbound),
        ..Query::default()
    })
    .into_iter()
    .map(|m| m.message.body)
    .collect()
}

fn holds(n: &Node, label: &str) -> usize {
    n.forwarder_status()["store"]["bundles"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|b| b["label"] == label && b["own"] == false)
        .count()
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    // A minute: a hello missed while a node starts is only sent again after a while.
    for _ in 0..1200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_carries_what_its_operator_chose_and_holds_the_rest() {
    let (lan, air) = (medium("lan"), medium("air"));
    // origin --LAN-- relay --amateur radio-- far
    let origin = node(&[(&lan, "")]).await;
    let relay = node(&[(&lan, ""), (&air, HAM)]).await;
    let far = node(&[(&air, HAM)]).await;
    for n in [&relay, &far] {
        n.enable_amateur("N0CALL", true, "licensed").unwrap();
    }
    let ana = Principal::user("ana");
    let dest = || Destination::Node {
        id: far.node_id().into(),
    };
    let channel = || Destination::Channel {
        name: "village".into(),
    };
    until("contacts", || {
        relay.forwarder_status()["contacts"]
            .as_array()
            .is_some_and(|c| c.iter().filter(|c| c["state"] == "open").count() == 2)
    })
    .await;

    // Everyday messages without a label wait at the relay; an SOS sent after them does not.
    origin.submit(&ana, chat(dest(), "everyday"), None).unwrap();
    origin
        .submit(&ana, chat(channel(), "to the channel"), None)
        .unwrap();
    until("both held at the relay", || {
        holds(&relay, "unlabelled") == 2
    })
    .await;
    let mut sos = chat(dest(), "help");
    sos.class = MessageClass::Sos;
    origin.submit(&ana, sos, None).unwrap();
    until("the SOS", || got(&far).contains(&"help".to_string())).await;

    // Written in an emergency at the origin: labelled, and carried by a relay that is not
    // in emergency mode itself.
    origin.set_mesh_mode(MeshMode::Emergency).unwrap();
    let r = origin.submit(&ana, chat(dest(), "relief"), None).unwrap();
    assert_eq!(r.label, OriginLabel::Emergency);
    until("the relief message", || {
        got(&far).contains(&"relief".to_string())
    })
    .await;
    assert!(
        !got(&far)
            .iter()
            .any(|b| b == "everyday" || b == "to the channel"),
        "{:?}",
        got(&far)
    );
    assert_eq!(holds(&relay, "unlabelled"), 2, "held, not dropped");
    let c = &relay.forwarder_status()["counters"];
    assert_eq!(c["refused_by_host"], 0, "never even offered: {c}");

    // The operator's choice releases them.
    relay.set_third_party(ThirdPartyTraffic::Always);
    until("the held messages", || {
        let g = got(&far);
        g.contains(&"everyday".to_string()) && g.contains(&"to the channel".to_string())
    })
    .await;
    for n in [&origin, &relay, &far] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_nodes_own_emergency_opens_its_amateur_links() {
    let air = medium("air");
    let a = node(&[(&air, HAM)]).await;
    let b = node(&[(&air, HAM)]).await;
    for n in [&a, &b] {
        n.enable_amateur("N0CALL", true, "licensed").unwrap();
    }
    let to_b = Destination::Node {
        id: b.node_id().into(),
    };
    let r = a
        .submit(&Principal::user("ana"), chat(to_b, "hello"), None)
        .unwrap();
    assert_eq!(r.label, OriginLabel::Unlabelled);
    until("contact", || {
        a.forwarder_status()["contacts"][0]["state"] == "open"
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(got(&b).is_empty(), "held on an ordinary day");
    a.set_mesh_mode(MeshMode::Emergency).unwrap();
    until("delivery", || got(&b) == ["hello"]).await;
    a.shutdown();
    b.shutdown();
}
