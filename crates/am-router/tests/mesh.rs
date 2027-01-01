//! The `dtn` router end to end: whole nodes over the simulated medium.

use std::path::PathBuf;
use std::time::Duration;

use am_host::auth::Principal;
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::message::{Destination, Flow, MessageClass, Protection};
use am_host::store::Query;
use am_host::{Lifecycle, MessageRecord, Node, Registry, Submission};
use serde_json::Value;

fn temp_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "am-router-test-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn sim(name: &str, medium: &str) -> DriverConfig {
    DriverConfig {
        name: name.into(),
        kind: "sim".into(),
        enabled: true.into(),
        config: toml::from_str(&format!("medium = '{medium}'")).unwrap(),
    }
}

async fn node_in(dir: PathBuf, media: &[&str], router: &str) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = dir;
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::from_str(router).unwrap(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    for (i, m) in media.iter().enumerate() {
        cfg.drivers.push(sim(&format!("air{i}"), m));
    }
    let mut r = Registry::with_builtins();
    am_router::register(&mut r);
    Node::start(cfg, r, None).await.unwrap()
}

async fn node(media: &[&str], router: &str) -> Node {
    node_in(temp_dir(), media, router).await
}

fn unique(m: &str) -> String {
    format!(
        "{m}-{}",
        am_host::util::hex(&am_host::util::random_bytes::<4>())
    )
}

async fn until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..400 {
        if let Some(v) = f() {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn open_contacts(n: &Node) -> usize {
    n.forwarder_status()["contacts"]
        .as_array()
        .map_or(0, |a| a.iter().filter(|c| c["state"] == "open").count())
}

fn inbox(n: &Node) -> Vec<MessageRecord> {
    n.messages(&Query {
        flow: Some(Flow::Inbound),
        ..Query::default()
    })
}

fn msg(dest: Destination, body: &str) -> Submission {
    Submission {
        class: MessageClass::Chat,
        priority: None,
        destination: dest,
        lifetime_s: None,
        protection: Protection::Signed,
        content_type: "text/plain".into(),
        body: body.into(),
        region: None,
    }
}

fn to_node(n: &Node, body: &str) -> Submission {
    msg(
        Destination::Node {
            id: n.node_id().into(),
        },
        body,
    )
}

fn held(n: &Node) -> u64 {
    n.forwarder_status()["store"]["held"].as_u64().unwrap()
}

fn status(n: &Node) -> Value {
    n.forwarder_status()
}

#[tokio::test(flavor = "multi_thread")]
async fn unicast_between_two_nodes_is_acknowledged() {
    let m = unique("pair");
    let a = node(&[&m], "").await;
    let b = node(&[&m], "").await;
    until("contacts", || {
        (open_contacts(&a) == 1 && open_contacts(&b) == 1).then_some(())
    })
    .await;
    let rec = a
        .submit(&Principal::user("alice"), to_node(&b, "hello b"), None)
        .unwrap();
    let got = until("delivery", || inbox(&b).into_iter().next()).await;
    assert_eq!(got.id, rec.id);
    assert_eq!(got.message.body, "hello b");
    assert_eq!(got.source_node, a.node_id());
    until("delivered state", || {
        (a.message(&rec.id)?.state == Lifecycle::Delivered).then_some(())
    })
    .await;
    // The delivered copy is released at the sender.
    until("release", || (held(&a) == 0).then_some(())).await;
    a.shutdown();
    b.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn relay_carries_to_a_node_out_of_range() {
    let (m1, m2) = (unique("west"), unique("east"));
    let a = node(&[&m1], "").await;
    let b = node(&[&m1, &m2], "").await;
    let c = node(&[&m2], "").await;
    until("b's contacts", || (open_contacts(&b) == 2).then_some(())).await;
    a.submit(&Principal::user("alice"), to_node(&c, "via b"), None)
        .unwrap();
    let got = until("relay", || inbox(&c).into_iter().next()).await;
    assert_eq!(got.message.body, "via b");
    assert!(inbox(&b).is_empty(), "the relay must not deliver to itself");
    for n in [a, b, c] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_receipt_crosses_the_relay_and_every_copy_is_dropped() {
    let (m1, m2) = (unique("receipt1"), unique("receipt2"));
    let a = node(&[&m1], "").await;
    let b = node(&[&m1, &m2], "").await;
    let c = node(&[&m2], "").await;
    until("contacts", || {
        (open_contacts(&a) == 1 && open_contacts(&b) == 2 && open_contacts(&c) == 1).then_some(())
    })
    .await;
    // `a` has never heard of `c`: the message carries no check and `c` signs its
    // receipt, which brings `a` the key of `c` too. The answer, and what `a` writes
    // next, go with a check.
    for (from, to, text) in [(&a, &c, "hello"), (&c, &a, "hello back"), (&a, &c, "again")] {
        let rec = from
            .submit(&Principal::user("alice"), to_node(to, text), None)
            .unwrap();
        until("delivery", || {
            inbox(to).into_iter().find(|m| m.message.body == text)
        })
        .await;
        until("the sender knows it arrived", || {
            (from.message(&rec.id)?.state == Lifecycle::Delivered).then_some(())
        })
        .await;
        until("no copy left", || {
            (held(&a) + held(&b) + held(&c) == 0).then_some(())
        })
        .await;
    }
    for n in [&a, &b, &c] {
        assert_eq!(status(n)["receipts"], 3);
        assert_eq!(status(n)["counters"]["receipts_refused"], 0);
    }
    for n in [&a, &b, &c] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn store_carry_forward_after_the_sender_leaves() {
    let m = unique("scf");
    let a = node(&[&m], "").await;
    let b = node(&[&m], "").await;
    // C exists (so it has an id) but is not on the medium yet.
    let c = node(&[], "").await;
    until("contacts", || (open_contacts(&a) == 1).then_some(())).await;
    a.submit(&Principal::user("alice"), to_node(&c, "later"), None)
        .unwrap();
    until("b holds it", || (held(&b) == 1).then_some(())).await;
    a.shutdown();
    c.add_driver(sim("air", &m)).unwrap();
    let got = until("late delivery", || inbox(&c).into_iter().next()).await;
    assert_eq!(got.message.body, "later");
    b.shutdown();
    c.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn channel_reaches_members_only_and_keeps_its_copy_budget() {
    let m = unique("chan");
    let a = node(&[&m], "").await;
    let b = node(&[&m], "channels = ['village']").await;
    let c = node(&[&m], "").await;
    until("contacts", || (open_contacts(&a) == 2).then_some(())).await;
    a.submit(
        &Principal::user("alice"),
        msg(
            Destination::Channel {
                name: "Village".into(),
            },
            "water at the school",
        ),
        None,
    )
    .unwrap();
    let got = until("member delivery", || inbox(&b).into_iter().next()).await;
    assert_eq!(got.message.body, "water at the school");
    // The non-member carries a copy but does not deliver it to its users.
    until("non-member carries", || (held(&c) == 1).then_some(())).await;
    assert!(inbox(&c).is_empty());
    let bundle = &status(&a)["store"]["bundles"][0];
    assert_eq!(bundle["to"], "channel Village");
    assert!(
        bundle["expires_in_s"].as_u64().unwrap() <= 6 * 3600,
        "fan-out chat lives 6 h"
    );
    for n in [a, b, c] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_cancel_stops_a_message_that_has_not_arrived() {
    let m = unique("cancel");
    let a = node(&[&m], "").await;
    let b = node(&[&m], "").await;
    let c = node(&[], "channels = ['village']").await;
    until("contacts", || (open_contacts(&a) == 1).then_some(())).await;
    let rec = a
        .submit(
            &Principal::user("alice"),
            msg(
                Destination::Channel {
                    name: "village".into(),
                },
                "meet at noon",
            ),
            None,
        )
        .unwrap();
    until("b carries it", || (held(&b) == 1).then_some(())).await;
    // Only the sender may cancel.
    assert!(a.cancel(&Principal::user("mallory"), &rec.id).is_err());
    let r = a.cancel(&Principal::user("alice"), &rec.id).unwrap();
    assert_eq!(r.state, Lifecycle::Cancelled);
    until("b drops it", || {
        (held(&b) == 0 && status(&b)["tombstones"].as_array()?.len() == 1).then_some(())
    })
    .await;
    // A member that turns up afterwards never gets it.
    c.add_driver(sim("air", &m)).unwrap();
    until("c's contacts", || (open_contacts(&c) == 2).then_some(())).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(inbox(&c).is_empty());
    assert_eq!(status(&c)["tombstones"].as_array().unwrap().len(), 1);
    for n in [a, b, c] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn held_messages_survive_a_restart() {
    let m = unique("restart");
    let dir = temp_dir();
    let a = node_in(dir.clone(), &[&m], "").await;
    let c = node(&[], "").await;
    a.submit(&Principal::user("alice"), to_node(&c, "kept"), None)
        .unwrap();
    assert_eq!(held(&a), 1);
    let seq = status(&a)["next_seq"].as_u64().unwrap();
    a.shutdown();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let a = node_in(dir, &[&m], "").await;
    assert_eq!(held(&a), 1);
    assert_eq!(status(&a)["next_seq"].as_u64().unwrap(), seq);
    c.add_driver(sim("air", &m)).unwrap();
    let got = until("delivery after restart", || inbox(&c).into_iter().next()).await;
    assert_eq!(got.message.body, "kept");
    a.shutdown();
    c.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_quick_restart_does_not_delay_waiting_messages() {
    // The neighbour still counts the contact as open, and the restarted node has
    // forgotten the neighbour's key and short id.
    let m = unique("quick-restart");
    let dir = temp_dir();
    let a = node(&[&m], "").await;
    let b = node_in(dir.clone(), &[&m], "").await;
    until("contacts", || {
        (open_contacts(&a) == 1 && open_contacts(&b) == 1).then_some(())
    })
    .await;
    b.shutdown();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let rec = a
        .submit(&Principal::user("alice"), to_node(&b, "waiting"), None)
        .unwrap();
    let b = node_in(dir, &[&m], "").await;
    // Well before the old contact would time out at `a`.
    let got = until("delivery after a quick restart", || {
        inbox(&b).into_iter().next()
    })
    .await;
    assert_eq!(got.id, rec.id);
    until("delivered state", || {
        (a.message(&rec.id)?.state == Lifecycle::Delivered).then_some(())
    })
    .await;
    a.shutdown();
    b.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_node_gets_the_gateway_beacon_again() {
    let m = unique("beacon-restart");
    let dir = temp_dir();
    let gw = node(&[&m], "gateway = true").await;
    serve(&gw, beacon(5));
    let b = node_in(dir.clone(), &[&m], "").await;
    until("beacon", || {
        (status(&b)["beacons_carried"] == 1).then_some(())
    })
    .await;
    b.shutdown();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let b = node_in(dir, &[&m], "").await;
    until("beacon after a restart", || {
        (status(&b)["beacons_carried"] == 1).then_some(())
    })
    .await;
    gw.shutdown();
    b.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn area_addressing_is_refused_with_a_reason() {
    let a = node(&[], "").await;
    let r = a
        .submit(
            &Principal::user("alice"),
            msg(
                Destination::Area {
                    cell: "8539540bfffffff".into(),
                },
                "x",
            ),
            None,
        )
        .unwrap_err();
    // Refused before it is queued, so nothing sits in the outbox that can never go.
    assert!(
        r.to_string().contains("area addressing is not routed"),
        "{r}"
    );
    a.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn neighbours_list_a_node_that_says_it_is_a_gateway() {
    let m = unique("gw");
    let gw = node(&[&m], "gateway = true").await;
    let plain = node(&[&m], "").await;
    let heard = until("gateway heard", || {
        status(&plain)["gateways"]
            .as_array()
            .and_then(|a| a.first().cloned())
    })
    .await;
    assert_eq!(heard["peer"], gw.node_id());
    assert_eq!(heard["verified"], false);
    assert_eq!(heard["in_contact"], true);
    // Designated, but with no backbone driver it is out of service.
    assert_eq!(heard["serving"], false);
    assert_eq!(status(&gw)["gateway"], true);
    assert_eq!(status(&gw)["backbone"]["serving"], false);
    assert_eq!(status(&plain)["gateway"], false);
    // The gateway does not list the plain node.
    assert_eq!(status(&gw)["gateways"].as_array().map(Vec::len), Some(0));
    // What a backbone driver reports once its uplink works and its record is out:
    // neighbours hear at once that it serves.
    {
        let d = gw.gateway();
        let mut g = d.lock().unwrap();
        g.driver = true;
        g.serving = true;
    }
    until("gateway serving", || {
        (status(&plain)["gateways"][0]["serving"] == true).then_some(())
    })
    .await;
    assert_eq!(status(&gw)["backbone"]["serving"], true);
    gw.shutdown();
    plain.shutdown();
}

fn known_name(n: &Node, id: &str) -> Option<String> {
    status(n)["names"][id].as_str().map(str::to_string)
}

#[tokio::test(flavor = "multi_thread")]
async fn names_are_learned_at_discovery_and_on_rename() {
    let m = unique("names");
    let dir = temp_dir();
    let a = node(&[&m], "").await;
    a.set_name("  Clinic   north ").unwrap();
    assert_eq!(a.status().name, "Clinic north");
    assert!(a.set_name("").is_err());
    assert!(a.set_name(&"x".repeat(25)).is_err());
    let b = node_in(dir.clone(), &[&m], "").await;
    b.set_name("Fire station 3").unwrap();
    until("names learned", || {
        (known_name(&b, a.node_id()).as_deref() == Some("Clinic north")
            && known_name(&a, b.node_id()).as_deref() == Some("Fire station 3"))
        .then_some(())
    })
    .await;
    assert_eq!(status(&b)["contacts"][0]["name"], "Clinic north");
    assert_eq!(status(&a)["name"], "Clinic north");
    // A rename reaches open contacts at once, without a new contact.
    a.set_name("Clinic north annex").unwrap();
    until("rename heard", || {
        (known_name(&b, a.node_id()).as_deref() == Some("Clinic north annex")).then_some(())
    })
    .await;
    // Names learned survive a restart, so a node keeps its name after it leaves.
    let a_id = a.node_id().to_string();
    a.shutdown();
    b.shutdown();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let b = node_in(dir, &[], "").await;
    assert_eq!(known_name(&b, &a_id).as_deref(), Some("Clinic north annex"));
    b.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn names_stay_off_slow_radio_links() {
    let m = unique("radio");
    let radio = |n: &str| DriverConfig {
        name: n.into(),
        kind: "sim".into(),
        enabled: true.into(),
        config: toml::from_str(&format!("medium = '{m}'\ncarrier = 'licence-free'")).unwrap(),
    };
    let a = node(&[], "").await;
    let b = node(&[], "").await;
    a.set_name("Hilltop relay").unwrap();
    a.add_driver(radio("lora")).unwrap();
    b.add_driver(radio("lora")).unwrap();
    until("contacts", || {
        (open_contacts(&a) == 1 && open_contacts(&b) == 1).then_some(())
    })
    .await;
    // A rename, too, stays off the radio.
    a.set_name("Hilltop relay 2").unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(known_name(&b, a.node_id()), None);
    assert_eq!(status(&b)["contacts"][0]["name"], Value::Null);
    assert_eq!(status(&b)["links"][0]["carries_names"], false);
    a.shutdown();
    b.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_radio_log_lists_stations_and_a_timeline() {
    let m = unique("radio");
    let radio = |n: &str| DriverConfig {
        name: n.into(),
        kind: "sim".into(),
        enabled: true.into(),
        config: toml::from_str(&format!(
            "medium = '{m}'\ncarrier = 'licence-free'\nsnr_db = 6.5\nrssi_dbm = -97"
        ))
        .unwrap(),
    };
    let lan = unique("lan");
    let a = node(&[&lan], "").await;
    let b = node(&[], "").await;
    a.add_driver(radio("lora")).unwrap();
    b.add_driver(radio("lora")).unwrap();
    until("contacts", || {
        (open_contacts(&a) >= 1 && open_contacts(&b) == 1).then_some(())
    })
    .await;
    a.submit(&Principal::user("alice"), to_node(&b, "over the air"), None)
        .unwrap();
    until("confirmed", || {
        let log = a.radio_log(100);
        let s = log["stations"].as_array()?.first()?.clone();
        (s["status"] == "confirmed").then_some(())
    })
    .await;
    let log = a.radio_log(100);
    let stations = log["stations"].as_array().unwrap();
    assert_eq!(stations.len(), 1, "{log:#}");
    assert_eq!(stations[0]["peer"], b.node_id());
    assert_eq!(stations[0]["carriers"][0], "licence-free");
    assert!(stations[0]["bundles_sent"].as_u64().unwrap() >= 1);
    assert_eq!(stations[0]["snr_db"], 6.5);
    assert_eq!(stations[0]["rssi_dbm"], -97);
    let timeline = log["timeline"].as_array().unwrap();
    let has = |dir: &str, kind: &str| {
        timeline
            .iter()
            .any(|e| e["dir"] == dir && e["kind"] == kind)
    };
    assert!(has("sent", "bundle") && has("received", "ack"), "{log:#}");
    // The LAN link is not radio: nothing of it is logged.
    assert!(timeline.iter().all(|e| e["carrier"] == "licence-free"));
    assert_eq!(log["radio_links"].as_array().unwrap().len(), 1);
    // The receiver logs the exchange from its side.
    let theirs = b.radio_log(100);
    assert_eq!(theirs["stations"][0]["peer"], a.node_id());
    assert!(theirs["stations"][0]["bundles_received"].as_u64().unwrap() >= 1);
    a.shutdown();
    b.shutdown();
}

/// Issue 68: the on-air size budget. A 100-byte chat with a sender name goes over a
/// 1200 bit/s radio with a 240-byte MTU as one frame; version 2 needed three (about 700
/// bytes). If this fails, the wire format has grown: weigh the change against airtime.
#[tokio::test(flavor = "multi_thread")]
async fn a_short_chat_fits_one_radio_frame() {
    const MTU: u64 = 240;
    let m = unique("packet");
    let radio = |n: &str| DriverConfig {
        name: n.into(),
        kind: "sim".into(),
        enabled: true.into(),
        config: toml::from_str(&format!(
            "medium = '{m}'\ncarrier = 'licence-free'\nmtu = {MTU}\nbitrate_bps = 1200"
        ))
        .unwrap(),
    };
    let a = node(&[], "").await;
    let b = node(&[], "").await;
    a.add_driver(radio("vhf")).unwrap();
    b.add_driver(radio("vhf")).unwrap();
    until("contacts", || {
        (open_contacts(&a) == 1 && open_contacts(&b) == 1).then_some(())
    })
    .await;
    let body = "x".repeat(100);
    a.submit(
        &Principal::user("alice"),
        to_node(&b, &body),
        Some("Ana Martinez".into()),
    )
    .unwrap();
    let got = until("delivery", || inbox(&b).into_iter().next()).await;
    assert_eq!(got.message.body, body);
    assert_eq!(got.sender_name.as_deref(), Some("Ana Martinez"));
    let log = a.radio_log(100);
    let sent = |kind: &str| -> Vec<u64> {
        log["timeline"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["dir"] == "sent" && e["kind"] == kind)
            .map(|e| e["bytes"].as_u64().unwrap())
            .collect()
    };
    let bundles = sent("bundle");
    assert_eq!(bundles.len(), 1, "{log:#}");
    assert!(
        bundles[0] <= MTU,
        "a 100-byte chat took {} bytes",
        bundles[0]
    );
    let theirs = b.radio_log(100);
    let acks: Vec<u64> = theirs["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["dir"] == "sent" && e["kind"] == "ack")
        .map(|e| e["bytes"].as_u64().unwrap())
        .collect();
    // Header, bundle id and status, then the seal: a counter and an 8-byte tag.
    assert!(
        !acks.is_empty() && acks.iter().all(|n| *n <= 32 + 1 + 8),
        "{acks:?}"
    );
    a.shutdown();
    b.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn big_messages_wait_off_a_slow_radio_for_a_faster_link() {
    let m = unique("slow");
    // 100 bit/s with the default 60 s cap: at most 750 bytes on this radio.
    let radio = DriverConfig {
        name: "hf".into(),
        kind: "sim".into(),
        enabled: true.into(),
        config: toml::from_str(&format!(
            "medium = '{m}'\ncarrier = 'licence-free'\nbitrate_bps = 100"
        ))
        .unwrap(),
    };
    let a = node(&[], "").await;
    let b = node(&[], "").await;
    a.add_driver(radio.clone()).unwrap();
    b.add_driver(radio).unwrap();
    until("contacts", || {
        (open_contacts(&a) == 1 && open_contacts(&b) == 1).then_some(())
    })
    .await;
    let big = to_node(&b, &"y".repeat(1_000));
    a.submit(&Principal::user("alice"), to_node(&b, "short"), None)
        .unwrap();
    a.submit(&Principal::user("alice"), big, None).unwrap();
    until("short delivered", || {
        inbox(&b)
            .iter()
            .any(|r| r.message.body == "short")
            .then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        !inbox(&b).iter().any(|r| r.message.body.len() == 1_000),
        "the big one waits"
    );
    // A LAN between them carries it.
    let lan = unique("lan");
    a.add_driver(sim("lan", &lan)).unwrap();
    b.add_driver(sim("lan", &lan)).unwrap();
    until("big delivered", || {
        inbox(&b)
            .iter()
            .any(|r| r.message.body.len() == 1_000)
            .then_some(())
    })
    .await;
    a.shutdown();
    b.shutdown();
}

/// A signed backbone beacon from a made-up gateway, dated now.
fn beacon(seed: u8) -> Vec<u8> {
    use ed25519_dalek::Signer as _;
    let k = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let now = u32::try_from(am_host::util::now_ms() / 60_000).unwrap();
    am_catalog::beacon::BeaconBody {
        key: k.verifying_key().to_bytes(),
        issued: now,
        summary: am_catalog::diversity::Summary::of([[seed; 32]]),
        endpoints: vec![b"[2001:db8::7]:7400".to_vec()],
    }
    .sign(|m| k.sign(m).to_bytes())
    .unwrap()
    .encode()
}

fn serve(n: &Node, own: Vec<u8>) {
    let d = n.gateway();
    let mut g = d.lock().unwrap();
    g.driver = true;
    g.serving = true;
    g.beacon = own;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_carries_a_gateway_beacon_to_another_gateway() {
    // Two gateways that never hear each other, and a node that hears both.
    let (m1, m2) = (unique("beacon-a"), unique("beacon-b"));
    let gw1 = node(&[&m1], "gateway = true").await;
    let own = beacon(1);
    serve(&gw1, own.clone());
    let gw2 = node(&[&m2], "gateway = true").await;
    let two = beacon(2);
    serve(&gw2, two.clone());
    let carrier = node(&[&m1, &m2], "").await;
    until("beacon at the far gateway", || {
        let d = gw2.gateway();
        let g = d.lock().unwrap();
        g.beacons_in.contains(&own).then_some(())
    })
    .await;
    // The carrier keeps both gateways' beacons; gw1 also heard gw2's through it. The
    // carrier can hand gw1's beacon to gw2 before it has heard gw2's own, so wait.
    until("both beacons at the carrier", || {
        (status(&carrier)["beacons_carried"] == 2).then_some(())
    })
    .await;
    until("beacon at the first gateway", || {
        let d = gw1.gateway();
        let g = d.lock().unwrap();
        g.beacons_in.contains(&two).then_some(())
    })
    .await;
    gw1.shutdown();
    gw2.shutdown();
    carrier.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn beacons_cross_the_mesh_hop_by_hop() {
    // gw1 - n1 - n2 - gw2, each pair on its own medium.
    let (m1, m2, m3) = (unique("hop-a"), unique("hop-b"), unique("hop-c"));
    let gw1 = node(&[&m1], "gateway = true").await;
    let own = beacon(3);
    serve(&gw1, own.clone());
    let gw2 = node(&[&m3], "gateway = true").await;
    serve(&gw2, beacon(4));
    let n1 = node(&[&m1, &m2], "").await;
    let n2 = node(&[&m2, &m3], "").await;
    until("beacon two hops away", || {
        let d = gw2.gateway();
        let g = d.lock().unwrap();
        g.beacons_in.contains(&own).then_some(())
    })
    .await;
    for n in [gw1, gw2, n1, n2] {
        n.shutdown();
    }
}

/// A signed gateway record from a made-up gateway near Valencia, dated now.
fn gateway_record(seed: u8, seq: u64) -> Vec<u8> {
    use ed25519_dalek::Signer as _;
    let k = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let now = u32::try_from(am_host::util::now_ms() / 60_000).unwrap();
    let home = am_geo::Cell::from_lat_lng(39.47, -0.38, am_geo::Cell::AREA_RES).unwrap();
    am_catalog::RecordBody {
        key: k.verifying_key().to_bytes(),
        seq,
        issued: now,
        expires: now + 30,
        home,
        regions: vec![home.parent(am_geo::Cell::REGION_RES).unwrap()],
        egress: am_catalog::Egress::LICENCE_FREE,
        reach: am_catalog::Reach::default(),
        endpoints: vec![b"[2001:db8::7]:7400".to_vec()],
        credential: Vec::new(),
    }
    .sign(|m| k.sign(m).to_bytes())
    .unwrap()
    .encode()
}

fn map_ids(n: &Node) -> Vec<String> {
    status(n)["backbone"]["map"]["gateways"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|g| g["node_id"].as_str().unwrap().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_gateway_map_crosses_local_links_only() {
    // gw - lan - n1 on a local link; n1 - radio - n2 on a long-range radio channel.
    let lan = unique("map-lan");
    let air = unique("map-air");
    let gw = node(&[&lan], "gateway = true").await;
    {
        let d = gw.gateway();
        let mut g = d.lock().unwrap();
        g.driver = true;
        g.records = vec![
            am_host::gateway::SharedRecord {
                bytes: gateway_record(7, 1),
                org: Some([1, 2, 3, 4]),
            },
            // Forged: a bad signature never reaches the map.
            am_host::gateway::SharedRecord {
                bytes: {
                    let mut b = gateway_record(8, 1);
                    let n = b.len();
                    b[n - 1] ^= 1;
                    b
                },
                org: None,
            },
        ];
    }
    let n1 = node(&[&lan], "").await;
    let radio = DriverConfig {
        name: "lora".into(),
        kind: "sim".into(),
        enabled: true.into(),
        config: toml::from_str(&format!("medium = '{air}'\ncarrier = 'licence-free'")).unwrap(),
    };
    n1.add_driver(radio.clone()).unwrap();
    let n2 = node(&[], "").await;
    n2.add_driver(radio).unwrap();
    let id = {
        let k = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        am_host::util::hex(&k.verifying_key().to_bytes()[..16])
    };
    // The gateway's own map is its catalog, credentials included.
    let m = until("map at the gateway", || {
        let s = status(&gw);
        (s["backbone"]["map"]["gateways"].as_array()?.len() == 1).then_some(s)
    })
    .await;
    let g = &m["backbone"]["map"];
    assert_eq!(g["source"], "catalog");
    assert_eq!(g["gateways"][0]["node_id"], id.as_str());
    assert_eq!(g["gateways"][0]["org"], "01020304");
    let region = g["gateways"][0]["regions"][0].as_str().unwrap();
    assert_eq!(g["outlines"][region].as_array().unwrap().len(), 6);
    // The node on the LAN learns it, without the credential check.
    until("map over the LAN", || {
        (map_ids(&n1) == [id.clone()]).then_some(())
    })
    .await;
    let s = status(&n1);
    assert_eq!(s["backbone"]["map"]["source"], "neighbours");
    assert_eq!(s["backbone"]["map"]["gateways"][0]["org"], Value::Null);
    // The radio neighbour never does.
    until("radio contact", || (open_contacts(&n2) == 1).then_some(())).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(map_ids(&n2).is_empty());
    for n in [gw, n1, n2] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_serving_gateway_says_its_own_area_by_radio() {
    let m = unique("area");
    let radio = DriverConfig {
        name: "lora".into(),
        kind: "sim".into(),
        enabled: true.into(),
        config: toml::from_str(&format!("medium = '{m}'\ncarrier = 'licence-free'")).unwrap(),
    };
    let gw = node(&[], "gateway = true\nposition = [39.4712, -0.3809]").await;
    let n = node(&[], "").await;
    gw.add_driver(radio.clone()).unwrap();
    n.add_driver(radio).unwrap();
    // Not serving: listed, but its area stays home.
    until("gateway heard", || {
        (status(&n)["gateways"][0]["peer"] == gw.node_id()).then_some(())
    })
    .await;
    assert!(map_ids(&n).is_empty());
    serve(&gw, Vec::new());
    let g = until("area heard", || {
        status(&n)["backbone"]["map"]["gateways"]
            .as_array()?
            .first()
            .cloned()
    })
    .await;
    let area = am_geo::Cell::from_lat_lng(39.4712, -0.3809, am_geo::Cell::AREA_RES).unwrap();
    assert_eq!(g["node_id"], gw.node_id());
    assert_eq!(g["home"], format!("{area}"));
    assert_eq!(g["from_hello"], true);
    // It stops serving: the area goes, the gateway stays listed.
    gw.gateway().lock().unwrap().serving = false;
    until("area gone", || map_ids(&n).is_empty().then_some(())).await;
    assert_eq!(status(&n)["gateways"][0]["serving"], false);
    gw.shutdown();
    n.shutdown();
}

/// A node with nothing set about gateways.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_radio_internet_and_a_place_becomes_a_gateway_by_itself() {
    let m = unique("auto-gw");
    let radio = DriverConfig {
        name: "lora".into(),
        kind: "sim".into(),
        enabled: true.into(),
        config: toml::from_str(&format!("medium = '{m}'\ncarrier = 'licence-free'")).unwrap(),
    };
    let n = node(&[], "").await;
    n.add_driver(radio.clone()).unwrap();
    let a = node(&[], "").await;
    let off = node(&[], "gateway = false\nposition = [39.47, -0.38]").await;
    off.add_driver(radio.clone()).unwrap();
    // The driver's part: connected to another node.
    let online = |n: &Node, on: bool| {
        let d = n.gateway();
        let mut g = d.lock().unwrap();
        (g.driver, g.uplink, g.serving) = (true, on, on);
    };
    online(&a, true);
    online(&off, true);
    let settled = || tokio::time::sleep(Duration::from_millis(1500));
    settled().await;
    assert!(!a.is_gateway(), "no radio and no place");
    a.add_driver(radio).unwrap();
    settled().await;
    assert!(!a.is_gateway(), "no place");
    assert!(a.set_position(Some([95.0, 0.0])).is_err());
    a.set_position(Some([39.47, -0.38])).unwrap();
    assert!(a
        .config()
        .components
        .forwarder
        .config
        .contains_key("position"));
    until("neighbour hears a gateway", || {
        let g = status(&n)["gateways"][0].clone();
        (g["peer"] == a.node_id() && g["serving"] == true).then_some(())
    })
    .await;
    assert!(a.is_gateway() && !off.is_gateway());
    // It hears messages for any gateway.
    n.submit(
        &Principal::user("alice"),
        msg(
            Destination::Role {
                role: "gateway".into(),
                area: None,
            },
            "to any gateway",
        ),
        None,
    )
    .unwrap();
    until("message for any gateway", || {
        inbox(&a)
            .iter()
            .any(|r| r.message.body == "to any gateway")
            .then_some(())
    })
    .await;
    // The internet goes: still a gateway, out of service.
    online(&a, false);
    until("out of service", || {
        (status(&n)["gateways"][0]["serving"] == false).then_some(())
    })
    .await;
    assert!(a.is_gateway());
    // Its place is taken away: no gateway any more.
    a.set_position(None).unwrap();
    until("no gateway", || (!a.is_gateway()).then_some(())).await;
    assert!(!a
        .config()
        .components
        .forwarder
        .config
        .contains_key("position"));
    for x in [n, a, off] {
        x.shutdown();
    }
}

/// A gateway that starts serving between its opening hello and the neighbour's answer
/// tells the neighbour when the answer is in, not at the next refresh.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_that_starts_serving_during_the_greeting_says_so() {
    use am_router::wire::SEALED;
    // Two media joined by this test, which holds back what the neighbour sends.
    let (m1, m2) = (unique("greet-gw"), unique("greet-n"));
    let (air1, mut from_gw) = am_host::sim::tap(&m1);
    let (air2, mut from_n) = am_host::sim::tap(&m2);
    let n = node(&[&m2], "").await;
    let gw = node(&[&m1], "gateway = true").await;
    let to_n = tokio::spawn(async move {
        while let Ok((id, f)) = from_gw.recv().await {
            if id != 0 {
                let _ = air2.send((0, f));
            }
        }
    });
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let to_gw = tokio::spawn(async move {
        // Its ident makes the gateway greet it; its hello, which is sealed, waits.
        let mut released = Some(released);
        while let Ok((id, f)) = from_n.recv().await {
            if id == 0 {
                continue;
            }
            if f.get(3).is_some_and(|k| k & SEALED != 0) {
                if let Some(r) = released.take() {
                    let _ = r.await;
                }
            }
            let _ = air1.send((0, f));
        }
    });
    until("gateway heard", || {
        (status(&n)["gateways"][0]["peer"] == gw.node_id()).then_some(())
    })
    .await;
    assert_eq!(open_contacts(&gw), 0);
    serve(&gw, Vec::new());
    until("serving", || {
        (status(&gw)["backbone"]["serving"] == true).then_some(())
    })
    .await;
    release.send(()).unwrap();
    until("neighbour told", || {
        (status(&n)["gateways"][0]["serving"] == true).then_some(())
    })
    .await;
    to_n.abort();
    to_gw.abort();
    gw.shutdown();
    n.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_status_page_gets_the_gateway_ticket() {
    let gw = node(&[], "gateway = true").await;
    assert_eq!(status(&gw)["backbone"]["ticket"], Value::Null);
    gw.gateway().lock().unwrap().ticket = "aegisgw1:test".into();
    assert_eq!(status(&gw)["backbone"]["ticket"], "aegisgw1:test");
    gw.shutdown();
}

fn node_id(n: &Node) -> [u8; 16] {
    let h = n.node_id();
    let mut id = [0u8; 16];
    for (i, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
    }
    id
}

/// Issue 67: hellos and acks are sealed by their sender. A frame replayed on the air
/// is taken once, and an ack that does not carry the receiver's seal (sent bare,
/// sealed with another station's key, or signed by another station) does not end a
/// flight: the sender keeps its copy.
#[tokio::test(flavor = "multi_thread")]
async fn replayed_and_forged_contact_frames_are_ignored() {
    use am_router::wire::{AckStatus, Body, Enc, Frame, Seal, Sealing, SEALED};
    let m = unique("forge");
    let (air, mut rx) = am_host::sim::tap(&m);
    let a = node(&[&m], "").await;
    let b = node(&[&m], "").await;
    let (ida, idb) = (node_id(&a), node_id(&b));
    until("contacts", || {
        (open_contacts(&a) == 1 && open_contacts(&b) == 1).then_some(())
    })
    .await;
    // Record b's sealed frames to a, and play one back.
    let mut from_b = Vec::new();
    while let Ok((_, f)) = rx.try_recv() {
        if f.get(3).is_some_and(|k| k & SEALED != 0)
            && Frame::decode(&f).is_some_and(|g| g.to[..4] == ida[..4] && g.from[..4] == idb[..4])
        {
            from_b.push(f);
        }
    }
    let replay = from_b.pop().expect("b sent a sealed frame to a");
    let replays = || status(&a)["counters"]["replays_dropped"].as_u64().unwrap();
    let before = replays();
    air.send((0, replay)).unwrap();
    until("replay dropped", || (replays() > before).then_some(())).await;

    // b goes away; a's message to it waits for an ack that does not come.
    b.shutdown();
    tokio::time::sleep(Duration::from_millis(200)).await;
    while rx.try_recv().is_ok() {}
    let rec = a
        .submit(&Principal::user("alice"), to_node(&b, "for b"), None)
        .unwrap();
    let seq = until("bundle on air", || loop {
        match rx.try_recv() {
            // Its key is left out, so without a's key it reads as needing one.
            Ok((_, f)) => match Frame::decode(&f).map(|g| g.body) {
                Some(Body::Bundle(w)) => return Some(w.seq),
                Some(Body::NeedKey { seq }) => return Some(seq),
                _ => {}
            },
            Err(_) => return None,
        }
    })
    .await;
    let ack = Frame {
        from: idb,
        to: ida,
        body: Body::Ack {
            src: ida,
            seq,
            status: AckStatus::Accepted,
            have: None,
            receipts: Vec::new(),
        },
    };
    let mallory = am_crypto::NodeKey::from_seed(&[99; 32]);
    let with_a = mallory
        .pair_key(&am_crypto::NodeKey::from_seed(&[98; 32]).public())
        .unwrap();
    let dropped = || status(&a)["counters"]["unsealed_dropped"].as_u64().unwrap();
    let before = dropped();
    for (i, seal) in [None, Some(Seal::Mac(&with_a)), Some(Seal::Sign(&mallory))]
        .into_iter()
        .enumerate()
    {
        let sealing = seal.map(|seal| Sealing {
            seal,
            session: 1,
            counter: 1_000 + i as u64,
        });
        air.send((0, ack.encode_sealed(Enc::default(), sealing.as_ref())))
            .unwrap();
    }
    until("forged acks dropped", || {
        (dropped() >= before + 3).then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_ne!(a.message(&rec.id).unwrap().state, Lifecycle::Delivered);
    assert_eq!(held(&a), 1, "a keeps its copy");
    a.shutdown();
}

/// Mail to a person at another node goes there, under a tag instead of the address, and
/// waits until they sign in.
#[tokio::test(flavor = "multi_thread")]
async fn mail_to_a_person_waits_at_their_node() {
    use am_host::am_identity::archive::{self, Contents, KdfParams};
    let m = unique("person");
    let a = node(&[&m], "").await;
    let b = node(&[&m], "").await;
    until("contacts", || {
        (open_contacts(&a) == 1 && open_contacts(&b) == 1).then_some(())
    })
    .await;
    // What a gateway would answer when asked for Jane.
    let (c, _) = Contents::create("jane", 0).unwrap();
    let address = c.identity.handle().address();
    a.directory().heard(
        &[am_host::dirmsg::Found {
            identity: c.identity.identity_id().0,
            address: address.clone(),
            full_name: String::new(),
            seq: am_host::util::now_ms() / 1000,
        }],
        b.node_id(),
    );
    let to = Destination::Person {
        address: address.clone(),
        node: String::new(),
        tag: String::new(),
    };
    let rec = a
        .submit(&Principal::user("alice"), msg(to, "come home"), None)
        .unwrap();
    until("delivered state", || {
        (a.message(&rec.id)?.state == Lifecycle::Delivered).then_some(())
    })
    .await;
    let got = b.message(&rec.id).unwrap();
    let Destination::Person {
        address: none,
        node,
        tag,
    } = &got.message.destination
    else {
        panic!("{got:?}");
    };
    assert_eq!((none.as_str(), node.as_str()), ("", b.node_id()));
    assert_eq!(tag.len(), 16);
    let read_by = |p: &Principal| {
        b.messages(&Query {
            inbox_of: Some(b.node_id().into()),
            reader: Some(p.clone()),
            ..Query::default()
        })
    };
    assert!(read_by(&Principal::user("bob")).is_empty());
    let archive = archive::seal(&c, b"pw", false, KdfParams::LOW_MEMORY).unwrap();
    let n = b.clone();
    let jane = tokio::task::spawn_blocking(move || {
        n.sign_in(&am_host::SignIn {
            archive: &archive,
            password: b"pw",
            card: None,
            list_in_directory: true,
            keep: false,
        })
        .unwrap()
        .principal
    })
    .await
    .unwrap();
    let mail = read_by(&jane);
    assert_eq!(mail.len(), 1);
    assert_eq!(mail[0].message.body, "come home");
    assert!(
        matches!(&mail[0].message.destination, Destination::Person { address: x, .. } if *x == address)
    );
    // Her answer says who wrote it, as long as she is listed.
    let person = jane.person.clone().unwrap();
    for listed in [true, false] {
        b.set_listed(&person, listed);
        let to = Destination::Node {
            id: a.node_id().into(),
        };
        let rec = b.submit(&jane, msg(to, "on my way"), None).unwrap();
        let got = until("her answer", || a.message(&rec.id)).await;
        assert_eq!(got.from_person, listed.then(|| address.clone()));
        assert_eq!(rec.from_person, got.from_person);
    }
    for n in [a, b] {
        n.shutdown();
    }
}

/// Mail waiting for a person at the node they left follows them to the node where they
/// sign in next, and so does mail that is still sent to the old one.
#[tokio::test(flavor = "multi_thread")]
async fn mail_follows_a_person_to_their_new_node() {
    use am_host::am_identity::archive::{self, Contents, KdfParams};
    let (m1, m2) = (unique("moved1"), unique("moved2"));
    let a = node(&[&m1], "").await;
    let old = node(&[&m1, &m2], "").await;
    let new = node(&[&m2], "").await;
    until("contacts", || {
        (open_contacts(&a) == 1 && open_contacts(&old) == 2 && open_contacts(&new) == 1)
            .then_some(())
    })
    .await;
    let (c, _) = Contents::create("jane", 0).unwrap();
    let identity = c.identity.identity_id();
    let address = c.identity.handle().address();
    // Jane was at `old` an hour ago, and `a` was told so.
    let hour_ago = am_host::util::now_ms() / 1000 - 3600;
    let mut entry = am_host::directory::DirectoryEntry::new(
        &address,
        &am_host::am_identity::fingerprint(&identity),
        &am_host::util::hex(&identity.0),
        true,
    );
    entry.identity_doc = am_host::util::hex(&c.identity.encode());
    entry.changed_s = hour_ago;
    assert!(old.directory().record_registration(entry, ""));
    a.directory().heard(
        &[am_host::dirmsg::Found {
            identity: identity.0,
            address: address.clone(),
            full_name: String::new(),
            seq: hour_ago,
        }],
        old.node_id(),
    );
    let send = |text: &str| {
        let to = Destination::Person {
            address: address.clone(),
            node: String::new(),
            tag: String::new(),
        };
        a.submit(&Principal::user("alice"), msg(to, text), None)
            .unwrap()
    };
    let first = send("before she moved");
    until("mail at the old node", || old.message(&first.id)).await;
    assert!(new.message(&first.id).is_none());

    let archive = archive::seal(&c, b"pw", false, KdfParams::LOW_MEMORY).unwrap();
    let n = new.clone();
    let jane = tokio::task::spawn_blocking(move || {
        n.sign_in(&am_host::SignIn {
            archive: &archive,
            password: b"pw",
            card: None,
            list_in_directory: true,
            keep: false,
        })
        .unwrap()
        .principal
    })
    .await
    .unwrap();
    let read_by = |p: &Principal, id| {
        new.messages(&Query {
            inbox_of: Some(new.node_id().into()),
            reader: Some(p.clone()),
            ..Query::default()
        })
        .into_iter()
        .find(|r| r.id == id)
    };
    let got = until("the mail she left behind", || read_by(&jane, first.id)).await;
    assert_eq!(got.message.body, "before she moved");
    assert_eq!(got.source_node, a.node_id());
    assert!(read_by(&Principal::user("bob"), first.id).is_none());
    assert!(matches!(
        old.message(&first.id).unwrap().state,
        Lifecycle::Forwarded { .. }
    ));
    let second = send("after she moved");
    let got = until("mail sent to the old node", || read_by(&jane, second.id)).await;
    assert_eq!(got.message.body, "after she moved");
    assert_eq!(status(&old)["counters"]["sent_on"], 2);
    for n in [a, old, new] {
        n.shutdown();
    }
}

/// A gateway knows the node where a person registered, and sends their mail on to it.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_sends_mail_on_to_the_persons_node() {
    use am_host::am_identity::archive::{self, Contents, KdfParams};
    let (m1, m2) = (unique("gwmail1"), unique("gwmail2"));
    let a = node(&[&m1], "").await;
    let gw = node(&[&m1, &m2], "gateway = true").await;
    let b = node(&[&m2], "").await;
    until("contacts", || {
        (open_contacts(&a) == 1 && open_contacts(&gw) == 2 && open_contacts(&b) == 1).then_some(())
    })
    .await;
    let (c, _) = Contents::create("jane", 0).unwrap();
    let archive = archive::seal(&c, b"pw", false, KdfParams::LOW_MEMORY).unwrap();
    let n = b.clone();
    let jane = tokio::task::spawn_blocking(move || {
        n.sign_in(&am_host::SignIn {
            archive: &archive,
            password: b"pw",
            card: None,
            list_in_directory: true,
            keep: false,
        })
        .unwrap()
        .principal
    })
    .await
    .unwrap();
    let identity = am_host::util::hex(&c.identity.identity_id().0);
    until("registration", || {
        (gw.directory().whereabouts(&identity)? == b.node_id()).then_some(())
    })
    .await;
    // The sender finds her by asking the gateway.
    let address = c.identity.handle().address();
    until("an answer from the gateway", || {
        a.lookup(&address).0.into_iter().next()
    })
    .await;
    let to = Destination::Person {
        address,
        node: String::new(),
        tag: String::new(),
    };
    let rec = a
        .submit(
            &Principal::user("alice"),
            msg(to, "through the gateway"),
            None,
        )
        .unwrap();
    assert_eq!(rec.message.destination.node(), Some(gw.node_id()));
    let got = until("mail at her node", || {
        b.messages(&Query {
            inbox_of: Some(b.node_id().into()),
            reader: Some(jane.clone()),
            ..Query::default()
        })
        .into_iter()
        .next()
    })
    .await;
    assert_eq!(got.message.body, "through the gateway");
    assert_eq!(got.source_node, a.node_id());
    for n in [a, gw, b] {
        n.shutdown();
    }
}

/// Word of a person signing in at a gateway reaches the node they left, over radio.
#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_tells_the_nodes_around_it_who_came() {
    use am_host::am_identity::archive::{self, Contents, KdfParams};
    let m = unique("gwtells");
    let old = node(&[&m], "").await;
    let gw = node(&[&m], "gateway = true").await;
    until("contacts", || {
        (open_contacts(&old) == 1 && open_contacts(&gw) == 1).then_some(())
    })
    .await;
    let (c, _) = Contents::create("jane", 0).unwrap();
    let identity = am_host::util::hex(&c.identity.identity_id().0);
    let mut entry = am_host::directory::DirectoryEntry::new(
        &c.identity.handle().address(),
        &am_host::am_identity::fingerprint(&c.identity.identity_id()),
        &identity,
        true,
    );
    entry.identity_doc = am_host::util::hex(&c.identity.encode());
    entry.changed_s = am_host::util::now_ms() / 1000 - 3600;
    assert!(old.directory().record_registration(entry, ""));
    let archive = archive::seal(&c, b"pw", false, KdfParams::LOW_MEMORY).unwrap();
    let n = gw.clone();
    tokio::task::spawn_blocking(move || {
        n.sign_in(&am_host::SignIn {
            archive: &archive,
            password: b"pw",
            card: None,
            list_in_directory: true,
            keep: false,
        })
        .unwrap()
    })
    .await
    .unwrap();
    until("word of her", || {
        (old.directory().whereabouts(&identity)? == gw.node_id()).then_some(())
    })
    .await;
    assert_eq!(gw.directory().whereabouts(&identity), None);
    for n in [old, gw] {
        n.shutdown();
    }
}
