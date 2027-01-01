//! People are found from any node, without a gateway anywhere.
//!
//! Two hubs that others can reach hold mail, and so keep the list of people. Ana's node is
//! connected to one and Ben's to the other. Carl's node has no internet: its radio reaches
//! Ben's node only. No node has a place, so none is a gateway. Each finds people at the
//! others, and mail gets there. When the hub that takes Ana's mail goes away, her node
//! registers her with the other.
#![cfg(feature = "backbone")]

use std::time::Duration;

use am_host::auth::Principal;
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::directory::DirectoryEntry;
use am_host::identity::NodeKey;
use am_host::listing::Route;
use am_host::message::{Destination, MessageClass, Protection};
use am_host::{NewPerson, Node, Registry, Submission};

const HUB_A: (u8, u16) = (101, 47_501);
const HUB_B: (u8, u16) = (102, 47_503);

struct Net<'a> {
    at: (u8, u16),
    hold: bool,
    peers: &'a [(u8, u16)],
}

async fn node(net: Option<Net<'_>>, medium: Option<&str>) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-bbp-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    std::fs::create_dir_all(&cfg.node.state_dir).unwrap();
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::from_str("persist = false\nhello_refresh_s = 5").unwrap(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    if let Some(medium) = medium {
        cfg.drivers.push(DriverConfig {
            name: "air".into(),
            kind: "sim".into(),
            enabled: true.into(),
            config: toml::from_str(&format!("medium = '{medium}'\ncarrier = 'licence-free'"))
                .unwrap(),
        });
    }
    if let Some(Net {
        at: (seed, port),
        hold,
        peers,
    }) = net
    {
        std::fs::write(
            cfg.node.state_dir.join("node-key"),
            am_host::util::hex(&[seed; 32]),
        )
        .unwrap();
        let mut text = format!(
            "port = {port}\nport_mapping = false\nloopback_only = true\nticket_port = 0\n\
             hold_mail = {hold}\n"
        );
        for (seed, port) in peers {
            text.push_str(&format!(
                "[[peers]]\nkey = '{}'\nendpoints = ['[::1]:{port}', '127.0.0.1:{port}']\n",
                am_host::util::hex(&NodeKey::from_seed(&[*seed; 32]).public())
            ));
        }
        cfg.drivers.push(DriverConfig {
            name: "backbone".into(),
            kind: "backbone".into(),
            enabled: true.into(),
            config: toml::from_str(&text).unwrap(),
        });
    }
    let mut reg = Registry::with_builtins();
    am_host_iface::register(&mut reg);
    am_router::register(&mut reg);
    Node::start(cfg, reg, None).await.unwrap()
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let t0 = tokio::time::Instant::now();
    while !f() {
        assert!(
            t0.elapsed() < Duration::from_secs(90),
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    eprintln!("{what}: {:.1} s", t0.elapsed().as_secs_f32());
}

/// A person made at this node's desk; returns their address.
async fn person(at: &Node, name: &'static str) -> String {
    let n = at.clone();
    tokio::task::spawn_blocking(move || {
        n.create_person(&NewPerson {
            full_name: "",
            name,
            password: "correct horse",
            card_factor: false,
            list_in_directory: true,
            keep: false,
        })
    })
    .await
    .unwrap()
    .unwrap()
    .address
}

/// Look `name` up at `at` until it is found.
async fn find(at: &Node, name: &str) {
    until(&format!("{name} is found"), || {
        !at.lookup(name).0.is_empty()
    })
    .await;
}

/// Mail from `from` to `address`, until it is at `to`.
async fn mail(from: &Node, address: &str, to: &Node, text: &str) {
    let rec = from
        .submit(
            &Principal::user("someone"),
            Submission {
                class: MessageClass::Chat,
                priority: None,
                destination: Destination::Person {
                    address: address.into(),
                    node: String::new(),
                    tag: String::new(),
                },
                lifetime_s: None,
                protection: Protection::Signed,
                content_type: "text/plain".into(),
                body: text.into(),
                region: None,
            },
            None,
        )
        .unwrap();
    until(&format!("{text} arrives"), || to.message(&rec.id).is_some()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn people_are_found_from_any_node_without_a_gateway() {
    let air = format!(
        "bbp-{}",
        am_host::util::hex(&am_host::util::random_bytes::<4>())
    );
    let hub = |at, peers| {
        node(
            Some(Net {
                at,
                hold: true,
                peers,
            }),
            None,
        )
    };
    let leaf = |at, peers| Net {
        at,
        hold: false,
        peers,
    };
    let hub_a = hub(HUB_A, &[HUB_B]).await;
    let hub_b = hub(HUB_B, &[HUB_A]).await;
    let at_ana = node(Some(leaf((103, 47_505), &[HUB_A])), None).await;
    let at_ben = node(Some(leaf((104, 47_507), &[HUB_B])), Some(&air)).await;
    let at_carl = node(None, Some(&air)).await;
    let ana = person(&at_ana, "ana").await;
    let carl = person(&at_carl, "carl").await;

    find(&at_ben, "ana").await;
    find(&at_ana, "carl").await;
    find(&at_carl, "ana").await;
    for n in [&hub_a, &hub_b, &at_ana, &at_ben, &at_carl] {
        assert!(!n.is_gateway());
    }
    // Only the nodes that keep the list have all of it.
    for hub in [&hub_a, &hub_b] {
        until("a hub has the whole list", || {
            hub.directory().shared_len() == 2
        })
        .await;
    }
    assert_eq!(at_ana.directory().shared_len(), 0);

    mail(&at_ben, &ana, &at_ana, "from Ben to Ana").await;
    mail(&at_ana, &carl, &at_carl, "from Ana to Carl").await;
    mail(&at_carl, &ana, &at_ana, "from Carl to Ana").await;
    for n in [hub_a, hub_b, at_ana, at_ben, at_carl] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn another_node_takes_over_when_the_one_that_took_the_mail_is_gone() {
    let (a, b) = ((111, 47_511), (112, 47_513));
    let hub = |at, peers| {
        node(
            Some(Net {
                at,
                hold: true,
                peers,
            }),
            None,
        )
    };
    let hub_a = hub(a, &[]).await;
    let at_dora = node(
        Some(Net {
            at: (113, 47_515),
            hold: false,
            peers: &[a, b],
        }),
        None,
    )
    .await;
    let dora = person(&at_dora, "dora").await;
    until("the first hub knows Dora", || {
        hub_a.directory().shared_len() == 1
    })
    .await;
    hub_a.shutdown();
    drop(hub_a);
    let hub_b = hub(b, &[]).await;
    let at_ed = node(
        Some(Net {
            at: (114, 47_517),
            hold: false,
            peers: &[b],
        }),
        None,
    )
    .await;
    find(&at_ed, "dora").await;
    mail(&at_ed, &dora, &at_dora, "from Ed to Dora").await;
    for n in [hub_b, at_dora, at_ed] {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn people_are_found_with_no_internet_at_all() {
    let air = format!(
        "bbp-{}",
        am_host::util::hex(&am_host::util::random_bytes::<4>())
    );
    let at_flo = node(None, Some(&air)).await;
    let at_gil = node(None, Some(&air)).await;
    let flo = person(&at_flo, "flo").await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    find(&at_gil, "flo").await;
    mail(&at_gil, &flo, &at_flo, "from Gil to Flo").await;

    // Once a node that keeps the list has taken someone, it answers for them. Her own node
    // does so only when a lookup is repeated, as nobody answered it.
    let hal = person(&at_flo, "hal").await;
    let dir = at_flo.directory();
    let e = dir.lookup("hal").remove(0);
    let said = dir
        .local()
        .iter()
        .find(|x| x.address == hal)
        .and_then(DirectoryEntry::said)
        .unwrap();
    let gone = Route::sign(
        &NodeKey::from_seed(&[1; 32]),
        &said,
        said.seq,
        vec![[7; 32]],
        None,
    );
    dir.set_route(&e.identity_id, &gone);
    let seen = at_flo.forwarder_status()["counters"]["stored_for_others"].clone();
    assert!(at_gil.lookup("hal").1);
    until("the lookup is heard", || {
        at_flo.forwarder_status()["counters"]["stored_for_others"] != seen
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(at_gil.directory().lookup("hal").is_empty());
    at_flo.shutdown();
    at_gil.shutdown();
}
