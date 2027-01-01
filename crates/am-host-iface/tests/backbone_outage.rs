//! Joining and mail when a part of the internet that we don't control is gone.
//!
//! First there is no seed list, as when our DNS names are taken away: the nodes know no
//! address and find each other on a (private) DHT. Then the DHT goes away too, and a node
//! that was in the mesh restarts. In another test there is no DHT but a seed list. Joining as a new node without either is tested in
//! `backbone_ways.rs`, and doing without internet in `backbone_people.rs`.
#![cfg(feature = "dht")]

use std::path::{Path, PathBuf};
use std::time::Duration;

use am_catalog::{Seed, SeedListBody};
use am_host::auth::Principal;
use am_host::config::{ComponentRef, DriverConfig, NodeConfig, TrustRoot};
use am_host::identity::NodeKey;
use am_host::message::{Destination, MessageClass, Protection};
use am_host::{NewPerson, Node, Registry, Submission};
use am_host_iface::discovery::seeds_to_text;
use ed25519_dalek::{Signer as _, SigningKey};

fn state() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "am-bbo-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A node that is given no address of another node.
async fn node(state: &Path, port: u16, hub: bool, dht: &[String]) -> Node {
    node_with(state, port, hub, dht, None).await
}

/// The same, with a seed list, as if it had been read from DNS.
async fn node_with(
    state: &Path,
    port: u16,
    hub: bool,
    dht: &[String],
    seeds: Option<&str>,
) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = state.to_path_buf();
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::from_str("persist = true\nhello_refresh_s = 5").unwrap(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    if seeds.is_some() {
        cfg.trust.roots.push(TrustRoot {
            name: "seed lists".into(),
            key: am_host::util::hex(&signer().verifying_key().to_bytes()),
            roles: vec!["backbone.seeds".into()],
        });
    }
    let seeds: Vec<&str> = seeds.into_iter().collect();
    cfg.drivers.push(DriverConfig {
        name: "backbone".into(),
        kind: "backbone".into(),
        enabled: true.into(),
        config: toml::from_str(&format!(
            "port = {port}\nport_mapping = false\nloopback_only = true\nhold_mail = {hub}\n\
             dht_announce = {hub}\nseed_domains = []\ndht_bootstrap = {dht:?}\nseed_lists = {seeds:?}\n"
        ))
        .unwrap(),
    });
    let mut reg = Registry::with_builtins();
    am_host_iface::register(&mut reg);
    am_router::register(&mut reg);
    Node::start(cfg, reg, None).await.unwrap()
}

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}

/// A signed list that names one node.
fn seed_list(seed: u8, port: u16) -> String {
    let issued = u32::try_from(am_host::util::now_ms() / 60_000).unwrap();
    let list = SeedListBody {
        signer: signer().verifying_key().to_bytes(),
        issued,
        expires: issued + 60 * 24,
        seeds: vec![Seed {
            key: NodeKey::from_seed(&[seed; 32]).public(),
            endpoints: vec![format!("127.0.0.1:{port}").into_bytes()],
        }],
    };
    seeds_to_text(&list.sign(|m| signer().sign(m).to_bytes()).unwrap())
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let t0 = tokio::time::Instant::now();
    while !done() {
        assert!(t0.elapsed() < Duration::from_secs(120), "never: {what}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    eprintln!("{what}: {:.1} s", t0.elapsed().as_secs_f32());
}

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

/// Find `name` at `from` and send mail to them, until it is at `to`.
async fn mail(from: &Node, name: &str, address: &str, to: &Node) {
    until(&format!("{name} is found"), || {
        !from.lookup(name).0.is_empty()
    })
    .await;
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
                body: format!("hello {name}"),
                region: None,
            },
            None,
        )
        .unwrap();
    until(&format!("{name} has mail"), || {
        to.message(&rec.id).is_some()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes_join_and_mail_arrives_without_dns_and_then_without_the_dht() {
    let net = mainline::Testnet::builder(10).build().unwrap();
    let dht = net.bootstrap.clone();
    let (at_hub, at_ivy, at_jon) = (state(), state(), state());
    let hub = node(&at_hub, 47_521, true, &dht).await;
    // So that the first search finds it; the next one comes a minute later.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let ivy = node(&at_ivy, 47_523, false, &dht).await;
    let jon = node(&at_jon, 47_525, false, &dht).await;
    let ivy_address = person(&ivy, "ivy").await;
    let jon_address = person(&jon, "jon").await;
    mail(&ivy, "jon", &jon_address, &jon).await;

    drop(net);
    jon.shutdown();
    drop(jon);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let jon = node(&at_jon, 47_525, false, &dht).await;
    mail(&jon, "ivy", &ivy_address, &ivy).await;
    for n in [hub, ivy, jon] {
        n.shutdown();
    }
    for dir in [at_hub, at_ivy, at_jon] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes_join_and_mail_arrives_with_a_seed_list_and_no_dht() {
    let (at_hub, at_kim, at_lou) = (state(), state(), state());
    std::fs::write(at_hub.join("node-key"), am_host::util::hex(&[131; 32])).unwrap();
    let list = seed_list(131, 47_531);
    let hub = node(&at_hub, 47_531, true, &[]).await;
    let kim = node_with(&at_kim, 47_533, false, &[], Some(&list)).await;
    let lou = node_with(&at_lou, 47_535, false, &[], Some(&list)).await;
    let address = person(&lou, "lou").await;
    mail(&kim, "lou", &address, &lou).await;
    for n in [hub, kim, lou] {
        n.shutdown();
    }
    for dir in [at_hub, at_kim, at_lou] {
        let _ = std::fs::remove_dir_all(dir);
    }
}
