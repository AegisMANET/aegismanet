//! End-to-end tests of the runtime with simulated drivers.

use std::time::Duration;

use am_host::auth::Principal;
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::message::{Destination, Flow, MessageClass, Protection};
use am_host::node::NodeEvent;
use am_host::store::Query;
use am_host::{Lifecycle, Node, Registry, Submission};

fn temp_dir() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "am-node-test-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn sim(name: &str, medium: &str, extra: &str) -> DriverConfig {
    let config: toml::Table = toml::from_str(&format!("medium = '{medium}'\n{extra}")).unwrap();
    DriverConfig {
        name: name.into(),
        kind: "sim".into(),
        enabled: true.into(),
        config,
    }
}

async fn node(medium: &str) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = temp_dir();
    cfg.components.forwarder = ComponentRef {
        kind: "flood-test".into(),
        config: toml::Table::new(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    cfg.drivers.push(sim("air", medium, ""));
    Node::start(cfg, Registry::with_builtins(), None)
        .await
        .unwrap()
}

async fn wait_links(n: &Node, want: usize) {
    for _ in 0..100 {
        if n.links().len() == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("links never reached {want}");
}

fn chat_to(dest: &str, body: &str) -> Submission {
    Submission {
        class: MessageClass::Chat,
        priority: None,
        destination: Destination::Node { id: dest.into() },
        lifetime_s: None,
        protection: Protection::Encrypted,
        content_type: "text/plain".into(),
        body: body.into(),
        region: None,
    }
}

#[tokio::test]
async fn message_crosses_sim_medium() {
    let a = node("m1").await;
    let b = node("m1").await;
    wait_links(&a, 1).await;
    wait_links(&b, 1).await;
    let mut events = b.subscribe();
    let rec = a
        .submit(
            &Principal::user("alice"),
            chat_to(b.node_id(), "hello"),
            None,
        )
        .unwrap();
    assert_eq!(rec.state, Lifecycle::Forwarded { links: 1 });
    let got = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(NodeEvent::Message { record }) = events.recv().await {
                return record;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(got.id, rec.id);
    assert_eq!(got.flow, Flow::Inbound);
    let inbox = b.messages(&Query {
        inbox_of: Some(b.node_id().into()),
        ..Query::default()
    });
    assert_eq!(inbox.len(), 1);
    a.shutdown();
    b.shutdown();
}

#[tokio::test]
async fn hot_swapped_driver_and_policy_are_enforced() {
    let a = node("m2").await;
    wait_links(&a, 1).await;
    // Swap the link for an amateur handheld: unlicensed profile forbids transmission.
    a.replace_driver(
        "air",
        sim(
            "air",
            "m2",
            "carrier = 'amateur'\ncertification = 'amateur'\nstation_id = true",
        ),
    )
    .unwrap();
    wait_links(&a, 1).await;
    let env = &a.links()[0].envelope;
    assert!(!env.may_transmit, "{env:?}");
    let rec = a
        .submit(
            &Principal::user("alice"),
            chat_to(&"00".repeat(16), "hi"),
            None,
        )
        .unwrap();
    assert_eq!(rec.state, Lifecycle::Queued);

    // Amateur mode needs a callsign and a licence declaration.
    assert!(a.set_profile("licensed").is_err());
    assert!(a.enable_amateur("ea4xx", false, "licensed").is_err());
    assert!(a.enable_amateur("not a call", true, "licensed").is_err());
    a.enable_amateur("ea4xx", true, "licensed").unwrap();
    assert_eq!(a.active_profile().id, "licensed");
    let env = &a.links()[0].envelope;
    assert!(!env.may_transmit, "unattended: {env:?}");
    a.set_attended(true);
    let env = &a.links()[0].envelope;
    assert!(env.may_transmit && !env.allows_encrypted, "{env:?}");

    // Leaving amateur mode returns to the licence-free profile.
    a.disable_amateur("unlicensed").unwrap();
    assert_eq!(a.active_profile().id, "unlicensed");
    assert!(!a.status().amateur_mode);
    assert!(a.set_profile("licensed").is_err());

    // Receive-only policy turns every link off for transmission.
    a.replace_driver("air", sim("air", "m2", "")).unwrap();
    wait_links(&a, 1).await;
    assert!(a.links()[0].envelope.may_transmit);
    a.set_policy(ComponentRef {
        kind: "receive-only".into(),
        config: toml::Table::new(),
    })
    .unwrap();
    assert!(!a.links()[0].envelope.may_transmit);
    a.shutdown();
}

#[tokio::test]
async fn unknown_driver_kind_reports_failure() {
    let a = node("m3").await;
    a.add_driver(DriverConfig {
        name: "x".into(),
        kind: "no-such".into(),
        enabled: true.into(),
        config: toml::Table::new(),
    })
    .unwrap();
    let d = a
        .drivers()
        .into_iter()
        .find(|d| d.config.name == "x")
        .unwrap();
    assert_eq!(d.status.state, am_host::driver::DriverState::Failed);
    assert!(a.add_driver(sim("x", "m3", "")).is_err());
    a.remove_driver("x").unwrap();
    a.shutdown();
}

/// `auto` follows the driver kind, and the operator's choice wins over it.
#[tokio::test]
async fn auto_follows_the_kind_and_a_choice_wins() {
    use am_host::config::Enabled;
    use am_host::driver::DriverState;
    for kind_runs in [false, true] {
        let mut cfg = NodeConfig::default();
        cfg.node.state_dir = std::env::temp_dir().join(format!(
            "am-auto-{}",
            am_host::util::hex(&am_host::util::random_bytes::<8>())
        ));
        for (name, enabled) in [
            ("auto", Enabled::Auto),
            ("on", Enabled::On),
            ("off", Enabled::Off),
        ] {
            let mut d = sim(name, &format!("auto-{kind_runs}"), "");
            d.enabled = enabled;
            cfg.drivers.push(d);
        }
        let mut reg = Registry::with_builtins();
        if kind_runs {
            reg.run_automatically("sim");
        }
        let n = Node::start(cfg, reg, None).await.unwrap();
        for (name, runs) in [("auto", kind_runs), ("on", true), ("off", false)] {
            let d = n.drivers();
            let d = d.iter().find(|d| d.config.name == name).unwrap();
            assert_eq!(d.on, runs, "{name}");
            assert_eq!(d.status.state != DriverState::Stopped, runs, "{name}");
        }
        n.shutdown();
    }
}

#[tokio::test]
async fn reload_applies_only_what_changed() {
    let medium = format!(
        "reload-{}",
        am_host::util::hex(&am_host::util::random_bytes::<4>())
    );
    let n = node(&medium).await;
    wait_links(&n, 0).await;

    // Unchanged file: nothing to do.
    assert!(n.reload_config(n.config()).is_empty());

    // Add a driver, change the forwarder and the API port, ask for a licensed profile.
    let mut cfg = n.config();
    cfg.drivers.push(sim("air2", &medium, ""));
    cfg.components.forwarder = ComponentRef {
        kind: "local-only".into(),
        config: toml::Table::new(),
    };
    cfg.api.listen = "127.0.0.1:18999".parse().unwrap();
    cfg.mode.profile = "licensed".into();
    let r = n.reload_config(cfg);
    assert!(
        r.applied.contains(&"driver 'air2' added".to_string()),
        "{r:?}"
    );
    assert!(
        r.applied.contains(&"forwarder component".to_string()),
        "{r:?}"
    );
    assert_eq!(r.restart_needed, vec!["[api]".to_string()]);
    // No callsign: the licensed profile is refused, the rest still applied.
    assert_eq!(r.failed.len(), 1, "{r:?}");
    assert_eq!(n.active_profile().id, "unlicensed");
    assert_eq!(n.config().components.forwarder.kind, "local-only");
    assert_eq!(n.config().api.listen.port(), 18999);
    assert!(n.drivers().iter().any(|d| d.config.name == "air2"));

    // Change one driver and remove the other.
    let mut cfg = n.config();
    cfg.drivers.retain(|d| d.name != "air");
    cfg.drivers[0] = sim("air2", &medium, "station_id = true");
    let r = n.reload_config(cfg);
    assert_eq!(
        r.applied,
        vec![
            "driver 'air' removed".to_string(),
            "driver 'air2' restarted".to_string()
        ]
    );
    let ds = n.drivers();
    assert_eq!(ds.len(), 1);
    assert_eq!(
        ds[0].config.config.get("station_id"),
        Some(&toml::Value::Boolean(true))
    );
}

#[tokio::test]
async fn received_message_matching_a_rule_raises_an_alert() {
    let a = node("m-alert").await;
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = temp_dir();
    cfg.components.forwarder = ComponentRef {
        kind: "flood-test".into(),
        config: toml::Table::new(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    cfg.drivers.push(sim("air", "m-alert", ""));
    cfg.alerts = toml::from_str::<toml::Table>(
        "[[alerts]]\nname = \"Medical\"\nkeywords = [\"medical\"]\nactions = [\"banner\"]\n",
    )
    .unwrap()["alerts"]
        .clone()
        .try_into()
        .unwrap();
    let b = Node::start(cfg, Registry::with_builtins(), None)
        .await
        .unwrap();
    wait_links(&a, 1).await;
    wait_links(&b, 1).await;
    let mut events = b.subscribe();
    let mut sent = a.subscribe();
    let alice = Principal::user("alice");
    a.submit(&alice, chat_to(b.node_id(), "all fine here"), None)
        .unwrap();
    let rec = a
        .submit(
            &alice,
            chat_to(b.node_id(), "Need MEDICAL help at the school"),
            None,
        )
        .unwrap();
    let alerts = tokio::time::timeout(Duration::from_secs(2), async {
        let mut alerts = Vec::new();
        loop {
            match events.recv().await {
                Ok(NodeEvent::Alert {
                    rule,
                    actions,
                    id,
                    excerpt,
                    ..
                }) => alerts.push((rule, actions, id, excerpt)),
                Ok(NodeEvent::Message { record }) if record.id == rec.id => return alerts,
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    // The alert follows its message, so read once more.
    let next = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(NodeEvent::Alert {
                rule, id, excerpt, ..
            }) = events.recv().await
            {
                return (rule, id, excerpt);
            }
        }
    })
    .await
    .unwrap();
    assert!(alerts.is_empty(), "the first message matched nothing");
    assert_eq!(
        next,
        (
            "Medical".into(),
            rec.id,
            "Need MEDICAL help at the school".into()
        )
    );
    // The sender raises nothing for its own messages.
    while let Ok(ev) = sent.try_recv() {
        assert!(!matches!(ev, NodeEvent::Alert { .. }));
    }
    a.shutdown();
    b.shutdown();
}

#[tokio::test]
async fn declaring_emergency_keeps_amateur_links() {
    use am_host::profile::MeshMode;
    let a = node("m-emerg").await;
    a.replace_driver(
        "air",
        sim(
            "air",
            "m-emerg",
            "carrier = 'amateur'\ncertification = 'amateur'\nstation_id = true",
        ),
    )
    .unwrap();
    wait_links(&a, 1).await;
    a.set_attended(true);

    // Licence-free: an emergency selects the licence-free emergency profile.
    assert_eq!(a.set_mesh_mode(MeshMode::Emergency).unwrap(), "emergency");
    assert!(!a.links()[0].envelope.may_transmit);
    assert_eq!(a.set_mesh_mode(MeshMode::Normal).unwrap(), "unlicensed");

    // Licensed: an emergency keeps amateur links and opens public broadcasts on them.
    a.enable_amateur("ea4xx", true, "licensed").unwrap();
    let before = a.links()[0].envelope.clone();
    assert!(
        before.may_transmit && !before.allows_public_broadcast,
        "{before:?}"
    );
    assert_eq!(
        a.set_mesh_mode(MeshMode::Emergency).unwrap(),
        "licensed-emergency"
    );
    assert_eq!(a.status().mesh_mode, MeshMode::Emergency);
    let env = a.links()[0].envelope.clone();
    assert!(env.may_transmit && env.allows_public_broadcast, "{env:?}");
    assert!(!env.allows_encrypted, "{env:?}");

    // Leaving amateur mode during the emergency stays in the emergency.
    a.disable_amateur("unlicensed").unwrap();
    assert_eq!(a.active_profile().id, "emergency");
    // Entering it again during the emergency stays in the emergency too.
    a.enable_amateur("ea4xx", true, "licensed").unwrap();
    assert_eq!(a.active_profile().id, "licensed-emergency");
    assert_eq!(a.set_mesh_mode(MeshMode::Normal).unwrap(), "licensed");
    a.shutdown();
}

#[tokio::test]
async fn operation_changes_only_by_choice_and_unattended_mode_decides() {
    use am_host::config::UnattendedMode;
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = temp_dir();
    cfg.components.forwarder = ComponentRef {
        kind: "local-only".into(),
        config: toml::Table::new(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    cfg.operator.unattended_links = [("ham".to_string(), UnattendedMode::RespondOnly)].into();
    cfg.drivers.push(sim(
        "air",
        "m-attend",
        "carrier = 'amateur'\ncertification = 'amateur'\nstation_id = true",
    ));
    cfg.drivers.push(sim(
        "ham",
        "m-attend2",
        "carrier = 'amateur'\ncertification = 'amateur'\nstation_id = true",
    ));
    let a = Node::start(cfg, Registry::with_builtins(), None)
        .await
        .unwrap();
    wait_links(&a, 2).await;
    a.enable_amateur("ea4xx", true, "licensed").unwrap();
    a.set_attended(true);
    let env = |n: &Node, inst: &str| {
        n.links()
            .into_iter()
            .find(|l| l.id.starts_with(inst))
            .unwrap()
            .envelope
    };
    assert!(a.status().attended);
    assert!(env(&a, "air/").may_transmit && !env(&a, "air/").respond_only);

    // Unattended operation: each link's own setting decides.
    a.set_attended(false);
    assert!(!a.status().attended);
    assert!(!env(&a, "air/").may_transmit, "{:?}", env(&a, "air/"));
    let ham = env(&a, "ham/");
    assert!(ham.may_transmit && ham.respond_only, "{ham:?}");

    a.set_attended(true);
    assert!(env(&a, "air/").may_transmit && !env(&a, "ham/").respond_only);
    a.shutdown();
}

#[tokio::test]
async fn radio_silence_and_receive_only_stop_transmission_and_survive_a_restart() {
    let dir = temp_dir();
    let config = |dir: &std::path::Path| {
        let mut cfg = NodeConfig::default();
        cfg.node.state_dir = dir.to_path_buf();
        cfg.components.forwarder = ComponentRef {
            kind: "flood-test".into(),
            config: toml::Table::new(),
        };
        cfg.components.store = ComponentRef {
            kind: "memory".into(),
            config: toml::Table::new(),
        };
        cfg.drivers
            .push(sim("air", "m-silence", "carrier = 'licence-free'"));
        cfg.drivers
            .push(sim("lan", "m-silence2", "carrier = 'internet'"));
        cfg
    };
    let a = Node::start(config(&dir), Registry::with_builtins(), None)
        .await
        .unwrap();
    wait_links(&a, 2).await;
    let env = |n: &Node, inst: &str| {
        n.links()
            .into_iter()
            .find(|l| l.id.starts_with(inst))
            .unwrap()
            .envelope
    };
    assert!(env(&a, "air/").may_transmit && env(&a, "lan/").may_transmit);

    // Radio silence: the radio link stops, the wired one does not.
    a.set_radio_silence(true).unwrap();
    assert!(a.status().radio_silence);
    let air = env(&a, "air/");
    assert!(!air.may_transmit, "{air:?}");
    assert!(air.reasons.iter().any(|r| r.contains("radio silence")));
    assert!(env(&a, "lan/").may_transmit);

    // Receive only on one link, whatever its carrier.
    let lan = a
        .links()
        .into_iter()
        .find(|l| l.id.starts_with("lan/"))
        .unwrap()
        .id;
    a.set_receive_only(&lan, true).unwrap();
    assert!(!env(&a, "lan/").may_transmit);
    assert!(a.set_receive_only("nope", true).is_err());
    assert_eq!(a.flush_link(&lan).unwrap(), 0);
    a.shutdown();

    // A restart keeps both.
    let b = Node::start(config(&dir), Registry::with_builtins(), None)
        .await
        .unwrap();
    wait_links(&b, 2).await;
    assert!(b.status().radio_silence);
    assert!(!env(&b, "air/").may_transmit && !env(&b, "lan/").may_transmit);
    b.set_radio_silence(false).unwrap();
    b.set_receive_only(&lan, false).unwrap();
    assert!(env(&b, "air/").may_transmit && env(&b, "lan/").may_transmit);
    b.shutdown();
}

/// Notes when a link it was told is up is missing from a later input's links.
struct LinkWatch {
    up: std::collections::BTreeSet<String>,
    missing: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl am_host::forwarder::Forwarder for LinkWatch {
    fn kind(&self) -> &'static str {
        "link-watch"
    }

    fn handle(
        &mut self,
        ctx: &am_host::forwarder::ForwarderCtx<'_>,
        input: am_host::forwarder::ForwarderInput<'_>,
    ) -> Vec<am_host::forwarder::Action> {
        if let am_host::forwarder::ForwarderInput::LinkUp(id) = input {
            self.up.insert(id.clone());
        }
        if self
            .up
            .iter()
            .any(|id| !ctx.links.iter().any(|l| &l.id == id))
        {
            self.missing
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        // Long enough for other inputs to queue up behind this one.
        std::thread::sleep(Duration::from_millis(5));
        Vec::new()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inputs_never_show_the_forwarder_older_links() {
    let missing = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut r = Registry::with_builtins();
    let m = missing.clone();
    r.add_forwarder(
        "link-watch",
        std::sync::Arc::new(move |_| {
            Ok(Box::new(LinkWatch {
                up: std::collections::BTreeSet::new(),
                missing: m.clone(),
            }) as Box<dyn am_host::forwarder::Forwarder>)
        }),
    );
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = temp_dir();
    cfg.components.forwarder = ComponentRef {
        kind: "link-watch".into(),
        config: toml::Table::new(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    let n = Node::start(cfg, r, None).await.unwrap();
    // Other inputs, from other threads, while links come up.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let busy: Vec<_> = (0..3)
        .map(|_| {
            let (n, stop) = (n.clone(), stop.clone());
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    n.submit(
                        &Principal::user("alice"),
                        chat_to(&"ab".repeat(16), "x"),
                        None,
                    )
                    .unwrap();
                }
            })
        })
        .collect();
    for i in 0..10 {
        n.add_driver(sim(&format!("air{i}"), &format!("links-{i}"), ""))
            .unwrap();
        wait_links(&n, i + 1).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for t in busy {
        t.join().unwrap();
    }
    assert_eq!(missing.load(std::sync::atomic::Ordering::Relaxed), 0);
    n.shutdown();
}

/// A driver that takes a while to clean up, from a task it handed its context to.
struct SlowToStop(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl am_host::driver::Driver for SlowToStop {
    fn start(
        self: Box<Self>,
        ctx: am_host::driver::DriverContext,
    ) -> Result<(), am_host::HostError> {
        let inner = ctx.clone();
        tokio::spawn(async move {
            inner.cancel.cancelled().await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        Ok(())
    }
}

#[tokio::test]
async fn drivers_stopped_waits_for_cleanup() {
    let done = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut reg = Registry::with_builtins();
    let d = done.clone();
    reg.add_driver(
        "slow",
        am_host::InterfaceKind::Other,
        "slow to stop",
        std::sync::Arc::new(move |_: &toml::Table| {
            Ok(Box::new(SlowToStop(d.clone())) as Box<dyn am_host::Driver>)
        }),
    );
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = temp_dir();
    for name in ["one", "two"] {
        cfg.drivers.push(DriverConfig {
            name: name.into(),
            kind: "slow".into(),
            enabled: true.into(),
            config: toml::Table::new(),
        });
    }
    let n = Node::start(cfg, reg, None).await.unwrap();
    // Not while the node runs, even with no driver left to wait for.
    let early = tokio::time::timeout(Duration::from_millis(50), n.drivers_stopped()).await;
    assert!(early.is_err());
    // One removed just before the shutdown is still cleaning up, and counts.
    n.remove_driver("one").unwrap();
    n.shutdown();
    tokio::time::timeout(Duration::from_secs(5), n.drivers_stopped())
        .await
        .expect("drivers finish");
    assert_eq!(done.load(std::sync::atomic::Ordering::SeqCst), 2);
}

/// A driver that is restarted says goodbye late, about a link that is up again by then.
#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_driver_keeps_its_new_link() {
    let n = node("restart").await;
    wait_links(&n, 1).await;
    for i in 0..200 {
        for _ in 0..3 {
            n.replace_driver("air", sim("air", "restart", "")).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        wait_links(&n, 1).await;
        assert_eq!(n.links().len(), 1, "after restart {i}");
    }
}
