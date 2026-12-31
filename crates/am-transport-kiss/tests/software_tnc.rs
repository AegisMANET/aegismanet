//! Software TNCs started by the driver, with a stand-in for Direwolf that needs no sound
//! card.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use am_host::audio::{AudioConfig, SoundInput, SoundInputs};
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::driver::DriverState;
use am_host::{Node, Registry};

/// Opens a pseudo terminal like Direwolf, sends back what it gets, and says when it is
/// interrupted. With `--port`, serves TCP instead. With `--fail`, gives up like Direwolf
/// does without its sound card.
const FAKE: &str = r#"#!/usr/bin/env python3
import os, pty, signal, socket, sys, time
def say(s): print(s, flush=True)
def stop(*_):
    say("QRT"); open("stopped", "a").write("x"); sys.exit(0)
signal.signal(signal.SIGINT, stop)
say("args " + " ".join(sys.argv[1:]))
if "--fail" in sys.argv:
    say("Pointless to continue without audio device."); sys.exit(1)
if "--port" in sys.argv:
    s = socket.create_server(("127.0.0.1", int(sys.argv[-1])))
    c, _ = s.accept()
    while True:
        d = c.recv(4096)
        if not d: break
        c.sendall(d)
    while True: time.sleep(0.01)
else:
    # The terminal starts in line mode with echo, as Direwolf's does on macOS.
    m, t = pty.openpty()
    say("Virtual KISS TNC is available on " + os.ttyname(t))
    while True:
        d = os.read(m, 4096); say("\x1b[0;32mheard %d bytes" % len(d)); os.write(m, d)
"#;

struct NoSound;
impl SoundInputs for NoSound {
    fn list(&self) -> Result<Vec<SoundInput>, String> {
        Ok(Vec::new())
    }
    fn listen(
        &self,
        _: &str,
        _: &dyn Fn() -> bool,
        _: &mut dyn FnMut(&[f32], u32),
    ) -> Result<(), String> {
        Err("none".into())
    }
    fn gain(&self, _: &str) -> Option<f32> {
        None
    }
    fn set_gain(&self, _: &str, _: f32) -> Result<(), String> {
        Err("none".into())
    }
}

struct Rig {
    node: Node,
    dir: PathBuf,
}

impl Rig {
    async fn start() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "am tnc {}",
            am_host::util::hex(&am_host::util::random_bytes::<8>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("fake tnc");
        std::fs::write(&fake, FAKE).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut cfg = NodeConfig::default();
        cfg.node.state_dir.clone_from(&dir);
        cfg.components.store = ComponentRef {
            kind: "memory".into(),
            config: toml::Table::new(),
        };
        cfg.components.forwarder = ComponentRef {
            kind: "flood-test".into(),
            config: toml::Table::new(),
        };
        let mut reg = Registry::with_builtins();
        am_transport_kiss::register(&mut reg);
        reg.set_sound_inputs(std::sync::Arc::new(NoSound));
        let node = Node::start(cfg, reg, None).await.unwrap();
        Self { node, dir }
    }

    fn settings(&self) -> PathBuf {
        self.dir.join("tnc/r/direwolf.conf")
    }

    /// A licence-free profile, so that the node may transmit without amateur mode.
    fn driver(&self, link: &str, kind: &str, args: &str) -> DriverConfig {
        let command = format!("'{}' {args}", self.dir.join("fake tnc").display());
        DriverConfig {
            name: "r".into(),
            kind: "kiss".into(),
            enabled: true.into(),
            config: toml::from_str(&format!(
                "profile = 'reference-node'\nmtu = 1024\nlink = {link}\n\
                 [tnc]\ntype = '{kind}'\ncommand = {command:?}\n\
                 ptt = {{ line = 'rts', port = '/dev/ttyUSB0' }}\n"
            ))
            .unwrap(),
        }
    }

    fn sound(&self, card: &str) {
        let c = AudioConfig {
            input: format!("alsa:CARD={card},DEV=0"),
            name: card.into(),
            auto_gain: false,
        };
        self.node.set_audio("r", Some(c)).unwrap();
    }

    async fn until(&self, what: &str, ok: impl Fn(&am_host::driver::DriverStatus) -> bool) {
        for _ in 0..500 {
            if ok(&self.node.drivers()[0].status) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("not {what}: {:?}", self.node.drivers());
    }

    async fn printed(&self, text: &str, times: usize) {
        for _ in 0..500 {
            let out = self.node.program_output();
            if out.iter().filter(|l| l.line == text).count() >= times {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let out = self.node.program_output();
        panic!("did not say {text} {times} times: {out:?}");
    }

    fn stops(&self) -> usize {
        read(&self.dir.join("tnc/r/stopped")).len()
    }
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn running(s: &am_host::driver::DriverStatus) -> bool {
    s.state == DriverState::Running
}

#[tokio::test]
async fn direwolf_is_set_up_started_restarted_and_stopped() {
    let r = Rig::start().await;
    let conf = r.settings().display().to_string();
    let d = r.driver("{ type = 'pty' }", "direwolf", &format!("-c \"{conf}\""));
    r.node.add_driver(d.clone()).unwrap();
    // Nothing is started before the operator has said which sound card.
    r.until("asking for a card", |s| {
        s.state == DriverState::Failed && s.detail.contains("choose the sound card")
    })
    .await;
    assert!(!r.settings().exists());

    r.sound("One");
    r.until("running", running).await;
    let text = read(&r.settings());
    assert!(text.contains("One") && text.contains("PTT /dev/ttyUSB0 RTS\n"));
    assert!(text.contains("KISSPORT 0\n"));
    let started = format!("args -c {conf}");
    r.printed(&started, 1).await;

    // A frame goes out through the pseudo terminal. The stand-in's colours are removed.
    let sub: am_host::Submission = serde_json::from_str(
        r#"{"class":"chat","destination":{"kind":"channel","name":"x"},"body":"hi"}"#,
    )
    .unwrap();
    r.node
        .submit(&am_host::Principal::user("u"), sub, None)
        .unwrap();
    for _ in 0..500 {
        if r.node
            .program_output()
            .iter()
            .any(|l| l.line.starts_with("heard ") && l.program == "Direwolf" && l.name == "r")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let out = r.node.program_output();
    assert!(out.iter().any(|l| l.line.starts_with("heard ")), "{out:?}");

    // Another card, chosen here or beside the receive volume: the operator's own lines
    // stay, and the program is stopped properly and started again.
    std::fs::write(r.settings(), text + "FIX_BITS 1\n").unwrap();
    r.sound("Two");
    // The restart can take less than the time between two looks at the status.
    r.printed(&started, 2).await;
    r.until("running again", running).await;
    assert_eq!(r.stops(), 1);
    let text = read(&r.settings());
    assert!(text.contains("Two") && !text.contains("One") && text.ends_with("FIX_BITS 1\n"));

    // Edited by hand: left alone, and the event log says so.
    let mine = text.replace("PTT /dev/ttyUSB0 RTS", "PTT /dev/mine DTR");
    std::fs::write(r.settings(), &mine).unwrap();
    r.node.replace_driver("r", d).unwrap();
    r.until("running with my file", running).await;
    assert_eq!(read(&r.settings()), mine);
    assert!(r
        .node
        .program_output()
        .iter()
        .any(|l| l.line.contains("edited by hand")));

    r.node.shutdown();
    tokio::time::timeout(Duration::from_secs(3), r.node.drivers_stopped())
        .await
        .unwrap();
    assert_eq!(r.stops(), 3);
}

#[tokio::test]
async fn failures_say_what_the_program_said() {
    let r = Rig::start().await;
    r.node
        .add_driver(r.driver("{ type = 'pty' }", "direwolf", "--fail"))
        .unwrap();
    r.until("failed", |s| {
        s.state == DriverState::Failed
            && s.detail.contains("exit code 1")
            && s.detail.contains("Pointless to continue")
    })
    .await;
    let mut d = r.driver("{ type = 'pty' }", "direwolf", "");
    d.config["tnc"]["command"] = "no-such-tnc -x".into();
    r.node.replace_driver("r", d).unwrap();
    r.until("missing", |s| s.detail.contains("cannot find the program"))
        .await;
    // Links that cannot work are refused with the reason.
    for (link, kind) in [
        ("{ type = 'pty' }", "graywolf"),
        ("{ type = 'pty' }", "manual"),
        ("{ type = 'serial', path = 'x' }", "direwolf"),
    ] {
        r.node
            .replace_driver("r", r.driver(link, kind, ""))
            .unwrap();
        let s = &r.node.drivers()[0].status;
        assert_eq!(s.state, DriverState::Failed, "{link} {kind}: {s:?}");
    }
}

#[tokio::test]
async fn graywolf_is_reached_over_tcp_unless_the_port_is_taken() {
    let r = Rig::start().await;
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let link = format!("{{ type = 'tcp', address = '127.0.0.1:{port}' }}");
    let d = r.driver(&link, "graywolf", &format!("--port {port}"));
    r.node.add_driver(d.clone()).unwrap();
    r.until("refused", |s| s.detail.contains("already answers"))
        .await;
    drop(taken);
    r.node.replace_driver("r", d).unwrap();
    r.until("running", running).await;
    assert_eq!(r.node.links().len(), 1);
    r.node.remove_driver("r").unwrap();
    for _ in 0..200 {
        if r.stops() == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("stopped {} times: {:?}", r.stops(), r.node.program_output());
}

/// The node says which radios a change would put on the air, before it is applied.
#[tokio::test]
async fn a_change_that_starts_a_transmitter_is_known_beforehand() {
    let r = Rig::start().await;
    let starts = |change: serde_json::Value| -> Vec<String> {
        let change = serde_json::from_value(change).unwrap();
        let list = r.node.would_start_transmitting(change).unwrap();
        list.into_iter().map(|s| s.name).collect()
    };
    let conf = r.settings().display().to_string();
    let with_ptt = r.driver("{ type = 'pty' }", "direwolf", &format!("-c \"{conf}\""));
    let mut listens = with_ptt.clone();
    let tnc = listens.config["tnc"].as_table_mut().unwrap();
    tnc.remove("ptt");
    let mut off = with_ptt.clone();
    off.enabled = false.into();
    let card = serde_json::json!({ "r": { "input": "alsa:CARD=One,DEV=0", "name": "One" } });
    let driver = |d: &DriverConfig| serde_json::json!({ "drivers": { "r": d } });
    let both = |d: &DriverConfig| serde_json::json!({ "drivers": { "r": d }, "audio": card });

    // Without a sound card or push-to-talk it stays silent, and so does a disabled one.
    assert!(starts(driver(&with_ptt)).is_empty());
    assert!(starts(both(&listens)).is_empty());
    assert!(starts(both(&off)).is_empty());
    assert_eq!(starts(both(&with_ptt)), ["r"]);
    // The rest of the same change counts too.
    let mut quiet = both(&with_ptt);
    quiet["policy"] = serde_json::json!({ "kind": "receive-only" });
    assert!(starts(quiet).is_empty());

    // Listening only, then given a push-to-talk line.
    r.node.add_driver(listens.clone()).unwrap();
    r.sound("One");
    r.until("listening", running).await;
    assert_eq!(starts(driver(&with_ptt)), ["r"]);
    assert!(starts(serde_json::json!({})).is_empty());

    // On the air already: another edit does not ask again, but one after it was off does.
    r.node.replace_driver("r", with_ptt.clone()).unwrap();
    r.until("running", running).await;
    assert!(starts(driver(&with_ptt)).is_empty());
    r.node.replace_driver("r", off.clone()).unwrap();
    assert_eq!(starts(driver(&with_ptt)), ["r"]);

    // Set to transmit, but its TNC is not there: only a change to that radio asks.
    let far = r.driver("{ type = 'tcp', address = '127.0.0.1:9' }", "manual", "");
    r.node.replace_driver("r", far.clone()).unwrap();
    assert!(starts(serde_json::json!({ "region": { "region": null } })).is_empty());
    assert_eq!(starts(driver(&with_ptt)), ["r"]);

    // Held silent by the policy or the forwarder until that changes.
    r.node.replace_driver("r", with_ptt).unwrap();
    r.until("running once more", running).await;
    let kind = |k: &str| ComponentRef {
        kind: k.into(),
        config: toml::Table::new(),
    };
    r.node.set_policy(kind("receive-only")).unwrap();
    let baseline = serde_json::json!({ "policy": { "kind": "baseline" } });
    assert_eq!(starts(baseline.clone()), ["r"]);
    r.node.set_forwarder(kind("local-only")).unwrap();
    assert!(starts(baseline).is_empty());
    r.node.set_policy(kind("baseline")).unwrap();
    assert_eq!(
        starts(serde_json::json!({ "forwarder": { "kind": "flood-test" } })),
        ["r"]
    );
    r.node.shutdown();
}
