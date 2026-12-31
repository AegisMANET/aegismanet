//! Issue 71: counters, the radio log and the transmit log follow what a radio driver
//! reports on air, not what the router handed over.
//!
//! Each node runs a small confirming driver on a shared in-process medium. A node set
//! to drop reports every frame dropped, as the `kiss` driver does when the rig check
//! fails, and sends nothing.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use am_host::caps::{
    Attestation, CarrierClass, Certification, Direction, FrequencyRange, InterfaceKind,
    LinkCapabilities, Tuning,
};
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::driver::{Driver, DriverContext, TxOutcome};
use am_host::{HostError, Node, Registry};
use serde_json::Value;
use tokio::sync::{broadcast, mpsc};

const HZ: u64 = 869_525_000;

type Medium = broadcast::Sender<(usize, Vec<u8>)>;

fn medium_named(name: &str) -> Medium {
    static MEDIA: OnceLock<Mutex<HashMap<String, Medium>>> = OnceLock::new();
    MEDIA
        .get_or_init(Mutex::default)
        .lock()
        .unwrap()
        .entry(name.to_string())
        .or_insert_with(|| broadcast::channel(256).0)
        .clone()
}

fn drop_flag(name: &str) -> Arc<AtomicBool> {
    static FLAGS: OnceLock<Mutex<HashMap<String, Arc<AtomicBool>>>> = OnceLock::new();
    FLAGS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap()
        .entry(name.to_string())
        .or_default()
        .clone()
}

struct Confirming {
    medium: Medium,
    me: usize,
    drop: Arc<AtomicBool>,
}

impl Driver for Confirming {
    fn start(self: Box<Self>, ctx: DriverContext) -> Result<(), HostError> {
        tokio::spawn(async move {
            let caps = LinkCapabilities {
                interface: InterfaceKind::AttachedRadio,
                carrier: CarrierClass::LicenceFree,
                direction: Direction::HalfDuplex,
                tuning: Tuning::Software,
                frequencies: vec![FrequencyRange {
                    low_hz: HZ,
                    high_hz: HZ,
                }],
                mtu: 255,
                bitrate_bps: Some(19_200),
                certification: Certification::Certified,
                station_id: false,
                attestation: Attestation::Declared,
                leaf: false,
                slots: 0,
                duty_cycle_permille: None,
                segments: Default::default(),
            };
            let (tx, mut out) = mpsc::channel::<Vec<u8>>(1);
            let id = ctx.sink.up_confirming("radio", caps, tx, None).await;
            let mut rx = self.medium.subscribe();
            loop {
                tokio::select! {
                    () = ctx.cancel.cancelled() => break,
                    Some(f) = out.recv() => {
                        if self.drop.load(Ordering::SeqCst) {
                            ctx.sink.tx_done(&id, TxOutcome::dropped("rig check: off frequency")).await;
                        } else {
                            ctx.sink.tx_done(&id, TxOutcome::sent(Some(HZ))).await;
                            let _ = self.medium.send((self.me, f));
                        }
                    }
                    Ok((from, f)) = rx.recv() => {
                        if from != self.me {
                            ctx.sink.frame(&id, f).await;
                        }
                    }
                }
            }
            ctx.sink.down(&id).await;
        });
        Ok(())
    }
}

async fn node(medium: &str, me: usize, drop: bool) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.mode.region = Some(am_host::frequencies::Region::Cept);
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-tx-report-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::Table::new(),
    };
    let flag = format!("{medium}-{me}");
    drop_flag(&flag).store(drop, Ordering::SeqCst);
    let config: toml::Table =
        toml::from_str(&format!("medium = '{medium}'\nme = {me}\nflag = '{flag}'")).unwrap();
    cfg.drivers.push(DriverConfig {
        name: "air".into(),
        kind: "confirming".into(),
        enabled: true.into(),
        config,
    });
    let mut reg = Registry::with_builtins();
    reg.add_driver(
        "confirming",
        InterfaceKind::Simulated,
        "test radio that reports each frame's fate",
        Arc::new(|t: &toml::Table| {
            Ok(Box::new(Confirming {
                medium: medium_named(t["medium"].as_str().unwrap()),
                me: usize::try_from(t["me"].as_integer().unwrap()).unwrap(),
                drop: drop_flag(t["flag"].as_str().unwrap()),
            }) as Box<dyn Driver>)
        }),
    );
    am_router::register(&mut reg);
    Node::start(cfg, reg, None).await.unwrap()
}

fn counters(n: &Node) -> Value {
    n.forwarder_status()["counters"].clone()
}

fn sent_entries(n: &Node) -> Vec<Value> {
    n.radio_log(2000)["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["dir"] == "sent")
        .cloned()
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn dropped_frames_are_not_counted_or_logged_as_sent() {
    let m = format!(
        "tx-report-{}",
        am_host::util::hex(&am_host::util::random_bytes::<4>())
    );
    // b first, so that it hears a's ident when a's link comes up.
    let b = node(&m, 1, true).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let a = node(&m, 0, false).await;
    let t0 = Instant::now();
    // b hears a and answers, but its driver drops everything.
    loop {
        let heard = b.radio_log(2000)["timeline"]
            .as_array()
            .is_some_and(|t| t.iter().any(|e| e["dir"] != "sent"));
        if heard && counters(&b)["frames_not_sent"].as_u64().unwrap_or(0) > 0 {
            break;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(30),
            "b never reported a drop: {}",
            counters(&b)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let c = counters(&b);
    assert_eq!(c["frames_out"], 0, "{c}");
    assert_eq!(c["bytes_out"], 0, "{c}");
    assert_eq!(c["last_not_sent"], "rig check: off frequency", "{c}");
    assert!(sent_entries(&b).is_empty(), "{:?}", sent_entries(&b));
    assert!(!b
        .config()
        .node
        .state_dir
        .join("router/tx-log.jsonl")
        .exists());

    // a's frames went on air: counted, and logged with the frequency the driver gave.
    assert!(counters(&a)["frames_out"].as_u64().unwrap() > 0);
    let sent = sent_entries(&a);
    assert!(!sent.is_empty());
    assert!(sent.iter().all(|e| e["frequency_hz"] == HZ), "{sent:?}");
    let lines =
        std::fs::read_to_string(a.config().node.state_dir.join("router/tx-log.jsonl")).unwrap();
    let first: Value = serde_json::from_str(lines.lines().next().unwrap()).unwrap();
    assert_eq!(first["frequency_hz"], HZ);
    assert_eq!(first["carrier"], "licence-free");
    a.shutdown();
    b.shutdown();
}
