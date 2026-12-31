//! Calling channel and working slots end to end: two nodes with KISS TNCs and rigs
//! controlled through (simulated) rigctld, on a simulated air where a frame reaches the
//! other node only if both rigs are on the same frequency.

use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use am_host::auth::Principal;
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::message::Flow;
use am_host::store::Query;
use am_host::{Node, Registry, Submission};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What went on air: (dial, KISS bytes).
type AirLog = Arc<Mutex<Vec<(u64, Vec<u8>)>>>;

const CALLING: u64 = 433_775_000;
const SLOTS: [u64; 2] = [433_800_000, 433_825_000];

/// A fake rigctld: `F` sets the shared dial, `f` reads it, `t` says unkeyed.
fn fake_rigctld(dial: Arc<AtomicU64>) -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { break };
            let dial = dial.clone();
            std::thread::spawn(move || {
                let mut w = s.try_clone().unwrap();
                for line in BufReader::new(s).lines() {
                    let Ok(line) = line else { break };
                    let line = line.trim().to_string();
                    let out = if let Some(hz) = line.strip_prefix("F ") {
                        dial.store(hz.parse().unwrap(), Ordering::SeqCst);
                        "RPRT 0\n".to_string()
                    } else {
                        match line.as_str() {
                            "f" => format!("{}\n", dial.load(Ordering::SeqCst)),
                            "m" => "FM\n15000\n".to_string(),
                            "t" => "0\n".to_string(),
                            _ => "RPRT 0\n".to_string(),
                        }
                    };
                    if w.write_all(out.as_bytes()).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

async fn node(tnc_port: u16, rig_port: u16) -> Node {
    node_with(tnc_port, rig_port, SLOTS).await
}

async fn node_with(tnc_port: u16, rig_port: u16, slots: [u64; 2]) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.mode.region = Some(am_host::frequencies::Region::Cept);
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-slots-{}",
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
    let config: toml::Table = toml::from_str(&format!(
        "profile = 'reference-node'\nmtu = 255\nbitrate_bps = 19200\nfrequency_hz = {CALLING}\n\
         link = {{ type = 'tcp', address = '127.0.0.1:{tnc_port}' }}\n\
         [rig]\nkind = 'rigctld'\naddress = '127.0.0.1:{rig_port}'\nsettle_ms = 0\nrecheck_s = 0\n\
         tune = true\nslots_hz = [{}, {}]\n",
        slots[0], slots[1]
    ))
    .unwrap();
    cfg.drivers.push(DriverConfig {
        name: "tnc".into(),
        kind: "kiss".into(),
        enabled: true.into(),
        config,
    });
    let mut reg = Registry::with_builtins();
    am_transport_kiss::register(&mut reg);
    am_router::register(&mut reg);
    Node::start(cfg, reg, None).await.unwrap()
}

/// The air: KISS frames written to one TNC come out of the other when both dials
/// match. Logs (dial, KISS frame) for everything sent.
fn air(
    mut a: TcpStream,
    mut b: TcpStream,
    dial_a: Arc<AtomicU64>,
    dial_b: Arc<AtomicU64>,
    log: AirLog,
) {
    tokio::spawn(async move {
        let (mut ar, mut aw) = a.split();
        let (mut br, mut bw) = b.split();
        let mut ba = vec![0u8; 8192];
        let mut bb = vec![0u8; 8192];
        loop {
            tokio::select! {
                n = ar.read(&mut ba) => {
                    let Ok(n) = n else { break };
                    if n == 0 { break; }
                    let (da, db) = (dial_a.load(Ordering::SeqCst), dial_b.load(Ordering::SeqCst));
                    log.lock().unwrap().push((da, ba[..n].to_vec()));
                    if da == db && bw.write_all(&ba[..n]).await.is_err() { break; }
                }
                n = br.read(&mut bb) => {
                    let Ok(n) = n else { break };
                    if n == 0 { break; }
                    let (da, db) = (dial_a.load(Ordering::SeqCst), dial_b.load(Ordering::SeqCst));
                    log.lock().unwrap().push((db, bb[..n].to_vec()));
                    if da == db && aw.write_all(&bb[..n]).await.is_err() { break; }
                }
            }
        }
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bundle_moves_to_a_working_slot_and_arrives() {
    let (dial_a, dial_b) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let (rig_a, rig_b) = (fake_rigctld(dial_a.clone()), fake_rigctld(dial_b.clone()));
    let (la, lb) = (
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    );
    let a = node(la.local_addr().unwrap().port(), rig_a).await;
    let b = node(lb.local_addr().unwrap().port(), rig_b).await;
    let ((sa, _), (sb, _)) = (la.accept().await.unwrap(), lb.accept().await.unwrap());
    let log = Arc::new(Mutex::new(Vec::new()));
    air(sa, sb, dial_a.clone(), dial_b.clone(), log.clone());

    // Both tune to the calling channel and find each other there.
    let mut found = false;
    for _ in 0..200 {
        if a.links().first().is_some_and(|l| l.caps.slots == 2)
            && a.forwarder_status()["contacts"]
                .as_array()
                .is_some_and(|c| c.iter().any(|c| c["state"] == "open"))
        {
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(found, "no contact: {}", a.forwarder_status());
    assert_eq!(dial_a.load(Ordering::SeqCst), CALLING);

    let sub: Submission = serde_json::from_str(&format!(
        r#"{{"class":"chat","destination":{{"kind":"node","id":"{}"}},"body":"on the slot"}}"#,
        b.node_id()
    ))
    .unwrap();
    a.submit(&Principal::user("u"), sub, None).unwrap();
    let mut got = false;
    for _ in 0..200 {
        if b.messages(&Query {
            flow: Some(Flow::Inbound),
            ..Query::default()
        })
        .iter()
        .any(|m| m.message.body == "on the slot")
        {
            got = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        got,
        "not delivered; a: {}\nb: {}",
        a.forwarder_status()["counters"],
        b.forwarder_status()["counters"]
    );
    // The bundle went out on a working slot, not the calling channel.
    let on_slot = log
        .lock()
        .unwrap()
        .iter()
        .filter(|(d, _)| SLOTS.contains(d))
        .map(|(_, f)| f.len())
        .max()
        .unwrap_or(0);
    assert!(on_slot > 100, "no bundle-sized frame on a slot: {on_slot}");
    // Issue 69: the bundle waited for the move once and went out once, and frames for
    // everyone stayed off the slot.
    let frames: Vec<(u64, u8, bool)> = log
        .lock()
        .unwrap()
        .iter()
        .flat_map(|(d, chunk)| {
            chunk
                .split(|b| *b == 0xC0)
                .filter(|f| f.len() > 4)
                .map(|f| (*d, f[4] & 0x3f, f[4] & 0x80 != 0))
                .collect::<Vec<_>>()
        })
        .collect();
    let bundles = frames.iter().filter(|(_, k, _)| *k == 3).count();
    assert_eq!(bundles, 1, "bundle frames on air: {frames:?}");
    let c = &a.forwarder_status()["counters"];
    assert_eq!(c["slot_frames_dropped"], 0, "{c}");
    assert_eq!(c["bundles_sent"], 1, "{c}");
    // Once the exchange goes quiet, both come back to the calling channel.
    let mut back = false;
    for _ in 0..300 {
        if dial_a.load(Ordering::SeqCst) == CALLING && dial_b.load(Ordering::SeqCst) == CALLING {
            back = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(back, "still on a slot: {dial_a:?} {dial_b:?}");
    a.shutdown();
    b.shutdown();
}

/// Issue 70: stations whose slot numbers name other frequencies never move together;
/// the bundle goes on the calling channel and the operator sees why.
#[tokio::test(flavor = "multi_thread")]
async fn stations_with_different_slot_tables_stay_on_the_calling_channel() {
    let (dial_a, dial_b) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let (rig_a, rig_b) = (fake_rigctld(dial_a.clone()), fake_rigctld(dial_b.clone()));
    let (la, lb) = (
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    );
    let a = node(la.local_addr().unwrap().port(), rig_a).await;
    // Same slots, other order: slot 1 at b is slot 2 at a.
    let b = node_with(lb.local_addr().unwrap().port(), rig_b, [SLOTS[1], SLOTS[0]]).await;
    let ((sa, _), (sb, _)) = (la.accept().await.unwrap(), lb.accept().await.unwrap());
    let log = Arc::new(Mutex::new(Vec::new()));
    air(sa, sb, dial_a.clone(), dial_b.clone(), log.clone());
    let mut found = false;
    for _ in 0..200 {
        if a.forwarder_status()["contacts"]
            .as_array()
            .is_some_and(|c| c.iter().any(|c| c["state"] == "open"))
        {
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(found, "no contact: {}", a.forwarder_status());
    let sub: Submission = serde_json::from_str(&format!(
        r#"{{"class":"chat","destination":{{"kind":"node","id":"{}"}},"body":"stay here"}}"#,
        b.node_id()
    ))
    .unwrap();
    a.submit(&Principal::user("u"), sub, None).unwrap();
    let mut got = false;
    for _ in 0..200 {
        if b.messages(&Query {
            flow: Some(Flow::Inbound),
            ..Query::default()
        })
        .iter()
        .any(|m| m.message.body == "stay here")
        {
            got = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        got,
        "not delivered; a: {}\nb: {}",
        a.forwarder_status()["counters"],
        b.forwarder_status()["counters"]
    );
    // Nobody left the calling channel.
    assert!(
        log.lock().unwrap().iter().all(|(d, _)| *d == CALLING),
        "something went out on a slot"
    );
    assert_eq!(b.forwarder_status()["counters"]["slot_table_mismatches"], 1);
    let links = b.radio_log(0)["radio_links"].clone();
    assert_eq!(
        links[0]["slot_table_mismatch"][0].as_str(),
        Some(a.node_id()),
        "{links}"
    );
    a.shutdown();
    b.shutdown();
}
