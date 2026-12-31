//! The live router over a slow radio channel that takes real airtime (issues 60 and 78).
//!
//! Each node runs the `kiss` driver against its own simulated TNC on a TCP socket. The
//! TNCs share one half-duplex channel with perfect carrier sense: a frame waits for the
//! channel, holds it for its key-up plus its bytes at the bit rate, and then reaches
//! every other TNC. Frames can be dropped on purpose to test recovery. By default this
//! is kinder than a real channel (no collisions, no noise), so a failure here is a real
//! one. A channel can also be given imperfect carrier sense (a station does not hear a
//! transmission for its first few ms, so two that start close together collide and
//! neither frame arrives) with p-persistent access, as KISS TNCs use, and random frame
//! loss.
//!
//! These run in CI with `cargo test --workspace` (about three minutes). Issue 78.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use am_host::auth::Principal;
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::message::{Destination, Flow, MessageClass, Protection};
use am_host::store::Query;
use am_host::{Lifecycle, Node, Registry, Submission};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const BPS: u64 = 1200;
const MTU: usize = 240;
const TXDELAY_MS: u64 = 300;
const K_IDENT: u8 = 1;
const K_HELLO: u8 = 2;
const K_ACK: u8 = 4;
const K_FRAG: u8 = 5;

/// What becomes of a frame after its airtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    Arrives,
    Lost,
    /// Arrives this many ms late (without holding the channel), as if stuck in a
    /// digipeater or a slow receiver.
    Late(u64),
}

/// Decides each frame's fate: (sending node, frame kind, how many frames of that kind
/// that node has sent before, the KISS frame).
type Loss = Arc<dyn Fn(usize, u8, usize, &[u8]) -> Fate + Send + Sync>;

fn lossless() -> Loss {
    Arc::new(|_, _, _, _| Fate::Arrives)
}

/// What went on air.
#[derive(Debug, Clone, Copy)]
struct OnAir {
    from: usize,
    kind: u8,
    dropped: bool,
    /// It overlapped another transmission: nobody received it.
    collided: bool,
    /// Frames still waiting in the sending TNC behind this one when it went on air.
    behind: usize,
    /// How long it held the channel, ms.
    air_ms: u64,
}

/// How the simulated channel behaves.
#[derive(Debug, Clone, Copy)]
struct Medium {
    bps: u64,
    /// A transmission is heard only this long after it starts (0: at once, and no two
    /// stations ever transmit together).
    sense_ms: u64,
}

const SLOW: Medium = Medium {
    bps: BPS,
    sense_ms: 0,
};

/// KISS p-persistence (p = 64/256) and slot time, as TNCs default to.
const PERSIST: u64 = 64;
const SLOT_MS: u64 = 100;

/// Loses about `percent` of all frames, the same ones on every run.
fn random_loss(percent: u64) -> Loss {
    Arc::new(move |i, kind, nth, _| {
        let mut x = (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (u64::from(kind) << 32)
            ^ (nth as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 31;
        x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^= x >> 29;
        if x % 100 < percent {
            Fate::Lost
        } else {
            Fate::Arrives
        }
    })
}

fn registry() -> Registry {
    let mut reg = Registry::with_builtins();
    am_transport_kiss::register(&mut reg);
    am_router::register(&mut reg);
    reg
}

async fn node_at(tnc_port: u16, extra: &str, bps: u64) -> Node {
    node_with_router(tnc_port, extra, bps, "").await
}

/// As [`node_at`], with settings for the router.
async fn node_with_router(tnc_port: u16, extra: &str, bps: u64, router: &str) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-slow-link-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::from_str(router).unwrap(),
    };
    let config: toml::Table = toml::from_str(&format!(
        "profile = 'reference-node'\nmtu = {MTU}\nbitrate_bps = {bps}\n\
         link = {{ type = 'tcp', address = '127.0.0.1:{tnc_port}' }}\n{extra}"
    ))
    .unwrap();
    cfg.drivers.push(DriverConfig {
        name: "tnc".into(),
        kind: "kiss".into(),
        enabled: true.into(),
        config,
    });
    Node::start(cfg, registry(), None).await.unwrap()
}

/// Start `n` nodes on one simulated channel.
async fn nodes(n: usize, loss: Loss) -> (Vec<Node>, Arc<Mutex<Vec<OnAir>>>) {
    nodes_with(n, loss, "").await
}

/// Start `n` nodes on one simulated channel, with more `kiss` driver settings.
async fn nodes_with(n: usize, loss: Loss, extra: &str) -> (Vec<Node>, Arc<Mutex<Vec<OnAir>>>) {
    nodes_on(n, loss, extra, SLOW).await
}

/// Start `n` nodes on a channel that behaves as `medium` says.
async fn nodes_on(
    n: usize,
    loss: Loss,
    extra: &str,
    medium: Medium,
) -> (Vec<Node>, Arc<Mutex<Vec<OnAir>>>) {
    let mut ns = Vec::new();
    let mut streams = Vec::new();
    for _ in 0..n {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ns.push(node_at(l.local_addr().unwrap().port(), extra, medium.bps).await);
        streams.push(l.accept().await.unwrap().0);
    }
    let log = Arc::new(Mutex::new(Vec::new()));
    air(streams, log.clone(), loss, medium);
    (ns, log)
}

/// A transmission in progress on a channel with imperfect carrier sense.
struct Tx {
    start: Instant,
    end: Instant,
    collided: Arc<std::sync::atomic::AtomicBool>,
}

/// Wait for the channel as a p-persistent TNC whose carrier sense is `sense_ms` late,
/// then take it: returns whether this transmission collided, once it is over.
async fn transmit(txs: &Mutex<Vec<Tx>>, sense_ms: u64, air_ms: u64, rng: &mut u64) -> bool {
    use std::sync::atomic::Ordering;
    let sense = Duration::from_millis(sense_ms);
    loop {
        let busy_until = {
            let mut t = txs.lock().unwrap();
            let now = Instant::now();
            t.retain(|x| x.end > now);
            t.iter()
                .filter(|x| now.duration_since(x.start) >= sense)
                .map(|x| x.end)
                .max()
        };
        if let Some(end) = busy_until {
            tokio::time::sleep_until(end.into()).await;
            continue;
        }
        *rng ^= *rng << 13;
        *rng ^= *rng >> 7;
        *rng ^= *rng << 17;
        if *rng % 256 < PERSIST {
            break;
        }
        tokio::time::sleep(Duration::from_millis(SLOT_MS)).await;
    }
    let mine = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let mut t = txs.lock().unwrap();
        let now = Instant::now();
        for x in t.iter().filter(|x| x.end > now) {
            x.collided.store(true, Ordering::Relaxed);
            mine.store(true, Ordering::Relaxed);
        }
        t.push(Tx {
            start: now,
            end: now + Duration::from_millis(air_ms),
            collided: mine.clone(),
        });
    }
    tokio::time::sleep(Duration::from_millis(air_ms)).await;
    mine.load(Ordering::Relaxed)
}

/// Router frame kind of a KISS data frame (port byte, then the router frame), without
/// the long-ids and sealed bits.
fn kind_of(kiss: &[u8]) -> u8 {
    kiss.get(4).map_or(0, |k| k & 0x3f)
}

fn air(
    streams: Vec<tokio::net::TcpStream>,
    log: Arc<Mutex<Vec<OnAir>>>,
    loss: Loss,
    medium: Medium,
) {
    let channel = Arc::new(tokio::sync::Mutex::new(()));
    let txs = Arc::new(Mutex::new(Vec::<Tx>::new()));
    let mut writers = Vec::new();
    let mut readers = Vec::new();
    for s in streams {
        let (r, w) = s.into_split();
        readers.push(r);
        writers.push(Arc::new(tokio::sync::Mutex::new(w)));
    }
    for (i, mut r) in readers.into_iter().enumerate() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        // KISS deframing into this TNC's queue.
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let mut cur = Vec::new();
            while let Ok(n) = r.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                for &b in &buf[..n] {
                    if b == 0xC0 {
                        if cur.len() > 1 {
                            let _ = tx.send(std::mem::take(&mut cur));
                        }
                        cur.clear();
                    } else {
                        cur.push(b);
                    }
                }
            }
        });
        let writers = writers.clone();
        let channel = channel.clone();
        let log = log.clone();
        let loss = loss.clone();
        let txs = txs.clone();
        tokio::spawn(async move {
            let mut sent_of_kind = [0usize; 16];
            let mut rng = 0x2545_F491_4F6C_DD1D_u64 ^ (i as u64 + 1);
            while let Some(f) = rx.recv().await {
                let behind = rx.len();
                let air_ms = TXDELAY_MS + (f.len() as u64 + 2) * 8 * 1000 / medium.bps;
                let collided = if medium.sense_ms == 0 {
                    let _guard = channel.lock().await;
                    tokio::time::sleep(Duration::from_millis(air_ms)).await;
                    false
                } else {
                    transmit(&txs, medium.sense_ms, air_ms, &mut rng).await
                };
                let kind = kind_of(&f);
                let nth = sent_of_kind[usize::from(kind & 15)];
                sent_of_kind[usize::from(kind & 15)] += 1;
                let fate = if collided {
                    Fate::Lost
                } else {
                    loss(i, kind, nth, &f)
                };
                log.lock().unwrap().push(OnAir {
                    from: i,
                    kind,
                    dropped: fate == Fate::Lost,
                    collided,
                    behind,
                    air_ms,
                });
                let delay = match fate {
                    Fate::Lost => continue,
                    Fate::Arrives => 0,
                    Fate::Late(ms) => ms,
                };
                let mut wire = vec![0xC0];
                wire.extend_from_slice(&f);
                wire.push(0xC0);
                let writers = writers.clone();
                let deliver = async move {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    for (j, w) in writers.iter().enumerate() {
                        if j != i {
                            let _ = w.lock().await.write_all(&wire).await;
                        }
                    }
                };
                if delay == 0 {
                    deliver.await;
                } else {
                    tokio::spawn(deliver);
                }
            }
        });
    }
}

async fn until<T>(what: &str, secs: u64, mut f: impl FnMut() -> Option<T>) -> T {
    let t0 = Instant::now();
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(
            t0.elapsed() < Duration::from_secs(secs),
            "timed out: {what}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn open_contacts(n: &Node) -> usize {
    n.forwarder_status()["contacts"]
        .as_array()
        .map_or(0, |c| c.iter().filter(|c| c["state"] == "open").count())
}

fn counters(n: &Node) -> Value {
    n.forwarder_status()["counters"].clone()
}

fn chat(to: &Node, len: usize) -> Submission {
    Submission {
        class: MessageClass::Chat,
        priority: None,
        destination: Destination::Node {
            id: to.node_id().into(),
        },
        lifetime_s: None,
        protection: Protection::Signed,
        content_type: "text/plain; charset=utf-8".into(),
        body: "x".repeat(len),
        region: None,
    }
}

fn received(n: &Node, len: usize) -> bool {
    n.messages(&Query {
        flow: Some(Flow::Inbound),
        ..Query::default()
    })
    .iter()
    .any(|m| m.message.body.len() == len)
}

/// Issue 60: a 1000-byte message (five fragments, about 10 s on air at 1200 bit/s)
/// went out three times before; the ack time-out now follows the airtime, so it goes
/// out once and its ack ends the flight.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_longer_than_the_old_time_out_goes_out_once() {
    let (ns, log) = nodes(2, lossless()).await;
    until("contacts", 60, || {
        (open_contacts(&ns[0]) == 1 && open_contacts(&ns[1]) == 1).then_some(())
    })
    .await;
    let rec = ns[0]
        .submit(&Principal::user("u"), chat(&ns[1], 1000), None)
        .unwrap();
    until("delivered and acked", 60, || {
        (received(&ns[1], 1000) && ns[0].message(&rec.id)?.state == Lifecycle::Delivered)
            .then_some(())
    })
    .await;
    let c = counters(&ns[0]);
    assert_eq!(c["bundles_sent"], 1, "{c}");
    assert_eq!(c["bundle_resends"], 0, "{c}");
    assert_eq!(c["ack_timeouts"], 0, "{c}");
    assert_eq!(c["bundles_acked"], 1, "{c}");
    let acks = log
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.from == 1 && e.kind == K_ACK)
        .count();
    assert_eq!(acks, 1);
    for n in ns {
        n.shutdown();
    }
}

/// A lost ack: the sender sends again in the same flight after the time-out, the
/// receiver answers "duplicate", and the message shows as delivered.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_ack_is_recovered_in_the_same_flight() {
    // The receiver's first ack is lost.
    let (ns, log) = nodes(
        2,
        Arc::new(|from, kind, nth, _| {
            if from == 1 && kind == K_ACK && nth == 0 {
                Fate::Lost
            } else {
                Fate::Arrives
            }
        }),
    )
    .await;
    until("contacts", 60, || {
        (open_contacts(&ns[0]) == 1 && open_contacts(&ns[1]) == 1).then_some(())
    })
    .await;
    let rec = ns[0]
        .submit(&Principal::user("u"), chat(&ns[1], 100), None)
        .unwrap();
    until("delivered state at the sender", 60, || {
        (ns[0].message(&rec.id)?.state == Lifecycle::Delivered).then_some(())
    })
    .await;
    let c = counters(&ns[0]);
    assert_eq!(c["bundles_sent"], 1, "one flight: {c}");
    assert_eq!(c["bundle_resends"], 1, "{c}");
    assert_eq!(c["flights_given_up"], 0, "{c}");
    assert_eq!(c["bundles_acked"], 1, "{c}");
    assert_eq!(counters(&ns[1])["duplicates"], 1);
    assert!(log.lock().unwrap().iter().any(|e| e.dropped));
    for n in ns {
        n.shutdown();
    }
}

/// Every ack of a flight is lost: the sender gives the flight up after three sends and
/// holds the bundle back. The message still ends up shown as delivered: the receiver's
/// next hello lists it, or a later flight is acked, whichever comes first.
#[tokio::test(flavor = "multi_thread")]
async fn a_flight_with_no_acks_is_given_up_then_settled() {
    let (ns, _log) = nodes(
        2,
        Arc::new(|from, kind, nth, _| {
            if from == 1 && kind == K_ACK && nth < 3 {
                Fate::Lost
            } else {
                Fate::Arrives
            }
        }),
    )
    .await;
    until("contacts", 60, || {
        (open_contacts(&ns[0]) == 1 && open_contacts(&ns[1]) == 1).then_some(())
    })
    .await;
    let rec = ns[0]
        .submit(&Principal::user("u"), chat(&ns[1], 100), None)
        .unwrap();
    until("given up", 60, || {
        (counters(&ns[0])["flights_given_up"] == 1).then_some(())
    })
    .await;
    let c = &ns[0].forwarder_status()["contacts"][0];
    assert_eq!(c["failures_in_a_row"], 1, "{c}");
    assert_eq!(c["in_flight"], Value::Null, "{c}");
    until("delivered state at the sender", 90, || {
        (ns[0].message(&rec.id)?.state == Lifecycle::Delivered).then_some(())
    })
    .await;
    let c = counters(&ns[0]);
    assert!(
        c["delivered_by_summary"] == 1 || c["bundles_sent"] == 2,
        "{c}"
    );
    assert_eq!(c["bundle_resends"], 2, "{c}");
    until("released", 10, || {
        (ns[0].forwarder_status()["store"]["held"] == 0).then_some(())
    })
    .await;
    for n in ns {
        n.shutdown();
    }
}

/// An ack slower than the whole flight: the sender has given the flight up, but takes
/// the ack when it comes, shows the message as delivered and does not send it again.
#[tokio::test(flavor = "multi_thread")]
async fn an_ack_after_the_flight_was_given_up_is_taken() {
    // The first ack arrives 48 s late: after the third send's time-out (about 40 s
    // after the first send, each deadline counted from when the copy left the queue)
    // and while the bundle is held back on the contact (30 s); the acks of the two
    // resends are lost. The receiver's hellos are lost too once the message is sent,
    // so that only the late ack can settle it.
    let quiet = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let q = quiet.clone();
    let (ns, _log) = nodes(
        2,
        Arc::new(move |from, kind, nth, _| match (from, kind, nth) {
            (1, K_ACK, 0) => Fate::Late(48_000),
            (1, K_ACK, 1 | 2) => Fate::Lost,
            (1, K_HELLO, _) if q.load(std::sync::atomic::Ordering::Relaxed) => Fate::Lost,
            _ => Fate::Arrives,
        }),
    )
    .await;
    until("contacts", 60, || {
        (open_contacts(&ns[0]) == 1 && open_contacts(&ns[1]) == 1).then_some(())
    })
    .await;
    quiet.store(true, std::sync::atomic::Ordering::Relaxed);
    let rec = ns[0]
        .submit(&Principal::user("u"), chat(&ns[1], 100), None)
        .unwrap();
    until("delivered state at the sender", 60, || {
        (ns[0].message(&rec.id)?.state == Lifecycle::Delivered).then_some(())
    })
    .await;
    let c = counters(&ns[0]);
    assert_eq!(c["flights_given_up"], 1, "{c}");
    assert_eq!(c["late_acks"], 1, "{c}");
    assert_eq!(c["bundles_sent"], 1, "no second flight: {c}");
    assert_eq!(ns[0].forwarder_status()["store"]["held"], 0, "released");
    for n in ns {
        n.shutdown();
    }
}

/// Issue 66: a bundle that never gets through no longer blocks the others for the same
/// neighbour. Every copy of one message is lost on air; after its flight is given up
/// it is held back on that contact, and the next message goes.
#[tokio::test(flavor = "multi_thread")]
async fn a_stuck_bundle_does_not_block_the_next() {
    const MARK: &[u8] = b"STUCKSTUCK";
    let (ns, _log) = nodes(
        2,
        Arc::new(|_, _, _, f: &[u8]| {
            if f.windows(MARK.len()).any(|w| w == MARK) {
                Fate::Lost
            } else {
                Fate::Arrives
            }
        }),
    )
    .await;
    until("contacts", 60, || {
        (open_contacts(&ns[0]) == 1 && open_contacts(&ns[1]) == 1).then_some(())
    })
    .await;
    let mut stuck = chat(&ns[1], 100);
    stuck.body = "STUCK".repeat(20);
    ns[0].submit(&Principal::user("u"), stuck, None).unwrap();
    let fine = ns[0]
        .submit(&Principal::user("u"), chat(&ns[1], 50), None)
        .unwrap();
    until("the second message is delivered", 90, || {
        (ns[0].message(&fine.id)?.state == Lifecycle::Delivered).then_some(())
    })
    .await;
    let c = counters(&ns[0]);
    assert_eq!(c["bundles_held_back"], 1, "{c}");
    let contact = &ns[0].forwarder_status()["contacts"][0];
    let held = contact["held_back"].as_array().unwrap();
    assert_eq!(held.len(), 1, "{contact}");
    assert_eq!(held[0]["failures"], 1);
    assert_eq!(held[0]["refused"], false);
    assert!(!received(&ns[1], 100));
    for n in ns {
        n.shutdown();
    }
}

/// Issue 63: frames wait in the node's own queue, in priority order, and not in the
/// TNC. Node 1 sends a long message (five pieces, about 10 s on air) and node 0 a short
/// one while it is going out. Node 1's ack for the short one goes out between the
/// pieces of its own message instead of after them, no flight times out, and neither
/// TNC ever holds more than about two frames.
#[tokio::test(flavor = "multi_thread")]
async fn acks_go_between_the_pieces_of_a_long_message_and_the_tnc_stays_short() {
    let (ns, log) = nodes(2, lossless()).await;
    until("contacts", 60, || {
        (open_contacts(&ns[0]) == 1 && open_contacts(&ns[1]) == 1).then_some(())
    })
    .await;
    let u = Principal::user("u");
    ns[1].submit(&u, chat(&ns[0], 1000), None).unwrap();
    tokio::time::sleep(Duration::from_millis(1000)).await;
    ns[0].submit(&u, chat(&ns[1], 100), None).unwrap();
    until("all delivered", 90, || {
        (received(&ns[1], 100) && received(&ns[0], 1000)).then_some(())
    })
    .await;
    // The last ack may still be on its way.
    until("acked", 30, || {
        ns.iter()
            .all(|n| {
                n.messages(&Query::default())
                    .iter()
                    .all(|m| m.flow != Flow::Outbound || m.state == Lifecycle::Delivered)
            })
            .then_some(())
    })
    .await;
    for n in &ns {
        let c = counters(n);
        assert_eq!(c["ack_timeouts"], 0, "{c}");
        assert_eq!(c["bundle_resends"], 0, "{c}");
    }
    let log = log.lock().unwrap();
    let first_ack = log
        .iter()
        .position(|e| e.from == 1 && e.kind == K_ACK)
        .unwrap();
    let pieces_after = log[first_ack..]
        .iter()
        .filter(|e| e.from == 1 && e.kind == K_FRAG)
        .count();
    assert!(
        pieces_after >= 2,
        "node 1's ack should not wait for its whole message: {:?}",
        log.iter().map(|e| (e.from, e.kind)).collect::<Vec<_>>()
    );
    let behind = log.iter().map(|e| e.behind).max().unwrap_or(0);
    assert!(behind <= 2, "frames waiting in a TNC: {behind}");
    for n in &ns {
        let q = n.links()[0].queue;
        assert!(q.sent > 0 && q.units == 0, "{q:?}");
    }
    drop(log);
    for n in ns {
        n.shutdown();
    }
}

/// Issue 62: a duty-cycle limit is kept. At 5 permille (18 s of airtime an hour, 14.4 s
/// of it for ordinary traffic) the first long message goes, the second waits for
/// budget, and an SOS still goes from the share kept for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_duty_cycle_limit_holds_bulk_back_and_keeps_room_for_an_sos() {
    let (ns, _log) = nodes_with(2, lossless(), "duty_cycle_permille = 5\n").await;
    until("contacts", 60, || {
        (open_contacts(&ns[0]) == 1 && open_contacts(&ns[1]) == 1).then_some(())
    })
    .await;
    let u = Principal::user("u");
    let first = ns[0].submit(&u, chat(&ns[1], 1000), None).unwrap();
    until("first delivered", 60, || {
        (ns[0].message(&first.id)?.state == Lifecycle::Delivered).then_some(())
    })
    .await;
    ns[0].submit(&u, chat(&ns[1], 1001), None).unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let mut sos = chat(&ns[1], 60);
    sos.class = MessageClass::Sos;
    ns[0].submit(&u, sos, None).unwrap();
    until("SOS delivered", 60, || received(&ns[1], 60).then_some(())).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(
        !received(&ns[1], 1001),
        "the second long message should wait for budget"
    );
    let q = ns[0].links()[0].queue;
    assert_eq!(q.duty_permille, 5);
    assert_eq!(q.air_budget_ms, 18_000);
    assert!(q.air_used_ms <= q.air_budget_ms, "{q:?}");
    assert!(q.air_used_ms > 10_000, "{q:?}");
    let c = counters(&ns[0]);
    assert!(c["held_for_airtime"].as_u64().unwrap() >= 1, "{c}");
    let st = ns[0].forwarder_status();
    assert_eq!(st["links"][0]["queue"]["air_budget_ms"], 18_000);
    for n in ns {
        n.shutdown();
    }
}

/// Issue 61: five idle nodes at 1200 bit/s no longer fill the channel with hellos. Each
/// pair opens its contact with about a hello each way; after that, refreshes go to
/// everyone on an airtime budget (minutes apart at this rate), instead of to each
/// neighbour every 30 s, so a minute later the channel is nearly quiet. Before, five
/// idle nodes sent 177 hellos in 180 s and kept the channel 72 % busy.
#[tokio::test(flavor = "multi_thread")]
async fn five_idle_nodes_leave_the_channel_mostly_free() {
    let (ns, log) = nodes(5, lossless()).await;
    until("contacts", 60, || {
        ns.iter().all(|n| open_contacts(n) == 4).then_some(())
    })
    .await;
    // Let the last answers of the opening go out, then watch a minute.
    tokio::time::sleep(Duration::from_secs(30)).await;
    let opening = log.lock().unwrap().len();
    let t0 = Instant::now();
    tokio::time::sleep(Duration::from_secs(60)).await;
    let elapsed = u64::try_from(t0.elapsed().as_millis()).unwrap();
    let log = log.lock().unwrap();
    let hellos = |from: usize| log[from..].iter().filter(|e| e.kind == K_HELLO).count();
    assert!(hellos(0) <= 40, "{} hellos to open 10 contacts", hellos(0));
    let busy: u64 = log[opening..].iter().map(|e| e.air_ms).sum();
    assert!(
        busy * 100 / elapsed < 5,
        "channel busy {busy} ms of {elapsed} once the contacts were open ({} hellos)",
        hellos(opening)
    );
    assert!(
        ns.iter().all(|n| open_contacts(n) == 4),
        "contacts stay open"
    );
    // Stations heard by their idents were answered after a random delay (issue 64).
    for n in &ns {
        let c = counters(n);
        assert!(c["hellos_delayed"].as_u64().unwrap() >= 1, "{c}");
    }
    drop(log);
    for n in ns {
        n.shutdown();
    }
}

/// Issue 64: ten stations that meet on a channel greet each other with hellos to
/// everyone, not with one for each pair and direction (90 of them, still under way after
/// 90 s).
#[tokio::test(flavor = "multi_thread")]
async fn ten_stations_meet_with_few_hellos() {
    let (ns, log) = nodes(10, lossless()).await;
    until("contacts", 75, || {
        ns.iter().all(|n| open_contacts(n) == 9).then_some(())
    })
    .await;
    let hellos = log
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.kind == K_HELLO)
        .count();
    assert!(hellos <= 60, "{hellos} hellos to open 45 contacts");
    for n in &ns {
        let c = counters(n);
        assert!(c["hellos_to_everyone"].as_u64().unwrap() >= 1, "{c}");
        n.shutdown();
    }
}

/// Issue 64: six stations meet on a channel where hellos collide. A lost hello is asked
/// for again with one to everyone, so repeats do not keep the channel busy.
#[tokio::test(flavor = "multi_thread")]
async fn stations_meet_on_a_channel_with_collisions() {
    let medium = Medium {
        bps: BPS,
        sense_ms: 300,
    };
    let (ns, log) = nodes_on(6, lossless(), "", medium).await;
    // Chance decides who collides. In 60 runs it took 32 to 148 s and 36 to 75 frames.
    until("most contacts", 240, || {
        let open: usize = ns.iter().map(open_contacts).sum();
        (open >= 24).then_some(())
    })
    .await;
    let sent = log.lock().unwrap().len();
    assert!(sent <= 100, "{sent} frames for 24 of 30 contact sides");
    for n in &ns {
        n.shutdown();
    }
}

/// Issue 61: a station that cannot be heard (every frame it sends is lost) stops
/// greeting a neighbour it hears after a few hellos, instead of one every 3 s.
#[tokio::test(flavor = "multi_thread")]
async fn hellos_to_a_station_that_never_answers_back_off_and_stop() {
    let (ns, log) = nodes(
        2,
        Arc::new(|from, _, _, _| if from == 1 { Fate::Lost } else { Fate::Arrives }),
    )
    .await;
    // Opening hellos about 9 s apart at first, doubling: four in 100 s, where the old
    // fixed 3 s retry sent over thirty. The fifth and last comes later.
    tokio::time::sleep(Duration::from_secs(100)).await;
    let hellos = log
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.from == 1 && e.kind == K_HELLO)
        .count();
    assert!((1..=4).contains(&hellos), "{hellos} hellos from node 1");
    for n in ns {
        n.shutdown();
    }
}

/// Issue 65: when a piece of a fragmented bundle is lost, the receiver reports the
/// pieces it holds and only the missing one goes again. `lost` is the index of the
/// piece lost on its first send (4: the last, which the receiver notices by the pause).
async fn one_lost_piece_is_sent_again_alone(lost: usize) {
    let (ns, log) = nodes(
        2,
        Arc::new(move |from, kind, nth, _| {
            if from == 0 && kind == K_FRAG && nth == lost {
                Fate::Lost
            } else {
                Fate::Arrives
            }
        }),
    )
    .await;
    until("contacts", 60, || {
        (open_contacts(&ns[0]) == 1 && open_contacts(&ns[1]) == 1).then_some(())
    })
    .await;
    let rec = ns[0]
        .submit(&Principal::user("u"), chat(&ns[1], 1000), None)
        .unwrap();
    until("delivered and acked", 90, || {
        (received(&ns[1], 1000) && ns[0].message(&rec.id)?.state == Lifecycle::Delivered)
            .then_some(())
    })
    .await;
    let c = counters(&ns[0]);
    assert_eq!(c["bundle_resends"], 0, "{c}");
    assert_eq!(c["pieces_resent"], 1, "{c}");
    assert_eq!(counters(&ns[1])["piece_reports_sent"], 1);
    let pieces = log
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.from == 0 && e.kind == K_FRAG)
        .count();
    assert_eq!(pieces, 6, "five pieces and the lost one again");
    for n in ns {
        n.shutdown();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_piece_is_sent_again_alone() {
    one_lost_piece_is_sent_again_alone(2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_last_piece_is_sent_again_alone() {
    one_lost_piece_is_sent_again_alone(4).await;
}

/// Issue 78: a 1 kB message (several pieces) gets through when one frame in ten is
/// lost, idents, hellos, pieces and acks alike.
#[tokio::test(flavor = "multi_thread")]
async fn a_1kb_message_survives_ten_percent_frame_loss() {
    let (ns, log) = nodes(2, random_loss(10)).await;
    until("contact", 60, || (open_contacts(&ns[0]) == 1).then_some(())).await;
    ns[0]
        .submit(&Principal::user("alice"), chat(&ns[1], 1000), None)
        .unwrap();
    until("delivery", 150, || received(&ns[1], 1000).then_some(())).await;
    let log = log.lock().unwrap();
    let lost = log.iter().filter(|f| f.dropped).count();
    assert!(
        lost > 0,
        "the loss model lost nothing in {} frames",
        log.len()
    );
    drop(log);
    for n in &ns {
        n.shutdown();
    }
}

/// Issue 78: three stations sending at once on a channel whose carrier sense is late
/// (two that start within 60 ms of each other collide) all get their messages through.
#[tokio::test(flavor = "multi_thread")]
async fn messages_get_through_on_a_channel_with_collisions() {
    let medium = Medium {
        bps: BPS,
        sense_ms: 60,
    };
    let (ns, log) = nodes_on(3, lossless(), "", medium).await;
    until("contacts", 90, || {
        ns.iter().all(|n| open_contacts(n) == 2).then_some(())
    })
    .await;
    for i in 0..3 {
        ns[i]
            .submit(
                &Principal::user("alice"),
                chat(&ns[(i + 1) % 3], 300 + i),
                None,
            )
            .unwrap();
    }
    for i in 0..3 {
        until("delivery", 180, || {
            received(&ns[(i + 1) % 3], 300 + i).then_some(())
        })
        .await;
    }
    let log = log.lock().unwrap();
    eprintln!(
        "{} frames, {} collided",
        log.len(),
        log.iter().filter(|f| f.collided).count()
    );
    drop(log);
    for n in &ns {
        n.shutdown();
    }
}

/// Issue 72 against the channel: the airtime a node reports for its link is the
/// airtime it took on the channel, within the difference in framing estimates.
#[tokio::test(flavor = "multi_thread")]
async fn the_link_statistics_match_the_channel() {
    let (ns, log) = nodes(2, lossless()).await;
    until("contact", 60, || (open_contacts(&ns[0]) == 1).then_some(())).await;
    ns[0]
        .submit(&Principal::user("alice"), chat(&ns[1], 1000), None)
        .unwrap();
    until("delivery", 90, || received(&ns[1], 1000).then_some(())).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let reported = ns[0].forwarder_status()["links"][0]["stats"]["air_sent_ms"]["total"]
        .as_u64()
        .unwrap();
    let on_air: u64 = log
        .lock()
        .unwrap()
        .iter()
        .filter(|f| f.from == 0)
        .map(|f| f.air_ms)
        .sum();
    let diff = reported.abs_diff(on_air);
    assert!(
        diff * 5 <= on_air,
        "reported {reported} ms, channel {on_air} ms"
    );
    for n in &ns {
        n.shutdown();
    }
}

/// Issue 78: at 9600 bit/s five idle stations leave the channel nearly free.
#[tokio::test(flavor = "multi_thread")]
async fn five_idle_nodes_at_9600_bit_s_use_little_of_the_channel() {
    let medium = Medium {
        bps: 9600,
        sense_ms: 0,
    };
    let (ns, log) = nodes_on(5, lossless(), "", medium).await;
    until("contacts", 60, || {
        ns.iter().all(|n| open_contacts(n) == 4).then_some(())
    })
    .await;
    let t0 = Instant::now();
    let before: u64 = log.lock().unwrap().iter().map(|f| f.air_ms).sum();
    tokio::time::sleep(Duration::from_secs(30)).await;
    let used: u64 = log.lock().unwrap().iter().map(|f| f.air_ms).sum::<u64>() - before;
    let share = used as f64 / t0.elapsed().as_millis() as f64;
    assert!(share < 0.15, "idle channel {:.0} % busy", share * 100.0);
    for n in &ns {
        n.shutdown();
    }
}

/// A TNC that the node can leave and come back to: the port for the node, and the stream
/// for the simulated channel.
async fn lasting_tnc() -> (u16, tokio::net::TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let inner = tokio::net::TcpStream::connect(l.local_addr().unwrap());
    let mut inner = inner.await.unwrap();
    let channel = l.accept().await.unwrap().0;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut node, _)) = l.accept().await {
            let (mut node_rd, mut node_wr) = node.split();
            let (mut rd, mut wr) = inner.split();
            tokio::select! {
                _ = tokio::io::copy(&mut node_rd, &mut wr) => {}
                _ = tokio::io::copy(&mut rd, &mut node_wr) => {}
            }
        }
    });
    (port, channel)
}

/// Node 1 loses its side of the contact in a restart, of the whole node or only of its
/// radio's driver, while node 0 still counts the contact as open. With `ident_lost`,
/// node 0 misses the ident that node 1 sends when it is back. A message from node 0 must
/// get through all the same, and node 0 must hear that it did. Node 0 is a gateway, and
/// node 1 must list it again (a restarted node starts with an empty list).
async fn delivered_after_a_restart(whole_node: bool, ident_lost: bool) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (port_a, tnc_a) = lasting_tnc().await;
    let (port_b, tnc_b) = lasting_tnc().await;
    let losing = Arc::new(AtomicBool::new(false));
    let lose = losing.clone();
    let loss: Loss = Arc::new(move |from, kind, _, _| {
        if from == 1 && kind == K_IDENT && lose.load(Ordering::Relaxed) {
            Fate::Lost
        } else {
            Fate::Arrives
        }
    });
    let log = Arc::new(Mutex::new(Vec::new()));
    air(vec![tnc_a, tnc_b], log, loss, SLOW);
    let a = node_with_router(port_a, "", BPS, "gateway = true").await;
    let mut b = node_at(port_b, "", BPS).await;
    until("contacts", 60, || {
        (open_contacts(&a) == 1 && open_contacts(&b) == 1).then_some(())
    })
    .await;
    // Let the frames still on their way arrive.
    tokio::time::sleep(Duration::from_secs(5)).await;

    losing.store(ident_lost, Ordering::Relaxed);
    if whole_node {
        b.shutdown();
        tokio::time::sleep(Duration::from_secs(2)).await;
        b = Node::start(b.config(), registry(), None).await.unwrap();
    } else {
        let mut tnc = b.drivers()[0].config.clone();
        tnc.enabled = false.into();
        b.replace_driver("tnc", tnc.clone()).unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        tnc.enabled = true.into();
        b.replace_driver("tnc", tnc).unwrap();
    }
    tokio::time::sleep(Duration::from_secs(10)).await;
    losing.store(false, Ordering::Relaxed);
    assert_eq!(open_contacts(&a), 1, "node 0 noticed nothing");

    let rec = a
        .submit(&Principal::user("u"), chat(&b, 100), None)
        .unwrap();
    until("delivered and acked", 180, || {
        (received(&b, 100) && a.message(&rec.id)?.state == Lifecycle::Delivered).then_some(())
    })
    .await;
    until("node 1's contact", 60, || {
        (open_contacts(&b) == 1).then_some(())
    })
    .await;
    assert_eq!(b.forwarder_status()["gateways"][0]["peer"], a.node_id());
    a.shutdown();
    b.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_radio_still_knows_its_neighbours() {
    delivered_after_a_restart(false, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_nodes_ident_is_answered_with_a_key() {
    delivered_after_a_restart(true, false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_node_idents_again_when_an_unknown_station_writes_to_it() {
    delivered_after_a_restart(true, true).await;
}

/// Six short messages for one neighbour: the first goes on its own, the next four in a
/// batch and the last on its own, on the simulated channel with whatever `loss` drops.
/// Returns what went on air after the messages were submitted, and node 0's counters.
async fn six_messages(loss: Loss) -> (Vec<OnAir>, Value) {
    let (ns, log) = nodes(2, loss).await;
    until("contacts", 60, || {
        (open_contacts(&ns[0]) == 1 && open_contacts(&ns[1]) == 1).then_some(())
    })
    .await;
    let before = log.lock().unwrap().len();
    let ids: Vec<_> = (0..6)
        .map(|i| {
            let s = chat(&ns[1], 60 + i);
            ns[0].submit(&Principal::user("u"), s, None).unwrap().id
        })
        .collect();
    until("all delivered and acked", 120, || {
        ids.iter()
            .all(|id| ns[0].message(id).unwrap().state == Lifecycle::Delivered)
            .then_some(())
    })
    .await;
    for i in 0..6 {
        assert!(received(&ns[1], 60 + i));
    }
    let got = counters(&ns[1]);
    assert_eq!(got["delivered_here"], 6, "{got}");
    let c = counters(&ns[0]);
    assert_eq!(c["flights_given_up"], 0, "{c}");
    let air = log.lock().unwrap()[before..].to_vec();
    for n in ns {
        n.shutdown();
    }
    (air, c)
}

fn acks_from_1(air: &[OnAir]) -> usize {
    air.iter()
        .filter(|f| f.from == 1 && f.kind == K_ACK)
        .count()
}

/// Messages that wait for the same neighbour go in a batch, answered with one ack.
#[tokio::test(flavor = "multi_thread")]
async fn waiting_messages_share_an_ack() {
    let (air, c) = six_messages(lossless()).await;
    assert_eq!(acks_from_1(&air), 3, "{air:?}");
    assert_eq!(c["batches_sent"], 1, "{c}");
    assert_eq!(c["ack_timeouts"], 0, "{c}");
}

/// The ack for a batch is lost: only the batch's last piece goes again, and the ack with
/// it. Nothing is delivered twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_batch_ack_costs_one_piece_not_the_batch() {
    // Node 1's first ack is for the message that went on its own.
    let loss: Loss = Arc::new(|from, kind, nth, _| {
        if (from, kind, nth) == (1, K_ACK, 1) {
            Fate::Lost
        } else {
            Fate::Arrives
        }
    });
    let (air, c) = six_messages(loss).await;
    assert_eq!(c["ack_timeouts"], 1, "{c}");
    let lost = air.iter().position(|f| f.dropped).unwrap();
    let again = &air[lost + 1..];
    let next_ack = again
        .iter()
        .position(|f| f.from == 1 && f.kind == K_ACK)
        .unwrap();
    let pieces = again[..next_ack].iter().filter(|f| f.kind == K_FRAG);
    assert_eq!(pieces.count(), 1, "{air:?}");
}

/// A piece of a batch is lost: it alone goes again.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_piece_of_a_batch_goes_again_alone() {
    let loss: Loss = Arc::new(|from, kind, nth, _| {
        if (from, kind, nth) == (0, K_FRAG, 1) {
            Fate::Lost
        } else {
            Fate::Arrives
        }
    });
    let (_, c) = six_messages(loss).await;
    assert_eq!(c["pieces_resent"], 1, "{c}");
    assert_eq!(c["ack_timeouts"], 0, "{c}");
}

/// Messages for a neighbour that answers go to it alone: copies through the other
/// stations in range would only take the channel from it.
#[tokio::test(flavor = "multi_thread")]
async fn a_neighbour_that_answers_gets_its_messages_without_copies_to_others() {
    let (ns, _log) = nodes(3, lossless()).await;
    until("contacts", 90, || {
        ns.iter().all(|n| open_contacts(n) == 2).then_some(())
    })
    .await;
    let ids: Vec<_> = (0..3)
        .map(|i| {
            let s = chat(&ns[1], 60 + i);
            ns[0].submit(&Principal::user("u"), s, None).unwrap().id
        })
        .collect();
    until("all delivered and acked", 60, || {
        ids.iter()
            .all(|id| ns[0].message(id).unwrap().state == Lifecycle::Delivered)
            .then_some(())
    })
    .await;
    let c = counters(&ns[0]);
    assert_eq!(c["bundles_sent"], 3, "{c}");
    assert_eq!(counters(&ns[2])["stored_for_others"], 0);
    for n in ns {
        n.shutdown();
    }
}

/// Once the destination stops answering, another station gets a copy to carry.
#[tokio::test(flavor = "multi_thread")]
async fn a_neighbour_that_stops_answering_is_reached_through_others() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let silent = Arc::new(AtomicBool::new(false));
    let s = silent.clone();
    let loss: Loss = Arc::new(move |from, _, _, _| {
        if from == 1 && s.load(Ordering::Relaxed) {
            Fate::Lost
        } else {
            Fate::Arrives
        }
    });
    let (ns, _log) = nodes(3, loss).await;
    until("contacts", 90, || {
        ns.iter().all(|n| open_contacts(n) == 2).then_some(())
    })
    .await;
    silent.store(true, Ordering::Relaxed);
    ns[0]
        .submit(&Principal::user("u"), chat(&ns[1], 100), None)
        .unwrap();
    until("a copy at the third station", 90, || {
        (counters(&ns[2])["stored_for_others"] == 1).then_some(())
    })
    .await;
    assert_eq!(counters(&ns[0])["flights_given_up"], 1);
    for n in ns {
        n.shutdown();
    }
}

const K_BUNDLE: u8 = 3;
const K_SHARED: u8 = 12;

/// Four stations on one channel; the first has a message of `len` bytes for a station
/// that is not there. Returns what went on air until all three others carry it and the
/// first knows, and its counters.
async fn for_someone_far(len: usize, loss: Loss) -> (Vec<OnAir>, Value) {
    let (ns, log) = nodes(4, loss).await;
    until("contacts", 120, || {
        ns.iter().all(|n| open_contacts(n) == 3).then_some(())
    })
    .await;
    // The hellos that opened the contacts may still be under way.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let before = log.lock().unwrap().len();
    let mut s = chat(&ns[1], len);
    s.destination = Destination::Node {
        id: am_host::util::hex(&[9; 16]),
    };
    ns[0].submit(&Principal::user("u"), s, None).unwrap();
    until("all three carry it", 90, || {
        (ns[1..]
            .iter()
            .all(|n| counters(n)["stored_for_others"] == 1)
            && counters(&ns[0])["bundles_acked"] == 3)
            .then_some(())
    })
    .await;
    let c = counters(&ns[0]);
    let air = log.lock().unwrap()[before..].to_vec();
    for n in ns {
        n.shutdown();
    }
    (air, c)
}

fn sent_by_0(air: &[OnAir], kind: u8) -> usize {
    air.iter().filter(|f| f.from == 0 && f.kind == kind).count()
}

/// A message to carry for a station that is not in range goes on air once, and each of
/// the three neighbours answers.
#[tokio::test(flavor = "multi_thread")]
async fn one_frame_serves_several_neighbours() {
    let (air, c) = for_someone_far(40, lossless()).await;
    let sent = sent_by_0(&air, K_SHARED) + sent_by_0(&air, K_FRAG);
    assert!((1..=2).contains(&sent), "{air:?}");
    assert_eq!(sent_by_0(&air, K_BUNDLE), 0, "{air:?}");
    let acks = air.iter().filter(|f| f.kind == K_ACK).count();
    assert_eq!(acks, 3, "{air:?}");
    assert_eq!(c["shared_sent"], 1, "{c}");
    assert_eq!(c["bundles_sent"], 3, "{c}");
    assert_eq!(c["ack_timeouts"], 0, "{c}");
}

/// The same for a message longer than one frame: every neighbour joins the pieces.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_message_serves_several_neighbours_at_once() {
    let (air, c) = for_someone_far(500, lossless()).await;
    assert!(sent_by_0(&air, K_FRAG) <= 5, "{air:?}");
    assert_eq!(c["shared_sent"], 1, "{c}");
    assert_eq!(c["ack_timeouts"], 0, "{c}");
}

/// One neighbour's ack is lost: the message goes again to that neighbour alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_neighbour_that_did_not_answer_gets_the_message_on_its_own() {
    let lost = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // The third ack for it: a station named besides the addressed one.
    let loss: Loss = Arc::new(move |_, kind, _, _| {
        let n = lost.fetch_add(
            usize::from(kind == K_ACK),
            std::sync::atomic::Ordering::Relaxed,
        );
        if kind == K_ACK && n == 2 {
            Fate::Lost
        } else {
            Fate::Arrives
        }
    });
    let (_, c) = for_someone_far(40, loss).await;
    assert_eq!(c["shared_sent"], 1, "{c}");
    assert_eq!(c["ack_timeouts"], 1, "{c}");
    assert_eq!(c["bundle_resends"], 1, "{c}");
}
