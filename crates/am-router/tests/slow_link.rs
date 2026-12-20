//! The live router over a slow radio channel that takes real airtime (issues 60 and 78).
//!
//! Each node runs the `kiss` driver against its own simulated TNC on a TCP socket. The
//! TNCs share one half-duplex channel with perfect carrier sense: a frame waits for the
//! channel, holds it for its key-up plus its bytes at the bit rate, and then reaches
//! every other TNC. Frames can be dropped on purpose to test recovery. This is kinder
//! than a real channel (no collisions, no noise), so a failure here is a real one.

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
    /// Frames still waiting in the sending TNC behind this one when it went on air.
    behind: usize,
    /// How long it held the channel, ms.
    air_ms: u64,
}

async fn node(tnc_port: u16, extra: &str) -> Node {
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
        config: toml::Table::new(),
    };
    let config: toml::Table = toml::from_str(&format!(
        "profile = 'reference-node'\nmtu = {MTU}\nbitrate_bps = {BPS}\n\
         link = {{ type = 'tcp', address = '127.0.0.1:{tnc_port}' }}\n{extra}"
    ))
    .unwrap();
    cfg.drivers.push(DriverConfig {
        name: "tnc".into(),
        kind: "kiss".into(),
        enabled: true,
        config,
    });
    let mut reg = Registry::with_builtins();
    am_transport_kiss::register(&mut reg);
    am_router::register(&mut reg);
    Node::start(cfg, reg, None).await.unwrap()
}

/// Start `n` nodes on one simulated channel.
async fn nodes(n: usize, loss: Loss) -> (Vec<Node>, Arc<Mutex<Vec<OnAir>>>) {
    nodes_with(n, loss, "").await
}

/// Start `n` nodes on one simulated channel, with more `kiss` driver settings.
async fn nodes_with(n: usize, loss: Loss, extra: &str) -> (Vec<Node>, Arc<Mutex<Vec<OnAir>>>) {
    let mut ns = Vec::new();
    let mut streams = Vec::new();
    for _ in 0..n {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ns.push(node(l.local_addr().unwrap().port(), extra).await);
        streams.push(l.accept().await.unwrap().0);
    }
    let log = Arc::new(Mutex::new(Vec::new()));
    air(streams, log.clone(), loss);
    (ns, log)
}

/// Router frame kind of a KISS data frame (port byte, then the router frame), without
/// the long-ids and sealed bits.
fn kind_of(kiss: &[u8]) -> u8 {
    kiss.get(4).map_or(0, |k| k & 0x3f)
}

fn air(streams: Vec<tokio::net::TcpStream>, log: Arc<Mutex<Vec<OnAir>>>, loss: Loss) {
    let channel = Arc::new(tokio::sync::Mutex::new(()));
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
        tokio::spawn(async move {
            let mut sent_of_kind = [0usize; 16];
            while let Some(f) = rx.recv().await {
                let guard = channel.lock().await;
                let behind = rx.len();
                let air_ms = TXDELAY_MS + (f.len() as u64 + 2) * 8 * 1000 / BPS;
                tokio::time::sleep(Duration::from_millis(air_ms)).await;
                drop(guard);
                let kind = kind_of(&f);
                let nth = sent_of_kind[usize::from(kind & 15)];
                sent_of_kind[usize::from(kind & 15)] += 1;
                let fate = loss(i, kind, nth, &f);
                log.lock().unwrap().push(OnAir {
                    from: i,
                    kind,
                    dropped: fate == Fate::Lost,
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
