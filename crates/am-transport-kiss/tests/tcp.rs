//! A fake TNC on TCP: frames from the mesh arrive as KISS, and KISS from the TNC reaches
//! the forwarder.

use std::time::Duration;

use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::{Node, Registry};
use am_transport_kiss::{ax25, kiss};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn node(port: u16, profile: &str, callsign: Option<&str>) -> Node {
    node_with(port, profile, callsign, "").await
}

async fn node_with(port: u16, profile: &str, callsign: Option<&str>, extra: &str) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-kiss-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    // These tests are about callsigns and frequencies, not about who wrote the message.
    cfg.operator.third_party = am_host::config::ThirdPartyTraffic::Always;
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    cfg.components.forwarder = ComponentRef {
        kind: "flood-test".into(),
        config: toml::Table::new(),
    };
    let call = callsign
        .map(|c| format!("callsign = '{c}'\n"))
        .unwrap_or_default();
    let config: toml::Table = toml::from_str(&format!("profile = '{profile}'\n{call}mtu = 1024\nlink = {{ type = 'tcp', address = '127.0.0.1:{port}' }}\n{extra}")).unwrap();
    cfg.drivers.push(DriverConfig {
        name: "tnc".into(),
        kind: "kiss".into(),
        enabled: true.into(),
        config,
    });
    let mut reg = Registry::with_builtins();
    am_transport_kiss::register(&mut reg);
    Node::start(cfg, reg, None).await.unwrap()
}

async fn wait_link(n: &Node) {
    for _ in 0..200 {
        if !n.links().is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no link: {:?}", n.drivers());
}

#[tokio::test]
async fn reference_node_profile_transmits_raw_frames() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let n = node(port, "reference-node", None).await;
    let (mut tnc, _) = l.accept().await.unwrap();
    wait_link(&n).await;
    let link = &n.links()[0];
    assert!(link.envelope.may_transmit, "{:?}", link.envelope);
    let sub: am_host::Submission = serde_json::from_str(
        r#"{"class":"chat","destination":{"kind":"channel","name":"x"},"body":"hi"}"#,
    )
    .unwrap();
    n.submit(&am_host::Principal::user("u"), sub, None).unwrap();
    let mut buf = vec![0; 4096];
    let got = tokio::time::timeout(Duration::from_secs(2), tnc.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let frames = kiss::Decoder::new(1024).feed(&buf[..got]);
    assert_eq!(frames.len(), 1);
    assert!(am_host::wire::TestBundle::decode(&frames[0].1).is_some());
    n.shutdown();
}

#[tokio::test]
async fn amateur_tnc_cannot_transmit_outside_amateur_mode_and_filters_foreign_frames() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let n = node(port, "amateur-tnc", Some("EA4XX")).await;
    let (mut tnc, _) = l.accept().await.unwrap();
    wait_link(&n).await;
    let env = &n.links()[0].envelope;
    assert!(
        !env.may_transmit && env.may_receive && !env.allows_encrypted,
        "{env:?}"
    );

    let mut ev = n.subscribe();
    let sub: am_host::Submission = serde_json::from_str(
        r#"{"class":"chat","destination":{"kind":"channel","name":"net"},"body":"cq"}"#,
    )
    .unwrap();
    let bundle = am_host::wire::TestBundle {
        id: am_host::MessageId::random(),
        source_node: "ff".repeat(16),
        sender_name: None,
        message: sub,
        created_ms: 0,
        hops_left: 1,
    };
    let src = ax25::Address::parse("EA4YY").unwrap();
    let mut foreign = ax25::encode_ui(&src, b"not ours");
    foreign[0] = b'B' << 1;
    tnc.write_all(&kiss::encode(0, &foreign)).await.unwrap();
    tnc.write_all(&kiss::encode(0, &ax25::encode_ui(&src, &bundle.encode())))
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(am_host::NodeEvent::Message { record }) = ev.recv().await {
                return record;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(got.message.body, "cq");
    n.shutdown();
}

/// A fake rigctld answering `f` with the shared dial and `m` with FM.
fn fake_rigctld(dial: std::sync::Arc<std::sync::atomic::AtomicU64>) -> u16 {
    use std::io::{BufRead, BufReader, Write};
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
                    let out = match line.trim() {
                        "f" => format!("{}\n", dial.load(std::sync::atomic::Ordering::SeqCst)),
                        "m" => "FM\n15000\n".to_string(),
                        _ => "RPRT 0\n".to_string(),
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

#[tokio::test]
async fn rig_read_back_holds_frames_while_off_frequency() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let dial = std::sync::Arc::new(AtomicU64::new(868_300_000));
    let rig_port = fake_rigctld(dial.clone());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let extra = format!(
        "frequency_hz = 869525000\n[rig]\nkind = 'rigctld'\naddress = '127.0.0.1:{rig_port}'\nmodes = ['FM']\nsignal_hz = [-8000, 8000]\n"
    );
    let n = node_with(port, "reference-node", None, &extra).await;
    let (mut tnc, _) = l.accept().await.unwrap();
    wait_link(&n).await;
    let env = n.links()[0].envelope.clone();
    assert!(
        !env.may_transmit && env.reasons[0].contains("no region"),
        "{env:?}"
    );
    n.set_region(Some(am_host::frequencies::Region::Cept));
    assert!(n.links()[0].envelope.may_transmit);
    let send = |body: &str| {
        let sub: am_host::Submission = serde_json::from_str(&format!(
            r#"{{"class":"chat","destination":{{"kind":"channel","name":"x"}},"body":"{body}"}}"#
        ))
        .unwrap();
        n.submit(&am_host::Principal::user("u"), sub, None).unwrap();
    };
    // Someone turned the dial to another frequency: nothing goes out.
    send("one");
    let mut buf = vec![0; 4096];
    assert!(
        tokio::time::timeout(Duration::from_millis(800), tnc.read(&mut buf))
            .await
            .is_err(),
        "transmitted while off frequency"
    );
    assert!(
        n.drivers()
            .iter()
            .any(|d| d.status.detail.contains("not transmitting")),
        "{:?}",
        n.drivers()
    );
    // Back on frequency: the next frame goes out.
    dial.store(869_525_050, Ordering::SeqCst);
    send("two");
    let got = tokio::time::timeout(Duration::from_secs(2), tnc.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let frames = kiss::Decoder::new(1024).feed(&buf[..got]);
    assert!(!frames.is_empty());
    n.shutdown();
}

/// `tune` with `set_mode` puts the radio in the mode, then on the frequency.
#[tokio::test]
async fn tuning_sets_the_mode_first() {
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let rig_port = stuck_rigctld(log.clone());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let extra = format!(
        "frequency_hz = 14100500\nradio_type = 'hf-control'\n[rig]\nkind = 'rigctld'\naddress = '127.0.0.1:{rig_port}'\ntune = true\nset_mode = 'PKTUSB'\nmodes = ['PKTUSB']\n"
    );
    let n = node_with(port, "amateur-tnc", None, &extra).await;
    let _tnc = l.accept().await.unwrap();
    wait_link(&n).await;
    let sent: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.starts_with("M ") || c.starts_with("F "))
        .cloned()
        .collect();
    assert_eq!(sent, ["M PKTUSB 0", "F 14100500"]);
    n.shutdown();
}

/// Without rig control the whole signal is still checked against the frequency table.
#[tokio::test]
async fn the_whole_signal_must_be_inside_the_range() {
    for (half, fits) in [(62_500, true), (200_000, false)] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let extra = format!("frequency_hz = 869525000\nsignal_hz = [-{half}, {half}]\n");
        let n = node_with(port, "reference-node", None, &extra).await;
        let _tnc = l.accept().await.unwrap();
        wait_link(&n).await;
        n.set_region(Some(am_host::frequencies::Region::Cept));
        assert_eq!(n.links()[0].envelope.may_transmit, fits);
        n.shutdown();
    }
}

/// A fake rigctld on 144.800 MHz whose PTT reads keyed until it is told `T 0`; the
/// commands it got are logged.
fn stuck_rigctld(log: std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> u16 {
    use std::io::{BufRead, BufReader, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let keyed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { break };
            let (log, keyed) = (log.clone(), keyed.clone());
            std::thread::spawn(move || {
                let mut w = s.try_clone().unwrap();
                for line in BufReader::new(s).lines() {
                    let Ok(line) = line else { break };
                    let line = line.trim().to_string();
                    log.lock().unwrap().push(line.clone());
                    let out = match line.as_str() {
                        "f" => "144800000\n".to_string(),
                        "m" => "FM\n15000\n".to_string(),
                        "t" => format!(
                            "{}\n",
                            u8::from(keyed.load(std::sync::atomic::Ordering::SeqCst))
                        ),
                        "T 0" => {
                            keyed.store(false, std::sync::atomic::Ordering::SeqCst);
                            "RPRT 0\n".to_string()
                        }
                        _ => "RPRT 0\n".to_string(),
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

/// Issue 76: a transmitter that stays keyed is unkeyed by the watchdog, the link stops
/// transmitting, and the operator sees why.
#[tokio::test(flavor = "multi_thread")]
async fn the_watchdog_unkeys_a_stuck_transmitter() {
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let rig = stuck_rigctld(log.clone());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let n = node_with(
        port,
        "amateur-tnc",
        Some("EA4XX"),
        &format!(
            "frequency_hz = 144_800_000\n[rig]\nkind = 'rigctld'\naddress = '127.0.0.1:{rig}'\nmax_keyed_s = 2\n"
        ),
    )
    .await;
    let (_tnc, _) = l.accept().await.unwrap();
    wait_link(&n).await;
    let mut tripped = false;
    for _ in 0..100 {
        let d = &n.drivers()[0].status;
        if d.state == am_host::driver::DriverState::Failed && d.detail.contains("stuck keyed") {
            tripped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(tripped, "{:?}", n.drivers()[0].status);
    assert!(log.lock().unwrap().iter().any(|c| c == "T 0"));
    n.shutdown();
}

/// Issue 76: without rig control the operator is told the frequency is not verified.
#[tokio::test]
async fn no_rig_is_flagged() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let n = node_with(
        port,
        "amateur-tnc",
        Some("EA4XX"),
        "frequency_hz = 144_800_000\n",
    )
    .await;
    let _ = l.accept().await.unwrap();
    wait_link(&n).await;
    let mut flagged = false;
    for _ in 0..100 {
        if n.drivers()[0].status.detail.contains("not verified") {
            flagged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(flagged, "{:?}", n.drivers()[0].status);
    n.shutdown();
}

/// Frames the fake TNC got within `ms`, as (AX.25 source, info).
async fn tnc_frames(tnc: &mut tokio::net::TcpStream, ms: u64) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut dec = kiss::Decoder::new(4096);
    let mut buf = vec![0; 8192];
    let until = tokio::time::Instant::now() + Duration::from_millis(ms);
    while let Ok(Ok(n)) = tokio::time::timeout_at(until, tnc.read(&mut buf)).await {
        if n == 0 {
            break;
        }
        for (_, f) in dec.feed(&buf[..n]) {
            if let Some((src, info)) = ax25::decode_ui(&f) {
                out.push((src.to_string(), info.to_vec()));
            } else if f.len() >= 16 {
                // Not to AEGIS (an ID frame): read the source address by hand.
                let call: String = f[7..13].iter().map(|b| char::from(b >> 1)).collect();
                out.push((call.trim_end().to_string(), f[16..].to_vec()));
            }
        }
    }
    out
}

async fn amateur_node(port: u16, extra: &str, operator: &str) -> Node {
    let n = node_with(
        port,
        "amateur-tnc",
        None,
        &format!("frequency_hz = 144_800_000\n{extra}"),
    )
    .await;
    n.enable_amateur(operator, true, "licensed").unwrap();
    n.set_attended(true);
    n
}

fn chat() -> am_host::Submission {
    serde_json::from_str(
        r#"{"class":"chat","destination":{"kind":"channel","name":"net"},"body":"cq"}"#,
    )
    .unwrap()
}

/// Issue 75: the on-air callsign is the operator's, with the driver's SSID. A callsign in
/// the driver's own settings, from an earlier version, gives only its SSID.
#[tokio::test]
async fn the_operator_callsign_goes_on_air() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let n = amateur_node(port, "ssid = 7\n", "ea4xx").await;
    let (mut tnc, _) = l.accept().await.unwrap();
    wait_link(&n).await;
    assert!(
        n.links()[0].envelope.may_transmit,
        "{:?}",
        n.links()[0].envelope
    );
    n.submit(&am_host::Principal::user("u"), chat(), None)
        .unwrap();
    let got = tnc_frames(&mut tnc, 1500).await;
    assert!(!got.is_empty());
    assert!(got.iter().all(|(src, _)| src == "EA4XX-7"), "{got:?}");
    n.shutdown();

    // A driver callsign from before the operator's changed.
    let n = node_with(
        port,
        "amateur-tnc",
        Some("EA4YY-3"),
        "frequency_hz = 144_800_000\n",
    )
    .await;
    n.enable_amateur("EA4XX", true, "licensed").unwrap();
    n.set_attended(true);
    let (mut tnc, _) = l.accept().await.unwrap();
    wait_link(&n).await;
    n.submit(&am_host::Principal::user("u"), chat(), None)
        .unwrap();
    let got = tnc_frames(&mut tnc, 1500).await;
    assert!(!got.is_empty());
    assert!(got.iter().all(|(src, _)| src == "EA4XX-3"), "{got:?}");
    n.shutdown();
}

/// Issue 75: a portable callsign that AX.25 cannot carry goes out in full in a
/// plain-text identification frame before the first transmission.
#[tokio::test]
async fn a_portable_callsign_is_sent_in_an_id_frame() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let n = amateur_node(port, "", "EA/W1ABC").await;
    let (mut tnc, _) = l.accept().await.unwrap();
    wait_link(&n).await;
    n.submit(&am_host::Principal::user("u"), chat(), None)
        .unwrap();
    let got = tnc_frames(&mut tnc, 2500).await;
    assert!(got.len() >= 2, "{got:?}");
    assert_eq!(got[0], ("W1ABC".to_string(), b"DE EA/W1ABC".to_vec()));
    assert!(got[1..].iter().all(|(src, _)| src == "W1ABC"));
    assert_eq!(
        got.iter().filter(|(_, i)| i.starts_with(b"DE ")).count(),
        1,
        "one ID frame, not one per frame"
    );

    // The operator changes the callsign: the next transmission identifies with the new one.
    n.enable_amateur("EA8/W1ABC/P", true, "licensed").unwrap();
    n.submit(&am_host::Principal::user("u"), chat(), None)
        .unwrap();
    let got = tnc_frames(&mut tnc, 2500).await;
    assert_eq!(got[0], ("W1ABC".to_string(), b"DE EA8/W1ABC/P".to_vec()));
    n.shutdown();
}

/// A fake rigctld with its dial on 14.105 MHz.
fn hf_rigctld() -> u16 {
    use std::io::{BufRead, BufReader, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { break };
            std::thread::spawn(move || {
                let mut w = s.try_clone().unwrap();
                for line in BufReader::new(s).lines() {
                    let Ok(line) = line else { break };
                    let out = match line.trim() {
                        "f" => "14105000\n",
                        "m" => "PKTUSB\n3000\n",
                        "t" => "0\n",
                        _ => "RPRT 0\n",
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

/// An HF radio without segments of its own follows the profile's frequency table: with
/// the operator's choice of full unattended operation it transmits there unattended, and
/// stops when the operator switches the range off.
#[tokio::test(flavor = "multi_thread")]
async fn hf_follows_the_frequency_table_unattended() {
    use am_host::frequencies::ProfileFrequencies;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let n = node_with(
        port,
        "amateur-tnc",
        None,
        &format!(
            "frequency_hz = 14_105_000\n[rig]\nkind = 'rigctld'\naddress = '127.0.0.1:{}'\nsignal_hz = [300, 2700]\n",
            hf_rigctld()
        ),
    )
    .await;
    n.enable_amateur("EA4XX", true, "licensed").unwrap();
    let (mut tnc, _) = l.accept().await.unwrap();
    wait_link(&n).await;
    assert!(!n.links()[0].envelope.may_transmit, "off by default");
    let link = n.links()[0].id.clone();
    n.set_unattended(Some(&link), am_host::config::UnattendedMode::Full)
        .unwrap();
    let env = n.links()[0].envelope.clone();
    assert!(env.may_transmit, "{env:?}");
    n.submit(&am_host::Principal::user("u"), chat(), None)
        .unwrap();
    assert!(!tnc_frames(&mut tnc, 1500).await.is_empty());

    let off = ProfileFrequencies {
        aegis: [("am-20m".to_string(), false)].into(),
        ..Default::default()
    };
    n.set_frequencies("licensed", off).unwrap();
    let env = n.links()[0].envelope.clone();
    assert!(
        !env.may_transmit && env.reasons[0].contains("14.105 MHz"),
        "{env:?}"
    );
    n.set_frequencies("licensed", ProfileFrequencies::default())
        .unwrap();
    assert!(n.links()[0].envelope.may_transmit);
    assert!(n.config().mode.frequencies.is_empty());
    n.shutdown();
}
