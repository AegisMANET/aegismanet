//! The clients against small fake `rigctld` and FLRig servers on loopback.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use am_rig::{check_dial, DialPlan, Flrig, Refusal, Rig, Rigctld, Segment};

const T: Duration = Duration::from_secs(5);

#[derive(Default)]
struct State {
    hz: u64,
    mode: String,
    ptt: bool,
}

/// A fake `rigctld` speaking the default (non-extended) protocol to one client.
fn fake_rigctld(state: Arc<Mutex<State>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut w = s.try_clone().unwrap();
        for line in BufReader::new(s).lines() {
            let line = line.unwrap();
            let mut st = state.lock().unwrap();
            let mut parts = line.split_whitespace();
            let out = match (parts.next(), parts.next()) {
                (Some("f"), None) => format!("{}\n", st.hz),
                (Some("m"), None) => format!("{}\n2400\n", st.mode),
                (Some("F"), Some(v)) => match v.parse() {
                    Ok(hz) if hz < 30_000_000 => {
                        st.hz = hz;
                        "RPRT 0\n".into()
                    }
                    // Out of the fake rig's range.
                    _ => "RPRT -1\n".into(),
                },
                (Some("T"), Some(v)) => {
                    st.ptt = v == "1";
                    "RPRT 0\n".into()
                }
                _ => "RPRT -11\n".into(),
            };
            w.write_all(out.as_bytes()).unwrap();
        }
    });
    port
}

/// A fake FLRig answering one XML-RPC call per connection.
fn fake_flrig(state: Arc<Mutex<State>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut len = 0;
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                if h == "\r\n" {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let body = String::from_utf8(body).unwrap();
            let arg = |t: &str| {
                let (_, rest) = body.split_once(&format!("<{t}>")).unwrap();
                rest.split_once('<').unwrap().0.to_string()
            };
            let mut st = state.lock().unwrap();
            let value = if body.contains("rig.get_vfo") {
                format!("<string>{}</string>", st.hz)
            } else if body.contains("rig.get_mode") {
                st.mode.clone()
            } else if body.contains("rig.set_vfo") {
                st.hz = arg("double").parse::<f64>().unwrap() as u64;
                "<i4>0</i4>".into()
            } else if body.contains("rig.set_ptt") {
                st.ptt = arg("i4") == "1";
                "<i4>0</i4>".into()
            } else {
                String::new()
            };
            let xml = if value.is_empty() {
                "<?xml version=\"1.0\"?><methodResponse><fault><value><struct><member><name>faultString</name><value><string>unknown method</string></value></member></struct></value></fault></methodResponse>".to_string()
            } else {
                format!("<?xml version=\"1.0\"?><methodResponse><params><param><value>{value}</value></param></params></methodResponse>")
            };
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n\r\n{xml}",
                xml.len()
            );
        }
    });
    port
}

fn plan(dial_hz: u64) -> DialPlan {
    DialPlan {
        dial_hz,
        tolerance_hz: 10,
        signal_hz: (300, 2_700),
        modes: vec!["PKTUSB".into()],
        allowed: vec![Segment {
            low_hz: 14_101_000,
            high_hz: 14_112_000,
        }],
    }
}

/// Tune, read back, key and unkey, and check refusals through any rig.
fn exercise(rig: &mut dyn Rig, state: &Mutex<State>) {
    rig.set_frequency(14_105_000).unwrap();
    assert_eq!(rig.frequency().unwrap(), 14_105_000);
    assert_eq!(rig.mode().unwrap(), "PKTUSB");
    assert_eq!(check_dial(rig, &plan(14_105_000)), Ok(14_105_000));
    rig.set_ptt(true).unwrap();
    assert!(state.lock().unwrap().ptt);
    rig.set_ptt(false).unwrap();
    assert!(!state.lock().unwrap().ptt);

    // Someone turned the dial on the front panel: the read-back refuses.
    state.lock().unwrap().hz = 14_070_000;
    assert_eq!(
        check_dial(rig, &plan(14_105_000)),
        Err(Refusal::OffFrequency {
            expected_hz: 14_105_000,
            actual_hz: 14_070_000
        })
    );
    // The mode changed to voice: refused too.
    state.lock().unwrap().hz = 14_105_000;
    state.lock().unwrap().mode = "LSB".into();
    assert_eq!(
        check_dial(rig, &plan(14_105_000)),
        Err(Refusal::WrongMode("LSB".into()))
    );
}

#[test]
fn rigctld_client() {
    let state = Arc::new(Mutex::new(State {
        mode: "PKTUSB".into(),
        ..State::default()
    }));
    let port = fake_rigctld(state.clone());
    let mut rig = Rigctld::connect(("127.0.0.1", port), T).unwrap();
    exercise(&mut rig, &state);
    // An error status from rigctld is reported, not ignored.
    assert!(rig.set_frequency(144_800_000).is_err());
}

#[test]
fn flrig_client() {
    let state = Arc::new(Mutex::new(State {
        mode: "PKTUSB".into(),
        ..State::default()
    }));
    let port = fake_flrig(state.clone());
    let mut rig = Flrig::new(("127.0.0.1", port), T).unwrap();
    exercise(&mut rig, &state);
}

#[test]
fn nothing_listening_refuses_to_transmit() {
    // Bind then drop, so the port is very likely closed.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut rig = Flrig::new(("127.0.0.1", port), T).unwrap();
    assert!(matches!(
        check_dial(&mut rig, &plan(14_105_000)),
        Err(Refusal::Unreadable(_))
    ));
}
