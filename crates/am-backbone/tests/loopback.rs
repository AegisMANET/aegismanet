//! Two gateways on one machine, over loopback.

use std::net::SocketAddr;
use std::time::Duration;

use am_backbone::{reach, Backbone, Config, Frame, Inbound, RendezvousRequest};
use am_catalog::{Endpoint, Reach};

fn cfg(n: u8) -> Config {
    let mut c = Config::new([n; 32]);
    c.port = 0;
    c.port_mapping = false;
    c.loopback_only = true;
    c
}

fn direct(b: &Backbone) -> Vec<Endpoint> {
    b.bound().into_iter().map(Endpoint::Direct).collect()
}

async fn recv(b: &Backbone) -> Inbound {
    tokio::time::timeout(Duration::from_secs(10), b.recv())
        .await
        .expect("frame in time")
        .expect("open")
}

#[tokio::test(flavor = "multi_thread")]
async fn frames_go_both_ways_without_relays() {
    let a = Backbone::start(cfg(1)).await.unwrap();
    let b = Backbone::start(cfg(2)).await.unwrap();
    a.send(&b.key(), &direct(&b), &Frame::Bundle(b"hello".to_vec()))
        .await
        .unwrap();
    let got = recv(&b).await;
    assert_eq!(got.from, a.key());
    assert_eq!(got.frame, Frame::Bundle(b"hello".to_vec()));
    // B answers on the connection A opened, without knowing A's addresses.
    b.send(&a.key(), &[], &Frame::Sync(b"fp".to_vec()))
        .await
        .unwrap();
    let got = recv(&a).await;
    assert_eq!(got.from, b.key());
    assert_eq!(got.frame, Frame::Sync(b"fp".to_vec()));
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn dial_back_confirms_only_addresses_that_answer() {
    let a = Backbone::start(cfg(3)).await.unwrap();
    let b = Backbone::start(cfg(4)).await.unwrap();
    let mut candidates = a.bound();
    // A port nobody listens on.
    let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    candidates.push(dead_addr);
    let ok = a
        .check_reach(&b.key(), &direct(&b), &candidates)
        .await
        .unwrap();
    for x in a.bound() {
        assert!(ok.contains(&x), "{x} should answer: {ok:?}");
    }
    assert!(!ok.contains(&dead_addr));
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rendezvous_from_both_sides_connects() {
    let a = Backbone::start(cfg(5)).await.unwrap();
    let b = Backbone::start(cfg(6)).await.unwrap();
    let (ea, eb) = (direct(&a), direct(&b));
    let (ka, kb) = (a.key(), b.key());
    let (ra, rb) = tokio::join!(
        a.rendezvous(&kb, &eb, Duration::from_secs(20)),
        b.rendezvous(&ka, &ea, Duration::from_secs(20)),
    );
    ra.unwrap();
    rb.unwrap();
    assert!(a.connected(&kb) && b.connected(&ka));
    a.close().await;
    b.close().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rendezvous_requests_travel_as_frames() {
    let a = Backbone::start(cfg(7)).await.unwrap();
    let b = Backbone::start(cfg(8)).await.unwrap();
    let req = a.rendezvous_request([9; 32], 1_000, 600);
    assert!(req.verify());
    a.send(&b.key(), &direct(&b), &Frame::Rendezvous(req.clone()))
        .await
        .unwrap();
    let got = recv(&b).await;
    assert_eq!(got.frame, Frame::Rendezvous(req));
    a.close().await;
    b.close().await;
}

#[test]
fn frames_round_trip_and_requests_resist_tampering() {
    let req = RendezvousRequest::new(&[1; 32], [2; 32], 99);
    let frames = [
        Frame::Bundle(vec![1, 2, 3]),
        Frame::Sync(vec![]),
        Frame::DialBack {
            nonce: [7; 16],
            addr: "[2001:db8::7]:7400".parse().unwrap(),
        },
        Frame::Rendezvous(req.clone()),
    ];
    for f in frames {
        assert_eq!(Frame::decode(&f.encode()), Ok(f));
    }
    let mut bad = req;
    bad.until += 1;
    assert!(!bad.verify());
    assert!(Frame::decode(&[9]).is_err());
}

#[test]
fn reach_byte_from_a_check() {
    let v6: SocketAddr = "[2001:db8::7]:7400".parse().unwrap();
    let v4: SocketAddr = "203.0.113.5:7400".parse().unwrap();
    // IPv6 answered; IPv4 behind NAT; relay up.
    let r = reach(&[v6, v4], &[v6], &[], true);
    assert!(r.has(Reach::V6_OPEN) && r.has(Reach::V4_NAT) && r.has(Reach::RELAY));
    assert_eq!(r.rank(), 0);
    // IPv6 firewalled, IPv4 by port mapping.
    let r = reach(&[v6, v4], &[v4], &[v4], false);
    assert!(r.has(Reach::V6_FIREWALLED) && r.has(Reach::V4_MAPPED));
    // Nothing answered, no relay: rendezvous only.
    let r = reach(&[v6, v4], &[], &[], false);
    assert_eq!(r.rank(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_connection_says_why_once() {
    let a = Backbone::start(cfg(9)).await.unwrap();
    let b = Backbone::start(cfg(10)).await.unwrap();
    a.send(&b.key(), &direct(&b), &Frame::Bundle(b"hello".to_vec()))
        .await
        .unwrap();
    recv(&b).await;
    assert_eq!(a.lost_because(&b.key()), None);
    b.close().await;
    for _ in 0..100 {
        if !a.connected(&b.key()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!a.connected(&b.key()));
    let why = a.lost_because(&b.key()).expect("a reason");
    assert!(why.contains("closed"), "{why}");
    assert_eq!(a.lost_because(&b.key()), None);
    a.close().await;
}
