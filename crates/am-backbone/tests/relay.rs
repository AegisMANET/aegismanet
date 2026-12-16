//! Two gateways that know only each other's relay.

use std::time::Duration;

use am_backbone::{Backbone, Config, Frame};
use am_catalog::Endpoint;

#[tokio::test(flavor = "multi_thread")]
async fn gateways_meet_through_a_relay() {
    let (_map, url, _server) = iroh::test_utils::run_relay_server().await.unwrap();
    let relay = url.to_string().trim_end_matches('/').to_owned();
    let cfg = |n: u8| {
        let mut c = Config::new([n; 32]);
        c.port = 0;
        c.port_mapping = false;
        c.loopback_only = true;
        c.relays = vec![relay.clone()];
        c.insecure_relay_tls = true;
        c
    };
    let a = Backbone::start(cfg(11)).await.unwrap();
    let b = Backbone::start(cfg(12)).await.unwrap();
    // Wait until B holds its relay connection.
    let t0 = tokio::time::Instant::now();
    while !b.relay_connected() {
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "relay never connected"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(b
        .candidates()
        .iter()
        .any(|e| matches!(e, Endpoint::Relay(_))));
    // A is given only B's relay, no address.
    a.send(
        &b.key(),
        &[Endpoint::Relay(relay.clone())],
        &Frame::Bundle(b"via relay".to_vec()),
    )
    .await
    .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(10), b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.frame, Frame::Bundle(b"via relay".to_vec()));
    a.close().await;
    b.close().await;
}
