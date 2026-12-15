//! A fake TNC on TCP: frames from the mesh arrive as KISS, and KISS from the TNC reaches
//! the forwarder.

use std::time::Duration;

use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::{Node, Registry};
use am_transport_kiss::{ax25, kiss};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn node(port: u16, profile: &str, callsign: Option<&str>) -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-kiss-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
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
    let config: toml::Table = toml::from_str(&format!("profile = '{profile}'\n{call}mtu = 1024\nlink = {{ type = 'tcp', address = '127.0.0.1:{port}' }}")).unwrap();
    cfg.drivers.push(DriverConfig {
        name: "tnc".into(),
        kind: "kiss".into(),
        enabled: true,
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
