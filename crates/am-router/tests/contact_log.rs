//! What the log says when a neighbour goes away.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::{Node, Registry};

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    /// The lines with `text` about `peer`.
    fn lines(&self, text: &str, peer: &str) -> Vec<String> {
        String::from_utf8_lossy(&self.0.lock().unwrap())
            .lines()
            .filter(|l| l.contains(text) && l.contains(&format!("peer={peer}")))
            .map(ToString::to_string)
            .collect()
    }
}

async fn node(media: &[String]) -> Node {
    let id = am_host::util::hex(&am_host::util::random_bytes::<8>());
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!("am-router-log-{id}"));
    std::fs::create_dir_all(&cfg.node.state_dir).unwrap();
    cfg.components.forwarder = ComponentRef {
        kind: "dtn".into(),
        config: toml::Table::new(),
    };
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    for (i, m) in media.iter().enumerate() {
        cfg.drivers.push(DriverConfig {
            name: format!("air{i}"),
            kind: "sim".into(),
            enabled: true.into(),
            config: toml::from_str(&format!("medium = '{m}'")).unwrap(),
        });
    }
    let mut r = Registry::with_builtins();
    am_router::register(&mut r);
    Node::start(cfg, r, None).await.unwrap()
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..400 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

/// A neighbour on two links that disappears: the links go one after the other, and the
/// router tries the second in between. That is one disconnect, logged once, with why.
#[tokio::test(flavor = "multi_thread")]
async fn a_neighbour_that_leaves_two_links_is_logged_once_with_the_reason() {
    let log = Log::default();
    let to = log.clone();
    tracing_subscriber::fmt()
        .with_env_filter("am_router=debug")
        .with_ansi(false)
        .with_writer(move || to.clone())
        .init();
    let run = am_host::util::hex(&am_host::util::random_bytes::<4>());
    let media = [format!("one-{run}"), format!("two-{run}")];
    let a = node(&media).await;
    let b = node(&media).await;
    let peer = b.node_id().to_string();
    until("contact", || !log.lines("contact open", &peer).is_empty()).await;
    // Both links have carried something from the peer.
    tokio::time::sleep(Duration::from_secs(2)).await;
    b.shutdown();
    b.drivers_stopped().await;

    let opened = log.lines("contact open", &peer).pop().unwrap();
    let (first, second) = if opened.contains("link=air0/") {
        ("air0", "air1")
    } else {
        ("air1", "air0")
    };
    a.remove_driver(first).unwrap();
    until("the close", || {
        !log.lines("contact closed", &peer).is_empty()
    })
    .await;
    a.remove_driver(second).unwrap();
    // The attempt on the second link ends quietly.
    until("the attempt's end", || {
        !log.lines("never opened", &peer).is_empty()
    })
    .await;

    let closed = log.lines("contact closed", &peer);
    assert_eq!(closed.len(), 1, "{closed:?}");
    assert!(closed[0].contains(&format!("link={first}/")), "{closed:?}");
    assert!(
        closed[0].contains("reason=\"its driver was stopped or restarted here\""),
        "{closed:?}"
    );
    a.shutdown();
}
