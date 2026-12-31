//! Batches on radio channels: several bundles for one neighbour go out together and are
//! answered with one ack. A hand-driven station behind a simulated TNC plays the
//! neighbour, so that it can be one that does not read batches, answer each bundle
//! differently, or stay silent.

use std::time::Duration;

use am_host::auth::Principal;
use am_host::config::{ComponentRef, DriverConfig, NodeConfig};
use am_host::message::{Destination, MessageClass, Protection};
use am_host::{Lifecycle, MessageId, Node, Registry, Submission};
use am_router::wire::{
    short_id, AckStatus, Body, Directory, Enc, Frame, Seal, Sealing, WireBundle, WireHello,
};
use am_transport_kiss::kiss;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const SESSION: u32 = 7;
const MTU: usize = 240;

/// The stations the neighbour knows: itself and, once heard, the node.
struct Heard([Option<[u8; 32]>; 2]);

impl Directory for Heard {
    fn node(&self, short: u32) -> Option<[u8; 16]> {
        let mut ids = self.0.iter().flatten().map(am_crypto::node_id_of);
        ids.find(|id| short_id(id) == short)
    }
    fn key(&self, node: &[u8; 16]) -> Option<[u8; 32]> {
        let mut keys = self.0.iter().flatten();
        keys.find(|k| am_crypto::node_id_of(k) == *node).copied()
    }
}

struct Neighbour {
    key: am_crypto::NodeKey,
    heard: Heard,
    tnc: TcpStream,
    dec: kiss::Decoder,
    waiting: std::collections::VecDeque<Frame>,
    pieces: Vec<(u32, u16, u16, Vec<u8>)>,
    counter: u64,
}

impl Neighbour {
    async fn send(&mut self, body: Body) {
        let node = am_crypto::node_id_of(&self.heard.0[1].expect("the node was heard"));
        self.counter += 1;
        let sealing = Sealing {
            seal: Seal::Sign(&self.key),
            session: SESSION,
            counter: self.counter,
        };
        let frame = Frame {
            from: self.key.node_id(),
            to: node,
            body,
        };
        for f in frame.encode_for_sealed(MTU, 1, Enc::default(), Some(&sealing)) {
            self.tnc.write_all(&kiss::encode(0, &f)).await.unwrap();
        }
    }

    async fn hello(&mut self, batches: bool) {
        let public = Some(self.key.public());
        self.send(Body::Hello(WireHello {
            session: SESSION,
            public,
            batches,
            ..WireHello::default()
        }))
        .await;
    }

    async fn ack_batch(&mut self, num: u16, statuses: &[AckStatus]) {
        let node = am_crypto::node_id_of(&self.heard.0[1].expect("the node was heard"));
        self.send(Body::Ack {
            src: node,
            seq: u32::from(num),
            status: AckStatus::Batch,
            have: Some(statuses.iter().map(|s| s.code()).collect()),
            receipts: Vec::new(),
        })
        .await;
    }

    /// The next frame from the node.
    async fn next(&mut self) -> Frame {
        let mut buf = [0u8; 2048];
        loop {
            if let Some(f) = self.waiting.pop_front() {
                return f;
            }
            let n = tokio::time::timeout(Duration::from_secs(60), self.tnc.read(&mut buf))
                .await
                .expect("the node sends something")
                .unwrap();
            assert!(n > 0, "the node closed its TNC");
            for (_, data) in self.dec.feed(&buf[..n]) {
                let f = Frame::decode_with(&data, &self.heard).expect("a router frame");
                if let Body::Ident { public, .. } = &f.body {
                    self.heard.0[1] = Some(*public);
                }
                self.waiting.push_back(f);
            }
        }
    }

    /// The next bundles from the node: a batch's number, or `None` for one on its own.
    async fn bundles(&mut self) -> (Option<u16>, Vec<WireBundle>) {
        loop {
            let mut body = self.next().await.body;
            if let Body::Frag {
                msg,
                index,
                count,
                piece,
            } = body
            {
                self.pieces.retain(|p| p.0 == msg);
                self.pieces.push((msg, index, count, piece));
                if self.pieces.len() < usize::from(count) {
                    continue;
                }
                let whole: Vec<u8> = self.pieces.drain(..).flat_map(|p| p.3).collect();
                body = Frame::decode_with(&whole, &self.heard).unwrap().body;
            }
            match body {
                Body::Bundle(b) => return (None, vec![*b]),
                Body::Batch { num, bundles } => {
                    return (Some(num), bundles.into_iter().map(Result::unwrap).collect())
                }
                _ => {}
            }
        }
    }

    async fn ack(&mut self, b: &WireBundle) {
        self.send(Body::Ack {
            src: b.src(),
            seq: b.seq,
            status: AckStatus::Accepted,
            have: None,
            receipts: Vec::new(),
        })
        .await;
    }
}

/// A node on a 9600 bit/s radio link, and its one neighbour.
async fn node_and_neighbour(batches: bool, router: &str) -> (Node, Neighbour) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-batch-{}",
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
    cfg.drivers.push(DriverConfig {
        name: "tnc".into(),
        kind: "kiss".into(),
        enabled: true.into(),
        config: toml::from_str(&format!(
            "profile = 'reference-node'\nmtu = {MTU}\nbitrate_bps = 9600\nkeyup_ms = 50\n\
             link = {{ type = 'tcp', address = '127.0.0.1:{port}' }}"
        ))
        .unwrap(),
    });
    let mut reg = Registry::with_builtins();
    am_transport_kiss::register(&mut reg);
    am_router::register(&mut reg);
    let node = Node::start(cfg, reg, None).await.unwrap();
    let key = am_crypto::NodeKey::from_seed(&[42; 32]);
    let mut n = Neighbour {
        heard: Heard([Some(key.public()), None]),
        key,
        tnc: l.accept().await.unwrap().0,
        dec: kiss::Decoder::new(1024),
        waiting: std::collections::VecDeque::new(),
        pieces: Vec::new(),
        counter: 0,
    };
    while n.heard.0[1].is_none() {
        n.next().await;
    }
    n.hello(batches).await;
    until("contact", || {
        (node.forwarder_status()["contacts"][0]["state"] == "open").then_some(())
    })
    .await;
    assert_eq!(
        node.forwarder_status()["contacts"][0]["reads_batches"],
        batches
    );
    (node, n)
}

async fn until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..600 {
        if let Some(v) = f() {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out: {what}");
}

fn submit(node: &Node, to: &Neighbour, class: MessageClass, body: &str) -> MessageId {
    let s = Submission {
        class,
        priority: None,
        destination: Destination::Node {
            id: am_host::util::hex(&to.key.node_id()),
        },
        lifetime_s: None,
        protection: Protection::Signed,
        content_type: "text/plain; charset=utf-8".into(),
        body: body.into(),
        region: None,
    };
    node.submit(&Principal::user("u"), s, None).unwrap().id
}

fn delivered(node: &Node, id: &MessageId) -> bool {
    node.message(id).unwrap().state == Lifecycle::Delivered
}

/// Submit one message, and three more while it is on its way.
async fn one_then_three(node: &Node, n: &mut Neighbour) -> Vec<MessageId> {
    let mut ids = vec![submit(node, n, MessageClass::Chat, "first")];
    let (num, b) = n.bundles().await;
    assert_eq!((num, b.len()), (None, 1), "nothing else to send yet");
    for i in 0..3 {
        ids.push(submit(node, n, MessageClass::Chat, &format!("more {i}")));
    }
    n.ack(&b[0]).await;
    ids
}

/// The bundles that wait go together, and the one ack settles each on its own.
#[tokio::test(flavor = "multi_thread")]
async fn waiting_bundles_go_together_and_one_ack_settles_each() {
    let (node, mut n) = node_and_neighbour(true, "").await;
    let ids = one_then_three(&node, &mut n).await;
    let (num, b) = n.bundles().await;
    assert_eq!(b.len(), 3);
    assert!(b.iter().all(WireBundle::verify));
    let refused = b[1].seq;
    let num = num.expect("a batch");
    // An ack for another batch is not taken for this one's.
    n.ack_batch(num.wrapping_add(1), &[AckStatus::Accepted; 3])
        .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!ids[1..].iter().any(|id| delivered(&node, id)));
    let answer = [
        AckStatus::Accepted,
        AckStatus::Rejected,
        AckStatus::Duplicate,
    ];
    n.ack_batch(num, &answer).await;
    until("two delivered", || {
        (ids[1..].iter().filter(|id| delivered(&node, id)).count() == 2).then_some(())
    })
    .await;
    let c = node.forwarder_status()["contacts"][0].clone();
    assert_eq!(c["bundles_sent"], 3, "{c}");
    assert_eq!(c["held_back"][0]["refused"], true, "{c}");
    // The refused one is not offered again; a new message goes at once.
    submit(&node, &n, MessageClass::Chat, "last");
    let (_, b) = n.bundles().await;
    assert_eq!(b.len(), 1);
    assert_ne!(b[0].seq, refused);
    node.shutdown();
}

/// A bundle that the ack does not mention is sent again.
#[tokio::test(flavor = "multi_thread")]
async fn a_bundle_the_ack_leaves_out_goes_again() {
    let (node, mut n) = node_and_neighbour(true, "").await;
    let ids = one_then_three(&node, &mut n).await;
    let (num, sent) = n.bundles().await;
    n.ack_batch(num.unwrap(), &[AckStatus::Accepted; 2]).await;
    let (num, again) = n.bundles().await;
    assert_eq!((num, again.len()), (None, 1));
    assert_eq!(again[0].seq, sent[2].seq);
    n.ack(&again[0]).await;
    until("all delivered", || {
        ids.iter().all(|id| delivered(&node, id)).then_some(())
    })
    .await;
    node.shutdown();
}

/// A neighbour whose hello does not say it reads batches (an older router), and a node
/// set to `radio_batch = 1`: one bundle at a time, as before.
#[tokio::test(flavor = "multi_thread")]
async fn bundles_go_one_by_one_where_batches_are_not_read_or_not_wanted() {
    for (batches, router) in [(false, ""), (true, "radio_batch = 1")] {
        let (node, mut n) = node_and_neighbour(batches, router).await;
        let ids = one_then_three(&node, &mut n).await;
        for _ in 0..3 {
            let (num, b) = n.bundles().await;
            assert_eq!((num, b.len()), (None, 1));
            n.ack(&b[0]).await;
        }
        until("all delivered", || {
            ids.iter().all(|id| delivered(&node, id)).then_some(())
        })
        .await;
        node.shutdown();
    }
}

/// An SOS does not wait for a batch to fill or arrive: it goes first and on its own.
#[tokio::test(flavor = "multi_thread")]
async fn an_sos_goes_first_and_on_its_own() {
    let (node, mut n) = node_and_neighbour(true, "").await;
    submit(&node, &n, MessageClass::Chat, "first");
    let (_, b) = n.bundles().await;
    submit(&node, &n, MessageClass::Chat, "second");
    submit(&node, &n, MessageClass::Chat, "third");
    submit(&node, &n, MessageClass::Sos, "help");
    n.ack(&b[0]).await;
    let (num, b) = n.bundles().await;
    assert_eq!((num, b.len(), b[0].tier), (None, 1, 0));
    n.ack(&b[0]).await;
    let (num, b) = n.bundles().await;
    assert!(num.is_some());
    assert_eq!(b.len(), 2);
    node.shutdown();
}
