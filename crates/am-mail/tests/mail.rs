//! SMTP in, IMAP out, against a real node.

use am_host::auth::{Principal, TokenFileAuth};
use am_host::config::{ComponentRef, NodeConfig};
use am_host::{Node, Registry};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

async fn node() -> Node {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-mail-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    cfg.components.auth = ComponentRef {
        kind: "test".into(),
        config: toml::Table::new(),
    };
    let mut reg = Registry::with_builtins();
    reg.add_auth(
        "test",
        Arc::new(|_| {
            Ok(
                Arc::new(TokenFileAuth::in_memory(&[("ana", "secret", false, false)]))
                    as Arc<dyn am_host::Authenticator>,
            )
        }),
    );
    Node::start(cfg, reg, None).await.unwrap()
}

struct Client {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
}

impl Client {
    async fn connect(port: u16) -> Self {
        let (r, w) = TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap()
            .into_split();
        Self {
            r: BufReader::new(r),
            w,
        }
    }
    async fn line(&mut self) -> String {
        let mut s = String::new();
        self.r.read_line(&mut s).await.unwrap();
        s
    }
    async fn send(&mut self, s: &str) {
        self.w.write_all(s.as_bytes()).await.unwrap();
        self.w.write_all(b"\r\n").await.unwrap();
    }
    /// Read until a line starting with `prefix`; return everything read.
    async fn until(&mut self, prefix: &str) -> String {
        let mut all = String::new();
        loop {
            let l = self.line().await;
            assert!(!l.is_empty(), "eof; got {all}");
            all.push_str(&l);
            if l.starts_with(prefix) {
                return all;
            }
        }
    }
}

async fn listener() -> (TcpListener, u16) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    (l, p)
}

#[tokio::test]
async fn smtp_submit_then_imap_read() {
    let n = node().await;
    let (sl, sp) = listener().await;
    let (il, ip) = listener().await;
    tokio::spawn(am_mail::smtp::run(n.clone(), sl, "aegis.mesh".into()));
    tokio::spawn(am_mail::imap::run(n.clone(), il, "aegis.mesh".into()));

    let mut s = Client::connect(sp).await;
    assert!(s.line().await.starts_with("220"));
    s.send("EHLO test").await;
    assert!(s.until("250 ").await.contains("AUTH PLAIN"));
    s.send("MAIL FROM:<ana@example>").await;
    assert!(s.line().await.starts_with("530"));
    s.send("AUTH PLAIN AGFuYQBzZWNyZXQ=").await; // \0ana\0secret
    assert!(s.line().await.starts_with("235"));
    s.send("MAIL FROM:<ana@example>").await;
    assert!(s.line().await.starts_with("250"));
    s.send("RCPT TO:<bob@example.com>").await;
    assert!(s.line().await.starts_with("550"));
    let me = n.node_id().to_string();
    s.send(&format!("RCPT TO:<{me}@aegis.mesh>")).await;
    assert!(s.line().await.starts_with("250"));
    s.send("DATA").await;
    assert!(s.line().await.starts_with("354"));
    s.send(
        "From: Ana <ana@example>\r\nSubject: Safe\r\n\r\nWe are at the school.\r\n..and fine\r\n.",
    )
    .await;
    let r = s.line().await;
    assert!(r.starts_with("250 2.0.0 queued"), "{r}");
    // HTML is refused at submission.
    s.send("MAIL FROM:<ana@example>").await;
    s.line().await;
    s.send(&format!("RCPT TO:<{me}@aegis.mesh>")).await;
    s.line().await;
    s.send("DATA").await;
    s.line().await;
    s.send("Content-Type: text/html\r\n\r\n<b>hi</b>\r\n.")
        .await;
    assert!(s.line().await.starts_with("554"));
    s.send("QUIT").await;

    let mut c = Client::connect(ip).await;
    assert!(c.line().await.starts_with("* OK"));
    c.send("a1 LOGIN ana wrong").await;
    assert!(c.line().await.starts_with("a1 NO"));
    c.send("a2 LOGIN ana {6}").await;
    assert!(c.line().await.starts_with("+"));
    c.send("secret").await;
    assert!(c.line().await.starts_with("a2 OK"));
    c.send("a3 LIST \"\" \"*\"").await;
    let l = c.until("a3 OK").await;
    assert!(l.contains("INBOX") && l.contains("Sent"));
    c.send("a4 SELECT INBOX").await;
    let sel = c.until("a4 OK").await;
    assert!(sel.contains("* 1 EXISTS"), "{sel}");
    c.send("a5 UID FETCH 1:* (FLAGS ENVELOPE BODY.PEEK[HEADER.FIELDS (SUBJECT FROM)])")
        .await;
    let f = c.until("a5 OK").await;
    assert!(
        f.contains("Subject: Safe") && !f.contains("\\Seen") && f.contains("UID 1"),
        "{f}"
    );
    c.send("a6 FETCH 1 BODY[]").await;
    let mut f = c.until("* 1 FETCH").await;
    let n_bytes: usize = f
        .rsplit('{')
        .next()
        .unwrap()
        .trim()
        .trim_end_matches('}')
        .parse()
        .unwrap();
    let mut buf = vec![0; n_bytes];
    c.r.read_exact(&mut buf).await.unwrap();
    f.push_str(&String::from_utf8(buf).unwrap());
    f.push_str(&c.until("a6 OK").await);
    assert!(
        f.contains("We are at the school.\r\n.and fine") && f.contains("\\Seen"),
        "{f}"
    );
    c.send("a7 SEARCH UNSEEN").await;
    assert_eq!(c.line().await.trim(), "* SEARCH");
    c.send("a8 SELECT Sent").await;
    let sel = c.until("a8 OK").await;
    assert!(sel.contains("* 1 EXISTS"), "{sel}");
    c.send("a9 LOGOUT").await;
    c.until("a9 OK").await;
    let _ = Principal::user("x");
    n.shutdown();
}
