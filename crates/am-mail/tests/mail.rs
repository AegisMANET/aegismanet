//! SMTP in, IMAP out, against a real node.

use am_host::auth::Principal;
use am_host::config::{ComponentRef, NodeConfig};
use am_host::{Node, Registry};
use base64::Engine as _;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// A node where Ana keeps her archive, signed out: her mail client logs in with her
/// handle (returned) and the password `secret`.
async fn node() -> (Node, String) {
    let mut cfg = NodeConfig::default();
    cfg.node.state_dir = std::env::temp_dir().join(format!(
        "am-mail-{}",
        am_host::util::hex(&am_host::util::random_bytes::<8>())
    ));
    cfg.components.store = ComponentRef {
        kind: "memory".into(),
        config: toml::Table::new(),
    };
    let n = Node::start(cfg, Registry::with_builtins(), None)
        .await
        .unwrap();
    let node = n.clone();
    let handle = tokio::task::spawn_blocking(move || {
        use am_host::am_identity::archive::{self, Contents, KdfParams};
        let (c, _) = Contents::create("ana", 0).unwrap();
        let a = archive::seal(&c, b"secret", false, KdfParams::LOW_MEMORY).unwrap();
        let s = node
            .sign_in(&am_host::SignIn {
                archive: &a,
                password: b"secret",
                card: None,
                list_in_directory: false,
                keep: true,
            })
            .unwrap();
        node.persons().sign_out(&s.token);
        c.identity.handle().as_str().to_string()
    })
    .await
    .unwrap();
    (n, handle)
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
    let (n, ana) = node().await;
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
    let plain = base64::engine::general_purpose::STANDARD.encode(format!("\0{ana}\0secret"));
    // Opens her kept archive: she signs in.
    s.send(&format!("AUTH PLAIN {plain}")).await;
    assert!(s.line().await.starts_with("235"));
    s.send("MAIL FROM:<ana@example>").await;
    assert!(s.line().await.starts_with("250"));
    s.send("RCPT TO:<bob@example.com>").await;
    assert!(s.line().await.starts_with("550"));
    // An address of a person, but nobody is listed under it.
    s.send("RCPT TO:<jane-123456@user.aegis.mesh>").await;
    let r = s.line().await;
    assert!(
        r.starts_with("550") && r.contains("nobody is listed"),
        "{r}"
    );
    let me = n.node_id().to_string();
    s.send("MAIL FROM:<ana@example>").await;
    assert!(s.line().await.starts_with("250"));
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
    // Like a message from the web page: it may cross amateur links.
    let sent = n.messages(&am_host::store::Query::default());
    let mail = sent
        .iter()
        .find(|r| r.message.body.contains("at the school"))
        .unwrap();
    assert_eq!(
        mail.message.protection,
        am_host::message::Protection::Signed
    );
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
    c.send(&format!("a1 LOGIN {ana} wrong")).await;
    assert!(c.line().await.starts_with("a1 NO"));
    // Her session is live: the password is checked against it.
    c.send(&format!("a2 LOGIN {ana} {{6}}")).await;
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
        f.contains("Subject: Safe") && !f.contains("\\Seen") && f.contains("UID "),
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

/// Mail to several people goes to all of them or to nobody, and once to each.
#[tokio::test]
async fn mail_goes_to_every_recipient_or_to_none() {
    let (n, ana) = node().await;
    let (l, port) = listener().await;
    tokio::spawn(am_mail::smtp::run(n.clone(), l, "aegis.mesh".into()));
    let mut s = Client::connect(port).await;
    s.line().await;
    let plain = base64::engine::general_purpose::STANDARD.encode(format!("\0{ana}\0secret"));
    s.send(&format!("AUTH PLAIN {plain}")).await;
    assert!(s.line().await.starts_with("235"));
    let me = format!("{}@aegis.mesh", n.node_id());
    for (subject, extra, reply, sent) in [
        // Ana holds no responder credential.
        ("[bulletin] Water", None, "554", 0),
        // A client that goes on after one address was refused.
        (
            "[status] Water",
            Some("jane-123456@user.aegis.mesh"),
            "554",
            0,
        ),
        ("[status] Water", None, "250", 2),
    ] {
        s.send("MAIL FROM:<ana@example>").await;
        s.line().await;
        for to in [&me, "village@channel.aegis.mesh", &me] {
            s.send(&format!("RCPT TO:<{to}>")).await;
            assert!(s.line().await.starts_with("250"));
        }
        if let Some(to) = extra {
            s.send(&format!("RCPT TO:<{to}>")).await;
            assert!(s.line().await.starts_with("550"));
        }
        s.send("DATA").await;
        s.line().await;
        s.send(&format!("Subject: {subject}\r\n\r\nAt noon.\r\n."))
            .await;
        let r = s.line().await;
        assert!(r.starts_with(reply), "{r}");
        let out: Vec<_> = n
            .messages(&am_host::store::Query::default())
            .into_iter()
            .filter(|r| r.message.body == "Water\n\nAt noon.")
            .collect();
        assert_eq!(out.len(), sent);
        assert!(out
            .iter()
            .all(|r| r.message.class == am_host::message::MessageClass::Status));
    }
    n.shutdown();
}

/// Everyone who gets a mail sees who else did, so that they can answer all of them.
#[tokio::test]
async fn recipients_see_each_other() {
    let (n, ana) = node().await;
    let (sl, sp) = listener().await;
    let (il, ip) = listener().await;
    tokio::spawn(am_mail::smtp::run(n.clone(), sl, "aegis.mesh".into()));
    tokio::spawn(am_mail::imap::run(n.clone(), il, "aegis.mesh".into()));
    let mut s = Client::connect(sp).await;
    s.line().await;
    let plain = base64::engine::general_purpose::STANDARD.encode(format!("\0{ana}\0secret"));
    s.send(&format!("AUTH PLAIN {plain}")).await;
    assert!(s.line().await.starts_with("235"));
    s.send("MAIL FROM:<ana@example>").await;
    s.line().await;
    let me = n.node_id().to_string();
    for to in [&format!("{me}@aegis.mesh"), "village@channel.aegis.mesh"] {
        s.send(&format!("RCPT TO:<{to}>")).await;
        assert!(s.line().await.starts_with("250"));
    }
    s.send("DATA").await;
    s.line().await;
    s.send(&format!(
        "Subject: Water\r\nTo: {me}@aegis.mesh,\r\n Village <village@channel.aegis.mesh>\r\n\r\nAt noon.\r\n."
    ))
    .await;
    assert!(s.line().await.starts_with("250"));

    let mut c = Client::connect(ip).await;
    c.line().await;
    c.send(&format!("a1 LOGIN {ana} secret")).await;
    c.until("a1 OK").await;
    c.send("a2 SELECT INBOX").await;
    c.until("a2 OK").await;
    c.send("a3 FETCH 1 (ENVELOPE BODY.PEEK[HEADER.FIELDS (TO)] BODY.PEEK[TEXT])")
        .await;
    let f = c.until("a3 OK").await;
    assert!(
        f.contains(&format!(
            "To: <{me}@aegis.mesh>,\r\n <village@channel.aegis.mesh>\r\n"
        )),
        "{f}"
    );
    assert!(
        f.contains(&format!(
            "((NIL NIL \"{me}\" \"aegis.mesh\")(NIL NIL \"village\" \"channel.aegis.mesh\")) NIL NIL NIL"
        )),
        "{f}"
    );
    assert!(f.contains("\r\nAt noon.\r\n"), "{f}");
    n.shutdown();
}

/// Mail in an older character set keeps its accents, sent as raw bytes.
#[tokio::test]
async fn latin_1_mail_keeps_its_accents() {
    let (n, ana) = node().await;
    let (l, port) = listener().await;
    tokio::spawn(am_mail::smtp::run(n.clone(), l, "aegis.mesh".into()));
    let mut s = Client::connect(port).await;
    s.line().await;
    let plain = base64::engine::general_purpose::STANDARD.encode(format!("\0{ana}\0secret"));
    s.send(&format!("AUTH PLAIN {plain}")).await;
    assert!(s.line().await.starts_with("235"));
    s.send("MAIL FROM:<ana@example>").await;
    s.line().await;
    s.send(&format!("RCPT TO:<{}@aegis.mesh>", n.node_id()))
        .await;
    s.line().await;
    s.send("DATA").await;
    s.line().await;
    s.w.write_all(
        b"Subject: =?iso-8859-1?Q?Caf=E9?=\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\r\nma\xf1ana\r\n.\r\n",
    )
    .await
    .unwrap();
    assert!(s.line().await.starts_with("250"));
    let sent = n.messages(&am_host::store::Query::default());
    assert_eq!(sent.last().unwrap().message.body, "Café\n\nmañana");
    n.shutdown();
}
