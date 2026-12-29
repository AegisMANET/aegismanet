//! IMAP4rev1 subset for reading mesh messages in a mail client: two read-mostly
//! folders, `INBOX` (what arrived) and `Sent` (what this user sent, with delivery state).
//! Supports LOGIN, AUTHENTICATE PLAIN, LIST, SELECT/EXAMINE, STATUS, FETCH, STORE
//! (`\Seen` only), SEARCH (ALL/SEEN/UNSEEN/UID), IDLE and their UID forms. APPEND is
//! accepted and discarded, because clients save a copy of sent mail and the `Sent`
//! folder already shows it. `\Seen` flags live in memory only.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use am_host::auth::Principal;
use am_host::message::{Flow, MessageRecord};
use am_host::node::NodeEvent;
use am_host::store::Query;
use am_host::Node;
use base64::Engine as _;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::render::{encode_words, imap_date, render, Rendered};

const IDLE_MAX: Duration = Duration::from_secs(29 * 60);
const MAX_LITERAL: usize = 1024 * 1024;
const MAX_LINE: u64 = 16 * 1024;

type Seen = Arc<Mutex<HashMap<(String, &'static str), HashSet<u64>>>>;

/// Serve IMAP until the node stops.
///
/// # Errors
/// The address cannot be bound.
pub async fn serve(node: Node, addr: SocketAddr, domain: String) -> std::io::Result<()> {
    let l = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "IMAP listening");
    run(node, l, domain).await
}

/// Serve on an already bound listener until the node stops.
///
/// # Errors
/// Accept failures.
pub async fn run(node: Node, l: TcpListener, domain: String) -> std::io::Result<()> {
    let seen: Seen = Arc::default();
    // Memory stores renumber after a restart, so UIDVALIDITY must change with them.
    let uidvalidity = if node
        .status()
        .components
        .get("store")
        .is_some_and(|s| s == "file")
    {
        1
    } else {
        u32::try_from(am_host::util::now_ms() / 1000 % u64::from(u32::MAX)).unwrap_or(2)
    };
    loop {
        tokio::select! {
            () = node.stopped() => return Ok(()),
            acc = l.accept() => {
                let (sock, peer) = acc?;
                let mut s = Session { node: node.clone(), domain: domain.clone(), seen: seen.clone(), uidvalidity, user: None, mailbox: None };
                tokio::spawn(async move {
                    if let Err(e) = s.run(sock).await {
                        tracing::debug!(%peer, error = %e, "imap session ended");
                    }
                });
            }
        }
    }
}

struct Mailbox {
    name: &'static str,
    readonly: bool,
    msgs: Vec<MessageRecord>,
}

struct Session {
    node: Node,
    domain: String,
    seen: Seen,
    uidvalidity: u32,
    user: Option<Principal>,
    mailbox: Option<Mailbox>,
}

struct Io {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
    buf: Vec<u8>,
}

impl Io {
    /// One line without CRLF; `None` at EOF. Cancel-safe: partial input stays in `buf`.
    async fn line(&mut self) -> std::io::Result<Option<String>> {
        let n = (&mut self.r)
            .take(MAX_LINE)
            .read_until(b'\n', &mut self.buf)
            .await?;
        if n == 0 && self.buf.is_empty() {
            return Ok(None);
        }
        let s = String::from_utf8_lossy(&self.buf)
            .trim_end_matches(['\r', '\n'])
            .to_string();
        self.buf.clear();
        Ok(Some(s))
    }

    async fn say(&mut self, s: &str) -> std::io::Result<()> {
        self.w.write_all(s.as_bytes()).await?;
        self.w.write_all(b"\r\n").await
    }

    /// A command line with any `{n}` literals folded in as quoted strings.
    async fn command(&mut self) -> std::io::Result<Option<String>> {
        let Some(mut line) = self.line().await? else {
            return Ok(None);
        };
        while let Some((head, n, plus)) = literal_suffix(&line) {
            if n > MAX_LITERAL {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "literal too large",
                ));
            }
            if !plus {
                self.say("+ Ready").await?;
            }
            let mut data = vec![0u8; n];
            self.r.read_exact(&mut data).await?;
            let rest = self.line().await?.unwrap_or_default();
            line = format!("{head}{}{rest}", quote(&String::from_utf8_lossy(&data)));
        }
        Ok(Some(line))
    }
}

fn literal_suffix(line: &str) -> Option<(String, usize, bool)> {
    let open = line.rfind('{')?;
    let inner = line[open + 1..].strip_suffix('}')?;
    let (num, plus) = inner
        .strip_suffix('+')
        .map_or((inner, false), |n| (n, true));
    Some((line[..open].to_string(), num.parse().ok()?, plus))
}

fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// A string as an IMAP quoted string or, if it cannot be quoted, a literal.
fn qs(s: &str) -> String {
    if s.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        quote(s)
    } else {
        format!("{{{}}}\r\n{s}", s.len())
    }
}

/// Split arguments into atoms, quoted strings and parenthesised groups.
fn tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c == ' ' {
            chars.next();
        } else if c == '"' {
            chars.next();
            let mut t = String::new();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => t.extend(chars.next()),
                    '"' => break,
                    c => t.push(c),
                }
            }
            out.push(t);
        } else {
            let mut t = String::new();
            let mut depth = 0i32;
            while let Some(&c) = chars.peek() {
                if c == ' ' && depth == 0 {
                    break;
                }
                match c {
                    '(' | '[' => depth += 1,
                    ')' | ']' => depth -= 1,
                    _ => {}
                }
                t.push(c);
                chars.next();
            }
            out.push(t);
        }
    }
    out
}

/// Message indices (0-based) selected by a sequence set over `values` (seq numbers or UIDs).
fn select_set(set: &str, values: &[u64]) -> Vec<usize> {
    let max = values.last().copied().unwrap_or(0);
    let num = |s: &str| {
        if s == "*" {
            Some(max)
        } else {
            s.parse::<u64>().ok()
        }
    };
    let mut out = Vec::new();
    for part in set.split(',') {
        let (a, b) = part.split_once(':').unwrap_or((part, part));
        let (Some(a), Some(b)) = (num(a), num(b)) else {
            continue;
        };
        let (lo, hi) = (a.min(b), a.max(b));
        for (i, v) in values.iter().enumerate() {
            if *v >= lo && *v <= hi && !out.contains(&i) {
                out.push(i);
            }
        }
    }
    out.sort_unstable();
    out
}

impl Session {
    fn load(&self, name: &'static str) -> Vec<MessageRecord> {
        let user = self.user.as_ref().map(|u| u.name.clone());
        let q = if name == "INBOX" {
            Query {
                inbox_of: Some(self.node.node_id().to_string()),
                reader: self.user.clone(),
                ..Query::default()
            }
        } else {
            Query {
                flow: Some(Flow::Outbound),
                owner: user,
                reader: self.user.clone(),
                ..Query::default()
            }
        };
        self.node.messages(&q)
    }

    fn seen_set(&self, mbox: &'static str) -> HashSet<u64> {
        let user = self
            .user
            .as_ref()
            .map(|u| u.name.clone())
            .unwrap_or_default();
        self.seen
            .lock()
            .expect("lock")
            .get(&(user, mbox))
            .cloned()
            .unwrap_or_default()
    }

    fn mark_seen(&self, mbox: &'static str, uid: u64, on: bool) {
        let user = self
            .user
            .as_ref()
            .map(|u| u.name.clone())
            .unwrap_or_default();
        let mut g = self.seen.lock().expect("lock");
        let set = g.entry((user, mbox)).or_default();
        if on {
            set.insert(uid);
        } else {
            set.remove(&uid);
        }
    }

    fn mailbox_name(arg: &str) -> Option<&'static str> {
        if arg.eq_ignore_ascii_case("INBOX") {
            Some("INBOX")
        } else if arg.eq_ignore_ascii_case("Sent") {
            Some("Sent")
        } else {
            None
        }
    }

    async fn run(&mut self, sock: TcpStream) -> std::io::Result<()> {
        let (r, w) = sock.into_split();
        let mut io = Io {
            r: BufReader::new(r),
            w,
            buf: Vec::new(),
        };
        io.say("* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN IDLE LITERAL+] AegisMANET IMAP ready")
            .await?;
        while let Some(line) = io.command().await? {
            let mut parts = line.splitn(3, ' ');
            let tag = parts.next().unwrap_or("*").to_string();
            let mut cmd = parts.next().unwrap_or("").to_ascii_uppercase();
            let mut rest = parts.next().unwrap_or("").to_string();
            let mut uid = false;
            if cmd == "UID" {
                uid = true;
                let (c, r) = rest
                    .split_once(' ')
                    .map_or((rest.clone(), String::new()), |(c, r)| {
                        (c.to_string(), r.to_string())
                    });
                cmd = c.to_ascii_uppercase();
                rest = r;
            }
            let authed = self.user.is_some();
            match cmd.as_str() {
                "CAPABILITY" => {
                    io.say("* CAPABILITY IMAP4rev1 AUTH=PLAIN IDLE LITERAL+")
                        .await?;
                    io.say(&format!("{tag} OK done")).await?;
                }
                "NOOP" | "CHECK" => {
                    self.refresh(&mut io).await?;
                    io.say(&format!("{tag} OK done")).await?;
                }
                "LOGOUT" => {
                    io.say("* BYE logging out").await?;
                    io.say(&format!("{tag} OK done")).await?;
                    return Ok(());
                }
                "LOGIN" => {
                    let t = tokens(&rest);
                    self.user = match (t.first(), t.get(1)) {
                        (Some(u), Some(p)) => crate::log_in(&self.node, u.clone(), p.clone()).await,
                        _ => None,
                    };
                    self.login_reply(&mut io, &tag).await?;
                }
                "AUTHENTICATE" => {
                    let t = tokens(&rest);
                    if !t.first().is_some_and(|m| m.eq_ignore_ascii_case("PLAIN")) {
                        io.say(&format!("{tag} NO only PLAIN")).await?;
                        continue;
                    }
                    let resp = if let Some(r) = t.get(1) {
                        r.clone()
                    } else {
                        io.say("+ ").await?;
                        io.line().await?.unwrap_or_default()
                    };
                    let creds = base64::engine::general_purpose::STANDARD
                        .decode(resp.trim())
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok());
                    let up = creds.and_then(|s| {
                        let mut it = s.split('\0');
                        let _ = it.next();
                        Some((it.next()?.to_string(), it.next()?.to_string()))
                    });
                    self.user = match up {
                        Some((u, p)) => crate::log_in(&self.node, u, p).await,
                        None => None,
                    };
                    self.login_reply(&mut io, &tag).await?;
                }
                _ if !authed => io.say(&format!("{tag} NO log in first")).await?,
                "LIST" | "LSUB" => {
                    let t = tokens(&rest);
                    let pat = t.get(1).map_or("", String::as_str);
                    if pat.is_empty() {
                        io.say(&format!("* {cmd} (\\Noselect) \"/\" \"\"")).await?;
                    } else {
                        for (name, attr) in [("INBOX", ""), ("Sent", "\\Sent")] {
                            if pat == "*" || pat == "%" || pat.eq_ignore_ascii_case(name) {
                                io.say(&format!("* {cmd} ({attr}) \"/\" {name}")).await?;
                            }
                        }
                    }
                    io.say(&format!("{tag} OK done")).await?;
                }
                "SELECT" | "EXAMINE" => {
                    let t = tokens(&rest);
                    let Some(name) = t.first().and_then(|n| Self::mailbox_name(n)) else {
                        self.mailbox = None;
                        io.say(&format!("{tag} NO no such mailbox")).await?;
                        continue;
                    };
                    let msgs = self.load(name);
                    let next = msgs.last().map_or(1, |m| m.seq + 1);
                    let unseen = self.seen_set(name);
                    let first_unseen = msgs.iter().position(|m| !unseen.contains(&m.seq));
                    io.say(&format!("* {} EXISTS", msgs.len())).await?;
                    io.say("* 0 RECENT").await?;
                    io.say("* FLAGS (\\Seen)").await?;
                    io.say("* OK [PERMANENTFLAGS (\\Seen)] flags").await?;
                    if let Some(i) = first_unseen {
                        io.say(&format!("* OK [UNSEEN {}] first unseen", i + 1))
                            .await?;
                    }
                    io.say(&format!(
                        "* OK [UIDVALIDITY {}] uids valid",
                        self.uidvalidity
                    ))
                    .await?;
                    io.say(&format!("* OK [UIDNEXT {next}] next uid")).await?;
                    let readonly = cmd == "EXAMINE";
                    self.mailbox = Some(Mailbox {
                        name,
                        readonly,
                        msgs,
                    });
                    io.say(&format!(
                        "{tag} OK [{}] done",
                        if readonly { "READ-ONLY" } else { "READ-WRITE" }
                    ))
                    .await?;
                }
                "STATUS" => {
                    let t = tokens(&rest);
                    let Some(name) = t.first().and_then(|n| Self::mailbox_name(n)) else {
                        io.say(&format!("{tag} NO no such mailbox")).await?;
                        continue;
                    };
                    let msgs = self.load(name);
                    let seen = self.seen_set(name);
                    let unseen = msgs.iter().filter(|m| !seen.contains(&m.seq)).count();
                    let next = msgs.last().map_or(1, |m| m.seq + 1);
                    io.say(&format!(
                        "* STATUS {name} (MESSAGES {} RECENT 0 UIDNEXT {next} UIDVALIDITY {} UNSEEN {unseen})",
                        msgs.len(),
                        self.uidvalidity
                    ))
                    .await?;
                    io.say(&format!("{tag} OK done")).await?;
                }
                "APPEND" => {
                    io.say(&format!(
                        "{tag} OK APPEND ignored: sent mail is in the Sent folder already"
                    ))
                    .await?
                }
                "SUBSCRIBE" | "UNSUBSCRIBE" => io.say(&format!("{tag} OK done")).await?,
                "CREATE" | "DELETE" | "RENAME" | "COPY" | "MOVE" => {
                    io.say(&format!("{tag} NO the mesh folders are fixed"))
                        .await?
                }
                _ if self.mailbox.is_none() => {
                    io.say(&format!("{tag} NO select a mailbox first")).await?
                }
                "CLOSE" | "UNSELECT" => {
                    self.mailbox = None;
                    io.say(&format!("{tag} OK done")).await?;
                }
                "EXPUNGE" => io.say(&format!("{tag} OK nothing to expunge")).await?,
                "FETCH" => {
                    let (set, items) = rest.split_once(' ').unwrap_or((&rest, "FLAGS"));
                    self.fetch(&mut io, set, items, uid).await?;
                    io.say(&format!("{tag} OK done")).await?;
                }
                "STORE" => {
                    let t = tokens(&rest);
                    if t.len() < 3 {
                        io.say(&format!("{tag} BAD STORE set op flags")).await?;
                        continue;
                    }
                    self.store(&mut io, &t[0], &t[1], &t[2], uid).await?;
                    io.say(&format!("{tag} OK done")).await?;
                }
                "SEARCH" => {
                    self.search(&mut io, &rest, uid).await?;
                    io.say(&format!("{tag} OK done")).await?;
                }
                "IDLE" => {
                    self.idle(&mut io).await?;
                    io.say(&format!("{tag} OK idle done")).await?;
                }
                _ => io.say(&format!("{tag} BAD unknown command")).await?,
            }
        }
        Ok(())
    }

    async fn login_reply(&self, io: &mut Io, tag: &str) -> std::io::Result<()> {
        if self.user.is_some() {
            io.say(&format!(
                "{tag} OK [CAPABILITY IMAP4rev1 AUTH=PLAIN IDLE LITERAL+] logged in"
            ))
            .await
        } else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            io.say(&format!("{tag} NO [AUTHENTICATIONFAILED] bad credentials"))
                .await
        }
    }

    /// Pick up new messages; report the new count.
    async fn refresh(&mut self, io: &mut Io) -> std::io::Result<()> {
        let Some(name) = self.mailbox.as_ref().map(|m| m.name) else {
            return Ok(());
        };
        let fresh = self.load(name);
        let mb = self.mailbox.as_mut().expect("selected");
        let grew = fresh.len() != mb.msgs.len();
        // Existing messages may have changed state (Sent folder); keep order by seq.
        mb.msgs = fresh;
        if grew {
            io.say(&format!("* {} EXISTS", mb.msgs.len())).await?;
        }
        Ok(())
    }

    async fn idle(&mut self, io: &mut Io) -> std::io::Result<()> {
        let mut events = self.node.subscribe();
        io.say("+ idling").await?;
        let deadline = tokio::time::sleep(IDLE_MAX);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                l = io.line() => {
                    let _ = l?;
                    return Ok(());
                }
                ev = events.recv() => {
                    if matches!(ev, Ok(NodeEvent::Message { .. } | NodeEvent::MessageState { .. }) | Err(_)) {
                        self.refresh(io).await?;
                    }
                }
                () = &mut deadline => return Ok(()),
            }
        }
    }

    fn values(&self, uid: bool) -> Vec<u64> {
        let mb = self.mailbox.as_ref().expect("selected");
        if uid {
            mb.msgs.iter().map(|m| m.seq).collect()
        } else {
            (1..=mb.msgs.len() as u64).collect()
        }
    }

    async fn search(&self, io: &mut Io, criteria: &str, uid: bool) -> std::io::Result<()> {
        let mb = self.mailbox.as_ref().expect("selected");
        let seen = self.seen_set(mb.name);
        let t = tokens(criteria);
        let mut keep: Vec<usize> = (0..mb.msgs.len()).collect();
        let mut i = 0;
        while i < t.len() {
            let c = t[i].to_ascii_uppercase();
            match c.as_str() {
                "SEEN" => keep.retain(|&k| seen.contains(&mb.msgs[k].seq)),
                "UNSEEN" => keep.retain(|&k| !seen.contains(&mb.msgs[k].seq)),
                "UID" => {
                    if let Some(set) = t.get(i + 1) {
                        let sel = select_set(set, &self.values(true));
                        keep.retain(|k| sel.contains(k));
                        i += 1;
                    }
                }
                _ if c
                    .chars()
                    .next()
                    .is_some_and(|ch| ch.is_ascii_digit() || ch == '*') =>
                {
                    let sel = select_set(&c, &self.values(false));
                    keep.retain(|k| sel.contains(k));
                }
                // ALL and criteria not modelled here match everything.
                _ => {}
            }
            i += 1;
        }
        let ids: Vec<String> = keep
            .iter()
            .map(|&k| {
                if uid {
                    mb.msgs[k].seq.to_string()
                } else {
                    (k + 1).to_string()
                }
            })
            .collect();
        io.say(format!("* SEARCH {}", ids.join(" ")).trim_end())
            .await
    }

    async fn store(
        &self,
        io: &mut Io,
        set: &str,
        op: &str,
        flags: &str,
        uid: bool,
    ) -> std::io::Result<()> {
        let mb = self.mailbox.as_ref().expect("selected");
        if mb.readonly {
            return Ok(());
        }
        let op = op.to_ascii_uppercase();
        let silent = op.ends_with(".SILENT");
        let has_seen = flags.to_ascii_uppercase().contains("\\SEEN");
        let name = mb.name;
        for k in select_set(set, &self.values(uid)) {
            let id = mb.msgs[k].seq;
            if op.starts_with('+') {
                if has_seen {
                    self.mark_seen(name, id, true);
                }
            } else if op.starts_with('-') {
                if has_seen {
                    self.mark_seen(name, id, false);
                }
            } else {
                self.mark_seen(name, id, has_seen);
            }
            if !silent {
                let f = if self.seen_set(name).contains(&id) {
                    "\\Seen"
                } else {
                    ""
                };
                let u = if uid {
                    format!("UID {id} ")
                } else {
                    String::new()
                };
                io.say(&format!("* {} FETCH ({u}FLAGS ({f}))", k + 1))
                    .await?;
            }
        }
        Ok(())
    }

    async fn fetch(&self, io: &mut Io, set: &str, items: &str, uid: bool) -> std::io::Result<()> {
        let mb = self.mailbox.as_ref().expect("selected");
        let name = mb.name;
        let items = items.trim();
        let items = items
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(items);
        let mut list: Vec<String> = Vec::new();
        for t in tokens(items) {
            match t.to_ascii_uppercase().as_str() {
                "ALL" => list
                    .extend(["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE"].map(String::from)),
                "FAST" => list.extend(["FLAGS", "INTERNALDATE", "RFC822.SIZE"].map(String::from)),
                "FULL" => list.extend(
                    ["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY"].map(String::from),
                ),
                _ => list.push(t),
            }
        }
        if uid && !list.iter().any(|i| i.eq_ignore_ascii_case("UID")) {
            list.insert(0, "UID".into());
        }
        for k in select_set(set, &self.values(uid)) {
            let rec = &mb.msgs[k];
            let known = rec
                .from_person
                .as_deref()
                .is_some_and(|a| self.node.check_person(a).is_ok());
            let r = render(rec, &self.domain, known);
            let mut parts = Vec::new();
            let mut set_seen = false;
            for item in &list {
                let (piece, marks) = fetch_item(item, rec, &r);
                set_seen |= marks;
                if item.eq_ignore_ascii_case("FLAGS") {
                    continue;
                }
                parts.extend(piece);
            }
            if set_seen && !mb.readonly {
                self.mark_seen(name, rec.seq, true);
            }
            if list.iter().any(|i| i.eq_ignore_ascii_case("FLAGS")) || (set_seen && !mb.readonly) {
                let f = if self.seen_set(name).contains(&rec.seq) {
                    "\\Seen"
                } else {
                    ""
                };
                parts.push(format!("FLAGS ({f})"));
            }
            io.say(&format!("* {} FETCH ({})", k + 1, parts.join(" ")))
                .await?;
        }
        Ok(())
    }
}

fn nstring(s: &str) -> String {
    if s.is_empty() {
        "NIL".into()
    } else {
        qs(s)
    }
}

fn addr(name: &str, address: &str) -> String {
    let (mbox, host) = address.rsplit_once('@').unwrap_or((address, ""));
    format!(
        "(({} NIL {} {}))",
        nstring(&encode_words(name)),
        qs(mbox),
        qs(host)
    )
}

/// An address list of the envelope.
fn addrs(list: &[String]) -> String {
    if list.is_empty() {
        return "NIL".into();
    }
    let each: String = list
        .iter()
        .map(|a| {
            let one = addr("", a);
            one[1..one.len() - 1].to_string()
        })
        .collect();
    format!("({each})")
}

fn envelope(r: &Rendered) -> String {
    let from = addr(&r.from.0, &r.from.1);
    format!(
        "({} {} {from} {from} {from} {} {} {} NIL {})",
        qs(&r.date),
        nstring(&encode_words(&r.subject)),
        addrs(&r.to),
        addrs(&r.cc),
        addrs(&r.bcc),
        qs(&r.message_id)
    )
}

fn bodystructure(r: &Rendered) -> String {
    format!(
        "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"8BIT\" {} {})",
        r.text.len(),
        r.text.matches("\r\n").count()
    )
}

fn literal(s: &str) -> String {
    format!("{{{}}}\r\n{s}", s.len())
}

fn header_fields(header: &str, fields: &[String], not: bool) -> String {
    let mut out = String::new();
    let mut listed = false;
    for line in header.split("\r\n").filter(|l| !l.is_empty()) {
        // A line that starts with a space goes on with the field before it.
        if !line.starts_with(' ') {
            let name = line.split(':').next().unwrap_or("");
            listed = fields.iter().any(|f| f.eq_ignore_ascii_case(name));
        }
        if listed != not {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    out
}

/// One FETCH item: the response pieces and whether it sets `\Seen`.
fn fetch_item(item: &str, rec: &MessageRecord, r: &Rendered) -> (Vec<String>, bool) {
    let up = item.to_ascii_uppercase();
    match up.as_str() {
        "UID" => (vec![format!("UID {}", rec.seq)], false),
        "FLAGS" => (vec![], false),
        "INTERNALDATE" => (
            vec![format!("INTERNALDATE \"{}\"", imap_date(rec.created_ms))],
            false,
        ),
        "RFC822.SIZE" => (vec![format!("RFC822.SIZE {}", r.full().len())], false),
        "ENVELOPE" => (vec![format!("ENVELOPE {}", envelope(r))], false),
        "BODY" | "BODYSTRUCTURE" => (vec![format!("{up} {}", bodystructure(r))], false),
        "RFC822" => (vec![format!("RFC822 {}", literal(&r.full()))], true),
        "RFC822.HEADER" => (vec![format!("RFC822.HEADER {}", literal(&r.header))], false),
        "RFC822.TEXT" => (vec![format!("RFC822.TEXT {}", literal(&r.text))], true),
        _ if up.starts_with("BODY[") || up.starts_with("BODY.PEEK[") => {
            let peek = up.starts_with("BODY.PEEK[");
            let open = item.find('[').unwrap_or(0);
            let close = item.rfind(']').unwrap_or(item.len());
            let section = &item[open + 1..close];
            let partial = item.get(close + 1..).unwrap_or("");
            let sec_up = section.to_ascii_uppercase();
            let data = if sec_up.is_empty() {
                r.full()
            } else if sec_up == "HEADER" {
                r.header.clone()
            } else if sec_up == "TEXT" || sec_up == "1" {
                r.text.clone()
            } else if sec_up == "1.MIME" || sec_up == "MIME" {
                "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
                    .into()
            } else if let Some(rest) = sec_up.strip_prefix("HEADER.FIELDS") {
                let not = rest.starts_with(".NOT");
                let inner = section
                    .find('(')
                    .and_then(|a| section.rfind(')').map(|b| &section[a + 1..b]))
                    .unwrap_or("");
                header_fields(&r.header, &tokens(inner), not)
            } else {
                String::new()
            };
            let (data, origin) = match partial.strip_prefix('<').and_then(|p| p.strip_suffix('>')) {
                Some(p) => {
                    let (start, len) = p.split_once('.').unwrap_or((p, ""));
                    let start: usize = start.parse().unwrap_or(0);
                    let len: usize = len.parse().unwrap_or(usize::MAX);
                    let bytes = data.as_bytes();
                    let s = start.min(bytes.len());
                    let e = s.saturating_add(len).min(bytes.len());
                    (
                        String::from_utf8_lossy(&bytes[s..e]).into_owned(),
                        format!("<{start}>"),
                    )
                }
                None => (data, String::new()),
            };
            (
                vec![format!("BODY[{section}]{origin} {}", literal(&data))],
                !peek,
            )
        }
        _ => (vec![], false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_sets() {
        let v = [3, 5, 9, 12];
        assert_eq!(select_set("1:*", &[1, 2, 3, 4]), vec![0, 1, 2, 3]);
        assert_eq!(select_set("5:10", &v), vec![1, 2]);
        assert_eq!(select_set("*", &v), vec![3]);
        assert_eq!(select_set("3,12", &v), vec![0, 3]);
        assert_eq!(select_set("13:*", &v), vec![3]);
    }

    #[test]
    fn tokenises() {
        assert_eq!(tokens(r#"alice "p a\"ss""#), vec!["alice", "p a\"ss"]);
        assert_eq!(
            tokens("UID BODY.PEEK[HEADER.FIELDS (FROM TO)] FLAGS"),
            vec!["UID", "BODY.PEEK[HEADER.FIELDS (FROM TO)]", "FLAGS"]
        );
        assert_eq!(
            literal_suffix("a LOGIN alice {5}"),
            Some(("a LOGIN alice ".into(), 5, false))
        );
        assert_eq!(
            literal_suffix("a LOGIN alice {5+}"),
            Some(("a LOGIN alice ".into(), 5, true))
        );
    }
}
