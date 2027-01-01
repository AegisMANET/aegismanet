//! IMAP4rev1 for reading mesh messages in a mail client. `INBOX` (what arrived) and `Sent`
//! (what this user sent, with delivery state) show the node's messages. The other folders,
//! such as `Drafts` and `Trash`, are the person's own: see [`crate::folders`].
//!
//! APPEND to `Sent` stores nothing, because clients save a copy of sent mail and the folder
//! already shows it.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use am_host::auth::Principal;
use am_host::message::{Flow, MessageRecord};
use am_host::node::NodeEvent;
use am_host::store::Query;
use am_host::Node;
use base64::Engine as _;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::address::{decode_words, headers, parse_mail};
use crate::folders::{
    mesh_key, Book, Books, Kept, ANSWERED, DEFAULTS, DELETED, DRAFT, FLAGGED, GONE, SEEN,
};
use crate::mime;
use crate::render::{day, imap_date, parse_day, render};

/// A sign of life this often while a client waits, so that the connection is not dropped.
const IDLE_TICK: Duration = Duration::from_secs(10 * 60);
const MAX_LITERAL: usize = 1024 * 1024;
/// A client may send this much without asking; more ends the connection.
const MAX_SKIP: usize = 64 * 1024 * 1024;
const MAX_LINE: u64 = 64 * 1024;
const CAPABILITIES: &str =
    "IMAP4rev1 AUTH=PLAIN SASL-IR IDLE LITERAL+ UIDPLUS MOVE SPECIAL-USE NAMESPACE UNSELECT";
const FLAGS: [(&str, u8); 5] = [
    ("\\Seen", SEEN),
    ("\\Answered", ANSWERED),
    ("\\Flagged", FLAGGED),
    ("\\Deleted", DELETED),
    ("\\Draft", DRAFT),
];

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
    // Memory stores renumber after a restart, so UIDVALIDITY must change with them, and
    // nothing said about their messages is worth keeping.
    let file = node
        .status()
        .components
        .get("store")
        .is_some_and(|s| s == "file");
    let (uidvalidity, dir) = if file {
        (1, Some(node.config().node.state_dir.join("mail")))
    } else {
        (
            u32::try_from(am_host::util::now_ms() / 1000).unwrap_or(2),
            None,
        )
    };
    let books = Arc::new(Books::new(dir));
    loop {
        tokio::select! {
            () = node.stopped() => return Ok(()),
            acc = l.accept() => {
                let (sock, peer) = acc?;
                // Short answers must not wait for the client's acknowledgement.
                let _ = sock.set_nodelay(true);
                let mut s = Session { node: node.clone(), domain: domain.clone(), books: books.clone(), uidvalidity, user: None, mailbox: None };
                tokio::spawn(async move {
                    if let Err(e) = s.run(sock).await {
                        tracing::debug!(%peer, error = %e, "imap session ended");
                    }
                });
            }
        }
    }
}

/// A mail in a folder.
struct Item {
    uid: u64,
    flags: u8,
    date_ms: u64,
    /// The message of the mesh, in `INBOX` and `Sent`.
    mesh: Option<Box<MessageRecord>>,
    /// Which message of the mesh it is or was copied from.
    of: Option<String>,
}

/// What a folder holds now.
struct Listing {
    validity: u32,
    next: u64,
    items: Vec<Item>,
}

/// The selected folder, as the client knows it.
struct Mailbox {
    name: String,
    readonly: bool,
    validity: u32,
    /// Only higher uids are new to the client.
    next: u64,
    items: Vec<Item>,
}

struct Session {
    node: Node,
    domain: String,
    books: Arc<Books>,
    uidvalidity: u32,
    user: Option<(Principal, Arc<Mutex<Book>>)>,
    mailbox: Option<Mailbox>,
}

struct Io {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
    buf: Vec<u8>,
}

/// What a client sent.
enum Command {
    /// A line with its `{n}` literals folded in as quoted strings, and the last literal as
    /// it came, which is the mail of an APPEND.
    Line(String, Vec<u8>),
    /// The command with this tag had a literal beyond the limit.
    TooBig(String),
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
        self.w.write_all(format!("{s}\r\n").as_bytes()).await
    }

    async fn command(&mut self) -> std::io::Result<Option<Command>> {
        let Some(mut line) = self.line().await? else {
            return Ok(None);
        };
        let mut data = Vec::new();
        while let Some((head, n, plus)) = literal_suffix(&line) {
            if n > MAX_LITERAL {
                let tag = line.split(' ').next().unwrap_or("*").to_string();
                if plus {
                    if n > MAX_SKIP {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "literal too large",
                        ));
                    }
                    let mut skip = (&mut self.r).take(n as u64);
                    tokio::io::copy(&mut skip, &mut tokio::io::sink()).await?;
                    self.line().await?;
                }
                return Ok(Some(Command::TooBig(tag)));
            }
            if !plus {
                self.say("+ Ready").await?;
            }
            data = vec![0u8; n];
            self.r.read_exact(&mut data).await?;
            let rest = self.line().await?.unwrap_or_default();
            line = format!("{head}{}{rest}", quote(&String::from_utf8_lossy(&data)));
        }
        Ok(Some(Command::Line(line, data)))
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

/// Flag bits named in a flag list. Others, such as keywords, are not kept.
fn flag_bits(list: &str) -> u8 {
    let list = list.trim_start_matches('(').trim_end_matches(')');
    list.split_whitespace()
        .filter_map(|f| FLAGS.iter().find(|(n, _)| n.eq_ignore_ascii_case(f)))
        .fold(0, |a, (_, bit)| a | bit)
}

fn flag_names(bits: u8) -> String {
    let names: Vec<&str> = FLAGS
        .iter()
        .filter(|(_, b)| bits & b != 0)
        .map(|(n, _)| *n)
        .collect();
    names.join(" ")
}

/// Whether a folder matches a LIST pattern.
fn matches(pattern: &[u8], name: &[u8]) -> bool {
    match pattern.split_first() {
        None => name.is_empty(),
        Some((c @ (b'*' | b'%'), rest)) => {
            let most = if *c == b'*' {
                name.len()
            } else {
                name.iter().position(|b| *b == b'/').unwrap_or(name.len())
            };
            (0..=most).any(|i| matches(rest, &name[i..]))
        }
        Some((c, rest)) => name
            .split_first()
            .is_some_and(|(n, name)| n.eq_ignore_ascii_case(c) && matches(rest, name)),
    }
}

/// Uids as an IMAP set.
fn uid_set(uids: &[u64]) -> String {
    let all: Vec<String> = uids.iter().map(u64::to_string).collect();
    all.join(",")
}

/// A condition of SEARCH.
enum Key {
    All,
    Nothing,
    Has(u8),
    Lacks(u8),
    Uid(String),
    Number(String),
    /// A header holds a text, in lower case.
    Header(String, String),
    /// The mail holds a text; `true` for the body only.
    Text(String, bool),
    /// The day is in these, first included, last not.
    Days(i64, i64),
    Larger(usize),
    Smaller(usize),
    Not(Box<Key>),
    Or(Box<Key>, Box<Key>),
    And(Vec<Key>),
}

fn search_keys(t: &[String]) -> Option<Key> {
    let mut at = 0;
    let mut all = Vec::new();
    while at < t.len() {
        all.push(search_key(t, &mut at, 0)?);
    }
    Some(Key::And(all))
}

/// The condition at `at`, which moves behind it; `None` if it is not understood.
fn search_key(t: &[String], at: &mut usize, depth: usize) -> Option<Key> {
    let word = t.get(*at).filter(|_| depth < 50)?;
    *at += 1;
    let up = word.to_ascii_uppercase();
    let mut arg = || {
        *at += 1;
        t.get(*at - 1)
    };
    Some(match up.as_str() {
        "ALL" | "OLD" => Key::All,
        "NEW" | "RECENT" => Key::Nothing,
        "SEEN" => Key::Has(SEEN),
        "UNSEEN" => Key::Lacks(SEEN),
        "ANSWERED" => Key::Has(ANSWERED),
        "UNANSWERED" => Key::Lacks(ANSWERED),
        "FLAGGED" => Key::Has(FLAGGED),
        "UNFLAGGED" => Key::Lacks(FLAGGED),
        "DELETED" => Key::Has(DELETED),
        "UNDELETED" => Key::Lacks(DELETED),
        "DRAFT" => Key::Has(DRAFT),
        "UNDRAFT" => Key::Lacks(DRAFT),
        "KEYWORD" => arg().map(|_| Key::Nothing)?,
        "UNKEYWORD" | "CHARSET" => arg().map(|_| Key::All)?,
        "UID" => Key::Uid(arg()?.clone()),
        "FROM" | "TO" | "CC" | "BCC" | "SUBJECT" => Key::Header(up, arg()?.to_lowercase()),
        "HEADER" => Key::Header(arg()?.clone(), arg()?.to_lowercase()),
        "BODY" => Key::Text(arg()?.to_lowercase(), true),
        "TEXT" => Key::Text(arg()?.to_lowercase(), false),
        "SINCE" | "SENTSINCE" => Key::Days(parse_day(arg()?)?, i64::MAX),
        "BEFORE" | "SENTBEFORE" => Key::Days(i64::MIN, parse_day(arg()?)?),
        "ON" | "SENTON" => {
            let d = parse_day(arg()?)?;
            Key::Days(d, d + 1)
        }
        "LARGER" => Key::Larger(arg()?.parse().ok()?),
        "SMALLER" => Key::Smaller(arg()?.parse().ok()?),
        "NOT" => Key::Not(Box::new(search_key(t, at, depth + 1)?)),
        "OR" => Key::Or(
            Box::new(search_key(t, at, depth + 1)?),
            Box::new(search_key(t, at, depth + 1)?),
        ),
        _ if up.starts_with('(') => {
            let inner = tokens(word.strip_prefix('(')?.strip_suffix(')')?);
            let mut i = 0;
            let mut all = Vec::new();
            while i < inner.len() {
                all.push(search_key(&inner, &mut i, depth + 1)?);
            }
            Key::And(all)
        }
        _ if up.starts_with(|c: char| c.is_ascii_digit() || c == '*') => Key::Number(up),
        _ => return None,
    })
}

impl Session {
    fn principal(&self) -> Option<Principal> {
        self.user.as_ref().map(|u| u.0.clone())
    }

    fn book(&self) -> MutexGuard<'_, Book> {
        let (_, b) = self.user.as_ref().expect("logged in");
        b.lock().expect("lock")
    }

    async fn log_in(&mut self, user: String, password: String) {
        let p = crate::log_in(&self.node, user, password).await;
        self.user = p.map(|p| {
            let b = self.books.of(&p);
            (p, b)
        });
    }

    /// The real name of a folder.
    fn folder_name(&self, arg: &str) -> Option<String> {
        ["INBOX", "Sent"]
            .into_iter()
            .find(|n| n.eq_ignore_ascii_case(arg))
            .map(String::from)
            .or_else(|| self.book().folder_name(arg))
    }

    fn mesh_messages(&self, name: &str) -> Vec<MessageRecord> {
        let reader = self.principal();
        let q = if name == "INBOX" {
            Query {
                inbox_of: Some(self.node.node_id().to_string()),
                reader,
                ..Query::default()
            }
        } else {
            Query {
                flow: Some(Flow::Outbound),
                owner: reader.as_ref().map(|u| u.name.clone()),
                reader,
                ..Query::default()
            }
        };
        self.node.messages(&q)
    }

    /// What a folder holds; `None` if there is no such folder.
    fn load(&self, name: &str) -> Option<Listing> {
        if !matches!(name, "INBOX" | "Sent") {
            let b = self.book();
            let f = b.folders().get(name)?;
            return Some(Listing {
                validity: f.validity,
                next: f.next,
                items: f
                    .mail
                    .iter()
                    .map(|m| Item {
                        uid: m.uid,
                        flags: m.flags,
                        date_ms: m.date_ms,
                        mesh: None,
                        of: m.of.clone(),
                    })
                    .collect(),
            });
        }
        let msgs = self.mesh_messages(name);
        let mut b = self.book();
        if b.kept_flags(name) > 2 * msgs.len() + 500 {
            let ids: HashSet<String> = msgs.iter().map(|m| m.id.to_string()).collect();
            b.prune(name, |id| ids.contains(id));
        }
        let next = msgs.last().map_or(1, |m| m.seq + 1);
        // What someone sent is not news to them.
        let new = if name == "Sent" { SEEN } else { 0 };
        let items = msgs
            .into_iter()
            .filter_map(|m| {
                let key = mesh_key(name, &m.id.to_string());
                let flags = b.mesh_flags(&key).unwrap_or(new);
                (flags & GONE == 0).then(|| Item {
                    uid: m.seq,
                    flags,
                    date_ms: m.created_ms,
                    mesh: Some(Box::new(m)),
                    of: Some(key),
                })
            })
            .collect();
        Some(Listing {
            validity: self.uidvalidity.saturating_add(b.restored(name)),
            next,
            items,
        })
    }

    /// The text of a mail.
    fn text(&self, folder: &str, item: &Item) -> Option<Vec<u8>> {
        let Some(rec) = &item.mesh else {
            return self.book().text(folder, item.uid);
        };
        let known = rec
            .from_person
            .as_deref()
            .is_some_and(|a| self.node.check_person(a).is_ok());
        Some(render(rec, &self.domain, known).full().into_bytes())
    }

    /// Keep new flags (uid, message of the mesh, flags) of a folder.
    fn keep_flags(&self, folder: &str, set: Vec<(u64, Option<String>, u8)>) {
        if set.is_empty() {
            return;
        }
        let saved = if matches!(folder, "INBOX" | "Sent") {
            let set = set.into_iter().filter_map(|(_, k, f)| Some((k?, f)));
            self.book().set_mesh_flags(set.collect())
        } else {
            let set: Vec<(u64, u8)> = set.into_iter().map(|(u, _, f)| (u, f)).collect();
            self.book().set_flags(folder, &set)
        };
        if let Err(e) = saved {
            tracing::warn!(error = %e, "mail flags can't be saved");
        }
        self.books.changed.send_modify(|n| *n += 1);
    }

    /// Take mail out of a folder for good.
    fn take_out(&self, folder: &str, gone: Vec<(u64, Option<String>, u8)>) {
        if matches!(folder, "INBOX" | "Sent") {
            let gone = gone.into_iter().map(|(u, k, f)| (u, k, f | GONE));
            self.keep_flags(folder, gone.collect());
        } else if !gone.is_empty() {
            let uids: Vec<u64> = gone.iter().map(|g| g.0).collect();
            if let Err(e) = self.book().remove(folder, &uids) {
                tracing::warn!(error = %e, "mail can't be removed");
            }
            self.books.changed.send_modify(|n| *n += 1);
        }
    }

    async fn run(&mut self, sock: TcpStream) -> std::io::Result<()> {
        let (r, w) = sock.into_split();
        let mut io = Io {
            r: BufReader::new(r),
            w,
            buf: Vec::new(),
        };
        io.say(&format!(
            "* OK [CAPABILITY {CAPABILITIES}] AegisMANET IMAP ready"
        ))
        .await?;
        while let Some(c) = io.command().await? {
            let (line, data) = match c {
                Command::Line(l, d) => (l, d),
                Command::TooBig(tag) => {
                    io.say(&format!(
                        "{tag} NO [TOOBIG] at most {} KB",
                        MAX_LITERAL / 1024
                    ))
                    .await?;
                    continue;
                }
            };
            let mut parts = line.splitn(3, ' ');
            let tag = parts.next().unwrap_or("*").to_string();
            let mut cmd = parts.next().unwrap_or("").to_ascii_uppercase();
            let mut rest = parts.next().unwrap_or("").to_string();
            let uid = cmd == "UID";
            if uid {
                let (c, r) = rest.split_once(' ').unwrap_or((&rest, ""));
                (cmd, rest) = (c.to_ascii_uppercase(), r.to_string());
            }
            if cmd == "LOGOUT" {
                io.say("* BYE logging out").await?;
                return io.say(&format!("{tag} OK done")).await;
            }
            let answer = self.command(&mut io, &cmd, &rest, uid, data).await?;
            io.say(&format!("{tag} {answer}")).await?;
        }
        Ok(())
    }

    /// Carry out a command. Returns the answer that goes behind its tag.
    async fn command(
        &mut self,
        io: &mut Io,
        cmd: &str,
        rest: &str,
        uid: bool,
        data: Vec<u8>,
    ) -> std::io::Result<String> {
        const NO_FOLDER: &str = "NO [NONEXISTENT] no such folder";
        let done = || Ok("OK done".to_string());
        let t = tokens(rest);
        let arg = |i: usize| t.get(i).map_or("", String::as_str);
        match cmd {
            "CAPABILITY" => {
                io.say(&format!("* CAPABILITY {CAPABILITIES}")).await?;
                return done();
            }
            "NOOP" | "CHECK" => {
                self.refresh(io).await?;
                return done();
            }
            "LOGIN" => {
                self.log_in(arg(0).into(), arg(1).into()).await;
                return Ok(self.login_reply().await);
            }
            "AUTHENTICATE" => {
                if !arg(0).eq_ignore_ascii_case("PLAIN") {
                    return Ok("NO only PLAIN".into());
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
                let mut it = creds.as_deref().unwrap_or("").split('\0').skip(1);
                let (u, p) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
                self.log_in(u.into(), p.into()).await;
                return Ok(self.login_reply().await);
            }
            _ if self.user.is_none() => return Ok("NO log in first".into()),
            "NAMESPACE" => {
                io.say("* NAMESPACE ((\"\" \"/\")) NIL NIL").await?;
                return done();
            }
            "LIST" | "LSUB" => {
                // Options for what to list (RFC 5258) may come first.
                let skip = usize::from(rest.starts_with('('));
                self.list(io, cmd, arg(skip), arg(skip + 1)).await?;
                return done();
            }
            "SELECT" | "EXAMINE" => {
                self.mailbox = None;
                let name = self.folder_name(arg(0));
                let Some((name, l)) = name.and_then(|n| self.load(&n).map(|l| (n, l))) else {
                    return Ok(NO_FOLDER.into());
                };
                return self.select(io, name, l, cmd == "EXAMINE").await;
            }
            "STATUS" => {
                let name = self.folder_name(arg(0));
                let Some((name, l)) = name.and_then(|n| self.load(&n).map(|l| (n, l))) else {
                    return Ok(NO_FOLDER.into());
                };
                let unseen = l.items.iter().filter(|m| m.flags & SEEN == 0).count();
                let list = arg(1).trim_matches(['(', ')']).to_ascii_uppercase();
                let each: Vec<String> = list
                    .split_whitespace()
                    .filter_map(|what| {
                        let n = match what {
                            "MESSAGES" => l.items.len() as u64,
                            "RECENT" => 0,
                            "UIDNEXT" => l.next,
                            "UIDVALIDITY" => u64::from(l.validity),
                            "UNSEEN" => unseen as u64,
                            _ => return None,
                        };
                        Some(format!("{what} {n}"))
                    })
                    .collect();
                io.say(&format!(
                    "* STATUS {} ({})",
                    mime::string(&name),
                    each.join(" ")
                ))
                .await?;
                return done();
            }
            "APPEND" => return Ok(self.append(arg(0), &t[1.min(t.len())..], data)),
            "SUBSCRIBE" | "UNSUBSCRIBE" => return done(),
            "CREATE" | "DELETE" | "RENAME" => return Ok(self.change_folder(cmd, arg(0), arg(1))),
            _ => {}
        }
        let Some(mb) = &self.mailbox else {
            return Ok("NO select a folder first".into());
        };
        match cmd {
            "CLOSE" | "UNSELECT" => {
                if cmd == "CLOSE" && !mb.readonly {
                    self.expunge(None);
                }
                self.mailbox = None;
                done()
            }
            "STORE" | "EXPUNGE" | "MOVE" if mb.readonly => Ok("NO [READ-ONLY] read only".into()),
            "EXPUNGE" => {
                self.expunge(uid.then(|| arg(0)));
                self.refresh(io).await?;
                done()
            }
            "FETCH" => {
                let (set, items) = rest.split_once(' ').unwrap_or((rest, "FLAGS"));
                self.fetch(io, set, items, uid).await?;
                done()
            }
            "STORE" => {
                if t.len() < 3 {
                    return Ok("BAD STORE set op flags".into());
                }
                self.store(io, arg(0), arg(1), &t[2..].join(" "), uid)
                    .await?;
                done()
            }
            "COPY" | "MOVE" => {
                let Some(to) = self.folder_name(arg(1)) else {
                    return Ok("NO [TRYCREATE] no such folder".into());
                };
                let picked = self.pick(arg(0), uid);
                let code = match self.copy(&picked, &to) {
                    Ok(c) => c,
                    Err(no) => return Ok(no),
                };
                if cmd == "COPY" {
                    return Ok(format!("OK {code}done"));
                }
                if !code.is_empty() {
                    io.say(&format!("* OK {code}moved")).await?;
                }
                let name = self.mailbox.as_ref().expect("selected").name.clone();
                self.take_out(&name, self.marks(&picked));
                self.refresh(io).await?;
                done()
            }
            "SEARCH" => {
                let Some(key) = search_keys(&t) else {
                    return Ok("BAD search not understood".into());
                };
                let found: Vec<String> = (0..mb.items.len())
                    .filter(|&k| self.found(&key, k))
                    .map(|k| if uid { mb.items[k].uid } else { k as u64 + 1 }.to_string())
                    .collect();
                io.say(format!("* SEARCH {}", found.join(" ")).trim_end())
                    .await?;
                done()
            }
            "IDLE" => self.idle(io).await,
            _ => Ok("BAD unknown command".into()),
        }
    }

    async fn login_reply(&self) -> String {
        if self.user.is_some() {
            return format!("OK [CAPABILITY {CAPABILITIES}] logged in");
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        "NO [AUTHENTICATIONFAILED] wrong user name or password".into()
    }

    async fn list(&self, io: &mut Io, cmd: &str, base: &str, pat: &str) -> std::io::Result<()> {
        if pat.is_empty() {
            return io.say(&format!("* {cmd} (\\Noselect) \"/\" \"\"")).await;
        }
        let mut names = vec!["INBOX".to_string(), "Sent".to_string()];
        names.extend(self.book().folders().keys().cloned());
        let pat = format!("{base}{pat}");
        for n in &names {
            if !matches(pat.as_bytes(), n.as_bytes()) {
                continue;
            }
            let inside = format!("{n}/");
            let children = if names.iter().any(|x| x.starts_with(&inside)) {
                "\\HasChildren"
            } else {
                "\\HasNoChildren"
            };
            let special = DEFAULTS.iter().chain([&("Sent", "\\Sent")]);
            let special = special
                .filter(|(d, _)| d == n)
                .map(|(_, u)| format!(" {u}"));
            io.say(&format!(
                "* {cmd} ({children}{}) \"/\" {}",
                special.collect::<String>(),
                mime::string(n)
            ))
            .await?;
        }
        Ok(())
    }

    async fn select(
        &mut self,
        io: &mut Io,
        name: String,
        l: Listing,
        readonly: bool,
    ) -> std::io::Result<String> {
        let all = flag_names(!0);
        let mut s = format!(
            "* {} EXISTS\r\n* 0 RECENT\r\n* FLAGS ({all})\r\n* OK [PERMANENTFLAGS ({all})] flags\r\n",
            l.items.len()
        );
        if let Some(i) = l.items.iter().position(|m| m.flags & SEEN == 0) {
            let _ = write!(s, "* OK [UNSEEN {}] first unseen\r\n", i + 1);
        }
        let _ = write!(
            s,
            "* OK [UIDVALIDITY {}] uids valid\r\n* OK [UIDNEXT {}] next uid",
            l.validity, l.next
        );
        io.say(&s).await?;
        self.mailbox = Some(Mailbox {
            name,
            readonly,
            validity: l.validity,
            next: l.next,
            items: l.items,
        });
        let mode = if readonly { "READ-ONLY" } else { "READ-WRITE" };
        Ok(format!("OK [{mode}] done"))
    }

    fn change_folder(&self, cmd: &str, name: &str, to: &str) -> String {
        let (name, to) = (name.trim_end_matches('/'), to.trim_end_matches('/'));
        let there = |n: &str| self.folder_name(n);
        let new = if cmd == "RENAME" { to } else { name };
        if cmd != "DELETE" && there(new).is_some() {
            return "NO [ALREADYEXISTS] there is such a folder".into();
        }
        let old = there(name).unwrap_or_default();
        if matches!(old.as_str(), "INBOX" | "Sent") {
            return "NO [CANNOT] this folder is always there".into();
        }
        let r = match cmd {
            "CREATE" => self.book().create(name),
            "DELETE" => self.book().delete(&old),
            _ => self.book().rename(&old, to),
        };
        match r {
            Ok(()) => "OK done".into(),
            Err(e) => format!("NO {e}"),
        }
    }

    /// Put a mail into a folder; `args` may hold flags and a date before it.
    fn append(&self, folder: &str, args: &[String], data: Vec<u8>) -> String {
        let Some(name) = self.folder_name(folder) else {
            return "NO [TRYCREATE] no such folder".into();
        };
        if name == "INBOX" {
            return "NO [CANNOT] only mail from the mesh can be in this folder".into();
        }
        if name == "Sent" {
            // A client that learns which one is its mail does not show it twice.
            let l = self.load("Sent");
            let found = l.as_ref().and_then(|l| {
                let m = parse_mail(&data, &self.domain).ok()?;
                let mine = |r: &MessageRecord| {
                    r.message.body == crate::address::payload(&m, &r.message.destination)
                };
                let mut newest = l.items.iter().rev().take(50);
                let item = newest.find(|i| i.mesh.as_deref().is_some_and(mine))?;
                Some(format!("[APPENDUID {} {}] ", l.validity, item.uid))
            });
            return format!(
                "OK {}sent mail is in the Sent folder already",
                found.unwrap_or_default()
            );
        }
        let flags = args.iter().find(|a| a.starts_with('('));
        let m = Kept::new(
            flags.map_or(0, |f| flag_bits(f)),
            am_host::util::now_ms(),
            None,
        );
        let added = self.book().add(&name, vec![(data, m)]);
        self.books.changed.send_modify(|n| *n += 1);
        match added {
            Ok(uids) => {
                let v = self.load(&name).map_or(0, |l| l.validity);
                format!("OK [APPENDUID {v} {}] done", uid_set(&uids))
            }
            Err(e) => format!("NO {e}"),
        }
    }

    /// Copy mail of the selected folder. Returns the COPYUID code, or a refusal.
    fn copy(&self, picked: &[usize], to: &str) -> Result<String, String> {
        let mb = self.mailbox.as_ref().expect("selected");
        if picked.is_empty() {
            return Ok(String::new());
        }
        let items = || picked.iter().map(|&k| &mb.items[k]);
        let from: Vec<u64> = items().map(|i| i.uid).collect();
        let (validity, uids) = if matches!(to, "INBOX" | "Sent") {
            // Only back to where it was deleted.
            let msgs = self.mesh_messages(to);
            let back: Option<Vec<(String, u64)>> = items()
                .map(|i| {
                    let key = i.of.clone().filter(|_| i.mesh.is_none())?;
                    let m = msgs
                        .iter()
                        .find(|m| mesh_key(to, &m.id.to_string()) == key)?;
                    Some((key, m.seq))
                })
                .collect();
            let (keys, uids): (Vec<String>, Vec<u64>) = back
                .ok_or("NO [CANNOT] only mail that was deleted from this folder can go there")?
                .into_iter()
                .unzip();
            let mut b = self.book();
            b.restore(to, &keys).map_err(|e| format!("NO {e}"))?;
            (self.uidvalidity.saturating_add(b.restored(to)), uids)
        } else {
            let mut mail = Vec::new();
            for i in items() {
                let text = self.text(&mb.name, i).ok_or("NO the mail can't be read")?;
                let kept = Kept::new(i.flags & !DELETED, i.date_ms, i.of.clone());
                mail.push((text, kept));
            }
            let mut b = self.book();
            let uids = b.add(to, mail).map_err(|e| format!("NO {e}"))?;
            (b.folders().get(to).map_or(0, |f| f.validity), uids)
        };
        self.books.changed.send_modify(|n| *n += 1);
        Ok(format!(
            "[COPYUID {validity} {} {}] ",
            uid_set(&from),
            uid_set(&uids)
        ))
    }

    /// Positions of the mail that a sequence set names.
    fn pick(&self, set: &str, uid: bool) -> Vec<usize> {
        let mb = self.mailbox.as_ref().expect("selected");
        let values: Vec<u64> = if uid {
            mb.items.iter().map(|m| m.uid).collect()
        } else {
            (1..=mb.items.len() as u64).collect()
        };
        select_set(set, &values)
    }

    /// Uid, message of the mesh and flags of mail of the selected folder.
    fn marks(&self, picked: &[usize]) -> Vec<(u64, Option<String>, u8)> {
        let mb = self.mailbox.as_ref().expect("selected");
        picked
            .iter()
            .map(|&k| &mb.items[k])
            .map(|i| (i.uid, i.of.clone(), i.flags))
            .collect()
    }

    /// Take out what is marked as deleted, of the uids in `set` or of all.
    fn expunge(&self, set: Option<&str>) {
        let mb = self.mailbox.as_ref().expect("selected");
        let mut picked = self.pick(set.unwrap_or("1:*"), set.is_some());
        picked.retain(|&k| mb.items[k].flags & DELETED != 0);
        self.take_out(&mb.name, self.marks(&picked));
    }

    /// Tell the client what changed in the selected folder.
    async fn refresh(&mut self, io: &mut Io) -> std::io::Result<()> {
        let Some(name) = self.mailbox.as_ref().map(|m| m.name.clone()) else {
            return Ok(());
        };
        let fresh = self.load(&name);
        let mb = self.mailbox.as_mut().expect("selected");
        if fresh.as_ref().is_some_and(|l| l.validity != mb.validity) {
            // Mail came back with its old uid, which the client would not look for. Only
            // a new connection tells it to read the whole folder again.
            io.say("* BYE the folder changed, connect again").await?;
            return Err(std::io::Error::other("folder changed"));
        }
        // The folder may be deleted by now.
        let (next, fresh) = fresh.map_or((mb.next, Vec::new()), |l| (l.next, l.items));
        let (mut say, mut flagged) = (Vec::new(), Vec::new());
        for k in (0..mb.items.len()).rev() {
            let Some(now) = fresh.iter().find(|f| f.uid == mb.items[k].uid) else {
                mb.items.remove(k);
                say.push(format!("* {} EXPUNGE", k + 1));
                continue;
            };
            if now.flags != mb.items[k].flags {
                mb.items[k].flags = now.flags;
                flagged.push(now.uid);
            }
        }
        for (k, i) in mb.items.iter().enumerate() {
            if flagged.contains(&i.uid) {
                say.push(format!(
                    "* {} FETCH (UID {} FLAGS ({}))",
                    k + 1,
                    i.uid,
                    flag_names(i.flags)
                ));
            }
        }
        let known = mb.items.len();
        let old = mb.next;
        mb.items.extend(fresh.into_iter().filter(|f| f.uid >= old));
        mb.next = next.max(old);
        if mb.items.len() != known {
            say.push(format!("* {} EXISTS", mb.items.len()));
        }
        for s in say {
            io.say(&s).await?;
        }
        Ok(())
    }

    async fn idle(&mut self, io: &mut Io) -> std::io::Result<String> {
        let mut events = self.node.subscribe();
        let mut changed = self.books.changed.subscribe();
        io.say("+ idling").await?;
        self.refresh(io).await?;
        let mut tick = tokio::time::interval(IDLE_TICK);
        tick.tick().await;
        loop {
            tokio::select! {
                l = io.line() => {
                    l?;
                    return Ok("OK idle done".into());
                }
                ev = events.recv() => {
                    if matches!(ev, Ok(NodeEvent::Message { .. } | NodeEvent::MessageState { .. }) | Err(_)) {
                        self.refresh(io).await?;
                    }
                }
                _ = changed.changed() => self.refresh(io).await?,
                _ = tick.tick() => io.say("* OK still here").await?,
            }
        }
    }

    /// Whether the mail at `k` of the selected folder fulfils a condition.
    fn found(&self, key: &Key, k: usize) -> bool {
        let mb = self.mailbox.as_ref().expect("selected");
        let item = &mb.items[k];
        let text = || self.text(&mb.name, item).unwrap_or_default();
        match key {
            Key::All => true,
            Key::Nothing => false,
            Key::Has(f) => item.flags & f != 0,
            Key::Lacks(f) => item.flags & f == 0,
            Key::Uid(set) => self.pick(set, true).contains(&k),
            Key::Number(set) => self.pick(set, false).contains(&k),
            Key::Header(name, what) => headers(&text()).0.iter().any(|(n, v)| {
                n.eq_ignore_ascii_case(name) && decode_words(v).to_lowercase().contains(what)
            }),
            Key::Text(what, body) => {
                let raw = text();
                let m = mime::parse(&raw);
                let in_body = String::from_utf8_lossy(&raw[m.body.clone()])
                    .to_lowercase()
                    .contains(what);
                in_body
                    || !body
                        && headers(&raw)
                            .0
                            .iter()
                            .any(|(_, v)| decode_words(v).to_lowercase().contains(what))
            }
            Key::Days(from, to) => (*from..*to).contains(&day(item.date_ms)),
            Key::Larger(n) => text().len() > *n,
            Key::Smaller(n) => text().len() < *n,
            Key::Not(x) => !self.found(x, k),
            Key::Or(a, b) => self.found(a, k) || self.found(b, k),
            Key::And(all) => all.iter().all(|x| self.found(x, k)),
        }
    }

    async fn store(
        &mut self,
        io: &mut Io,
        set: &str,
        op: &str,
        flags: &str,
        uid: bool,
    ) -> std::io::Result<()> {
        let op = op.to_ascii_uppercase();
        let bits = flag_bits(flags);
        let picked = self.pick(set, uid);
        let mb = self.mailbox.as_mut().expect("selected");
        for &k in &picked {
            let f = &mut mb.items[k].flags;
            *f = match op.as_bytes().first() {
                Some(b'+') => *f | bits,
                Some(b'-') => *f & !bits,
                _ => bits,
            };
        }
        let name = mb.name.clone();
        self.keep_flags(&name, self.marks(&picked));
        if !op.ends_with(".SILENT") {
            self.fetch(io, set, "(FLAGS)", uid).await?;
        }
        Ok(())
    }

    async fn fetch(
        &mut self,
        io: &mut Io,
        set: &str,
        items: &str,
        uid: bool,
    ) -> std::io::Result<()> {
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
        let has = |what: &str| list.iter().any(|i| i.eq_ignore_ascii_case(what));
        let needs_text = list.iter().any(|i| {
            !["UID", "FLAGS", "INTERNALDATE"]
                .iter()
                .any(|x| x.eq_ignore_ascii_case(i))
        });
        let reads = list.iter().any(|i| {
            let i = i.to_ascii_uppercase();
            i.starts_with("BODY[") || i == "RFC822" || i == "RFC822.TEXT"
        });
        let picked = self.pick(set, uid);
        for &k in &picked {
            let mb = self.mailbox.as_mut().expect("selected");
            let read = reads && !mb.readonly && mb.items[k].flags & SEEN == 0;
            if read {
                mb.items[k].flags |= SEEN;
                let name = mb.name.clone();
                self.keep_flags(&name, self.marks(&[k]));
            }
            let mb = self.mailbox.as_ref().expect("selected");
            let item = &mb.items[k];
            let raw = if needs_text {
                // Deleted on another connection.
                let Some(raw) = self.text(&mb.name, item) else {
                    continue;
                };
                raw
            } else {
                Vec::new()
            };
            let mail = mime::parse(&raw);
            let mut out = format!("* {} FETCH (", k + 1).into_bytes();
            let first = out.len();
            for what in &list {
                let piece = if what.eq_ignore_ascii_case("FLAGS") {
                    Vec::new()
                } else {
                    fetch_item(what, item, &raw, &mail)
                };
                if !piece.is_empty() {
                    if out.len() > first {
                        out.push(b' ');
                    }
                    out.extend(piece);
                }
            }
            if has("FLAGS") || read {
                if out.len() > first {
                    out.push(b' ');
                }
                out.extend(format!("FLAGS ({})", flag_names(item.flags)).into_bytes());
            }
            out.extend(b")\r\n");
            io.w.write_all(&out).await?;
        }
        Ok(())
    }
}

fn literal(what: &str, data: &[u8]) -> Vec<u8> {
    let mut out = format!("{what} {{{}}}\r\n", data.len()).into_bytes();
    out.extend_from_slice(data);
    out
}

/// The header lines of these fields, or of all others.
fn header_fields(header: &[u8], fields: &[String], not: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut listed = false;
    for line in header.split_inclusive(|b| *b == b'\n') {
        if line.trim_ascii().is_empty() {
            continue;
        }
        // A line that starts with a space goes on with the field before it.
        if !line.starts_with(b" ") && !line.starts_with(b"\t") {
            let name = line.split(|b| *b == b':').next().unwrap_or(b"");
            listed = fields
                .iter()
                .any(|f| f.as_bytes().eq_ignore_ascii_case(name.trim_ascii()));
        }
        if listed != not {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// A section such as `1.2`, `HEADER` or `HEADER.FIELDS (To Cc)`.
fn section(what: &str, raw: &[u8], mail: &mime::Part) -> Vec<u8> {
    let Some((part, rest)) = mail.numbered(what) else {
        return Vec::new();
    };
    let whole = std::ptr::eq(part, mail);
    let up = rest.to_ascii_uppercase();
    let header = &raw[part.header.clone()];
    match up.as_str() {
        "" if what.is_empty() => raw.to_vec(),
        "" | "TEXT" => raw[part.body.clone()].to_vec(),
        "MIME" if whole => header_fields(
            header,
            &["Content-Type", "Content-Transfer-Encoding"].map(String::from),
            false,
        ),
        "MIME" | "HEADER" => header.to_vec(),
        _ if up.starts_with("HEADER.FIELDS") => {
            let inner = rest
                .find('(')
                .and_then(|a| rest.rfind(')').map(|b| &rest[a + 1..b.max(a + 1)]))
                .unwrap_or("");
            header_fields(header, &tokens(inner), up.starts_with("HEADER.FIELDS.NOT"))
        }
        _ => Vec::new(),
    }
}

/// One FETCH item; empty if it is not known.
fn fetch_item(what: &str, item: &Item, raw: &[u8], mail: &mime::Part) -> Vec<u8> {
    let up = what.to_ascii_uppercase();
    match up.as_str() {
        "UID" => format!("UID {}", item.uid).into_bytes(),
        "INTERNALDATE" => format!("INTERNALDATE \"{}\"", imap_date(item.date_ms)).into_bytes(),
        "RFC822.SIZE" => format!("RFC822.SIZE {}", raw.len()).into_bytes(),
        "ENVELOPE" => format!("ENVELOPE {}", mime::envelope(&headers(raw).0)).into_bytes(),
        "BODY" | "BODYSTRUCTURE" => {
            format!("{up} {}", mail.structure(raw, up == "BODYSTRUCTURE")).into_bytes()
        }
        "RFC822" => literal(&up, raw),
        "RFC822.HEADER" => literal(&up, &raw[mail.header.clone()]),
        "RFC822.TEXT" => literal(&up, &raw[mail.body.clone()]),
        _ if up.starts_with("BODY[") || up.starts_with("BODY.PEEK[") => {
            let open = what.find('[').unwrap_or(0);
            let close = what.rfind(']').unwrap_or(what.len()).max(open + 1);
            let name = &what[open + 1..close];
            let data = section(name, raw, mail);
            let partial = what.get(close + 1..).unwrap_or("");
            let Some(p) = partial.strip_prefix('<').and_then(|p| p.strip_suffix('>')) else {
                return literal(&format!("BODY[{name}]"), &data);
            };
            let (start, len) = p.split_once('.').unwrap_or((p, ""));
            let start: usize = start.parse().unwrap_or(0);
            let len: usize = len.parse().unwrap_or(usize::MAX);
            let s = start.min(data.len());
            let e = s.saturating_add(len).min(data.len());
            literal(&format!("BODY[{name}]<{start}>"), &data[s..e])
        }
        _ => Vec::new(),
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
