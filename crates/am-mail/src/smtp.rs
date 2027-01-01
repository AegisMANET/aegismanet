//! SMTP submission (RFC 6409 subset): EHLO, AUTH PLAIN/LOGIN, MAIL, RCPT, DATA, RSET,
//! NOOP, QUIT. Each recipient becomes one mesh message.

use std::net::SocketAddr;
use std::time::Duration;

use am_host::auth::Principal;
use am_host::message::{Destination, MessageClass};
use am_host::{Node, Submission};
use base64::Engine as _;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::address::{parse_address, parse_mail, payload, MAIL_CONTENT_TYPE};

/// Largest raw message accepted, before the class limit is applied to the text.
pub const MAX_RAW: usize = 64 * 1024;
const MAX_RCPT: usize = 16;
const IDLE: Duration = Duration::from_secs(300);

/// Serve SMTP submission until the node stops.
///
/// # Errors
/// The address cannot be bound.
pub async fn serve(node: Node, addr: SocketAddr, domain: String) -> std::io::Result<()> {
    let l = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "SMTP submission listening");
    run(node, l, domain).await
}

/// Serve on an already bound listener until the node stops.
///
/// # Errors
/// Accept failures.
pub async fn run(node: Node, l: TcpListener, domain: String) -> std::io::Result<()> {
    loop {
        tokio::select! {
            () = node.stopped() => return Ok(()),
            acc = l.accept() => {
                let (sock, peer) = acc?;
                // Short answers must not wait for the client's acknowledgement.
                let _ = sock.set_nodelay(true);
                let (node, domain) = (node.clone(), domain.clone());
                tokio::spawn(async move {
                    if let Err(e) = session(node, sock, &domain).await {
                        tracing::debug!(%peer, error = %e, "smtp session ended");
                    }
                });
            }
        }
    }
}

fn b64(s: &str) -> Option<String> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
}

struct Conn {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
}

impl Conn {
    async fn line(&mut self) -> std::io::Result<Option<String>> {
        let line = self.bytes_line().await?;
        Ok(line.map(|l| String::from_utf8_lossy(&l).into_owned()))
    }

    /// A line as it came: mail may be in any character set.
    async fn bytes_line(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        let mut buf = Vec::new();
        let n = tokio::time::timeout(IDLE, (&mut self.r).take(4096).read_until(b'\n', &mut buf))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "idle"))??;
        if n == 0 {
            return Ok(None);
        }
        while matches!(buf.last(), Some(b'\r' | b'\n')) {
            buf.pop();
        }
        Ok(Some(buf))
    }

    async fn say(&mut self, s: &str) -> std::io::Result<()> {
        self.w.write_all(s.as_bytes()).await?;
        self.w.write_all(b"\r\n").await
    }
}

use tokio::io::AsyncReadExt as _;

async fn session(node: Node, sock: TcpStream, domain: &str) -> std::io::Result<()> {
    let (r, w) = sock.into_split();
    let mut c = Conn {
        r: BufReader::new(r),
        w,
    };
    let name = node.config().node.name;
    c.say(&format!("220 {name} AegisMANET ESMTP")).await?;
    let mut user: Option<Principal> = None;
    let mut from: Option<String> = None;
    let mut rcpts: Vec<Destination> = Vec::new();
    // Why a recipient of this mail was refused. Some clients go on with the others, but the
    // mail goes to everyone or to nobody.
    let mut refused: Option<String> = None;
    let max = MessageClass::ALL
        .iter()
        .map(|c| c.max_size())
        .max()
        .unwrap_or(4096);
    while let Some(line) = c.line().await? {
        let (verb, arg) = line.split_once(' ').unwrap_or((&line, ""));
        match verb.to_ascii_uppercase().as_str() {
            "EHLO" => {
                c.say(&format!("250-{name}\r\n250-SIZE {MAX_RAW}\r\n250-8BITMIME\r\n250-ENHANCEDSTATUSCODES\r\n250-AUTH PLAIN LOGIN\r\n250 HELP")).await?;
            }
            "HELO" => c.say(&format!("250 {name}")).await?,
            "AUTH" => {
                let (mech, initial) = arg.split_once(' ').unwrap_or((arg, ""));
                let creds = match mech.to_ascii_uppercase().as_str() {
                    "PLAIN" => {
                        let resp = if initial.is_empty() {
                            c.say("334 ").await?;
                            c.line().await?.unwrap_or_default()
                        } else {
                            initial.to_string()
                        };
                        b64(&resp).and_then(|s| {
                            let mut it = s.split('\0');
                            let _authz = it.next()?;
                            Some((it.next()?.to_string(), it.next()?.to_string()))
                        })
                    }
                    "LOGIN" => {
                        let u = if initial.is_empty() {
                            c.say("334 VXNlcm5hbWU6").await?;
                            c.line().await?.and_then(|l| b64(&l))
                        } else {
                            b64(initial)
                        };
                        c.say("334 UGFzc3dvcmQ6").await?;
                        let p = c.line().await?.and_then(|l| b64(&l));
                        u.zip(p)
                    }
                    _ => {
                        c.say("504 5.5.4 unsupported mechanism").await?;
                        continue;
                    }
                };
                user = match creds {
                    Some((u, p)) => crate::log_in(&node, u, p).await,
                    None => None,
                };
                if user.is_some() {
                    c.say("235 2.7.0 authenticated").await?;
                } else {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    c.say("535 5.7.8 wrong user name or password").await?;
                }
            }
            "MAIL" => {
                if user.is_none() {
                    c.say("530 5.7.0 authentication required").await?;
                } else {
                    from = Some(arg.to_string());
                    rcpts.clear();
                    refused = None;
                    c.say("250 2.1.0 ok").await?;
                }
            }
            "RCPT" => {
                let addr = arg
                    .split_once(':')
                    .map_or("", |(_, a)| a.split_whitespace().next().unwrap_or(""));
                if from.is_none() {
                    c.say("503 5.5.1 MAIL first").await?;
                } else if rcpts.len() >= MAX_RCPT {
                    let why = format!("too many recipients, at most {MAX_RCPT}");
                    c.say(&format!("452 4.5.3 {why}")).await?;
                    refused = Some(why);
                } else if let Some(d) = parse_address(addr, domain) {
                    match node.check_destination(d.clone()) {
                        Ok(()) => {
                            // Someone in both To and Cc gets it once.
                            if !rcpts.contains(&d) {
                                rcpts.push(d);
                            }
                            c.say("250 2.1.5 ok").await?;
                        }
                        Err(e) => {
                            c.say(&format!("550 5.1.1 {e}")).await?;
                            refused = Some(e.to_string());
                        }
                    }
                } else {
                    let why = format!("not a mesh address (use ...@{domain}, @user.{domain}, @channel.{domain}, @role.{domain}, @hops.{domain})");
                    c.say(&format!("550 5.1.1 {why}")).await?;
                    refused = Some(why);
                }
            }
            "DATA" => {
                let Some(p) = user.clone().filter(|_| !rcpts.is_empty()) else {
                    c.say("503 5.5.1 RCPT first").await?;
                    continue;
                };
                c.say("354 end with <CRLF>.<CRLF>").await?;
                let mut raw = Vec::new();
                let mut too_big = false;
                loop {
                    let Some(l) = c.bytes_line().await? else {
                        return Ok(());
                    };
                    if l == b"." {
                        break;
                    }
                    let l = l.strip_prefix(b".").unwrap_or(&l);
                    if raw.len() + l.len() > MAX_RAW {
                        too_big = true;
                    } else {
                        raw.extend_from_slice(l);
                        raw.extend_from_slice(b"\r\n");
                    }
                }
                let reply = if let Some(why) = refused.take() {
                    rcpts.clear();
                    format!("554 5.7.1 sent to nobody: {why}")
                } else if too_big {
                    format!("552 5.3.4 message too large; mesh messages are at most {max} bytes of text")
                } else {
                    deliver(&node, &p, &raw, std::mem::take(&mut rcpts), domain)
                };
                from = None;
                c.say(&reply).await?;
            }
            "RSET" => {
                from = None;
                rcpts.clear();
                refused = None;
                c.say("250 2.0.0 ok").await?;
            }
            "NOOP" => c.say("250 2.0.0 ok").await?,
            "VRFY" => c.say("252 2.5.0 cannot verify").await?,
            "QUIT" => {
                c.say("221 2.0.0 bye").await?;
                return Ok(());
            }
            "STARTTLS" => c.say("454 4.7.0 TLS not available yet").await?,
            _ => c.say("500 5.5.2 unrecognised command").await?,
        }
    }
    Ok(())
}

/// Send one message to each recipient, or to none of them if any would be refused.
fn deliver(
    node: &Node,
    p: &Principal,
    raw: &[u8],
    rcpts: Vec<Destination>,
    domain: &str,
) -> String {
    let m = match parse_mail(raw, domain) {
        Ok(m) => m,
        Err(e) => return format!("554 5.6.1 {e}"),
    };
    let subs: Vec<Submission> = rcpts
        .into_iter()
        .map(|destination| Submission {
            class: m.class,
            priority: None,
            body: payload(&m, &destination),
            destination,
            lifetime_s: None,
            protection: am_host::message::Protection::Signed,
            content_type: MAIL_CONTENT_TYPE.into(),
            region: None,
        })
        .collect();
    for sub in &subs {
        if let Err(e) = node.check_submission(p, sub.clone()) {
            // Mail programs put the whole mail that is answered under the answer.
            let quotes = sub.body.len() > sub.class.max_size()
                && sub.body.lines().any(|l| l.starts_with('>'));
            let tip = if quotes {
                "; remove the older text below your answer"
            } else {
                ""
            };
            return format!("554 5.7.1 sent to nobody: {e}{tip}");
        }
    }
    let total = subs.len();
    let mut ids = Vec::new();
    for sub in subs {
        match node.submit(p, sub, m.from_name.clone()) {
            Ok(r) => ids.push(r.id.to_string()),
            // The store failed, or the directory changed just now.
            Err(e) => {
                return format!(
                    "554 5.3.0 sent to {} of {total} recipients, see the Sent folder: {e}",
                    ids.len()
                )
            }
        }
    }
    format!("250 2.0.0 queued as {}", ids.join(","))
}
