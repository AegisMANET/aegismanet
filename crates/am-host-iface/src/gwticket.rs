//! Gateway tickets on the host: their text form, and finding a gateway's ticket from its
//! address alone.
//!
//! **Text form.** `aegisgw1:` followed by the ticket in unpadded URL-safe base64, about
//! 200 characters: short enough for a QR code or a chat message.
//!
//! **By address.** iroh dials by key, so an address alone is not enough to connect. A
//! gateway therefore answers ticket requests on plain UDP, on its backbone port plus
//! one. A peer configured by address only asks there, checks the ticket's signature,
//! and from then on dials the key the ticket names: trust on first use, so the
//! operator should compare the fingerprint the Status page shows with the other
//! gateway's, by voice or radio. Requests must be at least as large as any answer, so
//! the responder cannot be used to amplify traffic, and answers are rate-limited.
//!
//! **About another node.** A request may name a node id. A node that holds that node's
//! mail answers with that node's ticket, whose signature proves that the answer is
//! right. Any other answers with its own ticket, as does a version that doesn't know
//! the question.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use am_catalog::{Ticket, TicketError};
use base64::Engine as _;
use tokio::net::UdpSocket;

/// Prefix of a ticket's text form.
pub const PREFIX: &str = "aegisgw1:";
/// Size of a ticket request: larger than any answer.
pub const REQUEST_LEN: usize = 600;
const ASK: &[u8; 8] = b"AEGISTK?";
const ANSWER: &[u8; 8] = b"AEGISTK!";
/// Answers per second, at most.
const ANSWERS_PER_SEC: u32 = 20;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// The text form of a ticket.
#[must_use]
pub fn to_text(t: &Ticket) -> String {
    format!("{PREFIX}{}", B64.encode(t.encode()))
}

/// Parse and check a ticket's text form.
///
/// # Errors
/// [`TicketError::Malformed`] if it is not a ticket, or a decoding error.
pub fn from_text(s: &str) -> Result<Ticket, TicketError> {
    let body = s
        .trim()
        .strip_prefix(PREFIX)
        .ok_or(TicketError::Malformed)?;
    let b = B64.decode(body).map_err(|_| TicketError::Malformed)?;
    Ticket::decode(&b)
}

/// A short fingerprint of a key for people to compare: the first 8 bytes in groups of
/// four hex digits (`3f2a-9c1e-5b7d-4e8a`).
#[must_use]
pub fn fingerprint(key: &[u8; 32]) -> String {
    key[..8]
        .chunks(2)
        .map(am_host::util::hex)
        .collect::<Vec<_>>()
        .join("-")
}

/// The ticket port for a backbone port.
#[must_use]
pub fn ticket_port(backbone_port: u16) -> u16 {
    backbone_port.wrapping_add(1)
}

/// Tickets (encoded) of the nodes that this one holds mail for, by node id.
pub type HeldTickets = Arc<Mutex<HashMap<[u8; 16], Vec<u8>>>>;

/// Answer ticket requests on `sock` with whatever `current` holds, or the ticket in
/// `held` of the node asked about, until the socket fails.
pub async fn serve(sock: UdpSocket, current: Arc<Mutex<Option<Vec<u8>>>>, held: HeldTickets) {
    let mut buf = vec![0u8; REQUEST_LEN + 64];
    let mut window = tokio::time::Instant::now();
    let mut sent = 0u32;
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else {
            return;
        };
        if n < REQUEST_LEN || &buf[..8] != ASK {
            continue;
        }
        if window.elapsed() >= Duration::from_secs(1) {
            window = tokio::time::Instant::now();
            sent = 0;
        }
        if sent >= ANSWERS_PER_SEC {
            continue;
        }
        let about = held.lock().expect("lock").get(&buf[24..40]).cloned();
        let Some(ticket) = about.or_else(|| current.lock().expect("lock").clone()) else {
            continue;
        };
        let mut out = Vec::with_capacity(24 + ticket.len());
        out.extend_from_slice(ANSWER);
        out.extend_from_slice(&buf[8..24]);
        out.extend_from_slice(&ticket);
        if out.len() <= n {
            sent += 1;
            let _ = sock.send_to(&out, from).await;
        }
    }
}

/// Ask the gateway at `addr` (its backbone address; the request goes to the ticket
/// port) for its ticket.
///
/// # Errors
/// A message for the operator.
pub async fn fetch(addr: SocketAddr, timeout: Duration) -> Result<Ticket, String> {
    ask(addr, None, timeout).await
}

/// Ask the node at `addr` for the ticket of `node`, whose mail it may hold. The answer
/// may be that node's ticket or, if it has none, its own.
///
/// # Errors
/// A message for the operator.
pub async fn fetch_about(
    addr: SocketAddr,
    node: &[u8; 16],
    timeout: Duration,
) -> Result<Ticket, String> {
    ask(addr, Some(node), timeout).await
}

async fn ask(
    addr: SocketAddr,
    about: Option<&[u8; 16]>,
    timeout: Duration,
) -> Result<Ticket, String> {
    let to = SocketAddr::new(addr.ip(), ticket_port(addr.port()));
    let bind: SocketAddr = if to.is_ipv6() {
        "[::]:0".parse().expect("addr")
    } else {
        "0.0.0.0:0".parse().expect("addr")
    };
    let sock = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&am_host::util::random_bytes::<16>());
    let mut req = vec![0u8; REQUEST_LEN];
    req[..8].copy_from_slice(ASK);
    req[8..24].copy_from_slice(&nonce);
    if let Some(node) = about {
        req[24..40].copy_from_slice(node);
    }
    let mut buf = vec![0u8; REQUEST_LEN + 64];
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        sock.send_to(&req, to).await.map_err(|e| e.to_string())?;
        let wait = Duration::from_millis(700).min(deadline - tokio::time::Instant::now());
        match tokio::time::timeout(wait, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from)))
                if from == to && n > 24 && &buf[..8] == ANSWER && buf[8..24] == nonce =>
            {
                return Ticket::decode(&buf[24..n]).map_err(|e| format!("bad ticket: {e:?}"));
            }
            // Windows reports a closed port here, at once.
            Ok(Err(_)) => tokio::time::sleep(wait).await,
            _ => {}
        }
    }
    Err(format!("no ticket from {to}"))
}

/// Resolve a peer's address text (`203.0.113.5:7400`, `[2001:db8::7]:7400` or
/// `host.example.org:7400`) to socket addresses, IPv6 first.
///
/// # Errors
/// The address does not parse or resolve.
pub async fn resolve(addr: &str) -> Result<Vec<SocketAddr>, String> {
    let mut v: Vec<SocketAddr> = tokio::net::lookup_host(addr)
        .await
        .map_err(|e| format!("{addr}: {e}"))?
        .collect();
    v.sort_by_key(|a| !a.is_ipv6());
    if v.is_empty() {
        return Err(format!("{addr}: no address"));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use am_catalog::TicketBody;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn ticket() -> Ticket {
        let sk = SigningKey::from_bytes(&[5; 32]);
        TicketBody {
            key: sk.verifying_key().to_bytes(),
            issued: 1,
            endpoints: vec![b"203.0.113.5:7400".to_vec()],
            peers: Vec::new(),
            region: None,
        }
        .sign(|m| sk.sign(m).to_bytes())
        .unwrap()
    }

    #[test]
    fn text_round_trip() {
        let t = ticket();
        let s = to_text(&t);
        assert!(s.starts_with(PREFIX));
        assert!(s.len() < 200);
        assert_eq!(from_text(&format!("  {s}\n")).unwrap(), t);
        assert!(from_text("aegisgw1:AAAA").is_err());
        assert!(from_text(&s[1..]).is_err());
    }

    #[test]
    fn fingerprints_are_grouped() {
        assert_eq!(fingerprint(&[0xab; 32]), "abab-abab-abab-abab");
    }

    #[tokio::test]
    async fn a_ticket_is_fetched_by_address() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        let t = ticket();
        let current = Arc::new(Mutex::new(Some(t.encode())));
        tokio::spawn(serve(sock, current, HeldTickets::default()));
        // The backbone port is one below the ticket port.
        let addr: SocketAddr = format!("127.0.0.1:{}", port - 1).parse().unwrap();
        let got = fetch(addr, Duration::from_secs(3)).await.unwrap();
        assert_eq!(got, t);
    }

    #[tokio::test]
    async fn short_requests_get_no_answer() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = sock.local_addr().unwrap();
        tokio::spawn(serve(
            sock,
            Arc::new(Mutex::new(Some(ticket().encode()))),
            HeldTickets::default(),
        ));
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut req = vec![0u8; 64];
        req[..8].copy_from_slice(ASK);
        c.send_to(&req, to).await.unwrap();
        let mut buf = [0u8; 1024];
        let r = tokio::time::timeout(Duration::from_millis(300), c.recv_from(&mut buf)).await;
        assert!(r.is_err());
    }
}
