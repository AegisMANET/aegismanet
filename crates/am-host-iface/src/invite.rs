//! Invitations: a way into the mesh that needs no infrastructure.
//!
//! Any node makes one. It holds the signed tickets of a few nodes that can be reached,
//! and a few nodes of the DHT, as one line of text that fits a QR code, a message, a
//! file on a stick or a sheet of paper. A node that takes one dials the nodes in it. The
//! tickets may be old by then: their addresses are worth a try, and the handshake
//! proves the key.

use std::net::SocketAddrV4;

use am_catalog::{Ticket, TicketError};
use base64::Engine as _;

/// Prefix of an invitation.
pub const PREFIX: &str = "aegisjoin1:";
/// Most tickets in an invitation.
pub const MAX_TICKETS: usize = 3;
/// Most DHT nodes in an invitation.
pub const MAX_DHT_NODES: usize = 4;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// What an invitation holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Invitation {
    /// Nodes to connect to.
    pub tickets: Vec<Ticket>,
    /// Nodes of the DHT to start from.
    pub dht: Vec<SocketAddrV4>,
}

impl Invitation {
    /// As text. What is over the limits is left out.
    #[must_use]
    pub fn to_text(&self) -> String {
        let tickets: Vec<Vec<u8>> = self
            .tickets
            .iter()
            .take(MAX_TICKETS)
            .map(Ticket::encode)
            .collect();
        let list = pack(&tickets);
        let mut b = Vec::from(u16::try_from(list.len()).unwrap_or(0).to_be_bytes());
        b.extend_from_slice(&list);
        for a in self.dht.iter().take(MAX_DHT_NODES) {
            b.extend_from_slice(&a.ip().octets());
            b.extend_from_slice(&a.port().to_be_bytes());
        }
        format!("{PREFIX}{}", B64.encode(b))
    }

    /// Read an invitation. Line breaks and spaces in it, as from a mail, don't matter.
    ///
    /// # Errors
    /// It is no invitation, or holds no node at all.
    pub fn from_text(s: &str) -> Result<Self, TicketError> {
        let s: String = s.split_whitespace().collect();
        let b = s
            .strip_prefix(PREFIX)
            .and_then(|b| B64.decode(b).ok())
            .ok_or(TicketError::Malformed)?;
        let (len, rest) = b.split_first_chunk::<2>().ok_or(TicketError::Malformed)?;
        let (list, dht) = rest
            .split_at_checked(usize::from(u16::from_be_bytes(*len)))
            .ok_or(TicketError::Malformed)?;
        let tickets = unpack(list)
            .into_iter()
            .take(MAX_TICKETS)
            .map(Ticket::decode)
            .collect::<Result<Vec<_>, _>>()?;
        let dht = dht
            .chunks_exact(6)
            .take(MAX_DHT_NODES)
            .map(|c| {
                SocketAddrV4::new(
                    [c[0], c[1], c[2], c[3]].into(),
                    u16::from_be_bytes([c[4], c[5]]),
                )
            })
            .collect::<Vec<_>>();
        if tickets.is_empty() && dht.is_empty() {
            return Err(TicketError::Malformed);
        }
        Ok(Self { tickets, dht })
    }
}

/// Encoded tickets one after the other, each after its length (2 bytes): also how
/// neighbours pass them on.
#[must_use]
pub fn pack(tickets: &[Vec<u8>]) -> Vec<u8> {
    let mut v = Vec::new();
    for t in tickets {
        if let Ok(n) = u16::try_from(t.len()) {
            v.extend_from_slice(&n.to_be_bytes());
            v.extend_from_slice(t);
        }
    }
    v
}

/// The other way. Stops at the first that is cut short.
#[must_use]
pub fn unpack(mut b: &[u8]) -> Vec<&[u8]> {
    let mut v = Vec::new();
    while let Some((n, rest)) = b.split_first_chunk::<2>() {
        let Some((t, rest)) = rest.split_at_checked(usize::from(u16::from_be_bytes(*n))) else {
            break;
        };
        v.push(t);
        b = rest;
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use am_catalog::TicketBody;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn ticket(seed: u8) -> Ticket {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        TicketBody {
            key: sk.verifying_key().to_bytes(),
            issued: 1,
            endpoints: vec![b"203.0.113.5:7400".to_vec(), b"[2001:db8::7]:7400".to_vec()],
            peers: vec![[4; 32]; 3],
            region: None,
        }
        .sign(|m| sk.sign(m).to_bytes())
        .unwrap()
    }

    #[test]
    fn it_survives_a_mail_and_fits_a_qr_code() {
        let i = Invitation {
            tickets: vec![ticket(1), ticket(2), ticket(3)],
            dht: vec!["192.0.2.1:6881".parse().unwrap(); 4],
        };
        let text = i.to_text();
        assert!(am_host::qr::encode(&text).is_ok(), "{}", text.len());
        let (a, b) = text.split_at(70);
        assert_eq!(Invitation::from_text(&format!(" {a}\r\n{b}\n")).unwrap(), i);
    }

    #[test]
    fn a_changed_or_empty_one_is_refused() {
        let text = Invitation {
            tickets: vec![ticket(1)],
            dht: Vec::new(),
        }
        .to_text();
        let mut changed = text.clone().into_bytes();
        changed[60] = if changed[60] == b'A' { b'B' } else { b'A' };
        assert!(Invitation::from_text(std::str::from_utf8(&changed).unwrap()).is_err());
        assert!(Invitation::from_text(&Invitation::default().to_text()).is_err());
        assert!(Invitation::from_text("hello").is_err());
    }
}
