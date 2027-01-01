//! Gateway tickets: everything another gateway needs to connect to this one, in one
//! signed, dated blob that fits a QR code, a chat message or a sheet of paper.
//!
//! A ticket names the gateway's key, its endpoints when the ticket was made, and up to
//! [`MAX_TICKET_PEERS`] keys of gateways it was connected to, so that a newcomer who
//! reaches it also learns where to look next. The gateway signs it, so a ticket cannot
//! be altered in transit, and it is dated, so that a stale one is recognisably stale.
//! The endpoints are hints like any other: the handshake proves the key.
//!
//! A ticket may also name the gateway's home region (an H3 cell at
//! [`am_geo::Cell::REGION_RES`]), so that other gateways can choose regional peers, also
//! among gateways that carry no radio and so publish no catalog record. A ticket with a
//! region is version 2; one without stays version 1, byte for byte as before. Gateways
//! that know only version 1 refuse version 2 tickets.
//!
//! Bytes between the fields that a reader knows and the signature are fields of a later
//! version: covered by the signature, kept, and passed on with the ticket (see
//! [`crate::LATER_MAX`]). So a later version adds fields there, and keeps the version byte.

use alloc::vec::Vec;

use ed25519_dalek::{Signature as DalekSig, Verifier as _, VerifyingKey};

use crate::record::{MAX_ENDPOINTS, MAX_ENDPOINT_LEN};
use crate::{split_sig, Minutes, PublicKey, Signature, LATER_MAX};
use am_geo::Cell;

/// Most other gateways a ticket names.
pub const MAX_TICKET_PEERS: usize = 3;
/// Longest encoded ticket (bytes), with room for what a later version adds.
pub const MAX_TICKET_LEN: usize = KNOWN_LEN + LATER_MAX;
/// Longest ticket this version makes.
const KNOWN_LEN: usize =
    1 + 32 + 4 + 1 + MAX_ENDPOINTS * (1 + MAX_ENDPOINT_LEN) + 1 + MAX_TICKET_PEERS * 32 + 8 + 64;

const VERSION: u8 = 1;
/// Version 1 plus the home region.
const VERSION_REGION: u8 = 2;
const LABEL: &[u8] = b"aegis-gateway-ticket-v1";

/// Why a ticket is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketError {
    /// Bytes do not decode, or a field is over its limit.
    Malformed,
    /// Unknown version.
    Version,
    /// The signature does not verify under the ticket's key.
    BadSignature,
}

/// A ticket's fields, before signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketBody {
    /// The gateway's key.
    pub key: PublicKey,
    /// When it was made (unix minutes).
    pub issued: Minutes,
    /// Its endpoints, in the catalog's text form, best first.
    pub endpoints: Vec<Vec<u8>>,
    /// Other gateways it was connected to.
    pub peers: Vec<PublicKey>,
    /// Its home region, if it has a position.
    pub region: Option<Cell>,
}

/// A signed ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket {
    body: TicketBody,
    /// The fields as signed, with any of a later version.
    signed: Vec<u8>,
    sig: Signature,
}

impl core::ops::Deref for Ticket {
    type Target = TicketBody;
    fn deref(&self) -> &TicketBody {
        &self.body
    }
}

impl TicketBody {
    fn check(&self) -> Result<(), TicketError> {
        let ok = self.endpoints.len() <= MAX_ENDPOINTS
            && self
                .endpoints
                .iter()
                .all(|e| !e.is_empty() && e.len() <= MAX_ENDPOINT_LEN)
            && self.peers.len() <= MAX_TICKET_PEERS
            && self
                .region
                .is_none_or(|c| c.resolution() == Cell::REGION_RES);
        if ok {
            Ok(())
        } else {
            Err(TicketError::Malformed)
        }
    }

    fn write(&self, v: &mut Vec<u8>) {
        v.push(if self.region.is_some() {
            VERSION_REGION
        } else {
            VERSION
        });
        v.extend_from_slice(&self.key);
        v.extend_from_slice(&self.issued.to_be_bytes());
        #[allow(clippy::cast_possible_truncation)] // checked: at most MAX_ENDPOINTS
        v.push(self.endpoints.len() as u8);
        for e in &self.endpoints {
            #[allow(clippy::cast_possible_truncation)] // checked: at most MAX_ENDPOINT_LEN
            v.push(e.len() as u8);
            v.extend_from_slice(e);
        }
        #[allow(clippy::cast_possible_truncation)] // checked: at most MAX_TICKET_PEERS
        v.push(self.peers.len() as u8);
        for p in &self.peers {
            v.extend_from_slice(p);
        }
        if let Some(c) = self.region {
            v.extend_from_slice(&c.to_bytes());
        }
    }

    /// Sign with the gateway's key (`sign` signs with the key named in `self.key`).
    ///
    /// # Errors
    /// [`TicketError::Malformed`] over a limit; [`TicketError::BadSignature`] if `sign`
    /// used another key.
    pub fn sign(self, sign: impl FnOnce(&[u8]) -> Signature) -> Result<Ticket, TicketError> {
        self.check()?;
        let mut signed = Vec::with_capacity(160);
        self.write(&mut signed);
        let sig = sign(&[LABEL, &signed].concat());
        let t = Ticket {
            body: self,
            signed,
            sig,
        };
        t.verify()?;
        Ok(t)
    }
}

impl Ticket {
    fn verify(&self) -> Result<(), TicketError> {
        let ok = VerifyingKey::from_bytes(&self.body.key).is_ok_and(|k| {
            k.verify(
                &[LABEL, &self.signed].concat(),
                &DalekSig::from_bytes(&self.sig),
            )
            .is_ok()
        });
        if ok {
            Ok(())
        } else {
            Err(TicketError::BadSignature)
        }
    }

    /// The fields.
    #[must_use]
    pub fn body(&self) -> &TicketBody {
        &self.body
    }

    /// Encoded.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        [&self.signed[..], &self.sig].concat()
    }

    /// Decode and check the signature.
    ///
    /// # Errors
    /// [`TicketError`].
    pub fn decode(b: &[u8]) -> Result<Self, TicketError> {
        if b.len() > MAX_TICKET_LEN {
            return Err(TicketError::Malformed);
        }
        let (signed, sig) = split_sig(b).ok_or(TicketError::Malformed)?;
        let mut r = signed;
        let mut take = |n: usize| -> Result<&[u8], TicketError> {
            if r.len() < n {
                return Err(TicketError::Malformed);
            }
            let (a, rest) = r.split_at(n);
            r = rest;
            Ok(a)
        };
        let version = take(1)?[0];
        if version != VERSION && version != VERSION_REGION {
            return Err(TicketError::Version);
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(take(32)?);
        let mut m = [0u8; 4];
        m.copy_from_slice(take(4)?);
        let issued = Minutes::from_be_bytes(m);
        let n = usize::from(take(1)?[0]);
        if n > MAX_ENDPOINTS {
            return Err(TicketError::Malformed);
        }
        let mut endpoints = Vec::with_capacity(n);
        for _ in 0..n {
            let len = usize::from(take(1)?[0]);
            endpoints.push(take(len)?.to_vec());
        }
        let n = usize::from(take(1)?[0]);
        if n > MAX_TICKET_PEERS {
            return Err(TicketError::Malformed);
        }
        let mut peers = Vec::with_capacity(n);
        for _ in 0..n {
            let mut p = [0u8; 32];
            p.copy_from_slice(take(32)?);
            peers.push(p);
        }
        let region = if version == VERSION_REGION {
            let mut c = [0u8; 8];
            c.copy_from_slice(take(8)?);
            Some(Cell::from_bytes(c).map_err(|_| TicketError::Malformed)?)
        } else {
            None
        };
        let body = TicketBody {
            key,
            issued,
            endpoints,
            peers,
            region,
        };
        body.check()?;
        let t = Self {
            body,
            signed: signed.to_vec(),
            sig,
        };
        t.verify()?;
        Ok(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn ticket() -> (SigningKey, Ticket) {
        let sk = SigningKey::from_bytes(&[3; 32]);
        let t = TicketBody {
            key: sk.verifying_key().to_bytes(),
            issued: 29_960_190,
            endpoints: vec![
                b"[2001:db8::7]:7400".to_vec(),
                b"relay:https://relay.example.org".to_vec(),
            ],
            peers: vec![[1; 32], [2; 32]],
            region: None,
        }
        .sign(|m| sk.sign(m).to_bytes())
        .unwrap();
        (sk, t)
    }

    fn region() -> Cell {
        Cell::from_lat_lng(40.4, -3.7, Cell::REGION_RES).unwrap()
    }

    #[test]
    fn round_trip() {
        let (_, t) = ticket();
        let b = t.encode();
        assert!(b.len() < 250);
        assert_eq!(Ticket::decode(&b).unwrap(), t);
    }

    #[test]
    fn tampering_and_garbage_are_refused() {
        let (_, t) = ticket();
        let mut b = t.encode();
        b[40] ^= 1;
        assert!(Ticket::decode(&b).is_err());
        let b = t.encode();
        assert_eq!(
            Ticket::decode(&b[..b.len() - 1]),
            Err(TicketError::Malformed)
        );
        let mut b = t.encode();
        b[0] = 9;
        assert_eq!(Ticket::decode(&b), Err(TicketError::Version));
        assert!(Ticket::decode(&[]).is_err());
    }

    #[test]
    fn only_the_gateway_can_sign_its_ticket() {
        let other = SigningKey::from_bytes(&[4; 32]);
        let (sk, _) = ticket();
        let r = TicketBody {
            key: sk.verifying_key().to_bytes(),
            issued: 0,
            endpoints: Vec::new(),
            peers: Vec::new(),
            region: None,
        }
        .sign(|m| other.sign(m).to_bytes());
        assert_eq!(r, Err(TicketError::BadSignature));
    }

    #[test]
    fn the_largest_ticket_fits_the_limit() {
        let sk = SigningKey::from_bytes(&[3; 32]);
        let t = TicketBody {
            key: sk.verifying_key().to_bytes(),
            issued: 0,
            endpoints: vec![vec![b'a'; MAX_ENDPOINT_LEN]; MAX_ENDPOINTS],
            peers: vec![[1; 32]; MAX_TICKET_PEERS],
            region: Some(region()),
        }
        .sign(|m| sk.sign(m).to_bytes())
        .unwrap();
        assert_eq!(t.encode().len(), KNOWN_LEN);
        assert!(Ticket::decode(&t.encode()).is_ok());
    }

    #[test]
    fn a_region_makes_a_version_2_ticket_and_round_trips() {
        let (sk, v1) = ticket();
        assert_eq!(v1.encode()[0], 1);
        let t = TicketBody {
            region: Some(region()),
            ..v1.body().clone()
        }
        .sign(|m| sk.sign(m).to_bytes())
        .unwrap();
        let b = t.encode();
        assert_eq!(b[0], 2);
        assert_eq!(b.len(), v1.encode().len() + 8);
        let back = Ticket::decode(&b).unwrap();
        assert_eq!(back.region, Some(region()));
        // A region at another resolution is refused.
        let fine = Cell::from_lat_lng(40.4, -3.7, 5).unwrap();
        let bad = TicketBody {
            region: Some(fine),
            ..v1.body().clone()
        }
        .sign(|m| sk.sign(m).to_bytes());
        assert!(bad.is_err());
    }

    #[test]
    fn fields_of_a_later_version_are_kept_and_passed_on() {
        let (sk, t) = ticket();
        let known = t.encode().len() - 64;
        let later = |n: usize| {
            let mut b = t.encode();
            b.truncate(known);
            b.resize(known + n, 7);
            let sig = sk.sign(&[LABEL, &b].concat()).to_bytes();
            b.extend_from_slice(&sig);
            b
        };
        let b = later(LATER_MAX);
        let back = Ticket::decode(&b).unwrap();
        assert_eq!(back.body(), t.body());
        assert_eq!(back.encode(), b);
        // Nobody else can add or change them.
        let mut bad = b.clone();
        bad[known] ^= 1;
        assert_eq!(Ticket::decode(&bad), Err(TicketError::BadSignature));
        assert_eq!(
            Ticket::decode(&later(MAX_TICKET_LEN)),
            Err(TicketError::Malformed)
        );
    }
}
