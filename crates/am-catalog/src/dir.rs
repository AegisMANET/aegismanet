//! Person directory records: what a gateway says about a person who signed in there (or
//! was created at its desk), signed with the gateway's node key, so the gateways can
//! share their directories over the backbone.
//!
//! A record names an identity and says whether it is listed. A listed record carries
//! the person's signed identity document (which binds the handle, and so the address,
//! to the identity id) and an optional full name. An unlisted record carries neither:
//! it only supersedes earlier listed records for the same identity, so that unlisting
//! spreads as far as listing did. The newest record for an identity (highest `seq`)
//! wins. Records expire; a gateway republishes when the person signs in again.
//!
//! Gateways are trusted nodes: a receiver accepts records only from gateways in its
//! catalog, and checks the signature and, for a listed record, that the identity
//! document is valid and is for the record's identity (the host does that check, as
//! it owns identity documents).

use alloc::string::String;
use alloc::vec::Vec;

use am_trust::{PublicKey, Signature};

use crate::{Minutes, RecordError};

/// Longest identity document a record carries, in bytes.
pub const MAX_DOC: usize = 4096;
/// Longest full name, in bytes of UTF-8.
pub const MAX_FULL_NAME: usize = 400;
/// Longest a record may live, in minutes (31 days).
pub const MAX_TTL: Minutes = 31 * 24 * 60;

const LABEL: &[u8] = b"aegis-directory-v1";
const VERSION: u8 = 1;

/// A listed person: what lookups show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    /// The person's identity document, encoded.
    pub identity_doc: Vec<u8>,
    /// Full name, possibly empty.
    pub full_name: String,
}

/// The signed fields of a [`DirRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirBody {
    /// The identity id.
    pub identity: [u8; 16],
    /// Newer wins: the publishing gateway's clock, unix seconds, when the person last
    /// signed in or the entry last changed.
    pub seq: u64,
    /// When the record lapses.
    pub expires: Minutes,
    /// The gateway that publishes it (and where the person signed in).
    pub publisher: PublicKey,
    /// `Some` when listed.
    pub listing: Option<Listing>,
}

/// A signed directory record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirRecord {
    body: DirBody,
    sig: Signature,
}

impl DirBody {
    fn write(&self, v: &mut Vec<u8>) {
        v.push(VERSION);
        v.extend_from_slice(&self.identity);
        v.extend_from_slice(&self.seq.to_be_bytes());
        v.extend_from_slice(&self.expires.to_be_bytes());
        v.extend_from_slice(&self.publisher);
        match &self.listing {
            None => v.push(0),
            Some(l) => {
                v.push(1);
                v.extend_from_slice(&(l.identity_doc.len() as u16).to_be_bytes());
                v.extend_from_slice(&l.identity_doc);
                v.extend_from_slice(&(l.full_name.len() as u16).to_be_bytes());
                v.extend_from_slice(l.full_name.as_bytes());
            }
        }
    }

    fn signed_bytes(&self) -> Vec<u8> {
        let mut v = Vec::from(LABEL);
        self.write(&mut v);
        v
    }

    fn check_shape(&self) -> Result<(), RecordError> {
        let ok = self.listing.as_ref().is_none_or(|l| {
            !l.identity_doc.is_empty()
                && l.identity_doc.len() <= MAX_DOC
                && l.full_name.len() <= MAX_FULL_NAME
        });
        if ok {
            Ok(())
        } else {
            Err(RecordError::Malformed)
        }
    }

    /// Sign with the publisher's key.
    ///
    /// # Errors
    /// [`RecordError::Malformed`] for fields out of bounds, [`RecordError::BadSignature`]
    /// if `sign` does not sign with `publisher`.
    pub fn sign(self, sign: impl FnOnce(&[u8]) -> Signature) -> Result<DirRecord, RecordError> {
        self.check_shape()?;
        let msg = self.signed_bytes();
        let sig = sign(&msg);
        check_sig(&self.publisher, &msg, &sig)?;
        Ok(DirRecord { body: self, sig })
    }
}

fn check_sig(key: &PublicKey, msg: &[u8], sig: &Signature) -> Result<(), RecordError> {
    let ok = ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|k| {
        k.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig))
            .is_ok()
    });
    if ok {
        Ok(())
    } else {
        Err(RecordError::BadSignature)
    }
}

/// The reconciliation key of an identity: its 16-byte id, then 16 zero bytes.
#[must_use]
pub fn sync_key(identity: &[u8; 16]) -> PublicKey {
    let mut k = [0u8; 32];
    k[..16].copy_from_slice(identity);
    k
}

impl DirRecord {
    /// The signed fields.
    #[must_use]
    pub fn body(&self) -> &DirBody {
        &self.body
    }

    /// Reconciliation key ([`sync_key`]).
    #[must_use]
    pub fn key(&self) -> PublicKey {
        sync_key(&self.body.identity)
    }

    /// Wire form: the signed fields, then the signature.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.body.write(&mut v);
        v.extend_from_slice(&self.sig);
        v
    }

    /// Decode and check the signature (not expiry, the publisher or the identity
    /// document).
    ///
    /// # Errors
    /// [`RecordError`].
    pub fn decode(b: &[u8]) -> Result<Self, RecordError> {
        let mut r = b;
        let mut take = |n: usize| -> Result<&[u8], RecordError> {
            if r.len() < n {
                return Err(RecordError::Malformed);
            }
            let (a, rest) = r.split_at(n);
            r = rest;
            Ok(a)
        };
        if take(1)?[0] != VERSION {
            return Err(RecordError::Malformed);
        }
        let mut identity = [0u8; 16];
        identity.copy_from_slice(take(16)?);
        let seq = u64::from_be_bytes(take(8)?.try_into().map_err(|_| RecordError::Malformed)?);
        let expires = u32::from_be_bytes(take(4)?.try_into().map_err(|_| RecordError::Malformed)?);
        let mut publisher = [0u8; 32];
        publisher.copy_from_slice(take(32)?);
        let listing = match take(1)?[0] {
            0 => None,
            1 => {
                let n = usize::from(u16::from_be_bytes([take(1)?[0], take(1)?[0]]));
                let identity_doc = take(n)?.to_vec();
                let m = usize::from(u16::from_be_bytes([take(1)?[0], take(1)?[0]]));
                let full_name = core::str::from_utf8(take(m)?)
                    .map_err(|_| RecordError::Malformed)?
                    .into();
                Some(Listing {
                    identity_doc,
                    full_name,
                })
            }
            _ => return Err(RecordError::Malformed),
        };
        let mut sig = [0u8; 64];
        sig.copy_from_slice(take(64)?);
        if !r.is_empty() {
            return Err(RecordError::Malformed);
        }
        let body = DirBody {
            identity,
            seq,
            expires,
            publisher,
            listing,
        };
        body.check_shape()?;
        check_sig(&body.publisher, &body.signed_bytes(), &sig)?;
        Ok(Self { body, sig })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn signed(listing: Option<Listing>) -> (DirRecord, SigningKey) {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let body = DirBody {
            identity: [3; 16],
            seq: 1_800_000_000,
            expires: 30_000_000,
            publisher: sk.verifying_key().to_bytes(),
            listing,
        };
        (body.sign(|m| sk.sign(m).to_bytes()).unwrap(), sk)
    }

    #[test]
    fn round_trip_listed_and_unlisted() {
        let l = Listing {
            identity_doc: alloc::vec![1, 2, 3],
            full_name: "Ana María López".into(),
        };
        for rec in [signed(Some(l)).0, signed(None).0] {
            let b = rec.encode();
            assert_eq!(DirRecord::decode(&b).unwrap(), rec);
            assert_eq!(rec.key()[..16], [3; 16]);
            assert_eq!(rec.key()[16..], [0; 16]);
        }
    }

    #[test]
    fn tampering_and_bad_shapes_refused() {
        let (rec, sk) = signed(Some(Listing {
            identity_doc: alloc::vec![1],
            full_name: "Jane".into(),
        }));
        let mut b = rec.encode();
        let n = b.len();
        b[1] ^= 1;
        assert_eq!(DirRecord::decode(&b), Err(RecordError::BadSignature));
        assert_eq!(DirRecord::decode(&b[..n - 1]), Err(RecordError::Malformed));
        let mut long = rec.encode();
        long.push(0);
        assert_eq!(DirRecord::decode(&long), Err(RecordError::Malformed));
        // Signing with a key other than the publisher's fails.
        let other = SigningKey::from_bytes(&[8; 32]);
        let body = rec.body().clone();
        assert_eq!(
            body.sign(|m| other.sign(m).to_bytes()),
            Err(RecordError::BadSignature)
        );
        let empty = DirBody {
            listing: Some(Listing {
                identity_doc: Vec::new(),
                full_name: String::new(),
            }),
            ..rec.body().clone()
        };
        assert_eq!(
            empty.sign(|m| sk.sign(m).to_bytes()),
            Err(RecordError::Malformed)
        );
    }
}
