//! Revocation and suspect keys.
//!
//! Short lifetimes are the main revocation mechanism. For the rest, an issuer (or any
//! key above it in a chain) publishes one current [`RevocationList`], carried under the
//! supersede key `H(issuer ‖ "revocation")`: it lists revoked serials, and keys for which
//! every credential the issuer gave is revoked. Level 1 misbehaviour proofs mark keys
//! suspect.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::{check_sig, PublicKey, Signature, TrustError};

const LABEL: &[u8] = b"aegis-revocation-v1";

/// An issuer's signed list of revocations. A higher version replaces a lower one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationList {
    /// Who signed it.
    pub issuer: PublicKey,
    /// Version; the newest wins.
    pub version: u32,
    /// Serials of credentials it issued that it revokes. (Serials are unique only per
    /// issuer, so a list revokes serials of its own issuer's credentials only.)
    pub serials: Vec<[u8; 8]>,
    /// Keys all of whose credentials at or below this issuer are revoked.
    pub subjects: Vec<PublicKey>,
    sig: Signature,
}

impl RevocationList {
    fn signed_bytes(
        issuer: &PublicKey,
        version: u32,
        serials: &[[u8; 8]],
        subjects: &[PublicKey],
    ) -> Vec<u8> {
        let mut v = Vec::from(LABEL);
        v.extend_from_slice(issuer);
        v.extend_from_slice(&version.to_be_bytes());
        v.extend_from_slice(&(serials.len() as u16).to_be_bytes());
        for s in serials {
            v.extend_from_slice(s);
        }
        v.extend_from_slice(&(subjects.len() as u16).to_be_bytes());
        for s in subjects {
            v.extend_from_slice(s);
        }
        v
    }

    /// Sign a list.
    ///
    /// # Errors
    /// [`TrustError::BadSignature`] if `sign` does not sign with `issuer`;
    /// [`TrustError::Malformed`] for more than 65,535 entries of a kind.
    pub fn sign(
        issuer: PublicKey,
        version: u32,
        serials: Vec<[u8; 8]>,
        subjects: Vec<PublicKey>,
        sign: impl FnOnce(&[u8]) -> Signature,
    ) -> Result<Self, TrustError> {
        if serials.len() > usize::from(u16::MAX) || subjects.len() > usize::from(u16::MAX) {
            return Err(TrustError::Malformed);
        }
        let m = Self::signed_bytes(&issuer, version, &serials, &subjects);
        let sig = sign(&m);
        check_sig(&issuer, &m, &sig)?;
        Ok(Self {
            issuer,
            version,
            serials,
            subjects,
            sig,
        })
    }

    /// Encoded (without the label).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Self::signed_bytes(&self.issuer, self.version, &self.serials, &self.subjects);
        v.drain(..LABEL.len());
        v.extend_from_slice(&self.sig);
        v
    }

    /// Decode and check the signature.
    ///
    /// # Errors
    /// [`TrustError::Malformed`] or [`TrustError::BadSignature`].
    pub fn decode(b: &[u8]) -> Result<Self, TrustError> {
        let take = |b: &mut &[u8], n: usize| -> Result<Vec<u8>, TrustError> {
            if b.len() < n {
                return Err(TrustError::Malformed);
            }
            let (h, t) = b.split_at(n);
            *b = t;
            Ok(h.to_vec())
        };
        let mut r = b;
        let mut issuer = [0u8; 32];
        issuer.copy_from_slice(&take(&mut r, 32)?);
        let version = u32::from_be_bytes(
            take(&mut r, 4)?
                .try_into()
                .map_err(|_| TrustError::Malformed)?,
        );
        let n = u16::from_be_bytes(
            take(&mut r, 2)?
                .try_into()
                .map_err(|_| TrustError::Malformed)?,
        );
        let mut serials = Vec::with_capacity(usize::from(n));
        for _ in 0..n {
            serials.push(
                take(&mut r, 8)?
                    .try_into()
                    .map_err(|_| TrustError::Malformed)?,
            );
        }
        let n = u16::from_be_bytes(
            take(&mut r, 2)?
                .try_into()
                .map_err(|_| TrustError::Malformed)?,
        );
        let mut subjects = Vec::with_capacity(usize::from(n));
        for _ in 0..n {
            subjects.push(
                take(&mut r, 32)?
                    .try_into()
                    .map_err(|_| TrustError::Malformed)?,
            );
        }
        let sig: Signature = take(&mut r, 64)?
            .try_into()
            .map_err(|_| TrustError::Malformed)?;
        if !r.is_empty() {
            return Err(TrustError::Malformed);
        }
        check_sig(
            &issuer,
            &Self::signed_bytes(&issuer, version, &serials, &subjects),
            &sig,
        )?;
        Ok(Self {
            issuer,
            version,
            serials,
            subjects,
            sig,
        })
    }
}

/// What a verifier knows: the newest revocation list of each issuer, and suspect keys.
#[derive(Debug, Clone, Default)]
pub struct Revocations {
    lists: BTreeMap<PublicKey, RevocationList>,
    suspect: BTreeSet<PublicKey>,
}

impl Revocations {
    /// Nothing revoked.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Take in a list (already decoded, so signed). Returns whether it was newer.
    pub fn apply(&mut self, list: RevocationList) -> bool {
        match self.lists.get(&list.issuer) {
            Some(old) if old.version >= list.version => false,
            _ => {
                self.lists.insert(list.issuer, list);
                true
            }
        }
    }

    /// Mark a key suspect (a level 1 misbehaviour proof against it was verified).
    pub fn mark_suspect(&mut self, key: PublicKey) {
        self.suspect.insert(key);
    }

    /// Whether a key is suspect.
    #[must_use]
    pub fn is_suspect(&self, key: &PublicKey) -> bool {
        self.suspect.contains(key)
    }

    /// Whether a credential is revoked: its serial by its own issuer's list, or its
    /// subject by the list of its issuer or of any key above it in the chain
    /// (`authorities`, the issuer first).
    #[must_use]
    pub fn is_revoked(
        &self,
        serial: &[u8; 8],
        subject: &PublicKey,
        authorities: &[&PublicKey],
    ) -> bool {
        authorities.iter().enumerate().any(|(i, a)| {
            self.lists.get(*a).is_some_and(|l| {
                (i == 0 && l.serials.contains(serial)) || l.subjects.contains(subject)
            })
        })
    }
}
