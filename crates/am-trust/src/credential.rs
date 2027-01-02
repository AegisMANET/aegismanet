//! Role credentials: compact signed statements that a key may act in some roles, within
//! some cells and an incident, for a time, issued by another key.

use alloc::vec::Vec;

use am_types::{CredentialRef, RoleSet};

use crate::{check_sig, Minutes, PublicKey, Signature, TrustError};
use am_geo::Cell;

/// Most cells a credential names.
pub const MAX_CELLS: usize = 4;

const LABEL: &[u8] = b"aegis-credential-v2";

/// The fields of a credential, before the issuer signs them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CredentialBody {
    /// Issuer-chosen serial, unique per issuer; revocations name it.
    pub serial: [u8; 8],
    /// The issuer's key: a root, or the subject of the issuer's own credential.
    pub issuer: PublicKey,
    /// The key the roles are given to: a person root key, or a node key for
    /// `time.anchor`.
    pub subject: PublicKey,
    /// For desks, the X25519 key seekers encrypt to.
    pub subject_x25519: Option<[u8; 32]>,
    /// The roles.
    pub roles: RoleSet,
    /// The incident, or `None` for long-lived intermediates.
    pub incident: Option<[u8; 8]>,
    /// H3 cells, at any resolution; empty means the issuer's whole scope. A cell
    /// covers its descendants in the H3 hierarchy.
    pub cells: Vec<Cell>,
    /// Start of validity.
    pub not_before: Minutes,
    /// End of validity.
    pub not_after: Minutes,
    /// How many further delegations are allowed below this credential.
    pub depth: u8,
    /// Organisation lineage tag, set below the root and inherited.
    pub org: [u8; 4],
}

impl CredentialBody {
    fn write(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(&self.serial);
        v.extend_from_slice(&self.issuer);
        v.extend_from_slice(&self.subject);
        match &self.subject_x25519 {
            None => v.push(0),
            Some(k) => {
                v.push(1);
                v.extend_from_slice(k);
            }
        }
        v.extend_from_slice(&self.roles.0.to_be_bytes());
        match &self.incident {
            None => v.push(0),
            Some(i) => {
                v.push(1);
                v.extend_from_slice(i);
            }
        }
        v.push(self.cells.len() as u8);
        for c in &self.cells {
            v.extend_from_slice(&c.to_bytes());
        }
        v.extend_from_slice(&self.not_before.to_be_bytes());
        v.extend_from_slice(&self.not_after.to_be_bytes());
        v.push(self.depth);
        v.extend_from_slice(&self.org);
    }

    fn signed_bytes(&self) -> Vec<u8> {
        let mut v = Vec::from(LABEL);
        self.write(&mut v);
        v
    }

    /// Sign with the issuer's key. `sign` signs a message with the key whose public half
    /// is `self.issuer` (an organisation's key, possibly threshold-held, or a person's
    /// root key).
    ///
    /// # Errors
    /// [`TrustError::Malformed`] if there are more than [`MAX_CELLS`] cells, unknown
    /// role bits, or `not_after < not_before`; [`TrustError::BadSignature`] if `sign`
    /// does not sign with `issuer`.
    pub fn sign(self, sign: impl FnOnce(&[u8]) -> Signature) -> Result<Credential, TrustError> {
        self.check_shape()?;
        if self.roles.has_unknown() {
            return Err(TrustError::Malformed);
        }
        let sig = sign(&self.signed_bytes());
        check_sig(&self.issuer, &self.signed_bytes(), &sig)?;
        Ok(Credential { body: self, sig })
    }

    fn check_shape(&self) -> Result<(), TrustError> {
        if self.cells.len() > MAX_CELLS || self.not_after < self.not_before {
            return Err(TrustError::Malformed);
        }
        Ok(())
    }
}

/// A signed credential.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Credential {
    body: CredentialBody,
    sig: Signature,
}

impl core::ops::Deref for Credential {
    type Target = CredentialBody;
    fn deref(&self) -> &CredentialBody {
        &self.body
    }
}

impl Credential {
    /// Encoded, about 160 to 200 bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(200);
        self.body.write(&mut v);
        v.extend_from_slice(&self.sig);
        v
    }

    /// Decode one credential and check its signature. Roles of a later version are kept;
    /// [`crate::verify`] leaves them out.
    ///
    /// # Errors
    /// [`TrustError::Malformed`] or [`TrustError::BadSignature`].
    pub fn decode(b: &[u8]) -> Result<Self, TrustError> {
        let (c, rest) = Self::decode_prefix(b)?;
        if rest.is_empty() {
            Ok(c)
        } else {
            Err(TrustError::Malformed)
        }
    }

    /// Decode a chain written by [`Credential::encode_chain`].
    ///
    /// # Errors
    /// As [`Credential::decode`].
    pub fn decode_chain(mut b: &[u8]) -> Result<Vec<Self>, TrustError> {
        let mut v = Vec::new();
        while !b.is_empty() {
            let (c, rest) = Self::decode_prefix(b)?;
            v.push(c);
            b = rest;
        }
        Ok(v)
    }

    /// Credentials one after another, leaf first.
    #[must_use]
    pub fn encode_chain(chain: &[Self]) -> Vec<u8> {
        chain.iter().flat_map(Self::encode).collect()
    }

    fn decode_prefix(b: &[u8]) -> Result<(Self, &[u8]), TrustError> {
        let mut r = Rd(b);
        let serial = r.arr()?;
        let issuer = r.arr()?;
        let subject = r.arr()?;
        let subject_x25519 = match r.u8()? {
            0 => None,
            1 => Some(r.arr()?),
            _ => return Err(TrustError::Malformed),
        };
        let roles = RoleSet(u32::from_be_bytes(r.arr()?));
        let incident = match r.u8()? {
            0 => None,
            1 => Some(r.arr()?),
            _ => return Err(TrustError::Malformed),
        };
        let n = r.u8()? as usize;
        if n > MAX_CELLS {
            return Err(TrustError::Malformed);
        }
        let mut cells = Vec::with_capacity(n);
        for _ in 0..n {
            cells.push(Cell::from_bytes(r.arr()?).map_err(|_| TrustError::Malformed)?);
        }
        let body = CredentialBody {
            serial,
            issuer,
            subject,
            subject_x25519,
            roles,
            incident,
            cells,
            not_before: u32::from_be_bytes(r.arr()?),
            not_after: u32::from_be_bytes(r.arr()?),
            depth: r.u8()?,
            org: r.arr()?,
        };
        let sig = r.arr()?;
        body.check_shape()?;
        check_sig(&body.issuer, &body.signed_bytes(), &sig)?;
        Ok((Self { body, sig }, r.0))
    }

    /// The reference bundles carry: the first 8 bytes of
    /// `BLAKE3("aegis-cred-ref" ‖ serial ‖ issuer)`.
    #[must_use]
    pub fn reference(&self) -> CredentialRef {
        let mut h = blake3::Hasher::new();
        h.update(b"aegis-cred-ref");
        h.update(&self.serial);
        h.update(&self.issuer);
        let mut r = [0u8; 8];
        r.copy_from_slice(&h.finalize().as_bytes()[..8]);
        CredentialRef(r)
    }

    /// The fields.
    #[must_use]
    pub fn body(&self) -> &CredentialBody {
        &self.body
    }
}

struct Rd<'a>(&'a [u8]);

impl Rd<'_> {
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], TrustError> {
        if self.0.len() < N {
            return Err(TrustError::Malformed);
        }
        let mut a = [0u8; N];
        a.copy_from_slice(&self.0[..N]);
        self.0 = &self.0[N..];
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, TrustError> {
        Ok(self.arr::<1>()?[0])
    }
}
