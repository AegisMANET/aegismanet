//! Gateway records: what a gateway says about itself, signed with its node key.

use alloc::vec::Vec;

use am_geo::Cell;
use am_trust::{Credential, PublicKey, Signature};

use crate::{Minutes, Reach};

/// Most regions one record may serve: the home region and its ring of six.
pub const MAX_REGIONS: usize = 7;
/// Most endpoints in one record.
pub const MAX_ENDPOINTS: usize = 4;
/// Longest endpoint, in bytes (see [`crate::Endpoint`] for the forms).
pub const MAX_ENDPOINT_LEN: usize = 80;

const LABEL: &[u8] = b"aegis-gateway-v1";

/// Radio egress a gateway offers at its exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Egress(pub u8);

impl Egress {
    /// A licence-free radio (may carry end-to-end encrypted bundles).
    pub const LICENCE_FREE: Self = Self(1);
    /// An amateur radio (signed-only payloads).
    pub const AMATEUR: Self = Self(2);
    /// A Mode 2 bridge (may decrypt bridge-encrypted bundles before an amateur hop).
    pub const BRIDGE: Self = Self(4);

    /// Whether all of `other`'s flags are set.
    #[must_use]
    pub const fn has(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Union.
    #[must_use]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// The signed fields of a gateway record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordBody {
    /// The gateway node's Ed25519 key.
    pub key: PublicKey,
    /// Increases with every record the gateway publishes.
    pub seq: u64,
    /// When it was issued (unix minutes).
    pub issued: Minutes,
    /// When it stops being valid (unix minutes).
    pub expires: Minutes,
    /// Where the site is (resolution [`Cell::AREA_RES`]).
    pub home: Cell,
    /// Regions it serves (resolution [`Cell::REGION_RES`]).
    pub regions: Vec<Cell>,
    /// Radio egress at this gateway.
    pub egress: Egress,
    /// What its own reachability check found.
    pub reach: Reach,
    /// How to reach it over the backbone, in the text forms of [`crate::Endpoint`].
    /// Unknown forms are kept and skipped by readers.
    pub endpoints: Vec<Vec<u8>>,
    /// Credential chain granting `gateway.operate` to `key`, leaf first, if any.
    pub credential: Vec<Credential>,
}

/// A signed gateway record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    body: RecordBody,
    sig: Signature,
}

impl core::ops::Deref for Record {
    type Target = RecordBody;
    fn deref(&self) -> &RecordBody {
        &self.body
    }
}

/// Why a record or encoding is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// Bytes do not decode, or a field is out of bounds.
    Malformed,
    /// The signature does not verify under `key`.
    BadSignature,
}

impl RecordBody {
    fn check_shape(&self) -> Result<(), RecordError> {
        let ok = self.regions.len() <= MAX_REGIONS
            && !self.regions.is_empty()
            && self.endpoints.len() <= MAX_ENDPOINTS
            && self
                .endpoints
                .iter()
                .all(|e| !e.is_empty() && e.len() <= MAX_ENDPOINT_LEN)
            && self.expires > self.issued
            && self.credential.len() <= am_trust::MAX_CHAIN;
        if ok {
            Ok(())
        } else {
            Err(RecordError::Malformed)
        }
    }

    fn write(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(&self.key);
        v.extend_from_slice(&self.seq.to_be_bytes());
        v.extend_from_slice(&self.issued.to_be_bytes());
        v.extend_from_slice(&self.expires.to_be_bytes());
        v.extend_from_slice(&self.home.to_bytes());
        v.push(self.regions.len() as u8);
        for r in &self.regions {
            v.extend_from_slice(&r.to_bytes());
        }
        v.push(self.egress.0);
        v.push(self.reach.0);
        v.push(self.endpoints.len() as u8);
        for e in &self.endpoints {
            v.push(e.len() as u8);
            v.extend_from_slice(e);
        }
        let chain = Credential::encode_chain(&self.credential);
        v.extend_from_slice(&(chain.len() as u16).to_be_bytes());
        v.extend_from_slice(&chain);
    }

    fn signed_bytes(&self) -> Vec<u8> {
        let mut v = Vec::from(LABEL);
        self.write(&mut v);
        v
    }

    /// Sign with the gateway's node key. `sign` signs a message with the key whose
    /// public half is `self.key`.
    ///
    /// # Errors
    /// [`RecordError::Malformed`] for out-of-bounds fields, [`RecordError::BadSignature`]
    /// if `sign` does not sign with `key`.
    pub fn sign(self, sign: impl FnOnce(&[u8]) -> Signature) -> Result<Record, RecordError> {
        self.check_shape()?;
        let msg = self.signed_bytes();
        let sig = sign(&msg);
        check_sig(&self.key, &msg, &sig)?;
        Ok(Record { body: self, sig })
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

impl Record {
    /// The signed fields.
    #[must_use]
    pub fn body(&self) -> &RecordBody {
        &self.body
    }

    /// The signature.
    #[must_use]
    pub fn sig(&self) -> &Signature {
        &self.sig
    }

    /// The bytes the signature covers.
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        self.body.signed_bytes()
    }

    /// Wire form: the signed fields, then the signature.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.body.write(&mut v);
        v.extend_from_slice(&self.sig);
        v
    }

    /// Decode and check the signature (not expiry or credentials; see the catalog).
    ///
    /// # Errors
    /// [`RecordError`].
    pub fn decode(b: &[u8]) -> Result<Self, RecordError> {
        let mut r = Rd(b);
        let key = r.arr()?;
        let seq = u64::from_be_bytes(r.arr()?);
        let issued = u32::from_be_bytes(r.arr()?);
        let expires = u32::from_be_bytes(r.arr()?);
        let home = cell(r.arr()?)?;
        let n = usize::from(r.u8()?);
        if n > MAX_REGIONS {
            return Err(RecordError::Malformed);
        }
        let mut regions = Vec::with_capacity(n);
        for _ in 0..n {
            regions.push(cell(r.arr()?)?);
        }
        let egress = Egress(r.u8()?);
        let reach = Reach(r.u8()?);
        let n = usize::from(r.u8()?);
        if n > MAX_ENDPOINTS {
            return Err(RecordError::Malformed);
        }
        let mut endpoints = Vec::with_capacity(n);
        for _ in 0..n {
            let len = usize::from(r.u8()?);
            endpoints.push(r.take(len)?.to_vec());
        }
        let len = usize::from(u16::from_be_bytes(r.arr()?));
        let chain = r.take(len)?;
        let credential = if chain.is_empty() {
            Vec::new()
        } else {
            Credential::decode_chain(chain).map_err(|_| RecordError::Malformed)?
        };
        let sig = r.arr()?;
        if !r.0.is_empty() {
            return Err(RecordError::Malformed);
        }
        let body = RecordBody {
            key,
            seq,
            issued,
            expires,
            home,
            regions,
            egress,
            reach,
            endpoints,
            credential,
        };
        body.check_shape()?;
        check_sig(&body.key, &body.signed_bytes(), &sig)?;
        Ok(Self { body, sig })
    }
}

fn cell(b: [u8; 8]) -> Result<Cell, RecordError> {
    Cell::from_bytes(b).map_err(|_| RecordError::Malformed)
}

struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], RecordError> {
        if self.0.len() < n {
            return Err(RecordError::Malformed);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, RecordError> {
        Ok(self.take(1)?[0])
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N], RecordError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
}
