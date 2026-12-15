//! Succession: two desk operators attest that a person who lost everything now holds a
//! new root key.
//!
//! A desk cannot prove that the new key belongs to the person who held the old one; it
//! can only say it checked. So a succession is a human statement, shown as such, and
//! contacts accept it one by one ([`crate::ContactBook::accept_succession`]). This module
//! checks the two signatures; that each signer holds `reunif.desk` and that they are two
//! different persons is checked against their credential chains in `am-trust`.

use alloc::vec::Vec;

use am_types::{CredentialRef, DeviceRef, IdentityId};

use crate::codec::{R, W};
use crate::id::identity_id;
use crate::keys::PersonKey;
use crate::{check_sig, Error, Minutes, PublicKey, Signature};

const LABEL: &[u8] = b"aegis-succession-v1";

/// One operator's signature on a succession.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Attestation {
    /// The key that signed: the operator's root or one of their device keys.
    pub signer: PublicKey,
    /// The operator's `reunif.desk` credential.
    pub credential: CredentialRef,
    /// The operator's device certificate, when a device key signed.
    pub device: Option<DeviceRef>,
    /// Signature over the succession and the two references above.
    pub sig: Signature,
}

/// "The person who held identity `old` now holds `new_root`", attested by two operators.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Succession {
    old: IdentityId,
    new_root: PublicKey,
    issued: Minutes,
    attestations: Vec<Attestation>,
}

impl Succession {
    /// A succession without attestations yet.
    #[must_use]
    pub fn new(old: IdentityId, new_root: PublicKey, issued: Minutes) -> Self {
        Self {
            old,
            new_root,
            issued,
            attestations: Vec::new(),
        }
    }

    fn statement(&self, credential: &CredentialRef, device: Option<&DeviceRef>) -> Vec<u8> {
        let mut w = W::new(LABEL);
        w.bytes(&self.old.0)
            .bytes(&self.new_root)
            .u32(self.issued)
            .bytes(&credential.0);
        match device {
            None => w.u8(0),
            Some(d) => w.u8(1).bytes(&d.0),
        };
        w.0
    }

    /// Add an operator's attestation.
    pub fn attest<K: PersonKey + ?Sized>(&mut self, operator: &K, credential: CredentialRef) {
        let device = operator.device_ref();
        let sig = operator.sign(&self.statement(&credential, device.as_ref()));
        self.attestations.push(Attestation {
            signer: operator.public(),
            credential,
            device,
            sig,
        });
    }

    /// Check that there are exactly two attestations, by different keys, and that both
    /// signatures verify.
    ///
    /// # Errors
    /// [`Error::Malformed`] or [`Error::BadSignature`].
    pub fn check_signatures(&self) -> Result<(), Error> {
        let [a, b] = self.attestations.as_slice() else {
            return Err(Error::Malformed);
        };
        if a.signer == b.signer || identity_id(&self.new_root) == self.old {
            return Err(Error::Malformed);
        }
        for x in [a, b] {
            check_sig(
                &x.signer,
                &self.statement(&x.credential, x.device.as_ref()),
                &x.sig,
            )?;
        }
        Ok(())
    }

    /// Encoded.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = W::new(&[]);
        w.bytes(&self.old.0)
            .bytes(&self.new_root)
            .u32(self.issued)
            .u8(self.attestations.len() as u8);
        for a in &self.attestations {
            w.bytes(&a.signer).bytes(&a.credential.0);
            match &a.device {
                None => w.u8(0),
                Some(d) => w.u8(1).bytes(&d.0),
            };
            w.bytes(&a.sig);
        }
        w.0
    }

    /// Decode and check signatures.
    ///
    /// # Errors
    /// As [`Succession::check_signatures`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = R::new(b);
        let mut s = Self::new(IdentityId(r.arr()?), r.arr()?, r.u32()?);
        let n = r.u8()?;
        if n != 2 {
            return Err(Error::Malformed);
        }
        for _ in 0..n {
            let signer = r.arr()?;
            let credential = CredentialRef(r.arr()?);
            let device = match r.u8()? {
                0 => None,
                1 => Some(DeviceRef(r.arr()?)),
                _ => return Err(Error::Malformed),
            };
            s.attestations.push(Attestation {
                signer,
                credential,
                device,
                sig: r.arr()?,
            });
        }
        r.end()?;
        s.check_signatures()?;
        Ok(s)
    }

    /// The identity that is replaced.
    #[must_use]
    pub fn old(&self) -> IdentityId {
        self.old
    }
    /// The new root key.
    #[must_use]
    pub fn new_root(&self) -> &PublicKey {
        &self.new_root
    }
    /// The new identity id.
    #[must_use]
    pub fn new_identity(&self) -> IdentityId {
        identity_id(&self.new_root)
    }
    /// When it was signed, unix minutes.
    #[must_use]
    pub fn issued(&self) -> Minutes {
        self.issued
    }
    /// The attestations.
    #[must_use]
    pub fn attestations(&self) -> &[Attestation] {
        &self.attestations
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::RootKey;

    #[test]
    fn two_operators_required() {
        let old = RootKey::from_seed(&[1; 32]).identity_id();
        let new = RootKey::from_seed(&[2; 32]);
        let op1 = RootKey::from_seed(&[3; 32]);
        let op2 = RootKey::from_seed(&[4; 32]);
        let mut s = Succession::new(old, new.public(), 1_000);
        s.attest(&op1, CredentialRef([1; 8]));
        assert_eq!(s.check_signatures(), Err(Error::Malformed));
        let mut twice = s.clone();
        twice.attest(&op1, CredentialRef([1; 8]));
        assert_eq!(twice.check_signatures(), Err(Error::Malformed));
        s.attest(&op2, CredentialRef([2; 8]));
        let back = Succession::decode(&s.encode()).unwrap();
        assert_eq!(back.new_identity(), new.identity_id());
        let mut bad = s.encode();
        bad[10] ^= 1;
        assert!(Succession::decode(&bad).is_err());
    }
}
