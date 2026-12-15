//! Board author certificates.
//!
//! A board author key is a separate Ed25519 key per incident, so observers cannot link
//! board entries to the person's mail identity. The person's root or one of their device
//! keys certifies it, and the board shows the certificate only to readers of the entry
//! (see `docs/design/reunification-board.md`).

use alloc::vec::Vec;

use am_types::{DeviceRef, IdentityId};

use crate::codec::{R, W};
use crate::doc::{DeviceCert, IdentityDoc};
use crate::keys::PersonKey;
use crate::{check_sig, Error, Minutes, PublicKey, Signature};

const LABEL: &[u8] = b"aegis-author-cert-v1";

/// A person's certificate for one board author key in one incident.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthorCert {
    author: PublicKey,
    incident: [u8; 8],
    not_after: Minutes,
    person: IdentityId,
    signer: PublicKey,
    device: Option<DeviceRef>,
    sig: Signature,
}

impl AuthorCert {
    pub(crate) fn sign<K: PersonKey + ?Sized>(
        k: &K,
        author: PublicKey,
        incident: [u8; 8],
        not_after: Minutes,
    ) -> Self {
        let mut c = Self {
            author,
            incident,
            not_after,
            person: k.person(),
            signer: k.public(),
            device: k.device_ref(),
            sig: [0; 64],
        };
        c.sig = k.sign(&c.signed_bytes());
        c
    }

    fn body(&self) -> W {
        let mut w = W::new(&[]);
        w.bytes(&self.author)
            .bytes(&self.incident)
            .u32(self.not_after)
            .bytes(&self.person.0)
            .bytes(&self.signer);
        match &self.device {
            None => w.u8(0),
            Some(d) => w.u8(1).bytes(&d.0),
        };
        w
    }

    fn signed_bytes(&self) -> Vec<u8> {
        let mut v = Vec::from(LABEL);
        v.extend_from_slice(&self.body().0);
        v
    }

    /// Encoded, about 170 bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = self.body();
        w.bytes(&self.sig);
        w.0
    }

    /// Decode and check the signature (not yet that the signer acts for the person: see
    /// [`AuthorCert::verify`]).
    ///
    /// # Errors
    /// [`Error::Malformed`] or [`Error::BadSignature`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = R::new(b);
        let mut c = Self {
            author: r.arr()?,
            incident: r.arr()?,
            not_after: r.u32()?,
            person: IdentityId(r.arr()?),
            signer: r.arr()?,
            device: None,
            sig: [0; 64],
        };
        c.device = match r.u8()? {
            0 => None,
            1 => Some(DeviceRef(r.arr()?)),
            _ => return Err(Error::Malformed),
        };
        c.sig = r.arr()?;
        r.end()?;
        check_sig(&c.signer, &c.signed_bytes(), &c.sig)?;
        Ok(c)
    }

    /// Check that the certificate was signed for the person of `doc`, by its root or by a
    /// device that may act for it at `now`, and has not expired. A device certificate not
    /// listed in `doc` (a terminal session) is passed as `device`.
    ///
    /// # Errors
    /// [`Error::WrongIdentity`], [`Error::Expired`], [`Error::UnknownDevice`], or a
    /// device certificate error from [`IdentityDoc::check_device`].
    pub fn verify(
        &self,
        doc: &IdentityDoc,
        device: Option<&DeviceCert>,
        now: Minutes,
    ) -> Result<(), Error> {
        if self.person != doc.identity_id() {
            return Err(Error::WrongIdentity);
        }
        if now > self.not_after {
            return Err(Error::Expired);
        }
        if &self.signer == doc.root() {
            return Ok(());
        }
        let cert = match device {
            Some(c) if c.device() == &self.signer => c,
            _ => doc
                .devices()
                .iter()
                .find(|c| c.device() == &self.signer)
                .ok_or(Error::UnknownDevice)?,
        };
        if self.device != Some(cert.reference()) {
            return Err(Error::UnknownDevice);
        }
        doc.check_device(cert, now)
    }

    /// The author key it certifies.
    #[must_use]
    pub fn author(&self) -> &PublicKey {
        &self.author
    }
    /// The incident it is for.
    #[must_use]
    pub fn incident(&self) -> [u8; 8] {
        self.incident
    }
    /// The person it binds the author key to.
    #[must_use]
    pub fn person(&self) -> IdentityId {
        self.person
    }
    /// Expiry, unix minutes.
    #[must_use]
    pub fn not_after(&self) -> Minutes {
        self.not_after
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doc::DeviceFlags;
    use crate::handle::Handle;
    use crate::keys::{DeviceKey, DeviceSigner, RootKey};

    #[test]
    fn root_and_device_certify_author_keys() {
        let root = RootKey::from_seed(&[1; 32]);
        let dev = DeviceKey::from_seed(&[2; 32]);
        let cert = root.certify_device(&dev, 0, 1_000, DeviceFlags::PHONE);
        let doc = IdentityDoc::sign(
            &root,
            Handle::parse("jane-000001").unwrap(),
            1,
            0,
            alloc::vec![cert.clone()],
            [0; 32],
            None,
        )
        .unwrap();
        let author = [7u8; 32];
        let by_root = root.certify_author(&author, [1; 8], 500);
        let by_root = AuthorCert::decode(&by_root.encode()).unwrap();
        assert!(by_root.verify(&doc, None, 100).is_ok());
        assert_eq!(by_root.verify(&doc, None, 501), Err(Error::Expired));

        let signer = DeviceSigner::new(dev, cert).unwrap();
        let by_dev =
            AuthorCert::decode(&signer.certify_author(&author, [1; 8], 500).encode()).unwrap();
        assert!(by_dev.verify(&doc, None, 100).is_ok());
        assert_eq!(by_dev.author(), &author);

        // A newer document without the phone revokes it.
        let v2 = IdentityDoc::sign(
            &root,
            Handle::parse("jane-000001").unwrap(),
            2,
            50,
            alloc::vec![],
            [0; 32],
            None,
        )
        .unwrap();
        assert_eq!(
            by_dev.verify(&v2, Some(signer.cert()), 100),
            Err(Error::Revoked)
        );

        let other = RootKey::from_seed(&[3; 32]);
        let foreign = other.certify_author(&author, [1; 8], 500);
        assert_eq!(foreign.verify(&doc, None, 100), Err(Error::WrongIdentity));
        let mut bad = by_root.encode();
        bad[0] ^= 1;
        assert_eq!(AuthorCert::decode(&bad), Err(Error::BadSignature));
    }
}
