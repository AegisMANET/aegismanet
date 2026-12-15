//! Root, device and archive keys, and the [`PersonKey`] signing interface.
//!
//! Keys are made from 32-byte seeds so this crate needs no random number generator; the
//! caller supplies seeds from a CSPRNG (the archive module does, with `std`).

use am_types::{DeviceRef, IdentityId};
use zeroize::Zeroizing;

use crate::author::AuthorCert;
use crate::doc::{DeviceCert, DeviceFlags};
use crate::id::identity_id;
use crate::{Minutes, PublicKey, Signature};

/// Something that signs on behalf of a person: the root key itself, or a device key with
/// its certificate. This is the interface the board and mail use, so they need not know
/// which key a person signs with on a given device.
pub trait PersonKey {
    /// The person this key acts for.
    fn person(&self) -> IdentityId;

    /// The public key that [`PersonKey::sign`] signs with.
    fn public(&self) -> PublicKey;

    /// Sign `msg`. Callers put a domain label at the start of `msg`.
    fn sign(&self, msg: &[u8]) -> Signature;

    /// The device reference to carry with a signed statement, or `None` when the root
    /// signs directly.
    fn device_ref(&self) -> Option<DeviceRef> {
        None
    }

    /// Certify a board author key for one incident until `not_after`.
    fn certify_author(
        &self,
        author: &PublicKey,
        incident: [u8; 8],
        not_after: Minutes,
    ) -> AuthorCert {
        AuthorCert::sign(self, *author, incident, not_after)
    }
}

/// A person's root key (Ed25519). It defines the identity and signs identity documents,
/// device certificates, author certificates and successions.
#[derive(Clone)]
pub struct RootKey(ed25519_dalek::SigningKey);

impl core::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RootKey")
            .field("identity_id", &self.identity_id())
            .finish_non_exhaustive()
    }
}

impl RootKey {
    /// The root key for a 32-byte seed (the seed on the recovery card).
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    /// The seed, for the archive and the recovery card.
    #[must_use]
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// The root public key.
    #[must_use]
    pub fn public(&self) -> PublicKey {
        self.0.verifying_key().to_bytes()
    }

    /// The identity id.
    #[must_use]
    pub fn identity_id(&self) -> IdentityId {
        identity_id(&self.public())
    }

    pub(crate) fn sign_raw(&self, msg: &[u8]) -> Signature {
        use ed25519_dalek::Signer;
        self.0.sign(msg).to_bytes()
    }

    /// Certify `device` from `not_before` to `not_after` (unix minutes).
    #[must_use]
    pub fn certify_device(
        &self,
        device: &DeviceKey,
        not_before: Minutes,
        not_after: Minutes,
        flags: DeviceFlags,
    ) -> DeviceCert {
        DeviceCert::sign(
            self,
            device.public(),
            device.x25519_public(),
            not_before,
            not_after.max(not_before),
            flags,
        )
    }
}

impl PersonKey for RootKey {
    fn person(&self) -> IdentityId {
        self.identity_id()
    }
    fn public(&self) -> PublicKey {
        RootKey::public(self)
    }
    fn sign(&self, msg: &[u8]) -> Signature {
        self.sign_raw(msg)
    }
}

/// A device key: Ed25519 for signing and X25519 for mail encrypted to the device, both
/// from one seed.
#[derive(Clone)]
pub struct DeviceKey {
    sign: ed25519_dalek::SigningKey,
    dh: x25519_dalek::StaticSecret,
    seed: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceKey")
            .field("public", &self.public())
            .finish_non_exhaustive()
    }
}

impl DeviceKey {
    /// The device key for a 32-byte seed. The X25519 secret is
    /// `BLAKE3-derive-key("aegis device x25519 v1", seed)`.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let dh = Zeroizing::new(blake3::derive_key("aegis device x25519 v1", seed));
        Self {
            sign: ed25519_dalek::SigningKey::from_bytes(seed),
            dh: x25519_dalek::StaticSecret::from(*dh),
            seed: Zeroizing::new(*seed),
        }
    }

    /// The seed, for storing the key.
    #[must_use]
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        self.seed.clone()
    }

    /// The Ed25519 public key.
    #[must_use]
    pub fn public(&self) -> PublicKey {
        self.sign.verifying_key().to_bytes()
    }

    /// The X25519 public key.
    #[must_use]
    pub fn x25519_public(&self) -> [u8; 32] {
        x25519_dalek::PublicKey::from(&self.dh).to_bytes()
    }

    /// X25519 shared secret with `peer`.
    #[must_use]
    pub fn diffie_hellman(&self, peer: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(
            self.dh
                .diffie_hellman(&x25519_dalek::PublicKey::from(*peer))
                .to_bytes(),
        )
    }

    /// Sign `msg` with the device's Ed25519 key.
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> Signature {
        use ed25519_dalek::Signer;
        self.sign.sign(msg).to_bytes()
    }
}

/// A device key together with the root's certificate for it: what a phone or terminal
/// session signs with.
#[derive(Debug, Clone)]
pub struct DeviceSigner {
    key: DeviceKey,
    cert: DeviceCert,
}

impl DeviceSigner {
    /// Pair a key with its certificate.
    ///
    /// # Errors
    /// [`crate::Error::WrongIdentity`] if the certificate is for another key.
    pub fn new(key: DeviceKey, cert: DeviceCert) -> Result<Self, crate::Error> {
        if cert.device() != &key.public() || cert.x25519() != &key.x25519_public() {
            return Err(crate::Error::WrongIdentity);
        }
        Ok(Self { key, cert })
    }

    /// The certificate.
    #[must_use]
    pub fn cert(&self) -> &DeviceCert {
        &self.cert
    }

    /// The key.
    #[must_use]
    pub fn key(&self) -> &DeviceKey {
        &self.key
    }
}

impl PersonKey for DeviceSigner {
    fn person(&self) -> IdentityId {
        self.cert.identity_id()
    }
    fn public(&self) -> PublicKey {
        self.key.public()
    }
    fn sign(&self, msg: &[u8]) -> Signature {
        self.key.sign(msg)
    }
    fn device_ref(&self) -> Option<DeviceRef> {
        Some(self.cert.reference())
    }
}

/// The archive key: a long-lived X25519 key whose secret lives only in the archive, so a
/// person who loses every device can still read mail that waited for them.
#[derive(Clone)]
pub struct ArchiveKey(x25519_dalek::StaticSecret);

impl core::fmt::Debug for ArchiveKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ArchiveKey")
            .field("public", &self.public())
            .finish_non_exhaustive()
    }
}

impl ArchiveKey {
    /// From a 32-byte secret.
    #[must_use]
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        Self(x25519_dalek::StaticSecret::from(*secret))
    }

    /// The secret, for the archive.
    #[must_use]
    pub fn secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// The public key listed in the identity document.
    #[must_use]
    pub fn public(&self) -> [u8; 32] {
        x25519_dalek::PublicKey::from(&self.0).to_bytes()
    }

    /// X25519 shared secret with `peer`.
    #[must_use]
    pub fn diffie_hellman(&self, peer: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(
            self.0
                .diffie_hellman(&x25519_dalek::PublicKey::from(*peer))
                .to_bytes(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_signer_acts_for_its_root() {
        let root = RootKey::from_seed(&[1; 32]);
        let dev = DeviceKey::from_seed(&[2; 32]);
        let cert = root.certify_device(&dev, 0, 100, DeviceFlags::PHONE);
        let s = DeviceSigner::new(dev.clone(), cert.clone()).unwrap();
        assert_eq!(s.person(), root.identity_id());
        assert_eq!(s.device_ref(), Some(cert.reference()));
        assert!(root.device_ref().is_none());
        let sig = s.sign(b"hello");
        assert!(crate::verify(&s.public(), b"hello", &sig));
        let other = DeviceKey::from_seed(&[3; 32]);
        assert!(DeviceSigner::new(other, cert).is_err());
        assert_eq!(RootKey::from_seed(&root.seed()).public(), root.public());
    }

    #[test]
    fn x25519_agreement() {
        let a = DeviceKey::from_seed(&[2; 32]);
        let b = ArchiveKey::from_secret(&[5; 32]);
        assert_eq!(
            *a.diffie_hellman(&b.public()),
            *b.diffie_hellman(&a.x25519_public())
        );
        assert_ne!(a.x25519_public(), a.public());
    }
}
