//! Device certificates and identity documents.
//!
//! A [`DeviceCert`] is the root's signature on a device key for a time window. It can
//! travel alone (trust model: device certificates are cached and fetched like
//! credentials) and is also listed in the [`IdentityDoc`].
//!
//! An [`IdentityDoc`] is the root's signed statement of who the person is now: handle,
//! version, current devices, archive key and, at the end of an identity's life, its
//! successor. A newer document is authoritative for every certificate issued before it:
//! a certificate that it does not list, and that is not newer than it, is revoked.

use alloc::vec::Vec;

use am_types::{DeviceRef, IdentityId};

use crate::codec::{R, W};
use crate::handle::Handle;
use crate::id::identity_id;
use crate::keys::RootKey;
use crate::{check_sig, Error, Minutes, PublicKey, Signature};

/// Most devices an identity document lists.
pub const MAX_DEVICES: usize = 6;
/// Most bytes of fields that a later version adds to an identity document.
pub const LATER_MAX: usize = 256;

const CERT_LABEL: &[u8] = b"aegis-device-cert-v1";
const DOC_LABEL: &[u8] = b"aegis-identity-doc-v1";

/// What kind of holder a device key has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct DeviceFlags(pub u8);

impl DeviceFlags {
    /// A phone or other personal device.
    pub const PHONE: Self = Self(1);
    /// A session on a shared terminal; hours, not days.
    pub const SHARED_TERMINAL: Self = Self(2);
    /// A session opened from the archive.
    pub const ARCHIVE: Self = Self(4);
    /// A printed boarding pass (see [`crate::pass`]); weeks, like a phone.
    pub const PAPER_PASS: Self = Self(8);

    /// Whether every flag in `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

/// The root's certificate for one device key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeviceCert {
    root: PublicKey,
    device: PublicKey,
    x25519: [u8; 32],
    not_before: Minutes,
    not_after: Minutes,
    flags: DeviceFlags,
    sig: Signature,
}

impl DeviceCert {
    pub(crate) fn sign(
        root: &RootKey,
        device: PublicKey,
        x25519: [u8; 32],
        not_before: Minutes,
        not_after: Minutes,
        flags: DeviceFlags,
    ) -> Self {
        let mut c = Self {
            root: root.public(),
            device,
            x25519,
            not_before,
            not_after,
            flags,
            sig: [0; 64],
        };
        c.sig = root.sign_raw(&c.signed_bytes());
        c
    }

    fn body(&self, w: &mut W) {
        w.bytes(&self.device)
            .bytes(&self.x25519)
            .u32(self.not_before)
            .u32(self.not_after)
            .u8(self.flags.0);
    }

    fn signed_bytes(&self) -> Vec<u8> {
        let mut w = W::new(CERT_LABEL);
        w.bytes(&self.root);
        self.body(&mut w);
        w.0
    }

    fn read_body(root: PublicKey, r: &mut R<'_>) -> Result<Self, Error> {
        let c = Self {
            root,
            device: r.arr()?,
            x25519: r.arr()?,
            not_before: r.u32()?,
            not_after: r.u32()?,
            flags: DeviceFlags(r.u8()?),
            sig: r.arr()?,
        };
        if c.not_after < c.not_before {
            return Err(Error::Malformed);
        }
        check_sig(&c.root, &c.signed_bytes(), &c.sig)?;
        Ok(c)
    }

    /// The certificate on its own: root, device, X25519 key, validity, flags, signature
    /// (169 bytes).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = W::new(&[]);
        w.bytes(&self.root);
        self.body(&mut w);
        w.bytes(&self.sig);
        w.0
    }

    /// Decode and check the root's signature.
    ///
    /// # Errors
    /// [`Error::Malformed`] or [`Error::BadSignature`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = R::new(b);
        let root = r.arr()?;
        let c = Self::read_body(root, &mut r)?;
        r.end()?;
        Ok(c)
    }

    /// The device reference statements carry: the first 8 bytes of
    /// `BLAKE3("aegis-device-ref" ‖ signed bytes)`.
    #[must_use]
    pub fn reference(&self) -> DeviceRef {
        let mut h = blake3::Hasher::new();
        h.update(b"aegis-device-ref");
        h.update(&self.signed_bytes());
        let mut r = [0u8; 8];
        r.copy_from_slice(&h.finalize().as_bytes()[..8]);
        DeviceRef(r)
    }

    /// Whether `now` is inside the validity window.
    ///
    /// # Errors
    /// [`Error::NotYetValid`] or [`Error::Expired`].
    pub fn check_time(&self, now: Minutes) -> Result<(), Error> {
        if now < self.not_before {
            Err(Error::NotYetValid)
        } else if now > self.not_after {
            Err(Error::Expired)
        } else {
            Ok(())
        }
    }

    /// The root that signed it.
    #[must_use]
    pub fn root(&self) -> &PublicKey {
        &self.root
    }
    /// The identity this device acts for.
    #[must_use]
    pub fn identity_id(&self) -> IdentityId {
        identity_id(&self.root)
    }
    /// The device's Ed25519 key.
    #[must_use]
    pub fn device(&self) -> &PublicKey {
        &self.device
    }
    /// The device's X25519 key, for mail encrypted to it.
    #[must_use]
    pub fn x25519(&self) -> &[u8; 32] {
        &self.x25519
    }
    /// Start of validity, unix minutes.
    #[must_use]
    pub fn not_before(&self) -> Minutes {
        self.not_before
    }
    /// End of validity, unix minutes.
    #[must_use]
    pub fn not_after(&self) -> Minutes {
        self.not_after
    }
    /// Length of the validity window in minutes.
    #[must_use]
    pub fn lifetime(&self) -> Minutes {
        self.not_after - self.not_before
    }
    /// Kind of holder.
    #[must_use]
    pub fn flags(&self) -> DeviceFlags {
        self.flags
    }
}

/// A person's signed identity document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityDoc {
    root: PublicKey,
    handle: Handle,
    version: u32,
    issued: Minutes,
    devices: Vec<DeviceCert>,
    archive: [u8; 32],
    successor: Option<IdentityId>,
    /// Fields of a later version, before the signature: kept and passed on.
    later: Vec<u8>,
    sig: Signature,
}

impl IdentityDoc {
    /// A new document signed by `root`.
    ///
    /// # Errors
    /// [`Error::TooManyDevices`], or [`Error::WrongIdentity`] if a device certificate was
    /// signed by another root.
    pub fn sign(
        root: &RootKey,
        handle: Handle,
        version: u32,
        issued: Minutes,
        devices: Vec<DeviceCert>,
        archive: [u8; 32],
        successor: Option<IdentityId>,
    ) -> Result<Self, Error> {
        if devices.len() > MAX_DEVICES {
            return Err(Error::TooManyDevices);
        }
        let pk = root.public();
        if devices.iter().any(|d| d.root != pk) {
            return Err(Error::WrongIdentity);
        }
        let mut d = Self {
            root: pk,
            handle,
            version,
            issued,
            devices,
            archive,
            successor,
            later: Vec::new(),
            sig: [0; 64],
        };
        d.sig = root.sign_raw(&d.signed_bytes());
        Ok(d)
    }

    fn body(&self) -> W {
        let mut w = W::new(&[]);
        w.bytes(&self.root)
            .short(self.handle.as_str().as_bytes())
            .u32(self.version)
            .u32(self.issued)
            .u8(self.devices.len() as u8);
        for d in &self.devices {
            d.body(&mut w);
            w.bytes(&d.sig);
        }
        w.bytes(&self.archive);
        match &self.successor {
            None => w.u8(0),
            Some(s) => w.u8(1).bytes(&s.0),
        };
        w.bytes(&self.later);
        w
    }

    fn signed_bytes(&self) -> Vec<u8> {
        let mut v = Vec::from(DOC_LABEL);
        v.extend_from_slice(&self.body().0);
        v
    }

    /// The document as it travels: about 150 bytes plus 137 per device.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = self.body();
        w.bytes(&self.sig);
        w.0
    }

    /// Decode and check every signature in the document.
    ///
    /// # Errors
    /// [`Error::Malformed`], [`Error::BadHandle`], [`Error::TooManyDevices`] or
    /// [`Error::BadSignature`].
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        let mut r = R::new(b);
        let root: PublicKey = r.arr()?;
        let handle = core::str::from_utf8(r.short()?).map_err(|_| Error::Malformed)?;
        let handle = Handle::parse(handle)?;
        let version = r.u32()?;
        let issued = r.u32()?;
        let n = r.u8()? as usize;
        if n > MAX_DEVICES {
            return Err(Error::TooManyDevices);
        }
        let mut devices = Vec::with_capacity(n);
        for _ in 0..n {
            devices.push(DeviceCert::read_body(root, &mut r)?);
        }
        let archive = r.arr()?;
        let successor = match r.u8()? {
            0 => None,
            1 => Some(IdentityId(r.arr()?)),
            _ => return Err(Error::Malformed),
        };
        let later = r.before(64)?;
        if later.len() > LATER_MAX {
            return Err(Error::Malformed);
        }
        let sig = r.arr()?;
        let d = Self {
            root,
            handle,
            version,
            issued,
            devices,
            archive,
            successor,
            later: later.to_vec(),
            sig,
        };
        if d.handle.as_str() != handle_text(b) {
            // Parse lowercases; a signed document must already be canonical.
            return Err(Error::Malformed);
        }
        check_sig(&d.root, &d.signed_bytes(), &d.sig)?;
        Ok(d)
    }

    /// Whether `cert` may act for this identity at `now`: signed by this root, inside its
    /// window, and either listed here or issued after this document. A document that
    /// names a successor accepts no device at all.
    ///
    /// # Errors
    /// [`Error::WrongIdentity`], [`Error::NotYetValid`], [`Error::Expired`],
    /// [`Error::Revoked`] or [`Error::Frozen`].
    pub fn check_device(&self, cert: &DeviceCert, now: Minutes) -> Result<(), Error> {
        if cert.root != self.root {
            return Err(Error::WrongIdentity);
        }
        if self.successor.is_some() {
            return Err(Error::Frozen);
        }
        cert.check_time(now)?;
        if self.devices.iter().any(|d| d == cert) || cert.not_before > self.issued {
            Ok(())
        } else {
            Err(Error::Revoked)
        }
    }

    /// The listed certificate for a device key, if it may act at `now`.
    ///
    /// # Errors
    /// [`Error::UnknownDevice`] if it is not listed, otherwise as
    /// [`IdentityDoc::check_device`].
    pub fn device(&self, device: &PublicKey, now: Minutes) -> Result<&DeviceCert, Error> {
        let c = self
            .devices
            .iter()
            .find(|d| &d.device == device)
            .ok_or(Error::UnknownDevice)?;
        self.check_device(c, now)?;
        Ok(c)
    }

    /// Check a statement this person signed: `sig` over `msg` by `signer`, which is the
    /// root or a device that may act for the person at `now`. A device certificate not
    /// listed here (a terminal session) is passed as `device`.
    ///
    /// # Errors
    /// [`Error::UnknownDevice`], [`Error::BadSignature`], or a device certificate error
    /// from [`IdentityDoc::check_device`].
    pub fn check_statement(
        &self,
        signer: &PublicKey,
        device: Option<&DeviceCert>,
        now: Minutes,
        msg: &[u8],
        sig: &Signature,
    ) -> Result<(), Error> {
        if signer != &self.root {
            let cert = match device {
                Some(c) if c.device() == signer => c,
                _ => self
                    .devices
                    .iter()
                    .find(|c| c.device() == signer)
                    .ok_or(Error::UnknownDevice)?,
            };
            self.check_device(cert, now)?;
        }
        check_sig(signer, msg, sig)
    }

    /// If `other` is a different document from the same root with the same version, the
    /// pair is proof that the root signed two conflicting statements.
    #[must_use]
    pub fn conflict(&self, other: &Self) -> Option<Equivocation> {
        (self.root == other.root && self.version == other.version && self != other).then(|| {
            Equivocation {
                a: self.clone(),
                b: other.clone(),
            }
        })
    }

    /// The root public key.
    #[must_use]
    pub fn root(&self) -> &PublicKey {
        &self.root
    }
    /// The identity id.
    #[must_use]
    pub fn identity_id(&self) -> IdentityId {
        identity_id(&self.root)
    }
    /// The handle.
    #[must_use]
    pub fn handle(&self) -> &Handle {
        &self.handle
    }
    /// Version; higher supersedes lower.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }
    /// When it was signed, unix minutes.
    #[must_use]
    pub fn issued(&self) -> Minutes {
        self.issued
    }
    /// Listed device certificates.
    #[must_use]
    pub fn devices(&self) -> &[DeviceCert] {
        &self.devices
    }
    /// The archive's X25519 public key; mail is wrapped to it as well as to devices.
    #[must_use]
    pub fn archive_key(&self) -> &[u8; 32] {
        &self.archive
    }
    /// The identity the person moved to, in the final document of this one.
    #[must_use]
    pub fn successor(&self) -> Option<IdentityId> {
        self.successor
    }
    /// The X25519 keys to wrap mail to at `now`: unexpired devices, then the archive key.
    #[must_use]
    pub fn mail_keys(&self, now: Minutes) -> Vec<[u8; 32]> {
        let mut v: Vec<[u8; 32]> = self
            .devices
            .iter()
            .filter(|d| d.check_time(now).is_ok())
            .map(|d| d.x25519)
            .collect();
        v.push(self.archive);
        v
    }
}

fn handle_text(b: &[u8]) -> &str {
    let n = b.get(32).copied().unwrap_or(0) as usize;
    b.get(33..33 + n)
        .and_then(|s| core::str::from_utf8(s).ok())
        .unwrap_or("")
}

/// Two different documents with the same root and version: proof that whoever holds the
/// root signed conflicting statements (a stolen phone, or a stolen card). Contacts that
/// hold one mark the identity disputed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Equivocation {
    /// One document.
    pub a: IdentityDoc,
    /// The other.
    pub b: IdentityDoc,
}

impl Equivocation {
    /// Whether this is a valid proof (both documents were checked when decoded).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.a.root == self.b.root && self.a.version == self.b.version && self.a != self.b
    }

    /// The identity it disputes.
    #[must_use]
    pub fn identity_id(&self) -> IdentityId {
        self.a.identity_id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::DeviceKey;

    fn setup() -> (RootKey, DeviceKey, DeviceCert) {
        let root = RootKey::from_seed(&[1; 32]);
        let dev = DeviceKey::from_seed(&[2; 32]);
        let cert = root.certify_device(&dev, 1_000, 2_000, DeviceFlags::PHONE);
        (root, dev, cert)
    }

    #[test]
    fn cert_round_trip_and_tamper() {
        let (root, dev, cert) = setup();
        let b = cert.encode();
        assert_eq!(b.len(), 169);
        let back = DeviceCert::decode(&b).unwrap();
        assert_eq!(back, cert);
        assert_eq!(back.identity_id(), root.identity_id());
        assert_eq!(back.device(), &dev.public());
        assert_eq!(back.reference(), cert.reference());
        let mut bad = b.clone();
        bad[40] ^= 1;
        assert_eq!(DeviceCert::decode(&bad), Err(Error::BadSignature));
        assert_eq!(cert.check_time(999), Err(Error::NotYetValid));
        assert_eq!(cert.check_time(2_001), Err(Error::Expired));
        assert!(cert.check_time(1_500).is_ok());
    }

    #[test]
    fn doc_round_trip() {
        let (root, dev, cert) = setup();
        let doc = IdentityDoc::sign(
            &root,
            Handle::parse("janesmith-123456").unwrap(),
            1,
            900,
            alloc::vec![cert.clone()],
            [9; 32],
            None,
        )
        .unwrap();
        let b = doc.encode();
        assert!(b.len() < 300, "{}", b.len());
        let back = IdentityDoc::decode(&b).unwrap();
        assert_eq!(back, doc);
        assert!(back.device(&dev.public(), 1_500).is_ok());
        assert_eq!(
            back.mail_keys(1_500),
            alloc::vec![dev.x25519_public(), [9; 32]]
        );
        assert_eq!(back.mail_keys(3_000), alloc::vec![[9; 32]]);
        for i in 0..b.len() {
            let mut bad = b.clone();
            bad[i] ^= 0x20;
            assert!(IdentityDoc::decode(&bad).is_err(), "byte {i}");
        }
        // Fields of a later version are kept, and only the root can add them.
        let mut later = b[..b.len() - 64].to_vec();
        later.extend_from_slice(b"later");
        let sig = root.sign_raw(&[DOC_LABEL, &later].concat());
        let mut bad = later.clone();
        bad.extend_from_slice(&b[b.len() - 64..]);
        assert_eq!(IdentityDoc::decode(&bad), Err(Error::BadSignature));
        later.extend_from_slice(&sig);
        let back = IdentityDoc::decode(&later).unwrap();
        assert_eq!(back.devices(), doc.devices());
        assert_eq!(back.encode(), later);
    }

    #[test]
    fn newer_doc_revokes_unlisted_older_certs() {
        let (root, dev, cert) = setup();
        let other = DeviceKey::from_seed(&[3; 32]);
        let h = Handle::parse("janesmith-123456").unwrap();
        let v2 =
            IdentityDoc::sign(&root, h.clone(), 2, 1_200, alloc::vec![], [9; 32], None).unwrap();
        assert_eq!(v2.check_device(&cert, 1_500), Err(Error::Revoked));
        assert_eq!(v2.device(&dev.public(), 1_500), Err(Error::UnknownDevice));
        // A terminal session certified after the document is fine until a newer one.
        let session = root.certify_device(&other, 1_300, 1_400, DeviceFlags::SHARED_TERMINAL);
        assert!(v2.check_device(&session, 1_350).is_ok());
        let stranger =
            RootKey::from_seed(&[4; 32]).certify_device(&other, 1_300, 1_400, DeviceFlags::PHONE);
        assert_eq!(v2.check_device(&stranger, 1_350), Err(Error::WrongIdentity));
        let fin = IdentityDoc::sign(
            &root,
            h,
            3,
            1_310,
            alloc::vec![],
            [9; 32],
            Some(IdentityId([5; 16])),
        )
        .unwrap();
        assert_eq!(fin.check_device(&session, 1_350), Err(Error::Frozen));
        assert!(IdentityDoc::sign(
            &RootKey::from_seed(&[4; 32]),
            Handle::parse("x-000001").unwrap(),
            1,
            0,
            alloc::vec![cert],
            [0; 32],
            None
        )
        .is_err());
    }

    #[test]
    fn equivocation() {
        let (root, _, cert) = setup();
        let h = Handle::parse("janesmith-123456").unwrap();
        let a = IdentityDoc::sign(&root, h.clone(), 5, 1_000, alloc::vec![cert], [9; 32], None)
            .unwrap();
        let b =
            IdentityDoc::sign(&root, h.clone(), 5, 1_000, alloc::vec![], [9; 32], None).unwrap();
        let c = IdentityDoc::sign(&root, h, 6, 1_000, alloc::vec![], [9; 32], None).unwrap();
        let proof = a.conflict(&b).unwrap();
        assert!(proof.is_valid());
        assert_eq!(proof.identity_id(), root.identity_id());
        assert!(a.conflict(&a.clone()).is_none());
        assert!(a.conflict(&c).is_none());
    }
}
