//! The boarding pass: a printed sign-in for people whose handle and passphrase are too
//! unwieldy to type at a shelter terminal.
//!
//! A pass is a **paper device**. It carries its own device key, certified by the
//! person's root like a phone's, sealed under a password. It never carries the root key,
//! so it cannot certify devices, revoke, rotate or use role credentials. Losing a pass is
//! like losing a phone: it expires on its own ([`crate::PASS_CERT_LIFETIME`] by default)
//! and the person revokes it from the archive, a phone or the recovery card.
//!
//! The pass must work at a terminal with no connection, so the paper and the password
//! are enough on their own: anyone holding the paper can guess the password offline. The
//! Argon2id cost makes each guess slow, and the printing tool refuses weak passwords,
//! but the real bound is what the pass key can do and for how long.
//!
//! ```text
//! "AMP"           3 bytes magic
//! version         u8: 2
//! kdf             Argon2id m (KiB, u32 BE), t (u32 BE), p (u8), 16-byte salt
//! document        u16 BE length, the identity document that lists the pass
//! index           u8, the pass's certificate among the document's devices
//! nonce           24 bytes
//! sealed seed     XChaCha20-Poly1305 of the 32-byte device seed (48 bytes)
//! ```
//!
//! Version 1 (the first release) had, after the version: the handle (u8 length, UTF-8),
//! the kdf fields, the pass's device certificate (169 bytes) and then the nonce and
//! sealed seed, with no document. It is still read.
//!
//! The identity document lets a node that has never seen the person sign them in and
//! show who they are. A newer document the node holds that no longer lists the pass
//! revokes it.
//!
//! - `seal key = BLAKE3-derive-key("aegis pass v1 seal", Argon2id(password, salt))`.
//! - Everything before the sealed seed is the AEAD's associated data, so the handle,
//!   parameters and certificate cannot be swapped under a valid seal.
//! - Printed as [`TEXT_PREFIX`] followed by Base45 (RFC 9285), which uses only the QR
//!   alphanumeric character set: a QR code stays small, and a USB barcode scanner that
//!   types into a text field reads it as well as a camera does.

use alloc::string::String;
use alloc::vec::Vec;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::archive::{Contents, KdfParams, ReadPolicy};
use crate::doc::{DeviceCert, DeviceFlags, IdentityDoc};
use crate::handle::Handle;
use crate::keys::{DeviceKey, DeviceSigner};
use crate::{Error, Minutes};

const MAGIC: &[u8; 3] = b"AMP";
const VERSION: u8 = 2;
const VERSION_NO_DOC: u8 = 1;
const CERT_LEN: usize = 169;
const SEALED_LEN: usize = 32 + 16;

/// What a printed or scanned pass starts with.
pub const TEXT_PREFIX: &str = "AMPASS:";

/// A sealed boarding pass, as printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pass {
    handle: Handle,
    params: KdfParams,
    salt: [u8; 16],
    cert: DeviceCert,
    doc: Option<IdentityDoc>,
    nonce: [u8; 24],
    sealed: [u8; SEALED_LEN],
}

fn random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("OS random source");
}

fn seal_key(
    password: &[u8],
    salt: &[u8; 16],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let p = argon2::Params::new(params.m_kib, params.t, u32::from(params.p), Some(32))
        .map_err(|_| Error::WeakParameters)?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p);
    let mut ikm = Zeroizing::new([0u8; 32]);
    a.hash_password_into(password, salt, ikm.as_mut())
        .map_err(|_| Error::WeakParameters)?;
    Ok(Zeroizing::new(blake3::derive_key(
        "aegis pass v1 seal",
        ikm.as_ref(),
    )))
}

impl Pass {
    /// Seal `device` (certified by `cert`) under `password`, with the identity document
    /// `doc` that lists it.
    ///
    /// # Errors
    /// [`Error::WrongIdentity`] if `cert` is not for `device`, is not a pass
    /// certificate, or is not listed in `doc`; [`Error::WeakParameters`] if Argon2
    /// rejects `params`.
    pub fn seal(
        device: &DeviceKey,
        cert: DeviceCert,
        doc: IdentityDoc,
        password: &[u8],
        params: KdfParams,
    ) -> Result<Self, Error> {
        if cert.device() != &device.public()
            || !cert.flags().contains(DeviceFlags::PAPER_PASS)
            || !doc.devices().contains(&cert)
        {
            return Err(Error::WrongIdentity);
        }
        let handle = doc.handle().clone();
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 24];
        random(&mut salt);
        random(&mut nonce);
        let mut p = Self {
            handle,
            params,
            salt,
            cert,
            doc: Some(doc),
            nonce,
            sealed: [0; SEALED_LEN],
        };
        let key = seal_key(password, &salt, params)?;
        let ct = XChaCha20Poly1305::new(&(*key).into())
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: device.seed().as_ref(),
                    aad: &p.header(),
                },
            )
            .expect("32 bytes is far below the AEAD limit");
        p.sealed.copy_from_slice(&ct);
        Ok(p)
    }

    /// Everything before the sealed seed: the associated data.
    fn header(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(1_200);
        v.extend_from_slice(MAGIC);
        match &self.doc {
            // Version 2: the handle and certificate are in the document.
            Some(doc) => {
                let d = doc.encode();
                let idx = doc
                    .devices()
                    .iter()
                    .position(|c| c == &self.cert)
                    .unwrap_or(usize::MAX);
                v.push(VERSION);
                self.kdf(&mut v);
                v.extend_from_slice(&u16::try_from(d.len()).unwrap_or(0).to_be_bytes());
                v.extend_from_slice(&d);
                v.push(u8::try_from(idx).unwrap_or(u8::MAX));
            }
            None => {
                let h = self.handle.as_str().as_bytes();
                v.push(VERSION_NO_DOC);
                v.push(h.len() as u8);
                v.extend_from_slice(h);
                self.kdf(&mut v);
                v.extend_from_slice(&self.cert.encode());
            }
        }
        v.extend_from_slice(&self.nonce);
        v
    }

    fn kdf(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(&self.params.m_kib.to_be_bytes());
        v.extend_from_slice(&self.params.t.to_be_bytes());
        v.push(self.params.p);
        v.extend_from_slice(&self.salt);
    }

    /// The pass as bytes: about 125 plus the identity document (about 150, plus 137
    /// per device).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.header();
        v.extend_from_slice(&self.sealed);
        v
    }

    /// Read a pass and check its certificate's signature. Does not need the password.
    ///
    /// # Errors
    /// [`Error::Malformed`], [`Error::UnsupportedVersion`], [`Error::BadHandle`],
    /// [`Error::BadSignature`], or [`Error::WrongIdentity`] if the certificate is not a
    /// pass certificate.
    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() < 4 || &b[..3] != MAGIC {
            return Err(Error::Malformed);
        }
        let with_doc = match b[3] {
            VERSION => true,
            VERSION_NO_DOC => false,
            _ => return Err(Error::UnsupportedVersion),
        };
        let mut r = &b[4..];
        let mut take = |n: usize| -> Result<&[u8], Error> {
            if r.len() < n {
                return Err(Error::Malformed);
            }
            let (a, rest) = r.split_at(n);
            r = rest;
            Ok(a)
        };
        let handle = if with_doc {
            None
        } else {
            let hl = usize::from(take(1)?[0]);
            let text = core::str::from_utf8(take(hl)?).map_err(|_| Error::Malformed)?;
            let handle = Handle::parse(text)?;
            if handle.as_str() != text {
                return Err(Error::Malformed);
            }
            Some(handle)
        };
        let k = take(9)?;
        let u = |i: usize| u32::from_be_bytes([k[i], k[i + 1], k[i + 2], k[i + 3]]);
        let params = KdfParams {
            m_kib: u(0),
            t: u(4),
            p: k[8],
        };
        let mut salt = [0u8; 16];
        salt.copy_from_slice(take(16)?);
        let (handle, cert, doc) = match handle {
            Some(handle) => (handle, DeviceCert::decode(take(CERT_LEN)?)?, None),
            None => {
                let n = take(2)?;
                let n = usize::from(u16::from_be_bytes([n[0], n[1]]));
                let doc = IdentityDoc::decode(take(n)?)?;
                let idx = usize::from(take(1)?[0]);
                let cert = doc.devices().get(idx).ok_or(Error::Malformed)?.clone();
                (doc.handle().clone(), cert, Some(doc))
            }
        };
        if !cert.flags().contains(DeviceFlags::PAPER_PASS) {
            return Err(Error::WrongIdentity);
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(take(24)?);
        let mut sealed = [0u8; SEALED_LEN];
        sealed.copy_from_slice(take(SEALED_LEN)?);
        if !r.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            handle,
            params,
            salt,
            cert,
            doc,
            nonce,
            sealed,
        })
    }

    /// The text a QR code or scanner carries: [`TEXT_PREFIX`] and Base45.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut s = String::from(TEXT_PREFIX);
        s.push_str(&base45_encode(&self.encode()));
        s
    }

    /// Read the text form. Leading and trailing whitespace is ignored, and so is the
    /// letter case of the prefix (some scanners change it).
    ///
    /// # Errors
    /// As [`Pass::decode`], or [`Error::Malformed`] if it is not a pass's text.
    pub fn from_text(text: &str) -> Result<Self, Error> {
        let t = text.trim();
        let n = TEXT_PREFIX.len();
        if t.len() < n || !t[..n].eq_ignore_ascii_case(TEXT_PREFIX) {
            return Err(Error::Malformed);
        }
        Self::decode(&base45_decode(&t[n..])?)
    }

    /// Whether `text` looks like a pass (for a sign-in field that also takes a handle).
    #[must_use]
    pub fn is_pass_text(text: &str) -> bool {
        let t = text.trim();
        t.len() > TEXT_PREFIX.len() && t[..TEXT_PREFIX.len()].eq_ignore_ascii_case(TEXT_PREFIX)
    }

    /// Open the pass with its password: the device key and its certificate. The caller
    /// still checks the certificate's time and, where it has the person's identity
    /// document, that the pass is not revoked ([`IdentityDoc::check_device`]).
    ///
    /// # Errors
    /// [`Error::WeakParameters`] if the parameters are outside `policy`,
    /// [`Error::ArchiveLocked`] for a wrong password.
    pub fn open(&self, password: &[u8], policy: &ReadPolicy) -> Result<DeviceSigner, Error> {
        let KdfParams { m_kib, t, p } = self.params;
        if m_kib < policy.min_m_kib
            || m_kib > policy.max_m_kib
            || t < policy.min_t
            || t > policy.max_t
            || p == 0
            || p > 16
        {
            return Err(Error::WeakParameters);
        }
        let key = seal_key(password, &self.salt, self.params)?;
        let pt = Zeroizing::new(
            XChaCha20Poly1305::new(&(*key).into())
                .decrypt(
                    &XNonce::from(self.nonce),
                    Payload {
                        msg: &self.sealed,
                        aad: &self.header(),
                    },
                )
                .map_err(|_| Error::ArchiveLocked)?,
        );
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&pt);
        let device = DeviceKey::from_seed(&seed);
        if device.public() != *self.cert.device() {
            return Err(Error::ArchiveLocked);
        }
        DeviceSigner::new(device, self.cert.clone())
    }

    /// The handle printed on the pass. For people to read only: the identity is the
    /// certificate's root.
    #[must_use]
    pub fn handle(&self) -> &Handle {
        &self.handle
    }

    /// The pass's device certificate.
    #[must_use]
    pub fn cert(&self) -> &DeviceCert {
        &self.cert
    }

    /// The identity document printed with the pass, which lists it (none in passes of
    /// format version 1). Its signature was checked when the pass was read.
    #[must_use]
    pub fn doc(&self) -> Option<&IdentityDoc> {
        self.doc.as_ref()
    }

    /// Whether this pass may sign its holder in at `now`, given the newest identity
    /// document the node holds for the person, if any. Returns the newer of that and the
    /// pass's own document.
    ///
    /// # Errors
    /// [`Error::Expired`] or [`Error::NotYetValid`]; [`Error::Revoked`] when a newer
    /// document does not list the pass; [`Error::Frozen`] for an identity with a
    /// successor; [`Error::UnknownDevice`] for a version 1 pass when the node holds no
    /// document.
    pub fn check(&self, known: Option<&IdentityDoc>, now: Minutes) -> Result<IdentityDoc, Error> {
        let known = known.filter(|d| d.root() == self.cert.root());
        let doc = match (self.doc.as_ref(), known) {
            (Some(a), Some(b)) if b.version() > a.version() => b,
            (Some(a), _) => a,
            (None, Some(b)) => b,
            (None, None) => return Err(Error::UnknownDevice),
        };
        doc.check_device(&self.cert, now)?;
        Ok(doc.clone())
    }

    /// The pass id, as printed and as `am-pass revoke` takes it.
    #[must_use]
    pub fn id(&self) -> String {
        pass_id(&self.cert)
    }
}

/// A pass id for people to read: the certificate reference as four groups of four hex
/// digits.
#[must_use]
pub fn pass_id(cert: &DeviceCert) -> String {
    let r = cert.reference().0;
    let mut s = String::with_capacity(19);
    for (i, pair) in r.chunks(2).enumerate() {
        if i > 0 {
            s.push('-');
        }
        for b in pair {
            s.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
            s.push(char::from_digit(u32::from(b & 0xf), 16).unwrap_or('0'));
        }
    }
    s
}

/// The pass certificates an identity document lists.
#[must_use]
pub fn passes(doc: &IdentityDoc) -> Vec<&DeviceCert> {
    doc.devices()
        .iter()
        .filter(|d| d.flags().contains(DeviceFlags::PAPER_PASS))
        .collect()
}

/// The person's identity document re-signed with `devices`, one version up, issued no
/// earlier than the current document.
fn next_doc(
    contents: &Contents,
    now: Minutes,
    devices: Vec<DeviceCert>,
) -> Result<IdentityDoc, Error> {
    let doc = &contents.identity;
    if doc.successor().is_some() {
        return Err(Error::Frozen);
    }
    IdentityDoc::sign(
        &contents.root,
        doc.handle().clone(),
        doc.version() + 1,
        now.max(doc.issued()),
        devices,
        contents.archive_key.public(),
        None,
    )
}

fn resign(contents: &mut Contents, now: Minutes, devices: Vec<DeviceCert>) -> Result<(), Error> {
    contents.identity = next_doc(contents, now, devices)?;
    Ok(())
}

/// Issue a new pass: a fresh device key certified from `now` for `lifetime` minutes,
/// sealed under `password`. The identity document in `contents` is re-signed to list
/// it; expired devices and every earlier pass are dropped from it, so a reprint revokes
/// the pass it replaces. The caller writes the archive back and passes the new document
/// on at the person's next sign-in.
///
/// # Errors
/// [`Error::Frozen`] for an identity that has a successor, [`Error::TooManyDevices`] if
/// the document has no free slot, [`Error::WeakParameters`] if Argon2 rejects `params`.
pub fn issue(
    contents: &mut Contents,
    password: &[u8],
    now: Minutes,
    lifetime: Minutes,
    params: KdfParams,
) -> Result<Pass, Error> {
    let mut seed = Zeroizing::new([0u8; 32]);
    random(seed.as_mut());
    let device = DeviceKey::from_seed(&seed);
    let cert = contents.root.certify_device(
        &device,
        now,
        now.saturating_add(lifetime),
        DeviceFlags::PAPER_PASS,
    );
    let mut devices: Vec<DeviceCert> = contents
        .identity
        .devices()
        .iter()
        .filter(|d| d.not_after() >= now && !d.flags().contains(DeviceFlags::PAPER_PASS))
        .cloned()
        .collect();
    devices.push(cert.clone());
    let doc = next_doc(contents, now, devices)?;
    let pass = Pass::seal(&device, cert, doc.clone(), password, params)?;
    contents.identity = doc;
    Ok(pass)
}

/// Revoke passes: the one whose id is `id`, or every pass when `id` is `None`. Returns
/// how many were revoked; when that is 0 the document is left as it was.
///
/// # Errors
/// [`Error::Frozen`] for an identity that has a successor.
pub fn revoke(contents: &mut Contents, now: Minutes, id: Option<&str>) -> Result<usize, Error> {
    let want = id.map(|s| s.trim().to_ascii_lowercase().replace([' ', '-'], ""));
    let mut keep = Vec::new();
    let mut gone = 0;
    for d in contents.identity.devices() {
        let hit = d.flags().contains(DeviceFlags::PAPER_PASS)
            && want
                .as_deref()
                .is_none_or(|w| pass_id(d).replace('-', "") == w);
        if hit {
            gone += 1;
        } else {
            keep.push(d.clone());
        }
    }
    if gone > 0 {
        resign(contents, now, keep)?;
    }
    Ok(gone)
}

const B45: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// Base45 (RFC 9285).
#[must_use]
pub fn base45_encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() / 2 * 3 + 2);
    for c in b.chunks(2) {
        if let [x, y] = c {
            let mut n = u32::from(*x) * 256 + u32::from(*y);
            for _ in 0..3 {
                s.push(B45[(n % 45) as usize] as char);
                n /= 45;
            }
        } else {
            let mut n = u32::from(c[0]);
            for _ in 0..2 {
                s.push(B45[(n % 45) as usize] as char);
                n /= 45;
            }
        }
    }
    s
}

/// Base45 (RFC 9285). Letters may be lower case.
///
/// # Errors
/// [`Error::Malformed`] for a character outside the alphabet, a bad length or a group
/// out of range.
pub fn base45_decode(s: &str) -> Result<Vec<u8>, Error> {
    let vals: Vec<u32> = s
        .bytes()
        .map(|c| {
            B45.iter()
                .position(|&a| a == c.to_ascii_uppercase())
                .map(|p| p as u32)
                .ok_or(Error::Malformed)
        })
        .collect::<Result<_, _>>()?;
    if vals.len() % 3 == 1 {
        return Err(Error::Malformed);
    }
    let mut out = Vec::with_capacity(vals.len() / 3 * 2 + 1);
    for g in vals.chunks(3) {
        if let [a, b, c] = g {
            let n = a + b * 45 + c * 45 * 45;
            if n > 0xffff {
                return Err(Error::Malformed);
            }
            out.push((n >> 8) as u8);
            out.push(n as u8);
        } else {
            let n = g[0] + g[1] * 45;
            if n > 0xff {
                return Err(Error::Malformed);
            }
            out.push(n as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{open, seal};
    use crate::MAX_DEVICES;

    const FAST: KdfParams = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
    };
    const LAX: ReadPolicy = ReadPolicy {
        min_m_kib: 8,
        max_m_kib: 1 << 20,
        min_t: 1,
        max_t: 64,
    };
    const NOW: Minutes = 29_000_000;

    #[test]
    fn base45_rfc_vectors() {
        assert_eq!(base45_encode(b"AB"), "BB8");
        assert_eq!(base45_encode(b"Hello!!"), "%69 VD92EX0");
        assert_eq!(base45_encode(b"base-45"), "UJCLQE7W581");
        assert_eq!(base45_decode("QED8WEX0").unwrap(), b"ietf!");
        assert_eq!(base45_decode("qed8wex0").unwrap(), b"ietf!");
        assert!(base45_decode("GGW").is_err()); // 65535 + 1
        assert!(base45_decode("A").is_err());
        assert!(base45_decode("a#b").is_err());
        for n in 0..40u8 {
            let v: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37) ^ 0xa5).collect();
            assert_eq!(base45_decode(&base45_encode(&v)).unwrap(), v);
        }
    }

    #[test]
    fn issue_open_and_text_round_trip() {
        let (mut c, _) = Contents::create("ana.lopez", NOW).unwrap();
        let v = c.identity.version();
        let pass = issue(&mut c, b"short pw", NOW, crate::PASS_CERT_LIFETIME, FAST).unwrap();
        assert_eq!(c.identity.version(), v + 1);
        assert_eq!(passes(&c.identity), vec![pass.cert()]);
        assert_eq!(pass.handle(), c.identity.handle());

        let text = pass.to_text();
        assert!(Pass::is_pass_text(&text));
        // A pass and a document with one device: about 1,000 characters.
        assert!(text.len() < 1_100, "{}", text.len());
        assert_eq!(pass.doc(), Some(&c.identity));
        assert!(text[TEXT_PREFIX.len()..].bytes().all(|b| B45.contains(&b)));
        let back = Pass::from_text(&format!("  {}\n", text.to_lowercase())).unwrap();
        assert_eq!(back, pass);

        let signer = back.open(b"short pw", &LAX).unwrap();
        assert_eq!(signer.cert(), pass.cert());
        c.identity.check_device(signer.cert(), NOW + 60).unwrap();
        assert_eq!(
            back.open(b"short pv", &LAX).unwrap_err(),
            Error::ArchiveLocked
        );
        assert_eq!(
            back.open(b"short pw", &ReadPolicy::default()).unwrap_err(),
            Error::WeakParameters
        );
    }

    #[test]
    fn tampering_is_refused() {
        let (mut c, _) = Contents::create("ana.lopez", NOW).unwrap();
        let pass = issue(&mut c, b"pw", NOW, 60, FAST).unwrap();
        let b = pass.encode();
        for i in 0..b.len() {
            let mut bad = b.clone();
            bad[i] ^= 0x01;
            let ok = Pass::decode(&bad).and_then(|p| p.open(b"pw", &LAX).map(|_| ()));
            assert!(ok.is_err(), "byte {i}");
        }
        assert!(Pass::decode(&b[..b.len() - 1]).is_err());
        assert!(Pass::from_text("AMPASS:").is_err());
        assert!(Pass::from_text("hello").is_err());
    }

    #[test]
    fn reprint_and_revoke() {
        let (mut c, _) = Contents::create("ana.lopez", NOW).unwrap();
        let first = issue(&mut c, b"pw", NOW, 1_000, FAST).unwrap();
        let second = issue(&mut c, b"pw", NOW + 5, 1_000, FAST).unwrap();
        // The reprint replaced the first pass, and the newer document revokes it.
        assert_eq!(passes(&c.identity), vec![second.cert()]);
        assert_eq!(
            c.identity.check_device(first.cert(), NOW + 10),
            Err(Error::Revoked)
        );
        assert_eq!(
            revoke(&mut c, NOW + 6, Some("0000-0000-0000-0000")).unwrap(),
            0
        );
        let v = c.identity.version();
        let id = second.id().to_uppercase().replace('-', " ");
        assert_eq!(revoke(&mut c, NOW + 6, Some(&id)).unwrap(), 1);
        assert_eq!(c.identity.version(), v + 1);
        assert!(passes(&c.identity).is_empty());
        assert_eq!(
            c.identity.check_device(second.cert(), NOW + 10),
            Err(Error::Revoked)
        );
        // An expired pass in the document does not take a slot at the next reprint.
        issue(&mut c, b"pw", NOW + 7, 1, FAST).unwrap();
        issue(&mut c, b"pw", NOW + 100, 1, FAST).unwrap();
        assert_eq!(c.identity.devices().len(), 1);
    }

    #[test]
    fn archive_keeps_the_new_document_and_slots_are_bounded() {
        let (mut c, _) = Contents::create("ana.lopez", NOW).unwrap();
        // Fill every other slot with phones.
        let phones: Vec<DeviceCert> = (0..MAX_DEVICES - 1)
            .map(|i| {
                let k = DeviceKey::from_seed(&[i as u8 + 1; 32]);
                c.root
                    .certify_device(&k, NOW, NOW + 10_000, DeviceFlags::PHONE)
            })
            .collect();
        resign(&mut c, NOW, phones.clone()).unwrap();
        let pass = issue(&mut c, b"pw", NOW + 1, 1_000, FAST).unwrap();
        assert_eq!(c.identity.devices().len(), MAX_DEVICES);
        let sealed = seal(&c, b"archive pw", false, FAST).unwrap();
        let back = open(&sealed, b"archive pw", None, &LAX).unwrap();
        assert_eq!(passes(&back.identity), vec![pass.cert()]);
        // A reprint replaces the pass, so it still fits.
        issue(&mut c, b"pw", NOW + 2, 1_000, FAST).unwrap();
        // One more phone does not.
        let mut full = phones;
        full.push(c.root.certify_device(
            &DeviceKey::from_seed(&[99; 32]),
            NOW,
            NOW + 10_000,
            DeviceFlags::PHONE,
        ));
        resign(&mut c, NOW + 3, full).unwrap();
        assert_eq!(
            issue(&mut c, b"pw", NOW + 4, 1_000, FAST).unwrap_err(),
            Error::TooManyDevices
        );
    }

    #[test]
    fn frozen_identity_issues_nothing() {
        let (mut c, _) = Contents::create("ana.lopez", NOW).unwrap();
        let (other, _) = Contents::create("ana.lopez", NOW).unwrap();
        c.identity = IdentityDoc::sign(
            &c.root,
            c.identity.handle().clone(),
            2,
            NOW,
            Vec::new(),
            c.archive_key.public(),
            Some(other.identity.identity_id()),
        )
        .unwrap();
        assert_eq!(
            issue(&mut c, b"pw", NOW, 60, FAST).unwrap_err(),
            Error::Frozen
        );
    }

    #[test]
    fn pass_cert_must_be_a_pass() {
        let (c, _) = Contents::create("ana.lopez", NOW).unwrap();
        let k = DeviceKey::from_seed(&[5; 32]);
        let phone = c.root.certify_device(&k, NOW, NOW + 60, DeviceFlags::PHONE);
        assert_eq!(
            Pass::seal(&k, phone, c.identity.clone(), b"pw", FAST).unwrap_err(),
            Error::WrongIdentity
        );
    }

    #[test]
    fn a_pass_without_a_document_cannot_be_forged_one() {
        let (mut c, _) = Contents::create("ana.lopez", NOW).unwrap();
        let pass = issue(&mut c, b"pw", NOW, 1_000, FAST).unwrap();
        // Another identity's document can't be slipped into the pass.
        let (other, _) = Contents::create("ana.lopez", NOW).unwrap();
        let k = DeviceKey::from_seed(&[5; 32]);
        let cert = c
            .root
            .certify_device(&k, NOW, NOW + 60, DeviceFlags::PAPER_PASS);
        assert_eq!(
            Pass::seal(&k, cert, other.identity.clone(), b"pw", FAST).unwrap_err(),
            Error::WrongIdentity
        );
        // Dropping the document from a sealed pass breaks the seal.
        let mut cut = pass.clone();
        cut.doc = None;
        assert_eq!(
            Pass::decode(&cut.encode())
                .unwrap()
                .open(b"pw", &LAX)
                .unwrap_err(),
            Error::ArchiveLocked
        );
        // A genuine version 1 pass (sealed without a document) still reads, and needs
        // a document the node holds.
        let k = DeviceKey::from_seed(&[6; 32]);
        let cert = c
            .root
            .certify_device(&k, NOW, NOW + 60, DeviceFlags::PAPER_PASS);
        let mut devices = c.identity.devices().to_vec();
        devices.push(cert.clone());
        resign(&mut c, NOW, devices).unwrap();
        let mut v1 = Pass {
            handle: c.identity.handle().clone(),
            params: FAST,
            salt: [1; 16],
            cert,
            doc: None,
            nonce: [2; 24],
            sealed: [0; SEALED_LEN],
        };
        let key = seal_key(b"pw", &v1.salt, FAST).unwrap();
        let ct = XChaCha20Poly1305::new(&(*key).into())
            .encrypt(
                &XNonce::from(v1.nonce),
                Payload {
                    msg: k.seed().as_ref(),
                    aad: &v1.header(),
                },
            )
            .unwrap();
        v1.sealed.copy_from_slice(&ct);
        assert_eq!(v1.encode()[3], VERSION_NO_DOC);
        let back = Pass::decode(&v1.encode()).unwrap();
        assert_eq!(back.doc(), None);
        back.open(b"pw", &LAX).unwrap();
        assert_eq!(back.check(None, NOW + 1), Err(Error::UnknownDevice));
        assert_eq!(back.check(Some(&c.identity), NOW + 1).unwrap(), c.identity);
    }

    #[test]
    fn check_uses_the_newest_document() {
        let (mut c, _) = Contents::create("ana.lopez", NOW).unwrap();
        let pass = issue(&mut c, b"pw", NOW, 1_000, FAST).unwrap();
        let printed = c.identity.clone();
        assert_eq!(pass.check(None, NOW + 1).unwrap(), printed);
        assert_eq!(pass.check(None, NOW + 2_000), Err(Error::Expired));
        // An older document the node holds does not override the printed one.
        let (someone, _) = Contents::create("bob", NOW).unwrap();
        assert_eq!(
            pass.check(Some(&someone.identity), NOW + 1).unwrap(),
            printed
        );
        // A newer document that still lists the pass is used.
        let phone = c.root.certify_device(
            &DeviceKey::from_seed(&[8; 32]),
            NOW,
            NOW + 9_000,
            DeviceFlags::PHONE,
        );
        let mut devices = printed.devices().to_vec();
        devices.push(phone);
        resign(&mut c, NOW + 3, devices).unwrap();
        assert_eq!(pass.check(Some(&c.identity), NOW + 4).unwrap(), c.identity);
        // Revoked by a newer document.
        revoke(&mut c, NOW + 5, None).unwrap();
        assert_eq!(pass.check(Some(&c.identity), NOW + 6), Err(Error::Revoked));
    }
}
