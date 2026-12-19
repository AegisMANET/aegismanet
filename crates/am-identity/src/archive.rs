//! The portable identity archive: one password-protected file holding a person's root
//! key, archive key, identity document, contacts, credentials, board keys and, if the
//! person wants, their mailbox (see `docs/design/person-identity.md`, "The archive").
//!
//! ```text
//! "AEGISID1"        8 bytes magic
//! version           u8 (1)
//! kdf               Argon2id m (KiB, u32), t (u32), p (u8), 16-byte salt
//! factors           u8: 0 password, 1 password + recovery card
//! nonce prefix      16 bytes, random per export
//! header MAC        32 bytes, keyed BLAKE3 over everything above
//! payload           XChaCha20-Poly1305 STREAM, 64 KiB plaintext chunks
//! ```
//!
//! - `file key = HKDF-SHA256(Argon2id(password, salt), info = card secret ‖
//!   "aegis-archive-v1")`, with an empty card secret when the card factor is off.
//! - The header MAC key and the payload key are derived from the file key with BLAKE3's
//!   key derivation under two different contexts, so the file key is never used directly
//!   by two primitives. A wrong password fails at the header MAC, before any decryption.
//! - Chunk nonces are the 16-byte prefix, a 7-byte big-endian chunk counter and a
//!   last-chunk flag, as in STREAM (Hoang et al., 2015) and `age`. Every chunk also
//!   authenticates the header. Truncation, reordering and splicing are detected.
//! - The plaintext is CBOR: a sequence of `[kind, bytes]` records (mail: `[kind, id,
//!   bytes]`). Unknown kinds are kept and written back.

use std::collections::BTreeSet;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::card::{card_secret, RecoveryCard};
use crate::doc::IdentityDoc;
use crate::handle::Handle;
use crate::keys::{ArchiveKey, RootKey};
use crate::{Error, Minutes};

const MAGIC: &[u8; 8] = b"AEGISID1";
const VERSION: u8 = 1;
const PRE_MAC_LEN: usize = 8 + 1 + 4 + 4 + 1 + 16 + 1 + 16;
const HEADER_LEN: usize = PRE_MAC_LEN + 32;
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;

const K_ROOT: u32 = 1;
const K_ARCHIVE: u32 = 2;
const K_IDENTITY: u32 = 3;
const K_CONTACT: u32 = 4;
const K_CREDENTIAL: u32 = 5;
const K_BOARD: u32 = 6;
const K_MAILBOX: u32 = 7;
const K_MAIL: u32 = 8;

/// Argon2id cost parameters, stored in the archive header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u8,
}

impl Default for KdfParams {
    /// 256 MiB, 3 passes, 1 lane: about a second on a recent laptop or phone.
    fn default() -> Self {
        Self {
            m_kib: 256 * 1024,
            t: 3,
            p: 1,
        }
    }
}

impl KdfParams {
    /// RFC 9106's second recommended setting with one lane (64 MiB, 3 passes), for older
    /// phones. Also the least the default [`ReadPolicy`] accepts.
    pub const LOW_MEMORY: Self = Self {
        m_kib: 64 * 1024,
        t: 3,
        p: 1,
    };
}

/// Limits on the parameters a reader accepts, so an archive can neither be made cheap to
/// guess nor be used to exhaust the reader's memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadPolicy {
    /// Least memory, KiB.
    pub min_m_kib: u32,
    /// Most memory, KiB.
    pub max_m_kib: u32,
    /// Least passes.
    pub min_t: u32,
    /// Most passes.
    pub max_t: u32,
}

impl Default for ReadPolicy {
    fn default() -> Self {
        Self {
            min_m_kib: KdfParams::LOW_MEMORY.m_kib,
            max_m_kib: 2 * 1024 * 1024,
            min_t: KdfParams::LOW_MEMORY.t,
            max_t: 64,
        }
    }
}

/// One stored mail message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailItem {
    /// Message id; the union key when archives are merged.
    pub id: String,
    /// The RFC 5322 message with Aegis headers.
    pub raw: Vec<u8>,
}

/// What an archive holds.
#[derive(Debug, Clone)]
pub struct Contents {
    /// The person's root key.
    pub root: RootKey,
    /// The archive key (X25519).
    pub archive_key: ArchiveKey,
    /// The person's own identity document.
    pub identity: IdentityDoc,
    /// Contacts' newest identity documents.
    pub contacts: Vec<IdentityDoc>,
    /// Role credentials and their chains, encoded by `am-trust`.
    pub credentials: Vec<Vec<u8>>,
    /// Board author keys, family codes and watches, encoded by the board.
    pub board: Vec<Vec<u8>>,
    /// The mailbox, if exported.
    pub mailbox: Option<Vec<MailItem>>,
    /// Records of kinds this version does not know, kept as they were.
    pub other: Vec<(u32, Vec<u8>)>,
}

/// Fill `buf` from the OS random source.
fn random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("OS random source");
}

impl Contents {
    /// A new person: fresh root and archive keys, a handle with a random suffix, and a
    /// version 1 identity document with no devices yet. Returns the recovery card too.
    ///
    /// # Errors
    /// [`Error::BadHandle`] if `name` is not a valid name part.
    pub fn create(name: &str, now: Minutes) -> Result<(Self, RecoveryCard), Error> {
        let handle = Handle::with_random_suffix(name, || {
            let mut b = [0u8; 4];
            random(&mut b);
            u32::from_be_bytes(b)
        })?;
        let mut seed = Zeroizing::new([0u8; 32]);
        random(seed.as_mut());
        let root = RootKey::from_seed(&seed);
        random(seed.as_mut());
        let archive_key = ArchiveKey::from_secret(&seed);
        let identity = IdentityDoc::sign(
            &root,
            handle,
            1,
            now,
            Vec::new(),
            archive_key.public(),
            None,
        )?;
        let card = RecoveryCard::for_root(&root);
        Ok((
            Self {
                root,
                archive_key,
                identity,
                contacts: Vec::new(),
                credentials: Vec::new(),
                board: Vec::new(),
                mailbox: None,
                other: Vec::new(),
            },
            card,
        ))
    }

    /// Rebuild a person whose archive was lost, from their recovery card: the same root
    /// key and handle, a fresh archive key, and a document of `version` that lists no
    /// devices, so it revokes every device of the lost archive. `version` must be newer
    /// than any document of this person already out there. Nothing else of the lost
    /// archive comes back.
    ///
    /// # Errors
    /// None in practice; [`IdentityDoc::sign`]'s errors.
    pub fn recover(
        card: &RecoveryCard,
        handle: Handle,
        version: u32,
        now: Minutes,
    ) -> Result<Self, Error> {
        let root = card.root();
        let mut seed = Zeroizing::new([0u8; 32]);
        random(seed.as_mut());
        let archive_key = ArchiveKey::from_secret(&seed);
        let identity = IdentityDoc::sign(
            &root,
            handle,
            version,
            now,
            Vec::new(),
            archive_key.public(),
            None,
        )?;
        Ok(Self {
            root,
            archive_key,
            identity,
            contacts: Vec::new(),
            credentials: Vec::new(),
            board: Vec::new(),
            mailbox: None,
            other: Vec::new(),
        })
    }

    /// Add messages from another archive of the same person, by message id. Nothing is
    /// overwritten. Returns how many were new.
    pub fn import_mail(&mut self, items: &[MailItem]) -> usize {
        let mbox = self.mailbox.get_or_insert_with(Vec::new);
        let mut have: BTreeSet<String> = mbox.iter().map(|m| m.id.clone()).collect();
        let mut added = 0;
        for m in items {
            if have.insert(m.id.clone()) {
                mbox.push(m.clone());
                added += 1;
            }
        }
        added
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(1024));
        {
            let mut e = minicbor::Encoder::new(&mut *out);
            let mut rec = |k: u32, b: &[u8]| {
                e.array(2)
                    .and_then(|e| e.u32(k))
                    .and_then(|e| e.bytes(b))
                    .map(|_| ())
            };
            let enc = (|| {
                rec(K_ROOT, self.root.seed().as_ref())?;
                rec(K_ARCHIVE, self.archive_key.secret().as_ref())?;
                rec(K_IDENTITY, &self.identity.encode())?;
                for c in &self.contacts {
                    rec(K_CONTACT, &c.encode())?;
                }
                for c in &self.credentials {
                    rec(K_CREDENTIAL, c)?;
                }
                for b in &self.board {
                    rec(K_BOARD, b)?;
                }
                for (k, b) in &self.other {
                    rec(*k, b)?;
                }
                Ok::<(), minicbor::encode::Error<core::convert::Infallible>>(())
            })();
            enc.expect("writing to a Vec cannot fail");
            if let Some(mbox) = &self.mailbox {
                e.array(2)
                    .and_then(|e| e.u32(K_MAILBOX))
                    .and_then(|e| e.bytes(&[]))
                    .expect("Vec");
                for m in mbox {
                    e.array(3)
                        .and_then(|e| e.u32(K_MAIL))
                        .and_then(|e| e.str(&m.id))
                        .and_then(|e| e.bytes(&m.raw))
                        .expect("Vec");
                }
            }
        }
        out
    }

    fn decode(b: &[u8]) -> Result<Self, Error> {
        let bad = |_| Error::Malformed;
        let mut d = minicbor::Decoder::new(b);
        let (mut root, mut archive_key, mut identity) = (None, None, None);
        let (mut contacts, mut credentials, mut board, mut other) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut mailbox: Option<Vec<MailItem>> = None;
        while d.position() < b.len() {
            let n = d.array().map_err(bad)?;
            let k = d.u32().map_err(bad)?;
            if k == K_MAIL {
                if n != Some(3) {
                    return Err(Error::Malformed);
                }
                let id = d.str().map_err(bad)?.to_string();
                let raw = d.bytes().map_err(bad)?.to_vec();
                mailbox
                    .as_mut()
                    .ok_or(Error::Malformed)?
                    .push(MailItem { id, raw });
                continue;
            }
            if n != Some(2) {
                return Err(Error::Malformed);
            }
            let v = d.bytes().map_err(bad)?;
            let key32 = || -> Result<Zeroizing<[u8; 32]>, Error> {
                let mut a = Zeroizing::new([0u8; 32]);
                if v.len() != 32 {
                    return Err(Error::Malformed);
                }
                a.copy_from_slice(v);
                Ok(a)
            };
            match k {
                K_ROOT => root = Some(RootKey::from_seed(&*key32()?)),
                K_ARCHIVE => archive_key = Some(ArchiveKey::from_secret(&*key32()?)),
                K_IDENTITY => identity = Some(IdentityDoc::decode(v)?),
                K_CONTACT => contacts.push(IdentityDoc::decode(v)?),
                K_CREDENTIAL => credentials.push(v.to_vec()),
                K_BOARD => board.push(v.to_vec()),
                K_MAILBOX => mailbox = Some(Vec::new()),
                _ => other.push((k, v.to_vec())),
            }
        }
        let (Some(root), Some(archive_key), Some(identity)) = (root, archive_key, identity) else {
            return Err(Error::Malformed);
        };
        if identity.root() != &root.public() || identity.archive_key() != &archive_key.public() {
            return Err(Error::WrongIdentity);
        }
        Ok(Self {
            root,
            archive_key,
            identity,
            contacts,
            credentials,
            board,
            mailbox,
            other,
        })
    }
}

struct Keys {
    mac: Zeroizing<[u8; 32]>,
    aead: Zeroizing<[u8; 32]>,
}

fn derive(
    password: &[u8],
    salt: &[u8; 16],
    params: KdfParams,
    card: Option<&[u8; 32]>,
) -> Result<Keys, Error> {
    let p = argon2::Params::new(params.m_kib, params.t, u32::from(params.p), Some(32))
        .map_err(|_| Error::WeakParameters)?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p);
    let mut ikm = Zeroizing::new([0u8; 32]);
    a.hash_password_into(password, salt, ikm.as_mut())
        .map_err(|_| Error::WeakParameters)?;
    let mut info = Zeroizing::new(Vec::with_capacity(48));
    if let Some(c) = card {
        info.extend_from_slice(c);
    }
    info.extend_from_slice(b"aegis-archive-v1");
    let mut file_key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, ikm.as_ref())
        .expand(&info, file_key.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 length");
    Ok(Keys {
        mac: Zeroizing::new(blake3::derive_key(
            "aegis archive v1 header mac",
            file_key.as_ref(),
        )),
        aead: Zeroizing::new(blake3::derive_key(
            "aegis archive v1 payload",
            file_key.as_ref(),
        )),
    })
}

fn nonce(prefix: &[u8; 16], counter: u64, last: bool) -> XNonce {
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(prefix);
    n[16..23].copy_from_slice(&counter.to_be_bytes()[1..]);
    n[23] = u8::from(last);
    XNonce::from(n)
}

/// Write an archive. With `card_factor`, opening it also needs the recovery card.
///
/// # Errors
/// [`Error::WeakParameters`] if Argon2 rejects `params`.
pub fn seal(
    contents: &Contents,
    password: &[u8],
    card_factor: bool,
    params: KdfParams,
) -> Result<Vec<u8>, Error> {
    let mut salt = [0u8; 16];
    let mut prefix = [0u8; 16];
    random(&mut salt);
    random(&mut prefix);
    let card = card_factor.then(|| card_secret(&contents.root.seed()));
    let keys = derive(password, &salt, params, card.as_deref())?;

    let mut out = Vec::with_capacity(HEADER_LEN + 1024);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&params.m_kib.to_be_bytes());
    out.extend_from_slice(&params.t.to_be_bytes());
    out.push(params.p);
    out.extend_from_slice(&salt);
    out.push(u8::from(card_factor));
    out.extend_from_slice(&prefix);
    let mac = blake3::keyed_hash(&keys.mac, &out);
    out.extend_from_slice(mac.as_bytes());
    let header = out.clone();

    let plain = contents.encode();
    let cipher = XChaCha20Poly1305::new(&(*keys.aead).into());
    let chunks: Vec<&[u8]> = if plain.is_empty() {
        vec![&[]]
    } else {
        plain.chunks(CHUNK).collect()
    };
    let n = chunks.len();
    for (i, c) in chunks.into_iter().enumerate() {
        let ct = cipher
            .encrypt(
                &nonce(&prefix, i as u64, i + 1 == n),
                Payload {
                    msg: c,
                    aad: &header,
                },
            )
            .expect("chunk sizes are far below the AEAD limit");
        out.extend_from_slice(&ct);
    }
    Ok(out)
}

/// What the header says, readable without the password (for the sign-in screen: does
/// this archive need the card?).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderInfo {
    /// Argon2id parameters.
    pub params: KdfParams,
    /// Whether the recovery card is a second factor.
    pub needs_card: bool,
}

/// Read the header.
///
/// # Errors
/// [`Error::Malformed`] or [`Error::UnsupportedVersion`].
pub fn header_info(b: &[u8]) -> Result<HeaderInfo, Error> {
    if b.len() < HEADER_LEN + TAG || &b[..8] != MAGIC {
        return Err(Error::Malformed);
    }
    if b[8] != VERSION {
        return Err(Error::UnsupportedVersion);
    }
    let u = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let needs_card = match b[34] {
        0 => false,
        1 => true,
        _ => return Err(Error::Malformed),
    };
    Ok(HeaderInfo {
        params: KdfParams {
            m_kib: u(9),
            t: u(13),
            p: b[17],
        },
        needs_card,
    })
}

/// Open an archive.
///
/// # Errors
/// [`Error::CardRequired`] if the archive needs the card and none is given,
/// [`Error::WeakParameters`] if its parameters are outside `policy`,
/// [`Error::ArchiveLocked`] for a wrong password or card or damaged data, and
/// [`Error::Malformed`], [`Error::UnsupportedVersion`] or [`Error::WrongIdentity`] for
/// an archive that decrypts but is not consistent.
pub fn open(
    b: &[u8],
    password: &[u8],
    card: Option<&RecoveryCard>,
    policy: &ReadPolicy,
) -> Result<Contents, Error> {
    let info = header_info(b)?;
    let KdfParams { m_kib, t, p } = info.params;
    if m_kib < policy.min_m_kib
        || m_kib > policy.max_m_kib
        || t < policy.min_t
        || t > policy.max_t
        || p == 0
        || p > 16
    {
        return Err(Error::WeakParameters);
    }
    let card = match (info.needs_card, card) {
        (true, None) => return Err(Error::CardRequired),
        (true, Some(c)) => Some(card_secret(c.seed())),
        (false, _) => None,
    };
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&b[18..34]);
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(&b[35..51]);
    let keys = derive(password, &salt, info.params, card.as_deref())?;
    let mac = blake3::keyed_hash(&keys.mac, &b[..PRE_MAC_LEN]);
    // blake3::Hash compares in constant time.
    if mac != blake3::Hash::from_slice(&b[PRE_MAC_LEN..HEADER_LEN]).map_err(|_| Error::Malformed)? {
        return Err(Error::ArchiveLocked);
    }
    let header = &b[..HEADER_LEN];
    let cipher = XChaCha20Poly1305::new(&(*keys.aead).into());
    let mut plain = Zeroizing::new(Vec::with_capacity(b.len()));
    let mut rest = &b[HEADER_LEN..];
    let mut i = 0u64;
    loop {
        let take = rest.len().min(CHUNK + TAG);
        let last = take == rest.len();
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce(&prefix, i, last),
                    Payload {
                        msg: &rest[..take],
                        aad: header,
                    },
                )
                .map_err(|_| Error::ArchiveLocked)?,
        );
        plain.extend_from_slice(&pt);
        rest = &rest[take..];
        i += 1;
        if last {
            break;
        }
    }
    Contents::decode(&plain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doc::DeviceFlags;
    use crate::keys::DeviceKey;

    // Small parameters so tests run in debug builds; the default policy refuses them.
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

    fn sample() -> (Contents, RecoveryCard) {
        let (mut c, card) = Contents::create("Jane.Smith", 1_000).unwrap();
        let dev = DeviceKey::from_seed(&[2; 32]);
        let cert = c
            .root
            .certify_device(&dev, 1_000, 2_000, DeviceFlags::PHONE);
        c.identity = IdentityDoc::sign(
            &c.root,
            c.identity.handle().clone(),
            2,
            1_000,
            vec![cert],
            c.archive_key.public(),
            None,
        )
        .unwrap();
        let friend = RootKey::from_seed(&[9; 32]);
        c.contacts.push(
            IdentityDoc::sign(
                &friend,
                Handle::parse("bob-000002").unwrap(),
                1,
                0,
                vec![],
                [1; 32],
                None,
            )
            .unwrap(),
        );
        c.credentials.push(vec![1, 2, 3]);
        c.board.push(vec![4, 5]);
        c.other.push((99, vec![6]));
        (c, card)
    }

    #[test]
    fn round_trip_without_mailbox() {
        let (c, _) = sample();
        assert!(c.identity.handle().as_str().starts_with("jane.smith-"));
        let a = seal(&c, b"correct horse", false, FAST).unwrap();
        assert_eq!(&a[..8], MAGIC);
        assert!(!header_info(&a).unwrap().needs_card);
        let back = open(&a, b"correct horse", None, &LAX).unwrap();
        assert_eq!(back.identity, c.identity);
        assert_eq!(back.root.public(), c.root.public());
        assert_eq!(back.archive_key.public(), c.archive_key.public());
        assert_eq!(back.contacts, c.contacts);
        assert_eq!(back.credentials, c.credentials);
        assert_eq!(back.board, c.board);
        assert_eq!(back.other, c.other);
        assert!(back.mailbox.is_none());
        assert_eq!(
            open(&a, b"wrong", None, &LAX).unwrap_err(),
            Error::ArchiveLocked
        );
        assert_eq!(
            open(&a, b"correct horse", None, &ReadPolicy::default()).unwrap_err(),
            Error::WeakParameters
        );
    }

    #[test]
    fn large_mailbox_spans_chunks_and_resists_tampering() {
        let (mut c, _) = sample();
        let big: Vec<MailItem> = (0..40)
            .map(|i| MailItem {
                id: format!("<{i}@aegis.mesh>"),
                raw: vec![i as u8; 5_000],
            })
            .collect();
        assert_eq!(c.import_mail(&big), 40);
        assert_eq!(c.import_mail(&big[..10]), 0);
        let a = seal(&c, b"pw", false, FAST).unwrap();
        assert!(a.len() > 3 * CHUNK);
        let back = open(&a, b"pw", None, &LAX).unwrap();
        assert_eq!(back.mailbox.as_ref().unwrap().len(), 40);
        assert_eq!(back.mailbox, c.mailbox);

        // Truncated at a chunk boundary, truncated mid-chunk, a flipped byte, chunks
        // swapped, a header field changed: all refused.
        let cut = HEADER_LEN + CHUNK + TAG;
        assert!(open(&a[..cut], b"pw", None, &LAX).is_err());
        assert!(open(&a[..a.len() - 1], b"pw", None, &LAX).is_err());
        let mut flip = a.clone();
        flip[HEADER_LEN + 100] ^= 1;
        assert!(open(&flip, b"pw", None, &LAX).is_err());
        let mut swap = a.clone();
        let (x, y) = (HEADER_LEN, HEADER_LEN + CHUNK + TAG);
        let first = swap[x..y].to_vec();
        let second = swap[y..y + CHUNK + TAG].to_vec();
        swap[x..y].copy_from_slice(&second);
        swap[y..y + CHUNK + TAG].copy_from_slice(&first);
        assert!(open(&swap, b"pw", None, &LAX).is_err());
        let mut hdr = a.clone();
        hdr[40] ^= 1;
        assert_eq!(
            open(&hdr, b"pw", None, &LAX).unwrap_err(),
            Error::ArchiveLocked
        );
    }

    #[test]
    fn card_factor() {
        let (c, card) = sample();
        let a = seal(&c, b"pw", true, FAST).unwrap();
        assert!(header_info(&a).unwrap().needs_card);
        assert_eq!(
            open(&a, b"pw", None, &LAX).unwrap_err(),
            Error::CardRequired
        );
        let wrong = RecoveryCard::for_root(&RootKey::from_seed(&[3; 32]));
        assert_eq!(
            open(&a, b"pw", Some(&wrong), &LAX).unwrap_err(),
            Error::ArchiveLocked
        );
        let card = RecoveryCard::parse(&card.code()).unwrap();
        let back = open(&a, b"pw", Some(&card), &LAX).unwrap();
        assert_eq!(back.identity, c.identity);
    }

    #[test]
    fn exact_chunk_multiple() {
        // Find a mailbox size that makes the plaintext an exact multiple of CHUNK.
        let (mut c, _) = sample();
        c.mailbox = Some(vec![]);
        let base = c.encode().len();
        let item_overhead = {
            c.mailbox = Some(vec![MailItem {
                id: "a".into(),
                raw: vec![0; 1000],
            }]);
            c.encode().len() - base - 1000
        };
        let raw_len = 2 * CHUNK - base - item_overhead;
        c.mailbox = Some(vec![MailItem {
            id: "a".into(),
            raw: vec![7; raw_len],
        }]);
        let plain_len = c.encode().len();
        // CBOR length prefixes grow with size; accept being off by a few and adjust.
        let fix = plain_len as isize - (2 * CHUNK) as isize;
        let raw_len = (raw_len as isize - fix) as usize;
        c.mailbox = Some(vec![MailItem {
            id: "a".into(),
            raw: vec![7; raw_len],
        }]);
        assert_eq!(c.encode().len(), 2 * CHUNK);
        let a = seal(&c, b"pw", false, FAST).unwrap();
        assert_eq!(a.len(), HEADER_LEN + 2 * (CHUNK + TAG));
        assert_eq!(open(&a, b"pw", None, &LAX).unwrap().mailbox, c.mailbox);
        assert!(open(&a[..HEADER_LEN + CHUNK + TAG], b"pw", None, &LAX).is_err());
    }

    #[test]
    fn recovery_keeps_the_identity_and_revokes_the_old_devices() {
        let (mut c, card) = Contents::create("ana", 10).unwrap();
        let dev = DeviceKey::from_seed(&[7; 32]);
        let cert = c.root.certify_device(&dev, 10, 10_000, DeviceFlags::PHONE);
        c.identity = IdentityDoc::sign(
            &c.root,
            c.identity.handle().clone(),
            2,
            10,
            vec![cert.clone()],
            c.archive_key.public(),
            None,
        )
        .unwrap();
        c.identity.check_device(&cert, 20).unwrap();
        let r = Contents::recover(&card, c.identity.handle().clone(), 3, 30).unwrap();
        assert_eq!(r.identity.identity_id(), c.identity.identity_id());
        assert_eq!(r.identity.handle(), c.identity.handle());
        assert_ne!(r.archive_key.public(), c.archive_key.public());
        assert!(r.identity.check_device(&cert, 40).is_err());
        let sealed = seal(&r, b"new password", false, FAST).unwrap();
        let back = open(&sealed, b"new password", None, &LAX).unwrap();
        assert_eq!(back.identity, r.identity);
    }
}
