//! The person directory over the mesh: what a node without the internet backbone sends
//! to the gateways, and what they answer.
//!
//! A person who signs in at (or is created at) a node that is not a gateway is still
//! one person everywhere. The node sends a **registration** to the `gateway` role: the
//! person's choice (listed or not, full name), signed by the person, by their root key
//! or by a device key the root certified. Any gateway it reaches checks the signature
//! and keeps the person as one of its own entries, which it then shares with the other
//! gateways. Registrations are ordinary messages: the mesh carries them when a gateway
//! is reachable, so a node that is cut off sends them when it reconnects.
//!
//! **Where the person is.** The registration also names the node where the person signed
//! in, under the same signature, so nobody else can draw their mail to another node. A
//! node that knows the person from an earlier sign-in reads the registrations it relays
//! to the gateways, and sends the person's waiting mail on (see [`crate::Node`]). A
//! gateway tells the nodes around it, as nothing of its own passes them on the way.
//!
//! **Two parts.** The person's identity document travels as a message of its own
//! ([`DirMessage::Document`]), and the registration names it by version. A document
//! that lists many devices (up to [`am_identity::MAX_DEVICES`]) does not fit the
//! class's 1024-byte limit on its own, so [`document_messages`] splits it into
//! [`DirMessage::DocumentPart`]s, which a gateway's [`Joiner`] puts back together. The root's signature
//! makes the document check itself, so the parts need no tie but the identity. A
//! gateway that holds the document (or a newer version) acts on the registration at
//! once; otherwise it keeps the registration in a [`Joiner`] until the document comes.
//! A node sends the document at sign-in and at the desk, and only the registration when
//! the person changes their listing later.
//!
//! A node that is not a gateway also sends a lookup as a **query** to the `gateway` role;
//! a gateway **answers** the node directly with what its directory holds. Answers are
//! signed by the answering node like every message, but a node without the backbone
//! cannot tell a gateway's key from another node's, so it shows them with the identity
//! fingerprint for people to check.
//!
//! These travel as messages of class `reunification` with content type
//! [`CONTENT_TYPE`] and a base64 body. Nodes act on them and do not store them as mail.

use am_identity::{DeviceCert, IdentityDoc, PersonKey, PublicKey, Signature};
use base64::Engine as _;

/// The content type of directory messages.
pub const CONTENT_TYPE: &str = "application/vnd.aegis.directory";
/// The role every gateway holds; directory messages go to it.
pub const GATEWAY_ROLE: &str = "gateway";
/// Most entries in one answer.
pub const MAX_ANSWER: usize = 5;

const LABEL: &[u8] = b"aegis/directory-registration/v2";
const REGISTER: u8 = 1;
const QUERY: u8 = 2;
const ANSWER: u8 = 3;
const DOCUMENT: u8 = 4;
const DOCUMENT_PART: u8 = 5;

/// Largest message body the `reunification` class carries.
pub const MAX_BODY: usize = 1024;
/// Bytes of a document in one [`DirMessage::DocumentPart`]: its body stays under
/// [`MAX_BODY`] after base64.
const PART_BYTES: usize = 700;
/// Most parts a document is split into (6 devices need 2).
pub const MAX_PARTS: u8 = 4;

/// A person's choice about their directory listing, signed by the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    /// The person's identity id.
    pub identity: [u8; 16],
    /// The version of the identity document the signer acted under; a gateway checks
    /// the signature against that version or a newer one.
    pub doc_version: u32,
    /// The key that signed: the root, or a device key.
    pub signer: PublicKey,
    /// The device key's certificate when it is not listed in the document.
    pub cert: Option<DeviceCert>,
    /// When the choice was made, unix seconds; the newest choice wins.
    pub seq: u64,
    /// Found by lookups.
    pub listed: bool,
    /// Full name, possibly empty.
    pub full_name: String,
    /// The node where the person signed in, which their mail goes to.
    pub node: [u8; 16],
    /// Signature over [`Registration::signed_bytes`].
    pub sig: Signature,
}

impl Registration {
    /// Sign a registration with `key` (the root, or a device key whose certificate is
    /// `cert`).
    #[must_use]
    pub fn sign(
        key: &impl PersonKey,
        cert: Option<DeviceCert>,
        doc: &IdentityDoc,
        seq: u64,
        listed: bool,
        full_name: &str,
        node: [u8; 16],
    ) -> Self {
        let full_name = truncate(full_name, 255).to_string();
        let identity = doc.identity_id().0;
        let msg = signed_bytes(&identity, doc.version(), seq, listed, &full_name, &node);
        Self {
            signer: key.public(),
            sig: key.sign(&msg),
            cert,
            identity,
            doc_version: doc.version(),
            seq,
            listed,
            full_name,
            node,
        }
    }

    /// Check the person's signature against their identity document `doc` (the
    /// version named or a newer one). `now_s` bounds how far ahead `seq` may be.
    ///
    /// # Errors
    /// Why it does not hold.
    pub fn verify(&self, doc: &IdentityDoc, now_s: u64) -> Result<(), String> {
        if doc.identity_id().0 != self.identity {
            return Err("identity document of someone else".into());
        }
        if doc.version() < self.doc_version {
            return Err("older identity document than the one signed under".into());
        }
        if self.seq > now_s.saturating_add(600) {
            return Err("registration dated in the future".into());
        }
        let at = u32::try_from(self.seq / 60).unwrap_or(u32::MAX);
        let msg = signed_bytes(
            &self.identity,
            self.doc_version,
            self.seq,
            self.listed,
            &self.full_name,
            &self.node,
        );
        doc.check_statement(&self.signer, self.cert.as_ref(), at, &msg, &self.sig)
            .map_err(|e| e.to_string())
    }
}

fn signed_bytes(
    identity: &[u8; 16],
    doc_version: u32,
    seq: u64,
    listed: bool,
    full_name: &str,
    node: &[u8; 16],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(LABEL.len() + 30 + full_name.len());
    m.extend_from_slice(LABEL);
    m.extend_from_slice(identity);
    m.extend_from_slice(&doc_version.to_be_bytes());
    m.extend_from_slice(&seq.to_be_bytes());
    m.push(u8::from(listed));
    push_str(&mut m, full_name);
    m.extend_from_slice(node);
    m
}

/// One person in an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Identity id.
    pub identity: [u8; 16],
    /// `name-NNNNNN@user.aegis.mesh`.
    pub address: String,
    /// Full name, possibly empty.
    pub full_name: String,
    /// When the listing last changed, unix seconds.
    pub seq: u64,
}

/// A directory message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirMessage {
    /// A person's listing, for the gateways.
    Register(Box<Registration>),
    /// A person's identity document, for the gateways.
    Document(Box<IdentityDoc>),
    /// One piece of an identity document too large for one message. The pieces only
    /// make a document once all have arrived and its root's signature checks.
    DocumentPart {
        /// The person's identity id.
        identity: [u8; 16],
        /// The document's version.
        version: u32,
        /// This piece, from 0.
        index: u8,
        /// How many pieces.
        count: u8,
        /// The piece.
        bytes: Vec<u8>,
    },
    /// A lookup, for the gateways.
    Query {
        /// Matches the answer to the question.
        qid: [u8; 8],
        /// What was looked up.
        q: String,
    },
    /// A gateway's answer, for the node that asked.
    Answer {
        /// The query's id.
        qid: [u8; 8],
        /// What the gateway found.
        found: Vec<Found>,
    },
}

impl DirMessage {
    /// The message body: base64 of the encoding.
    #[must_use]
    pub fn to_body(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.encode())
    }

    /// Read a message body.
    #[must_use]
    pub fn from_body(body: &str) -> Option<Self> {
        let b = base64::engine::general_purpose::STANDARD
            .decode(body.trim())
            .ok()?;
        Self::decode(&b)
    }

    fn encode(&self) -> Vec<u8> {
        let mut w = Vec::new();
        match self {
            Self::Register(r) => {
                w.push(REGISTER);
                w.extend_from_slice(&r.identity);
                w.extend_from_slice(&r.doc_version.to_be_bytes());
                w.extend_from_slice(&r.signer);
                push_bytes(
                    &mut w,
                    &r.cert.as_ref().map(DeviceCert::encode).unwrap_or_default(),
                );
                w.extend_from_slice(&r.seq.to_be_bytes());
                w.push(u8::from(r.listed));
                push_str(&mut w, &r.full_name);
                w.extend_from_slice(&r.node);
                w.extend_from_slice(&r.sig);
            }
            Self::Document(d) => {
                w.push(DOCUMENT);
                w.extend_from_slice(&d.encode());
            }
            Self::DocumentPart {
                identity,
                version,
                index,
                count,
                bytes,
            } => {
                w.push(DOCUMENT_PART);
                w.extend_from_slice(identity);
                w.extend_from_slice(&version.to_be_bytes());
                w.push(*index);
                w.push(*count);
                push_bytes(&mut w, bytes);
            }
            Self::Query { qid, q } => {
                w.push(QUERY);
                w.extend_from_slice(qid);
                push_str(&mut w, q);
            }
            Self::Answer { qid, found } => {
                w.push(ANSWER);
                w.extend_from_slice(qid);
                w.push(u8::try_from(found.len().min(MAX_ANSWER)).unwrap_or(0));
                for f in found.iter().take(MAX_ANSWER) {
                    w.extend_from_slice(&f.identity);
                    push_str(&mut w, &f.address);
                    push_str(&mut w, &f.full_name);
                    w.extend_from_slice(&f.seq.to_be_bytes());
                }
            }
        }
        w
    }

    fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Reader(b);
        let m = match r.u8()? {
            REGISTER => {
                let identity = r.arr()?;
                let doc_version = u32::from_be_bytes(r.arr()?);
                let signer = r.arr::<32>()?;
                let cert = match r.bytes()? {
                    [] => None,
                    c => Some(DeviceCert::decode(c).ok()?),
                };
                let seq = u64::from_be_bytes(r.arr()?);
                let listed = r.u8()? != 0;
                let full_name = r.str()?;
                let node = r.arr()?;
                let sig = r.arr::<64>()?;
                Self::Register(Box::new(Registration {
                    identity,
                    doc_version,
                    signer,
                    cert,
                    seq,
                    listed,
                    full_name,
                    node,
                    sig,
                }))
            }
            DOCUMENT => {
                let doc = IdentityDoc::decode(r.0).ok()?;
                r.0 = &[];
                Self::Document(Box::new(doc))
            }
            DOCUMENT_PART => {
                let identity = r.arr()?;
                let version = u32::from_be_bytes(r.arr()?);
                let index = r.u8()?;
                let count = r.u8()?;
                if count == 0 || count > MAX_PARTS || index >= count {
                    return None;
                }
                let bytes = r.bytes()?.to_vec();
                if bytes.is_empty() || bytes.len() > PART_BYTES {
                    return None;
                }
                Self::DocumentPart {
                    identity,
                    version,
                    index,
                    count,
                    bytes,
                }
            }
            QUERY => Self::Query {
                qid: r.arr()?,
                q: r.str()?,
            },
            ANSWER => {
                let qid = r.arr()?;
                let n = usize::from(r.u8()?).min(MAX_ANSWER);
                let mut found = Vec::with_capacity(n);
                for _ in 0..n {
                    found.push(Found {
                        identity: r.arr()?,
                        address: r.str()?,
                        full_name: r.str()?,
                        seq: u64::from_be_bytes(r.arr()?),
                    });
                }
                Self::Answer { qid, found }
            }
            _ => return None,
        };
        r.0.is_empty().then_some(m)
    }
}

/// The messages that carry `doc` to the gateways: one [`DirMessage::Document`] when it
/// fits [`MAX_BODY`], otherwise [`DirMessage::DocumentPart`]s.
#[must_use]
pub fn document_messages(doc: &IdentityDoc) -> Vec<DirMessage> {
    let whole = DirMessage::Document(Box::new(doc.clone()));
    if whole.to_body().len() <= MAX_BODY {
        return vec![whole];
    }
    let b = doc.encode();
    let count = u8::try_from(b.len().div_ceil(PART_BYTES)).unwrap_or(u8::MAX);
    b.chunks(PART_BYTES)
        .enumerate()
        .map(|(i, c)| DirMessage::DocumentPart {
            identity: doc.identity_id().0,
            version: doc.version(),
            index: u8::try_from(i).unwrap_or(u8::MAX),
            count,
            bytes: c.to_vec(),
        })
        .collect()
}

/// Pieces of one document version, as they arrive.
#[derive(Debug)]
struct Pieces {
    version: u32,
    parts: Vec<Option<Vec<u8>>>,
}

/// On a gateway: identity documents and registrations that came apart, held until the
/// other part arrives, and documents that came in pieces. Bounded; the oldest are
/// dropped first.
#[derive(Debug, Default)]
pub struct Joiner {
    docs: std::collections::HashMap<[u8; 16], (IdentityDoc, u64)>,
    waiting: std::collections::HashMap<[u8; 16], (Registration, u64)>,
    pieces: std::collections::HashMap<[u8; 16], (Pieces, u64)>,
}

/// Most documents, and most registrations, a [`Joiner`] holds.
pub const JOINER_CAP: usize = 2048;
/// How long a [`Joiner`] holds a part, in seconds (the lifetime of a registration).
pub const JOINER_HOLD_S: u64 = 14 * 24 * 3600;

impl Joiner {
    /// Take in a document (already checked by decoding). Returns a registration that
    /// was waiting for it, with the document to check it against.
    pub fn document(
        &mut self,
        doc: IdentityDoc,
        now_s: u64,
    ) -> Option<(Registration, IdentityDoc)> {
        self.expire(now_s);
        let id = doc.identity_id().0;
        if self
            .docs
            .get(&id)
            .is_some_and(|(d, _)| d.version() > doc.version())
        {
            return None;
        }
        let ready = self
            .waiting
            .get(&id)
            .is_some_and(|(r, _)| r.doc_version <= doc.version());
        let reg = if ready {
            self.waiting.remove(&id).map(|(r, _)| r)
        } else {
            None
        };
        insert_capped(&mut self.docs, id, (doc.clone(), now_s));
        reg.map(|r| (r, doc))
    }

    /// Take in a registration. `known` is the document the gateway already holds for
    /// the person, if any. Returns the registration with the document to check it
    /// against, or holds it until the document comes.
    pub fn registration(
        &mut self,
        reg: Registration,
        known: Option<IdentityDoc>,
        now_s: u64,
    ) -> Option<(Registration, IdentityDoc)> {
        self.expire(now_s);
        let doc = [known, self.docs.get(&reg.identity).map(|(d, _)| d.clone())]
            .into_iter()
            .flatten()
            .max_by_key(IdentityDoc::version);
        match doc {
            Some(d) if d.version() >= reg.doc_version => Some((reg, d)),
            _ => {
                if self
                    .waiting
                    .get(&reg.identity)
                    .is_none_or(|(w, _)| w.seq < reg.seq)
                {
                    insert_capped(&mut self.waiting, reg.identity, (reg, now_s));
                }
                None
            }
        }
    }

    /// Take in one piece of a document (from [`DirMessage::DocumentPart`]). Returns the
    /// document once every piece of one version has come and it checks: decodes,
    /// verifies, and belongs to `identity`. Pass it on to [`Joiner::document`]. A
    /// newer version's pieces replace an older one's; pieces that disagree on the
    /// count, or that do not make a valid document, are dropped.
    pub fn part(
        &mut self,
        identity: [u8; 16],
        version: u32,
        index: u8,
        count: u8,
        bytes: Vec<u8>,
        now_s: u64,
    ) -> Option<IdentityDoc> {
        self.expire(now_s);
        if count == 0 || count > MAX_PARTS || index >= count {
            return None;
        }
        if self
            .docs
            .get(&identity)
            .is_some_and(|(d, _)| d.version() >= version)
        {
            return None;
        }
        let fresh = match self.pieces.get(&identity) {
            Some((p, _)) if p.version > version => return None,
            Some((p, _)) => p.version < version || p.parts.len() != usize::from(count),
            None => true,
        };
        if fresh {
            let p = Pieces {
                version,
                parts: vec![None; usize::from(count)],
            };
            insert_capped(&mut self.pieces, identity, (p, now_s));
        }
        let (p, _) = self.pieces.get_mut(&identity)?;
        p.parts[usize::from(index)] = Some(bytes);
        if p.parts.iter().any(Option::is_none) {
            return None;
        }
        let (p, _) = self.pieces.remove(&identity)?;
        let b: Vec<u8> = p.parts.into_iter().flatten().flatten().collect();
        IdentityDoc::decode(&b)
            .ok()
            .filter(|d| d.identity_id().0 == identity && d.version() == version)
    }

    /// The document held for an identity, if any.
    #[must_use]
    pub fn doc(&self, identity: &[u8; 16]) -> Option<IdentityDoc> {
        self.docs.get(identity).map(|(d, _)| d.clone())
    }

    /// Registrations waiting for their document.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }

    fn expire(&mut self, now_s: u64) {
        let keep = |t: &u64| now_s.saturating_sub(*t) < JOINER_HOLD_S;
        self.docs.retain(|_, (_, t)| keep(t));
        self.waiting.retain(|_, (_, t)| keep(t));
        self.pieces.retain(|_, (_, t)| keep(t));
    }
}

fn insert_capped<V>(
    m: &mut std::collections::HashMap<[u8; 16], (V, u64)>,
    k: [u8; 16],
    v: (V, u64),
) {
    if m.len() >= JOINER_CAP && !m.contains_key(&k) {
        if let Some(oldest) = m.iter().min_by_key(|(_, (_, t))| *t).map(|(k, _)| *k) {
            m.remove(&oldest);
        }
    }
    m.insert(k, v);
}

fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn push_str(w: &mut Vec<u8>, s: &str) {
    let s = truncate(s, 255);
    w.push(u8::try_from(s.len()).unwrap_or(0));
    w.extend_from_slice(s.as_bytes());
}

fn push_bytes(w: &mut Vec<u8>, b: &[u8]) {
    w.extend_from_slice(&u16::try_from(b.len()).unwrap_or(0).to_be_bytes());
    w.extend_from_slice(b);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = u16::from_be_bytes(self.arr()?);
        self.take(usize::from(n))
    }
    fn str(&mut self) -> Option<String> {
        let n = self.u8()?;
        String::from_utf8(self.take(usize::from(n))?.to_vec()).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use am_identity::archive::Contents;
    use am_identity::{DeviceFlags, DeviceKey, DeviceSigner, Handle, RootKey};

    const NOW_MIN: u32 = 29_000_000;

    fn session(root: &RootKey) -> (DeviceSigner, DeviceCert) {
        let key = DeviceKey::from_seed(&[7; 32]);
        let cert = root.certify_device(
            &key,
            NOW_MIN + 1,
            NOW_MIN + 600,
            DeviceFlags::SHARED_TERMINAL,
        );
        (DeviceSigner::new(key, cert.clone()).unwrap(), cert)
    }

    #[test]
    fn registrations_round_trip_and_verify() {
        let (c, _) = Contents::create("jane", NOW_MIN).unwrap();
        let doc = &c.identity;
        let seq = u64::from(NOW_MIN + 2) * 60;
        // Signed by the root (created at a desk).
        let r = Registration::sign(&c.root, None, doc, seq, true, "Jane Doe", [5; 16]);
        let m = DirMessage::Register(Box::new(r));
        let back = DirMessage::from_body(&m.to_body()).unwrap();
        assert_eq!(back, m);
        let DirMessage::Register(r) = back else {
            panic!()
        };
        r.verify(doc, seq).unwrap();
        let d = DirMessage::Document(Box::new(doc.clone()));
        assert_eq!(DirMessage::from_body(&d.to_body()).unwrap(), d);

        // Signed by a terminal session key, its certificate carried along.
        let (signer, cert) = session(&c.root);
        let r = Registration::sign(&signer, Some(cert), doc, seq, false, "", [5; 16]);
        r.verify(doc, seq).unwrap();

        // Tampered, or without the certificate, or after it expired: refused.
        let mut t = r.clone();
        t.listed = true;
        assert!(t.verify(doc, seq).is_err());
        // Named for another node, by someone who wants the person's mail there.
        let mut t = r.clone();
        t.node = [6; 16];
        assert!(t.verify(doc, seq).is_err());
        let mut t = r.clone();
        t.cert = None;
        assert!(t.verify(doc, seq).is_err());
        let mut t = r.clone();
        t.seq = seq + 3600 * 24;
        assert!(t.verify(doc, seq + 3600 * 24).is_err());
        // Against an older document than the one signed under.
        let mut t = r;
        t.doc_version += 1;
        assert!(t.verify(doc, seq).is_err());
        // Someone else's key, or someone else's document.
        let (other, _) = Contents::create("mallory", NOW_MIN).unwrap();
        let r = Registration::sign(&other.root, None, doc, seq, true, "Jane", [5; 16]);
        assert!(r.verify(doc, seq).is_err());
        let r = Registration::sign(&c.root, None, doc, seq, true, "Jane", [5; 16]);
        assert!(r.verify(&other.identity, seq).is_err());
    }

    #[test]
    fn each_part_fits_the_class_limit_at_the_largest() {
        // Six devices (the most a document lists), a session certificate and a full
        // name of 100 four-byte characters: each message still fits 1024 bytes.
        let root = RootKey::from_seed(&[1; 32]);
        let devices = (0..am_identity::MAX_DEVICES)
            .map(|i| {
                let k = DeviceKey::from_seed(&[u8::try_from(i).unwrap() + 10; 32]);
                root.certify_device(&k, NOW_MIN, NOW_MIN + 9999, DeviceFlags::default())
            })
            .collect();
        let handle = Handle::parse("a.very.long.name.indeed.yes-123456").unwrap();
        let doc = IdentityDoc::sign(&root, handle, 7, NOW_MIN, devices, [3; 32], None).unwrap();
        let (signer, cert) = session(&root);
        let name = "\u{1F600}".repeat(100);
        let seq = u64::from(NOW_MIN + 2) * 60;
        let r = Registration::sign(&signer, Some(cert), &doc, seq, true, &name, [5; 16]);
        r.verify(&doc, seq).unwrap();
        let reg = DirMessage::Register(Box::new(r)).to_body();
        assert!(reg.len() <= MAX_BODY, "registration {} bytes", reg.len());
        let msgs = document_messages(&doc);
        assert_eq!(msgs.len(), 2);
        for m in &msgs {
            let d = m.to_body();
            assert!(d.len() <= MAX_BODY, "document part {} bytes", d.len());
        }
    }

    #[test]
    fn the_joiner_waits_for_the_document() {
        let (c, _) = Contents::create("jane", NOW_MIN).unwrap();
        let seq = u64::from(NOW_MIN + 2) * 60;
        let r = Registration::sign(&c.root, None, &c.identity, seq, true, "Jane", [5; 16]);
        let mut j = Joiner::default();
        // Registration first: held.
        assert!(j.registration(r.clone(), None, seq).is_none());
        assert_eq!(j.waiting(), 1);
        // An older registration does not replace it.
        let old = Registration::sign(&c.root, None, &c.identity, seq - 5, false, "", [5; 16]);
        assert!(j.registration(old, None, seq).is_none());
        // The document comes: the newest registration is let out.
        let (got, doc) = j.document(c.identity.clone(), seq).unwrap();
        assert_eq!(got, r);
        got.verify(&doc, seq).unwrap();
        assert_eq!(j.waiting(), 0);
        // Later registrations go straight through, the document being held.
        assert!(j.registration(r.clone(), None, seq).is_some());
        // Or known to the gateway already.
        let mut j = Joiner::default();
        assert!(j
            .registration(r.clone(), Some(c.identity.clone()), seq)
            .is_some());
        // Parts lapse.
        let mut j = Joiner::default();
        assert!(j.registration(r, None, seq).is_none());
        assert!(j.document(c.identity, seq + JOINER_HOLD_S).is_none());
    }

    #[test]
    fn queries_and_answers_round_trip() {
        let q = DirMessage::Query {
            qid: [1; 8],
            q: "jane".into(),
        };
        assert_eq!(DirMessage::from_body(&q.to_body()).unwrap(), q);
        let a = DirMessage::Answer {
            qid: [1; 8],
            found: vec![Found {
                identity: [2; 16],
                address: "jane-000001@user.aegis.mesh".into(),
                full_name: "Jane Doe".into(),
                seq: 5,
            }],
        };
        assert_eq!(DirMessage::from_body(&a.to_body()).unwrap(), a);
        assert!(DirMessage::from_body("not base64!").is_none());
        assert!(DirMessage::from_body("AA==").is_none());
    }

    fn big_doc(root: &RootKey, version: u32) -> IdentityDoc {
        let devices = (0..am_identity::MAX_DEVICES)
            .map(|i| {
                let k = DeviceKey::from_seed(&[u8::try_from(i).unwrap() + 10; 32]);
                root.certify_device(&k, NOW_MIN, NOW_MIN + 9999, DeviceFlags::default())
            })
            .collect();
        let handle = Handle::parse("jane-123456").unwrap();
        IdentityDoc::sign(root, handle, version, NOW_MIN, devices, [3; 32], None).unwrap()
    }

    fn parts(doc: &IdentityDoc) -> Vec<(u8, u8, Vec<u8>)> {
        document_messages(doc)
            .into_iter()
            .map(|m| {
                let back = DirMessage::from_body(&m.to_body()).unwrap();
                assert_eq!(back, m);
                match back {
                    DirMessage::DocumentPart {
                        identity,
                        version,
                        index,
                        count,
                        bytes,
                    } => {
                        assert_eq!(identity, doc.identity_id().0);
                        assert_eq!(version, doc.version());
                        (index, count, bytes)
                    }
                    _ => panic!("expected a part"),
                }
            })
            .collect()
    }

    #[test]
    fn small_documents_travel_whole() {
        let (c, _) = Contents::create("jane", NOW_MIN).unwrap();
        assert_eq!(
            document_messages(&c.identity),
            vec![DirMessage::Document(Box::new(c.identity.clone()))]
        );
    }

    #[test]
    fn document_parts_join_in_any_order() {
        let root = RootKey::from_seed(&[1; 32]);
        let doc = big_doc(&root, 3);
        let id = doc.identity_id().0;
        let p = parts(&doc);
        assert_eq!(p.len(), 2);
        let s = u64::from(NOW_MIN) * 60;

        let mut j = Joiner::default();
        assert!(j.part(id, 3, p[1].0, p[1].1, p[1].2.clone(), s).is_none());
        // The same piece twice changes nothing.
        assert!(j.part(id, 3, p[1].0, p[1].1, p[1].2.clone(), s).is_none());
        assert_eq!(
            j.part(id, 3, p[0].0, p[0].1, p[0].2.clone(), s),
            Some(doc.clone())
        );
        // Once the gateway holds it, pieces of the same version are ignored.
        assert!(j.document(doc.clone(), s).is_none());
        let r = Registration::sign(&root, None, &doc, s, true, "Jane", [5; 16]);
        assert!(j.registration(r, None, s).is_some());
        assert!(j.part(id, 3, p[0].0, p[0].1, p[0].2.clone(), s).is_none());
        assert!(j.part(id, 3, p[1].0, p[1].1, p[1].2.clone(), s).is_none());

        // A newer version's pieces replace an older one's half-set.
        let mut j = Joiner::default();
        let newer = big_doc(&root, 4);
        let q = parts(&newer);
        assert!(j.part(id, 3, p[0].0, p[0].1, p[0].2.clone(), s).is_none());
        assert!(j.part(id, 4, q[0].0, q[0].1, q[0].2.clone(), s).is_none());
        assert!(j.part(id, 3, p[1].0, p[1].1, p[1].2.clone(), s).is_none());
        assert_eq!(
            j.part(id, 4, q[1].0, q[1].1, q[1].2.clone(), s),
            Some(newer)
        );
    }

    #[test]
    fn bad_pieces_make_no_document() {
        let root = RootKey::from_seed(&[1; 32]);
        let doc = big_doc(&root, 3);
        let id = doc.identity_id().0;
        let p = parts(&doc);
        let s = u64::from(NOW_MIN) * 60;
        // A flipped byte fails the signature.
        let mut j = Joiner::default();
        let mut bad = p[0].2.clone();
        bad[40] ^= 1;
        assert!(j.part(id, 3, 0, 2, bad, s).is_none());
        assert!(j.part(id, 3, 1, 2, p[1].2.clone(), s).is_none());
        // Pieces filed under someone else's identity make nothing.
        let mut j = Joiner::default();
        assert!(j.part([9; 16], 3, 0, 2, p[0].2.clone(), s).is_none());
        assert!(j.part([9; 16], 3, 1, 2, p[1].2.clone(), s).is_none());
        // Out-of-range indexes and counts are refused, on the wire and in the joiner.
        assert!(j.part(id, 3, 2, 2, p[0].2.clone(), s).is_none());
        assert!(j.part(id, 3, 0, MAX_PARTS + 1, p[0].2.clone(), s).is_none());
        let m = DirMessage::DocumentPart {
            identity: id,
            version: 3,
            index: 2,
            count: 2,
            bytes: vec![1],
        };
        assert!(DirMessage::from_body(&m.to_body()).is_none());
    }
}
