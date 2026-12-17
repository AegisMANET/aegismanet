//! The person directory over the mesh: what a node without the internet backbone sends
//! to the gateways, and what they answer.
//!
//! A person who signs in at (or is created at) a node that is not a gateway is still
//! one person everywhere. The node sends a **registration** to the `gateway` role: the
//! person's identity document and their choice (listed or not, full name), signed by the
//! person, by their root key or by a device key the root certified. Any gateway it
//! reaches checks the signature and keeps the person as one of its own entries, which it
//! then shares with the other gateways. Registrations are ordinary messages: the mesh
//! carries them when a gateway is reachable, so a node that is cut off sends them when
//! it reconnects.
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

const LABEL: &[u8] = b"aegis/directory-registration/v1";
const REGISTER: u8 = 1;
const QUERY: u8 = 2;
const ANSWER: u8 = 3;

/// A person's choice about their directory listing, signed by the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    /// The person's identity document.
    pub doc: IdentityDoc,
    /// The key that signed: the root, or a device key.
    pub signer: PublicKey,
    /// The device key's certificate when it is not listed in `doc`.
    pub cert: Option<DeviceCert>,
    /// When the choice was made, unix seconds; the newest choice wins.
    pub seq: u64,
    /// Found by lookups.
    pub listed: bool,
    /// Full name, possibly empty.
    pub full_name: String,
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
        doc: IdentityDoc,
        seq: u64,
        listed: bool,
        full_name: &str,
    ) -> Self {
        let full_name = truncate(full_name, 255).to_string();
        let msg = signed_bytes(&doc.identity_id().0, seq, listed, &full_name);
        Self {
            signer: key.public(),
            sig: key.sign(&msg),
            cert,
            doc,
            seq,
            listed,
            full_name,
        }
    }

    /// Check the person's signature. `now_s` bounds how far ahead `seq` may be.
    ///
    /// # Errors
    /// Why it does not hold.
    pub fn verify(&self, now_s: u64) -> Result<(), String> {
        if self.seq > now_s.saturating_add(600) {
            return Err("registration dated in the future".into());
        }
        let at = u32::try_from(self.seq / 60).unwrap_or(u32::MAX);
        let msg = signed_bytes(
            &self.doc.identity_id().0,
            self.seq,
            self.listed,
            &self.full_name,
        );
        self.doc
            .check_statement(&self.signer, self.cert.as_ref(), at, &msg, &self.sig)
            .map_err(|e| e.to_string())
    }
}

fn signed_bytes(identity: &[u8; 16], seq: u64, listed: bool, full_name: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(LABEL.len() + 26 + full_name.len());
    m.extend_from_slice(LABEL);
    m.extend_from_slice(identity);
    m.extend_from_slice(&seq.to_be_bytes());
    m.push(u8::from(listed));
    push_str(&mut m, full_name);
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
                push_bytes(&mut w, &r.doc.encode());
                w.extend_from_slice(&r.signer);
                push_bytes(
                    &mut w,
                    &r.cert.as_ref().map(DeviceCert::encode).unwrap_or_default(),
                );
                w.extend_from_slice(&r.seq.to_be_bytes());
                w.push(u8::from(r.listed));
                push_str(&mut w, &r.full_name);
                w.extend_from_slice(&r.sig);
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
                let doc = IdentityDoc::decode(r.bytes()?).ok()?;
                let signer = r.arr::<32>()?;
                let cert = match r.bytes()? {
                    [] => None,
                    c => Some(DeviceCert::decode(c).ok()?),
                };
                let seq = u64::from_be_bytes(r.arr()?);
                let listed = r.u8()? != 0;
                let full_name = r.str()?;
                let sig = r.arr::<64>()?;
                Self::Register(Box::new(Registration {
                    doc,
                    signer,
                    cert,
                    seq,
                    listed,
                    full_name,
                    sig,
                }))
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
    use am_identity::{DeviceFlags, DeviceKey};

    const NOW_MIN: u32 = 29_000_000;

    #[test]
    fn registrations_round_trip_and_verify() {
        let (c, _) = Contents::create("jane", NOW_MIN).unwrap();
        let seq = u64::from(NOW_MIN + 2) * 60;
        // Signed by the root (created at a desk).
        let r = Registration::sign(&c.root, None, c.identity.clone(), seq, true, "Jane Doe");
        let m = DirMessage::Register(Box::new(r));
        let back = DirMessage::from_body(&m.to_body()).unwrap();
        assert_eq!(back, m);
        let DirMessage::Register(r) = back else {
            panic!()
        };
        r.verify(seq).unwrap();

        // Signed by a terminal session key, its certificate carried along.
        let key = DeviceKey::from_seed(&[7; 32]);
        let cert = c.root.certify_device(
            &key,
            NOW_MIN + 1,
            NOW_MIN + 600,
            DeviceFlags::SHARED_TERMINAL,
        );
        let signer = am_identity::DeviceSigner::new(key, cert.clone()).unwrap();
        let r = Registration::sign(&signer, Some(cert), c.identity.clone(), seq, false, "");
        let body = DirMessage::Register(Box::new(r.clone())).to_body();
        assert!(body.len() < 1024, "{} bytes", body.len());
        r.verify(seq).unwrap();

        // Tampered, or without the certificate, or after it expired: refused.
        let mut t = r.clone();
        t.listed = true;
        assert!(t.verify(seq).is_err());
        let mut t = r.clone();
        t.cert = None;
        assert!(t.verify(seq).is_err());
        let mut t = r;
        t.seq = seq + 3600;
        assert!(t.verify(seq + 3600).is_err());
        // Someone else's key.
        let (other, _) = Contents::create("mallory", NOW_MIN).unwrap();
        let r = Registration::sign(&other.root, None, c.identity, seq, true, "Jane");
        assert!(r.verify(seq).is_err());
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
}
