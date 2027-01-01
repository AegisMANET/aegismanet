//! A person's entry in the shared directory, as the nodes that keep the list pass it on.
//!
//! It has two signed parts, so those nodes need not be trusted:
//!
//! - **What the person said** ([`Said`]): listed or not, and their full name, signed by the
//!   person. It names a **pass key** of the node where they signed in ([`pass_key`]).
//! - **The way there** ([`Route`]): up to [`MAX_RELAYS`] nodes that take the person's mail
//!   and know where they are, signed with the pass key. Only the person's node can make
//!   one, so nobody can draw their mail away. It can name other nodes later, without the
//!   person. It also carries a change by that node's admin, if there was one.
//!
//! The entry does not say at which node the person is: only the nodes named in the route
//! know that. A listed entry carries the person's identity document, which binds their
//! address to the key that signed. An unlisted one carries none: a node that never had the
//! listed entry has no use for it, and learns no name.
//!
//! **Later versions.** Each signed part starts with a version byte and ends with the
//! signature over everything before it. A later version may add fields just before the
//! signature: this one keeps them, unread, so the part still checks where it is passed on. A
//! part with another version byte is not read at all.

use am_crypto::NodeKey;
use am_identity::{DeviceCert, IdentityDoc, PersonKey, PublicKey, Signature};

use crate::directory::{clean_full_name, SharedEntry, DIRECTORY_DAYS};
use crate::dirmsg::{push_bytes, push_str, truncate, Reader};

/// Most nodes a route names.
pub const MAX_RELAYS: usize = 3;
/// How far ahead of this node's clock an entry may be dated, in seconds.
const AHEAD_S: u64 = 600;
/// Longest identity document an entry carries, in bytes.
const MAX_DOC: usize = 4096;

/// Longest signed part, in bytes.
const MAX_PART: usize = 1024;
/// The version byte of the signed parts, and of the record around them.
const VERSION: u8 = 1;

const SAID_LABEL: &[u8] = b"aegis/directory-listing/v1";
const ROUTE_LABEL: &[u8] = b"aegis/directory-route/v1";

/// The key with which the node with this secret signs routes for a person. Other nodes
/// can't tell whose it is.
#[must_use]
pub fn pass_key(node_secret: &[u8; 32], identity: &[u8; 16]) -> NodeKey {
    let mut h = blake3::Hasher::new_derive_key("aegismanet directory pass key v1");
    h.update(node_secret);
    h.update(identity);
    NodeKey::from_seed(h.finalize().as_bytes())
}

/// A person's choice about their directory listing, signed by the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// The person's identity id.
    pub identity: [u8; 16],
    /// The version of the identity document the signer acted under; the signature is
    /// checked against that version or a newer one.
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
    /// The pass key of the node where the person signed in.
    pub pass: PublicKey,
    /// Fields of a later version.
    pub more: Vec<u8>,
    /// The person's signature over all of the above.
    pub sig: Signature,
}

impl Said {
    /// Sign with `key` (the root, or a device key whose certificate is `cert`).
    #[must_use]
    pub fn sign(
        key: &impl PersonKey,
        cert: Option<DeviceCert>,
        doc: &IdentityDoc,
        seq: u64,
        listed: bool,
        full_name: &str,
        pass: PublicKey,
    ) -> Self {
        let mut s = Self {
            identity: doc.identity_id().0,
            doc_version: doc.version(),
            signer: key.public(),
            cert,
            seq,
            listed,
            full_name: truncate(full_name, 255).to_string(),
            pass,
            more: Vec::new(),
            sig: [0; 64],
        };
        s.sig = key.sign(&s.signed_bytes());
        s
    }

    fn signed_bytes(&self) -> Vec<u8> {
        let mut m = SAID_LABEL.to_vec();
        self.write(&mut m);
        m
    }

    /// Check the person's signature against their identity document `doc` (the version
    /// named or a newer one). `now_s` bounds how far ahead `seq` may be.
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
        if self.seq > now_s.saturating_add(AHEAD_S) {
            return Err("dated in the future".into());
        }
        let at = u32::try_from(self.seq / 60).unwrap_or(u32::MAX);
        doc.check_statement(
            &self.signer,
            self.cert.as_ref(),
            at,
            &self.signed_bytes(),
            &self.sig,
        )
        .map_err(|e| e.to_string())
    }

    /// Everything before the signature.
    fn write(&self, w: &mut Vec<u8>) {
        w.push(VERSION);
        w.extend_from_slice(&self.identity);
        w.extend_from_slice(&self.doc_version.to_be_bytes());
        w.extend_from_slice(&self.signer);
        let cert = self.cert.as_ref().map(DeviceCert::encode);
        push_bytes(w, &cert.unwrap_or_default());
        w.extend_from_slice(&self.seq.to_be_bytes());
        w.push(u8::from(self.listed));
        push_str(w, &self.full_name);
        w.extend_from_slice(&self.pass);
        w.extend_from_slice(&self.more);
    }

    /// Wire form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Vec::new();
        self.write(&mut w);
        w.extend_from_slice(&self.sig);
        w
    }

    /// Read the wire form (the signature is not checked).
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let (mut r, sig) = part(b)?;
        Some(Self {
            identity: r.arr()?,
            doc_version: u32::from_be_bytes(r.arr()?),
            signer: r.arr()?,
            cert: match r.bytes()? {
                [] => None,
                c => Some(DeviceCert::decode(c).ok()?),
            },
            seq: u64::from_be_bytes(r.arr()?),
            listed: r.u8()? != 0,
            full_name: r.str()?,
            pass: r.arr()?,
            more: r.0.to_vec(),
            sig,
        })
    }
}

/// A signed part after its version byte, and its signature.
fn part(b: &[u8]) -> Option<(Reader<'_>, Signature)> {
    if b.len() > MAX_PART {
        return None;
    }
    let (body, sig) = b.split_last_chunk()?;
    let mut r = Reader(body);
    (r.u8()? == VERSION).then_some((r, *sig))
}

/// A change to an entry by an admin of the person's node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    /// Found by lookups.
    pub listed: bool,
    /// Full name, possibly empty.
    pub full_name: String,
}

/// The way to a person, signed by the node where they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// When it was made, unix seconds: for one thing that the person said, the newest wins.
    pub at: u64,
    /// The keys of the nodes that take the person's mail, best first.
    pub relays: Vec<PublicKey>,
    /// What counts in place of the person's own words.
    pub edit: Option<Edit>,
    /// Fields of a later version.
    pub more: Vec<u8>,
    /// Signature with the pass key, over these and what the person said.
    pub sig: Signature,
}

impl Route {
    /// Sign with the pass key of `said`.
    #[must_use]
    pub fn sign(
        pass: &NodeKey,
        said: &Said,
        at: u64,
        relays: Vec<PublicKey>,
        edit: Option<Edit>,
    ) -> Self {
        let mut r = Self {
            at,
            relays,
            edit,
            more: Vec::new(),
            sig: [0; 64],
        };
        r.sig = pass.sign(&r.signed_bytes(said));
        r
    }

    /// Everything before the signature.
    fn write(&self, w: &mut Vec<u8>) {
        w.push(VERSION);
        w.extend_from_slice(&self.at.to_be_bytes());
        w.push(u8::try_from(self.relays.len()).unwrap_or(u8::MAX));
        for k in &self.relays {
            w.extend_from_slice(k);
        }
        match &self.edit {
            None => w.push(0),
            Some(e) => {
                w.push(if e.listed { 2 } else { 1 });
                push_str(w, &e.full_name);
            }
        }
        w.extend_from_slice(&self.more);
    }

    fn signed_bytes(&self, said: &Said) -> Vec<u8> {
        let mut m = ROUTE_LABEL.to_vec();
        m.extend_from_slice(&said.sig);
        self.write(&mut m);
        m
    }

    /// Whether the node that `said` names made it, and it is not from before or from the
    /// future.
    #[must_use]
    pub fn holds(&self, said: &Said, now_s: u64) -> bool {
        (1..=MAX_RELAYS).contains(&self.relays.len())
            && self.at >= said.seq
            && self.at <= now_s.saturating_add(AHEAD_S).max(said.seq)
            && am_crypto::verify(&said.pass, &self.signed_bytes(said), &self.sig)
    }

    /// Wire form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Vec::new();
        self.write(&mut w);
        w.extend_from_slice(&self.sig);
        w
    }

    /// Read the wire form (the signature is not checked).
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let (mut r, sig) = part(b)?;
        let at = u64::from_be_bytes(r.arr()?);
        let n = usize::from(r.u8()?);
        if n > MAX_RELAYS {
            return None;
        }
        let relays = (0..n).map(|_| r.arr()).collect::<Option<Vec<_>>>()?;
        let edit = match r.u8()? {
            0 => None,
            how @ (1 | 2) => Some(Edit {
                listed: how == 2,
                full_name: r.str()?,
            }),
            _ => return None,
        };
        Some(Self {
            at,
            relays,
            edit,
            more: r.0.to_vec(),
            sig,
        })
    }
}

/// An entry as it travels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirRecord {
    /// What the person said.
    pub said: Said,
    /// The way there.
    pub route: Route,
    /// The identity document, encoded; empty when not listed.
    pub doc: Vec<u8>,
}

impl DirRecord {
    /// Whether lookups find the person.
    #[must_use]
    pub fn listed(&self) -> bool {
        self.route
            .edit
            .as_ref()
            .map_or(self.said.listed, |e| e.listed)
    }

    /// Wire form.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = vec![VERSION];
        push_bytes(&mut w, &self.said.encode());
        push_bytes(&mut w, &self.route.encode());
        push_bytes(&mut w, &self.doc);
        w
    }

    /// Read the wire form (nothing is checked). Bytes after the three parts are dropped, as
    /// nobody signed them.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Reader(b);
        if r.u8()? != VERSION {
            return None;
        }
        Some(Self {
            said: Said::decode(r.bytes()?)?,
            route: Route::decode(r.bytes()?)?,
            doc: r.bytes()?.to_vec(),
        })
    }

    /// Check everything and make a directory entry of it. `known` is the person's identity
    /// document if this node has one, for an entry that carries none. `None` if anything
    /// does not hold.
    #[must_use]
    pub fn check(&self, known: Option<&[u8]>, now_s: u64) -> Option<SharedEntry> {
        let listed = self.listed();
        if self.doc.is_empty() == listed || self.doc.len() > MAX_DOC {
            return None;
        }
        let bytes = if listed { &self.doc[..] } else { known? };
        let doc = IdentityDoc::decode(bytes).ok()?;
        self.said.verify(&doc, now_s).ok()?;
        if !self.route.holds(&self.said, now_s) {
            return None;
        }
        let expires_min = u32::try_from(self.said.seq / 60).ok()? + DIRECTORY_DAYS * 24 * 60;
        if u64::from(expires_min) < now_s / 60 {
            return None;
        }
        let name = self
            .route
            .edit
            .as_ref()
            .map_or(&self.said.full_name, |e| &e.full_name);
        let full_name = clean_full_name(name).ok()?;
        Some(SharedEntry {
            identity: self.said.identity,
            said_s: self.said.seq,
            route_s: self.route.at,
            expires_min,
            listed,
            address: doc.handle().address(),
            fingerprint: am_identity::fingerprint(&doc.identity_id()),
            full_name: if listed { full_name } else { String::new() },
            relays: self.route.relays.clone(),
            doc: bytes.to_vec(),
            record: self.encode(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use am_identity::archive::Contents;

    const NOW_MIN: u32 = 29_000_000;
    const NOW: u64 = 29_000_000 * 60;

    fn person(name: &str) -> Contents {
        Contents::create(name, NOW_MIN - 10).unwrap().0
    }

    fn entry(c: &Contents, pass: &NodeKey, at: u64, edit: Option<Edit>) -> DirRecord {
        let said = Said::sign(
            &c.root,
            None,
            &c.identity,
            NOW - 100,
            true,
            "Jane Doe",
            pass.public(),
        );
        let listed = edit.as_ref().is_none_or(|e| e.listed);
        DirRecord {
            route: Route::sign(pass, &said, at, vec![[9; 32], [8; 32]], edit),
            said,
            doc: if listed {
                c.identity.encode()
            } else {
                Vec::new()
            },
        }
    }

    #[test]
    fn an_entry_travels_and_names_no_node_but_the_relays() {
        let c = person("jane");
        let node = NodeKey::from_seed(&[1; 32]);
        let pass = pass_key(&node.seed(), &c.identity.identity_id().0);
        let rec = entry(&c, &pass, NOW - 90, None);
        let bytes = rec.encode();
        let back = DirRecord::decode(&bytes).unwrap();
        assert_eq!(back, rec);
        let e = back.check(None, NOW).unwrap();
        assert_eq!(e.full_name, "Jane Doe");
        assert_eq!(e.address, c.identity.handle().address());
        assert_eq!(e.relays, [[9; 32], [8; 32]]);
        assert!(!bytes.windows(16).any(|w| w == node.node_id()));
        // It lapses 30 days after the person spoke.
        let later = NOW + u64::from(DIRECTORY_DAYS) * 86_400;
        assert!(rec.check(None, later).is_none());
    }

    #[test]
    fn nobody_else_can_change_it() {
        let c = person("jane");
        let pass = NodeKey::from_seed(&[1; 32]);
        let good = entry(&c, &pass, NOW - 90, None);
        let refused = |r: DirRecord| assert!(r.check(Some(&c.identity.encode()), NOW).is_none());
        // Another name or listing than she signed.
        let mut r = good.clone();
        r.said.full_name = "Mallory".into();
        refused(r);
        let mut r = good.clone();
        r.said.listed = false;
        r.doc.clear();
        refused(r);
        // A way to another node, or a removal, by someone without the pass key.
        let other = NodeKey::from_seed(&[2; 32]);
        for edit in [
            None,
            Some(Edit {
                listed: false,
                full_name: String::new(),
            }),
        ] {
            let mut r = good.clone();
            r.route = Route::sign(&other, &r.said, NOW, vec![[7; 32]], edit);
            if !r.listed() {
                r.doc.clear();
            }
            refused(r);
        }
        // A route made for something else that she said.
        let mut r = good.clone();
        r.said = Said::sign(
            &c.root,
            None,
            &c.identity,
            NOW - 95,
            true,
            "",
            pass.public(),
        );
        refused(r);
        // Someone else's document, no relay, or a route from the future.
        let mut r = good.clone();
        r.doc = person("jane").identity.encode();
        refused(r);
        let mut r = good.clone();
        r.route = Route::sign(&pass, &r.said, NOW, Vec::new(), None);
        refused(r);
        let mut r = good.clone();
        r.route = Route::sign(&pass, &r.said, NOW + 3600, vec![[7; 32]], None);
        refused(r);
        assert!(good.check(None, NOW).is_some());
    }

    #[test]
    fn an_admin_of_their_node_can_take_someone_off_the_list() {
        let c = person("jane");
        let pass = NodeKey::from_seed(&[1; 32]);
        let edit = Edit {
            listed: false,
            full_name: String::new(),
        };
        let r = entry(&c, &pass, NOW - 50, Some(edit));
        // Only a node that had the listed entry can check it, and nobody else learns a name.
        assert!(r.check(None, NOW).is_none());
        let e = r.check(Some(&c.identity.encode()), NOW).unwrap();
        assert!(!e.listed && e.full_name.is_empty());
        let b = r.encode();
        assert!(!b.windows(4).any(|w| w == b"jane"));
    }

    #[test]
    fn fields_of_a_later_version_travel_along_and_others_are_not_read() {
        let c = person("jane");
        let pass = NodeKey::from_seed(&[1; 32]);
        let mut r = entry(&c, &pass, NOW - 90, None);
        r.said.more = b"new in 1.1".to_vec();
        r.said.sig = c.root.sign(&r.said.signed_bytes());
        r.route.more = b"this too".to_vec();
        r.route.sig = pass.sign(&r.route.signed_bytes(&r.said));
        let bytes = r.encode();
        let back = DirRecord::decode(&bytes).unwrap();
        // What this node passes on is what it got.
        let e = back.check(None, NOW).unwrap();
        assert_eq!(e.record, bytes);
        // They are signed, and may not be left out or grow without end.
        let mut cut = back.clone();
        cut.said.more.clear();
        assert!(cut.check(None, NOW).is_none());
        let mut long = back.clone();
        long.route.more = vec![0; MAX_PART];
        assert!(DirRecord::decode(&long.encode()).is_none());
        let mut next = bytes;
        next[0] = VERSION + 1;
        assert!(DirRecord::decode(&next).is_none());
    }
}
