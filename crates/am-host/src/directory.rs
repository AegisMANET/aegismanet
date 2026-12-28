//! The person directory: how someone who knows only a name finds a person's full
//! address (`name-NNNNNN@user.aegis.mesh`).
//!
//! A person's address carries a six-digit suffix that only tells apart people who chose
//! the same name, so nobody can guess it. The person can show it (profile page, QR
//! code), and be listed here so others can look it up.
//!
//! The node keeps an entry for each person who signed in here or was created at this
//! node's desk. Whether the entry is **listed** (found by lookups) is the person's
//! choice: the box is ticked at sign-in and at the desk, and the person can untick it
//! then or later from their profile. A gateway's admins may also list, unlist, rename or
//! remove an entry: gateways are trusted nodes, and the person may never come back to
//! this one to change it themselves.
//!
//! A lookup by name returns every listed person whose name part or full name matches,
//! with the fingerprint of each identity, so the one asking can tell them apart or check
//! with the person. An entry lapses [`DIRECTORY_DAYS`] after the person last signed in
//! here (or was created here).
//!
//! **Sharing.** On a serving gateway the backbone driver publishes each local entry as
//! a record signed by the gateway, and reconciles the records with other gateways, so
//! a lookup at any gateway also finds people listed at the others. Those records are
//! held here as [`SharedEntry`]; for each identity the newest record or local entry
//! wins, so unlisting spreads as listing did. Lookups say where each person was listed.
//!
//! **Nodes off the backbone.** A person is one person everywhere, wherever they signed
//! in. A node that is not a gateway sends each person's choice, signed by the person, to
//! the gateways over the mesh (see [`crate::dirmsg`]); a gateway keeps it as one of its
//! own entries, noting the node it came from in [`DirectoryEntry::via`], and shares it.
//! Such a node asks the gateways when someone looks up a name and holds their answers
//! for [`HEARD_MINUTES`]. Its admins' changes stay on the node: admin rights are local.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::RwLock;

use am_identity::Handle;
use serde::{Deserialize, Serialize};

use crate::error::HostError;
use crate::util;

/// Days an entry stays after the person last signed in.
pub const DIRECTORY_DAYS: u32 = 30;
/// Most results one lookup returns.
pub const MAX_RESULTS: usize = 20;
/// Longest full name, in characters.
pub const MAX_FULL_NAME: usize = 100;

const FILE: &str = "directory.json";

/// One person known to this node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryEntry {
    /// `name-NNNNNN@user.aegis.mesh`.
    pub address: String,
    /// Identity fingerprint, for people to compare.
    pub fingerprint: String,
    /// Full name, if the person gave one. Shown in lookups when listed.
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub full_name: String,
    /// Identity id, 32 hex digits.
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub identity_id: String,
    /// Found by lookups.
    #[serde(default = "yes")]
    pub listed: bool,
    /// When the person last signed in here (or was created here), unix minutes.
    #[serde(skip_serializing_if = "is_zero", default)]
    pub seen_min: u32,
    /// When the entry last changed, unix seconds: the `seq` of its shared record.
    #[serde(skip_serializing_if = "is_zero64", default)]
    pub changed_s: u64,
    /// The person's identity document, hex, for sharing.
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub identity_doc: String,
    /// An admin forgot the entry: it stays, unlisted and hidden, until its unlisting has
    /// been shared and it lapses.
    #[serde(skip_serializing_if = "is_false", default)]
    pub forgotten: bool,
    /// Where the person was listed, in lookup results: empty for this node, else the
    /// publishing gateway's key, hex.
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub at: String,
    /// The node (hex id) whose registration this gateway entry came from, when the
    /// person signed in at a node off the backbone; empty when they signed in here.
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub via: String,
}

/// A directory record from a gateway (this one included), as the backbone driver
/// checked it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedEntry {
    /// Identity id.
    pub identity: [u8; 16],
    /// Newer wins (the publisher's clock, unix seconds).
    pub seq: u64,
    /// When it lapses, unix minutes.
    pub expires_min: u32,
    /// Listed; when not, the fields below are empty.
    pub listed: bool,
    /// Address, from the identity document.
    pub address: String,
    /// Fingerprint, from the identity document.
    pub fingerprint: String,
    /// Full name.
    pub full_name: String,
    /// Publishing gateway's key.
    pub publisher: [u8; 32],
    /// The signed record, as it travels.
    pub record: Vec<u8>,
}

fn is_zero64(v: &u64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn now_s() -> u64 {
    util::now_ms() / 1000
}

fn yes() -> bool {
    true
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

impl DirectoryEntry {
    /// An entry for a person, listed or not.
    #[must_use]
    pub fn new(address: &str, fingerprint: &str, identity_id: &str, listed: bool) -> Self {
        Self {
            address: address.into(),
            fingerprint: fingerprint.into(),
            full_name: String::new(),
            identity_id: identity_id.into(),
            listed,
            seen_min: 0,
            changed_s: 0,
            identity_doc: String::new(),
            forgotten: false,
            at: String::new(),
            via: String::new(),
        }
    }

    /// The entry as a lookup shows it: address, fingerprint and full name.
    #[must_use]
    pub fn public(&self) -> serde_json::Value {
        let mut v = serde_json::json!({ "address": self.address, "fingerprint": self.fingerprint });
        if !self.full_name.is_empty() {
            v["full_name"] = self.full_name.clone().into();
        }
        if !self.at.is_empty() {
            v["at"] = self.at.clone().into();
        }
        if !self.via.is_empty() {
            v["via"] = self.via.clone().into();
        }
        v
    }

    fn handle(&self) -> Option<Handle> {
        Handle::parse_address(&self.address).ok()
    }
}

/// A full name as stored: trimmed, inner runs of spaces made one, at most
/// [`MAX_FULL_NAME`] characters, no control characters.
///
/// # Errors
/// [`HostError::Refused`] for a name too long or with control characters.
pub fn clean_full_name(s: &str) -> Result<String, HostError> {
    if s.chars().any(char::is_control) {
        return Err(HostError::Refused("a full name is one line".into()));
    }
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() > MAX_FULL_NAME {
        return Err(HostError::Refused(format!(
            "a full name is at most {MAX_FULL_NAME} characters"
        )));
    }
    Ok(s)
}

/// The directory, by identity id. Saved to `directory.json` in the state folder.
#[derive(Debug, Default)]
pub struct PersonDirectory {
    path: Option<PathBuf>,
    entries: RwLock<BTreeMap<String, DirectoryEntry>>,
    shared: RwLock<BTreeMap<[u8; 16], SharedEntry>>,
    heard: RwLock<BTreeMap<String, Heard>>,
    me: RwLock<[u8; 32]>,
}

/// A person a gateway named in an answer over the mesh, held for a while.
#[derive(Debug, Clone)]
struct Heard {
    entry: DirectoryEntry,
    seq: u64,
    until_min: u32,
}

/// How long answers from gateways are kept, in minutes.
pub const HEARD_MINUTES: u32 = 24 * 60;

fn now_min() -> u32 {
    u32::try_from(util::now_ms() / 60_000).unwrap_or(u32::MAX)
}

impl PersonDirectory {
    /// An empty directory kept in memory only.
    #[must_use]
    pub fn in_memory() -> Self {
        Self::default()
    }

    /// The directory saved in `state_dir`, or an empty one if there is none yet.
    ///
    /// # Errors
    /// The file exists but cannot be read or parsed.
    pub fn load(state_dir: &std::path::Path) -> Result<Self, HostError> {
        let path = state_dir.join(FILE);
        let entries = match std::fs::read(&path) {
            Ok(b) => {
                let list: Vec<DirectoryEntry> = serde_json::from_slice(&b)
                    .map_err(|e| HostError::Config(format!("{}: {e}", path.display())))?;
                list.into_iter()
                    .map(|e| (e.identity_id.clone(), e))
                    .collect()
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path: Some(path),
            entries: RwLock::new(entries),
            ..Self::default()
        })
    }

    /// Record that a person signed in here (or was created here), with their choice of
    /// being listed. A full name already on file is kept when `entry` has none.
    pub fn record(&self, entry: DirectoryEntry) {
        self.record_at(entry, now_min());
    }

    fn record_at(&self, mut entry: DirectoryEntry, now: u32) {
        entry.seen_min = now;
        entry.forgotten = false;
        let mut e = self.entries.write().expect("lock");
        if let Some(old) = e.get(&entry.identity_id) {
            if entry.full_name.is_empty() {
                entry.full_name.clone_from(&old.full_name);
            }
            if entry.identity_doc.is_empty() {
                entry.identity_doc.clone_from(&old.identity_doc);
            }
            entry.changed_s = old.changed_s;
        }
        if entry.full_name.is_empty() {
            // A full name given at another gateway's desk follows the person here.
            if let Some(id) = util::unhex::<16>(&entry.identity_id) {
                if let Some(sh) = self.shared.read().expect("lock").get(&id) {
                    entry.full_name.clone_from(&sh.full_name);
                }
            }
        }
        entry.changed_s = bump(entry.changed_s);
        e.insert(entry.identity_id.clone(), entry);
        Self::prune(&mut e, now);
        self.save(&e);
    }

    /// Change an entry. Returns whether there was one.
    pub fn update(&self, identity_id: &str, f: impl FnOnce(&mut DirectoryEntry)) -> bool {
        let mut e = self.entries.write().expect("lock");
        let Some(entry) = e.get_mut(identity_id).filter(|x| !x.forgotten) else {
            return false;
        };
        f(entry);
        entry.changed_s = bump(entry.changed_s);
        self.save(&e);
        true
    }

    /// On a gateway: take in a person's checked registration, sent from node `via` off
    /// the backbone. `entry.changed_s` is the registration's time; an older one than
    /// the entry held (or a record shared by another gateway) is ignored. Returns
    /// whether it was taken.
    pub fn record_registration(&self, mut entry: DirectoryEntry, via: &str) -> bool {
        entry.via = via.to_string();
        entry.at.clear();
        self.record_registration_at(entry, now_min())
    }

    fn record_registration_at(&self, mut entry: DirectoryEntry, now: u32) -> bool {
        let seq = entry.changed_s;
        if util::unhex::<16>(&entry.identity_id)
            .and_then(|id| self.shared_seq(&id))
            .is_some_and(|s| s >= seq)
        {
            return false;
        }
        let mut e = self.entries.write().expect("lock");
        if e.get(&entry.identity_id)
            .is_some_and(|o| o.changed_s >= seq)
        {
            return false;
        }
        entry.seen_min = u32::try_from(seq / 60).unwrap_or(u32::MAX).min(now);
        entry.forgotten = false;
        if !live(&entry, now) {
            return false;
        }
        e.insert(entry.identity_id.clone(), entry);
        Self::prune(&mut e, now);
        self.save(&e);
        true
    }

    /// Hold people a gateway named in an answer, from node `from` (hex id).
    pub fn heard(&self, found: &[crate::dirmsg::Found], from: &str) {
        let now = now_min();
        let mut h = self.heard.write().expect("lock");
        h.retain(|_, x| x.until_min >= now);
        for f in found {
            let Ok(handle) = Handle::parse_address(&f.address) else {
                continue;
            };
            let Ok(full_name) = clean_full_name(&f.full_name) else {
                continue;
            };
            let id = util::hex(&f.identity);
            if h.get(&id).is_some_and(|x| x.seq > f.seq) {
                continue;
            }
            let mut entry = DirectoryEntry::new(
                &handle.address(),
                &am_identity::fingerprint(&am_identity::IdentityId(f.identity)),
                &id,
                true,
            );
            entry.full_name = full_name;
            entry.seen_min = u32::try_from(f.seq / 60).unwrap_or(u32::MAX);
            from.clone_into(&mut entry.at);
            h.insert(
                id,
                Heard {
                    entry,
                    seq: f.seq,
                    until_min: now.saturating_add(HEARD_MINUTES),
                },
            );
        }
    }

    /// Note that a person signed in here again, without changing their entry.
    pub fn touch(&self, identity_id: &str) {
        let mut e = self.entries.write().expect("lock");
        if let Some(entry) = e.get_mut(identity_id).filter(|x| !x.forgotten) {
            entry.seen_min = now_min();
            self.save(&e);
        }
    }

    /// Move an entry's change time forward to `seq` (when a registration had to be
    /// dated later than the change), so the next change still comes after it.
    pub fn advance(&self, identity_id: &str, seq: u64) {
        let mut e = self.entries.write().expect("lock");
        if let Some(entry) = e.get_mut(identity_id).filter(|x| x.changed_s < seq) {
            entry.changed_s = seq;
            self.save(&e);
        }
    }

    /// List or unlist a person. Returns whether they have an entry.
    pub fn set_listed(&self, identity_id: &str, listed: bool) -> bool {
        self.update(identity_id, |e| e.listed = listed)
    }

    /// Forget a person. Returns whether they had an entry. The entry stays, unlisted
    /// and hidden, so that gateways that shared it learn it is gone; it lapses as usual.
    pub fn remove(&self, identity_id: &str) -> bool {
        let mut e = self.entries.write().expect("lock");
        let Some(entry) = e.get_mut(identity_id).filter(|x| !x.forgotten) else {
            return false;
        };
        entry.forgotten = true;
        entry.listed = false;
        entry.full_name.clear();
        entry.changed_s = bump(entry.changed_s);
        self.save(&e);
        true
    }

    /// Whether a person is listed.
    #[must_use]
    pub fn is_listed(&self, identity_id: &str) -> bool {
        let now = now_min();
        self.entries
            .read()
            .expect("lock")
            .get(identity_id)
            .is_some_and(|e| e.listed && !e.forgotten && live(e, now))
    }

    /// What this node knows of a person by identity id, forgotten entries included:
    /// their identity document (hex, empty if none) and address from this node's own
    /// entry, or else the address a gateway shared, with no document.
    #[must_use]
    pub fn known(&self, identity_id: &str) -> Option<(String, String)> {
        if let Some(e) = self.entries.read().expect("lock").get(identity_id) {
            return Some((e.identity_doc.clone(), e.address.clone()));
        }
        let id = util::unhex::<16>(identity_id)?;
        self.shared
            .read()
            .expect("lock")
            .get(&id)
            .filter(|s| !s.address.is_empty())
            .map(|s| (String::new(), s.address.clone()))
    }

    /// Every entry of this node, listed or not, most recently seen first (for admins).
    #[must_use]
    pub fn entries(&self) -> Vec<DirectoryEntry> {
        let now = now_min();
        let mut v: Vec<DirectoryEntry> = self
            .entries
            .read()
            .expect("lock")
            .values()
            .filter(|e| !e.forgotten && live(e, now))
            .map(|e| DirectoryEntry {
                identity_doc: String::new(),
                ..e.clone()
            })
            .collect();
        v.sort_by_key(|e| std::cmp::Reverse(e.seen_min));
        v
    }

    /// Listed people matching `query`: a handle (`janesmith-123456`) or full address,
    /// or words of their name: the name part (`jane.smith`), a piece of it between dots
    /// or dashes (`smith`), or words of the full name (`Jane`, `Jane Smith`, `smith jane`).
    /// Words compare without regard to case and must match whole: `jan` does not find
    /// `jane`, and `jane` does not find `janesmith`.
    /// Most recently seen first.
    #[must_use]
    pub fn lookup(&self, query: &str) -> Vec<DirectoryEntry> {
        self.lookup_at(query, now_min())
    }

    fn lookup_at(&self, query: &str, now: u32) -> Vec<DirectoryEntry> {
        let q = query.trim().trim_start_matches('@').to_lowercase();
        if q.is_empty() {
            return Vec::new();
        }
        let exact = Handle::parse_address(&q)
            .or_else(|_| Handle::parse(&q))
            .ok();
        let wanted: Vec<&str> = q.split_whitespace().collect();
        let matches = |e: &DirectoryEntry| {
            let Some(h) = e.handle() else { return false };
            if let Some(x) = &exact {
                return &h == x;
            }
            // Every word asked for is a whole word of the name part (split at '.', '-'
            // and '_') or of the full name.
            let full = e.full_name.to_lowercase();
            let name = h.name().to_lowercase();
            let words: Vec<&str> = full
                .split_whitespace()
                .chain(name.split(['.', '-', '_']))
                .chain(std::iter::once(name.as_str()))
                .collect();
            !wanted.is_empty() && wanted.iter().all(|w| words.contains(w))
        };
        let me = *self.me.read().expect("lock");
        // The newest word on each identity, local or shared, decides.
        let mut best: BTreeMap<String, (u64, DirectoryEntry)> = BTreeMap::new();
        for e in self.entries.read().expect("lock").values() {
            if live(e, now) {
                best.insert(e.identity_id.clone(), (e.changed_s, e.clone()));
            }
        }
        for s in self.shared.read().expect("lock").values() {
            if s.expires_min < now {
                continue;
            }
            let id = util::hex(&s.identity);
            if best.get(&id).is_some_and(|(seq, _)| *seq >= s.seq) {
                continue;
            }
            let mut e = DirectoryEntry::new(&s.address, &s.fingerprint, &id, s.listed);
            e.full_name.clone_from(&s.full_name);
            e.seen_min = u32::try_from(s.seq / 60).unwrap_or(u32::MAX);
            if s.publisher != me {
                e.at = util::hex(&s.publisher);
            }
            best.insert(id, (s.seq, e));
        }
        for (id, h) in self.heard.read().expect("lock").iter() {
            if h.until_min < now || best.get(id).is_some_and(|(seq, _)| *seq >= h.seq) {
                continue;
            }
            best.insert(id.clone(), (h.seq, h.entry.clone()));
        }
        let mut found: Vec<DirectoryEntry> = best
            .into_values()
            .map(|(_, e)| e)
            .filter(|e| e.listed && !e.forgotten && matches(e))
            .map(|e| DirectoryEntry {
                identity_doc: String::new(),
                ..e
            })
            .collect();
        found.sort_by_key(|e| std::cmp::Reverse(e.seen_min));
        found.truncate(MAX_RESULTS);
        found
    }

    /// The person listed under `address`, and the node (hex id) to send their mail to:
    /// where they signed in, as far as this node knows, or the gateway that listed them.
    /// `None` for that node when it is this one.
    ///
    /// # Errors
    /// Nobody, or more than one person, is listed under it.
    pub fn locate(&self, address: &str) -> Result<(String, Option<String>), HostError> {
        let mut found = self.lookup(address);
        let Some(e) = found.pop() else {
            return Err(HostError::Refused(format!(
                "destination: nobody is listed in the directory as {address}"
            )));
        };
        if !found.is_empty() {
            return Err(HostError::Refused(format!(
                "destination: more than one person is listed in the directory as {address}"
            )));
        }
        // A gateway is named by its key, whose first half is its node id.
        let at = if e.via.is_empty() { e.at } else { e.via };
        Ok((e.identity_id, at.get(..32).map(str::to_string)))
    }

    /// The node (hex id) where the person `identity_id` is now, as far as this node knows:
    /// the node they registered from, or the gateway that listed them last. `None` when
    /// that is this node, or nobody knows.
    #[must_use]
    pub fn whereabouts(&self, identity_id: &str) -> Option<String> {
        let now = now_min();
        let mut best = self
            .entries
            .read()
            .expect("lock")
            .get(identity_id)
            .filter(|e| live(e, now))
            .map(|e| (e.changed_s, e.via.clone()));
        let me = *self.me.read().expect("lock");
        if let Some(s) = util::unhex::<16>(identity_id)
            .and_then(|id| self.shared.read().expect("lock").get(&id).cloned())
            .filter(|s| s.publisher != me && s.expires_min >= now)
        {
            if best.as_ref().is_none_or(|(seq, _)| s.seq > *seq) {
                let gateway = util::hex(&am_crypto::node_id_of(&s.publisher));
                best = Some((s.seq, gateway));
            }
        }
        if let Some(h) = self.heard.read().expect("lock").get(identity_id) {
            if h.until_min >= now && best.as_ref().is_none_or(|(seq, _)| h.seq > *seq) {
                best = Some((h.seq, h.entry.at.clone()));
            }
        }
        best.map(|(_, node)| node).filter(|n| !n.is_empty())
    }

    /// The identities (hex) of everyone this node has a record of.
    #[must_use]
    pub fn identities(&self) -> Vec<String> {
        let mut all: std::collections::BTreeSet<String> =
            self.entries.read().expect("lock").keys().cloned().collect();
        all.extend(
            self.shared
                .read()
                .expect("lock")
                .keys()
                .map(|k| util::hex(k)),
        );
        all.into_iter().collect()
    }

    /// Set this node's key, so lookups can tell its own shared records apart.
    pub fn set_self(&self, key: [u8; 32]) {
        *self.me.write().expect("lock") = key;
    }

    /// Every entry of this node, forgotten ones included: what a gateway publishes.
    #[must_use]
    pub fn local(&self) -> Vec<DirectoryEntry> {
        let now = now_min();
        self.entries
            .read()
            .expect("lock")
            .values()
            .filter(|e| live(e, now))
            .cloned()
            .collect()
    }

    /// `(key, seq)` of the shared records, sorted by key, for reconciliation. The key is
    /// the identity id followed by 16 zero bytes.
    #[must_use]
    pub fn shared_items(&self) -> Vec<([u8; 32], u64)> {
        self.shared
            .read()
            .expect("lock")
            .values()
            .map(|s| {
                let mut k = [0u8; 32];
                k[..16].copy_from_slice(&s.identity);
                (k, s.seq)
            })
            .collect()
    }

    /// The shared record for a reconciliation key.
    #[must_use]
    pub fn shared_record(&self, key: &[u8; 32]) -> Option<Vec<u8>> {
        let mut id = [0u8; 16];
        id.copy_from_slice(&key[..16]);
        self.shared
            .read()
            .expect("lock")
            .get(&id)
            .map(|s| s.record.clone())
    }

    /// The `seq` of the shared record for an identity.
    #[must_use]
    pub fn shared_seq(&self, identity: &[u8; 16]) -> Option<u64> {
        self.shared
            .read()
            .expect("lock")
            .get(identity)
            .map(|s| s.seq)
    }

    /// Take in a checked record. Returns whether it was newer than what was held.
    pub fn offer(&self, entry: SharedEntry) -> bool {
        let mut sh = self.shared.write().expect("lock");
        if sh.get(&entry.identity).is_some_and(|s| s.seq >= entry.seq) {
            return false;
        }
        sh.insert(entry.identity, entry);
        true
    }

    /// Drop lapsed shared records. Returns how many.
    pub fn expire_shared(&self, now_min: u32) -> usize {
        let mut sh = self.shared.write().expect("lock");
        let before = sh.len();
        sh.retain(|_, s| s.expires_min >= now_min);
        before - sh.len()
    }

    /// Shared records held (all gateways', this one's included).
    #[must_use]
    pub fn shared_len(&self) -> usize {
        self.shared.read().expect("lock").len()
    }

    fn prune(e: &mut BTreeMap<String, DirectoryEntry>, now: u32) {
        e.retain(|_, v| live(v, now));
    }

    fn save(&self, e: &BTreeMap<String, DirectoryEntry>) {
        let Some(path) = &self.path else { return };
        let list: Vec<&DirectoryEntry> = e.values().collect();
        let tmp = path.with_extension("json.tmp");
        let r = serde_json::to_vec_pretty(&list)
            .map_err(std::io::Error::other)
            .and_then(|b| std::fs::write(&tmp, b))
            .and_then(|()| std::fs::rename(&tmp, path));
        if let Err(err) = r {
            tracing::warn!(path = %path.display(), %err, "could not save the person directory");
        }
    }
}

/// A change time later than `prev` (so a change in the same second still wins), and
/// never before the clock.
fn bump(prev: u64) -> u64 {
    now_s().max(prev.saturating_add(1))
}

fn live(e: &DirectoryEntry, now: u32) -> bool {
    now.saturating_sub(e.seen_min) <= DIRECTORY_DAYS * 24 * 60
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(handle: &str, id: &str) -> DirectoryEntry {
        DirectoryEntry::new(
            &Handle::parse(handle).unwrap().address(),
            &format!("fp-{id}"),
            id,
            true,
        )
    }

    #[test]
    fn lookup_by_name_handle_address_or_full_name() {
        let d = PersonDirectory::in_memory();
        d.record_at(entry("mcalsyn-042817", "a"), 1000);
        let mut b = entry("mcalsyn-900001", "b");
        b.full_name = "Martin Calsyn".into();
        d.record_at(b, 1001);
        d.record_at(entry("mcalsynx-000001", "c"), 1002);
        let names = |q: &str| -> Vec<String> {
            d.lookup_at(q, 1003)
                .into_iter()
                .map(|e| e.address)
                .collect()
        };
        assert_eq!(
            names("McAlsyn"),
            [
                "mcalsyn-900001@user.aegis.mesh",
                "mcalsyn-042817@user.aegis.mesh"
            ]
        );
        assert_eq!(names("mcalsyn-042817"), ["mcalsyn-042817@user.aegis.mesh"]);
        assert_eq!(
            names(" mcalsyn-042817@USER.aegis.mesh "),
            ["mcalsyn-042817@user.aegis.mesh"]
        );
        assert_eq!(names("martin  CALSYN"), ["mcalsyn-900001@user.aegis.mesh"]);
        assert_eq!(names("martin"), ["mcalsyn-900001@user.aegis.mesh"]);
        assert_eq!(names("calsyn martin"), ["mcalsyn-900001@user.aegis.mesh"]);
        assert!(names("martin smith").is_empty());
        assert!(names("mart").is_empty());
        assert!(names("mcal").is_empty());
        assert!(names("").is_empty());
        let p = d.lookup_at("mcalsyn", 1003)[0].public();
        assert_eq!(p["full_name"], "Martin Calsyn");
        assert!(p.get("identity_id").is_none());
    }

    #[test]
    fn the_newest_word_says_where_a_person_is() {
        let d = PersonDirectory::in_memory();
        let id = util::hex(&[7u8; 16]);
        let now = now_min();
        let s = u64::from(now) * 60;
        assert_eq!(d.whereabouts(&id), None);
        let at = |seq| {
            let mut e = entry("jane-123456", &id);
            e.changed_s = seq;
            e
        };
        // Here, then at a node that registered her, then at another gateway.
        assert!(d.record_registration(at(s - 300), ""));
        assert_eq!(d.whereabouts(&id), None);
        assert!(d.record_registration(at(s - 200), "aa"));
        assert_eq!(d.whereabouts(&id).as_deref(), Some("aa"));
        let shared = |seq, publisher| SharedEntry {
            identity: [7; 16],
            seq,
            expires_min: now + 100,
            listed: true,
            address: "jane-123456@user.aegis.mesh".into(),
            fingerprint: "fp".into(),
            full_name: String::new(),
            publisher,
            record: Vec::new(),
        };
        d.offer(shared(s - 250, [3; 32]));
        assert_eq!(d.whereabouts(&id).as_deref(), Some("aa"), "older word");
        d.offer(shared(s - 100, [3; 32]));
        let gateway = util::hex(&am_crypto::node_id_of(&[3; 32]));
        assert_eq!(d.whereabouts(&id), Some(gateway));
        // Back here.
        d.record(at(0));
        assert_eq!(d.whereabouts(&id), None);
        assert_eq!(d.identities(), [id]);
    }

    #[test]
    fn words_of_the_name_part_are_found() {
        let d = PersonDirectory::in_memory();
        let mut e = entry("martin.calsyn-123456", "a");
        e.full_name = "Martin Calsyn".into();
        d.record_at(e, 1);
        d.record_at(entry("ana-lopez-000002", "b"), 1);
        let n = |q: &str| d.lookup_at(q, 2).len();
        assert_eq!(n("calsyn"), 1);
        assert_eq!(n("Martin"), 1);
        assert_eq!(n("martin.calsyn"), 1);
        assert_eq!(n("lopez"), 1);
        assert_eq!(n("ana-lopez"), 1);
        assert_eq!(n("cal"), 0);
    }

    #[test]
    fn unlisted_entries_are_kept_but_not_found() {
        let d = PersonDirectory::in_memory();
        let mut e = entry("jane-000001", "a");
        e.full_name = "Jane Doe".into();
        d.record_at(e, 0);
        assert!(d.set_listed("a", false));
        assert!(d.lookup_at("jane", 1).is_empty());
        // Signing in again with the box ticked lists her again and keeps the full name.
        d.record_at(entry("jane-000001", "a"), 2);
        let found = d.lookup_at("jane", 3);
        assert_eq!(found[0].full_name, "Jane Doe");
        assert!(d.remove("a"));
        assert!(!d.remove("a"));
        assert!(!d.set_listed("a", true));
    }

    #[test]
    fn entries_lapse() {
        let d = PersonDirectory::in_memory();
        d.record_at(entry("jane-000001", "a"), 10);
        let later = 10 + DIRECTORY_DAYS * 24 * 60;
        assert_eq!(d.lookup_at("jane", later).len(), 1);
        assert!(d.lookup_at("jane", later + 1).is_empty());
        d.record_at(entry("jane-000001", "a"), later);
        assert_eq!(d.lookup_at("jane", later + 1).len(), 1);
    }

    #[test]
    fn full_names_are_cleaned() {
        assert_eq!(clean_full_name("  Ana   María  ").unwrap(), "Ana María");
        assert!(clean_full_name("a\nb").is_err());
        assert!(clean_full_name(&"x".repeat(101)).is_err());
    }

    #[test]
    fn saved_and_loaded() {
        let dir =
            std::env::temp_dir().join(format!("am-dir-{}", util::hex(&util::random_bytes::<6>())));
        std::fs::create_dir_all(&dir).unwrap();
        let d = PersonDirectory::load(&dir).unwrap();
        d.record(entry("jane-000001", "a"));
        let d2 = PersonDirectory::load(&dir).unwrap();
        assert!(d2.is_listed("a"));
        assert_eq!(d2.lookup("jane").len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
