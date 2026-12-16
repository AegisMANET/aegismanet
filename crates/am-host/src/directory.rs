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
//! The directory is local to the node today. Gateways sharing it over the backbone
//! (see `docs/testing/care-of-addressing.md` in aegis-docs) builds on these entries.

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
        }
    }

    /// The entry as a lookup shows it: address, fingerprint and full name.
    #[must_use]
    pub fn public(&self) -> serde_json::Value {
        let mut v = serde_json::json!({ "address": self.address, "fingerprint": self.fingerprint });
        if !self.full_name.is_empty() {
            v["full_name"] = self.full_name.clone().into();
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
}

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
        })
    }

    /// Record that a person signed in here (or was created here), with their choice of
    /// being listed. A full name already on file is kept when `entry` has none.
    pub fn record(&self, entry: DirectoryEntry) {
        self.record_at(entry, now_min());
    }

    fn record_at(&self, mut entry: DirectoryEntry, now: u32) {
        entry.seen_min = now;
        let mut e = self.entries.write().expect("lock");
        if entry.full_name.is_empty() {
            if let Some(old) = e.get(&entry.identity_id) {
                entry.full_name.clone_from(&old.full_name);
            }
        }
        e.insert(entry.identity_id.clone(), entry);
        Self::prune(&mut e, now);
        self.save(&e);
    }

    /// Change an entry. Returns whether there was one.
    pub fn update(&self, identity_id: &str, f: impl FnOnce(&mut DirectoryEntry)) -> bool {
        let mut e = self.entries.write().expect("lock");
        let Some(entry) = e.get_mut(identity_id) else {
            return false;
        };
        f(entry);
        self.save(&e);
        true
    }

    /// List or unlist a person. Returns whether they have an entry.
    pub fn set_listed(&self, identity_id: &str, listed: bool) -> bool {
        self.update(identity_id, |e| e.listed = listed)
    }

    /// Forget a person. Returns whether they had an entry.
    pub fn remove(&self, identity_id: &str) -> bool {
        let mut e = self.entries.write().expect("lock");
        let was = e.remove(identity_id).is_some();
        if was {
            self.save(&e);
        }
        was
    }

    /// Whether a person is listed.
    #[must_use]
    pub fn is_listed(&self, identity_id: &str) -> bool {
        let now = now_min();
        self.entries
            .read()
            .expect("lock")
            .get(identity_id)
            .is_some_and(|e| e.listed && live(e, now))
    }

    /// Every entry, listed or not, most recently seen first (for admins).
    #[must_use]
    pub fn entries(&self) -> Vec<DirectoryEntry> {
        let now = now_min();
        let mut v: Vec<DirectoryEntry> = self
            .entries
            .read()
            .expect("lock")
            .values()
            .filter(|e| live(e, now))
            .cloned()
            .collect();
        v.sort_by_key(|e| std::cmp::Reverse(e.seen_min));
        v
    }

    /// Listed people matching `query`: a bare name (`janesmith`), a handle
    /// (`janesmith-123456`), a full address, or a full name (`Jane Smith`). Names compare
    /// without regard to case and must match whole: `jane` does not find `janesmith`.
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
        let words = q.split_whitespace().collect::<Vec<_>>().join(" ");
        let mut found: Vec<DirectoryEntry> = self
            .entries
            .read()
            .expect("lock")
            .values()
            .filter(|e| e.listed && live(e, now))
            .filter(|e| {
                e.handle().is_some_and(|h| match &exact {
                    Some(x) => &h == x,
                    None => h.name() == q,
                }) || (!e.full_name.is_empty() && e.full_name.to_lowercase() == words)
            })
            .cloned()
            .collect();
        found.sort_by_key(|e| std::cmp::Reverse(e.seen_min));
        found.truncate(MAX_RESULTS);
        found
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
        assert!(names("martin").is_empty());
        assert!(names("mcal").is_empty());
        assert!(names("").is_empty());
        let p = d.lookup_at("mcalsyn", 1003)[0].public();
        assert_eq!(p["full_name"], "Martin Calsyn");
        assert!(p.get("identity_id").is_none());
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
