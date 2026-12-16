//! The person directory: how someone who knows only a name finds a person's full
//! address (`name-NNNNNN@user.aegis.mesh`).
//!
//! A person's address carries a six-digit suffix that only tells apart people who chose
//! the same name, so nobody can guess it. The person can show it (profile page, QR
//! code), and, if they choose, be listed here: signing in at this node with the
//! directory box ticked (it starts ticked) adds or refreshes their entry, and unticking
//! it, at sign-in or later, removes it. Nothing else adds, removes or hides an entry:
//! being listed is the person's own election, never a judgement made for them.
//!
//! A lookup by name returns every listed person with that name part, with the
//! fingerprint of each identity, so the one asking can tell them apart or check with
//! the person. An entry lapses [`DIRECTORY_DAYS`] after the person last signed in.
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

/// Days an entry stays listed after the person last signed in.
pub const DIRECTORY_DAYS: u32 = 30;
/// Most results one lookup returns.
pub const MAX_RESULTS: usize = 20;

const FILE: &str = "directory.json";

/// One listed person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryEntry {
    /// `name-NNNNNN@user.aegis.mesh`.
    pub address: String,
    /// Identity fingerprint, for people to compare.
    pub fingerprint: String,
    /// Identity id, 32 hex digits.
    #[serde(skip_serializing_if = "String::is_empty", default)]
    pub identity_id: String,
    /// When the person last signed in here with the box ticked, unix minutes.
    #[serde(skip_serializing_if = "is_zero", default)]
    pub seen_min: u32,
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

impl DirectoryEntry {
    /// The entry as a lookup shows it: address and fingerprint only.
    #[must_use]
    pub fn public(&self) -> Self {
        Self {
            address: self.address.clone(),
            fingerprint: self.fingerprint.clone(),
            identity_id: String::new(),
            seen_min: 0,
        }
    }

    fn handle(&self) -> Option<Handle> {
        Handle::parse_address(&self.address).ok()
    }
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

    /// List (or refresh) a person.
    pub fn register(&self, entry: DirectoryEntry) {
        self.register_at(entry, now_min());
    }

    fn register_at(&self, mut entry: DirectoryEntry, now: u32) {
        entry.seen_min = now;
        let mut e = self.entries.write().expect("lock");
        e.insert(entry.identity_id.clone(), entry);
        Self::prune(&mut e, now);
        self.save(&e);
    }

    /// Take a person off the list. Returns whether they were on it.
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
            .is_some_and(|e| live(e, now))
    }

    /// Listed people matching `query`: a bare name (`janesmith`), a handle
    /// (`janesmith-123456`) or a full address. Names compare without regard to case and
    /// must match whole: `jane` does not find `janesmith`. Most recently seen first.
    #[must_use]
    pub fn lookup(&self, query: &str) -> Vec<DirectoryEntry> {
        self.lookup_at(query, now_min())
    }

    fn lookup_at(&self, query: &str, now: u32) -> Vec<DirectoryEntry> {
        let q = query.trim().trim_start_matches('@').to_ascii_lowercase();
        if q.is_empty() {
            return Vec::new();
        }
        let exact = Handle::parse_address(&q)
            .or_else(|_| Handle::parse(&q))
            .ok();
        let mut found: Vec<DirectoryEntry> = self
            .entries
            .read()
            .expect("lock")
            .values()
            .filter(|e| live(e, now))
            .filter(|e| {
                e.handle().is_some_and(|h| match &exact {
                    Some(x) => &h == x,
                    None => h.name() == q,
                })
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
        DirectoryEntry {
            address: Handle::parse(handle).unwrap().address(),
            fingerprint: format!("fp-{id}"),
            identity_id: id.into(),
            seen_min: 0,
        }
    }

    #[test]
    fn lookup_by_name_handle_or_address() {
        let d = PersonDirectory::in_memory();
        d.register_at(entry("mcalsyn-042817", "a"), 1000);
        d.register_at(entry("mcalsyn-900001", "b"), 1001);
        d.register_at(entry("mcalsynx-000001", "c"), 1002);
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
        assert!(names("mcal").is_empty());
        assert!(names("").is_empty());
        assert_eq!(d.lookup_at("mcalsyn", 1003)[0].public().identity_id, "");
    }

    #[test]
    fn remove_and_lapse() {
        let d = PersonDirectory::in_memory();
        d.register_at(entry("jane-000001", "a"), 0);
        assert!(d.remove("a"));
        assert!(!d.remove("a"));
        assert!(d.lookup_at("jane", 1).is_empty());

        d.register_at(entry("jane-000001", "a"), 10);
        let later = 10 + DIRECTORY_DAYS * 24 * 60;
        assert_eq!(d.lookup_at("jane", later).len(), 1);
        assert!(d.lookup_at("jane", later + 1).is_empty());
        // Signing in again refreshes the entry instead of adding a second one.
        d.register_at(entry("jane-000001", "a"), later);
        assert_eq!(d.lookup_at("jane", later + 1).len(), 1);
    }

    #[test]
    fn saved_and_loaded() {
        let dir =
            std::env::temp_dir().join(format!("am-dir-{}", util::hex(&util::random_bytes::<6>())));
        std::fs::create_dir_all(&dir).unwrap();
        let d = PersonDirectory::load(&dir).unwrap();
        d.register(entry("jane-000001", "a"));
        let d2 = PersonDirectory::load(&dir).unwrap();
        assert!(d2.is_listed("a"));
        assert_eq!(d2.lookup("jane").len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
