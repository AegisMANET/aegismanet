//! Who may administer this node: a list of people (by identity id) kept here only.
//!
//! Admin rights belong to one node and never travel: being an admin here says nothing
//! anywhere else. The node's own admin person ([`crate::vault`]) is always an admin and
//! is not on the list. Responder rights are different: they travel with the person as a
//! credential, so they are not granted here.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use crate::error::HostError;

const FILE: &str = "admins.json";

/// The people with admin rights on this node.
#[derive(Debug, Default)]
pub struct Admins {
    path: Option<PathBuf>,
    ids: RwLock<BTreeSet<String>>,
}

impl Admins {
    /// A list kept in memory only.
    #[must_use]
    pub fn in_memory() -> Self {
        Self::default()
    }

    /// The list saved in `state_dir`.
    ///
    /// # Errors
    /// The file exists but cannot be read or parsed.
    pub fn load(state_dir: &Path) -> Result<Self, HostError> {
        let path = state_dir.join(FILE);
        let ids = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| HostError::Config(format!("{}: {e}", path.display())))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeSet::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path: Some(path),
            ids: RwLock::new(ids),
        })
    }

    /// Whether a person is on the list.
    #[must_use]
    pub fn contains(&self, identity_id: &str) -> bool {
        self.ids.read().expect("lock").contains(identity_id)
    }

    /// Put a person on the list or take them off.
    ///
    /// # Errors
    /// The file cannot be written.
    pub fn set(&self, identity_id: &str, admin: bool) -> Result<(), HostError> {
        let mut ids = self.ids.write().expect("lock");
        let changed = if admin {
            ids.insert(identity_id.to_string())
        } else {
            ids.remove(identity_id)
        };
        if !changed {
            return Ok(());
        }
        let Some(path) = &self.path else {
            return Ok(());
        };
        let b = serde_json::to_vec_pretty(&*ids).map_err(std::io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, b)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_and_loaded() {
        let dir = std::env::temp_dir().join(format!(
            "am-admins-{}",
            crate::util::hex(&crate::util::random_bytes::<6>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let a = Admins::load(&dir).unwrap();
        a.set("aa", true).unwrap();
        a.set("bb", true).unwrap();
        a.set("bb", false).unwrap();
        let a = Admins::load(&dir).unwrap();
        assert!(a.contains("aa") && !a.contains("bb"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
