//! Archives kept at this node, so people sign in with their name and password.
//!
//! Everyone who uses a node is a person with an identity of their own; there are no
//! local accounts. A person's archive (their `.aegis` file) is sealed under their
//! password, so the node can keep a copy without being able to read it. A copy is kept
//! for each person created at this node's desk and for each person who signs in with
//! their file and leaves "keep my archive on this node" ticked. They then sign in, and
//! mail clients log in, with their handle (`bob.smith-123456`) or address and password;
//! the node opens the copy. Forgetting a person here deletes the copy.
//!
//! **The node admin.** Each node has one person of its own, its admin, made when the
//! node is first set up (`am-node token`) with a generated password. Their address is
//! `admin@<node id>.aegis.mesh` and they sign in as `admin`. The admin is never listed
//! in a directory nor sent to the gateways: anyone who knows the node id knows the
//! address. The generated password is kept next to the archive (readable by the node's
//! user only) so `am-node token` can show it again, until the admin changes it.
//!
//! Files, in `<state>/archives/`: `<identity id>.aegis` per person, `index.json` (handle
//! and identity id of each, and which is the node admin) and `admin-password`.

use std::path::{Path, PathBuf};
use std::sync::RwLock;

use am_identity::archive::{self, Contents, KdfParams};
use serde::{Deserialize, Serialize};

use crate::error::HostError;
use crate::util;

/// What the node admin signs in as.
pub const ADMIN_NAME: &str = "admin";

const DIR: &str = "archives";
const INDEX: &str = "index.json";
const ADMIN_PASSWORD: &str = "admin-password";

/// A person whose archive this node keeps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kept {
    /// Identity id, 32 hex digits.
    pub identity_id: String,
    /// Handle, `name-NNNNNN`.
    pub handle: String,
    /// This node's admin person.
    #[serde(default, skip_serializing_if = "is_false")]
    pub node_admin: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// The node admin's address: `admin@<node id>.aegis.mesh`.
#[must_use]
pub fn admin_address(node_id: &str) -> String {
    format!("{ADMIN_NAME}@{node_id}.aegis.mesh")
}

/// The node admin, as `am-node token` shows them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminLogin {
    /// What they sign in as.
    pub name: String,
    /// Their address.
    pub address: String,
    /// The generated password, unless the admin has changed it since.
    pub password: Option<String>,
    /// Made just now.
    pub created: bool,
}

/// The archives this node keeps.
#[derive(Debug)]
pub struct Vault {
    dir: Option<PathBuf>,
    index: RwLock<Vec<Kept>>,
    // In memory only (no state folder): archive bytes by identity id.
    mem: RwLock<std::collections::BTreeMap<String, Vec<u8>>>,
}

impl Vault {
    /// A vault kept in memory only.
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            dir: None,
            index: RwLock::new(Vec::new()),
            mem: RwLock::default(),
        }
    }

    /// The vault in `state_dir`.
    ///
    /// # Errors
    /// The folder cannot be made, or the index cannot be read.
    pub fn open(state_dir: &Path) -> Result<Self, HostError> {
        let dir = state_dir.join(DIR);
        std::fs::create_dir_all(&dir)?;
        restrict(&dir, 0o700);
        let v = Self {
            dir: Some(dir),
            index: RwLock::new(Vec::new()),
            mem: RwLock::default(),
        };
        v.read_index()?;
        Ok(v)
    }

    // The index as saved (another process, `am-node token`, may have changed it), or as
    // held in memory.
    fn read_index(&self) -> Result<Vec<Kept>, HostError> {
        let Some(dir) = &self.dir else {
            return Ok(self.index.read().expect("lock").clone());
        };
        let path = dir.join(INDEX);
        match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| HostError::Config(format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e.into()),
        }
    }

    fn index(&self) -> Vec<Kept> {
        self.read_index().unwrap_or_else(|e| {
            tracing::warn!(error = %e, "could not read the archive index");
            Vec::new()
        })
    }

    /// Keep a person's sealed archive (replacing an earlier copy).
    ///
    /// # Errors
    /// The file cannot be written.
    pub fn keep(&self, entry: Kept, archive: &[u8]) -> Result<(), HostError> {
        let _w = self.index.write().expect("lock");
        let mut idx = self.read_index()?;
        match &self.dir {
            Some(dir) => {
                let path = dir.join(format!("{}.aegis", entry.identity_id));
                write_private(&path, archive)?;
            }
            None => {
                self.mem
                    .write()
                    .expect("lock")
                    .insert(entry.identity_id.clone(), archive.to_vec());
            }
        }
        let node_admin = entry.node_admin
            || idx
                .iter()
                .any(|k| k.identity_id == entry.identity_id && k.node_admin);
        idx.retain(|k| k.identity_id != entry.identity_id);
        idx.push(Kept {
            node_admin,
            ..entry
        });
        self.save(&idx)?;
        if self.dir.is_none() {
            drop(_w);
            *self.index.write().expect("lock") = idx;
        }
        Ok(())
    }

    /// The person a sign-in name means, with their archive: `admin`, a handle
    /// (`bob.smith-123456`) or an address. Case is ignored.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<(Kept, Vec<u8>)> {
        let n = name.trim().to_ascii_lowercase();
        let handle = n.split_once('@').map_or(n.as_str(), |(local, _)| local);
        let k = self.index().into_iter().find(|k| {
            if handle == ADMIN_NAME {
                k.node_admin
            } else {
                !k.node_admin && k.handle == handle
            }
        })?;
        let bytes = self.read(&k.identity_id)?;
        Some((k, bytes))
    }

    /// Whether this node keeps the archive of `identity_id`.
    #[must_use]
    pub fn has(&self, identity_id: &str) -> bool {
        self.get(identity_id).is_some()
    }

    /// The entry for `identity_id`.
    #[must_use]
    pub fn get(&self, identity_id: &str) -> Option<Kept> {
        self.index()
            .into_iter()
            .find(|k| k.identity_id == identity_id)
    }

    /// The node admin, if made.
    #[must_use]
    pub fn admin(&self) -> Option<Kept> {
        self.index().into_iter().find(|k| k.node_admin)
    }

    /// Whether a person is the node's own admin.
    #[must_use]
    pub fn is_node_admin(&self, identity_id: &str) -> bool {
        self.get(identity_id).is_some_and(|k| k.node_admin)
    }

    /// Forget a person's archive. The node admin is never forgotten. Returns whether
    /// there was one.
    ///
    /// # Errors
    /// [`HostError::Refused`] for the node admin.
    pub fn forget(&self, identity_id: &str) -> Result<bool, HostError> {
        let _w = self.index.write().expect("lock");
        let mut idx = self.read_index()?;
        if idx
            .iter()
            .any(|k| k.identity_id == identity_id && k.node_admin)
        {
            return Err(HostError::Refused(
                "the node's own admin cannot be forgotten".into(),
            ));
        }
        let before = idx.len();
        idx.retain(|k| k.identity_id != identity_id);
        if before == idx.len() {
            return Ok(false);
        }
        match &self.dir {
            Some(dir) => {
                let _ = std::fs::remove_file(dir.join(format!("{identity_id}.aegis")));
            }
            None => {
                self.mem.write().expect("lock").remove(identity_id);
            }
        }
        self.save(&idx)?;
        if self.dir.is_none() {
            drop(_w);
            *self.index.write().expect("lock") = idx;
        }
        Ok(true)
    }

    /// Make the node admin if there is none yet: a new identity with the handle
    /// `admin-NNNNNN`, sealed under a generated password. Blocks for the key derivation
    /// (about a second). Returns how they sign in.
    ///
    /// # Errors
    /// The archive cannot be made or written.
    pub fn ensure_admin(&self, node_id: &str) -> Result<AdminLogin, HostError> {
        if self.admin().is_some() {
            return Ok(AdminLogin {
                name: ADMIN_NAME.into(),
                address: admin_address(node_id),
                password: self.admin_password(),
                created: false,
            });
        }
        let password = generate_password();
        let now = u32::try_from(util::now_ms() / 60_000).unwrap_or(u32::MAX);
        let (contents, _card) = Contents::create(ADMIN_NAME, now)
            .map_err(|e| HostError::Refused(format!("admin identity: {e}")))?;
        let sealed = archive::seal(&contents, password.as_bytes(), false, KdfParams::default())
            .map_err(|e| HostError::Refused(format!("admin archive: {e}")))?;
        self.keep(
            Kept {
                identity_id: util::hex(&contents.identity.identity_id().0),
                handle: contents.identity.handle().as_str().to_string(),
                node_admin: true,
            },
            &sealed,
        )?;
        self.set_admin_password(Some(&password))?;
        tracing::info!("node admin made: run `am-node token` to see how to sign in");
        Ok(AdminLogin {
            name: ADMIN_NAME.into(),
            address: admin_address(node_id),
            password: Some(password),
            created: true,
        })
    }

    /// The node admin's generated password, unless they changed it.
    #[must_use]
    pub fn admin_password(&self) -> Option<String> {
        let dir = self.dir.as_ref()?;
        std::fs::read_to_string(dir.join(ADMIN_PASSWORD))
            .ok()
            .map(|s| s.trim().to_string())
    }

    /// Keep the generated admin password, or forget it (`None`, when the admin chose
    /// their own).
    ///
    /// # Errors
    /// The file cannot be written.
    pub fn set_admin_password(&self, password: Option<&str>) -> Result<(), HostError> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let path = dir.join(ADMIN_PASSWORD);
        match password {
            Some(p) => write_private(&path, format!("{p}\n").as_bytes()),
            None => match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                _ => Ok(()),
            },
        }
    }

    /// Every person whose archive is kept here.
    #[must_use]
    pub fn list(&self) -> Vec<Kept> {
        self.index()
    }

    fn read(&self, identity_id: &str) -> Option<Vec<u8>> {
        match &self.dir {
            Some(dir) => std::fs::read(dir.join(format!("{identity_id}.aegis"))).ok(),
            None => self.mem.read().expect("lock").get(identity_id).cloned(),
        }
    }

    fn save(&self, idx: &[Kept]) -> Result<(), HostError> {
        let Some(dir) = &self.dir else { return Ok(()) };
        let b = serde_json::to_vec_pretty(idx).map_err(std::io::Error::other)?;
        write_private(&dir.join(INDEX), &b)
    }
}

/// Make the node admin in `state_dir` if there is none yet (see [`Vault::ensure_admin`]),
/// for `am-node token`.
///
/// # Errors
/// The state folder, node key or archive cannot be read or written.
pub fn ensure_admin_in(state_dir: &Path) -> Result<AdminLogin, HostError> {
    std::fs::create_dir_all(state_dir)?;
    let key = crate::identity::load_or_create(state_dir)?;
    Vault::open(state_dir)?.ensure_admin(&util::hex(&key.node_id()))
}

/// A password of 16 letters and digits from an unambiguous alphabet, in groups of four
/// (`k7mp-2qd9-tfhw-b3rx`): 80 bits.
#[must_use]
pub fn generate_password() -> String {
    const A: &[u8] = b"23456789abcdefghjkmnpqrstuvwxyz";
    let mut out = String::with_capacity(19);
    let mut n = 0;
    while n < 16 {
        let [b] = util::random_bytes::<1>();
        // 31 symbols: reject 248.. so each is equally likely.
        if usize::from(b) >= A.len() * 8 {
            continue;
        }
        if n > 0 && n % 4 == 0 {
            out.push('-');
        }
        out.push(char::from(A[usize::from(b) % A.len()]));
        n += 1;
    }
    out
}

pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), HostError> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    restrict(&tmp, 0o600);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(unix)]
fn restrict(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn restrict(_path: &Path, _mode: u32) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_look_right() {
        let p = generate_password();
        assert_eq!(p.len(), 19);
        assert_eq!(p.matches('-').count(), 3);
        assert_ne!(p, generate_password());
    }

    #[test]
    fn kept_archives_are_found_by_name() {
        let dir = std::env::temp_dir().join(format!(
            "am-vault-{}",
            util::hex(&util::random_bytes::<6>())
        ));
        let v = Vault::open(&dir).unwrap();
        let bob = Kept {
            identity_id: "11".repeat(16),
            handle: "bob.smith-123456".into(),
            node_admin: false,
        };
        v.keep(bob.clone(), b"sealed").unwrap();
        let adm = Kept {
            identity_id: "22".repeat(16),
            handle: "admin-000001".into(),
            node_admin: true,
        };
        v.keep(adm.clone(), b"admin").unwrap();
        let v = Vault::open(&dir).unwrap();
        assert_eq!(
            v.find("Bob.Smith-123456").unwrap(),
            (bob.clone(), b"sealed".to_vec())
        );
        assert_eq!(v.find("bob.smith-123456@user.aegis.mesh").unwrap().0, bob);
        assert_eq!(v.find("admin").unwrap().0, adm);
        assert_eq!(v.find("admin@abcd.aegis.mesh").unwrap().0, adm);
        // The admin's own handle does not sign in: only `admin` does.
        assert!(v.find("admin-000001").is_none());
        assert!(v.find("nobody-000000").is_none());
        assert!(v.forget(&adm.identity_id).is_err());
        assert!(v.forget(&bob.identity_id).unwrap());
        assert!(v.find("bob.smith-123456").is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
