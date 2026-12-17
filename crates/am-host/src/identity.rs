//! The node's identity: an Ed25519 key kept in `node-key` in the state folder (hex seed,
//! owner-only). The node id is the first 16 bytes of the public key (see
//! [`am_crypto::NodeKey`]), so anything the node signs carries its id with it.
//!
//! Older installs had a random id in `node-id`. When a key is first created that id is
//! replaced, because a random id cannot be bound to a key; the new id is written to
//! `node-id` too, for people and scripts that read it.

use std::path::Path;

pub use am_crypto::NodeKey;

use crate::error::HostError;
use crate::util;
use crate::vault::write_private;

const KEY_FILE: &str = "node-key";
const ID_FILE: &str = "node-id";

/// Load the node key from `dir` without creating one: `None` before the node first ran.
///
/// # Errors
/// The key file exists but does not hold a 64-digit hex seed, or I/O failure.
pub fn load(dir: &Path) -> Result<Option<NodeKey>, HostError> {
    let path = dir.join(KEY_FILE);
    match std::fs::read_to_string(&path) {
        Ok(s) => util::unhex::<32>(s.trim())
            .map(|seed| Some(NodeKey::from_seed(&seed)))
            .ok_or_else(|| {
                HostError::Config(format!(
                    "{} does not hold a 64-digit hex key",
                    path.display()
                ))
            }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Load the node key from `dir`, creating it on first use.
///
/// # Errors
/// The key file exists but does not hold a 64-digit hex seed, or I/O failure.
pub fn load_or_create(dir: &Path) -> Result<NodeKey, HostError> {
    let key = if let Some(k) = load(dir)? {
        k
    } else {
        std::fs::create_dir_all(dir)?;
        let key = NodeKey::from_seed(&util::random_bytes::<32>());
        write_private(&dir.join(KEY_FILE), util::hex(&key.seed()).as_bytes())?;
        key
    };
    let id = util::hex(&key.node_id());
    let id_path = dir.join(ID_FILE);
    let old = std::fs::read_to_string(&id_path).ok();
    if old.as_deref().map(str::trim) != Some(id.as_str()) {
        if let Some(old) = old {
            tracing::warn!(old = %old.trim(), new = %id, "node id is now derived from the node key");
        }
        std::fs::write(&id_path, &id)?;
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_created_once_and_replaces_random_id() {
        let d = std::env::temp_dir().join(format!(
            "am-identity-{}",
            util::hex(&util::random_bytes::<8>())
        ));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(ID_FILE), "00112233445566778899aabbccddeeff").unwrap();
        assert!(load(&d).unwrap().is_none());
        let a = load_or_create(&d).unwrap();
        assert_eq!(load(&d).unwrap().unwrap().public(), a.public());
        let b = load_or_create(&d).unwrap();
        assert_eq!(a.public(), b.public());
        let id = std::fs::read_to_string(d.join(ID_FILE)).unwrap();
        assert_eq!(id, util::hex(&a.node_id()));
        std::fs::write(d.join(KEY_FILE), "nope").unwrap();
        assert!(load_or_create(&d).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
