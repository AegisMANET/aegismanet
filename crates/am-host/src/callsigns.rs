//! The amateur callsigns people declared on their profile at this node, by identity id.
//!
//! A person's callsign is their own declaration that they hold an amateur licence; the
//! node does not check it. It labels the messages they write here (see
//! [`crate::message::MessageRecord::label`]), so that relays know they are not carried
//! for someone without a licence. It stays at this node.
//!
//! This is the only place a callsign is entered. The station sends its operator's
//! callsign on air: `[operator] person` in the configuration says whose that is, and
//! `[operator] callsign` follows it (see [`crate::Node::set_person_callsign`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use crate::error::HostError;

const FILE: &str = "callsigns.json";

/// Callsigns by identity id.
#[derive(Debug, Default)]
pub struct Callsigns {
    path: Option<PathBuf>,
    calls: RwLock<BTreeMap<String, String>>,
}

impl Callsigns {
    /// The callsigns saved in `state_dir`.
    ///
    /// # Errors
    /// The file exists but cannot be read or parsed.
    pub fn load(state_dir: &Path) -> Result<Self, HostError> {
        let path = state_dir.join(FILE);
        let calls = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| HostError::Config(format!("{}: {e}", path.display())))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path: Some(path),
            calls: RwLock::new(calls),
        })
    }

    /// A person's callsign, if they declared one.
    #[must_use]
    pub fn get(&self, identity_id: &str) -> Option<String> {
        self.calls.read().expect("lock").get(identity_id).cloned()
    }

    /// Record a person's callsign, or with `None` remove it. Returns it as stored.
    ///
    /// # Errors
    /// Not a callsign, or the file cannot be written; nothing is changed then.
    pub fn set(
        &self,
        identity_id: &str,
        callsign: Option<&str>,
    ) -> Result<Option<String>, HostError> {
        let call = callsign
            .map(crate::config::normalise_callsign)
            .transpose()?;
        let mut calls = self.calls.write().expect("lock");
        if calls.get(identity_id) == call.as_ref() {
            return Ok(call);
        }
        let mut new = calls.clone();
        match &call {
            Some(c) => new.insert(identity_id.to_string(), c.clone()),
            None => new.remove(identity_id),
        };
        if let Some(path) = &self.path {
            let b = serde_json::to_vec_pretty(&new).map_err(std::io::Error::other)?;
            let tmp = path.with_extension("json.tmp");
            std::fs::write(&tmp, b)?;
            std::fs::rename(&tmp, path)?;
        }
        *calls = new;
        Ok(call)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_and_loaded() {
        let dir = std::env::temp_dir().join(format!(
            "am-callsigns-{}",
            crate::util::hex(&crate::util::random_bytes::<6>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let c = Callsigns::load(&dir).unwrap();
        assert_eq!(c.set("aa", Some(" n0call ")).unwrap().unwrap(), "N0CALL");
        c.set("bb", Some("N0CALL/P")).unwrap();
        c.set("bb", None).unwrap();
        assert!(c.set("aa", Some("no")).is_err());
        let c = Callsigns::load(&dir).unwrap();
        assert_eq!(c.get("aa").as_deref(), Some("N0CALL"));
        assert_eq!(c.get("bb"), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
