//! Operator transmit controls (issue 72): radio silence for the whole node and
//! receive-only for single links. Both take effect at once (the link's envelope stops
//! transmission and its queue is emptied) and are kept in the state directory, so a
//! restart does not put a silenced node back on the air.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::caps::{CarrierClass, LinkCapabilities};
use crate::driver::LinkId;

const FILE: &str = "radio-controls.json";

/// Why the operator stopped transmission on a link, as the envelope reports it.
pub const SILENCE_REASON: &str = "radio silence (operator)";
/// See [`SILENCE_REASON`].
pub const RECEIVE_ONLY_REASON: &str = "receive only (operator)";

/// The operator's transmit controls.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadioControls {
    /// No radio link transmits.
    #[serde(default)]
    pub silence: bool,
    /// Links set to receive only, by id (radio or not).
    #[serde(default)]
    pub receive_only: BTreeSet<LinkId>,
}

/// Whether a link puts anything on the air: licence-free, amateur and proximity
/// carriers, and any link that reports frequencies.
#[must_use]
pub fn is_radio(caps: &LinkCapabilities) -> bool {
    !caps.frequencies.is_empty()
        || matches!(
            caps.carrier,
            CarrierClass::LicenceFree | CarrierClass::Amateur | CarrierClass::Proximity
        )
}

impl RadioControls {
    /// The controls saved in `dir`; none if there is no file. A file that cannot be
    /// read is taken as radio silence: the operator wanted something stopped.
    #[must_use]
    pub fn load(dir: &Path) -> Self {
        let path = dir.join(FILE);
        match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
                tracing::warn!(path = %path.display(), error = %e, "unreadable radio controls: keeping radio silence");
                Self {
                    silence: true,
                    receive_only: BTreeSet::new(),
                }
            }),
            Err(_) => Self::default(),
        }
    }

    /// Save to `dir`.
    ///
    /// # Errors
    /// The file could not be written.
    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        let path = dir.join(FILE);
        let tmp = dir.join(format!("{FILE}.tmp"));
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&tmp, path)
    }

    /// Why the operator holds `link` off the air, if they do.
    #[must_use]
    pub fn holds(&self, link: &str, caps: &LinkCapabilities) -> Option<&'static str> {
        if self.receive_only.contains(link) {
            Some(RECEIVE_ONLY_REASON)
        } else if self.silence && is_radio(caps) {
            Some(SILENCE_REASON)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controls_survive_a_restart_and_a_bad_file_means_silence() {
        let d = std::env::temp_dir().join(format!(
            "am-radio-controls-{}",
            crate::util::hex(&crate::util::random_bytes::<6>())
        ));
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(RadioControls::load(&d), RadioControls::default());
        let mut c = RadioControls::default();
        c.receive_only.insert("kiss0".into());
        c.save(&d).unwrap();
        assert_eq!(RadioControls::load(&d), c);
        std::fs::write(d.join(FILE), "{").unwrap();
        assert!(RadioControls::load(&d).silence);
        let _ = std::fs::remove_dir_all(&d);
    }
}
