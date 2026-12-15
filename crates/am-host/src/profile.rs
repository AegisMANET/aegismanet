//! Mode profiles: pluggable tables of legal rules and routing preferences, one per
//! operating mode (for example licence-free, licensed amateur, emergency provisions).
//!
//! A profile is data, loaded from TOML. The `legal` table uses the field names of
//! `dtn_core::law::LegalRule` per carrier class, and `routing` is passed unread to the
//! forwarder, so the routing work can change its matrix format without touching the
//! host. Built-in profiles can be overridden or extended by files in a profiles
//! directory. Switching profile at run time recomputes every link's envelope.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::caps::CarrierClass;
use crate::error::HostError;

/// Mesh mode, from docs/design/message-classes-and-addressing.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MeshMode {
    /// Ordinary day.
    #[default]
    Normal,
    /// Declared or locally detected emergency.
    Emergency,
}

/// What the law permits on one carrier class in this profile. Missing fields take the
/// most restrictive value; a missing class is not permitted at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegalRule {
    /// The carrier may be used for transmission at all.
    #[serde(default)]
    pub permitted: bool,
    /// The operator must hold an amateur licence.
    #[serde(default)]
    pub requires_licence: bool,
    /// Encrypted payloads may cross it.
    #[serde(default)]
    pub allows_encrypted: bool,
    /// One-way public broadcasts may cross it.
    #[serde(default)]
    pub allows_public_broadcast: bool,
    /// Duty-cycle cap in permille (1000 = none beyond what the link reports).
    #[serde(default = "full_duty")]
    pub duty_cycle_cap_permille: u16,
}

const fn full_duty() -> u16 {
    1000
}

impl LegalRule {
    /// Nothing permitted.
    pub const DENY: Self = Self {
        permitted: false,
        requires_licence: false,
        allows_encrypted: false,
        allows_public_broadcast: false,
        duty_cycle_cap_permille: 0,
    };
}

/// One operating mode.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModeProfile {
    /// Stable identifier, for example `unlicensed`.
    pub id: String,
    /// Short display name.
    pub title: String,
    /// One-line description.
    #[serde(default)]
    pub description: String,
    /// Mesh mode this profile runs in.
    #[serde(default)]
    pub mesh_mode: MeshMode,
    /// Activation needs amateur mode: a callsign and a licence self-declaration.
    #[serde(default)]
    pub requires_licence: bool,
    /// Legal rules keyed by carrier class (`internet`, `amateur`, ...).
    #[serde(default)]
    pub legal: BTreeMap<String, LegalRule>,
    /// Routing preferences, opaque to the host; read by the forwarder.
    #[serde(default)]
    pub routing: toml::Table,
}

impl ModeProfile {
    /// The legal rule for a carrier class (deny if the profile does not list it).
    #[must_use]
    pub fn legal_rule(&self, carrier: CarrierClass) -> LegalRule {
        self.legal
            .get(carrier.key())
            .copied()
            .unwrap_or(LegalRule::DENY)
    }

    /// Parse a profile from TOML.
    ///
    /// # Errors
    /// Parse errors, or a legal table keyed by an unknown carrier class.
    pub fn from_toml(text: &str) -> Result<Self, HostError> {
        let p: Self = toml::from_str(text)?;
        for key in p.legal.keys() {
            if !CarrierClass::ALL.iter().any(|c| c.key() == key) {
                return Err(HostError::Config(format!(
                    "profile {}: unknown carrier class '{key}' in [legal]",
                    p.id
                )));
            }
        }
        Ok(p)
    }
}

const BUILTIN: [&str; 3] = [
    include_str!("../profiles/unlicensed.toml"),
    include_str!("../profiles/licensed.toml"),
    include_str!("../profiles/emergency.toml"),
];

/// The profiles available to a node.
#[derive(Debug, Clone, Default)]
pub struct ProfileSet {
    profiles: BTreeMap<String, ModeProfile>,
}

impl ProfileSet {
    /// The built-in profiles.
    ///
    /// # Panics
    /// If a built-in profile does not parse (a build defect, caught by tests).
    #[must_use]
    pub fn builtin() -> Self {
        let mut set = Self::default();
        for text in BUILTIN {
            set.insert(ModeProfile::from_toml(text).expect("built-in profile parses"));
        }
        set
    }

    /// Built-ins plus every `*.toml` in `dir`; a file with a built-in's id replaces it.
    ///
    /// # Errors
    /// I/O or parse errors.
    pub fn load(dir: Option<&Path>) -> Result<Self, HostError> {
        let mut set = Self::builtin();
        if let Some(dir) = dir {
            for entry in std::fs::read_dir(dir)? {
                let path = entry?.path();
                if path.extension().is_some_and(|e| e == "toml") {
                    let p = ModeProfile::from_toml(&std::fs::read_to_string(&path)?)
                        .map_err(|e| HostError::Config(format!("{}: {e}", path.display())))?;
                    set.insert(p);
                }
            }
        }
        Ok(set)
    }

    /// Add or replace a profile.
    pub fn insert(&mut self, p: ModeProfile) {
        self.profiles.insert(p.id.clone(), p);
    }

    /// Look up a profile.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&ModeProfile> {
        self.profiles.get(id)
    }

    /// All profiles, by id.
    pub fn iter(&self) -> impl Iterator<Item = &ModeProfile> {
        self.profiles.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_parse() {
        let set = ProfileSet::builtin();
        let free = set.get("unlicensed").unwrap();
        assert!(!free.legal_rule(CarrierClass::Amateur).permitted);
        assert!(free.legal_rule(CarrierClass::Proximity).allows_encrypted);
        let ham = set.get("licensed").unwrap();
        assert!(ham.requires_licence);
        assert!(!ham.legal_rule(CarrierClass::Amateur).allows_encrypted);
        assert_eq!(set.get("emergency").unwrap().mesh_mode, MeshMode::Emergency);
    }

    #[test]
    fn unknown_carrier_rejected() {
        let t = "id='x'\ntitle='x'\n[legal.pigeon]\npermitted=true\n";
        assert!(ModeProfile::from_toml(t).is_err());
    }

    #[test]
    fn missing_fields_restrictive() {
        let t = "id='x'\ntitle='x'\n[legal.internet]\npermitted=true\n";
        let p = ModeProfile::from_toml(t).unwrap();
        let r = p.legal_rule(CarrierClass::Internet);
        assert!(r.permitted && !r.allows_encrypted && !r.allows_public_broadcast);
        assert!(!p.legal_rule(CarrierClass::Wired).permitted);
    }
}
