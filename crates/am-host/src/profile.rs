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
    /// The profile with the same licence state in the other mesh mode, which declaring
    /// or ending an emergency switches to (see [`ProfileSet::for_mode`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterpart: Option<String>,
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

    /// Carrier classes this profile permits for transmission that `other` does not.
    #[must_use]
    pub fn lost_in(&self, other: &Self) -> Vec<CarrierClass> {
        CarrierClass::ALL
            .iter()
            .copied()
            .filter(|&c| self.legal_rule(c).permitted && !other.legal_rule(c).permitted)
            .collect()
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

const BUILTIN: [&str; 4] = [
    include_str!("../profiles/unlicensed.toml"),
    include_str!("../profiles/licensed.toml"),
    include_str!("../profiles/emergency.toml"),
    include_str!("../profiles/licensed-emergency.toml"),
];

/// The built-in profile for a mesh mode and licence state, used when a profile names no
/// usable counterpart.
#[must_use]
pub const fn builtin_id(mode: MeshMode, licensed: bool) -> &'static str {
    match (mode, licensed) {
        (MeshMode::Normal, false) => "unlicensed",
        (MeshMode::Normal, true) => "licensed",
        (MeshMode::Emergency, false) => "emergency",
        (MeshMode::Emergency, true) => "licensed-emergency",
    }
}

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

    /// The profile to run in `mode` when `from` is active, keeping its licence state:
    /// `from` itself if it is already in that mode, else its `counterpart` if that is in
    /// `mode` with the same licence requirement, else the built-in for the pair. Declaring
    /// an emergency from `licensed` gives `licensed-emergency`, from `unlicensed` gives
    /// `emergency`, so a licensed operator keeps amateur links.
    #[must_use]
    pub fn for_mode(&self, from: &ModeProfile, mode: MeshMode) -> Option<&ModeProfile> {
        if from.mesh_mode == mode {
            return self.get(&from.id);
        }
        let fits =
            |p: &&ModeProfile| p.mesh_mode == mode && p.requires_licence == from.requires_licence;
        from.counterpart
            .as_deref()
            .and_then(|id| self.get(id))
            .filter(fits)
            .or_else(|| {
                self.get(builtin_id(mode, from.requires_licence))
                    .filter(fits)
            })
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
    fn licensed_emergency_keeps_amateur_links() {
        let set = ProfileSet::builtin();
        let p = set.get("licensed-emergency").unwrap();
        assert_eq!(p.mesh_mode, MeshMode::Emergency);
        assert!(p.requires_licence);
        let ham = p.legal_rule(CarrierClass::Amateur);
        assert!(ham.permitted && ham.requires_licence);
        assert!(!ham.allows_encrypted && ham.allows_public_broadcast);
    }

    #[test]
    fn mode_toggle_keeps_licence_state() {
        let set = ProfileSet::builtin();
        let pick = |from: &str, mode| {
            set.for_mode(set.get(from).unwrap(), mode)
                .unwrap()
                .id
                .as_str()
        };
        assert_eq!(pick("unlicensed", MeshMode::Emergency), "emergency");
        assert_eq!(pick("licensed", MeshMode::Emergency), "licensed-emergency");
        assert_eq!(pick("emergency", MeshMode::Normal), "unlicensed");
        assert_eq!(pick("licensed-emergency", MeshMode::Normal), "licensed");
        assert_eq!(pick("licensed", MeshMode::Normal), "licensed");
    }

    #[test]
    fn emergency_never_reduces_transmitting_links() {
        let set = ProfileSet::builtin();
        for p in set.iter().filter(|p| p.mesh_mode == MeshMode::Normal) {
            let e = set.for_mode(p, MeshMode::Emergency).unwrap();
            assert!(
                p.lost_in(e).is_empty(),
                "{} -> {}: {:?}",
                p.id,
                e.id,
                p.lost_in(e)
            );
            for c in CarrierClass::ALL {
                let (n, m) = (p.legal_rule(c), e.legal_rule(c));
                assert!(
                    !n.allows_public_broadcast || m.allows_public_broadcast,
                    "{c:?}"
                );
                assert!(
                    m.duty_cycle_cap_permille >= n.duty_cycle_cap_permille,
                    "{c:?}"
                );
            }
        }
    }

    #[test]
    fn bad_counterpart_falls_back_to_builtin() {
        let mut set = ProfileSet::builtin();
        // A licensed profile pointing at a licence-free emergency profile would drop
        // amateur links; the counterpart is ignored for the built-in pair.
        let t = "id='club'\ntitle='x'\nrequires_licence=true\ncounterpart='emergency'\n";
        set.insert(ModeProfile::from_toml(t).unwrap());
        let club = set.get("club").unwrap();
        let e = set.for_mode(club, MeshMode::Emergency).unwrap();
        assert_eq!(e.id, "licensed-emergency");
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
