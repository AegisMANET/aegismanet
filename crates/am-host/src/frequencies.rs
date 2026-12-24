//! Frequency tables: the ranges each mode profile lets attached radios transmit in, with
//! the power limit of each.
//!
//! Every profile starts from the Aegis frequency plan (`frequency-plan.toml`, from the
//! project's band plan). The operator cannot edit a plan row, but can switch it on or
//! off, and can add rows of their own; both are kept per profile under
//! `[mode.frequencies.<profile>]` in the configuration file ([`ProfileFrequencies`]).
//! The region the operator chose (`[mode] region`, [`Region`]) decides only which plan
//! rows start switched on. Until there is one, the only licence-free row that does is
//! the worldwide 2.4 GHz band.
//! A profile's table lists only the carrier classes the profile permits.
//!
//! The table is a set of defaults the operator can change, not a limit of its own: any
//! range can be added. A radio whose driver configuration lists its own segments
//! (`allowed`, `allowed_unattended`) uses those instead ([`RadioSegments`]).
//!
//! **Power limits are for the operator to follow.** No driver can read or set a radio's
//! output power today, so nothing here compares against them.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::caps::{CarrierClass, FrequencyRange, InterfaceKind, LinkCapabilities};
use crate::error::HostError;
use crate::profile::ModeProfile;

/// Longest name of a user row, in characters.
pub const NAME_MAX: usize = 40;

/// Most user rows in one profile's table.
pub const USER_ROWS_MAX: usize = 200;

/// Where a power limit is measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PowerBasis {
    /// At the transmitter's output.
    #[default]
    Conducted,
    /// Radiated, relative to a dipole.
    Erp,
    /// Radiated, relative to an isotropic antenna.
    Eirp,
}

/// Where the node operates, as the operator chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Region {
    /// Europe: the countries that follow the CEPT recommendations.
    Cept,
    /// The Americas.
    Americas,
}

impl Region {
    /// Every region, with its name for people.
    pub const ALL: [(Self, &'static str); 2] =
        [(Self::Cept, "Europe (CEPT)"), (Self::Americas, "Americas")];
}

/// Who wrote a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    /// The Aegis frequency plan.
    Aegis,
    /// The operator.
    User,
}

const fn yes() -> bool {
    true
}
#[allow(clippy::trivially_copy_pass_by_ref)] // serde's signature
const fn is_conducted(b: &PowerBasis) -> bool {
    matches!(b, PowerBasis::Conducted)
}

/// One frequency range and its limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Band {
    /// What the operator calls it.
    pub name: String,
    /// `amateur` or `licence-free`: the kind of link that may use it.
    pub carrier: CarrierClass,
    /// Lowest frequency.
    pub low_hz: u64,
    /// Highest frequency.
    pub high_hz: u64,
    /// In use.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Amateur links may use it in unattended operation too. Licence-free links do not
    /// depend on attended or unattended operation.
    #[serde(default)]
    pub unattended: bool,
    /// Power limit in milliwatts; `None`: not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power_mw: Option<u64>,
    /// Power limit in unattended operation, where it differs from `power_mw`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unattended_power_mw: Option<u64>,
    /// Where the power limits are measured.
    #[serde(default, skip_serializing_if = "is_conducted")]
    pub power_basis: PowerBasis,
}

impl Band {
    /// Check a row the operator wrote.
    ///
    /// # Errors
    /// What is wrong, naming the row.
    pub fn validate(&self) -> Result<(), String> {
        let n = self.name.trim();
        if n.is_empty() || n.chars().count() > NAME_MAX || n.chars().any(char::is_control) {
            return Err(format!(
                "frequency range '{n}': give it a name of 1 to {NAME_MAX} characters"
            ));
        }
        if !matches!(
            self.carrier,
            CarrierClass::Amateur | CarrierClass::LicenceFree
        ) {
            return Err(format!(
                "frequency range '{n}': the carrier is amateur or licence-free"
            ));
        }
        if self.low_hz == 0 || self.low_hz >= self.high_hz {
            return Err(format!(
                "frequency range '{n}': the lowest frequency must be above 0 and below the highest"
            ));
        }
        if self.power_mw == Some(0) || self.unattended_power_mw == Some(0) {
            return Err(format!(
                "frequency range '{n}': a power limit is above 0; leave it out if there is none"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct PlanBand {
    id: String,
    #[serde(default)]
    regions: Vec<Region>,
    #[serde(default)]
    note: String,
    name: String,
    carrier: CarrierClass,
    low_hz: u64,
    high_hz: u64,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    unattended: bool,
    power_mw: Option<u64>,
    unattended_power_mw: Option<u64>,
    #[serde(default)]
    power_basis: PowerBasis,
}

#[derive(Debug, Deserialize)]
struct PlanFile {
    range: Vec<PlanBand>,
}

/// The Aegis frequency plan.
fn plan() -> &'static [PlanBand] {
    static PLAN: OnceLock<Vec<PlanBand>> = OnceLock::new();
    PLAN.get_or_init(|| {
        toml::from_str::<PlanFile>(include_str!("../frequency-plan.toml"))
            .expect("built-in frequency plan parses")
            .range
    })
}

/// The operator's changes to one profile's table (`[mode.frequencies.<profile>]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileFrequencies {
    /// Aegis plan rows the operator switched on or off, by row id. A row not listed
    /// follows the plan and the region; a row listed stays as it is when the region
    /// changes. Ids this version does not know are ignored.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub aegis: BTreeMap<String, bool>,
    /// The operator's own rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user: Vec<Band>,
}

impl ProfileFrequencies {
    /// Nothing changed from the plan.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.aegis.is_empty() && self.user.is_empty()
    }

    /// Check the operator's rows.
    ///
    /// # Errors
    /// The first bad row, or too many.
    pub fn validate(&self) -> Result<(), String> {
        if self.user.len() > USER_ROWS_MAX {
            return Err(format!("at most {USER_ROWS_MAX} frequency ranges"));
        }
        self.user.iter().try_for_each(Band::validate)
    }

    /// Checked and tidied for storing: names trimmed.
    ///
    /// # Errors
    /// A bad row, or a plan row id that does not exist.
    pub fn normalised(mut self) -> Result<Self, HostError> {
        self.validate().map_err(HostError::Refused)?;
        for b in &mut self.user {
            b.name = b.name.trim().to_string();
        }
        for id in self.aegis.keys() {
            if !plan().iter().any(|p| p.id == *id) {
                return Err(HostError::Refused(format!(
                    "the Aegis frequency plan has no range '{id}'"
                )));
            }
        }
        Ok(self)
    }
}

/// One row of a profile's table, as the operator sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Row {
    /// Where it came from.
    pub source: Source,
    /// The plan row's id; none for a user row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// The range.
    #[serde(flatten)]
    pub band: Band,
    /// The plan's remark.
    pub note: String,
    /// Plan rows: how the plan has it, before the region and the operator's choice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_enabled: Option<bool>,
    /// Plan rows: the regions it starts switched on in; empty: any.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub regions: Vec<Region>,
    /// Plan rows: the operator's own choice, if they made one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub choice: Option<bool>,
}

/// The whole table of `profile`: the plan's rows, then the operator's.
#[must_use]
pub fn table(
    profile: &ModeProfile,
    region: Option<Region>,
    changes: Option<&ProfileFrequencies>,
) -> Vec<Row> {
    let choice = |id: &str| changes.and_then(|c| c.aegis.get(id).copied());
    let here =
        |p: &PlanBand| p.regions.is_empty() || region.is_some_and(|r| p.regions.contains(&r));
    let aegis = plan().iter().map(|p| Row {
        source: Source::Aegis,
        id: Some(p.id.clone()),
        band: Band {
            name: p.name.clone(),
            carrier: p.carrier,
            low_hz: p.low_hz,
            high_hz: p.high_hz,
            enabled: choice(&p.id).unwrap_or(p.enabled && here(p)),
            unattended: p.unattended,
            power_mw: p.power_mw,
            unattended_power_mw: p.unattended_power_mw,
            power_basis: p.power_basis,
        },
        note: p.note.clone(),
        plan_enabled: Some(p.enabled),
        regions: p.regions.clone(),
        choice: choice(&p.id),
    });
    let user = changes.into_iter().flat_map(|c| &c.user).map(|b| Row {
        source: Source::User,
        id: None,
        band: b.clone(),
        note: String::new(),
        plan_enabled: None,
        regions: Vec::new(),
        choice: None,
    });
    aegis
        .chain(user)
        .filter(|r| profile.legal_rule(r.band.carrier).permitted)
        .collect()
}

/// The ranges in use in the active profile, joined where they touch or overlap, so that
/// a signal across the edge of two rows is inside.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowedRanges {
    /// The region the operator chose.
    pub region: Option<Region>,
    /// Amateur links, attended operation.
    pub amateur: Vec<FrequencyRange>,
    /// Amateur links, unattended operation.
    pub amateur_unattended: Vec<FrequencyRange>,
    /// Licence-free links.
    pub licence_free: Vec<FrequencyRange>,
}

fn joined<'a>(bands: impl Iterator<Item = &'a Band>) -> Vec<FrequencyRange> {
    let mut v: Vec<_> = bands
        .map(|b| FrequencyRange {
            low_hz: b.low_hz,
            high_hz: b.high_hz,
        })
        .collect();
    v.sort_by_key(|r| r.low_hz);
    let mut out: Vec<FrequencyRange> = Vec::new();
    for r in v {
        match out.last_mut() {
            Some(last) if r.low_hz <= last.high_hz => last.high_hz = last.high_hz.max(r.high_hz),
            _ => out.push(r),
        }
    }
    out
}

impl AllowedRanges {
    /// The ranges of `profile`'s table that are switched on.
    #[must_use]
    pub fn new(
        profile: &ModeProfile,
        region: Option<Region>,
        changes: Option<&ProfileFrequencies>,
    ) -> Self {
        let rows = table(profile, region, changes);
        let on = |carrier| {
            rows.iter()
                .map(|r| &r.band)
                .filter(move |b| b.enabled && b.carrier == carrier)
        };
        Self {
            region,
            amateur: joined(on(CarrierClass::Amateur)),
            amateur_unattended: joined(on(CarrierClass::Amateur).filter(|b| b.unattended)),
            licence_free: joined(on(CarrierClass::LicenceFree)),
        }
    }

    /// The ranges a radio may use now: its driver's own segments where it has them, else
    /// this table's. Attended or unattended matters only to amateur radios.
    #[must_use]
    pub fn for_radio<'a>(
        &'a self,
        own: &'a RadioSegments,
        amateur: bool,
        attended: bool,
    ) -> &'a [FrequencyRange] {
        let unattended = amateur && !attended;
        if unattended && !own.allowed_unattended.is_empty() {
            &own.allowed_unattended
        } else if !own.allowed.is_empty() {
            &own.allowed
        } else if unattended {
            &self.amateur_unattended
        } else if amateur {
            &self.amateur
        } else {
            &self.licence_free
        }
    }

    /// Whether a link's configured frequency is one it may use, for attached radios on
    /// amateur or licence-free bands that report one. `None`: this table does not apply
    /// (not such a radio, or its frequency is not known).
    #[must_use]
    pub fn covers(&self, caps: &LinkCapabilities, attended: bool) -> Option<bool> {
        let amateur = match caps.carrier {
            CarrierClass::Amateur => true,
            CarrierClass::LicenceFree => false,
            _ => return None,
        };
        if caps.interface != InterfaceKind::AttachedRadio {
            return None;
        }
        let f = caps.frequencies.first()?;
        let [lo, hi] = caps.segments.signal_hz;
        let (a, b) = (
            f.low_hz.saturating_add_signed(lo),
            f.high_hz.saturating_add_signed(hi),
        );
        Some(
            self.for_radio(&caps.segments, amateur, attended)
                .iter()
                .any(|r| r.low_hz <= a && b <= r.high_hz),
        )
    }
}

/// Segments a radio's own driver configuration gives, which replace the profile's
/// frequency table for that radio.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadioSegments {
    /// Used instead of the table. Empty: the table applies.
    #[serde(default)]
    pub allowed: Vec<FrequencyRange>,
    /// Used instead of `allowed` and the table in unattended operation.
    #[serde(default)]
    pub allowed_unattended: Vec<FrequencyRange>,
    /// The occupied signal as offsets from the reported frequency, Hz.
    #[serde(default)]
    pub signal_hz: [i64; 2],
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::ProfileSet;

    fn user(low_hz: u64, high_hz: u64, unattended: bool) -> Band {
        Band {
            name: "mine".into(),
            carrier: CarrierClass::Amateur,
            low_hz,
            high_hz,
            enabled: true,
            unattended,
            power_mw: None,
            unattended_power_mw: None,
            power_basis: PowerBasis::Conducted,
        }
    }

    fn inside(v: &[FrequencyRange], hz: u64) -> bool {
        v.iter().any(|r| r.low_hz <= hz && hz <= r.high_hz)
    }

    #[test]
    fn the_plan_is_well_formed() {
        let mut ids = std::collections::HashSet::new();
        for p in plan() {
            assert!(ids.insert(&p.id), "{} twice", p.id);
        }
        let set = ProfileSet::builtin();
        for r in table(set.get("licensed").unwrap(), None, None) {
            r.band.validate().unwrap();
            assert!(r.band.carrier == CarrierClass::Amateur || !r.band.unattended);
        }
    }

    #[test]
    fn a_profile_lists_only_carriers_it_permits() {
        let set = ProfileSet::builtin();
        let free = AllowedRanges::new(set.get("unlicensed").unwrap(), Some(Region::Cept), None);
        assert!(free.amateur.is_empty() && inside(&free.licence_free, 869_525_000));
        let ham = AllowedRanges::new(set.get("licensed").unwrap(), None, None);
        assert!(inside(&ham.amateur, 7_050_000) && !inside(&ham.amateur_unattended, 7_050_000));
        assert!(inside(&ham.amateur_unattended, 14_105_000));
        assert!(!inside(&ham.amateur, 437_000_000), "off by default");
    }

    #[test]
    fn the_region_decides_which_plan_rows_start_on() {
        let set = ProfileSet::builtin();
        let free = set.get("unlicensed").unwrap();
        let on = |region, c: Option<&ProfileFrequencies>| -> Vec<String> {
            table(free, region, c)
                .into_iter()
                .filter(|r| r.band.enabled)
                .filter_map(|r| r.id)
                .collect()
        };
        assert_eq!(on(None, None), ["lf-2g4"], "worldwide only");
        assert_eq!(
            on(Some(Region::Cept), None),
            ["lf-2g4", "lf-eu-869p", "lf-eu-868", "lf-eu-433"]
        );
        assert_eq!(on(Some(Region::Americas), None), ["lf-2g4", "lf-us-915"]);
        // The operator's own choices stay when the region changes, also one that is the
        // same as a region's starting point.
        let c = ProfileFrequencies {
            aegis: [
                ("lf-eu-868".to_string(), false),
                ("lf-us-915".to_string(), true),
            ]
            .into(),
            user: vec![],
        }
        .normalised()
        .unwrap();
        assert_eq!(on(None, Some(&c)), ["lf-2g4", "lf-us-915"]);
        assert_eq!(
            on(Some(Region::Americas), Some(&c)),
            ["lf-2g4", "lf-us-915"]
        );
        assert_eq!(
            on(Some(Region::Cept), Some(&c)),
            ["lf-2g4", "lf-eu-869p", "lf-eu-433", "lf-us-915"]
        );
        // Amateur rows do not depend on the region.
        let ham = set.get("licensed").unwrap();
        let ranges = |r| AllowedRanges::new(ham, r, None).amateur;
        assert_eq!(ranges(None), ranges(Some(Region::Americas)));
    }

    #[test]
    fn rows_can_be_switched_and_added() {
        let set = ProfileSet::builtin();
        let ham = set.get("licensed").unwrap();
        let c = ProfileFrequencies {
            aegis: [("am-20m".to_string(), false)].into(),
            user: vec![user(146_000_000, 148_000_000, false)],
        }
        .normalised()
        .unwrap();
        let a = AllowedRanges::new(ham, None, Some(&c));
        assert!(!inside(&a.amateur, 14_105_000));
        // The plan's 144-146 and the user's 146-148 are one range.
        assert!(a
            .amateur
            .iter()
            .any(|r| (r.low_hz, r.high_hz) == (144_000_000, 148_000_000)));
        assert!(!inside(&a.amateur_unattended, 147_000_000));
        assert_eq!(
            table(ham, None, Some(&c)).last().unwrap().source,
            Source::User
        );
    }

    #[test]
    fn bad_rows_are_refused() {
        let one = |b: Band| ProfileFrequencies {
            user: vec![b],
            ..Default::default()
        };
        assert!(one(user(2, 1, false)).normalised().is_err());
        let mut b = user(1, 2, false);
        b.name = "  ".into();
        assert!(one(b.clone()).normalised().is_err());
        b.name = " ok ".into();
        assert_eq!(one(b.clone()).normalised().unwrap().user[0].name, "ok");
        b.power_mw = Some(0);
        assert!(one(b.clone()).normalised().is_err());
        b.power_mw = None;
        b.carrier = CarrierClass::Wired;
        assert!(one(b).normalised().is_err());
        let c = ProfileFrequencies {
            aegis: [("nope".to_string(), true)].into(),
            user: vec![],
        };
        assert!(c.normalised().is_err());
    }

    #[test]
    fn a_radio_with_its_own_segments_uses_them() {
        let set = ProfileSet::builtin();
        let a = AllowedRanges::new(set.get("licensed").unwrap(), None, None);
        let r = |low_hz, high_hz| FrequencyRange { low_hz, high_hz };
        let none = RadioSegments::default();
        assert_eq!(a.for_radio(&none, true, true), a.amateur);
        assert_eq!(a.for_radio(&none, true, false), a.amateur_unattended);
        assert_eq!(a.for_radio(&none, false, false), a.licence_free);
        let mut own = RadioSegments {
            allowed: vec![r(1, 2)],
            ..Default::default()
        };
        assert_eq!(a.for_radio(&own, true, true), [r(1, 2)]);
        assert_eq!(a.for_radio(&own, true, false), [r(1, 2)]);
        own.allowed_unattended = vec![r(3, 4)];
        assert_eq!(a.for_radio(&own, true, false), [r(3, 4)]);
        own.allowed.clear();
        assert_eq!(a.for_radio(&own, true, true), a.amateur);
    }
}
