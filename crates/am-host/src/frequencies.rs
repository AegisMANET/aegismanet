//! Frequency tables: the ranges each mode profile lets attached radios transmit in, with
//! the power limit of each.
//!
//! Every profile starts from the Aegis frequency plan (`frequency-plan.toml`, from the
//! project's band plan). The operator cannot edit a plan row, but can switch it on or
//! off, and can add rows of their own; both are kept per profile under
//! `[mode.frequencies.<profile>]` in the configuration file ([`ProfileFrequencies`]).
//! The region the operator chose (`[mode] region`, [`Region`]) decides only which plan
//! rows start switched on, and which of the amateur ones unattended operation may use.
//! Until there is one, the only licence-free row that starts on is the worldwide 2.4 GHz
//! band, and the amateur rows that do are those common to all regions.
//! A profile's table lists only the carrier classes the profile permits.
//!
//! **Channels.** Inside each range are the exact settings stations use ([`Channel`]),
//! because two stations hear each other only if all of them match. The Aegis channels
//! (`channel-plan.toml`) are fixed so that nodes stay compatible; the operator can switch
//! one off, and gives their own ranges channels of their own. A channel is what a radio is
//! set to. It is not a limit: that is the range, which the whole signal has to fit.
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

/// Most channels in one user row.
pub const CHANNELS_MAX: usize = 50;

/// Longest text field of a channel, in characters.
pub const CHANNEL_TEXT_MAX: usize = 60;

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

/// Where the node operates, as the operator chose. Each is a group of countries whose
/// rules are close enough to share a set of plan rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Region {
    /// Europe: the countries that follow the CEPT recommendations.
    Cept,
    /// The countries of the Americas that open 902-928 MHz.
    Americas,
    /// The countries of the Americas that open only 915-928 MHz.
    #[serde(rename = "americas-915")]
    Americas915,
    /// Brazil: 915-928 MHz, and 902-907.5 MHz as well.
    Brazil,
    /// Australia and New Zealand.
    AustraliaNz,
    /// The countries of South-East Asia that share 920-923 MHz.
    SouthEastAsia,
    /// Japan.
    Japan,
    /// Taiwan.
    Taiwan,
    /// India.
    India,
    /// The rest of Asia-Pacific: only the rows common to all regions.
    AsiaPacific,
}

impl Region {
    /// Every region, with its name for people.
    pub const ALL: [(Self, &'static str); 10] = [
        (Self::Cept, "Europe (CEPT)"),
        (Self::Americas, "United States, Canada, Mexico"),
        (
            Self::Americas915,
            "Argentina, Chile, Colombia, Ecuador, Peru",
        ),
        (Self::Brazil, "Brazil"),
        (Self::AustraliaNz, "Australia, New Zealand"),
        (
            Self::SouthEastAsia,
            "Indonesia, Malaysia, Singapore, Thailand, Vietnam",
        ),
        (Self::Japan, "Japan"),
        (Self::Taiwan, "Taiwan"),
        (Self::India, "India"),
        (Self::AsiaPacific, "Other Asia-Pacific"),
    ];
}

/// What kind of radio a link has, as the operator chose: which channels it can use, and
/// whether the node can tune it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RadioType {
    /// An HF radio set by hand.
    Hf,
    /// An HF radio with rig control.
    HfControl,
    /// A VHF or UHF radio set by hand, such as a handheld.
    VhfUhf,
    /// A VHF or UHF radio with rig control.
    VhfUhfControl,
    /// A radio for HF to UHF with rig control.
    AllBandControl,
    /// A modem with its own radio, such as LoRa.
    Modem,
}

impl RadioType {
    /// Every type.
    pub const ALL: [Self; 6] = [
        Self::Hf,
        Self::HfControl,
        Self::VhfUhf,
        Self::VhfUhfControl,
        Self::AllBandControl,
        Self::Modem,
    ];

    /// Its name for people.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Hf => "HF",
            Self::HfControl => "HF with rig control",
            Self::VhfUhf => "VHF/UHF",
            Self::VhfUhfControl => "VHF/UHF with rig control",
            Self::AllBandControl => "HF to UHF with rig control",
            Self::Modem => "LoRa or FSK modem",
        }
    }

    /// The node tunes it, through rig control.
    #[must_use]
    pub const fn control(self) -> bool {
        matches!(
            self,
            Self::HfControl | Self::VhfUhfControl | Self::AllBandControl
        )
    }

    /// The frequencies whose channels it is offered. HF includes 6 m, as most HF radios do.
    #[must_use]
    pub const fn covers(self) -> FrequencyRange {
        let (low_hz, high_hz) = match self {
            Self::Hf | Self::HfControl => (1_800_000, 54_000_000),
            Self::VhfUhf | Self::VhfUhfControl => (50_000_000, 1_300_000_000),
            Self::AllBandControl => (1_800_000, 1_300_000_000),
            Self::Modem => (100_000_000, 6_000_000_000),
        };
        FrequencyRange { low_hz, high_hz }
    }

    /// It has a modem of its own, so it is offered the channels without a radio mode; any
    /// other radio is offered the ones with.
    #[must_use]
    pub const fn is_modem(self) -> bool {
        matches!(self, Self::Modem)
    }
}

/// What a channel is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChannelRole {
    /// Where nodes listen for others; one per range and kind of signal.
    Calling,
    /// A spare, which operators agree on and choose by hand.
    #[default]
    Alternate,
}

/// The settings stations share to hear each other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Channel {
    /// What it is called.
    pub name: String,
    /// The middle of the signal.
    pub center_hz: u64,
    /// What the radio shows, where that is not the center (sideband).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dial_hz: Option<u64>,
    /// What the radio is set to, such as `FM` or `USB data`; empty for a modem with a
    /// radio of its own.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub radio_mode: String,
    /// Such as `LoRa`, `GFSK` or `AFSK`.
    pub modulation: String,
    /// Width of the signal.
    pub bandwidth_hz: u32,
    /// Bit rate on the air, where one is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitrate_bps: Option<u32>,
    /// Framing and error correction, such as `AX.25`, `IL2P` or `SF10, CR 4/5`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coding: String,
    /// What it is for.
    #[serde(default)]
    pub role: ChannelRole,
    /// Offered for this node's radios.
    #[serde(default = "yes")]
    pub enabled: bool,
}

impl Channel {
    /// Lowest and highest frequency of the signal.
    #[must_use]
    pub const fn occupied(&self) -> FrequencyRange {
        let half = (self.bandwidth_hz as u64).div_ceil(2);
        FrequencyRange {
            low_hz: self.center_hz.saturating_sub(half),
            high_hz: self.center_hz.saturating_add(half),
        }
    }

    /// What tells one kind of signal from another: a radio hears only its own.
    fn signal(&self) -> (&str, u32, Option<u32>, &str) {
        (
            &self.modulation,
            self.bandwidth_hz,
            self.bitrate_bps,
            &self.coding,
        )
    }

    fn validate(&self, band: &Band) -> Result<(), String> {
        let at = |what: &str| {
            format!(
                "channel '{}' of '{}': {what}",
                self.name.trim(),
                band.name.trim()
            )
        };
        let long = |s: &str, max| s.chars().count() > max || s.chars().any(char::is_control);
        if self.name.trim().is_empty() || long(self.name.trim(), NAME_MAX) {
            return Err(at(&format!("give it a name of 1 to {NAME_MAX} characters")));
        }
        if self.modulation.trim().is_empty() {
            return Err(at("enter the modulation"));
        }
        if [&self.modulation, &self.radio_mode, &self.coding]
            .iter()
            .any(|s| long(s, CHANNEL_TEXT_MAX))
        {
            return Err(at(&format!(
                "at most {CHANNEL_TEXT_MAX} characters in a field"
            )));
        }
        if self.bandwidth_hz == 0 || self.bitrate_bps == Some(0) || self.dial_hz == Some(0) {
            return Err(at("bandwidth, bit rate and dial frequency are above 0"));
        }
        let o = self.occupied();
        if o.low_hz < band.low_hz || o.high_hz > band.high_hz {
            return Err(at("the whole signal must fit inside the range"));
        }
        Ok(())
    }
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
    /// The channels inside it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub channels: Vec<Channel>,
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
        if self.channels.len() > CHANNELS_MAX {
            return Err(format!(
                "frequency range '{n}': at most {CHANNELS_MAX} channels"
            ));
        }
        let mut calling = std::collections::HashSet::new();
        if let Some(c) = self
            .channels
            .iter()
            .find(|c| c.role == ChannelRole::Calling && !calling.insert(c.signal()))
        {
            return Err(format!(
                "frequency range '{n}': '{}' is a second calling channel with the same signal",
                c.name.trim()
            ));
        }
        self.channels.iter().try_for_each(|c| c.validate(self))
    }
}

/// How a plan row differs between regions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByRegion {
    /// Starts switched on only in these regions; empty: any, and when none is chosen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub regions: Vec<Region>,
    /// Starts switched off in these regions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub off_in: Vec<Region>,
    /// Open to unattended operation in these regions, though not elsewhere.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unattended_in: Vec<Region>,
    /// Not open to unattended operation in these regions, though it is elsewhere.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attended_in: Vec<Region>,
}

impl ByRegion {
    /// The row belongs to `region`'s starting table.
    fn applies(&self, region: Option<Region>) -> bool {
        let has = |v: &[Region]| region.is_some_and(|r| v.contains(&r));
        (self.regions.is_empty() || has(&self.regions)) && !has(&self.off_in)
    }

    /// Whether unattended operation may use the row in `region`; `plan` is the answer
    /// where no region is named.
    fn unattended(&self, plan: bool, region: Option<Region>) -> bool {
        let has = |v: &[Region]| region.is_some_and(|r| v.contains(&r));
        (plan || has(&self.unattended_in)) && !has(&self.attended_in)
    }
}

#[derive(Debug, Deserialize)]
struct PlanBand {
    id: String,
    #[serde(flatten)]
    by_region: ByRegion,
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

#[derive(Debug, Deserialize)]
struct PlanChannel {
    id: String,
    range: String,
    #[serde(default)]
    unconfirmed: String,
    #[serde(default)]
    unconfirmed_in: Vec<Region>,
    #[serde(default)]
    note: String,
    #[serde(flatten)]
    channel: Channel,
}

#[derive(Debug, Deserialize)]
struct ChannelFile {
    version: u32,
    channel: Vec<PlanChannel>,
}

/// The Aegis channel plan.
fn channel_plan() -> &'static ChannelFile {
    static PLAN: OnceLock<ChannelFile> = OnceLock::new();
    PLAN.get_or_init(|| {
        toml::from_str(include_str!("../channel-plan.toml")).expect("built-in channel plan parses")
    })
}

/// The version of the Aegis channel plan. Nodes with the same version have the same
/// channels.
#[must_use]
pub fn channel_plan_version() -> u32 {
    channel_plan().version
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
    /// Aegis channels the operator switched on or off, by channel id. Ids this version
    /// does not know are ignored.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub aegis_channels: BTreeMap<String, bool>,
    /// The operator's own rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user: Vec<Band>,
}

impl ProfileFrequencies {
    /// Nothing changed from the plan.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.aegis.is_empty() && self.aegis_channels.is_empty() && self.user.is_empty()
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
            for c in &mut b.channels {
                for s in [
                    &mut c.name,
                    &mut c.radio_mode,
                    &mut c.modulation,
                    &mut c.coding,
                ] {
                    *s = s.trim().to_string();
                }
            }
        }
        for id in self.aegis.keys() {
            if !plan().iter().any(|p| p.id == *id) {
                return Err(HostError::Refused(format!(
                    "the Aegis frequency plan has no range '{id}'"
                )));
            }
        }
        for id in self.aegis_channels.keys() {
            if !channel_plan().channel.iter().any(|c| c.id == *id) {
                return Err(HostError::Refused(format!(
                    "the Aegis channel plan has no channel '{id}'"
                )));
            }
        }
        Ok(self)
    }
}

/// One channel, as the operator sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChannelRow {
    /// The Aegis channel's id; none for a user channel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// The channel.
    #[serde(flatten)]
    pub channel: Channel,
    /// The plan's remark.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// What the plan still has to choose here, or why the channel may not be allowed
    /// everywhere; empty: nothing.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub unconfirmed: String,
    /// The regions `unconfirmed` concerns; empty: all. It also holds where none is chosen.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unconfirmed_in: Vec<Region>,
    /// Aegis channels: how the plan has it, before the operator's choice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_enabled: Option<bool>,
}

/// One row of a profile's table, as the operator sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Row {
    /// Where it came from.
    pub source: Source,
    /// The plan row's id; none for a user row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// The range, without its channels.
    #[serde(flatten)]
    pub band: Band,
    /// The channels inside it. None: no channel is chosen yet.
    #[serde(rename = "channels")]
    pub channel_rows: Vec<ChannelRow>,
    /// The plan's remark.
    pub note: String,
    /// Plan rows: how the plan has it, before the region and the operator's choice.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_enabled: Option<bool>,
    /// Plan rows: whether unattended operation may use it, before the region.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_unattended: Option<bool>,
    /// Plan rows: how it differs between regions.
    #[serde(flatten)]
    pub by_region: ByRegion,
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
    let aegis = plan().iter().map(|p| Row {
        source: Source::Aegis,
        id: Some(p.id.clone()),
        band: Band {
            name: p.name.clone(),
            carrier: p.carrier,
            low_hz: p.low_hz,
            high_hz: p.high_hz,
            enabled: choice(&p.id).unwrap_or(p.enabled && p.by_region.applies(region)),
            unattended: p.by_region.unattended(p.unattended, region),
            power_mw: p.power_mw,
            unattended_power_mw: p.unattended_power_mw,
            power_basis: p.power_basis,
            channels: Vec::new(),
        },
        channel_rows: channel_plan()
            .channel
            .iter()
            .filter(|c| c.range == p.id)
            .map(|c| ChannelRow {
                id: Some(c.id.clone()),
                channel: Channel {
                    enabled: changes
                        .and_then(|x| x.aegis_channels.get(&c.id).copied())
                        .unwrap_or(c.channel.enabled),
                    ..c.channel.clone()
                },
                note: c.note.clone(),
                unconfirmed: c.unconfirmed.clone(),
                unconfirmed_in: c.unconfirmed_in.clone(),
                plan_enabled: Some(c.channel.enabled),
            })
            .collect(),
        note: p.note.clone(),
        plan_enabled: Some(p.enabled),
        plan_unattended: Some(p.unattended),
        by_region: p.by_region.clone(),
        choice: choice(&p.id),
    });
    let user = changes.into_iter().flat_map(|c| &c.user).map(|b| Row {
        source: Source::User,
        id: None,
        band: Band {
            channels: Vec::new(),
            ..b.clone()
        },
        channel_rows: b
            .channels
            .iter()
            .map(|c| ChannelRow {
                id: None,
                channel: c.clone(),
                note: String::new(),
                unconfirmed: String::new(),
                unconfirmed_in: Vec::new(),
                plan_enabled: None,
            })
            .collect(),
        note: String::new(),
        plan_enabled: None,
        plan_unattended: None,
        by_region: ByRegion::default(),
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
            channels: vec![],
        }
    }

    fn channel(center_hz: u64, bandwidth_hz: u32) -> Channel {
        Channel {
            name: " mine ".into(),
            center_hz,
            dial_hz: None,
            radio_mode: "FM".into(),
            modulation: "AFSK".into(),
            bandwidth_hz,
            bitrate_bps: Some(1_200),
            coding: "AX.25".into(),
            role: ChannelRole::Calling,
            enabled: true,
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
            // The channels fit their range, with one to meet on.
            let mut b = r.band.clone();
            b.channels = r.channel_rows.iter().map(|c| c.channel.clone()).collect();
            b.validate().unwrap();
            assert!(
                b.channels.is_empty() || b.channels.iter().any(|c| c.role == ChannelRole::Calling)
            );
        }
        for c in &channel_plan().channel {
            assert!(ids.insert(&c.id), "{} twice", c.id);
            assert!(plan().iter().any(|p| p.id == c.range), "{}", c.range);
            // HF signals sit on a 1500 Hz audio tone above the dial.
            let hf = c.channel.center_hz < 30_000_000;
            let dial = hf.then(|| c.channel.center_hz - 1_500);
            assert_eq!(c.channel.dial_hz, dial, "{}", c.id);
        }
    }

    #[test]
    fn channels_can_be_switched_and_added() {
        let set = ProfileSet::builtin();
        let ham = set.get("licensed").unwrap();
        let mut mine = user(146_000_000, 148_000_000, false);
        mine.channels = vec![channel(146_500_000, 16_000)];
        let c = ProfileFrequencies {
            aegis_channels: [("am-2m-afsk".to_string(), false)].into(),
            user: vec![mine.clone()],
            ..Default::default()
        }
        .normalised()
        .unwrap();
        // What is stored reads back the same.
        let text = toml::to_string(&c).unwrap();
        assert_eq!(toml::from_str::<ProfileFrequencies>(&text).unwrap(), c);
        let rows = table(ham, None, Some(&c));
        let two = rows
            .iter()
            .find(|r| r.id.as_deref() == Some("am-2m"))
            .unwrap();
        assert!(two.band.enabled && !two.channel_rows[0].channel.enabled);
        // Only a channel with something open carries a remark about it.
        assert_eq!(
            two.channel_rows[0].unconfirmed_in,
            [Region::Americas915],
            "Argentina"
        );
        assert!(!two.channel_rows[1].unconfirmed.is_empty());
        assert!(two.channel_rows[1].unconfirmed_in.is_empty());
        let forty = rows.iter().find(|r| r.id.as_deref() == Some("am-40m"));
        assert!(forty.unwrap().channel_rows[0].unconfirmed.is_empty());
        assert_eq!(
            rows.last().unwrap().channel_rows[0].channel.name,
            "mine",
            "trimmed"
        );
        // A channel is not a limit: switching one off leaves the range as it was.
        assert!(inside(
            &AllowedRanges::new(ham, None, Some(&c)).amateur,
            144_937_500
        ));
        let refused = |f: &dyn Fn(&mut Band)| {
            let mut b = mine.clone();
            f(&mut b);
            assert!(b.validate().is_err());
        };
        refused(&|b| b.channels[0].center_hz = 146_005_000); // reaches over the edge
        refused(&|b| b.channels[0].bandwidth_hz = 0);
        refused(&|b| b.channels[0].name = " ".into());
        refused(&|b| b.channels.push(channel(147_000_000, 16_000))); // a second calling channel
        let unknown = ProfileFrequencies {
            aegis_channels: [("nope".to_string(), true)].into(),
            ..Default::default()
        };
        assert!(unknown.normalised().is_err());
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
            ..Default::default()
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
    }

    #[test]
    fn licence_free_rows_follow_the_country_groups() {
        let set = ProfileSet::builtin();
        let free = set.get("unlicensed").unwrap();
        // Every signal on the air is where the region allows it: one channel, on or off.
        let on = |region, hz: u64| {
            inside(
                &AllowedRanges::new(free, Some(region), None).licence_free,
                hz,
            )
        };
        assert!(on(Region::Americas, 903_000_000));
        assert!(!on(Region::Americas915, 903_000_000) && on(Region::Americas915, 926_900_000));
        assert!(on(Region::Brazil, 903_000_000) && on(Region::Brazil, 926_900_000));
        assert!(
            !on(Region::Brazil, 910_000_000),
            "between Brazil's two ranges"
        );
        assert!(on(Region::AustraliaNz, 918_300_000) && !on(Region::AustraliaNz, 903_000_000));
        assert!(on(Region::SouthEastAsia, 921_000_000) && !on(Region::SouthEastAsia, 924_000_000));
        assert!(on(Region::Taiwan, 921_500_000));
        // These wait for the operator.
        assert!(!on(Region::Japan, 921_000_000) && !on(Region::India, 867_200_000));
        assert!(on(Region::AsiaPacific, 2_423_500_000) && !on(Region::AsiaPacific, 921_000_000));
        // A region reads back from the configuration by the id the page sends.
        for (r, _) in Region::ALL {
            let id = serde_json::to_value(r).unwrap();
            assert_eq!(serde_json::from_value::<Region>(id).unwrap(), r);
        }
        assert_eq!(
            serde_json::to_value(Region::Americas915).unwrap(),
            "americas-915"
        );
    }

    #[test]
    fn amateur_rows_follow_the_region() {
        let set = ProfileSet::builtin();
        let ham = set.get("licensed").unwrap();
        let ranges = |r| AllowedRanges::new(ham, r, None);
        let (none, eu) = (ranges(None), ranges(Some(Region::Cept)));
        assert_eq!(none.amateur, eu.amateur);
        assert_eq!(none.amateur_unattended, eu.amateur_unattended);
        let us = ranges(Some(Region::Americas));
        assert!(!inside(&eu.amateur, 147_000_000) && inside(&us.amateur, 147_000_000));
        assert!(!inside(&us.amateur_unattended, 147_000_000));
        assert!(inside(&us.amateur_unattended, 7_102_000));
        assert!(!inside(&eu.amateur_unattended, 10_144_000));
        assert!(inside(&us.amateur_unattended, 10_144_000));
        assert!(inside(&us.amateur_unattended, 50_650_000));
        let tw = ranges(Some(Region::Taiwan));
        assert!(inside(&tw.amateur, 14_109_500));
        assert!(!inside(&tw.amateur_unattended, 14_109_500));
        assert!(inside(&tw.amateur_unattended, 144_937_500));
        // Outside Japan's bands or its data segments.
        let jp = ranges(Some(Region::Japan)).amateur;
        for hz in [3_591_500, 50_650_000, 144_937_500, 433_650_000] {
            assert!(inside(&none.amateur, hz) && !inside(&jp, hz), "{hz}");
        }
        assert!(inside(&jp, 7_044_500) && inside(&jp, 144_650_000));
        // The shared calling channels stay as they are everywhere else.
        for (r, _) in Region::ALL {
            let a = ranges(Some(r)).amateur;
            assert!(inside(&a, 7_044_500) && inside(&a, 14_109_500));
            assert!(r == Region::Japan || inside(&a, 144_937_500), "{r:?}");
        }
    }

    #[test]
    fn rows_can_be_switched_and_added() {
        let set = ProfileSet::builtin();
        let ham = set.get("licensed").unwrap();
        let c = ProfileFrequencies {
            aegis: [("am-20m".to_string(), false)].into(),
            user: vec![user(146_000_000, 148_000_000, false)],
            ..Default::default()
        }
        .normalised()
        .unwrap();
        let a = AllowedRanges::new(ham, None, Some(&c));
        assert!(!inside(&a.amateur, 14_105_000));
        // The plan's row up to 146 and the user's 146-148 are one range.
        assert!(a
            .amateur
            .iter()
            .any(|r| (r.low_hz, r.high_hz) == (144_100_000, 148_000_000)));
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
            ..Default::default()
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
