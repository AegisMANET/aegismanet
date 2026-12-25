//! Settings that an operator is about to apply, so that the node can say which radios
//! they would put on the air (see [`crate::Node::would_start_transmitting`]).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::audio::AudioConfig;
use crate::config::{ComponentRef, DriverConfig, UnattendedMode};
use crate::frequencies::{ProfileFrequencies, Region};

/// Changes that are not applied yet. What is absent stays as it is.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Proposal {
    /// Drivers added or replaced, by instance name; null for one that is removed.
    pub drivers: BTreeMap<String, Option<DriverConfig>>,
    /// Sound inputs by driver instance name; null for none.
    pub audio: BTreeMap<String, Option<AudioConfig>>,
    /// The mode profile to activate.
    pub profile: Option<String>,
    /// The region to choose.
    pub region: Option<RegionChoice>,
    /// Frequency tables, by profile.
    pub frequencies: BTreeMap<String, ProfileFrequencies>,
    /// Choices for unattended operation.
    pub unattended: Vec<UnattendedChoice>,
    /// The policy to use.
    pub policy: Option<ComponentRef>,
    /// The forwarder to use.
    pub forwarder: Option<ComponentRef>,
}

/// A choice of region.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RegionChoice {
    /// Null: not set.
    pub region: Option<Region>,
}

/// What amateur links do in unattended operation.
#[derive(Debug, Clone, Deserialize)]
pub struct UnattendedChoice {
    /// Link id or driver name; without one, every link with no choice of its own.
    #[serde(default)]
    pub link: Option<String>,
    /// The choice.
    pub mode: UnattendedMode,
}

/// A radio that would start to transmit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StartingRadio {
    /// Driver instance name.
    pub name: String,
    /// The frequency in its settings, if they have one.
    pub frequency_hz: Option<u64>,
}
