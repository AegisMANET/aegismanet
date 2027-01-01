//! Daemon configuration (`am-node.toml`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub use am_types::ThirdPartyTraffic;
use serde::{Deserialize, Serialize};

use crate::error::HostError;

/// The whole configuration file.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// Node identity and storage.
    #[serde(default)]
    pub node: NodeSection,
    /// The operator: licence and presence.
    #[serde(default)]
    pub operator: OperatorSection,
    /// REST API and web management UI.
    #[serde(default)]
    pub api: ApiSection,
    /// SMTP and IMAP adapters.
    #[serde(default)]
    pub mail: MailSection,
    /// Mode profile selection.
    #[serde(default)]
    pub mode: ModeSection,
    /// Swappable components.
    #[serde(default)]
    pub components: Components,
    /// Driver instances.
    #[serde(default)]
    pub drivers: Vec<DriverConfig>,
    /// The sound input each attached radio is on (`[audio.tnc]`), by driver instance
    /// name, for its receive volume.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub audio: BTreeMap<String, crate::audio::AudioConfig>,
    /// Credential roots (trust model level 2).
    #[serde(default)]
    pub trust: TrustSection,
    /// Alert rules for incoming traffic (`[[alerts]]`); SOS alerts when absent.
    #[serde(default, skip_serializing_if = "crate::alerts::Alerts::is_default")]
    pub alerts: crate::alerts::Alerts,
}

/// `[trust]`: the deployment's credential roots. Without any, no role credential
/// verifies, and no one holds a responder role.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TrustSection {
    /// Roots, each scoped by role.
    #[serde(default)]
    pub roots: Vec<TrustRoot>,
}

/// One `[[trust.roots]]` entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TrustRoot {
    /// Who it is, for people ("Spanish Red Cross").
    pub name: String,
    /// Ed25519 public key, 64 hex digits.
    pub key: String,
    /// Roles it may issue, by registry name (`responder`, `reunif.desk`, ...).
    pub roles: Vec<String>,
}

impl TrustSection {
    /// The roots as `am-trust` takes them.
    ///
    /// # Errors
    /// A key that is not 64 hex digits, or an unknown role name.
    pub fn to_config(&self) -> Result<am_trust::TrustConfig, crate::HostError> {
        let mut roots = Vec::with_capacity(self.roots.len());
        for r in &self.roots {
            let key = crate::util::unhex::<32>(&r.key).ok_or_else(|| {
                crate::HostError::Config(format!("trust root {}: key is not 64 hex digits", r.name))
            })?;
            let mut roles = am_trust::RoleSet::EMPTY;
            for name in &r.roles {
                let role = am_types::Role::ALL
                    .into_iter()
                    .find(|x| x.name() == name)
                    .ok_or_else(|| {
                        crate::HostError::Config(format!(
                            "trust root {}: unknown role '{name}'",
                            r.name
                        ))
                    })?;
                roles = am_trust::RoleSet(roles.0 | am_trust::RoleSet::of(&[role]).0);
            }
            roots.push(am_trust::Root { key, roles });
        }
        Ok(am_trust::TrustConfig { roots })
    }
}

/// `[node]`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NodeSection {
    /// Display name: short and descriptive ("Clinic north", "Fire station 3"), at most
    /// [`NODE_NAME_MAX`] characters. Shown wherever nodes are listed, here and at the
    /// neighbours that learn it at discovery (see [`normalise_node_name`]). Defaults to
    /// the computer's host name.
    #[serde(default = "default_name")]
    pub name: String,
    /// Where identity, users and messages live.
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
}

impl Default for NodeSection {
    fn default() -> Self {
        Self {
            name: default_name(),
            state_dir: default_state_dir(),
        }
    }
}

/// The name of a node that nobody has named: the computer's, or a fixed one.
#[must_use]
pub fn default_name() -> String {
    static NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    NAME.get_or_init(|| {
        host_name()
            .and_then(|h| {
                // "shelter-laptop.local" -> "shelter-laptop"; cut to the limit.
                let h: String = h.split('.').next()?.chars().take(NODE_NAME_MAX).collect();
                normalise_node_name(&h).ok()
            })
            .unwrap_or_else(|| "aegismanet-node".into())
    })
    .clone()
}

/// The computer's host name: the environment, then `/etc/hostname`, then `hostname`.
fn host_name() -> Option<String> {
    let non_empty = |s: String| {
        let s = s.trim().to_string();
        (!s.is_empty()).then_some(s)
    };
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .and_then(non_empty)
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .and_then(non_empty)
        })
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .and_then(non_empty)
        })
}

/// Longest node name, in characters.
pub const NODE_NAME_MAX: usize = 24;

/// Check a node name: trimmed, 1 to [`NODE_NAME_MAX`] characters, no control
/// characters, inner runs of white space folded to one space. Neighbours apply the same
/// rule to names they hear, so a name that passes here is shown as typed everywhere.
///
/// # Errors
/// Empty, too long, or with control characters.
pub fn normalise_node_name(name: &str) -> Result<String, HostError> {
    let n = name.split_whitespace().collect::<Vec<_>>().join(" ");
    if n.is_empty() {
        return Err(HostError::Refused("a node name cannot be empty".into()));
    }
    if n.chars().count() > NODE_NAME_MAX {
        return Err(HostError::Refused(format!(
            "'{n}' is too long for a node name: at most {NODE_NAME_MAX} characters"
        )));
    }
    if n.chars().any(char::is_control) {
        return Err(HostError::Refused(
            "a node name cannot hold control characters".into(),
        ));
    }
    Ok(n)
}

/// The per-user state directory for this platform.
#[must_use]
pub fn default_state_dir() -> PathBuf {
    let home = || {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    };
    if cfg!(target_os = "macos") {
        home().join("Library/Application Support/AegisMANET")
    } else if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA")
            .map_or_else(|| PathBuf::from("."), PathBuf::from)
            .join("AegisMANET")
    } else {
        std::env::var_os("XDG_STATE_HOME")
            .map_or_else(|| home().join(".local/state"), PathBuf::from)
            .join("aegismanet")
    }
}

/// Where the node that the installers set up keeps its state. It runs as a system service
/// from when the computer starts, under an account of its own, so this is not in anyone's
/// home folder.
#[must_use]
pub fn service_state_dir() -> PathBuf {
    if cfg!(target_os = "macos") {
        // Beside it is a folder that the Bluetooth helper of each user can enter.
        PathBuf::from("/Library/Application Support/AegisMANET/node")
    } else if cfg!(windows) {
        std::env::var_os("ProgramData")
            .map_or_else(|| PathBuf::from("C:\\ProgramData"), PathBuf::from)
            .join("AegisMANET")
    } else {
        PathBuf::from("/var/lib/aegismanet")
    }
}

/// `[operator]`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OperatorSection {
    /// Amateur callsign, if the operator holds a licence.
    #[serde(default)]
    pub callsign: Option<String>,
    /// Identity id of the person whose callsign the station uses. `callsign` then follows
    /// what they enter on their My identity page. Without it, `callsign` stands alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    /// When the operator declared that they hold a licence for `callsign` (ms since the
    /// Unix epoch). Amateur mode needs both.
    #[serde(default)]
    pub licence_declared_ms: Option<u64>,
    /// Attended operation (`true`) or unattended operation (`false`), as the operator
    /// chose. Only the operator changes it.
    #[serde(default)]
    pub attended: bool,
    /// Accepted from configuration files written by earlier versions, ignored, and not
    /// written again.
    #[serde(default, rename = "attended_for_s", skip_serializing)]
    pub obsolete_attended_for_s: serde::de::IgnoredAny,
    /// What amateur links do in unattended operation: `off` (default, no transmission),
    /// `respond-only` (no idents, beacons or unsolicited frames; answer stations that
    /// called this node) or `full`.
    #[serde(default)]
    pub unattended: UnattendedMode,
    /// Per-link exceptions to `unattended`, keyed by link id (`tnc/radio`) or driver
    /// instance name (`tnc`), so VHF and HF links can differ.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unattended_links: BTreeMap<String, UnattendedMode>,
    /// Whether amateur links carry messages for people without a licence: `emergency`
    /// (default: only emergency traffic, and everything while this node is in emergency
    /// mode), `always` or `never`. The sender's node labels each message.
    #[serde(default)]
    pub third_party: ThirdPartyTraffic,
}

/// What an amateur link does in unattended operation (issue 73).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UnattendedMode {
    /// Does not transmit.
    #[default]
    Off,
    /// Answers stations that call it; sends nothing unprompted.
    RespondOnly,
    /// Operates as when attended (automatic operation the operator is responsible for,
    /// in the ranges marked for unattended operation).
    Full,
}

impl Default for OperatorSection {
    fn default() -> Self {
        Self {
            callsign: None,
            person: None,
            licence_declared_ms: None,
            attended: false,
            obsolete_attended_for_s: serde::de::IgnoredAny,
            unattended: UnattendedMode::Off,
            unattended_links: BTreeMap::new(),
            third_party: ThirdPartyTraffic::Emergency,
        }
    }
}

impl OperatorSection {
    /// The unattended mode for a link: its own entry, its driver instance's, or the
    /// default.
    #[must_use]
    pub fn unattended_for(&self, link: &str) -> UnattendedMode {
        self.unattended_links
            .get(link)
            .or_else(|| {
                link.split_once('/')
                    .and_then(|(inst, _)| self.unattended_links.get(inst))
            })
            .copied()
            .unwrap_or(self.unattended)
    }

    /// Amateur mode is available: a callsign and a self-declaration of licence.
    #[must_use]
    pub fn licensed(&self) -> bool {
        self.callsign.as_deref().is_some_and(|c| !c.is_empty())
            && self.licence_declared_ms.is_some()
    }
}

/// The statement an operator accepts to enable amateur mode.
pub const LICENCE_DECLARATION: &str = "I hold a valid amateur radio licence for this callsign. I will operate this station only within the privileges of that licence and the rules of the country where it transmits, and I am responsible for its transmissions.";

/// Normalise and check a callsign: 3-16 characters of A-Z, 0-9 and '/', with a digit.
/// The length leaves room for a prefix and a suffix (`EA8/W1ABC/P`).
///
/// # Errors
/// [`HostError::Refused`] for anything that cannot be a callsign.
pub fn normalise_callsign(c: &str) -> Result<String, HostError> {
    let c = c.trim().to_ascii_uppercase();
    let ok = (3..=16).contains(&c.len())
        && c.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '/')
        && c.chars().any(|ch| ch.is_ascii_digit());
    if ok {
        Ok(c)
    } else {
        Err(HostError::Refused(format!("'{c}' is not a valid callsign")))
    }
}

/// `[api]`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ApiSection {
    /// Listen address.
    #[serde(default = "default_api")]
    pub listen: SocketAddr,
    /// Permit a non-loopback listen address. There is no TLS yet, so this exposes
    /// tokens to the LAN; for lab use only.
    #[serde(default)]
    pub allow_remote: bool,
}

impl Default for ApiSection {
    fn default() -> Self {
        Self {
            listen: default_api(),
            allow_remote: false,
        }
    }
}

fn default_api() -> SocketAddr {
    ([127, 0, 0, 1], 8470).into()
}

/// `[mail]`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MailSection {
    /// Run the SMTP and IMAP adapters.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// SMTP submission listen address.
    #[serde(default = "default_smtp")]
    pub smtp_listen: SocketAddr,
    /// IMAP listen address.
    #[serde(default = "default_imap")]
    pub imap_listen: SocketAddr,
    /// Mail domain for mesh addresses.
    #[serde(default = "default_domain")]
    pub domain: String,
}

impl Default for MailSection {
    fn default() -> Self {
        Self {
            enabled: true,
            smtp_listen: default_smtp(),
            imap_listen: default_imap(),
            domain: default_domain(),
        }
    }
}

const fn yes() -> bool {
    true
}
fn default_smtp() -> SocketAddr {
    ([127, 0, 0, 1], 2525).into()
}
fn default_imap() -> SocketAddr {
    ([127, 0, 0, 1], 1143).into()
}
fn default_domain() -> String {
    "aegis.mesh".into()
}

/// `[mode]`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ModeSection {
    /// Active profile id.
    #[serde(default = "default_profile")]
    pub profile: String,
    /// Extra or overriding profiles (`*.toml`).
    #[serde(default)]
    pub profiles_dir: Option<PathBuf>,
    /// Where the node operates, such as `cept` or `americas`: decides which ranges of the
    /// Aegis frequency plan start switched on. Without it, 2.4 GHz is the only
    /// licence-free one that does, and the amateur ones are those common to all regions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<crate::frequencies::Region>,
    /// The operator's changes to each profile's frequency table, by profile id
    /// (`[mode.frequencies.licensed]`). Without any, the Aegis frequency plan applies.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub frequencies: BTreeMap<String, crate::frequencies::ProfileFrequencies>,
}

impl Default for ModeSection {
    fn default() -> Self {
        Self {
            profile: default_profile(),
            profiles_dir: None,
            region: None,
            frequencies: BTreeMap::new(),
        }
    }
}

fn default_profile() -> String {
    "unlicensed".into()
}

/// A component choice: kind plus its own config table.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ComponentRef {
    /// Registered kind.
    pub kind: String,
    /// Kind-specific settings.
    #[serde(default)]
    pub config: toml::Table,
}

impl ComponentRef {
    fn of(kind: &str) -> Self {
        Self {
            kind: kind.into(),
            config: toml::Table::new(),
        }
    }
}

/// `[components]`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Components {
    /// Legal envelope policy.
    #[serde(default = "policy_default")]
    pub policy: ComponentRef,
    /// Routing seam.
    #[serde(default = "forwarder_default")]
    pub forwarder: ComponentRef,
    /// Message store.
    #[serde(default = "store_default")]
    pub store: ComponentRef,
    /// No longer used: everyone signs in as a person (see `am_host::vault`). Kept so
    /// older configuration files still load; ignored.
    #[serde(default, skip_serializing)]
    pub auth: Option<ComponentRef>,
}

impl Default for Components {
    fn default() -> Self {
        Self {
            policy: policy_default(),
            forwarder: forwarder_default(),
            store: store_default(),
            auth: None,
        }
    }
}

fn policy_default() -> ComponentRef {
    ComponentRef::of("baseline")
}
fn forwarder_default() -> ComponentRef {
    ComponentRef::of("local-only")
}
fn store_default() -> ComponentRef {
    ComponentRef::of("file")
}

/// Whether a driver runs: `enabled = "auto"`, `true` (or `"on"`) or `false` (or `"off"`).
/// Whatever the operator chooses wins; `auto` leaves it to the driver kind
/// ([`crate::Registry::runs`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Enabled {
    /// What is best for this kind of driver.
    Auto,
    /// Always.
    #[default]
    On,
    /// Never.
    Off,
}

impl From<bool> for Enabled {
    fn from(on: bool) -> Self {
        if on {
            Self::On
        } else {
            Self::Off
        }
    }
}

/// On and off are written as booleans, as in files and API answers from before `auto`.
impl Serialize for Enabled {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Auto => s.serialize_str("auto"),
            Self::On => s.serialize_bool(true),
            Self::Off => s.serialize_bool(false),
        }
    }
}

impl<'de> Deserialize<'de> for Enabled {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = Enabled;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("\"auto\", true or false")
            }
            fn visit_bool<E>(self, on: bool) -> Result<Enabled, E> {
                Ok(on.into())
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Enabled, E> {
                match s {
                    "auto" => Ok(Enabled::Auto),
                    "on" => Ok(Enabled::On),
                    "off" => Ok(Enabled::Off),
                    _ => Err(E::invalid_value(serde::de::Unexpected::Str(s), &self)),
                }
            }
        }
        d.deserialize_any(V)
    }
}

/// `[[drivers]]`
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DriverConfig {
    /// Instance name, unique in the node; prefixes its link ids.
    pub name: String,
    /// Registered driver kind.
    pub kind: String,
    /// Whether it runs. A file that leaves this out means [`Enabled::On`].
    #[serde(default)]
    pub enabled: Enabled,
    /// Kind-specific settings.
    #[serde(default)]
    pub config: toml::Table,
}

impl NodeConfig {
    /// Load and validate a configuration file.
    ///
    /// # Errors
    /// I/O, parse or validation errors.
    pub fn load(path: &Path) -> Result<Self, HostError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| HostError::Config(format!("{}: {e}", path.display())))?;
        let mut cfg: Self = toml::from_str(&text)
            .map_err(|e| HostError::Config(format!("{}: {e}", path.display())))?;
        // The service's state is always beside its configuration, whoever reads this (the
        // service, or an administrator's `am-node token`) and wherever the file came from.
        let service = service_state_dir();
        if path.parent() == Some(service.as_path()) {
            cfg.node.state_dir = service;
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Check rules that serde cannot.
    ///
    /// # Errors
    /// [`HostError::Config`].
    pub fn validate(&self) -> Result<(), HostError> {
        if normalise_node_name(&self.node.name).ok().as_deref() != Some(self.node.name.as_str()) {
            return Err(HostError::Config(format!(
                "node.name = {:?}: a node name is 1 to {NODE_NAME_MAX} characters, without control characters or leading, trailing or repeated spaces",
                self.node.name
            )));
        }
        let lan = [
            ("api.listen", self.api.listen, self.api.allow_remote),
            (
                "mail.smtp_listen",
                self.mail.smtp_listen,
                self.api.allow_remote,
            ),
            (
                "mail.imap_listen",
                self.mail.imap_listen,
                self.api.allow_remote,
            ),
        ];
        for (field, addr, allowed) in lan {
            if !addr.ip().is_loopback() && !allowed {
                return Err(HostError::Config(format!(
                    "{field} = {addr} is not a loopback address. There is no TLS yet; set api.allow_remote = true only on a trusted lab network"
                )));
            }
        }
        let mut names = std::collections::HashSet::new();
        for d in &self.drivers {
            if d.name.is_empty() || d.name.contains('/') {
                return Err(HostError::Config(format!(
                    "driver name '{}' must be non-empty without '/'",
                    d.name
                )));
            }
            if !names.insert(&d.name) {
                return Err(HostError::Config(format!(
                    "driver name '{}' is used twice",
                    d.name
                )));
            }
        }
        for (profile, f) in &self.mode.frequencies {
            f.validate()
                .map_err(|e| HostError::Config(format!("mode.frequencies.{profile}: {e}")))?;
        }
        self.alerts.validate().map_err(HostError::Config)?;
        Ok(())
    }

    /// A commented starting configuration.
    #[must_use]
    pub fn template() -> &'static str {
        include_str!("../am-node.example.toml")
    }

    /// The starting configuration file for a node called `name` (`am-node init`).
    ///
    /// # Errors
    /// The name breaks the rules of [`normalise_node_name`].
    pub fn template_named(name: &str) -> Result<String, HostError> {
        Self::name_template(Self::template(), name)
    }

    /// Any starting configuration (such as the container image's) with the node name
    /// filled in, in place of its line `# name = "Clinic north"`.
    ///
    /// # Errors
    /// The name breaks the rules of [`normalise_node_name`], or the template has no
    /// such line or does not parse.
    pub fn name_template(template: &str, name: &str) -> Result<String, HostError> {
        const PLACEHOLDER: &str = "# name = \"Clinic north\"";
        let name = normalise_node_name(name)?;
        if !template.contains(PLACEHOLDER) {
            return Err(HostError::Config(format!(
                "the template has no line {PLACEHOLDER}"
            )));
        }
        let line = format!("name = {}", toml::Value::String(name));
        let text = template.replacen(PLACEHOLDER, &line, 1);
        toml::from_str::<Self>(&text)
            .map_err(|e| HostError::Config(format!("template: {e}")))?
            .validate()?;
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_with_the_removed_attendance_period_loads_and_loses_it_when_saved() {
        let c: NodeConfig =
            toml::from_str("[operator]\nattended = true\nattended_for_s = 14400\n").unwrap();
        assert!(c.operator.attended);
        let saved = toml::to_string_pretty(&c).unwrap();
        assert!(!saved.contains("attended_for_s"), "{saved}");
        let again: NodeConfig = toml::from_str(&saved).unwrap();
        assert!(again == c && again.operator.attended);
    }

    #[test]
    fn frequency_changes_survive_saving_and_old_files_have_none() {
        let c: NodeConfig = toml::from_str("[mode]\nprofile = 'unlicensed'\n").unwrap();
        assert!(c.mode.frequencies.is_empty());
        assert!(!toml::to_string_pretty(&c).unwrap().contains("frequencies"));
        let c: NodeConfig = toml::from_str(
            "[mode]\nregion = 'cept'\n[mode.frequencies.licensed]\naegis = { am-20m = false }\n\
             [[mode.frequencies.licensed.user]]\nname = '2 m, US'\ncarrier = 'amateur'\n\
             low_hz = 146_000_000\nhigh_hz = 148_000_000\nunattended = true\n\
             power_mw = 50_000\nunattended_power_mw = 10_000\npower_basis = 'eirp'\n",
        )
        .unwrap();
        c.validate().unwrap();
        let again: NodeConfig = toml::from_str(&toml::to_string_pretty(&c).unwrap()).unwrap();
        assert!(again == c);
        let mut bad = c;
        bad.mode.frequencies.get_mut("licensed").unwrap().user[0].high_hz = 1;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn trust_roots() {
        let key = "11".repeat(32);
        let c: NodeConfig = toml::from_str(&format!(
            "[[trust.roots]]\nname = \"Fire\"\nkey = \"{key}\"\nroles = [\"responder\", \"triage\"]\n"
        ))
        .unwrap();
        let t = c.trust.to_config().unwrap();
        assert_eq!(t.roots.len(), 1);
        assert!(t.roots[0].roles.has(am_types::Role::Triage));
        let mut bad = c.clone();
        bad.trust.roots[0].roles.push("boss".into());
        assert!(bad.trust.to_config().is_err());
        bad.trust.roots[0].key = "xyz".into();
        assert!(bad.trust.to_config().is_err());
    }

    #[test]
    fn template_parses() {
        let cfg: NodeConfig = toml::from_str(NodeConfig::template()).unwrap();
        cfg.validate().unwrap();
        assert!(!cfg.drivers.is_empty());
        assert!(cfg.drivers.iter().all(|d| d.enabled == Enabled::Auto));
    }

    #[test]
    fn a_driver_is_on_off_or_auto() {
        let d = |line: &str| {
            toml::from_str::<DriverConfig>(&format!("name = 'x'\nkind = 'sim'\n{line}"))
                .map(|d| d.enabled)
        };
        // Files from before `auto` mean what they did.
        assert_eq!(d("").unwrap(), Enabled::On);
        assert_eq!(d("enabled = true").unwrap(), Enabled::On);
        assert_eq!(d("enabled = false").unwrap(), Enabled::Off);
        assert_eq!(d("enabled = 'auto'").unwrap(), Enabled::Auto);
        assert_eq!(d("enabled = 'on'").unwrap(), Enabled::On);
        assert_eq!(d("enabled = 'off'").unwrap(), Enabled::Off);
        let e = d("enabled = 'maybe'").unwrap_err().to_string();
        assert!(e.contains("\"auto\", true or false"), "{e}");
        for (e, json) in [
            (Enabled::Auto, "\"auto\""),
            (Enabled::On, "true"),
            (Enabled::Off, "false"),
        ] {
            assert_eq!(serde_json::to_string(&e).unwrap(), json);
            assert_eq!(serde_json::from_str::<Enabled>(json).unwrap(), e);
        }
    }

    #[test]
    fn node_names() {
        assert_eq!(
            normalise_node_name("  Clinic \t north ").unwrap(),
            "Clinic north"
        );
        assert_eq!(
            normalise_node_name("Øst-sykehus 2").unwrap(),
            "Øst-sykehus 2"
        );
        assert!(normalise_node_name(" ").is_err());
        assert!(normalise_node_name(&"é".repeat(NODE_NAME_MAX)).is_ok());
        assert!(normalise_node_name(&"é".repeat(NODE_NAME_MAX + 1)).is_err());
        assert!(normalise_node_name("a\u{7}b").is_err());
        // The default always passes.
        let d = NodeConfig::default();
        assert_eq!(normalise_node_name(&d.node.name).unwrap(), d.node.name);
        // A config file must hold the name as it will be shown.
        let c: NodeConfig = toml::from_str("[node]\nname = ' padded '\n").unwrap();
        assert!(c.validate().is_err());
    }

    #[test]
    fn named_template() {
        let t = NodeConfig::template_named(" Clinic \"north\" ").unwrap();
        let cfg: NodeConfig = toml::from_str(&t).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.node.name, "Clinic \"north\"");
        assert!(NodeConfig::template_named("").is_err());
        // The container image's template works too, and a template without the name line
        // is refused.
        let t = include_str!("../../am-node/packaging/docker/am-node.toml");
        let cfg: NodeConfig =
            toml::from_str(&NodeConfig::name_template(t, "Madrid").unwrap()).unwrap();
        assert_eq!(cfg.node.name, "Madrid");
        assert!(cfg.drivers.iter().any(|d| d.kind == "backbone"));
        // It has no radio, so it must not be designated a gateway, which claims one.
        assert_eq!(
            cfg.components.forwarder.config["gateway"].as_bool(),
            Some(false)
        );
        assert!(NodeConfig::name_template("[node]\n", "Madrid").is_err());
    }

    #[test]
    fn remote_listen_needs_opt_in() {
        let cfg: NodeConfig = toml::from_str("[api]\nlisten = '0.0.0.0:8470'\n").unwrap();
        assert!(cfg.validate().is_err());
    }
}
