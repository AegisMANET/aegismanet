//! The component registry: every swappable part of the daemon, by kind name. The binary
//! registers what it was built with; configuration and the management API choose among
//! them at run time. Out-of-tree components register through the same calls.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use crate::audio::SoundInputs;
use crate::caps::InterfaceKind;
use crate::config::{DriverConfig, Enabled};
use crate::driver::{parse_config, DriverFactory, DriverKind};
use crate::error::HostError;
use crate::forwarder::{FloodTest, Forwarder, LocalOnly};
use crate::policy::{BaselinePolicy, PolicyProvider, ReceiveOnlyPolicy};
use crate::sim::SimDriver;
use crate::store::{FileStore, MemoryStore, MessageStore};

/// What a component factory gets.
#[derive(Debug, Clone)]
pub struct ComponentCtx<'a> {
    /// The node's state directory.
    pub state_dir: PathBuf,
    /// The component's `config` table.
    pub config: &'a toml::Table,
}

type Factory<T> = Arc<dyn Fn(&ComponentCtx<'_>) -> Result<T, HostError> + Send + Sync>;

/// Policy factory.
pub type PolicyFactory = Factory<Arc<dyn PolicyProvider>>;
/// Forwarder factory.
pub type ForwarderFactory = Factory<Box<dyn Forwarder>>;
/// Store factory.
pub type StoreFactory = Factory<Arc<dyn MessageStore>>;

/// How sure a detector is that a device is usable as-is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Confidence {
    /// Known to speak the driver's protocol (after any setup named in the note).
    Likely,
    /// Could be one; test it (for example a generic USB serial adapter).
    Possible,
    /// Present, but rarely what the operator wants (on-board UARTs and the like).
    Unlikely,
}

/// A device a detector found attached to the host, offered to the operator.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DetectedDevice {
    /// What it appears to be ("Kenwood TH-D75", "USB serial adapter (FTDI)").
    pub label: String,
    /// Where it is (device path, USB ids, address).
    pub detail: String,
    /// The serial port's path or name, if it is one: also what a sound interface's
    /// push-to-talk line is on.
    pub port: Option<String>,
    /// How sure the detector is.
    pub confidence: Confidence,
    /// Setup the operator still has to do, or why there is no suggested driver.
    pub note: Option<String>,
    /// A driver configuration to start from; `None` when the device needs something
    /// else first (for example a sound-card interface that needs a software modem).
    pub driver: Option<DriverConfig>,
}

/// A software TNC that a driver can run, with its defaults for one driver instance.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TncProgram {
    /// Its type in the driver's configuration.
    pub id: &'static str,
    /// Name for people.
    pub title: &'static str,
    /// The startup command used unless the operator gives another.
    pub command: String,
    /// The settings file that command names.
    pub settings: String,
    /// Where the program was found on this computer, if it was.
    pub found: Option<String>,
    /// How to install it here.
    pub install: &'static str,
    /// It offers a pseudo terminal here, so that it needs no network port.
    pub pty: bool,
}

/// Lists the software TNCs for a state directory and driver instance name.
pub type TncPrograms = Arc<dyn Fn(&std::path::Path, &str) -> Vec<TncProgram> + Send + Sync>;

/// A radio that a driver configuration can put on the air.
#[derive(Debug, Clone)]
pub struct RadioLink {
    /// The id its link gets.
    pub link: String,
    /// What the link will report.
    pub caps: crate::caps::LinkCapabilities,
}

/// Works out, without starting anything, the radio that a driver configuration with this
/// sound input could transmit with. `None`: it cannot transmit, or is not valid.
pub type RadioCheck = Arc<
    dyn Fn(&std::path::Path, &DriverConfig, Option<&crate::audio::AudioConfig>) -> Option<RadioLink>
        + Send
        + Sync,
>;

/// Looks for attachable devices. Runs on a blocking thread and should finish within
/// about a second.
pub type Detector = Arc<dyn Fn() -> Vec<DetectedDevice> + Send + Sync>;

/// Every component kind this binary can create.
#[derive(Clone, Default)]
pub struct Registry {
    drivers: BTreeMap<&'static str, DriverKind>,
    detectors: Vec<Detector>,
    policies: BTreeMap<&'static str, PolicyFactory>,
    forwarders: BTreeMap<&'static str, ForwarderFactory>,
    stores: BTreeMap<&'static str, StoreFactory>,
    sound: Option<Arc<dyn SoundInputs>>,
    tnc: Option<TncPrograms>,
    radios: BTreeMap<&'static str, RadioCheck>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("drivers", &self.drivers.keys().collect::<Vec<_>>())
            .field("policies", &self.policies.keys().collect::<Vec<_>>())
            .field("forwarders", &self.forwarders.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

#[derive(serde::Deserialize)]
struct FloodCfg {
    #[serde(default = "four")]
    hops: u8,
}
const fn four() -> u8 {
    4
}

impl Registry {
    /// The components in this crate: `sim` driver; `baseline` and `receive-only`
    /// policies; `local-only` and `flood-test` forwarders; `memory` and `file` stores.
    #[must_use]
    pub fn with_builtins() -> Self {
        let mut r = Self::default();
        r.add_driver(
            "sim",
            InterfaceKind::Simulated,
            "In-process shared medium for tests",
            Arc::new(SimDriver::from_config),
        );
        r.add_policy(
            "baseline",
            Arc::new(|_| Ok(Arc::new(BaselinePolicy) as Arc<dyn PolicyProvider>)),
        );
        r.add_policy(
            "receive-only",
            Arc::new(|_| Ok(Arc::new(ReceiveOnlyPolicy) as Arc<dyn PolicyProvider>)),
        );
        r.add_forwarder(
            "local-only",
            Arc::new(|_| Ok(Box::new(LocalOnly) as Box<dyn Forwarder>)),
        );
        r.add_forwarder(
            "flood-test",
            Arc::new(|c| {
                let cfg: FloodCfg = parse_config(c.config)?;
                Ok(Box::new(FloodTest::new(cfg.hops)) as Box<dyn Forwarder>)
            }),
        );
        r.add_store(
            "memory",
            Arc::new(|_| Ok(Arc::new(MemoryStore::default()) as Arc<dyn MessageStore>)),
        );
        r.add_store(
            "file",
            Arc::new(|c| {
                Ok(Arc::new(FileStore::open(&c.state_dir.join("messages"))?)
                    as Arc<dyn MessageStore>)
            }),
        );
        r
    }

    /// Register a driver kind. Its drivers are off when set to `auto`, unless
    /// [`Registry::run_automatically`] says otherwise.
    pub fn add_driver(
        &mut self,
        kind: &'static str,
        interface: InterfaceKind,
        summary: &'static str,
        factory: DriverFactory,
    ) {
        self.drivers.insert(
            kind,
            DriverKind {
                kind,
                interface,
                summary,
                auto: false,
                factory,
            },
        );
    }

    /// Drivers of this kind run when set to `auto`. For kinds that need no settings, do
    /// no harm where their hardware is missing and notice when it appears.
    pub fn run_automatically(&mut self, kind: &str) {
        if let Some(k) = self.drivers.get_mut(kind) {
            k.auto = true;
        }
    }

    /// Whether a driver with this configuration runs: the operator's choice, or its
    /// kind's own default for `auto`.
    #[must_use]
    pub fn runs(&self, d: &DriverConfig) -> bool {
        match d.enabled {
            Enabled::On => true,
            Enabled::Off => false,
            Enabled::Auto => self.drivers.get(d.kind.as_str()).is_some_and(|k| k.auto),
        }
    }

    /// Register a device detector (usually alongside the driver kind it suggests).
    pub fn add_detector(&mut self, d: Detector) {
        self.detectors.push(d);
    }

    /// Register access to the computer's sound inputs.
    pub fn set_sound_inputs(&mut self, s: Arc<dyn SoundInputs>) {
        self.sound = Some(s);
    }

    /// The computer's sound inputs, if this build can use them.
    #[must_use]
    pub fn sound_inputs(&self) -> Option<Arc<dyn SoundInputs>> {
        self.sound.clone()
    }

    /// Register how to tell whether a driver of this kind can put a radio on the air.
    pub fn set_radio_check(&mut self, kind: &'static str, f: RadioCheck) {
        self.radios.insert(kind, f);
    }

    /// The radio that this driver would transmit with if it were running, for driver
    /// kinds that control a radio.
    #[must_use]
    pub fn radio_link(
        &self,
        state_dir: &std::path::Path,
        driver: &DriverConfig,
        sound: Option<&crate::audio::AudioConfig>,
    ) -> Option<RadioLink> {
        self.radios.get(driver.kind.as_str())?(state_dir, driver, sound)
    }

    /// Register the software TNCs a driver can run.
    pub fn set_tnc_programs(&mut self, f: TncPrograms) {
        self.tnc = Some(f);
    }

    /// The software TNCs in this build, with their defaults for a driver instance.
    #[must_use]
    pub fn tnc_programs(&self, state_dir: &std::path::Path, driver: &str) -> Vec<TncProgram> {
        self.tnc
            .as_ref()
            .map(|f| f(state_dir, driver))
            .unwrap_or_default()
    }

    /// Run every detector. Blocking; call it from a blocking thread.
    #[must_use]
    pub fn detect(&self) -> Vec<DetectedDevice> {
        let mut out: Vec<DetectedDevice> = self.detectors.iter().flat_map(|d| d()).collect();
        out.sort_by(|a, b| {
            a.confidence
                .cmp(&b.confidence)
                .then(a.detail.cmp(&b.detail))
        });
        out
    }

    /// Register a policy kind.
    pub fn add_policy(&mut self, kind: &'static str, f: PolicyFactory) {
        self.policies.insert(kind, f);
    }

    /// Register a forwarder kind.
    pub fn add_forwarder(&mut self, kind: &'static str, f: ForwarderFactory) {
        self.forwarders.insert(kind, f);
    }

    /// Register a store kind.
    pub fn add_store(&mut self, kind: &'static str, f: StoreFactory) {
        self.stores.insert(kind, f);
    }

    /// A driver kind.
    ///
    /// # Errors
    /// [`HostError::NotFound`].
    pub fn driver(&self, kind: &str) -> Result<&DriverKind, HostError> {
        self.drivers
            .get(kind)
            .ok_or_else(|| HostError::NotFound(format!("driver kind '{kind}' (not in this build)")))
    }

    /// Driver kinds in this build.
    pub fn driver_kinds(&self) -> impl Iterator<Item = &DriverKind> {
        self.drivers.values()
    }

    /// Names of registered policy, forwarder and store kinds.
    #[must_use]
    pub fn component_kinds(&self) -> BTreeMap<&'static str, Vec<&'static str>> {
        BTreeMap::from([
            ("policy", self.policies.keys().copied().collect()),
            ("forwarder", self.forwarders.keys().copied().collect()),
            ("store", self.stores.keys().copied().collect()),
        ])
    }

    /// Build a policy.
    ///
    /// # Errors
    /// Unknown kind or bad configuration.
    pub fn policy(
        &self,
        kind: &str,
        ctx: &ComponentCtx<'_>,
    ) -> Result<Arc<dyn PolicyProvider>, HostError> {
        (self
            .policies
            .get(kind)
            .ok_or_else(|| HostError::NotFound(format!("policy '{kind}'")))?)(ctx)
    }

    /// Build a forwarder.
    ///
    /// # Errors
    /// Unknown kind or bad configuration.
    pub fn forwarder(
        &self,
        kind: &str,
        ctx: &ComponentCtx<'_>,
    ) -> Result<Box<dyn Forwarder>, HostError> {
        (self
            .forwarders
            .get(kind)
            .ok_or_else(|| HostError::NotFound(format!("forwarder '{kind}'")))?)(ctx)
    }

    /// Build a store.
    ///
    /// # Errors
    /// Unknown kind or bad configuration.
    pub fn store(
        &self,
        kind: &str,
        ctx: &ComponentCtx<'_>,
    ) -> Result<Arc<dyn MessageStore>, HostError> {
        (self
            .stores
            .get(kind)
            .ok_or_else(|| HostError::NotFound(format!("store '{kind}'")))?)(ctx)
    }
}
