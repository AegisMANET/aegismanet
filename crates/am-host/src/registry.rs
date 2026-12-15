//! The component registry: every swappable part of the daemon, by kind name. The binary
//! registers what it was built with; configuration and the management API choose among
//! them at run time. Out-of-tree components register through the same calls.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use crate::auth::{Authenticator, TokenFileAuth};
use crate::caps::InterfaceKind;
use crate::config::DriverConfig;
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
/// Authenticator factory.
pub type AuthFactory = Factory<Arc<dyn Authenticator>>;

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
    /// How sure the detector is.
    pub confidence: Confidence,
    /// Setup the operator still has to do, or why there is no suggested driver.
    pub note: Option<String>,
    /// A driver configuration to start from; `None` when the device needs something
    /// else first (for example a sound-card interface that needs a software modem).
    pub driver: Option<DriverConfig>,
}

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
    auths: BTreeMap<&'static str, AuthFactory>,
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
    /// policies; `local-only` and `flood-test` forwarders; `memory` and `file` stores;
    /// `token-file` authenticator.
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
        r.add_auth(
            "token-file",
            Arc::new(|c| {
                let path = c.state_dir.join("users.toml");
                let (auth, created) = TokenFileAuth::open(&path)?;
                if created.is_some() {
                    tracing::warn!(path = %path.display(), "created user 'admin'; its token is in this file");
                }
                Ok(Arc::new(auth) as Arc<dyn Authenticator>)
            }),
        );
        r
    }

    /// Register a driver kind.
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
                factory,
            },
        );
    }

    /// Register a device detector (usually alongside the driver kind it suggests).
    pub fn add_detector(&mut self, d: Detector) {
        self.detectors.push(d);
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

    /// Register an authenticator kind.
    pub fn add_auth(&mut self, kind: &'static str, f: AuthFactory) {
        self.auths.insert(kind, f);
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

    /// Names of registered policy, forwarder, store and authenticator kinds.
    #[must_use]
    pub fn component_kinds(&self) -> BTreeMap<&'static str, Vec<&'static str>> {
        BTreeMap::from([
            ("policy", self.policies.keys().copied().collect()),
            ("forwarder", self.forwarders.keys().copied().collect()),
            ("store", self.stores.keys().copied().collect()),
            ("auth", self.auths.keys().copied().collect()),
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

    /// Build an authenticator.
    ///
    /// # Errors
    /// Unknown kind or bad configuration.
    pub fn auth(
        &self,
        kind: &str,
        ctx: &ComponentCtx<'_>,
    ) -> Result<Arc<dyn Authenticator>, HostError> {
        (self
            .auths
            .get(kind)
            .ok_or_else(|| HostError::NotFound(format!("authenticator '{kind}'")))?)(ctx)
    }
}
