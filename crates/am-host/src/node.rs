//! The running node: owns the components, carries out forwarder actions behind the
//! legal envelope, and lets every component be swapped while it runs.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::{broadcast, mpsc};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::auth::{Authenticator, Principal};
use crate::config::{ComponentRef, DriverConfig, Enabled, NodeConfig};
use crate::driver::{
    DriverContext, DriverState, DriverStatus, FrameSender, LinkEvent, LinkId, LinkSink,
};
use crate::error::HostError;
use crate::forwarder::{Action, Forwarder, ForwarderCtx, ForwarderInput, LinkView};
use crate::message::{Flow, Lifecycle, MessageId, MessageRecord, Submission};
use crate::persons::{PersonAuth, PersonSessions, SignIn, SignedIn};
use crate::policy::{PolicyContext, PolicyProvider};
use crate::profile::{MeshMode, ModeProfile, ProfileSet};
use crate::registry::{ComponentCtx, Registry};
use crate::store::{MessageStore, Query};
use crate::util;

/// Something that happened, for push to clients (SSE, IMAP IDLE, the web UI).
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum NodeEvent {
    /// A message was stored (submitted or received).
    Message {
        /// The record.
        record: Box<MessageRecord>,
    },
    /// A message changed state.
    MessageState {
        /// Id.
        id: MessageId,
        /// New state.
        state: Lifecycle,
    },
    /// A frame was not sent because the envelope or policy refused it.
    TransmitRefused {
        /// Link.
        link: LinkId,
        /// Message, if known.
        id: Option<MessageId>,
        /// Why.
        reason: String,
    },
    /// A link came up or its envelope changed.
    Link {
        /// The link.
        link: Box<LinkView>,
    },
    /// A link went down.
    LinkDown {
        /// Link.
        id: LinkId,
    },
    /// A driver's status changed.
    Driver {
        /// Instance.
        name: String,
        /// Status.
        status: DriverStatus,
    },
    /// A program run by a driver (a software TNC) printed a line. The latest are kept, see
    /// [`Node::program_output`].
    ProgramOutput(ProgramLine),
    /// Profile, policy, forwarder or operator settings changed.
    Config,
    /// A forwarder or the runtime raised (or cleared) a condition the operator should
    /// know about: a backed-up link, a spent airtime budget, a neighbour that stopped
    /// acknowledging (issue 72).
    Notice(crate::forwarder::Notice),
    /// A received message matched an alert rule (see [`crate::alerts`]).
    Alert {
        /// The rule's name.
        rule: String,
        /// What the client should do.
        actions: Vec<crate::alerts::AlertAction>,
        /// The message.
        id: MessageId,
        /// Its class.
        class: crate::message::MessageClass,
        /// Sender display name, if given (untrusted text).
        sender_name: Option<String>,
        /// The start of its text, on one line (untrusted text).
        excerpt: String,
    },
}

/// A line printed by a program that a driver runs.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ProgramLine {
    /// Counts up from 1, so that a reader can tell which lines it has.
    pub seq: u64,
    /// When, ms since the Unix epoch.
    pub at_ms: u64,
    /// Driver instance.
    pub name: String,
    /// The program.
    pub program: String,
    /// What it printed (untrusted text: a software TNC prints what it hears).
    pub line: String,
}

/// How many lines of program output are kept, for all drivers together.
const PROGRAM_LINES: usize = 300;

/// A driver instance as the operator sees it.
#[derive(Debug, Clone, Serialize)]
pub struct DriverInfo {
    /// Configuration.
    #[serde(flatten)]
    pub config: DriverConfig,
    /// Whether it is switched on, by the operator or, for `auto`, by its kind.
    pub on: bool,
    /// Status.
    pub status: DriverStatus,
}

/// What [`Node::reload_config`] did.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ReloadReport {
    /// Changes now in effect.
    pub applied: Vec<String>,
    /// Changes recorded that take effect at the next start.
    pub restart_needed: Vec<String>,
    /// Changes that could not be applied, with the reason.
    pub failed: Vec<String>,
}

impl ReloadReport {
    /// Nothing differed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.applied.is_empty() && self.restart_needed.is_empty() && self.failed.is_empty()
    }
}

/// Node summary.
#[derive(Debug, Clone, Serialize)]
pub struct NodeStatus {
    /// Node id (hex).
    pub node_id: String,
    /// Node key (Ed25519 public key, hex): a gateway's identity on the backbone, the
    /// `key` other gateways list it under in their `peers`.
    pub node_key: String,
    /// Display name.
    pub name: String,
    /// Daemon version.
    pub version: &'static str,
    /// Seconds since start.
    pub uptime_s: u64,
    /// Active profile id.
    pub profile: String,
    /// Mesh mode.
    pub mesh_mode: crate::profile::MeshMode,
    /// Component kinds in use.
    pub components: BTreeMap<&'static str, String>,
    /// Links up.
    pub links: usize,
    /// Operator callsign.
    pub callsign: Option<String>,
    /// Attended operation; otherwise unattended.
    pub attended: bool,
    /// Amateur mode: callsign plus licence declaration on record.
    pub amateur_mode: bool,
    /// This node is a gateway: it keeps the shared person
    /// directory and may grant responder rights.
    pub gateway: bool,
    /// When the licence was declared.
    pub licence_declared_ms: Option<u64>,
    /// The operator ordered radio silence: no radio link transmits (issue 72).
    pub radio_silence: bool,
    /// The running configuration differs from the config file (changes applied but not
    /// saved). `None` when the node was started without a file.
    pub config_unsaved: Option<bool>,
}

struct LinkEntry {
    view: LinkView,
    /// What waits to be handed to the driver (issue 63).
    queue: Arc<Mutex<crate::txq::TxQueue>>,
    /// Wakes the link's feeder when something is queued.
    wake: Arc<tokio::sync::Notify>,
    /// The link takes retune commands.
    tunable: bool,
    /// Stops the link's feeder when the link goes down.
    stop: CancellationToken,
    /// Units handed to a confirming driver whose frames' fates are not all known yet
    /// (issue 71). `None` for drivers that do not confirm.
    unconfirmed: Option<Arc<Mutex<std::collections::VecDeque<Unconfirmed>>>>,
    /// The run of the driver instance that the link belongs to.
    run: u64,
}

/// A unit handed to a confirming driver, frame by frame.
#[derive(Debug, Default)]
struct Unconfirmed {
    key: Option<u64>,
    /// Frames handed so far.
    frames: usize,
    /// The last frame has not been handed yet.
    open: bool,
    /// Frames the driver reported on.
    done: usize,
    /// Why a frame was dropped, if one was.
    dropped: Option<String>,
    frequency_hz: Option<u64>,
}

impl LinkEntry {
    fn view(&self) -> LinkView {
        let mut v = self.view.clone();
        v.queue = self.queue.lock().expect("lock").view(util::now_ms());
        v
    }
}

struct DriverInstance {
    cfg: DriverConfig,
    status: DriverStatus,
    cancel: Option<CancellationToken>,
}

/// What this node knows of a message it holds for a person.
#[derive(Debug, Default)]
struct PersonMail {
    /// Whose it is (identity id, hex), once known.
    person: Option<String>,
    /// The nodes it was sent on to.
    sent_to: Vec<String>,
    /// It had been sent on before this node restarted.
    resumed: bool,
    /// When the gateways were last asked where the person is, unix ms.
    asked_ms: u64,
}

struct Inner {
    gateway: crate::gateway::GatewayDirectory,
    node_id: String,
    node_key: String,
    node_secret: crate::driver::NodeSecret,
    registry: Registry,
    state_dir: PathBuf,
    config_path: Option<PathBuf>,
    // Held while someone sets a new node up.
    setup: Mutex<()>,
    started_ms: u64,
    cfg: RwLock<NodeConfig>,
    profiles: RwLock<ProfileSet>,
    active: RwLock<Arc<ModeProfile>>,
    policy: RwLock<Arc<dyn PolicyProvider>>,
    forwarder: Mutex<Box<dyn Forwarder>>,
    store: Arc<dyn MessageStore>,
    auth: Arc<dyn Authenticator>,
    persons: Arc<PersonSessions>,
    vault: Arc<crate::vault::Vault>,
    admins: Arc<crate::admins::Admins>,
    callsigns: crate::callsigns::Callsigns,
    directory: Arc<crate::directory::PersonDirectory>,
    /// Lookups sent to nodes that keep the list of people, by query id.
    asked: Mutex<HashMap<[u8; 8], Asked>>,
    /// Neighbours' registrations and lookups that wait until such a node is connected, and
    /// since when, unix ms.
    to_keepers: Mutex<Vec<(crate::dirmsg::DirMessage, u64)>>,
    /// Registrations sent to such nodes: person, node and time of the listing, and when it
    /// was sent, unix ms.
    placed: Mutex<HashMap<Placed, u64>>,
    /// When the people here were last looked over for that, unix ms.
    placed_at: Mutex<u64>,
    /// Mail for persons held at this node, for sending it on when they move.
    person_mail: Mutex<HashMap<MessageId, PersonMail>>,
    /// When that mail was last looked over, unix ms.
    person_mail_at: Mutex<u64>,
    /// On a gateway: registrations and identity documents that came apart.
    joiner: Mutex<crate::dirmsg::Joiner>,
    links: RwLock<BTreeMap<LinkId, LinkEntry>>,
    /// Airtime meters of links that went down, kept so that a link that comes back
    /// does not start with a fresh duty-cycle budget.
    meters: Mutex<HashMap<LinkId, crate::txq::DutyMeter>>,
    /// The operator's callsign in amateur mode and whether operation is attended, for
    /// drivers (issues 73, 75).
    operator_call: tokio::sync::watch::Sender<crate::driver::OperatorOnAir>,
    /// Radio silence and receive-only links (issue 72).
    radio: Mutex<crate::radio_controls::RadioControls>,
    /// Link conditions raised to the operator and not yet cleared (issue 72).
    raised: Mutex<std::collections::BTreeSet<(LinkId, &'static str)>>,
    drivers: Mutex<BTreeMap<String, DriverInstance>>,
    /// Receive volume meters, by driver instance name.
    audio: Mutex<BTreeMap<String, crate::audio::Monitor>>,
    /// The `[audio]` settings, for drivers.
    sound: tokio::sync::watch::Sender<BTreeMap<String, crate::audio::AudioConfig>>,
    /// The latest lines printed by programs that drivers run, in memory only.
    output: Mutex<std::collections::VecDeque<ProgramLine>>,
    link_tx: mpsc::Sender<LinkEvent>,
    bus: broadcast::Sender<NodeEvent>,
    cancel: CancellationToken,
    /// Counts drivers that have not finished, stopped ones still cleaning up included.
    running: TaskTracker,
}

/// A link whose oldest queued unit has waited this long is reported backed up.
const BACKED_UP_MS: u64 = 5 * 60_000;

/// Who directory messages are sent as (not a valid user name, so no mailbox).
const DIRECTORY_SENDER: &str = "@directory";
/// How often the same lookup is sent to the gateways, at most.
pub const ASK_AGAIN_MS: u64 = 10 * 60 * 1000;
/// The same over the internet.
const ASK_ONLINE_AGAIN_MS: u64 = 15 * 1000;
/// How long answers to a lookup are taken.
const ANSWER_WAIT_MS: u64 = 2 * 3600 * 1000;
/// How long a listing sent to the gateways stands before a sign-in sends it again
/// (gateway entries lapse after [`crate::directory::DIRECTORY_DAYS`]).
const REREGISTER_S: u64 = 7 * 24 * 3600;
/// How far a gateway's word of a person signing in goes, in radio hops.
const MOVED_HOPS: u8 = 3;
/// A person not seen here for this long registers again when they sign in, as they may
/// have been at another node meanwhile.
const AWAY_S: u64 = 36 * 3600;
/// Mail for a person who does not come for it: how long until this node asks the gateways
/// where they are, and how long until it asks again.
const ASK_WHERE_MS: u64 = 30 * 60 * 1000;
const ASK_WHERE_AGAIN_MS: u64 = 6 * 3600 * 1000;
/// How often the mail held for persons is looked over.
const PERSON_MAIL_EVERY_MS: u64 = 60 * 1000;
/// Lifetime of lookups and answers.
const QUERY_LIFETIME_S: u32 = 3600;
/// How many connected nodes that keep the list of people a message for one goes to.
const KEEPERS_ASKED: usize = 2;
/// Most neighbours' lookups open, and most messages waiting, for such a node.
const PASSED_MAX: usize = 256;
/// How long such a message waits.
const WAIT_FOR_KEEPER_MS: u64 = 24 * 3600 * 1000;
/// How often the people here are looked over for registering with such nodes, and how
/// many registrations are sent at a time.
const PLACE_EVERY_MS: u64 = 5 * 1000;
const PLACED_AT_ONCE: usize = 32;
/// How long until a registration without an answer is sent again.
const PLACE_AGAIN_MS: u64 = 10 * 60 * 1000;
/// How long the way to a person stands at least before another node comes first in it.
const REROUTE_S: u64 = 10 * 60;

/// A person, a node that keeps the list, and when the listing was made.
type Placed = ([u8; 16], [u8; 16], u64);

/// A lookup sent to nodes that keep the list of people.
#[derive(Debug, Clone)]
struct Asked {
    q: String,
    /// When, unix ms.
    at_ms: u64,
    /// Sent to them directly, not to any gateway nearby.
    directly: bool,
    /// The neighbour that asked, if it was not this node.
    from: Option<String>,
}

/// A person to create at the desk ([`Node::create_person`]).
#[derive(Clone, Copy)]
pub struct NewPerson<'a> {
    /// Full name, for people to read; may be empty.
    pub full_name: &'a str,
    /// The handle's name part (`janesmith`).
    pub name: &'a str,
    /// Archive password.
    pub password: &'a str,
    /// Also require the recovery card to open the archive.
    pub card_factor: bool,
    /// The person's choice to be listed in the directory.
    pub list_in_directory: bool,
    /// Keep the sealed archive here, so they can sign in here by name and password.
    pub keep: bool,
}

/// A person known at this node, for its admins (the Users page).
#[derive(Debug, Clone, serde::Serialize)]
pub struct PersonView {
    /// Identity id, 32 hex digits.
    pub identity_id: String,
    /// Their address (`admin@<node id>.aegis.mesh` for the node admin).
    pub address: String,
    /// Full name, if any.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub full_name: String,
    /// Listed in the directory.
    pub listed: bool,
    /// Last signed in here (or created here), unix minutes; 0 if unknown.
    pub seen_min: u32,
    /// The node a registration came from, on a gateway (see the directory).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub via: String,
    /// Their archive is kept here: they can sign in by name and password.
    pub kept: bool,
    /// Admin rights on this node.
    pub admin: bool,
    /// The node's own admin.
    pub node_admin: bool,
}

/// A person created at the desk: what to hand them.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CreatedPerson {
    /// `name-NNNNNN@user.aegis.mesh`.
    pub address: String,
    /// Identity fingerprint.
    pub fingerprint: String,
    /// Identity id, 32 hex digits.
    pub identity_id: String,
    /// The recovery card's code, to write down and keep apart from the archive.
    pub recovery_code: String,
    /// The sealed archive file.
    #[serde(skip)]
    pub archive: Vec<u8>,
}

/// What the owner of a new node fills in ([`Node::set_up`]).
#[derive(Clone, Copy)]
pub struct FirstPerson<'a> {
    /// The one-time code from `am-node open`.
    pub code: &'a str,
    /// What the node is called from now on.
    pub node_name: &'a str,
    /// The owner. Their archive is kept here.
    pub person: NewPerson<'a>,
}

/// A person who lost their archive, rebuilding it from their recovery card
/// ([`Node::recover_person`]).
pub struct Recovery<'a> {
    /// The recovery card's code, as typed or scanned.
    pub code: &'a str,
    /// Their address or handle; needed only when this node does not know them.
    pub address: Option<&'a str>,
    /// The new archive's password.
    pub password: &'a str,
    /// The person's choice to be listed in the directory.
    pub list_in_directory: bool,
    /// Keep the new archive here, so they can sign in here by name and password.
    pub keep: bool,
}

/// A rebuilt archive: what to hand the person.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Recovered {
    /// `name-NNNNNN@user.aegis.mesh`, as before.
    pub address: String,
    /// Identity fingerprint, as before.
    pub fingerprint: String,
    /// Identity id, 32 hex digits.
    pub identity_id: String,
    /// The new identity document's version.
    pub version: u32,
    /// The new sealed archive file.
    #[serde(skip)]
    pub archive: Vec<u8>,
}

/// A recovery code given with a request, if any.
fn parse_card(card: Option<&str>) -> Result<Option<crate::am_identity::RecoveryCard>, HostError> {
    card.map(str::trim)
        .filter(|c| !c.is_empty())
        .map(crate::am_identity::RecoveryCard::parse)
        .transpose()
        .map_err(|_| HostError::Refused("that recovery code does not read".into()))
}

fn am_identity_address(handle: &str) -> String {
    crate::am_identity::Handle::parse(handle).map_or_else(|_| handle.to_string(), |h| h.address())
}

/// A running node. Cheap to clone.
#[derive(Clone)]
pub struct Node {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node")
            .field("id", &self.inner.node_id)
            .finish_non_exhaustive()
    }
}

fn check_licence(p: &ModeProfile, cfg: &NodeConfig) -> Result<(), HostError> {
    if p.requires_licence && !cfg.operator.licensed() {
        return Err(HostError::Refused(format!(
            "profile '{}' needs amateur mode: an operator callsign and a licence declaration",
            p.id
        )));
    }
    Ok(())
}

fn allowed_ranges(cfg: &NodeConfig, profile: &ModeProfile) -> crate::frequencies::AllowedRanges {
    crate::frequencies::AllowedRanges::new(
        profile,
        cfg.mode.region,
        cfg.mode.frequencies.get(&profile.id),
    )
}

/// Whether the station's callsign is this person's to change: they are an admin here and
/// either on record as the operator, or, where nobody is (configurations from earlier
/// versions), `call` is the station's callsign in some form (`EA/W1ABC` for `W1ABC`).
fn is_operator(
    op: &crate::config::OperatorSection,
    admin: bool,
    identity_id: &str,
    call: Option<&str>,
) -> bool {
    use crate::station_id::home_call;
    admin
        && match (&op.person, &op.callsign, call) {
            (Some(p), _, _) => p == identity_id,
            (None, Some(station), Some(call)) => {
                home_call(station).eq_ignore_ascii_case(home_call(call))
            }
            _ => false,
        }
}

/// Bring the station's callsign in line with the one its operator entered on their
/// profile, which may have changed since the configuration was saved.
fn follow_person(
    op: &mut crate::config::OperatorSection,
    callsigns: &crate::callsigns::Callsigns,
    is_admin: impl Fn(&str) -> bool,
) {
    let Some(person) = op.person.clone().filter(|p| is_admin(p)) else {
        return;
    };
    let Some(call) = callsigns.get(&person) else {
        return;
    };
    if op.callsign.as_ref() != Some(&call) {
        tracing::info!(callsign = %call, "using the callsign on the operator's profile");
        op.callsign = Some(call);
    }
}

/// What the drivers are told about the operator.
fn operator_on_air(cfg: &NodeConfig, profile: &ModeProfile) -> crate::driver::OperatorOnAir {
    crate::driver::OperatorOnAir {
        callsign: cfg
            .operator
            .licensed()
            .then(|| cfg.operator.callsign.clone())
            .flatten(),
        attended: cfg.operator.attended,
        emergency: profile.mesh_mode == MeshMode::Emergency,
        ranges: Arc::new(allowed_ranges(cfg, profile)),
    }
}

impl Node {
    /// Build every component from `cfg`, start the configured drivers, and run.
    /// `config_path` is where [`Node::save_config`] writes.
    ///
    /// # Errors
    /// Configuration errors or a component that cannot be built.
    pub async fn start(
        cfg: NodeConfig,
        registry: Registry,
        config_path: Option<PathBuf>,
    ) -> Result<Self, HostError> {
        cfg.validate()?;
        let state_dir = cfg.node.state_dir.clone();
        std::fs::create_dir_all(&state_dir)?;
        let node_key = crate::identity::load_or_create(&state_dir)?;
        let node_id = util::hex(&node_key.node_id());
        let node_secret = crate::driver::NodeSecret(node_key.seed());
        let profiles = ProfileSet::load(cfg.mode.profiles_dir.as_deref())?;
        let active = profiles
            .get(&cfg.mode.profile)
            .cloned()
            .ok_or_else(|| HostError::NotFound(format!("profile '{}'", cfg.mode.profile)))?;
        check_licence(&active, &cfg)?;
        fn cc<'a>(dir: &Path, c: &'a ComponentRef) -> ComponentCtx<'a> {
            ComponentCtx {
                state_dir: dir.to_path_buf(),
                config: &c.config,
            }
        }
        let comps = cfg.components.clone();
        let policy = registry.policy(&comps.policy.kind, &cc(&state_dir, &comps.policy))?;
        let forwarder =
            registry.forwarder(&comps.forwarder.kind, &cc(&state_dir, &comps.forwarder))?;
        let store = registry.store(&comps.store.kind, &cc(&state_dir, &comps.store))?;
        if comps.auth.is_some() {
            tracing::warn!(
                "[components] auth is no longer used: everyone signs in as a person \
                 (`am-node token` shows the node admin)"
            );
        }
        let persons = Arc::new(PersonSessions::new());
        let vault = Arc::new(crate::vault::Vault::open(&state_dir)?);
        let admins = Arc::new(crate::admins::Admins::load(&state_dir)?);
        let callsigns = crate::callsigns::Callsigns::load(&state_dir)?;
        let mut cfg = cfg;
        follow_person(&mut cfg.operator, &callsigns, |p| {
            admins.contains(p) || vault.is_node_admin(p)
        });
        let directory = Arc::new(crate::directory::PersonDirectory::load(&state_dir)?);
        directory.set_self(node_key.public());
        let auth: Arc<dyn Authenticator> = Arc::new(PersonAuth::new(persons.clone()));

        let (link_tx, link_rx) = mpsc::channel(1024);
        let (bus, _) = broadcast::channel(1024);
        let drivers = cfg.drivers.clone();
        let operator_call = operator_on_air(&cfg, &active);
        let radio = crate::radio_controls::RadioControls::load(&state_dir);
        if radio.silence {
            tracing::warn!("radio silence ordered by the operator is in force");
        }
        let node = Self {
            inner: Arc::new(Inner {
                gateway: crate::gateway::GatewayDirectory::default(),
                node_id,
                node_key: util::hex(&node_key.public()),
                node_secret,
                registry,
                state_dir,
                config_path,
                setup: Mutex::new(()),
                started_ms: util::now_ms(),
                sound: tokio::sync::watch::Sender::new(cfg.audio.clone()),
                output: Mutex::new(std::collections::VecDeque::new()),
                cfg: RwLock::new(cfg),
                profiles: RwLock::new(profiles),
                active: RwLock::new(Arc::new(active)),
                policy: RwLock::new(policy),
                forwarder: Mutex::new(forwarder),
                store,
                auth,
                persons,
                vault,
                admins,
                callsigns,
                directory,
                asked: Mutex::new(HashMap::new()),
                to_keepers: Mutex::new(Vec::new()),
                placed: Mutex::new(HashMap::new()),
                placed_at: Mutex::new(0),
                person_mail: Mutex::new(HashMap::new()),
                person_mail_at: Mutex::new(0),
                joiner: Mutex::new(crate::dirmsg::Joiner::default()),
                links: RwLock::new(BTreeMap::new()),
                meters: Mutex::new(HashMap::new()),
                operator_call: tokio::sync::watch::Sender::new(operator_call),
                radio: Mutex::new(radio),
                raised: Mutex::new(std::collections::BTreeSet::new()),
                drivers: Mutex::new(BTreeMap::new()),
                audio: Mutex::new(BTreeMap::new()),
                link_tx,
                bus,
                cancel: CancellationToken::new(),
                running: TaskTracker::new(),
            }),
        };
        node.spawn_loops(link_rx);
        for d in drivers {
            node.install_driver(d);
        }
        node.sync_audio();
        tracing::info!(node_id = %node.inner.node_id, "node started");
        Ok(node)
    }

    fn spawn_loops(&self, mut link_rx: mpsc::Receiver<LinkEvent>) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = me.inner.cancel.cancelled() => break,
                    ev = link_rx.recv() => match ev {
                        Some(ev) => me.on_link_event(ev),
                        None => break,
                    },
                }
            }
        });
        let me = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    () = me.inner.cancel.cancelled() => break,
                    _ = tick.tick() => me.on_tick(),
                }
            }
        });
    }

    /// Tell drivers and background tasks to stop. Returns at once; wait for
    /// [`Node::drivers_stopped`] before ending the process.
    pub fn shutdown(&self) {
        self.inner.cancel.cancel();
        self.inner.running.close();
    }

    /// Resolves when the node has been shut down and every driver has finished cleaning
    /// up: the backbone has said goodbye to other gateways and saved its address book,
    /// an ad-hoc Wi-Fi network has been left. A driver can take a while (a radio that
    /// does not answer), so callers should give up after a time.
    pub async fn drivers_stopped(&self) {
        self.inner.running.wait().await;
    }

    /// Resolves when the node has been shut down.
    pub async fn stopped(&self) {
        self.inner.cancel.cancelled().await;
    }

    /// This node's id (hex).
    #[must_use]
    pub fn node_id(&self) -> &str {
        &self.inner.node_id
    }

    /// Persons signed in at this node.
    #[must_use]
    pub fn persons(&self) -> Arc<PersonSessions> {
        self.inner.persons.clone()
    }

    /// Sign a person in from their archive, checking their credentials against the
    /// configured `[trust]` roots. Blocks for the archive's key derivation (about a
    /// second): call it from a blocking task.
    ///
    /// # Errors
    /// Bad `[trust]` configuration, or see [`PersonSessions::sign_in`].
    pub fn sign_in(&self, req: &SignIn<'_>) -> Result<SignedIn, HostError> {
        let trust = self.inner.cfg.read().expect("lock").trust.to_config()?;
        let (signed, doc) = self
            .inner
            .persons
            .sign_in(req, &trust, &|id| self.standing(id))?;
        let Some(p) = &signed.principal.person else {
            return Ok(signed);
        };
        let node_admin = signed.principal.name == crate::vault::ADMIN_NAME;
        if req.keep && !node_admin {
            if let Err(e) = self.inner.vault.keep(
                crate::vault::Kept {
                    identity_id: p.identity_id.clone(),
                    handle: doc.handle().as_str().to_string(),
                    node_admin: false,
                },
                req.archive,
            ) {
                tracing::warn!(error = %e, "could not keep the archive");
            }
        }
        // The node's own admin is never in a directory.
        if !node_admin {
            self.listing_after_sign_in(&signed, p, &doc, req.list_in_directory);
        }
        Ok(signed)
    }

    /// After a sign-in: record the person's listing choice and newest identity
    /// document, and tell the gateways when either changed or was last sent a while ago.
    fn listing_after_sign_in(
        &self,
        signed: &SignedIn,
        p: &crate::persons::PersonRef,
        doc: &crate::am_identity::IdentityDoc,
        list_in_directory: bool,
    ) {
        {
            let hex = util::hex(&doc.encode());
            let now_s = util::now_ms() / 1000;
            // Signing in again (a mail client every few hours) changes nothing and sends
            // nothing, unless the listing was last sent a while ago.
            let unchanged = self
                .inner
                .directory
                .local()
                .into_iter()
                .find(|e| e.identity_id == p.identity_id)
                .is_some_and(|e| {
                    !e.forgotten
                        && e.via.is_empty()
                        && e.listed == list_in_directory
                        && e.identity_doc == hex
                        && !e.said.is_empty()
                        && now_s.saturating_sub(u64::from(e.seen_min) * 60) < AWAY_S
                        && now_s.saturating_sub(e.changed_s) < REREGISTER_S
                });
            if unchanged {
                self.inner.directory.touch(&p.identity_id);
            } else {
                self.set_listed(p, list_in_directory);
                self.inner
                    .directory
                    .update(&p.identity_id, |e| e.identity_doc = hex);
                self.register_session(&signed.token, p, true);
            }
        }
    }

    /// The newest identity document this node holds for a person: from its directory,
    /// or (on a gateway) one that came over the mesh.
    fn known_doc(&self, identity_id: &str) -> Option<crate::am_identity::IdentityDoc> {
        let from_dir = self
            .inner
            .directory
            .local()
            .into_iter()
            .find(|e| e.identity_id == identity_id)
            .and_then(|e| util::unhex_vec(&e.identity_doc))
            .and_then(|b| crate::am_identity::IdentityDoc::decode(&b).ok());
        let joined = util::unhex(identity_id)
            .and_then(|id| self.inner.joiner.lock().expect("lock").doc(&id));
        [from_dir, joined]
            .into_iter()
            .flatten()
            .max_by_key(crate::am_identity::IdentityDoc::version)
    }

    /// Sign a person in with a boarding pass (its text, as scanned) and the pass's
    /// password. The person's listing stays as it was. Blocks for the pass's key
    /// derivation (about a second): call it from a blocking task.
    ///
    /// # Errors
    /// See [`PersonSessions::sign_in_pass`].
    pub fn sign_in_pass(&self, text: &str, password: &str) -> Result<SignedIn, HostError> {
        let (signed, doc) = self.inner.persons.sign_in_pass(
            text,
            password.as_bytes(),
            &|id| self.known_doc(id),
            &|id| self.standing(id),
        )?;
        let Some(p) = &signed.principal.person else {
            return Ok(signed);
        };
        if signed.principal.name != crate::vault::ADMIN_NAME {
            let listed = self
                .inner
                .directory
                .local()
                .into_iter()
                .find(|e| e.identity_id == p.identity_id && !e.forgotten)
                .is_none_or(|e| e.listed);
            self.listing_after_sign_in(&signed, p, &doc, listed);
        }
        Ok(signed)
    }

    /// Sign in by name (`admin`, a handle or an address) and password, from the archive
    /// this node keeps (see [`crate::vault`]). The person's listing stays as it was.
    /// Blocks for the archive's key derivation (about a second): call it from a blocking
    /// task.
    ///
    /// # Errors
    /// [`HostError::Unauthorized`] for an unknown name or wrong password, otherwise as
    /// [`Node::sign_in`].
    pub fn sign_in_name(
        &self,
        name: &str,
        password: &str,
        card: Option<&str>,
    ) -> Result<SignedIn, HostError> {
        let Some((kept, archive)) = self.inner.vault.find(name) else {
            return Err(HostError::Unauthorized);
        };
        let listed = self
            .inner
            .directory
            .local()
            .into_iter()
            .find(|e| e.identity_id == kept.identity_id && !e.forgotten)
            .is_none_or(|e| e.listed);
        self.sign_in(&SignIn {
            archive: &archive,
            password: password.as_bytes(),
            card,
            list_in_directory: listed,
            keep: false,
        })
    }

    /// Who `user` with `password` is, for mail clients: a session token as the password,
    /// the password of a person whose session is live, or else a sign-in by name from the
    /// archive kept here (which blocks for about a second: call it from a blocking task).
    #[must_use]
    pub fn log_in(&self, user: &str, password: &str) -> Option<Principal> {
        if let Some(p) = self.inner.auth.by_password(user, password) {
            return Some(p);
        }
        self.sign_in_name(user, password, None)
            .ok()
            .map(|s| s.principal)
    }

    fn is_admin(&self, identity_id: &str) -> bool {
        self.inner.admins.contains(identity_id) || self.inner.vault.is_node_admin(identity_id)
    }

    fn standing(&self, identity_id: &str) -> crate::persons::Standing {
        crate::persons::Standing {
            admin: self.inner.admins.contains(identity_id),
            node_admin_address: self
                .inner
                .vault
                .get(identity_id)
                .filter(|k| k.node_admin)
                .map(|_| crate::vault::admin_address(&self.inner.node_id)),
        }
    }

    /// Make the node's own admin person if there is none yet. Blocks for the archive's
    /// key derivation the first time: call it from a blocking task.
    ///
    /// # Errors
    /// The archive cannot be made or written.
    pub fn ensure_admin(&self) -> Result<crate::vault::AdminLogin, HostError> {
        self.inner.vault.ensure_admin(&self.inner.node_id)
    }

    /// Give a person admin rights on this node, or take them away. Admin rights are
    /// this node's alone.
    ///
    /// # Errors
    /// [`HostError::Refused`] for the node's own admin, or the list cannot be saved.
    pub fn set_admin(&self, identity_id: &str, admin: bool) -> Result<(), HostError> {
        if self
            .inner
            .vault
            .get(identity_id)
            .is_some_and(|k| k.node_admin)
        {
            return Err(HostError::Refused(
                "the node's own admin is always an admin".into(),
            ));
        }
        self.inner.admins.set(identity_id, admin)?;
        self.inner.persons.set_admin(identity_id, admin);
        Ok(())
    }

    /// Forget a person at this node: their directory entry, kept archive and admin
    /// rights, and end their sessions. Returns whether they were known.
    ///
    /// # Errors
    /// [`HostError::Refused`] for the node's own admin.
    pub fn forget_person(&self, identity_id: &str) -> Result<bool, HostError> {
        let kept = self.inner.vault.forget(identity_id)?;
        let listed = self.inner.directory.remove(identity_id);
        self.inner.admins.set(identity_id, false)?;
        self.inner.callsigns.set(identity_id, None)?;
        {
            // The station keeps its callsign, now nobody's in particular.
            let mut cfg = self.inner.cfg.write().expect("lock");
            if cfg.operator.person.as_deref() == Some(identity_id) {
                cfg.operator.person = None;
            }
        }
        self.inner.persons.sign_out_person(identity_id);
        // The folders of their mail program. The id is known here, so it is no path.
        if kept || listed {
            let dir = self.config().node.state_dir.join("mail").join(identity_id);
            if let Err(e) = std::fs::remove_dir_all(dir) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(error = %e, "mail folders can't be removed");
                }
            }
        }
        Ok(kept || listed)
    }

    /// Everyone known at this node, for its admins: the node admin first, then people
    /// most recently seen first.
    #[must_use]
    pub fn people(&self) -> Vec<PersonView> {
        let kept = self.inner.vault.list();
        let mut out: Vec<PersonView> = Vec::new();
        if let Some(a) = kept.iter().find(|k| k.node_admin) {
            out.push(PersonView {
                identity_id: a.identity_id.clone(),
                address: crate::vault::admin_address(&self.inner.node_id),
                full_name: String::new(),
                listed: false,
                seen_min: 0,
                via: String::new(),
                kept: true,
                admin: true,
                node_admin: true,
            });
        }
        let kept_ids: std::collections::BTreeSet<&str> =
            kept.iter().map(|k| k.identity_id.as_str()).collect();
        let mut seen = std::collections::BTreeSet::new();
        for e in self.inner.directory.entries() {
            seen.insert(e.identity_id.clone());
            out.push(PersonView {
                kept: kept_ids.contains(e.identity_id.as_str()),
                admin: self.inner.admins.contains(&e.identity_id),
                identity_id: e.identity_id,
                address: e.address,
                full_name: e.full_name,
                listed: e.listed,
                seen_min: e.seen_min,
                via: e.via,
                node_admin: false,
            });
        }
        // Kept here but lapsed from the directory.
        for k in kept
            .iter()
            .filter(|k| !k.node_admin && !seen.contains(&k.identity_id))
        {
            out.push(PersonView {
                identity_id: k.identity_id.clone(),
                address: am_identity_address(&k.handle),
                full_name: String::new(),
                listed: false,
                seen_min: 0,
                via: String::new(),
                kept: true,
                admin: self.inner.admins.contains(&k.identity_id),
                node_admin: false,
            });
        }
        out
    }

    /// Keep a person's archive at this node, so they can sign in here by name and
    /// password. The password must open it (it is checked, not kept). With `only`, the
    /// archive must be that person's (a person keeping their own from the Me page);
    /// without, an admin keeps it for someone at the desk. Blocks for the key
    /// derivation: call it from a blocking task. Returns the person's address.
    ///
    /// # Errors
    /// As [`PersonSessions::open`]; [`HostError::Refused`] for someone else's archive,
    /// an identity that moved to a successor, or this node's own admin's.
    pub fn keep_archive(
        &self,
        archive: &[u8],
        password: &str,
        card: Option<&str>,
        only: Option<&str>,
    ) -> Result<String, HostError> {
        let contents = self
            .inner
            .persons
            .open(archive, password.as_bytes(), card)?;
        let doc = &contents.identity;
        if doc.successor().is_some() {
            return Err(HostError::Refused(
                "this identity has moved to a successor".into(),
            ));
        }
        let id = util::hex(&doc.identity_id().0);
        if only.is_some_and(|o| o != id) {
            return Err(HostError::Refused(
                "this archive is someone else's, not yours".into(),
            ));
        }
        let kept = self.inner.vault.get(&id);
        if only.is_none() && kept.as_ref().is_some_and(|k| k.node_admin) {
            return Err(HostError::Refused(
                "that is this node's own admin; they replace it from their Me page".into(),
            ));
        }
        self.inner.vault.keep(
            crate::vault::Kept {
                identity_id: id,
                handle: doc.handle().as_str().to_string(),
                node_admin: false,
            },
            archive,
        )?;
        Ok(if kept.is_some_and(|k| k.node_admin) {
            crate::vault::admin_address(&self.inner.node_id)
        } else {
            doc.handle().address()
        })
    }

    /// The signed-in person changes the password of the archive kept here, and gets the
    /// archive back sealed under the new password, to replace the file they carry (which
    /// still opens with the old one). An archive that needs its recovery card keeps
    /// needing it. Blocks for two key derivations: call it from a blocking task.
    /// Returns a file name and the file.
    ///
    /// # Errors
    /// [`HostError::Unauthorized`] for a wrong current password, [`HostError::Refused`]
    /// when no archive is kept here, the new password is shorter than 8 characters, or
    /// the archive also needs its recovery card and `card` is missing or does not read.
    pub fn change_password(
        &self,
        who: &Principal,
        old: &str,
        new: &str,
        card: Option<&str>,
    ) -> Result<(String, Vec<u8>), HostError> {
        use crate::am_identity::archive::{self, KdfParams, ReadPolicy};
        if who.person.is_none() {
            return Err(HostError::Unauthorized);
        }
        if new.chars().count() < 8 {
            return Err(HostError::Refused(
                "the password needs at least 8 characters".into(),
            ));
        }
        let (kept, bytes) = self.kept_copy(who)?;
        let card = parse_card(card)?;
        let needs_card = archive::header_info(&bytes)
            .map_err(|e| HostError::Refused(format!("archive: {e}")))?
            .needs_card;
        let contents = archive::open(
            &bytes,
            old.as_bytes(),
            card.as_ref(),
            &ReadPolicy::default(),
        )
        .map_err(|e| match e {
            // Not Unauthorized: the session is fine, only this password is wrong.
            crate::am_identity::Error::ArchiveLocked => {
                HostError::Refused("wrong current password".into())
            }
            crate::am_identity::Error::CardRequired => {
                HostError::Refused(crate::error::CARD_REQUIRED.into())
            }
            other => HostError::Refused(format!("archive: {other}")),
        })?;
        let sealed = archive::seal(&contents, new.as_bytes(), needs_card, KdfParams::default())
            .map_err(|e| HostError::Refused(format!("archive: {e}")))?;
        self.inner.vault.keep(kept.clone(), &sealed)?;
        if kept.node_admin {
            self.inner.vault.set_admin_password(None)?;
        }
        tracing::info!(person = %who.name, "archive password changed");
        Ok((self.kept_file_name(&kept), sealed))
    }

    fn kept_file_name(&self, kept: &crate::vault::Kept) -> String {
        if kept.node_admin {
            format!("admin-{}.aegis", self.inner.node_id)
        } else {
            format!("{}.aegis", kept.handle)
        }
    }

    /// The signed-in person (`token`) lists or unlists themself.
    ///
    /// # Errors
    /// [`HostError::Refused`] for the node's own admin, who is never listed.
    pub fn set_own_listing(
        &self,
        token: &str,
        person: &crate::persons::PersonRef,
        listed: bool,
    ) -> Result<(), HostError> {
        if self
            .inner
            .vault
            .get(&person.identity_id)
            .is_some_and(|k| k.node_admin)
        {
            return Err(HostError::Refused(
                "the node's own admin is never listed".into(),
            ));
        }
        self.set_listed(person, listed);
        self.register_session(token, person, false);
        Ok(())
    }

    /// The callsign a person declared on their profile here, if any.
    #[must_use]
    pub fn person_callsign(&self, identity_id: &str) -> Option<String> {
        self.inner.callsigns.get(identity_id)
    }

    /// Whether the station's callsign on air is this person's own, so that it follows the
    /// one on their profile.
    #[must_use]
    pub fn is_station_operator(&self, identity_id: &str) -> bool {
        let call = self.person_callsign(identity_id);
        let cfg = self.inner.cfg.read().expect("lock");
        is_operator(
            &cfg.operator,
            self.is_admin(identity_id),
            identity_id,
            call.as_deref(),
        )
    }

    /// A person declares their amateur callsign, or with `None` takes it back. Messages
    /// they write here from now on are labelled as an amateur's. If they are the station's
    /// operator, the station uses the new callsign on air at once; without one it cannot
    /// identify itself, so amateur mode goes off. Returns it as stored.
    ///
    /// # Errors
    /// Not a callsign, or it cannot be saved.
    pub fn set_person_callsign(
        &self,
        identity_id: &str,
        callsign: Option<&str>,
    ) -> Result<Option<String>, HostError> {
        let was_operator = self.is_station_operator(identity_id);
        let call = self.inner.callsigns.set(identity_id, callsign)?;
        if was_operator || self.is_station_operator(identity_id) {
            if let Some(c) = &call {
                self.set_station_operator(c, Some(identity_id));
            } else if self.config().operator.licensed() {
                self.disable_amateur("unlicensed")?;
            }
        }
        Ok(call)
    }

    /// Put `call` on air as the station's callsign, `person`'s if given. A changed
    /// callsign keeps amateur mode as it is, on or off, with a declaration for the new one.
    fn set_station_operator(&self, call: &str, person: Option<&str>) {
        {
            let mut cfg = self.inner.cfg.write().expect("lock");
            let op = &mut cfg.operator;
            if op.callsign.as_deref() != Some(call) && op.licence_declared_ms.is_some() {
                op.licence_declared_ms = Some(util::now_ms());
            }
            op.callsign = Some(call.to_string());
            op.person = person.map(Into::into);
        }
        tracing::info!(callsign = %call, "station callsign set");
        self.recompute_envelopes();
        self.emit(NodeEvent::Config);
    }

    /// The label for a message `by` writes here now (see [`crate::message::OriginLabel`]).
    /// A callsign goes first: such a message may go wherever emergency traffic may.
    fn label_for(&self, by: &Principal) -> crate::message::OriginLabel {
        use crate::message::OriginLabel;
        if by
            .person
            .as_ref()
            .is_some_and(|p| self.inner.callsigns.get(&p.identity_id).is_some())
        {
            OriginLabel::Amateur
        } else if self.active_profile().mesh_mode == MeshMode::Emergency {
            OriginLabel::Emergency
        } else {
            OriginLabel::Unlabelled
        }
    }

    /// Whether this node is a gateway, by the operator's choice or by itself.
    #[must_use]
    pub fn is_gateway(&self) -> bool {
        self.inner.gateway.lock().is_ok_and(|g| g.designated)
    }

    /// Look up listed people by name (see [`PersonDirectory::lookup`]). A node that is
    /// not a gateway also asks the gateways over the mesh, at most every
    /// [`ASK_AGAIN_MS`] for the same query; their answers show in later lookups. Returns
    /// the people found and whether the gateways were asked now.
    ///
    /// [`PersonDirectory::lookup`]: crate::directory::PersonDirectory::lookup
    pub fn lookup(&self, query: &str) -> (Vec<crate::directory::DirectoryEntry>, bool) {
        let found = self.inner.directory.lookup(query);
        let q = query.trim().trim_start_matches('@').to_lowercase();
        let (keeps, keepers) = self.list_keepers();
        if keeps || q.is_empty() || q.len() > 200 {
            return (found, false);
        }
        let now = util::now_ms();
        let (qid, again) = {
            let mut asked = self.inner.asked.lock().expect("lock");
            asked.retain(|_, a| now.saturating_sub(a.at_ms) < ANSWER_WAIT_MS);
            // Asked before the internet connection was there, it may have reached nobody.
            if asked.values().any(|a| {
                let wait = if keepers.is_empty() {
                    ASK_AGAIN_MS
                } else if a.directly {
                    ASK_ONLINE_AGAIN_MS
                } else {
                    0
                };
                a.from.is_none() && a.q == q && now.saturating_sub(a.at_ms) < wait
            }) {
                return (found, false);
            }
            let again = asked.values().any(|a| a.from.is_none() && a.q == q);
            let qid: [u8; 8] = util::random_bytes();
            let a = Asked {
                q: q.clone(),
                at_ms: now,
                directly: !keepers.is_empty(),
                from: None,
            };
            asked.insert(qid, a);
            (qid, again && found.is_empty())
        };
        let msg = crate::dirmsg::DirMessage::Query { qid, q, again };
        let sent = if keepers.is_empty() {
            self.send_directory(
                &msg,
                crate::message::Destination::Role {
                    role: crate::dirmsg::GATEWAY_ROLE.into(),
                    area: None,
                },
                Some(QUERY_LIFETIME_S),
            )
        } else {
            self.send_to_keepers(&msg, &keepers)
        };
        (found, sent)
    }

    /// Send a signed-in person's directory choice to the gateways, signed with their
    /// session key, when this node is not a gateway itself; with their identity
    /// document first when `with_doc`.
    fn register_session(&self, token: &str, person: &crate::persons::PersonRef, with_doc: bool) {
        let (Some(signer), Some(doc)) = (
            self.inner.persons.signer(token),
            self.inner.persons.identity_doc(token),
        ) else {
            return;
        };
        let cert = signer.cert().clone();
        self.register(
            &signer,
            Some(cert),
            &doc,
            &person.identity_id,
            with_doc,
            false,
        );
    }

    /// Have `key` sign the directory entry for `identity_id`, and send it to the gateways;
    /// with the identity document first when `with_doc` (see [`crate::dirmsg`]: two parts).
    /// A gateway tells the nodes around it instead, unless the person is `new`.
    fn register(
        &self,
        key: &impl crate::am_identity::PersonKey,
        cert: Option<crate::am_identity::DeviceCert>,
        doc: &crate::am_identity::IdentityDoc,
        identity_id: &str,
        with_doc: bool,
        new: bool,
    ) {
        let Some(e) = self
            .inner
            .directory
            .local()
            .into_iter()
            .find(|e| e.identity_id == identity_id)
        else {
            return;
        };
        // A gateway shares its entries over the backbone, and tells only the nodes around
        // it, where the person may have been before.
        let gateway = self.list_keepers().0;
        let audience = || {
            if gateway {
                crate::message::Destination::Neighbourhood { hops: MOVED_HOPS }
            } else {
                crate::message::Destination::Role {
                    role: crate::dirmsg::GATEWAY_ROLE.into(),
                    area: None,
                }
            }
        };
        if with_doc && !gateway {
            for m in crate::dirmsg::document_messages(doc) {
                self.send_directory(&m, audience(), None);
            }
        }
        let listed = e.listed && !e.forgotten;
        // Not before the signing key's certificate starts (at most a minute ahead).
        let seq = cert.as_ref().map_or(e.changed_s, |c| {
            e.changed_s.max(u64::from(c.not_before()) * 60)
        });
        let pass = crate::listing::pass_key(&self.inner.node_secret.0, &doc.identity_id().0);
        let said = crate::listing::Said::sign(
            key,
            cert,
            doc,
            seq,
            listed,
            if listed { &e.full_name } else { "" },
            pass.public(),
        );
        self.inner.directory.set_said(identity_id, &said);
        if gateway && new {
            return;
        }
        let here = util::unhex(&self.inner.node_id).unwrap_or_default();
        let reg = crate::dirmsg::Registration::new(said, here, &pass);
        self.send_directory(
            &crate::dirmsg::DirMessage::Register(Box::new(reg)),
            audience(),
            None,
        );
    }

    fn send_directory(
        &self,
        msg: &crate::dirmsg::DirMessage,
        destination: crate::message::Destination,
        lifetime_s: Option<u32>,
    ) -> bool {
        let sub = Submission {
            class: crate::message::MessageClass::Reunification,
            priority: None,
            destination,
            lifetime_s,
            protection: crate::message::Protection::Signed,
            content_type: crate::dirmsg::CONTENT_TYPE.into(),
            body: msg.to_body(),
            region: None,
        };
        match self.submit(&Principal::user(DIRECTORY_SENDER), sub, None) {
            Ok(_) => true,
            Err(e) => {
                tracing::warn!(error = %e, "directory message not sent");
                false
            }
        }
    }

    /// Check a registration against the person's document and keep it.
    fn take_registration(
        &self,
        r: &crate::dirmsg::Registration,
        doc: &crate::am_identity::IdentityDoc,
    ) {
        let via = &util::hex(&r.node);
        if *via == self.inner.node_id {
            return;
        }
        if let Err(why) = r.verify(doc, util::now_ms() / 1000) {
            tracing::info!(%via, %why, "directory registration refused");
            return;
        }
        let id = doc.identity_id();
        let mut e = crate::directory::DirectoryEntry::new(
            &doc.handle().address(),
            &crate::am_identity::fingerprint(&id),
            &util::hex(&id.0),
            r.said.listed,
        );
        e.full_name = crate::directory::clean_full_name(&r.said.full_name).unwrap_or_default();
        e.identity_doc = util::hex(&doc.encode());
        e.changed_s = r.said.seq;
        e.said = util::hex(&r.said.encode());
        if self.inner.directory.record_registration(e, via) {
            tracing::info!(person = %doc.handle(), %via, "person registered over the mesh");
            if self.list_keepers().0 {
                self.send_directory(
                    &crate::dirmsg::DirMessage::Offer {
                        identity: id.0,
                        seq: r.said.seq,
                        key: util::unhex(&self.inner.node_key).unwrap_or_default(),
                    },
                    crate::message::Destination::Node { id: via.clone() },
                    None,
                );
            }
            self.send_mail_on();
        }
    }

    /// A gateway offers to take the mail of a person here: name it, with the last ones
    /// that offered, in the way there.
    fn take_offer(&self, identity: &[u8; 16], seq: u64, key: [u8; 32], from: &str) {
        use crate::listing::{pass_key, Route, MAX_RELAYS};
        let id = util::hex(identity);
        if util::hex(&am_crypto::node_id_of(&key)) != from || self.list_keepers().0 {
            return;
        }
        let Some((e, said)) = self.inner.directory.local().into_iter().find_map(|e| {
            let said = (e.identity_id == id && e.via.is_empty()).then(|| e.said())??;
            (said.seq == seq).then_some((e, said))
        }) else {
            return;
        };
        let last = util::unhex_vec(&e.route).and_then(|b| Route::decode(&b));
        let (mut relays, before) = last.map_or((Vec::new(), 0), |r| (r.relays, r.at));
        relays.retain(|k| *k != key);
        relays.insert(0, key);
        relays.truncate(MAX_RELAYS);
        let at = (util::now_ms() / 1000).max(before + 1).max(said.seq);
        let pass = pass_key(&self.inner.node_secret.0, identity);
        let route = Route::sign(&pass, &said, at, relays, e.edit_of(&said));
        self.inner.directory.set_route(&id, &route);
        self.send_directory(
            &crate::dirmsg::DirMessage::Route {
                identity: *identity,
                route: Box::new(route),
            },
            crate::message::Destination::Node { id: from.into() },
            None,
        );
    }

    /// Whether this node keeps the list of people, and the connected nodes that do.
    fn list_keepers(&self) -> (bool, Vec<[u8; 16]>) {
        self.inner.gateway.lock().map_or_else(
            |_| (false, Vec::new()),
            |g| (g.designated || g.lists_people, g.list_keepers.clone()),
        )
    }

    /// Send a directory message to some of the connected nodes that keep the list of
    /// people. Returns whether it went to any.
    fn send_to_keepers(&self, msg: &crate::dirmsg::DirMessage, keepers: &[[u8; 16]]) -> bool {
        let mut any = false;
        for k in keepers.iter().take(KEEPERS_ASKED) {
            any |= self.send_directory(
                msg,
                crate::message::Destination::Node { id: util::hex(k) },
                Some(QUERY_LIFETIME_S),
            );
        }
        any
    }

    /// A node with internet passes registrations and lookups that a neighbour sent to any
    /// gateway on to nodes that keep the list, or holds them until one is connected.
    fn pass_to_keepers(&self, msg: &crate::dirmsg::DirMessage, rec: &MessageRecord) {
        use crate::dirmsg::DirMessage;
        if !matches!(
            rec.message.destination,
            crate::message::Destination::Role { .. }
        ) || rec.source_node == self.inner.node_id
        {
            return;
        }
        let (keeps, keepers) = self.list_keepers();
        // Without a connection of its own, it can't pass anything on.
        if keeps || !self.inner.gateway.lock().is_ok_and(|g| g.driver) {
            return;
        }
        let now = util::now_ms();
        match msg {
            DirMessage::Query { qid, q, .. } => {
                let mut asked = self.inner.asked.lock().expect("lock");
                asked.retain(|_, a| now.saturating_sub(a.at_ms) < ANSWER_WAIT_MS);
                if asked.len() >= PASSED_MAX || asked.contains_key(qid) {
                    return;
                }
                let a = Asked {
                    q: q.clone(),
                    at_ms: now,
                    directly: !keepers.is_empty(),
                    from: Some(rec.source_node.clone()),
                };
                asked.insert(*qid, a);
            }
            DirMessage::Register(_) | DirMessage::Document(_) | DirMessage::DocumentPart { .. } => {
            }
            _ => return,
        }
        if keepers.is_empty() {
            let mut wait = self.inner.to_keepers.lock().expect("lock");
            if wait.len() >= PASSED_MAX {
                wait.remove(0);
            }
            wait.push((msg.clone(), now));
        } else {
            self.send_to_keepers(msg, &keepers);
        }
    }

    /// On a node that does not keep the list of people itself: register the people here
    /// with the connected nodes that do, pass on what waited for one, and renew the ways
    /// to people after a change by an admin, or when the node that took their mail first
    /// is gone.
    fn place_people(&self, now: u64) {
        use crate::listing::{pass_key, Route};
        let (keeps, keepers) = self.list_keepers();
        if keeps {
            return;
        }
        if !keepers.is_empty() {
            let wait = std::mem::take(&mut *self.inner.to_keepers.lock().expect("lock"));
            for (m, _) in wait
                .iter()
                .filter(|(_, t)| now.saturating_sub(*t) < WAIT_FOR_KEEPER_MS)
            {
                self.send_to_keepers(m, &keepers);
            }
        }
        let here = util::unhex(&self.inner.node_id).unwrap_or_default();
        let mut room = PLACED_AT_ONCE;
        for e in self.inner.directory.local() {
            let Some(said) = e.said().filter(|_| e.via.is_empty()) else {
                continue;
            };
            let pass = pass_key(&self.inner.node_secret.0, &said.identity);
            let route = util::unhex_vec(&e.route).and_then(|b| Route::decode(&b));
            let node = |k: &[u8; 32]| am_crypto::node_id_of(k);
            if let Some(r) = &route {
                let edit = e.edit_of(&said);
                let gone = !r.relays.first().is_some_and(|k| keepers.contains(&node(k)))
                    && r.relays.iter().any(|k| keepers.contains(&node(k)))
                    && (now / 1000).saturating_sub(r.at) > REROUTE_S;
                if gone || edit != r.edit {
                    let mut relays = r.relays.clone();
                    relays.sort_by_key(|k| !keepers.contains(&node(k)));
                    let at = (now / 1000).max(r.at + 1);
                    let new = Route::sign(&pass, &said, at, relays, edit);
                    self.inner.directory.set_route(&e.identity_id, &new);
                    for k in &new.relays {
                        self.send_directory(
                            &crate::dirmsg::DirMessage::Route {
                                identity: said.identity,
                                route: Box::new(new.clone()),
                            },
                            crate::message::Destination::Node {
                                id: util::hex(&node(k)),
                            },
                            None,
                        );
                    }
                }
            }
            let relays = route.map(|r| r.relays).unwrap_or_default();
            for k in &keepers {
                if room == 0 || relays.iter().any(|r| node(r) == *k) {
                    continue;
                }
                {
                    let mut placed = self.inner.placed.lock().expect("lock");
                    placed.retain(|_, t| now.saturating_sub(*t) < PLACE_AGAIN_MS);
                    let key = (said.identity, *k, said.seq);
                    if placed.contains_key(&key) {
                        continue;
                    }
                    placed.insert(key, now);
                }
                room -= 1;
                let doc = util::unhex_vec(&e.identity_doc)
                    .and_then(|b| crate::am_identity::IdentityDoc::decode(&b).ok());
                let Some(doc) = doc else { continue };
                let reg = crate::dirmsg::Registration::new(said.clone(), here, &pass);
                let reg = crate::dirmsg::DirMessage::Register(Box::new(reg));
                for m in crate::dirmsg::document_messages(&doc).iter().chain([&reg]) {
                    self.send_to_keepers(m, &[*k]);
                }
            }
        }
    }

    /// Act on a directory message from the mesh.
    fn on_directory(&self, rec: &MessageRecord) {
        use crate::dirmsg::{DirMessage, Found};
        let Some(msg) = DirMessage::from_body(&rec.message.body) else {
            tracing::debug!(from = %rec.source_node, "unreadable directory message");
            return;
        };
        self.pass_to_keepers(&msg, rec);
        match msg {
            DirMessage::Register(r) => {
                let id = util::hex(&r.said.identity);
                let known = self
                    .inner
                    .directory
                    .local()
                    .into_iter()
                    .find(|e| e.identity_id == id)
                    .and_then(|e| util::unhex_vec(&e.identity_doc))
                    .and_then(|b| crate::am_identity::IdentityDoc::decode(&b).ok());
                let from_gateway = matches!(
                    rec.message.destination,
                    crate::message::Destination::Neighbourhood { .. }
                );
                if !self.list_keepers().0 {
                    // Word of someone new is for the gateways; of someone who was here,
                    // for any node.
                    if let Some(doc) = known {
                        self.take_registration(&r, &doc);
                    }
                    return;
                }
                if from_gateway {
                    // The gateways share these among themselves: the person stays the
                    // entry of the gateway where they signed in.
                    return;
                }
                let joined = self.inner.joiner.lock().expect("lock").registration(
                    *r,
                    known,
                    util::now_ms() / 1000,
                );
                match joined {
                    Some((r, doc)) => self.take_registration(&r, &doc),
                    None => {
                        tracing::debug!(from = %rec.source_node, "registration waits for its identity document")
                    }
                }
            }
            DirMessage::Document(doc) if self.list_keepers().0 => {
                let joined = self
                    .inner
                    .joiner
                    .lock()
                    .expect("lock")
                    .document(*doc, util::now_ms() / 1000);
                if let Some((r, doc)) = joined {
                    self.take_registration(&r, &doc);
                }
            }
            DirMessage::DocumentPart {
                identity,
                version,
                index,
                count,
                bytes,
            } if self.list_keepers().0 => {
                let now_s = util::now_ms() / 1000;
                let mut joiner = self.inner.joiner.lock().expect("lock");
                let joined = joiner
                    .part(identity, version, index, count, bytes, now_s)
                    .and_then(|doc| joiner.document(doc, now_s));
                drop(joiner);
                if let Some((r, doc)) = joined {
                    self.take_registration(&r, &doc);
                }
            }
            DirMessage::Offer { identity, seq, key } => {
                self.take_offer(&identity, seq, key, &rec.source_node);
            }
            DirMessage::Route { identity, route } if self.list_keepers().0 => {
                let id = util::hex(&identity);
                let said = self.inner.directory.local().into_iter().find_map(|e| {
                    (e.identity_id == id && e.via == rec.source_node).then(|| e.said())?
                });
                if said.is_some_and(|s| route.holds(&s, util::now_ms() / 1000)) {
                    self.inner.directory.set_route(&id, &route);
                }
            }
            DirMessage::Query { qid, q, again } => {
                // Without internet there may be no node that keeps the list: then the node
                // where the person is answers for them.
                let keeps = self.list_keepers().0;
                let here: std::collections::HashSet<String> = if keeps {
                    std::collections::HashSet::new()
                } else {
                    let local = self.inner.directory.local().into_iter();
                    local
                        .filter(|e| e.via.is_empty() && (again || e.route.is_empty()))
                        .map(|e| e.identity_id)
                        .collect()
                };
                let found: Vec<Found> = self
                    .inner
                    .directory
                    .lookup(&q)
                    .into_iter()
                    .filter(|e| keeps || here.contains(&e.identity_id))
                    .filter_map(|e| {
                        Some(Found {
                            identity: util::unhex(&e.identity_id)?,
                            address: e.address,
                            full_name: e.full_name,
                            seq: u64::from(e.seen_min) * 60,
                        })
                    })
                    .take(crate::dirmsg::MAX_ANSWER)
                    .collect();
                if found.is_empty() {
                    return;
                }
                self.send_directory(
                    &DirMessage::Answer { qid, found },
                    crate::message::Destination::Node {
                        id: rec.source_node.clone(),
                    },
                    Some(QUERY_LIFETIME_S),
                );
            }
            DirMessage::Answer { qid, found } => {
                let asked = self.inner.asked.lock().expect("lock").get(&qid).cloned();
                let Some(asked) = asked else {
                    return;
                };
                self.inner.directory.heard(&found, &rec.source_node);
                if let Some(id) = asked.from {
                    // Their mail for these people comes here, and goes on from here.
                    self.send_directory(
                        &DirMessage::Answer { qid, found },
                        crate::message::Destination::Node { id },
                        Some(QUERY_LIFETIME_S),
                    );
                }
                self.send_mail_on();
            }
            _ => {}
        }
    }

    /// Send the mail held here for persons on to the nodes where they are now, once to
    /// each. The copy here stays, in case they come back. For mail nobody comes for, ask
    /// the gateways.
    fn send_mail_on(&self) {
        let now = util::now_ms();
        let held: Vec<MessageRecord> = self
            .inner
            .store
            .list(&Query {
                inbox_of: Some(self.inner.node_id.clone()),
                ..Query::default()
            })
            .into_iter()
            .filter(|r| r.is_personal() && r.expires_ms() > now)
            .collect();
        let mut on: Vec<(MessageRecord, String)> = Vec::new();
        let mut ask: Vec<String> = Vec::new();
        {
            let mut mail = self.inner.person_mail.lock().expect("lock");
            let live: std::collections::HashSet<MessageId> = held.iter().map(|r| r.id).collect();
            mail.retain(|id, _| live.contains(id));
            if held.is_empty() {
                return;
            }
            // The tags of a day name everyone known here; worked out once for each day.
            let people = self.inner.directory.identities();
            let mut tags: HashMap<u64, HashMap<String, String>> = HashMap::new();
            for r in held {
                let crate::message::Destination::Person { tag, .. } = &r.message.destination else {
                    continue;
                };
                let m = mail.entry(r.id).or_insert_with(|| PersonMail {
                    // Marked by an earlier run of this node.
                    resumed: matches!(r.state, Lifecycle::Forwarded { .. }),
                    ..PersonMail::default()
                });
                if m.person.is_none() {
                    m.person = tags
                        .entry(r.created_ms / 86_400_000)
                        .or_insert_with(|| {
                            people
                                .iter()
                                .filter_map(|p| {
                                    Some((crate::message::person_tag(p, r.created_ms)?, p.clone()))
                                })
                                .collect()
                        })
                        .get(tag)
                        .cloned();
                }
                let Some(person) = &m.person else {
                    continue;
                };
                match self.inner.directory.whereabouts(person) {
                    Some(node) if node != self.inner.node_id && node != r.source_node => {
                        if !m.sent_to.contains(&node) {
                            m.sent_to.push(node.clone());
                            if !std::mem::take(&mut m.resumed) {
                                on.push((r, node));
                            }
                        }
                    }
                    Some(_) => {}
                    None => {
                        if !self.list_keepers().0
                            && now.saturating_sub(r.updated_ms) > ASK_WHERE_MS
                            && now.saturating_sub(m.asked_ms) > ASK_WHERE_AGAIN_MS
                            && !self.is_signed_in(person)
                        {
                            m.asked_ms = now;
                            ask.push(person.clone());
                        }
                    }
                }
            }
        }
        for (r, node) in on {
            tracing::info!(id = %r.id, to = %node, "mail sent on to the person's node");
            if r.flow == Flow::Inbound {
                self.set_state(&r.id, Lifecycle::Forwarded { links: 0 });
            }
            self.run_forwarder(ForwarderInput::SendOn {
                message: &r,
                node: &node,
            });
        }
        ask.sort();
        ask.dedup();
        for person in ask {
            let address = self
                .inner
                .directory
                .local()
                .into_iter()
                .find(|e| e.identity_id == person)
                .map(|e| e.address);
            if let Some(a) = address {
                self.lookup(&a);
            }
        }
    }

    fn is_signed_in(&self, identity_id: &str) -> bool {
        self.inner.persons.signed_in().iter().any(|p| {
            p.person
                .as_ref()
                .is_some_and(|p| p.identity_id == identity_id)
        })
    }

    /// The people who chose to be listed here, for looking up an address by name.
    #[must_use]
    pub fn directory(&self) -> Arc<crate::directory::PersonDirectory> {
        self.inner.directory.clone()
    }

    /// Record a signed-in person in the directory, listed or not as they chose at
    /// sign-in.
    pub fn set_listed(&self, person: &crate::persons::PersonRef, listed: bool) {
        self.inner
            .directory
            .record(crate::directory::DirectoryEntry::new(
                &person.address,
                &person.fingerprint,
                &person.identity_id,
                listed,
            ));
    }

    /// Create a person identity at this node's desk, for someone without a phone.
    /// Seals it into an archive under `req.password` and records the person in the
    /// directory, listed if they chose. Blocks for the archive's key derivation (about a
    /// second): call it from a blocking task. The root key is erased when this returns;
    /// the node keeps only the directory entry.
    ///
    /// # Errors
    /// [`HostError::Refused`] for a name part that cannot make a handle, a full name too
    /// long, or a password shorter than 8 characters.
    pub fn create_person(&self, req: &NewPerson<'_>) -> Result<CreatedPerson, HostError> {
        use crate::am_identity::archive::{self, Contents, KdfParams};
        let full_name = crate::directory::clean_full_name(req.full_name)?;
        if req.password.chars().count() < 8 {
            return Err(HostError::Refused(
                "the password needs at least 8 characters".into(),
            ));
        }
        let now = u32::try_from(util::now_ms() / 60_000).unwrap_or(u32::MAX);
        let (contents, card) = Contents::create(req.name, now).map_err(|_| {
            HostError::Refused(
                "the name part may hold letters a-z, digits, and single '-' or '.' between them"
                    .into(),
            )
        })?;
        let sealed = archive::seal(
            &contents,
            req.password.as_bytes(),
            req.card_factor,
            KdfParams::default(),
        )
        .map_err(|e| HostError::Refused(format!("archive: {e}")))?;
        let doc = &contents.identity;
        let id = doc.identity_id();
        let created = CreatedPerson {
            address: doc.handle().address(),
            fingerprint: crate::am_identity::fingerprint(&id),
            identity_id: util::hex(&id.0),
            recovery_code: card.code().to_string(),
            archive: sealed,
        };
        let mut entry = crate::directory::DirectoryEntry::new(
            &created.address,
            &created.fingerprint,
            &created.identity_id,
            req.list_in_directory,
        );
        entry.full_name = full_name;
        entry.identity_doc = util::hex(&doc.encode());
        self.inner.directory.record(entry);
        if req.keep {
            self.inner.vault.keep(
                crate::vault::Kept {
                    identity_id: created.identity_id.clone(),
                    handle: doc.handle().as_str().to_string(),
                    node_admin: false,
                },
                &created.archive,
            )?;
        }
        self.register(&contents.root, None, doc, &created.identity_id, true, true);
        tracing::info!(person = %doc.handle(), "person created at the desk");
        Ok(created)
    }

    /// Whether this is a new node that nobody has set up yet (see [`crate::setup`]).
    #[must_use]
    pub fn setup_pending(&self) -> bool {
        crate::setup::pending(&self.inner.state_dir)
    }

    /// Set a new node up: name it, make its owner's identity with admin rights, and sign
    /// them in. The code works once. Blocks for key derivations (a few seconds): call it
    /// from a blocking task.
    ///
    /// # Errors
    /// [`HostError::Conflict`] if the node is set up already, [`HostError::Unauthorized`]
    /// for a wrong code, otherwise as [`Node::set_name`] and [`Node::create_person`].
    pub fn set_up(&self, req: &FirstPerson<'_>) -> Result<(CreatedPerson, SignedIn), HostError> {
        // One at a time, so that a code cannot be used twice.
        let _one = self.inner.setup.lock().expect("lock");
        let dir = &self.inner.state_dir;
        if !crate::setup::pending(dir) {
            return Err(HostError::Conflict("this node is set up already".into()));
        }
        if !crate::setup::allowed(dir, req.code) {
            return Err(HostError::Unauthorized);
        }
        let name = crate::config::normalise_node_name(req.node_name)?;
        let created = self.create_person(&NewPerson {
            keep: true,
            card_factor: false,
            ..req.person
        })?;
        self.set_admin(&created.identity_id, true)?;
        let signed = self.sign_in_name(&created.address, req.person.password, None)?;
        // Saving rewrites the file without its comments, so only for a new name.
        if name != self.config().node.name {
            self.set_name(&name)?;
            if let Err(e) = self.save_config() {
                tracing::warn!(error = %e, "could not save the node's name");
            }
        }
        crate::setup::finish(dir)?;
        tracing::info!("the node is set up");
        Ok((created, signed))
    }

    /// Rebuild a person's archive from their recovery card, after the archive was lost.
    /// The card holds the root key, so the person keeps their address, fingerprint and
    /// contacts' trust. A new archive key and a new identity document are made; the
    /// document lists no devices, so every phone, terminal and boarding pass of the old
    /// archive stops working wherever the new document arrives. What only the old
    /// archive held (contacts, credentials, board keys, mail sealed to the old archive
    /// key) is not recovered. Blocks for the archive's key derivation (about a second):
    /// call it from a blocking task. The root key is erased when this returns.
    ///
    /// # Errors
    /// [`HostError::Refused`] for a code that does not read, an identity this node does
    /// not know given no address (or a different one than it knows), an identity that
    /// moved to a successor, the node's own admin, or a password shorter than 8
    /// characters.
    pub fn recover_person(&self, req: &Recovery<'_>) -> Result<Recovered, HostError> {
        use crate::am_identity::archive::{self, Contents, KdfParams};
        use crate::am_identity::{Handle, IdentityDoc, RecoveryCard};
        if req.password.chars().count() < 8 {
            return Err(HostError::Refused(
                "the password needs at least 8 characters".into(),
            ));
        }
        let card = RecoveryCard::parse(req.code).map_err(|_| {
            HostError::Refused("that recovery code does not read: check it letter by letter".into())
        })?;
        let id = card.root().identity_id();
        let identity_id = util::hex(&id.0);
        if self
            .inner
            .vault
            .get(&identity_id)
            .is_some_and(|k| k.node_admin)
        {
            return Err(HostError::Refused(
                "the node's own admin is not recovered here: reset it on the node".into(),
            ));
        }
        let known = self.inner.directory.known(&identity_id);
        let known_doc = known
            .as_ref()
            .and_then(|(doc, _)| util::unhex_vec(doc))
            .and_then(|b| IdentityDoc::decode(&b).ok())
            .filter(|d| d.identity_id() == id);
        let known_handle = known_doc.as_ref().map(|d| d.handle().clone()).or_else(|| {
            known
                .as_ref()
                .and_then(|(_, a)| Handle::parse_address(a).ok())
        });
        let given = match req.address.map(str::trim).filter(|a| !a.is_empty()) {
            None => None,
            Some(a) => Some(
                Handle::parse_address(a)
                    .or_else(|_| Handle::parse(a))
                    .map_err(|_| HostError::Refused(format!("'{a}' is not a person's address")))?,
            ),
        };
        let handle = match (known_handle, given) {
            (Some(k), Some(g)) if k != g => {
                return Err(HostError::Refused(format!(
                    "this recovery code belongs to {}, not {}",
                    k.address(),
                    g.address()
                )));
            }
            (Some(k), _) => k,
            (None, Some(g)) => g,
            (None, None) => {
                return Err(HostError::Refused(
                    "this node does not know you yet: give your address too".into(),
                ));
            }
        };
        if known_doc.as_ref().is_some_and(|d| d.successor().is_some()) {
            return Err(HostError::Refused(
                "this identity has moved to a new one: sign in with that one".into(),
            ));
        }
        let now = u32::try_from(util::now_ms() / 60_000).unwrap_or(u32::MAX);
        // A document this node has not seen may be newer than the one it has: the
        // minute counter outruns any version made by counting up.
        let version = known_doc
            .as_ref()
            .map_or(0, |d| d.version().saturating_add(1))
            .max(now);
        let contents = Contents::recover(&card, handle, version, now)
            .map_err(|e| HostError::Refused(format!("identity: {e}")))?;
        let doc = contents.identity.clone();
        let sealed = archive::seal(
            &contents,
            req.password.as_bytes(),
            false,
            KdfParams::default(),
        )
        .map_err(|e| HostError::Refused(format!("archive: {e}")))?;
        let recovered = Recovered {
            address: doc.handle().address(),
            fingerprint: crate::am_identity::fingerprint(&id),
            identity_id: identity_id.clone(),
            version,
            archive: sealed,
        };
        // Sessions opened with the old archive end here; elsewhere the old devices stop
        // once the new document arrives.
        self.inner.persons.sign_out_person(&identity_id);
        let mut entry = crate::directory::DirectoryEntry::new(
            &recovered.address,
            &recovered.fingerprint,
            &identity_id,
            req.list_in_directory,
        );
        entry.identity_doc = util::hex(&doc.encode());
        self.inner.directory.record(entry);
        if req.keep {
            self.inner.vault.keep(
                crate::vault::Kept {
                    identity_id: identity_id.clone(),
                    handle: doc.handle().as_str().to_string(),
                    node_admin: false,
                },
                &recovered.archive,
            )?;
        } else {
            // A kept copy of the old archive would sign in with the old document.
            self.inner.vault.forget(&identity_id)?;
        }
        self.register(&contents.root, None, &doc, &identity_id, true, true);
        tracing::info!(person = %doc.handle(), version, "archive recovered from the card");
        Ok(recovered)
    }

    /// The archive this node keeps for the signed-in person, as it is stored: still
    /// sealed under their password. The password is checked first, so a terminal left
    /// signed in does not hand the file to the next person.
    /// Blocks for the archive's key derivation (about a second): call it from a blocking
    /// task. Returns a file name and the file.
    ///
    /// # Errors
    /// [`HostError::Unauthorized`] without a signed-in person, [`HostError::Refused`]
    /// for a wrong password or when no copy is kept here.
    pub fn kept_archive(
        &self,
        who: &Principal,
        password: &str,
        card: Option<&str>,
    ) -> Result<(String, Vec<u8>), HostError> {
        use crate::am_identity::archive::{self, ReadPolicy};
        let (kept, bytes) = self.kept_copy(who)?;
        let card = parse_card(card)?;
        let _ = archive::open(
            &bytes,
            password.as_bytes(),
            card.as_ref(),
            &ReadPolicy::default(),
        )
        .map_err(|e| match e {
            // Not Unauthorized: the session is fine, only this password is wrong.
            crate::am_identity::Error::ArchiveLocked => HostError::Refused("wrong password".into()),
            crate::am_identity::Error::CardRequired => {
                HostError::Refused(crate::error::CARD_REQUIRED.into())
            }
            other => HostError::Refused(format!("archive: {other}")),
        })?;
        tracing::info!(person = %who.name, "kept archive downloaded");
        Ok((self.kept_file_name(&kept), bytes))
    }

    fn kept_copy(&self, who: &Principal) -> Result<(crate::vault::Kept, Vec<u8>), HostError> {
        let Some(p) = &who.person else {
            return Err(HostError::Unauthorized);
        };
        let none = || HostError::Refused("this node keeps no copy of your archive".into());
        let kept = self.inner.vault.get(&p.identity_id).ok_or_else(none)?;
        let (_, bytes) = self
            .inner
            .vault
            .find(if kept.node_admin {
                crate::vault::ADMIN_NAME
            } else {
                &kept.handle
            })
            .ok_or_else(none)?;
        Ok((kept, bytes))
    }

    /// The authenticator in use.
    #[must_use]
    pub fn auth(&self) -> Arc<dyn Authenticator> {
        self.inner.auth.clone()
    }

    /// A copy of the current configuration (including run-time changes).
    #[must_use]
    pub fn config(&self) -> NodeConfig {
        self.inner.cfg.read().expect("lock").clone()
    }

    /// The state directory.
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.inner.state_dir
    }

    /// Raise an alert for each rule a received message matches.
    fn alert(&self, r: &MessageRecord) {
        let events: Vec<NodeEvent> = {
            let cfg = self.inner.cfg.read().expect("config lock");
            cfg.alerts
                .matching(r)
                .map(|rule| NodeEvent::Alert {
                    rule: rule.name.clone(),
                    actions: rule.actions.clone(),
                    id: r.id,
                    class: r.message.class,
                    sender_name: r.sender_name.clone().or_else(|| r.from_person.clone()),
                    excerpt: crate::alerts::excerpt(&r.message.body),
                })
                .collect()
        };
        for ev in events {
            self.emit(ev);
        }
    }

    /// Subscribe to node events.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<NodeEvent> {
        self.inner.bus.subscribe()
    }

    fn emit(&self, ev: NodeEvent) {
        let _ = self.inner.bus.send(ev);
    }

    /// Summary.
    #[must_use]
    pub fn status(&self) -> NodeStatus {
        let config_unsaved = self.config_unsaved();
        let cfg = self.inner.cfg.read().expect("lock");
        let active = self.active_profile();
        NodeStatus {
            node_id: self.inner.node_id.clone(),
            node_key: self.inner.node_key.clone(),
            name: cfg.node.name.clone(),
            version: env!("CARGO_PKG_VERSION"),
            uptime_s: (util::now_ms() - self.inner.started_ms) / 1000,
            profile: active.id.clone(),
            mesh_mode: active.mesh_mode,
            components: BTreeMap::from([
                ("policy", cfg.components.policy.kind.clone()),
                ("forwarder", cfg.components.forwarder.kind.clone()),
                ("store", self.inner.store.kind().to_string()),
                ("auth", self.inner.auth.kind().to_string()),
            ]),
            links: self.inner.links.read().expect("lock").len(),
            callsign: cfg.operator.callsign.clone(),
            attended: cfg.operator.attended,
            amateur_mode: cfg.operator.licensed(),
            gateway: self.is_gateway(),
            licence_declared_ms: cfg.operator.licence_declared_ms,
            radio_silence: self.inner.radio.lock().expect("lock").silence,
            config_unsaved,
        }
    }

    /// Whether the running configuration differs from the config file. A file that is
    /// missing or does not parse counts as different. `None` without a file.
    #[must_use]
    pub fn config_unsaved(&self) -> Option<bool> {
        let path = self.inner.config_path.as_ref()?;
        Some(NodeConfig::load(path).map_or(true, |f| f != self.config()))
    }

    // ---- messages ------------------------------------------------------------------

    /// Submit a message from a local user. Returns the stored record; its state then
    /// follows the mesh (watch [`Node::subscribe`]).
    ///
    /// # Errors
    /// [`HostError::Refused`] when class rules reject it, or storage failure.
    pub fn submit(
        &self,
        by: &Principal,
        sub: Submission,
        sender_name: Option<String>,
    ) -> Result<MessageRecord, HostError> {
        let now = util::now_ms();
        let message = self.prepare(by, sub, now)?;
        let rec = MessageRecord {
            id: MessageId::random(),
            seq: 0,
            flow: Flow::Outbound,
            source_node: self.inner.node_id.clone(),
            owner: Some(by.name.clone()),
            sender_name,
            from_person: self.listed_address(by),
            label: self.label_for(by),
            message,
            created_ms: now,
            updated_ms: now,
            state: Lifecycle::Queued,
        };
        self.inner.store.put(rec.clone())?;
        let rec = self.inner.store.get(&rec.id).unwrap_or(rec);
        self.emit(NodeEvent::Message {
            record: Box::new(rec.clone()),
        });
        self.run_forwarder(ForwarderInput::Submitted(&rec));
        Ok(self.inner.store.get(&rec.id).unwrap_or(rec))
    }

    /// The message as it would be sent, after every check on it.
    fn prepare(
        &self,
        by: &Principal,
        sub: Submission,
        now_ms: u64,
    ) -> Result<Submission, HostError> {
        let mut message = sub.normalise(by)?;
        message.destination = self.resolve(message.destination, now_ms)?;
        Ok(message)
    }

    /// Where a message to `d` goes, if this node can send it there.
    fn resolve(
        &self,
        d: crate::message::Destination,
        now_ms: u64,
    ) -> Result<crate::message::Destination, HostError> {
        let d = match d {
            crate::message::Destination::Person { address, .. } => {
                self.find_person(address, now_ms)?
            }
            d => d,
        };
        self.with_forwarder(|f, ctx| f.check_destination(ctx, &d))
            .map_err(|e| HostError::Refused(format!("destination: {e}")))?;
        Ok(d)
    }

    /// Whether [`Node::submit`] would accept this message, without sending it.
    ///
    /// # Errors
    /// Why not, for the sender.
    pub fn check_submission(&self, by: &Principal, sub: Submission) -> Result<(), HostError> {
        self.prepare(by, sub, util::now_ms()).map(|_| ())
    }

    /// Whether a message to `d` can be sent from here.
    ///
    /// # Errors
    /// Why not, for the sender.
    pub fn check_destination(&self, d: crate::message::Destination) -> Result<(), HostError> {
        self.resolve(d, util::now_ms()).map(|_| ())
    }

    /// The address that goes with a message `by` writes: theirs, if they are listed.
    fn listed_address(&self, by: &Principal) -> Option<String> {
        let p = by.person.as_ref()?;
        self.inner
            .directory
            .local()
            .iter()
            .any(|e| e.identity_id == p.identity_id && e.listed && !e.forgotten)
            .then(|| p.address.clone())
    }

    /// Where a message to `address`, written at `now_ms`, goes.
    fn find_person(
        &self,
        address: String,
        now_ms: u64,
    ) -> Result<crate::message::Destination, HostError> {
        let (identity, at) = self.inner.directory.locate(&address)?;
        let node = at
            .filter(|_| !self.is_signed_in(&identity))
            .unwrap_or_else(|| self.inner.node_id.clone());
        let tag = crate::message::person_tag(&identity, now_ms)
            .ok_or_else(|| HostError::Refused("destination: bad directory entry".into()))?;
        Ok(crate::message::Destination::Person { address, node, tag })
    }

    /// Whether mail to the person at `address` can be sent from here.
    ///
    /// # Errors
    /// Why not, for the sender.
    pub fn check_person(&self, address: &str) -> Result<(), HostError> {
        self.inner.directory.locate(address).map(|_| ())
    }

    /// One message.
    #[must_use]
    pub fn message(&self, id: &MessageId) -> Option<MessageRecord> {
        self.inner.store.get(id)
    }

    /// Messages matching a query, oldest first.
    #[must_use]
    pub fn messages(&self, q: &Query) -> Vec<MessageRecord> {
        let mut found = self.inner.store.list(q);
        // The address of the person never came with the message; they know their own.
        for r in &mut found {
            let me = q.reader.as_ref().filter(|p| r.is_for_person(p));
            if let (Some(p), crate::message::Destination::Person { address, .. }) = (
                me.and_then(|p| p.person.as_ref()),
                &mut r.message.destination,
            ) {
                address.clone_from(&p.address);
            }
        }
        found
    }

    // ---- links and forwarding --------------------------------------------------------

    /// Links that are up.
    #[must_use]
    pub fn links(&self) -> Vec<LinkView> {
        self.inner
            .links
            .read()
            .expect("lock")
            .values()
            .map(LinkEntry::view)
            .collect()
    }

    fn envelope_for(
        &self,
        id: &str,
        caps: &crate::caps::LinkCapabilities,
    ) -> crate::policy::Envelope {
        let cfg = self.inner.cfg.read().expect("lock");
        let policy = self.inner.policy.read().expect("lock").clone();
        self.envelope_with(&cfg, &self.active_profile(), policy.as_ref(), id, caps)
    }

    /// The envelope a link has, or would have, with these settings.
    fn envelope_with(
        &self,
        cfg: &NodeConfig,
        profile: &ModeProfile,
        policy: &dyn PolicyProvider,
        id: &str,
        caps: &crate::caps::LinkCapabilities,
    ) -> crate::policy::Envelope {
        let ranges = allowed_ranges(cfg, profile);
        let ctx = PolicyContext {
            ranges: &ranges,
            profile,
            callsign: cfg.operator.callsign.as_deref().filter(|c| !c.is_empty()),
            attended: cfg.operator.attended,
            licence_declared: cfg.operator.licensed(),
            unattended: cfg.operator.unattended_for(id),
            third_party: cfg.operator.third_party,
        };
        let mut env = policy.envelope(&ctx, caps);
        // The operator's own controls come on top of the policy (issue 72).
        if let Some(why) = self.inner.radio.lock().expect("lock").holds(id, caps) {
            env.may_transmit = false;
            env.reasons.push(why.to_string());
        }
        env
    }

    /// The radios that would go from silent to transmitting if these changes were applied,
    /// so that the operator can be warned first. Changes nothing.
    ///
    /// A radio counts as silent now if its link is down, may not transmit or has no
    /// push-to-talk. One that could transmit but is not connected is only reported if its
    /// own settings change.
    ///
    /// # Errors
    /// The changes name something unknown or are not valid.
    pub fn would_start_transmitting(
        &self,
        change: crate::proposal::Proposal,
    ) -> Result<Vec<crate::proposal::StartingRadio>, HostError> {
        let reg = &self.inner.registry;
        let dir = &self.inner.state_dir;
        let now = self.config();
        let (profile, policy) = (
            self.active_profile(),
            self.inner.policy.read().expect("lock").clone(),
        );
        let touched: std::collections::BTreeSet<String> = change
            .drivers
            .keys()
            .chain(change.audio.keys())
            .cloned()
            .collect();

        let mut next = now.clone();
        for (name, d) in change.drivers {
            next.drivers.retain(|x| x.name != name);
            next.drivers.extend(d.map(|d| DriverConfig { name, ..d }));
        }
        for (name, a) in change.audio {
            match a {
                Some(a) => next.audio.insert(name, a),
                None => next.audio.remove(&name),
            };
        }
        let next_profile = match change.profile {
            Some(id) => {
                let profiles = self.inner.profiles.read().expect("lock");
                let p = profiles.get(&id).cloned();
                Arc::new(p.ok_or_else(|| HostError::NotFound(format!("profile '{id}'")))?)
            }
            None => profile.clone(),
        };
        if let Some(r) = change.region {
            next.mode.region = r.region;
        }
        for (id, f) in change.frequencies {
            next.mode.frequencies.insert(id, f.normalised()?);
        }
        for u in change.unattended {
            match u.link {
                Some(l) => {
                    next.operator.unattended_links.insert(l, u.mode);
                }
                None => next.operator.unattended = u.mode,
            }
        }
        let next_policy = match change.policy {
            Some(c) => {
                let ctx = ComponentCtx {
                    state_dir: dir.clone(),
                    config: &c.config,
                };
                reg.policy(&c.kind, &ctx)?
            }
            None => policy.clone(),
        };
        if let Some(f) = change.forwarder {
            next.components.forwarder = f;
        }

        // The radio a driver transmits with under these settings, once it is running.
        let on_air =
            |cfg: &NodeConfig, profile: &ModeProfile, policy: &dyn PolicyProvider, name: &str| {
                let d = cfg.drivers.iter().find(|d| d.name == name && reg.runs(d))?;
                let radio = reg.radio_link(dir, d, cfg.audio.get(name))?;
                // This forwarder never sends anything.
                let sends = cfg.components.forwarder.kind != "local-only";
                (sends
                    && self
                        .envelope_with(cfg, profile, policy, &radio.link, &radio.caps)
                        .may_transmit)
                    .then_some(radio)
            };
        Ok(next
            .drivers
            .iter()
            .filter_map(|d| {
                let radio = on_air(&next, &next_profile, next_policy.as_ref(), &d.name)?;
                let could = on_air(&now, &profile, policy.as_ref(), &d.name).is_some();
                let up = self
                    .inner
                    .links
                    .read()
                    .expect("lock")
                    .contains_key(&radio.link);
                let already = could && (up || !touched.contains(&d.name));
                (!already).then(|| crate::proposal::StartingRadio {
                    name: d.name.clone(),
                    frequency_hz: radio.caps.frequencies.first().map(|f| f.low_hz),
                })
            })
            .collect())
    }

    fn recompute_envelopes(&self) {
        // Every operator change passes here: tell the drivers the callsign to send,
        // whether operation is attended, and the frequency ranges in use.
        let call = {
            let active = self.active_profile();
            operator_on_air(&self.inner.cfg.read().expect("lock"), &active)
        };
        self.inner.operator_call.send_if_modified(|c| {
            let changed = *c != call;
            *c = call;
            changed
        });
        let ids: Vec<_> = self
            .inner
            .links
            .read()
            .expect("lock")
            .keys()
            .cloned()
            .collect();
        for id in ids {
            let caps = match self.inner.links.read().expect("lock").get(&id) {
                Some(l) => l.view.caps.clone(),
                None => continue,
            };
            let env = self.envelope_for(&id, &caps);
            let view = {
                let mut links = self.inner.links.write().expect("lock");
                let Some(l) = links.get_mut(&id) else {
                    continue;
                };
                l.queue
                    .lock()
                    .expect("lock")
                    .set_duty(env.duty_cycle_cap_permille);
                l.view.envelope = env;
                l.view.clone()
            };
            self.emit(NodeEvent::Link {
                link: Box::new(view),
            });
        }
        self.run_forwarder(ForwarderInput::ProfileChanged);
    }

    /// A confirming driver reported the fate of its oldest unreported frame. Once every
    /// frame of a keyed unit is reported, the forwarder learns that the unit went on air,
    /// or that the driver dropped it (issue 71).
    fn on_tx_done(&self, id: &LinkId, outcome: crate::driver::TxOutcome) {
        let finished = {
            let links = self.inner.links.read().expect("lock");
            let Some(u) = links.get(id).and_then(|l| l.unconfirmed.clone()) else {
                return;
            };
            let mut u = u.lock().expect("lock");
            let Some(front) = u.front_mut() else {
                tracing::debug!(link = %id, "transmit report with nothing outstanding");
                return;
            };
            front.done += 1;
            if outcome.on_air {
                front.frequency_hz = outcome.frequency_hz.or(front.frequency_hz);
            } else if front.dropped.is_none() {
                front.dropped = Some(outcome.reason.unwrap_or_else(|| "dropped".into()));
            }
            if front.open || front.done < front.frames {
                return;
            }
            u.pop_front()
        };
        let Some(done) = finished else {
            return;
        };
        if let Some(reason) = &done.dropped {
            tracing::debug!(link = %id, reason, "driver dropped a frame");
        }
        let Some(key) = done.key else {
            return;
        };
        match done.dropped {
            Some(reason) => self.run_forwarder(ForwarderInput::NotSent {
                link: id,
                key,
                reason: &reason,
            }),
            None => self.run_forwarder(ForwarderInput::Sent {
                link: id,
                key,
                frequency_hz: done.frequency_hz,
            }),
        }
    }

    /// The driver run that a link belongs to, if it is up.
    fn link_run(&self, id: &LinkId) -> Option<u64> {
        let links = self.inner.links.read().expect("lock");
        links.get(id).map(|l| l.run)
    }

    fn on_link_event(&self, ev: LinkEvent) {
        match ev {
            LinkEvent::Up {
                id,
                caps,
                tx,
                control,
                confirms,
                run,
            } => {
                // A driver that was restarted while it was starting can be late with this.
                if self.link_run(&id).is_some_and(|now| now > run) {
                    return;
                }
                let envelope = self.envelope_for(&id, &caps);
                if !envelope.reasons.is_empty() {
                    tracing::info!(link = %id, reasons = ?envelope.reasons, "link restricted");
                }
                let mut q = crate::txq::TxQueue::new(caps.bitrate_bps);
                q.set_duty(envelope.duty_cycle_cap_permille);
                // Airtime spent before the link went down still counts (issue 62).
                if let Some(m) = self.inner.meters.lock().expect("lock").remove(&id) {
                    q.restore_meter(m);
                }
                let queue = Arc::new(Mutex::new(q));
                let view = LinkView {
                    id: id.clone(),
                    caps,
                    envelope,
                    queue: crate::txq::QueueView::default(),
                };
                let wake = Arc::new(tokio::sync::Notify::new());
                let stop = self.inner.cancel.child_token();
                let tunable = control.is_some();
                let unconfirmed = confirms.then(Arc::default);
                tokio::spawn(feed(
                    id.clone(),
                    queue.clone(),
                    wake.clone(),
                    tx,
                    control,
                    self.inner.link_tx.clone(),
                    stop.clone(),
                    unconfirmed.clone(),
                ));
                let old = self.inner.links.write().expect("lock").insert(
                    id.clone(),
                    LinkEntry {
                        view: view.clone(),
                        queue,
                        wake,
                        tunable,
                        stop,
                        unconfirmed,
                        run,
                    },
                );
                if let Some(old) = old {
                    old.stop.cancel();
                }
                self.emit(NodeEvent::Link {
                    link: Box::new(view),
                });
                self.run_forwarder(ForwarderInput::LinkUp(&id));
            }
            LinkEvent::Down { id, reason, run } => {
                // From the run before a restart, about a link that is up again by now.
                if self.link_run(&id).is_some_and(|now| now != run) {
                    return;
                }
                let gone = self.inner.links.write().expect("lock").remove(&id);
                if let Some(l) = gone {
                    l.stop.cancel();
                    let m = l.queue.lock().expect("lock").take_meter();
                    self.inner
                        .meters
                        .lock()
                        .expect("lock")
                        .insert(id.clone(), m);
                    self.emit(NodeEvent::LinkDown { id: id.clone() });
                    self.run_forwarder(ForwarderInput::LinkDown {
                        link: &id,
                        reason: &reason,
                    });
                }
            }
            LinkEvent::Frame { id, data, meta } => {
                let ok = self
                    .inner
                    .links
                    .read()
                    .expect("lock")
                    .get(&id)
                    .is_some_and(|l| l.view.envelope.may_receive);
                if ok {
                    self.run_forwarder(ForwarderInput::Frame {
                        link: &id,
                        data: &data,
                        meta: &meta,
                    });
                }
            }
            LinkEvent::Sent { id, key } => {
                if self.inner.links.read().expect("lock").contains_key(&id) {
                    self.run_forwarder(ForwarderInput::Sent {
                        link: &id,
                        key,
                        frequency_hz: None,
                    });
                }
            }
            LinkEvent::TxDone { id, outcome } => self.on_tx_done(&id, outcome),
            LinkEvent::Tuned { id, slot, error } => {
                if let Some(e) = &error {
                    tracing::warn!(link = %id, slot, error = %e, "could not retune");
                }
                if self.inner.links.read().expect("lock").contains_key(&id) {
                    self.run_forwarder(ForwarderInput::Tuned {
                        link: &id,
                        slot,
                        error: error.as_deref(),
                    });
                }
            }
            LinkEvent::Output {
                instance,
                program,
                line,
            } => {
                tracing::debug!(driver = %instance, %program, "{line}");
                let line = {
                    let mut kept = self.inner.output.lock().expect("lock");
                    let line = ProgramLine {
                        seq: kept.back().map_or(1, |l| l.seq + 1),
                        at_ms: util::now_ms(),
                        name: instance,
                        program,
                        line,
                    };
                    if kept.len() == PROGRAM_LINES {
                        kept.pop_front();
                    }
                    kept.push_back(line.clone());
                    line
                };
                self.emit(NodeEvent::ProgramOutput(line));
            }
            LinkEvent::Status { instance, status } => {
                if let Some(d) = self.inner.drivers.lock().expect("lock").get_mut(&instance) {
                    d.status = status.clone();
                }
                self.emit(NodeEvent::Driver {
                    name: instance,
                    status,
                });
            }
        }
    }

    fn on_tick(&self) {
        self.run_forwarder(ForwarderInput::Tick);
        self.check_queues();
        let now = util::now_ms();
        let due = {
            let mut at = self.inner.person_mail_at.lock().expect("lock");
            let due = now.saturating_sub(*at) >= PERSON_MAIL_EVERY_MS;
            if due {
                *at = now;
            }
            due
        };
        if due {
            self.send_mail_on();
        }
        let due = {
            let mut at = self.inner.placed_at.lock().expect("lock");
            let due = now.saturating_sub(*at) >= PLACE_EVERY_MS;
            if due {
                *at = now;
            }
            due
        };
        if due {
            self.place_people(now);
        }
        let q = Query {
            flow: Some(Flow::Outbound),
            ..Query::default()
        };
        for r in self.inner.store.list(&q) {
            if r.state.is_pending() && r.expires_ms() <= now {
                self.set_state(&r.id, Lifecycle::Expired);
            }
        }
    }

    fn set_state(&self, id: &MessageId, state: Lifecycle) {
        if let Ok(r) = self
            .inner
            .store
            .set_state(id, state.clone(), util::now_ms())
        {
            self.emit(NodeEvent::MessageState { id: r.id, state });
        }
    }

    fn with_forwarder<T>(&self, f: impl FnOnce(&mut dyn Forwarder, &ForwarderCtx<'_>) -> T) -> T {
        // Locked before the links are read, so that inputs reach the forwarder in the
        // order of the links they see. The other way round, an input that waited here
        // while a link came up would show the forwarder the links from before, and the
        // router would forget the new link and the neighbours it had just met there.
        let mut fwd = self.inner.forwarder.lock().expect("lock");
        let links = self.links();
        let profile = self.active_profile();
        let (node_name, third_party) = {
            let cfg = self.inner.cfg.read().expect("lock");
            (cfg.node.name.clone(), cfg.operator.third_party)
        };
        let ctx = ForwarderCtx {
            local_node: &self.inner.node_id,
            node_name: &node_name,
            links: &links,
            profile: &profile,
            third_party,
            now_ms: util::now_ms(),
            gateway: &self.inner.gateway,
        };
        f(fwd.as_mut(), &ctx)
    }

    fn run_forwarder(&self, input: ForwarderInput<'_>) {
        let actions = self.with_forwarder(|f, ctx| f.handle(ctx, input));
        self.apply(actions);
    }

    /// Withdraw a message `by` sent from this node: the forwarder drops it and spreads a
    /// signed cancel, and the message moves to [`Lifecycle::Cancelled`]. Copies already
    /// delivered cannot be recalled.
    ///
    /// # Errors
    /// No such message, not the sender's, no longer pending, or a forwarder that
    /// cannot cancel.
    pub fn cancel(&self, by: &Principal, id: &MessageId) -> Result<MessageRecord, HostError> {
        let rec = self
            .inner
            .store
            .get(id)
            .ok_or_else(|| HostError::NotFound(format!("message {id}")))?;
        if rec.flow != Flow::Outbound || !(by.admin || rec.owner.as_deref() == Some(&by.name)) {
            return Err(HostError::Refused(
                "only the sender (or an admin) can cancel a message sent from this node".into(),
            ));
        }
        if !rec.state.is_pending() {
            return Err(HostError::Refused(format!(
                "the message is no longer pending ({:?})",
                rec.state
            )));
        }
        let actions = self
            .with_forwarder(|f, ctx| f.cancel(ctx, &rec))
            .map_err(HostError::Refused)?;
        self.apply(actions);
        Ok(self.inner.store.get(id).unwrap_or(rec))
    }

    /// The forwarder's own state, for the management UI (`null` if it shows none).
    #[must_use]
    pub fn forwarder_status(&self) -> serde_json::Value {
        self.with_forwarder(|f, ctx| f.status(ctx))
    }

    /// The forwarder's radio log: stations worked and the newest `limit` timeline
    /// entries (see [`Forwarder::radio_log`]).
    #[must_use]
    pub fn radio_log(&self, limit: usize) -> serde_json::Value {
        self.with_forwarder(|f, ctx| f.radio_log(ctx, limit))
    }

    /// What the router and the backbone driver share about this node's gateway role.
    #[must_use]
    pub fn gateway(&self) -> crate::gateway::GatewayDirectory {
        self.inner.gateway.clone()
    }

    fn apply(&self, actions: Vec<Action>) {
        let mut sent: HashMap<MessageId, u32> = HashMap::new();
        let mut refused: Vec<(LinkId, String)> = Vec::new();
        for a in actions {
            match a {
                Action::Transmit {
                    link,
                    frames,
                    messages,
                    class,
                    key,
                } => {
                    let id = messages.first().map(|m| m.id);
                    let unit = crate::txq::TxUnit::new(frames, class, key, util::now_ms());
                    match self.transmit(&link, unit, &messages) {
                        Ok(()) => {
                            for m in &messages {
                                *sent.entry(m.id).or_default() += 1;
                            }
                        }
                        Err(reason) => {
                            tracing::debug!(%link, %reason, "transmit refused");
                            refused.push((link.clone(), reason.clone()));
                            self.emit(NodeEvent::TransmitRefused { link, id, reason });
                        }
                    }
                }
                Action::Deliver(rec) if rec.message.content_type == crate::dirmsg::CONTENT_TYPE => {
                    self.on_directory(&rec);
                }
                Action::Deliver(rec) => {
                    let id = rec.id;
                    match self.inner.store.put(*rec) {
                        Ok(true) => {
                            if let Some(r) = self.inner.store.get(&id) {
                                self.emit(NodeEvent::Message {
                                    record: Box::new(r.clone()),
                                });
                                self.alert(&r);
                                if r.is_personal() {
                                    self.send_mail_on();
                                }
                            }
                        }
                        Ok(false) => {}
                        Err(e) => tracing::warn!(error = %e, "could not store received message"),
                    }
                }
                Action::SetState { id, state } => self.set_state(&id, state),
                Action::Tune { link, slot } => self.tune(&link, slot),
                Action::Notify(n) => self.notify(n),
                Action::Withdraw { link, key } => {
                    if let Some(l) = self.inner.links.read().expect("lock").get(&link) {
                        l.queue.lock().expect("lock").withdraw(key);
                    }
                }
            }
        }
        for (id, n) in sent {
            if let Some(r) = self.inner.store.get(&id) {
                if r.flow == Flow::Outbound && r.state.is_pending() {
                    let before = if let Lifecycle::Forwarded { links } = r.state {
                        links
                    } else {
                        0
                    };
                    self.set_state(&id, Lifecycle::Forwarded { links: before + n });
                }
            }
        }
        for (link, reason) in refused {
            self.run_forwarder(ForwarderInput::Refused {
                link: &link,
                reason: &reason,
            });
        }
    }

    fn transmit(
        &self,
        link: &LinkId,
        unit: crate::txq::TxUnit,
        messages: &[MessageRecord],
    ) -> Result<(), String> {
        let links = self.inner.links.read().expect("lock");
        let l = links.get(link).ok_or("no such link")?;
        if !l.view.envelope.may_transmit {
            return Err(l.view.envelope.reasons.join("; "));
        }
        for m in messages {
            self.inner
                .policy
                .read()
                .expect("lock")
                .admit(&l.view.envelope, m)?;
        }
        if let Some(f) = unit.frames.iter().find(|f| f.len() > l.view.caps.mtu) {
            return Err(format!(
                "frame of {} bytes exceeds MTU {}",
                f.len(),
                l.view.caps.mtu
            ));
        }
        if unit.frames.is_empty() {
            return Ok(());
        }
        l.queue.lock().expect("lock").push(unit)?;
        l.wake.notify_one();
        Ok(())
    }

    /// Pass a forwarder's [`Action::Tune`] to the link's driver.
    fn tune(&self, link: &LinkId, slot: u8) {
        let links = self.inner.links.read().expect("lock");
        let Some(l) = links.get(link) else { return };
        if !l.tunable {
            tracing::debug!(%link, slot, "tune for a link that takes no commands");
            return;
        }
        l.queue.lock().expect("lock").tune(slot);
        l.wake.notify_one();
    }

    // ---- profiles, policy, forwarder, operator ---------------------------------------

    /// The active profile.
    #[must_use]
    pub fn active_profile(&self) -> Arc<ModeProfile> {
        self.inner.active.read().expect("lock").clone()
    }

    /// Every available profile.
    #[must_use]
    pub fn profiles(&self) -> Vec<ModeProfile> {
        self.inner
            .profiles
            .read()
            .expect("lock")
            .iter()
            .cloned()
            .collect()
    }

    /// Switch profile; every link's envelope is recomputed at once.
    ///
    /// # Errors
    /// Unknown profile, or a licensed profile without a callsign.
    pub fn set_profile(&self, id: &str) -> Result<(), HostError> {
        let p = self
            .inner
            .profiles
            .read()
            .expect("lock")
            .get(id)
            .cloned()
            .ok_or_else(|| HostError::NotFound(format!("profile '{id}'")))?;
        check_licence(&p, &self.inner.cfg.read().expect("lock"))?;
        *self.inner.active.write().expect("lock") = Arc::new(p);
        self.inner.cfg.write().expect("lock").mode.profile = id.to_string();
        tracing::info!(profile = id, "mode profile changed");
        self.recompute_envelopes();
        self.emit(NodeEvent::Config);
        Ok(())
    }

    /// Declare or end an emergency. The licence state is kept: from `licensed` an
    /// emergency selects `licensed-emergency`, from `unlicensed` it selects `emergency`
    /// (each profile's `counterpart`, see [`ProfileSet::for_mode`]). Returns the id of
    /// the profile now active.
    ///
    /// # Errors
    /// No profile for that mode and licence state.
    pub fn set_mesh_mode(&self, mode: MeshMode) -> Result<String, HostError> {
        let from = self.active_profile();
        let to = self
            .inner
            .profiles
            .read()
            .expect("lock")
            .for_mode(&from, mode)
            .cloned()
            .ok_or_else(|| {
                HostError::NotFound(format!(
                    "no {mode:?} profile with the licence state of '{}'",
                    from.id
                ))
            })?;
        if to.id == from.id {
            return Ok(to.id);
        }
        let lost = from.lost_in(&to);
        if mode == MeshMode::Emergency && !lost.is_empty() {
            tracing::warn!(from = %from.id, to = %to.id, ?lost, "emergency profile permits fewer carriers");
        }
        tracing::warn!(?mode, profile = %to.id, "mesh mode changed");
        self.set_profile(&to.id)?;
        Ok(to.id)
    }

    /// Add or replace a profile at run time (not persisted to the profiles directory).
    ///
    /// # Errors
    /// Replacing the active profile with one the operator's licence does not allow.
    pub fn put_profile(&self, p: ModeProfile) -> Result<(), HostError> {
        let is_active = self.active_profile().id == p.id;
        if is_active {
            check_licence(&p, &self.inner.cfg.read().expect("lock"))?;
            *self.inner.active.write().expect("lock") = Arc::new(p.clone());
        }
        self.inner.profiles.write().expect("lock").insert(p);
        if is_active {
            self.recompute_envelopes();
        }
        self.emit(NodeEvent::Config);
        Ok(())
    }

    /// Swap the policy provider.
    ///
    /// # Errors
    /// Unknown kind or bad configuration.
    pub fn set_policy(&self, c: ComponentRef) -> Result<(), HostError> {
        let ctx = ComponentCtx {
            state_dir: self.inner.state_dir.clone(),
            config: &c.config,
        };
        let p = self.inner.registry.policy(&c.kind, &ctx)?;
        *self.inner.policy.write().expect("lock") = p;
        self.inner.cfg.write().expect("lock").components.policy = c;
        self.recompute_envelopes();
        self.emit(NodeEvent::Config);
        Ok(())
    }

    /// Swap the forwarder. The old forwarder's state (queues, seen sets) is dropped.
    ///
    /// # Errors
    /// Unknown kind or bad configuration.
    pub fn set_forwarder(&self, c: ComponentRef) -> Result<(), HostError> {
        let ctx = ComponentCtx {
            state_dir: self.inner.state_dir.clone(),
            config: &c.config,
        };
        let f = self.inner.registry.forwarder(&c.kind, &ctx)?;
        *self.inner.forwarder.lock().expect("lock") = f;
        self.inner.cfg.write().expect("lock").components.forwarder = c;
        let ids: Vec<_> = self
            .inner
            .links
            .read()
            .expect("lock")
            .keys()
            .cloned()
            .collect();
        for id in &ids {
            self.run_forwarder(ForwarderInput::LinkUp(id));
        }
        self.emit(NodeEvent::Config);
        Ok(())
    }

    /// Rename this node. Neighbours on links that carry names learn the new name at once
    /// (see `am-router`); the config file changes only when it is saved.
    ///
    /// # Errors
    /// The name is empty, too long or has control characters.
    pub fn set_name(&self, name: &str) -> Result<String, HostError> {
        let name = crate::config::normalise_node_name(name)?;
        self.inner.cfg.write().expect("lock").node.name = name.clone();
        self.emit(NodeEvent::Config);
        self.run_forwarder(ForwarderInput::Tick);
        Ok(name)
    }

    /// Say where this node is (latitude, longitude in degrees), or take that away. A node
    /// with a radio and internet needs it to serve as a gateway. The config file changes
    /// only when it is saved.
    ///
    /// # Errors
    /// Out of range, or the forwarder has no use for a position.
    pub fn set_position(&self, position: Option<[f64; 2]>) -> Result<(), HostError> {
        if position.is_some_and(|[lat, lng]| {
            !((-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lng))
        }) {
            return Err(HostError::Refused(
                "latitude or longitude out of range".into(),
            ));
        }
        {
            let mut cfg = self.inner.cfg.write().expect("lock");
            let f = &mut cfg.components.forwarder;
            if f.kind != "dtn" {
                return Err(HostError::Refused(
                    "only the 'dtn' forwarder uses a position".into(),
                ));
            }
            match position {
                Some(p) => {
                    let p = p.iter().map(|x| toml::Value::Float(*x)).collect();
                    f.config.insert("position".into(), toml::Value::Array(p));
                }
                None => {
                    f.config.remove("position");
                }
            }
        }
        self.inner.gateway.lock().expect("lock").place = Some(position);
        self.emit(NodeEvent::Config);
        self.run_forwarder(ForwarderInput::Tick);
        Ok(())
    }

    // ---- operator transmit controls (issue 72) ----------------------------------------

    /// The operator's transmit controls.
    #[must_use]
    pub fn radio_controls(&self) -> crate::radio_controls::RadioControls {
        self.inner.radio.lock().expect("lock").clone()
    }

    /// Order or lift radio silence: no radio link transmits, and what waits in their
    /// queues is dropped at once. Kept across restarts.
    ///
    /// # Errors
    /// The setting could not be saved (it is in force anyway).
    pub fn set_radio_silence(&self, on: bool) -> Result<(), HostError> {
        let saved = self.change_controls(|c| c.silence = on);
        if on {
            tracing::warn!("radio silence ordered by the operator");
        } else {
            tracing::info!("radio silence lifted by the operator");
        }
        saved
    }

    /// Set one link to receive only, or back to normal. Kept across restarts.
    ///
    /// # Errors
    /// Unknown link, or the setting could not be saved (it is in force anyway).
    pub fn set_receive_only(&self, link: &str, on: bool) -> Result<(), HostError> {
        let known = self.inner.links.read().expect("lock").contains_key(link)
            || self
                .inner
                .radio
                .lock()
                .expect("lock")
                .receive_only
                .contains(link);
        if !known {
            return Err(HostError::NotFound(format!("link {link}")));
        }
        tracing::info!(%link, receive_only = on, "operator transmit control");
        self.change_controls(|c| {
            if on {
                c.receive_only.insert(link.to_string());
            } else {
                c.receive_only.remove(link);
            }
        })
    }

    fn change_controls(
        &self,
        f: impl FnOnce(&mut crate::radio_controls::RadioControls),
    ) -> Result<(), HostError> {
        let saved = {
            let mut c = self.inner.radio.lock().expect("lock");
            f(&mut c);
            c.save(&self.inner.state_dir)
        };
        self.recompute_envelopes();
        let stopped: Vec<LinkId> = self
            .inner
            .links
            .read()
            .expect("lock")
            .iter()
            .filter(|(_, l)| !l.view.envelope.may_transmit)
            .map(|(id, _)| id.clone())
            .collect();
        for id in stopped {
            self.flush_queue(&id, "transmission stopped by the operator");
        }
        self.emit(NodeEvent::Config);
        saved.map_err(HostError::Io)
    }

    /// Drop everything waiting in a link's transmit queue. Returns how many units.
    ///
    /// # Errors
    /// Unknown link.
    pub fn flush_link(&self, link: &str) -> Result<usize, HostError> {
        if !self.inner.links.read().expect("lock").contains_key(link) {
            return Err(HostError::NotFound(format!("link {link}")));
        }
        Ok(self.flush_queue(link, "flushed by the operator"))
    }

    fn flush_queue(&self, link: &str, reason: &str) -> usize {
        let keys = match self.inner.links.read().expect("lock").get(link) {
            Some(l) => l.queue.lock().expect("lock").flush(),
            None => return 0,
        };
        if !keys.is_empty() {
            tracing::info!(%link, units = keys.len(), reason, "transmit queue flushed");
        }
        let link = link.to_string();
        for key in keys.iter().flatten() {
            self.run_forwarder(ForwarderInput::NotSent {
                link: &link,
                key: *key,
                reason,
            });
        }
        keys.len()
    }

    /// Ask the forwarder to do something on a link now: identify, or go back to the
    /// calling channel.
    ///
    /// # Errors
    /// Unknown link.
    pub fn link_command(
        &self,
        link: &str,
        command: crate::forwarder::OperatorCommand,
    ) -> Result<(), HostError> {
        if !self.inner.links.read().expect("lock").contains_key(link) {
            return Err(HostError::NotFound(format!("link {link}")));
        }
        let link = link.to_string();
        self.run_forwarder(ForwarderInput::Operator {
            link: &link,
            command,
        });
        Ok(())
    }

    fn notify(&self, n: crate::forwarder::Notice) {
        if n.cleared {
            tracing::info!(link = ?n.link, condition = n.condition, detail = %n.detail, "condition cleared");
        } else {
            tracing::warn!(link = ?n.link, condition = n.condition, detail = %n.detail, "condition");
        }
        self.emit(NodeEvent::Notice(n));
    }

    /// Raise or clear the queue conditions of each link: backed up (the oldest unit
    /// has waited [`BACKED_UP_MS`]) and out of airtime budget (issue 72).
    fn check_queues(&self) {
        let now = util::now_ms();
        let views: Vec<(LinkId, crate::txq::QueueView)> = self
            .inner
            .links
            .read()
            .expect("lock")
            .iter()
            .map(|(id, l)| (id.clone(), l.queue.lock().expect("lock").view(now)))
            .collect();
        let mut raised = self.inner.raised.lock().expect("lock");
        let mut notices = Vec::new();
        for (id, q) in &views {
            let backed = q.oldest_ms > 0 && now.saturating_sub(q.oldest_ms) >= BACKED_UP_MS;
            let spent = q.budget_frees_ms.is_some();
            for (cond, on, detail) in [
                (
                    "backed-up",
                    backed,
                    format!(
                        "{} units waiting, the oldest for {} s",
                        q.units,
                        now.saturating_sub(q.oldest_ms) / 1000
                    ),
                ),
                (
                    "airtime-spent",
                    spent,
                    format!(
                        "hourly airtime budget used ({} of {} s); frames wait for it",
                        q.air_used_ms / 1000,
                        q.air_budget_ms / 1000
                    ),
                ),
            ] {
                let k = (id.clone(), cond);
                if on == raised.contains(&k) {
                    continue;
                }
                if on {
                    raised.insert(k);
                } else {
                    raised.remove(&k);
                }
                notices.push(crate::forwarder::Notice {
                    link: Some(id.clone()),
                    condition: cond,
                    detail: if on { detail } else { "back to normal".into() },
                    cleared: !on,
                });
            }
        }
        raised.retain(|(id, _)| views.iter().any(|(v, _)| v == id));
        drop(raised);
        for n in notices {
            self.notify(n);
        }
    }

    /// Choose attended (`true`) or unattended operation; envelopes are recomputed. The
    /// choice stands until the operator changes it.
    pub fn set_attended(&self, attended: bool) {
        self.inner.cfg.write().expect("lock").operator.attended = attended;
        self.recompute_envelopes();
        self.emit(NodeEvent::Config);
    }

    /// Choose what amateur links do in unattended operation: one link (by link id, or
    /// driver instance name), or with `None` every amateur link without a choice of its
    /// own. Envelopes are recomputed.
    ///
    /// # Errors
    /// Unknown link.
    pub fn set_unattended(
        &self,
        link: Option<&str>,
        mode: crate::config::UnattendedMode,
    ) -> Result<(), HostError> {
        if let Some(l) = link {
            let known = self.inner.links.read().expect("lock").contains_key(l)
                || self.inner.drivers.lock().expect("lock").contains_key(l)
                || self
                    .inner
                    .cfg
                    .read()
                    .expect("lock")
                    .operator
                    .unattended_links
                    .contains_key(l);
            if !known {
                return Err(HostError::NotFound(format!("link {l}")));
            }
        }
        {
            let mut cfg = self.inner.cfg.write().expect("lock");
            match link {
                Some(l) => {
                    cfg.operator.unattended_links.insert(l.to_string(), mode);
                }
                None => cfg.operator.unattended = mode,
            }
        }
        self.recompute_envelopes();
        self.emit(NodeEvent::Config);
        Ok(())
    }

    /// Choose whether amateur links carry messages for people without a licence. Messages
    /// that may not use them now stay held for another link; envelopes are recomputed.
    pub fn set_third_party(&self, choice: am_types::ThirdPartyTraffic) {
        self.inner.cfg.write().expect("lock").operator.third_party = choice;
        tracing::info!(?choice, "third-party traffic on amateur links changed");
        self.recompute_envelopes();
        self.emit(NodeEvent::Config);
    }

    /// Choose the region, which decides the plan rows that start switched on in every
    /// profile's frequency table. Rows the operator switched or added stay as they are.
    pub fn set_region(&self, region: Option<crate::frequencies::Region>) {
        self.inner.cfg.write().expect("lock").mode.region = region;
        tracing::info!(?region, "region changed");
        self.recompute_envelopes();
        self.emit(NodeEvent::Config);
    }

    /// Replace the operator's changes to a profile's frequency table (see
    /// [`crate::frequencies`]). Takes effect at once if the profile is active.
    ///
    /// # Errors
    /// Unknown profile, or a bad row; nothing is changed then.
    pub fn set_frequencies(
        &self,
        profile: &str,
        changes: crate::frequencies::ProfileFrequencies,
    ) -> Result<(), HostError> {
        if self
            .inner
            .profiles
            .read()
            .expect("lock")
            .get(profile)
            .is_none()
        {
            return Err(HostError::NotFound(format!("profile '{profile}'")));
        }
        let changes = changes.normalised()?;
        {
            let mut cfg = self.inner.cfg.write().expect("lock");
            if changes.is_empty() {
                cfg.mode.frequencies.remove(profile);
            } else {
                cfg.mode.frequencies.insert(profile.to_string(), changes);
            }
        }
        tracing::info!(profile, "frequency table changed");
        self.recompute_envelopes();
        self.emit(NodeEvent::Config);
        Ok(())
    }

    /// Enter amateur mode: record the callsign and the operator's declaration that they
    /// hold a licence for it, then activate `profile` (normally `licensed`), which must
    /// be a profile that requires a licence.
    ///
    /// # Errors
    /// No declaration, a bad callsign, or an unknown or unlicensed profile.
    pub fn enable_amateur(
        &self,
        callsign: &str,
        declared: bool,
        profile: &str,
    ) -> Result<(), HostError> {
        if !declared {
            return Err(HostError::Refused(format!(
                "amateur mode needs the licence declaration: {}",
                crate::config::LICENCE_DECLARATION
            )));
        }
        let call = crate::config::normalise_callsign(callsign)?;
        let p = self
            .inner
            .profiles
            .read()
            .expect("lock")
            .get(profile)
            .cloned()
            .ok_or_else(|| HostError::NotFound(format!("profile '{profile}'")))?;
        if !p.requires_licence {
            return Err(HostError::Refused(format!(
                "profile '{profile}' is not an amateur profile"
            )));
        }
        // During an emergency, stay in it: `licensed` becomes `licensed-emergency`.
        let mode = self.active_profile().mesh_mode;
        let target = self
            .inner
            .profiles
            .read()
            .expect("lock")
            .for_mode(&p, mode)
            .map_or_else(|| p.id.clone(), |t| t.id.clone());
        {
            let mut cfg = self.inner.cfg.write().expect("lock");
            cfg.operator.callsign = Some(call.clone());
            cfg.operator.person = None;
            cfg.operator.licence_declared_ms = Some(util::now_ms());
        }
        tracing::warn!(callsign = %call, "amateur mode enabled on operator self-declaration");
        self.set_profile(&target)
    }

    /// A signed-in person makes the station theirs: their callsign goes on air. `callsign`
    /// is saved on their profile if given; otherwise the one already there is used. Where
    /// amateur mode is already on and no `profile` is asked for, only the operator changes.
    ///
    /// # Errors
    /// No declaration, no or a bad callsign, or an unknown or unlicensed profile.
    pub fn enable_amateur_as(
        &self,
        identity_id: &str,
        callsign: Option<&str>,
        declared: bool,
        profile: Option<&str>,
    ) -> Result<(), HostError> {
        let call = match callsign {
            Some(c) => crate::config::normalise_callsign(c)?,
            None => self.person_callsign(identity_id).ok_or_else(|| {
                HostError::Refused("enter your callsign on the My identity page first".into())
            })?,
        };
        if !(declared && profile.is_none() && self.config().operator.licensed()) {
            self.enable_amateur(&call, declared, profile.unwrap_or("licensed"))?;
        }
        self.inner.callsigns.set(identity_id, Some(&call))?;
        self.set_station_operator(&call, Some(identity_id));
        Ok(())
    }

    /// Leave amateur mode: clear the declaration (the callsign is kept for next time)
    /// and, if a licensed profile is active, switch to `fallback` (normally `unlicensed`),
    /// or during an emergency to the fallback's emergency counterpart (`emergency`).
    ///
    /// # Errors
    /// The fallback profile is unknown or itself needs a licence.
    pub fn disable_amateur(&self, fallback: &str) -> Result<(), HostError> {
        let mode = self.active_profile().mesh_mode;
        let fb = {
            let set = self.inner.profiles.read().expect("lock");
            let fb = set
                .get(fallback)
                .ok_or_else(|| HostError::NotFound(format!("profile '{fallback}'")))?;
            set.for_mode(fb, mode).unwrap_or(fb).clone()
        };
        let fallback = fb.id.as_str();
        if fb.requires_licence {
            return Err(HostError::Refused(format!(
                "profile '{fallback}' needs a licence"
            )));
        }
        self.inner
            .cfg
            .write()
            .expect("lock")
            .operator
            .licence_declared_ms = None;
        if self.active_profile().requires_licence {
            self.set_profile(fallback)?;
        } else {
            self.recompute_envelopes();
            self.emit(NodeEvent::Config);
        }
        tracing::info!("amateur mode disabled");
        Ok(())
    }

    /// Registered component kinds, for the management UI.
    #[must_use]
    pub fn component_kinds(&self) -> BTreeMap<&'static str, Vec<&'static str>> {
        self.inner.registry.component_kinds()
    }

    /// Write the current configuration (with run-time changes) back to its file.
    ///
    /// # Errors
    /// No file was given at start, or I/O failure.
    pub fn save_config(&self) -> Result<PathBuf, HostError> {
        let path = self.inner.config_path.clone().ok_or_else(|| {
            HostError::Unsupported("node was started without a config file".into())
        })?;
        let text =
            toml::to_string_pretty(&self.config()).map_err(|e| HostError::Config(e.to_string()))?;
        // Write a sibling file and rename it over the original, so a reader (the config
        // watcher, an editor) never sees half a file.
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, &path)?;
        Ok(path)
    }

    // ---- reloading the configuration file ---------------------------------------------

    /// Apply a configuration that was edited outside the node (normally the config file
    /// changed on disk), changing only what differs:
    ///
    /// - drivers are added, removed, or restarted with their new settings;
    /// - the policy and forwarder are swapped; the operator section, node name, mode
    ///   profile, region and frequency tables take effect at once;
    /// - the API and mail listeners, the store, the authenticator, the state folder and
    ///   the profiles folder are recorded but need a restart.
    ///
    /// Each change that fails is reported and the rest still apply.
    pub fn reload_config(&self, mut new: NodeConfig) -> ReloadReport {
        follow_person(&mut new.operator, &self.inner.callsigns, |p| {
            self.is_admin(p)
        });
        let mut r = ReloadReport::default();
        let old = self.config();
        let note = |res: Result<(), HostError>, what: String, r: &mut ReloadReport| match res {
            Ok(()) => r.applied.push(what),
            Err(e) => r.failed.push(format!("{what}: {e}")),
        };

        // Sections only a restart can apply: record them so a later save keeps them.
        {
            let mut cfg = self.inner.cfg.write().expect("lock");
            for (changed, what) in [
                (old.api != new.api, "[api]"),
                (old.mail != new.mail, "[mail]"),
                (
                    old.components.store != new.components.store,
                    "store component",
                ),
                (old.components.auth != new.components.auth, "auth component"),
                (old.node.state_dir != new.node.state_dir, "node.state_dir"),
                (
                    old.mode.profiles_dir != new.mode.profiles_dir,
                    "mode.profiles_dir",
                ),
            ] {
                if changed {
                    r.restart_needed.push(what.to_string());
                }
            }
            cfg.api = new.api.clone();
            cfg.mail = new.mail.clone();
            cfg.components.store = new.components.store.clone();
            cfg.components.auth = new.components.auth.clone();
            cfg.node.state_dir = new.node.state_dir.clone();
            cfg.mode.profiles_dir = new.mode.profiles_dir.clone();
            if cfg.node.name != new.node.name {
                cfg.node.name = new.node.name.clone();
                r.applied.push("node.name".into());
            }
        }

        if old.operator != new.operator {
            // Refuse an operator change that would leave a licensed profile active
            // without a licence, unless the same edit also leaves that profile.
            let target = self
                .inner
                .profiles
                .read()
                .expect("lock")
                .get(&new.mode.profile)
                .cloned();
            let needs = target.as_ref().map_or_else(
                || self.active_profile().requires_licence,
                |p| p.requires_licence,
            );
            if needs && !new.operator.licensed() {
                r.failed.push(
                    "[operator]: the active profile needs a callsign and licence declaration"
                        .into(),
                );
            } else {
                self.inner.cfg.write().expect("lock").operator = new.operator.clone();
                r.applied.push("[operator]".into());
                self.recompute_envelopes();
            }
        }
        if old.mode.profile != new.mode.profile {
            note(
                self.set_profile(&new.mode.profile),
                format!("mode.profile = {}", new.mode.profile),
                &mut r,
            );
        }
        if old.mode.region != new.mode.region {
            self.set_region(new.mode.region);
            r.applied.push("mode.region".into());
        }
        if old.mode.frequencies != new.mode.frequencies {
            self.inner.cfg.write().expect("lock").mode.frequencies = new.mode.frequencies.clone();
            r.applied.push("mode.frequencies".into());
            self.recompute_envelopes();
        }
        if old.components.policy != new.components.policy {
            note(
                self.set_policy(new.components.policy.clone()),
                "policy component".into(),
                &mut r,
            );
        }
        if old.components.forwarder != new.components.forwarder {
            note(
                self.set_forwarder(new.components.forwarder.clone()),
                "forwarder component".into(),
                &mut r,
            );
        }

        for d in &old.drivers {
            if !new.drivers.iter().any(|n| n.name == d.name) {
                note(
                    self.remove_driver(&d.name),
                    format!("driver '{}' removed", d.name),
                    &mut r,
                );
            }
        }
        for d in &new.drivers {
            match old.drivers.iter().find(|o| o.name == d.name) {
                None => note(
                    self.add_driver(d.clone()),
                    format!("driver '{}' added", d.name),
                    &mut r,
                ),
                Some(o) if o != d => note(
                    self.replace_driver(&d.name, d.clone()),
                    format!("driver '{}' restarted", d.name),
                    &mut r,
                ),
                Some(_) => {}
            }
        }
        if old.audio != new.audio {
            self.inner.cfg.write().expect("lock").audio = new.audio.clone();
            self.sync_audio();
            r.applied.push("[audio]".into());
        }
        self.emit(NodeEvent::Config);
        r
    }

    // ---- drivers ---------------------------------------------------------------------

    /// Driver kinds in this build.
    #[must_use]
    pub fn driver_kinds(&self) -> Vec<crate::driver::DriverKind> {
        self.inner.registry.driver_kinds().cloned().collect()
    }

    /// Look for attachable devices with every registered detector. Each suggestion
    /// gets a driver name not yet in use; a device already used by a driver instance
    /// keeps its suggestion but says so in its note.
    pub async fn detect_devices(&self) -> Vec<crate::registry::DetectedDevice> {
        let reg = self.inner.registry.clone();
        let mut found = tokio::task::spawn_blocking(move || reg.detect())
            .await
            .unwrap_or_default();
        let existing: Vec<DriverConfig> = self.drivers().into_iter().map(|d| d.config).collect();
        let mut taken: Vec<String> = existing.iter().map(|d| d.name.clone()).collect();
        for dev in &mut found {
            let Some(drv) = dev.driver.as_mut() else {
                continue;
            };
            if let Some(user) = existing
                .iter()
                .find(|e| e.kind == drv.kind && e.config.get("link") == drv.config.get("link"))
            {
                let used = format!("Already used by driver '{}'.", user.name);
                dev.note = Some(match dev.note.take() {
                    Some(n) => format!("{used} {n}"),
                    None => used,
                });
            }
            let base = drv.name.clone();
            let mut n = 1;
            while taken.contains(&drv.name) {
                n += 1;
                drv.name = format!("{base}-{n}");
            }
            taken.push(drv.name.clone());
        }
        found
    }

    /// The software TNCs this build can run, with their defaults for a driver instance.
    /// Looks for the programs on disk.
    #[must_use]
    pub fn tnc_programs(&self, driver: &str) -> Vec<crate::registry::TncProgram> {
        self.inner
            .registry
            .tnc_programs(&self.inner.state_dir, driver)
    }

    /// The latest lines printed by programs that drivers run, oldest first.
    #[must_use]
    pub fn program_output(&self) -> Vec<ProgramLine> {
        let kept = self.inner.output.lock().expect("lock");
        kept.iter().cloned().collect()
    }

    /// Driver instances.
    #[must_use]
    pub fn drivers(&self) -> Vec<DriverInfo> {
        self.inner
            .drivers
            .lock()
            .expect("lock")
            .values()
            .map(|d| DriverInfo {
                config: d.cfg.clone(),
                on: self.inner.registry.runs(&d.cfg),
                status: d.status.clone(),
            })
            .collect()
    }

    fn install_driver(&self, cfg: DriverConfig) {
        let name = cfg.name.clone();
        let runs = self.inner.registry.runs(&cfg);
        let off = match cfg.enabled {
            Enabled::Auto => "off until you switch it on",
            Enabled::On | Enabled::Off => "disabled",
        };
        let mut inst = DriverInstance {
            cfg: cfg.clone(),
            status: DriverStatus::new(DriverState::Stopped, off),
            cancel: None,
        };
        if runs {
            match self
                .inner
                .registry
                .driver(&cfg.kind)
                .and_then(|k| (k.factory)(&cfg.config))
            {
                Ok(driver) => {
                    let cancel = self.inner.cancel.child_token();
                    let ctx = DriverContext {
                        sink: LinkSink::new(name.clone(), self.inner.link_tx.clone()),
                        cancel: cancel.clone(),
                        node_id: util::unhex::<16>(&self.inner.node_id).unwrap_or_default(),
                        node_secret: self.inner.node_secret.clone(),
                        gateway: self.inner.gateway.clone(),
                        directory: self.inner.directory.clone(),
                        state_dir: self.inner.state_dir.clone(),
                        // A bad `[trust]` section is reported where persons sign in;
                        // drivers then see no roots.
                        trust: self
                            .inner
                            .cfg
                            .read()
                            .expect("lock")
                            .trust
                            .to_config()
                            .unwrap_or_default(),
                        operator: self.inner.operator_call.subscribe(),
                        sound: self.inner.sound.subscribe(),
                        running: self.inner.running.token(),
                    };
                    inst.status = match driver.start(ctx) {
                        Ok(()) => {
                            inst.cancel = Some(cancel);
                            DriverStatus::new(DriverState::Starting, "")
                        }
                        Err(HostError::Unsupported(m)) => {
                            DriverStatus::new(DriverState::Unsupported, m)
                        }
                        Err(e) => DriverStatus::new(DriverState::Failed, e.to_string()),
                    };
                }
                Err(e) => inst.status = DriverStatus::new(DriverState::Failed, e.to_string()),
            }
        }
        if matches!(
            inst.status.state,
            DriverState::Failed | DriverState::Unsupported
        ) {
            tracing::warn!(driver = %name, detail = %inst.status.detail, "driver not running");
        }
        let status = inst.status.clone();
        self.inner
            .drivers
            .lock()
            .expect("lock")
            .insert(name.clone(), inst);
        self.emit(NodeEvent::Driver { name, status });
    }

    fn stop_driver(&self, name: &str) -> Option<DriverInstance> {
        let inst = self.inner.drivers.lock().expect("lock").remove(name)?;
        // Drop the instance's links now rather than waiting for its Down events, and
        // before it is told to stop: a Down event that came first would give the driver's
        // reason in place of this one.
        let prefix = format!("{name}/");
        let gone: Vec<_> = {
            let mut links = self.inner.links.write().expect("lock");
            let ids: Vec<_> = links
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned()
                .collect();
            for id in &ids {
                links.remove(id);
            }
            ids
        };
        if let Some(c) = &inst.cancel {
            c.cancel();
        }
        for id in gone {
            self.emit(NodeEvent::LinkDown { id: id.clone() });
            self.run_forwarder(ForwarderInput::LinkDown {
                link: &id,
                reason: "its driver was stopped or restarted here",
            });
        }
        Some(inst)
    }

    fn sync_driver_config(&self) {
        let list: Vec<_> = self
            .inner
            .drivers
            .lock()
            .expect("lock")
            .values()
            .map(|d| d.cfg.clone())
            .collect();
        self.inner.cfg.write().expect("lock").drivers = list;
    }

    /// Add and start a driver instance.
    ///
    /// # Errors
    /// Name in use or invalid.
    pub fn add_driver(&self, cfg: DriverConfig) -> Result<(), HostError> {
        if cfg.name.is_empty() || cfg.name.contains('/') {
            return Err(HostError::Config(
                "driver name must be non-empty without '/'".into(),
            ));
        }
        if self
            .inner
            .drivers
            .lock()
            .expect("lock")
            .contains_key(&cfg.name)
        {
            return Err(HostError::Conflict(format!("driver '{}' exists", cfg.name)));
        }
        self.install_driver(cfg);
        self.sync_driver_config();
        self.sync_audio();
        self.emit(NodeEvent::Config);
        Ok(())
    }

    /// Stop a driver instance and start it again with new settings (possibly a different
    /// kind), for example to swap a simulated radio for a real one.
    ///
    /// # Errors
    /// No such driver.
    pub fn replace_driver(&self, name: &str, mut cfg: DriverConfig) -> Result<(), HostError> {
        self.stop_driver(name)
            .ok_or_else(|| HostError::NotFound(format!("driver '{name}'")))?;
        cfg.name = name.to_string();
        self.install_driver(cfg);
        self.sync_driver_config();
        self.emit(NodeEvent::Config);
        Ok(())
    }

    /// Stop and remove a driver instance.
    ///
    /// # Errors
    /// No such driver.
    pub fn remove_driver(&self, name: &str) -> Result<(), HostError> {
        self.stop_driver(name)
            .ok_or_else(|| HostError::NotFound(format!("driver '{name}'")))?;
        self.sync_driver_config();
        self.inner.cfg.write().expect("lock").audio.remove(name);
        self.sync_audio();
        self.emit(NodeEvent::Config);
        Ok(())
    }

    // ---- receive volume --------------------------------------------------------------

    /// Make the running volume meters match the configuration.
    fn sync_audio(&self) {
        {
            let now = self.inner.cfg.read().expect("lock").audio.clone();
            self.inner.sound.send_if_modified(|was| {
                let changed = *was != now;
                *was = now;
                changed
            });
        }
        let Some(inputs) = self.inner.registry.sound_inputs() else {
            return;
        };
        let mut want = self.inner.cfg.read().expect("lock").audio.clone();
        {
            let drivers = self.inner.drivers.lock().expect("lock");
            want.retain(|name, _| drivers.contains_key(name));
        }
        let mut have = self.inner.audio.lock().expect("lock");
        have.retain(|name, _| want.contains_key(name));
        for (name, cfg) in want {
            if let Some(m) = have.get_mut(&name) {
                if (&m.config().input, &m.config().name) == (&cfg.input, &cfg.name) {
                    m.set_auto_gain(cfg.auto_gain);
                    continue;
                }
            }
            let m = crate::audio::Monitor::start(
                &name,
                cfg,
                inputs.clone(),
                self.inner.cancel.child_token(),
            );
            have.insert(name, m);
        }
    }

    /// The computer's sound inputs; `None` if this build cannot use them. Blocking.
    ///
    /// # Errors
    /// They cannot be listed.
    pub fn sound_inputs(&self) -> Result<Option<Vec<crate::audio::SoundInput>>, HostError> {
        self.inner
            .registry
            .sound_inputs()
            .map(|s| s.list().map_err(HostError::Unsupported))
            .transpose()
    }

    /// The receive volume of each radio with a sound input, by driver instance name.
    #[must_use]
    pub fn audio(&self) -> BTreeMap<String, crate::audio::AudioView> {
        self.inner
            .audio
            .lock()
            .expect("lock")
            .iter()
            .map(|(name, m)| (name.clone(), m.view()))
            .collect()
    }

    /// Choose the sound input a radio is on, or none. The radio's link is not restarted.
    ///
    /// # Errors
    /// No such driver, or this build has no access to sound inputs.
    pub fn set_audio(
        &self,
        driver: &str,
        cfg: Option<crate::audio::AudioConfig>,
    ) -> Result<(), HostError> {
        if !self
            .inner
            .drivers
            .lock()
            .expect("lock")
            .contains_key(driver)
        {
            return Err(HostError::NotFound(format!("driver '{driver}'")));
        }
        if cfg.is_some() && self.inner.registry.sound_inputs().is_none() {
            return Err(HostError::Unsupported(
                "this build has no access to sound inputs".into(),
            ));
        }
        {
            let audio = &mut self.inner.cfg.write().expect("lock").audio;
            match cfg {
                Some(c) => audio.insert(driver.to_string(), c),
                None => audio.remove(driver),
            };
        }
        self.sync_audio();
        self.emit(NodeEvent::Config);
        Ok(())
    }

    /// Set the gain (0.0 to 1.0) of the sound input a radio is on. The computer keeps it,
    /// not the node's configuration, and the modem hears it too. Blocking.
    ///
    /// # Errors
    /// The radio has no sound input, or its gain cannot be set.
    pub fn set_audio_gain(&self, driver: &str, gain: f32) -> Result<(), HostError> {
        if !gain.is_finite() {
            return Err(HostError::Refused("the gain must be a number".into()));
        }
        let control = self
            .inner
            .audio
            .lock()
            .expect("lock")
            .get(driver)
            .ok_or_else(|| HostError::NotFound(format!("sound input of '{driver}'")))?
            .gain_control();
        control.set(gain).map_err(HostError::Unsupported)
    }
}

/// Hands a link's queued units to its driver, most urgent first, as fast as the driver
/// takes them, and retunes between them where asked (issue 63).
#[allow(clippy::too_many_arguments)]
async fn feed(
    id: LinkId,
    queue: Arc<Mutex<crate::txq::TxQueue>>,
    wake: Arc<tokio::sync::Notify>,
    tx: FrameSender,
    control: Option<crate::driver::ControlSender>,
    events: mpsc::Sender<LinkEvent>,
    stop: CancellationToken,
    unconfirmed: Option<Arc<Mutex<std::collections::VecDeque<Unconfirmed>>>>,
) {
    use crate::txq::TxNext;
    // Frames handed to the driver, for the retune's place in its stream.
    let mut handed: u64 = 0;
    loop {
        // Choose the next frame only once the driver has room for it, so that a frame
        // queued meanwhile (an ack) can still go first.
        let permit = tokio::select! {
            () = stop.cancelled() => return,
            p = tx.reserve() => match p {
                Ok(p) => p,
                Err(_) => return,
            },
        };
        let (next, frees) = {
            let mut q = queue.lock().expect("lock");
            let next = q.pop(util::now_ms());
            (next, q.budget_frees_ms())
        };
        match next {
            None => {
                drop(permit);
                // Frames waiting for duty-cycle budget (issue 62) go when it frees.
                let wait = frees.map_or(Duration::from_secs(3600), |t| {
                    Duration::from_millis(t.saturating_sub(util::now_ms()).max(1000))
                });
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tx.closed() => return,
                    () = wake.notified() => {}
                    () = tokio::time::sleep(wait) => {}
                }
            }
            Some(TxNext::Frame {
                frame, last, key, ..
            }) => {
                // A confirming driver reports the frame's fate later; note it before
                // the driver can have it (issue 71).
                if let Some(u) = &unconfirmed {
                    let mut u = u.lock().expect("lock");
                    match u.back_mut().filter(|b| b.open) {
                        Some(b) => b.frames += 1,
                        None => u.push_back(Unconfirmed {
                            key,
                            frames: 1,
                            open: true,
                            ..Unconfirmed::default()
                        }),
                    }
                    if last {
                        if let Some(b) = u.back_mut() {
                            b.open = false;
                        }
                    }
                }
                permit.send(frame);
                handed += 1;
                if let (true, Some(key), None) = (last, key, &unconfirmed) {
                    let _ = events
                        .send(LinkEvent::Sent {
                            id: id.clone(),
                            key,
                        })
                        .await;
                }
            }
            Some(TxNext::Tune(slot)) => {
                drop(permit);
                if let Some(c) = &control {
                    let cmd = crate::driver::LinkControl::Tune {
                        slot,
                        after_frames: handed,
                    };
                    if let Err(e) = c.send(cmd).await {
                        tracing::warn!(link = %id, slot, error = %e, "tune command not taken");
                    }
                }
            }
        }
    }
}
