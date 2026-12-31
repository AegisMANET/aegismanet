//! Drivers bring up links and move frames. Everything a driver knows about its hardware
//! goes into [`LinkCapabilities`]; it never decides what is legal.
//!
//! A driver runs as tokio tasks that it spawns in [`Driver::start`]. It reports links and
//! received frames through a [`LinkSink`], takes frames to send from the `mpsc` sender it
//! hands over with each link, and stops when its cancellation token fires. One driver
//! instance may bring up many links (for example one per LAN peer).
//!
//! When the node shuts down it waits a moment for its drivers to finish. A driver counts
//! as running while any clone of its [`DriverContext`] exists, so the task that cleans up
//! must keep the context until it is done.
//!
//! Drivers are created from configuration by name through the [`crate::Registry`], so
//! a build lists exactly which drivers it contains and the operator chooses which run.
//! Hardware that needs GPL or LGPL software (Direwolf, Hamlib) is reached out of process
//! over its documented network protocol, never linked.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::task_tracker::TaskTrackerToken;

use crate::caps::{InterfaceKind, LinkCapabilities};
use crate::error::HostError;

/// A link's id: `<driver instance>/<driver-local name>`.
pub type LinkId = String;

/// Frames to send on a link.
pub type FrameSender = mpsc::Sender<Vec<u8>>;

/// A command from the runtime to a link, alongside its frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkControl {
    /// Move to working slot `slot` (0: the calling channel) once the driver has taken
    /// `after_frames` frames from the link's [`FrameSender`] since the link came up, so
    /// frames queued before the command still go out where they were meant to.
    Tune {
        /// Slot, 0 for the calling channel.
        slot: u8,
        /// Frames the runtime had queued on the link when it gave the command.
        after_frames: u64,
    },
}

/// Where a link takes [`LinkControl`] commands.
pub type ControlSender = mpsc::Sender<LinkControl>;

/// Driver lifecycle state, as shown to the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DriverState {
    /// Configured but not running.
    Stopped,
    /// Starting up.
    Starting,
    /// Running.
    Running,
    /// Not available on this platform or in this build.
    Unsupported,
    /// Failed; see the detail.
    Failed,
}

/// A driver's state with a human-readable detail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverStatus {
    /// State.
    pub state: DriverState,
    /// Detail for the operator.
    pub detail: String,
    /// Peers the operator added by address, for drivers that have them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<PeerStatus>,
}

/// Whether a peer added by address is answering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PeerState {
    /// Looking up the name.
    Resolving,
    /// The name or address could not be used; see the detail.
    Unresolved,
    /// Sending to it, nothing heard back yet.
    Waiting,
    /// Heard from it recently.
    Answering,
    /// Heard from it before, silent now.
    Silent,
}

/// A peer added by address, as the operator sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerStatus {
    /// The address as configured (`host`, `host:port`, `[v6]:port`).
    pub address: String,
    /// The socket address in use, once resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved: Option<String>,
    /// State.
    pub state: PeerState,
    /// The node heard at that address, hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// The link carrying it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<LinkId>,
    /// Why, for `unresolved`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl DriverStatus {
    /// A status.
    #[must_use]
    pub fn new(state: DriverState, detail: impl Into<String>) -> Self {
        Self {
            state,
            detail: detail.into(),
            peers: Vec::new(),
        }
    }
}

/// What a driver knows about one received frame besides its bytes. Everything is
/// optional: most drivers know none of it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FrameMeta {
    /// Signal-to-noise ratio the modem measured, dB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snr_db: Option<f32>,
    /// Received signal strength, dBm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rssi_dbm: Option<i16>,
    /// The sending station's callsign, where the link layer carries one (AX.25).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callsign: Option<String>,
}

/// What became of one frame a confirming driver took.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TxOutcome {
    /// It went on air (was handed to the modem); `false`: the driver dropped it.
    pub on_air: bool,
    /// The frequency it went out on, where the driver knows it (rig dial or slot).
    pub frequency_hz: Option<u64>,
    /// Why it was dropped.
    pub reason: Option<String>,
}

impl TxOutcome {
    /// Sent on `frequency_hz`.
    #[must_use]
    pub const fn sent(frequency_hz: Option<u64>) -> Self {
        Self {
            on_air: true,
            frequency_hz,
            reason: None,
        }
    }

    /// Dropped for `reason`.
    #[must_use]
    pub fn dropped(reason: impl Into<String>) -> Self {
        Self {
            on_air: false,
            frequency_hz: None,
            reason: Some(reason.into()),
        }
    }
}

/// Events from drivers to the runtime.
#[derive(Debug)]
pub enum LinkEvent {
    /// A link came up.
    Up {
        /// Link id.
        id: LinkId,
        /// What it can do.
        caps: LinkCapabilities,
        /// Where to put frames to send.
        tx: FrameSender,
        /// Where to send link commands, for links that take any (a radio with working
        /// slots).
        control: Option<ControlSender>,
        /// The driver reports each frame's fate with [`LinkEvent::TxDone`], so that
        /// logs and counters show what went on air, not what was handed over.
        confirms: bool,
        /// The run of the driver instance that made it.
        run: u64,
    },
    /// A program the driver runs (a software TNC) printed a line.
    Output {
        /// Driver instance.
        instance: String,
        /// The program.
        program: String,
        /// The line.
        line: String,
    },
    /// A link went away.
    Down {
        /// Link id.
        id: LinkId,
        /// Why, in words for the operator's log.
        reason: String,
        /// The run of the driver instance that made it.
        run: u64,
    },
    /// A frame arrived.
    Frame {
        /// Link id.
        id: LinkId,
        /// Frame bytes.
        data: Vec<u8>,
        /// Link quality and sender details, where the driver knows them.
        meta: FrameMeta,
    },
    /// Made by the runtime, not a driver: a keyed unit left a link's transmit queue
    /// and was handed to the driver.
    Sent {
        /// Link id.
        id: LinkId,
        /// The unit's key.
        key: u64,
    },
    /// What became of the oldest frame taken from the link's [`FrameSender`] and not yet
    /// reported, from drivers that confirm (see [`LinkSink::up_confirming`]). Frames are
    /// reported in the order they were taken.
    TxDone {
        /// Link id.
        id: LinkId,
        /// Its fate.
        outcome: TxOutcome,
    },
    /// A link that takes [`LinkControl::Tune`] moved, or failed to move, to a slot.
    Tuned {
        /// Link id.
        id: LinkId,
        /// The slot asked for.
        slot: u8,
        /// Why the radio could not be moved there; `None`: it is there.
        error: Option<String>,
    },
    /// A driver's status changed.
    Status {
        /// Driver instance name.
        instance: String,
        /// New status.
        status: DriverStatus,
    },
}

/// A driver's handle for reporting to the runtime. Link ids are prefixed with the
/// instance name so drivers cannot collide.
#[derive(Debug, Clone)]
pub struct LinkSink {
    instance: String,
    /// Which run of the instance this is. Later runs have higher numbers.
    run: u64,
    tx: mpsc::Sender<LinkEvent>,
}

impl LinkSink {
    /// A sink for one driver instance.
    #[must_use]
    pub fn new(instance: String, tx: mpsc::Sender<LinkEvent>) -> Self {
        static RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        Self {
            instance,
            run: RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            tx,
        }
    }

    /// The driver instance name.
    #[must_use]
    pub fn instance(&self) -> &str {
        &self.instance
    }

    /// The full link id for a driver-local link name.
    #[must_use]
    pub fn link_id(&self, local: &str) -> LinkId {
        format!("{}/{local}", self.instance)
    }

    /// Report a link up; returns its id.
    pub async fn up(&self, local: &str, caps: LinkCapabilities, tx: FrameSender) -> LinkId {
        self.up_with_control(local, caps, tx, None).await
    }

    /// Report a link up that also takes [`LinkControl`] commands; returns its id.
    pub async fn up_with_control(
        &self,
        local: &str,
        caps: LinkCapabilities,
        tx: FrameSender,
        control: Option<ControlSender>,
    ) -> LinkId {
        self.up_full(local, caps, tx, control, false).await
    }

    /// Report a link up whose driver reports every frame's fate with
    /// [`LinkSink::tx_done`], in order; returns its id.
    pub async fn up_confirming(
        &self,
        local: &str,
        caps: LinkCapabilities,
        tx: FrameSender,
        control: Option<ControlSender>,
    ) -> LinkId {
        self.up_full(local, caps, tx, control, true).await
    }

    async fn up_full(
        &self,
        local: &str,
        caps: LinkCapabilities,
        tx: FrameSender,
        control: Option<ControlSender>,
        confirms: bool,
    ) -> LinkId {
        let id = self.link_id(local);
        let _ = self
            .tx
            .send(LinkEvent::Up {
                id: id.clone(),
                caps,
                tx,
                control,
                confirms,
                run: self.run,
            })
            .await;
        id
    }

    /// Report the fate of the oldest unreported frame taken from a confirming link.
    pub async fn tx_done(&self, id: &LinkId, outcome: TxOutcome) {
        let _ = self
            .tx
            .send(LinkEvent::TxDone {
                id: id.clone(),
                outcome,
            })
            .await;
    }

    /// Report a link down because its driver stopped using it.
    pub async fn down(&self, id: &LinkId) {
        self.down_because(id, "the driver closed the link").await;
    }

    /// Report a link down, with the reason in words for the operator's log.
    pub async fn down_because(&self, id: &LinkId, reason: impl Into<String>) {
        let _ = self
            .tx
            .send(LinkEvent::Down {
                id: id.clone(),
                reason: reason.into(),
                run: self.run,
            })
            .await;
    }

    /// Report a received frame.
    pub async fn frame(&self, id: &LinkId, data: Vec<u8>) {
        self.frame_with(id, data, FrameMeta::default()).await;
    }

    /// Report a received frame with what the driver knows about it (signal quality,
    /// the sender's callsign).
    pub async fn frame_with(&self, id: &LinkId, data: Vec<u8>, meta: FrameMeta) {
        let _ = self
            .tx
            .send(LinkEvent::Frame {
                id: id.clone(),
                data,
                meta,
            })
            .await;
    }

    /// Report the outcome of a [`LinkControl::Tune`].
    pub async fn tuned(&self, id: &LinkId, slot: u8, error: Option<String>) {
        let _ = self
            .tx
            .send(LinkEvent::Tuned {
                id: id.clone(),
                slot,
                error,
            })
            .await;
    }

    /// Pass on a line that a program run by the driver printed, for the event log. The
    /// driver limits how many it sends.
    pub async fn output(&self, program: &str, line: impl Into<String>) {
        let _ = self
            .tx
            .send(LinkEvent::Output {
                instance: self.instance.clone(),
                program: program.to_string(),
                line: line.into(),
            })
            .await;
    }

    /// Report a status change.
    pub async fn status(&self, state: DriverState, detail: impl Into<String>) {
        self.report(DriverStatus::new(state, detail)).await;
    }

    /// Report a full status, peers included.
    pub async fn report(&self, status: DriverStatus) {
        let _ = self
            .tx
            .send(LinkEvent::Status {
                instance: self.instance.clone(),
                status,
            })
            .await;
    }
}

/// Everything a driver gets when it starts.
#[derive(Debug, Clone)]
pub struct DriverContext {
    /// Where to report.
    pub sink: LinkSink,
    /// Fires when the driver must stop. Drivers report their links down before exiting.
    pub cancel: CancellationToken,
    /// This node's id, for drivers that announce themselves to peers (LAN beacons, BLE
    /// hello): the first 16 bytes of the node key.
    pub node_id: [u8; 16],
    /// The node key's secret seed, for drivers that authenticate as the node (the
    /// backbone driver's QUIC identity).
    pub node_secret: NodeSecret,
    /// What this node's backbone driver and router share about its gateway role.
    pub gateway: crate::gateway::GatewayDirectory,
    /// The person directory, which a gateway's backbone driver shares with other
    /// gateways.
    pub directory: std::sync::Arc<crate::directory::PersonDirectory>,
    /// The node's state directory, for drivers that keep something across restarts
    /// (the backbone driver's address book).
    pub state_dir: std::path::PathBuf,
    /// The configured `[trust]` roots (trust model level 2), for drivers that check
    /// credentials (the backbone driver's `gateway.operate` chains).
    pub trust: am_trust::TrustConfig,
    /// The operator's callsign while amateur mode is on, and whether operation is attended,
    /// kept current as they change. Amateur drivers identify with the callsign (issue
    /// 75, see [`crate::station_id`]) and keep transmissions inside the frequency ranges
    /// for attended or unattended operation (issue 73).
    pub operator: tokio::sync::watch::Receiver<OperatorOnAir>,
    /// The sound input each radio is on, by driver instance name, kept current as the
    /// operator changes it. A driver that runs a software TNC has it use the same card
    /// that the receive volume is measured on.
    pub sound: tokio::sync::watch::Receiver<BTreeMap<String, crate::audio::AudioConfig>>,
    /// Held, never read: [`crate::Node::drivers_stopped`] waits until every clone is
    /// dropped.
    pub running: TaskTrackerToken,
}

/// Does nothing, but keeps a context whole. Without it, an `async move` block that uses
/// only `ctx.cancel` and `ctx.sink` captures just those, `running` is dropped at once, and
/// the driver counts as finished while it runs.
impl Drop for DriverContext {
    fn drop(&mut self) {}
}

/// What drivers need to know about the operator.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OperatorOnAir {
    /// The operator's callsign while amateur mode is on.
    pub callsign: Option<String>,
    /// Attended operation, as the operator chose; otherwise unattended.
    pub attended: bool,
    /// The node is in emergency mode. The BLE driver tells phones, so that they can label
    /// their messages.
    pub emergency: bool,
    /// The frequency ranges in use in the active mode profile, for drivers that read
    /// their radio's frequency back.
    pub ranges: Arc<crate::frequencies::AllowedRanges>,
}

/// The node key's 32-byte Ed25519 seed. `Debug` does not show it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct NodeSecret(pub [u8; 32]);

impl std::fmt::Debug for NodeSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NodeSecret(..)")
    }
}

/// A driver instance, built from configuration and started once.
pub trait Driver: Send + 'static {
    /// Spawn the driver's tasks. Must be called inside a tokio runtime. Returning an
    /// error marks the instance failed (or unsupported, for [`HostError::Unsupported`]).
    ///
    /// # Errors
    /// The driver cannot start.
    fn start(self: Box<Self>, ctx: DriverContext) -> Result<(), HostError>;
}

/// Builds a driver from its `[drivers.config]` table.
pub type DriverFactory =
    Arc<dyn Fn(&toml::Table) -> Result<Box<dyn Driver>, HostError> + Send + Sync>;

/// A registered driver kind.
#[derive(Clone)]
pub struct DriverKind {
    /// Name used in configuration, for example `lan-udp` or `kiss`.
    pub kind: &'static str,
    /// Interface family, for display.
    pub interface: InterfaceKind,
    /// One line for the operator.
    pub summary: &'static str,
    /// Whether a driver of this kind runs when its setting is `auto`.
    pub auto: bool,
    /// Factory.
    pub factory: DriverFactory,
}

impl std::fmt::Debug for DriverKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DriverKind")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Deserialize a driver or component config table into a typed struct.
///
/// # Errors
/// [`HostError::Config`] naming the bad field.
pub fn parse_config<T: serde::de::DeserializeOwned>(table: &toml::Table) -> Result<T, HostError> {
    toml::Value::Table(table.clone())
        .try_into()
        .map_err(|e: toml::de::Error| HostError::Config(e.to_string()))
}
