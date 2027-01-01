//! `ble`: the host's onboard Bluetooth LE.
//!
//! Phones ship first as BLE leaf nodes. iOS can scan for accessories in the background
//! but two backgrounded iPhones cannot find each other, so the node is the GATT
//! **peripheral** (it advertises the AegisMANET service) and the phone is the central.
//! The central role (a node connecting to other nodes or to BLE radios) comes second.
//!
//! The GATT layout and [`Fragmenter`] / [`Reassembler`] are platform-independent and
//! shared with the phone app; only the adapter backends are per platform:
//!
//! | Platform | Peripheral | Central | Candidate crate (licence) |
//! | --- | --- | --- | --- |
//! | macOS | CoreBluetooth `CBPeripheralManager` | `CBCentralManager` | `objc2-core-bluetooth` (MIT OR Apache-2.0 OR Zlib) |
//! | Linux | BlueZ GATT server over D-Bus | BlueZ | `bluer` (BSD-2-Clause, needs a deny.toml entry) or `zbus` (MIT) |
//! | Windows | `GattServiceProvider` (WinRT) | WinRT | `windows` (MIT OR Apache-2.0) |
//!
//! `btleplug` (MIT/Apache/BSD-3) covers the central role on all three but has no
//! peripheral role, so it does not fit the leaf-phone case on its own.

use am_host::caps::{
    Attestation, CarrierClass, Certification, Direction, InterfaceKind, LinkCapabilities, Tuning,
};
use am_host::driver::{parse_config, Driver, DriverContext};
use am_host::HostError;
use serde::{Deserialize, Serialize};

/// AegisMANET GATT service. Provisional: random v4 UUIDs, to be fixed before the phone
/// app ships.
pub const SERVICE_UUID: &str = "da3f255c-5621-474c-a0c1-ca0a6b9f7b5f";
/// Central writes fragments here (write without response).
pub const RX_CHAR_UUID: &str = "da3f255d-5621-474c-a0c1-ca0a6b9f7b5f";
/// Peripheral notifies fragments here.
pub const TX_CHAR_UUID: &str = "da3f255e-5621-474c-a0c1-ca0a6b9f7b5f";
/// Read-only: protocol version and capabilities of the node (JSON).
pub const INFO_CHAR_UUID: &str = "da3f255f-5621-474c-a0c1-ca0a6b9f7b5f";

/// Largest frame carried over BLE, after reassembly.
pub const MAX_FRAME: usize = am_leaf::MAX_FRAME;

/// Which GATT roles the driver runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// Advertise the service; phones connect.
    #[default]
    Peripheral,
    /// Connect to other nodes and BLE radios.
    Central,
    /// Both.
    Both,
}

/// `ble` driver configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BleConfig {
    /// Roles.
    #[serde(default)]
    pub role: Role,
    /// Advertised local name.
    #[serde(default)]
    pub local_name: Option<String>,
    /// Also advertise on LE Coded PHY (long range) where the adapter supports it
    /// (Linux only; macOS has no Coded PHY). Default true.
    #[serde(default = "yes")]
    pub coded: bool,
    /// Adapter to use, such as `hci1` (Linux). Default `hci0`.
    #[serde(default)]
    pub adapter: Option<String>,
}

fn yes() -> bool {
    true
}

/// What the platform adapter offers.
#[derive(Debug, Clone, Serialize)]
pub struct AdapterInfo {
    /// Backend that would drive it.
    pub backend: &'static str,
    /// Backend implemented in this build.
    pub implemented: bool,
}

/// Adapter information for this platform.
#[must_use]
pub fn adapter_info() -> AdapterInfo {
    let backend = if cfg!(target_os = "macos") {
        "CoreBluetooth"
    } else if cfg!(target_os = "linux") {
        "BlueZ"
    } else if cfg!(windows) {
        "WinRT Bluetooth LE"
    } else {
        "none"
    };
    AdapterInfo {
        backend,
        implemented: cfg!(any(target_os = "macos", target_os = "linux")),
    }
}

/// Capabilities of a phone link over BLE.
#[must_use]
pub fn phone_link_caps(mtu: usize) -> LinkCapabilities {
    LinkCapabilities {
        interface: InterfaceKind::Ble,
        carrier: CarrierClass::Proximity,
        direction: Direction::FullDuplex,
        tuning: Tuning::Fixed,
        frequencies: Vec::new(),
        mtu: mtu.min(MAX_FRAME),
        bitrate_bps: None,
        certification: Certification::Certified,
        station_id: false,
        attestation: Attestation::Reported,
        leaf: true,
        slots: 0,
        duty_cycle_permille: None,
        segments: Default::default(),
    }
}

/// Largest bundle on a leaf link: a frame less the `Deliver` header.
pub const MAX_BUNDLE: usize = MAX_FRAME - am_leaf::FRAME_OVERHEAD;

/// What the driver must do after a leaf event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeafAction {
    /// Notify one fragment to a central.
    Notify {
        /// Central.
        central: String,
        /// Fragment.
        fragment: Vec<u8>,
    },
    /// The leaf finished its hello: bring its link up.
    Up {
        /// Central.
        central: String,
    },
    /// Take the leaf's link down.
    Down {
        /// Central.
        central: String,
    },
    /// A bundle from the leaf for the mesh.
    Frame {
        /// Central.
        central: String,
        /// Bundle.
        bundle: Vec<u8>,
    },
}

struct Leaf {
    session: am_leaf::NodeSession,
    frag: Fragmenter,
    reasm: Reassembler,
    att_mtu: usize,
    /// Bundles for the leaf before it has sent `Fetch`.
    pending: std::collections::VecDeque<Vec<u8>>,
    up: bool,
}

/// Bundles queued for a leaf that has not fetched yet; older ones are dropped first.
const PENDING: usize = 64;

/// Every connected leaf, as a sans-IO state machine over the GATT backend's events.
/// Platform backends feed it; tests drive it directly.
pub struct LeafLinks {
    me: am_leaf::Hello,
    leaves: std::collections::HashMap<String, Leaf>,
}

impl std::fmt::Debug for LeafLinks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeafLinks")
            .field("leaves", &self.leaves.len())
            .finish_non_exhaustive()
    }
}

fn notify_msg(central: &str, leaf: &mut Leaf, m: &am_leaf::Message, out: &mut Vec<LeafAction>) {
    let bytes = m.encode();
    if bytes.len() > MAX_FRAME {
        return;
    }
    for fragment in leaf.frag.split(&bytes, leaf.att_mtu) {
        out.push(LeafAction::Notify {
            central: central.to_string(),
            fragment,
        });
    }
}

impl LeafLinks {
    /// Leaf links for a node with this id, on this PHY.
    #[must_use]
    pub fn new(node_id: [u8; 16], phy: am_leaf::Phy) -> Self {
        Self {
            me: am_leaf::Hello {
                version: am_leaf::VERSION,
                flags: am_leaf::msg::FLAG_NODE,
                #[allow(clippy::cast_possible_truncation)]
                max_frame: MAX_FRAME as u16,
                phy,
                id: node_id.to_vec(),
            },
            leaves: std::collections::HashMap::new(),
        }
    }

    /// Whether this node is in emergency mode, for leaves that connect from now on: they
    /// label their messages by it.
    pub fn set_emergency(&mut self, on: bool) {
        if on {
            self.me.flags |= am_leaf::msg::FLAG_EMERGENCY;
        } else {
            self.me.flags &= !am_leaf::msg::FLAG_EMERGENCY;
        }
    }

    /// A central subscribed to TX: greet it. `max_update` is its ATT MTU minus 3.
    pub fn subscribed(&mut self, central: &str, max_update: usize) -> Vec<LeafAction> {
        let mut out = self.unsubscribed(central);
        let (session, hello) = am_leaf::NodeSession::new(self.me.clone());
        let mut leaf = Leaf {
            session,
            frag: Fragmenter::default(),
            reasm: Reassembler::default(),
            att_mtu: max_update.max(20) + 3,
            pending: std::collections::VecDeque::new(),
            up: false,
        };
        notify_msg(central, &mut leaf, &hello, &mut out);
        self.leaves.insert(central.to_string(), leaf);
        out
    }

    /// A central went away.
    pub fn unsubscribed(&mut self, central: &str) -> Vec<LeafAction> {
        match self.leaves.remove(central) {
            Some(l) if l.up => vec![LeafAction::Down {
                central: central.to_string(),
            }],
            _ => Vec::new(),
        }
    }

    /// The adapter reset or stopped: every leaf is gone.
    pub fn reset(&mut self) -> Vec<LeafAction> {
        let all: Vec<String> = self.leaves.keys().cloned().collect();
        all.iter().flat_map(|c| self.unsubscribed(c)).collect()
    }

    /// A central wrote a fragment.
    pub fn write(&mut self, central: &str, fragment: &[u8]) -> Vec<LeafAction> {
        let mut out = Vec::new();
        let Some(leaf) = self.leaves.get_mut(central) else {
            return out;
        };
        let Some(frame) = leaf.reasm.push(fragment) else {
            return out;
        };
        let events = match am_leaf::Message::decode(&frame) {
            Ok(m) => leaf.session.on_message(m),
            // From a later version: nothing we can do with it, and no reason to hang up.
            Err(am_leaf::DecodeError::UnknownType(_)) => Vec::new(),
            Err(_) => leaf.session.bye(am_leaf::Bye::Protocol),
        };
        let mut closed = false;
        for e in events {
            match e {
                am_leaf::Event::Send(m) => notify_msg(central, leaf, &m, &mut out),
                am_leaf::Event::Ready(_) => {
                    leaf.up = true;
                    out.push(LeafAction::Up {
                        central: central.to_string(),
                    });
                }
                am_leaf::Event::Submitted { seq, bundle } => {
                    out.push(LeafAction::Frame {
                        central: central.to_string(),
                        bundle,
                    });
                    // Received, not yet in custody: custody is the router's decision.
                    let m = leaf.session.accept(seq, false, Vec::new());
                    notify_msg(central, leaf, &m, &mut out);
                }
                am_leaf::Event::Wants { .. } => {
                    while let Some(b) = leaf.pending.pop_front() {
                        if let Some(m) = leaf.session.deliver(b) {
                            notify_msg(central, leaf, &m, &mut out);
                        }
                    }
                }
                am_leaf::Event::Acked(_) => {}
                am_leaf::Event::Closed(_) => closed = true,
            }
        }
        if closed {
            out.extend(self.unsubscribed(central));
        }
        out
    }

    /// A bundle from the mesh for a leaf.
    pub fn outbound(&mut self, central: &str, bundle: Vec<u8>) -> Vec<LeafAction> {
        let mut out = Vec::new();
        let Some(leaf) = self.leaves.get_mut(central) else {
            return out;
        };
        if bundle.len() > leaf.session.max_bundle() {
            return out;
        }
        if leaf.session.is_fetching() {
            if let Some(m) = leaf.session.deliver(bundle) {
                notify_msg(central, leaf, &m, &mut out);
            }
        } else {
            if leaf.pending.len() >= PENDING {
                leaf.pending.pop_front();
            }
            leaf.pending.push_back(bundle);
        }
        out
    }
}

/// The `ble` driver. Each connected leaf becomes one link with [`phone_link_caps`].
#[derive(Debug)]
pub struct BleDriver {
    cfg: BleConfig,
}

impl BleDriver {
    /// Build from config.
    ///
    /// # Errors
    /// Bad configuration.
    pub fn from_config(t: &toml::Table) -> Result<Box<dyn Driver>, HostError> {
        Ok(Box::new(Self {
            cfg: parse_config(t)?,
        }))
    }
}

impl Driver for BleDriver {
    fn start(self: Box<Self>, ctx: DriverContext) -> Result<(), HostError> {
        if self.cfg.role != Role::Peripheral || !adapter_info().implemented {
            let info = adapter_info();
            return Err(HostError::Unsupported(format!(
                "BLE {:?} role via {} is not implemented yet",
                self.cfg.role, info.backend
            )));
        }
        let local_name =
            self.cfg.local_name.clone().unwrap_or_else(|| {
                format!("AegisMANET {}", &am_host::util::hex(&ctx.node_id)[..6])
            });
        let info_value = serde_json::json!({
            "version": am_leaf::VERSION,
            "node": am_host::util::hex(&ctx.node_id),
            "max_frame": MAX_FRAME,
            "phy": if self.cfg.coded && cfg!(target_os = "linux") { vec!["1M", "Coded"] } else { vec!["1M"] },
        })
        .to_string()
        .into_bytes();
        let pcfg = am_ble::PeripheralConfig {
            service: SERVICE_UUID.into(),
            rx: RX_CHAR_UUID.into(),
            tx: TX_CHAR_UUID.into(),
            info: INFO_CHAR_UUID.into(),
            info_value,
            local_name: local_name.clone(),
            coded: self.cfg.coded,
            adapter: self.cfg.adapter.clone(),
        };
        let (etx, erx) = tokio::sync::mpsc::unbounded_channel();
        let per = peripheral(pcfg, etx, &ctx.state_dir).map_err(HostError::Unsupported)?;
        tokio::spawn(run_peripheral(per, erx, ctx, local_name));
        Ok(())
    }
}

/// The GATT peripheral: in this process, or, for the installed node on macOS, in the
/// helper that runs in the session of whoever is logged in.
fn peripheral(
    cfg: am_ble::PeripheralConfig,
    events: tokio::sync::mpsc::UnboundedSender<am_ble::BleEvent>,
    state_dir: &std::path::Path,
) -> Result<Box<dyn am_ble::Gatt>, String> {
    #[cfg(target_os = "macos")]
    if state_dir == am_host::config::service_state_dir() {
        return am_ble::remote::Remote::start(cfg, events, &helper_socket())
            .map(|r| Box::new(r) as Box<dyn am_ble::Gatt>);
    }
    let _ = state_dir;
    am_ble::Peripheral::start(cfg, events).map(|p| Box::new(p) as Box<dyn am_ble::Gatt>)
}

/// Where the installed node on macOS waits for the Bluetooth helper: beside its state
/// folder, which other users cannot enter.
#[cfg(target_os = "macos")]
#[must_use]
pub fn helper_socket() -> std::path::PathBuf {
    am_host::config::service_state_dir()
        .with_file_name("run")
        .join("bluetooth.sock")
}

/// The Bluetooth helper (`am-node bluetooth-helper`). Never returns.
#[cfg(target_os = "macos")]
pub async fn run_helper() {
    am_ble::remote::help(&helper_socket(), am_ble::Peripheral::start).await;
}

#[cfg(target_os = "macos")]
const NO_PERMISSION: &str = "no Bluetooth permission: allow AegisMANET (am-node, or the terminal running it) in System Settings, Privacy & Security, Bluetooth";
#[cfg(not(target_os = "macos"))]
const NO_PERMISSION: &str = "BlueZ refused access: add the user running am-node to the bluetooth group, or allow it in the D-Bus policy";
#[cfg(target_os = "macos")]
const NO_PERIPHERAL: &str = "this Mac's Bluetooth cannot act as a peripheral";
#[cfg(not(target_os = "macos"))]
const NO_PERIPHERAL: &str =
    "BlueZ or the adapter is missing, or has no GATT server or LE advertising";

async fn run_peripheral(
    per: Box<dyn am_ble::Gatt>,
    mut events: tokio::sync::mpsc::UnboundedReceiver<am_ble::BleEvent>,
    ctx: DriverContext,
    local_name: String,
) {
    use am_ble::{AdapterState, BleEvent};
    use am_host::driver::DriverState;

    let mut leaves = LeafLinks::new(ctx.node_id, am_leaf::Phy::Le1M);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<(String, Vec<u8>)>(256);
    let mut links: std::collections::HashMap<String, am_host::driver::LinkId> =
        std::collections::HashMap::new();
    ctx.sink
        .status(DriverState::Starting, "waiting for Bluetooth")
        .await;
    loop {
        let actions = tokio::select! {
            () = ctx.cancel.cancelled() => break,
            Some((central, bundle)) = out_rx.recv() => leaves.outbound(&central, bundle),
            ev = events.recv() => match ev {
                None => break,
                Some(BleEvent::State(s)) => {
                    let (state, detail) = match s {
                        AdapterState::PoweredOn => (DriverState::Starting, "starting to advertise".to_string()),
                        AdapterState::PoweredOff => (DriverState::Starting, "Bluetooth is off".to_string()),
                        AdapterState::Unauthorized => (DriverState::Failed, NO_PERMISSION.to_string()),
                        AdapterState::Unsupported => (DriverState::Unsupported, NO_PERIPHERAL.to_string()),
                        AdapterState::NoSession => (DriverState::Starting, "waiting for someone to log in to this Mac: macOS allows Bluetooth only then".to_string()),
                        AdapterState::Resetting | AdapterState::Unknown => (DriverState::Starting, "waiting for Bluetooth".to_string()),
                    };
                    ctx.sink.status(state, detail).await;
                    leaves.reset()
                }
                Some(BleEvent::Advertising(Ok(a))) => {
                    let phy = if a.coded {
                        "LE 1M and LE Coded"
                    } else if cfg!(target_os = "macos") {
                        "LE 1M (macOS has no Coded PHY)"
                    } else {
                        "LE 1M (no Coded PHY on this adapter, or turned off)"
                    };
                    ctx.sink.status(DriverState::Running, format!("advertising as '{local_name}' on {phy}")).await;
                    Vec::new()
                }
                Some(BleEvent::Advertising(Err(e))) => {
                    ctx.sink.status(DriverState::Failed, e).await;
                    Vec::new()
                }
                Some(BleEvent::Subscribed { central, max_update }) => {
                    leaves.set_emergency(ctx.operator.borrow().emergency);
                    leaves.subscribed(&central, max_update)
                }
                Some(BleEvent::Unsubscribed { central }) => leaves.unsubscribed(&central),
                Some(BleEvent::Write { central, data }) => leaves.write(&central, &data),
            },
        };
        for a in actions {
            match a {
                LeafAction::Notify { central, fragment } => per.notify(&central, fragment),
                LeafAction::Up { central } => {
                    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
                    let fwd = out_tx.clone();
                    let c = central.clone();
                    tokio::spawn(async move {
                        while let Some(f) = rx.recv().await {
                            if fwd.send((c.clone(), f)).await.is_err() {
                                break;
                            }
                        }
                    });
                    let id = ctx.sink.up(&central, phone_link_caps(MAX_BUNDLE), tx).await;
                    links.insert(central, id);
                }
                LeafAction::Down { central } => {
                    if let Some(id) = links.remove(&central) {
                        ctx.sink.down_because(&id, "the phone disconnected").await;
                    }
                }
                LeafAction::Frame { central, bundle } => {
                    if let Some(id) = links.get(&central) {
                        ctx.sink.frame(id, bundle).await;
                    }
                }
            }
        }
    }
    for id in links.values() {
        ctx.sink.down(id).await;
    }
    // Stop advertising before `ctx` goes and the driver counts as finished.
    drop(per);
}

pub use am_leaf::{Fragmenter, Reassembler};

#[cfg(test)]
mod tests {
    use super::*;
    use am_leaf::{Hello, Message, Phy};

    /// A fake leaf: fragments its messages at a 23-byte ATT MTU and reassembles the
    /// node's notifications.
    struct FakeLeaf {
        frag: Fragmenter,
        reasm: Reassembler,
    }

    impl FakeLeaf {
        fn new() -> Self {
            Self {
                frag: Fragmenter::default(),
                reasm: Reassembler::default(),
            }
        }
        fn send(&mut self, links: &mut LeafLinks, m: &Message) -> Vec<LeafAction> {
            let frags = self.frag.split(&m.encode(), 23);
            frags.iter().flat_map(|f| links.write("phone", f)).collect()
        }
        /// Messages in the notifications, and the other actions.
        fn hear(&mut self, actions: Vec<LeafAction>) -> (Vec<Message>, Vec<LeafAction>) {
            let mut msgs = Vec::new();
            let mut rest = Vec::new();
            for a in actions {
                match a {
                    LeafAction::Notify { central, fragment } => {
                        assert_eq!(central, "phone");
                        assert!(fragment.len() <= 20, "fits the ATT MTU");
                        if let Some(f) = self.reasm.push(&fragment) {
                            msgs.push(Message::decode(&f).unwrap());
                        }
                    }
                    other => rest.push(other),
                }
            }
            (msgs, rest)
        }
    }

    fn leaf_hello() -> Message {
        Message::Hello(Hello {
            version: 1,
            flags: 0,
            max_frame: 4096,
            phy: Phy::Le1M,
            id: vec![7; 16],
        })
    }

    #[test]
    fn leaf_hands_off_and_fetches_over_fragments() {
        let mut links = LeafLinks::new([1; 16], Phy::Le1M);
        let mut phone = FakeLeaf::new();
        let (msgs, rest) = phone.hear(links.subscribed("phone", 20));
        assert!(matches!(&msgs[..], [Message::Hello(h)] if h.id == vec![1; 16]));
        assert!(rest.is_empty(), "no link before the leaf's hello");

        let a = phone.send(&mut links, &leaf_hello());
        let (msgs, rest) = phone.hear(a);
        assert!(msgs.is_empty());
        assert_eq!(
            rest,
            vec![LeafAction::Up {
                central: "phone".into()
            }]
        );

        // A bundle for the leaf before it fetches waits.
        assert!(links.outbound("phone", b"early news".to_vec()).is_empty());

        let bundle = vec![0x5a; 100];
        let a = phone.send(
            &mut links,
            &Message::Submit {
                seq: 3,
                bundle: bundle.clone(),
            },
        );
        let (msgs, rest) = phone.hear(a);
        assert_eq!(
            rest,
            vec![LeafAction::Frame {
                central: "phone".into(),
                bundle
            }]
        );
        assert_eq!(
            msgs,
            vec![Message::Accepted {
                seq: 3,
                custody: false,
                bundle_id: Vec::new()
            }]
        );

        let a = phone.send(
            &mut links,
            &Message::Fetch {
                cursor: 0,
                endpoints: vec!["me".into()],
            },
        );
        let (msgs, _) = phone.hear(a);
        assert_eq!(
            msgs,
            vec![Message::Deliver {
                cursor: 1,
                bundle: b"early news".to_vec()
            }]
        );
        let (msgs, _) = phone.hear(links.outbound("phone", b"later".to_vec()));
        assert_eq!(
            msgs,
            vec![Message::Deliver {
                cursor: 2,
                bundle: b"later".to_vec()
            }]
        );

        assert_eq!(
            links.unsubscribed("phone"),
            vec![LeafAction::Down {
                central: "phone".into()
            }]
        );
    }

    #[test]
    fn garbage_closes_the_leaf() {
        let mut links = LeafLinks::new([1; 16], Phy::Le1M);
        let mut phone = FakeLeaf::new();
        phone.hear(links.subscribed("phone", 20));
        phone.send(&mut links, &leaf_hello());
        let a = links.write("phone", &[0xc0, 0x99]);
        let (msgs, rest) = phone.hear(a);
        assert_eq!(msgs, vec![Message::Bye(am_leaf::Bye::Protocol)]);
        assert_eq!(
            rest,
            vec![LeafAction::Down {
                central: "phone".into()
            }]
        );
        assert!(
            links.write("phone", &[0xc0, 0x07]).is_empty(),
            "leaf is gone"
        );
    }
}
