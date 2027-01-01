//! What the backbone driver and the router share about this node's gateway role (see
//! `docs/design/backbone-super-nodes.md` and `backbone-transport.md` in aegis-docs).
//!
//! The router owns the node's routing facts (whether it is a
//! gateway, where it is, which radio egress it has) and the driver owns the backbone
//! (whether the uplink works and the record is published, the catalog, the exits it
//! chose per region). Each writes its part; the other reads it on its next tick.

use std::sync::{Arc, Mutex};

use serde::Serialize;

/// Exit gateways for one region, by node id (the first 16 bytes of the gateway key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ExitView {
    /// Region (H3 resolution-3 cell index).
    pub region: u64,
    /// Exits for end-to-end encrypted bundles (licence-free egress).
    pub sealed: [Option<[u8; 16]>; 2],
    /// Exits for every other bundle.
    pub open: [Option<[u8; 16]>; 2],
}

/// One gateway from the catalog, for display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GatewayView {
    /// Gateway key, hex.
    pub key: String,
    /// Home cell (resolution 5), hex.
    pub home: String,
    /// Regions served, hex.
    pub regions: Vec<String>,
    /// Reach byte.
    pub reach: u8,
    /// Radio egress (`am_catalog::Egress` bits: 1 licence-free, 2 amateur, 4 bridge).
    pub egress: u8,
    /// Organisation of its checked credential, hex, if any.
    pub org: Option<String>,
    /// Credentialed (`gateway.operate`).
    pub credentialed: bool,
    /// Connected over the backbone now.
    pub connected: bool,
    /// Minutes until the record expires.
    pub expires_in_min: i64,
}

/// One of this node's own backbone addresses, for the operator to give other gateways.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointView {
    /// Text form, as it goes in a peer's `endpoints` list.
    pub endpoint: String,
    /// The dial-back check: `Some(true)` another gateway reached it, `Some(false)` it
    /// did not, `None` not checked (no other gateway connected yet, or a relay).
    pub answered: Option<bool>,
}

/// One signed gateway record from the catalog, for the router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedRecord {
    /// `am_catalog::Record` wire form.
    pub bytes: Vec<u8>,
    /// Organisation of its checked credential chain (`None` if it has none or it did
    /// not verify).
    pub org: Option<[u8; 4]>,
}

/// A node that carried messages are addressed to and that is not in contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sought {
    /// Its node id (the first 16 bytes of its key).
    pub node: [u8; 16],
    /// Its key, if this node has it.
    pub key: Option<[u8; 32]>,
}

/// Regions nearest this node that the driver chooses exits for in advance, besides those
/// that messages wait for.
pub const NEAREST_REGIONS: usize = 64;

/// The shared state.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct GatewayState {
    /// Router: this node is a gateway, by the operator's choice or by itself.
    pub designated: bool,
    /// Router: the site's position (latitude, longitude), if configured.
    pub position: Option<[f64; 2]>,
    /// Router: radio egress (`am_catalog::Egress` bits: 1 licence-free, 2 amateur,
    /// 4 Mode 2 bridge).
    pub egress: u8,
    /// A position someone entered (`Some(None)`: taken away), for the router to take.
    #[serde(skip)]
    pub place: Option<Option<[f64; 2]>>,
    /// Router: regions that messages here are for, most urgent first, for the driver to
    /// choose exits for.
    #[serde(skip)]
    pub regions_sought: Vec<u64>,
    /// Driver: connected to another node or a relay over the internet.
    pub uplink: bool,
    /// Driver: a backbone driver is running.
    pub driver: bool,
    /// Driver: the uplink works and this node's record is published and current.
    pub serving: bool,
    /// Backbone driver: this node holds mail for others, so it keeps the list of people.
    pub lists_people: bool,
    /// Backbone driver: connected nodes that keep the list of people, by node id, best
    /// first: those that hold this node's mail, then others.
    #[serde(skip)]
    pub list_keepers: Vec<[u8; 16]>,
    /// Driver: why not serving, for the operator.
    pub detail: String,
    /// Driver: reach byte from the last check.
    pub reach: Option<u8>,
    /// Driver: the UDP port it listens on.
    pub port: u16,
    /// Driver: this node's own addresses, best first.
    pub endpoints: Vec<EndpointView>,
    /// Backbone driver: this gateway's ticket (`aegisgw1:...`), for other gateways to
    /// connect to it; empty until the driver has made one.
    pub ticket: String,
    /// Backbone driver: this gateway's signed backbone beacon (`am_catalog::beacon`),
    /// for the router to hand to radio neighbours; empty while not serving.
    #[serde(skip)]
    pub beacon: Vec<u8>,
    /// Router: beacons from other gateways heard on radio, for the driver to take.
    #[serde(skip)]
    pub beacons_in: Vec<Vec<u8>>,
    /// Router: nodes with messages waiting here, for the driver to connect to if they
    /// have internet too; most urgent first.
    #[serde(skip)]
    pub sought: Vec<Sought>,
    /// Router: nodes in contact on a link other than the internet, for the driver to
    /// collect mail for if they have no internet themselves.
    #[serde(skip)]
    pub near: Vec<[u8; 16]>,
    /// Backbone driver: connected nodes that hold mail for others or are near them, by
    /// node id, each with the nodes sought that it does so for. The router leaves copies
    /// there.
    #[serde(skip)]
    pub keeps: Vec<([u8; 16], Vec<[u8; 16]>)>,
    /// Backbone driver: tickets of nodes on the internet, best first, for neighbours that
    /// ask for a way in.
    #[serde(skip)]
    pub ways: Vec<Vec<u8>>,
    /// Backbone driver: it is on but connected to nobody, so the router should ask the
    /// neighbours for ways in.
    #[serde(skip)]
    pub ways_wanted: bool,
    /// Router: tickets from neighbours, for the driver to take.
    #[serde(skip)]
    pub ways_in: Vec<Vec<u8>>,
    /// Backbone driver: an invitation to give to others (`aegisjoin1:...`); empty until
    /// there is a node to name in it.
    pub invitation: String,
    /// An invitation someone entered, for the driver to take.
    #[serde(skip)]
    pub join: Option<String>,
    /// Driver: gateways in the catalog.
    pub catalog: Vec<GatewayView>,
    /// Driver: the catalog's signed records (`am_catalog::Record` wire form), each with
    /// the organisation of its checked `gateway.operate` credential, if any. The router
    /// draws the gateway map from them and hands them to neighbours on local links.
    #[serde(skip)]
    pub records: Vec<SharedRecord>,
    /// Driver: exits per region, from the catalog.
    pub exits: Vec<ExitView>,
}

/// The handle both sides hold.
pub type GatewayDirectory = Arc<Mutex<GatewayState>>;
