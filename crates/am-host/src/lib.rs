//! # am-host
//!
//! Runtime for the AegisMANET host daemon (`am-node`) on macOS, Linux and Windows.
//!
//! The runtime holds no routing and no law. It wires together components chosen at run
//! time from a [`Registry`]:
//!
//! - **Drivers** ([`driver`]) bring up links (Ethernet, Wi-Fi, BLE, attached radios,
//!   simulated media) and report each link's [`LinkCapabilities`]. Drivers never decide
//!   legality.
//! - **A policy provider** ([`policy`]) turns the active [`ModeProfile`] and a link's
//!   capabilities into a legal [`Envelope`]. Every transmission is checked against it
//!   before it reaches a driver.
//! - **A forwarder** ([`forwarder`]) is the routing seam. It is sans-IO, like `dtn-core`:
//!   it receives inputs and returns actions. The builtins are placeholders for tests.
//! - **Sound inputs** ([`audio`]) measure how loud an attached radio is received.
//! - **A message store** ([`store`]) and **an authenticator** ([`auth`]).
//!
//! Any of these can be replaced while the node runs, through [`Node`]'s methods (and so
//! through the management API), for testing or to follow a change in law, policy or
//! algorithm. Mode profiles are TOML files, so a region or deployment is new data, not
//! new code.

#![forbid(unsafe_code)]

pub mod admins;
pub mod alerts;
pub mod audio;
pub mod auth;
pub mod callsigns;
pub mod caps;
pub mod config;
pub mod directory;
pub mod dirmsg;
pub mod driver;
pub mod error;
pub mod forwarder;
pub mod frequencies;
pub mod gateway;
pub mod identity;
pub mod listing;
pub mod message;
pub mod node;
pub mod persons;
pub mod policy;
pub mod profile;
pub mod proposal;
pub mod qr;
pub mod radio_controls;
pub mod registry;
pub mod setup;
pub mod sim;
pub mod station_id;
pub mod store;
pub mod txq;
pub mod util;
pub mod vault;
pub mod wire;

pub use am_identity;
pub use auth::{Authenticator, Principal};
pub use caps::{CarrierClass, Direction, InterfaceKind, LinkCapabilities};
pub use config::NodeConfig;
pub use directory::{DirectoryEntry, PersonDirectory};
pub use driver::{Driver, LinkEvent, LinkId, LinkSink};
pub use error::{HostError, CARD_REQUIRED};
pub use forwarder::{Action, Forwarder, ForwarderInput};
pub use message::{Destination, Lifecycle, MessageClass, MessageId, MessageRecord, Submission};
pub use node::{
    CreatedPerson, FirstPerson, NewPerson, Node, NodeEvent, Recovered, Recovery, ReloadReport,
};
pub use persons::{PersonRef, PersonSessions, SignIn, SignedIn};
pub use policy::{Envelope, PolicyProvider};
pub use profile::{ModeProfile, ProfileSet};
pub use registry::Registry;
pub use store::MessageStore;
