//! `sim`: an in-process shared medium. Every `sim` driver instance on the same `medium`
//! name, in any node in the same process, hears every other one. Used by tests and to
//! try forwarders and policies without hardware. Capabilities are configurable, so a
//! test can pretend to be an amateur handheld, a receive-only SDR or a BLE link.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use serde::Deserialize;
use tokio::sync::{broadcast, mpsc};

use crate::caps::{
    Attestation, CarrierClass, Certification, Direction, InterfaceKind, LinkCapabilities, Tuning,
};
use crate::driver::{parse_config, Driver, DriverContext, DriverState, FrameMeta};
use crate::error::HostError;
use crate::util;

/// A simulated medium: (sender id, frame) to every listener.
pub type Medium = broadcast::Sender<(u64, Vec<u8>)>;

fn medium(name: &str) -> Medium {
    static MEDIA: OnceLock<Mutex<HashMap<String, Medium>>> = OnceLock::new();
    let mut m = MEDIA.get_or_init(Default::default).lock().expect("lock");
    m.entry(name.to_string())
        .or_insert_with(|| broadcast::channel(1024).0)
        .clone()
}

/// Listen to everything sent on the medium `name`, and send on it as a station that
/// is no node: for tests that eavesdrop, replay or forge frames. Frames sent with the
/// sender id 0 reach every driver on the medium.
#[must_use]
pub fn tap(name: &str) -> (Medium, broadcast::Receiver<(u64, Vec<u8>)>) {
    let m = medium(name);
    let rx = m.subscribe();
    (m, rx)
}

/// Configuration for a `sim` driver.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimConfig {
    /// Shared medium name.
    #[serde(default = "default_medium")]
    pub medium: String,
    /// Carrier class to report.
    #[serde(default = "default_carrier")]
    pub carrier: CarrierClass,
    /// Direction to report (and enforce: an rx-only sim never sends).
    #[serde(default = "default_direction")]
    pub direction: Direction,
    /// Interface family to report.
    #[serde(default = "default_interface")]
    pub interface: InterfaceKind,
    /// Certification to report.
    #[serde(default = "default_cert")]
    pub certification: Certification,
    /// Station identification support to report.
    #[serde(default)]
    pub station_id: bool,
    /// MTU.
    #[serde(default = "default_mtu")]
    pub mtu: usize,
    /// Net bit rate to report, bit/s (unknown if absent).
    #[serde(default)]
    pub bitrate_bps: Option<u64>,
    /// SNR to report with every frame received, dB, as a modem would.
    #[serde(default)]
    pub snr_db: Option<f32>,
    /// RSSI to report with every frame received, dBm.
    #[serde(default)]
    pub rssi_dbm: Option<i16>,
}

fn default_medium() -> String {
    "default".into()
}
const fn default_carrier() -> CarrierClass {
    CarrierClass::Wired
}
const fn default_direction() -> Direction {
    Direction::FullDuplex
}
const fn default_interface() -> InterfaceKind {
    InterfaceKind::Simulated
}
const fn default_cert() -> Certification {
    Certification::NotApplicable
}
const fn default_mtu() -> usize {
    1200
}

/// The `sim` driver.
#[derive(Debug)]
pub struct SimDriver {
    cfg: SimConfig,
}

impl SimDriver {
    /// Build from a config table.
    ///
    /// # Errors
    /// Bad configuration.
    pub fn from_config(t: &toml::Table) -> Result<Box<dyn Driver>, HostError> {
        Ok(Box::new(Self {
            cfg: parse_config(t)?,
        }))
    }
}

impl Driver for SimDriver {
    fn start(self: Box<Self>, ctx: DriverContext) -> Result<(), HostError> {
        let cfg = self.cfg;
        let air = medium(&cfg.medium);
        let mut rx = air.subscribe();
        let me = u64::from_le_bytes(util::random_bytes());
        let caps = LinkCapabilities {
            interface: cfg.interface,
            carrier: cfg.carrier,
            direction: cfg.direction,
            tuning: Tuning::Fixed,
            frequencies: Vec::new(),
            mtu: cfg.mtu,
            bitrate_bps: cfg.bitrate_bps,
            certification: cfg.certification,
            station_id: cfg.station_id,
            attestation: Attestation::Declared,
            leaf: false,
            slots: 0,
            duty_cycle_permille: None,
            segments: Default::default(),
        };
        tokio::spawn(async move {
            let (tx, mut out) = mpsc::channel::<Vec<u8>>(256);
            let id = ctx.sink.up(&cfg.medium, caps, tx).await;
            ctx.sink
                .status(DriverState::Running, format!("on medium '{}'", cfg.medium))
                .await;
            loop {
                tokio::select! {
                    () = ctx.cancel.cancelled() => break,
                    Some(frame) = out.recv() => {
                        if cfg.direction.can_tx() {
                            let _ = air.send((me, frame));
                        }
                    }
                    got = rx.recv() => match got {
                        Ok((from, frame)) if from != me && cfg.direction.can_rx() => {
                            let meta = FrameMeta { snr_db: cfg.snr_db, rssi_dbm: cfg.rssi_dbm, callsign: None };
                            ctx.sink.frame_with(&id, frame, meta).await;
                        }
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => break,
                    },
                }
            }
            ctx.sink.down(&id).await;
        });
        Ok(())
    }
}
