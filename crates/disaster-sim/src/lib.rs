//! # disaster-sim
//!
//! Deterministic discrete-event simulator for the AegisMANET mesh. Every node runs the
//! real `dtn-core` engine; the simulator supplies mobility, contacts, links, duty-cycle
//! budgets and traffic, and records what happened.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use am_platform as _;

pub mod backbone;
pub mod channel;
pub mod config;
pub mod discovery;
pub mod metrics;
pub mod rng;
pub mod split;
pub mod world;

use std::time::Instant;

use am_types::NodeId;
use dtn_core::policy::{
    Backbone, BackboneParams, EncounterParams, EncounterWeighted, Epidemic, LawAwareProphet,
    Prophet, ProphetParams, SprayAndFocus, SprayAndWait,
};
use dtn_core::ForwardingPolicy;

pub use config::Scenario;
pub use metrics::Summary;
pub use world::World;

/// PRoPHET table size used in simulation.
pub const PROPHET_TABLE: usize = 128;

type RunOutput = (
    &'static str,
    (
        Scenario,
        Vec<metrics::Msg>,
        Vec<metrics::FanMsg>,
        metrics::Counters,
    ),
);

/// Exit routes a gateway's router keeps (one per region in the scenario).
pub const EXIT_ROUTES: usize = 32;

/// Hand-offs to exits a gateway remembers, so it does not offer a bundle again to an
/// exit that already got it (a host-class gateway can afford a day's worth).
pub const SENT_MEMORY: usize = 4096;

/// Build and run a world, wrapping each node's router in backbone routing when the
/// scenario has `backbone`.
fn go<P: ForwardingPolicy>(
    sc: Scenario,
    seed: u64,
    mut make: impl FnMut(NodeId) -> P,
) -> (
    Scenario,
    Vec<metrics::Msg>,
    Vec<metrics::FanMsg>,
    metrics::Counters,
) {
    if let Some(b) = &sc.backbone {
        let params = BackboneParams {
            direct_only: b.direct_only,
            exclusive: b.exclusive,
            open_min_rings: b.open_min_rings,
            sealed_min_rings: b.sealed_min_rings,
            patience_ms: b.patience_s * 1000,
            ..BackboneParams::default()
        };
        World::new(sc, seed, |me| {
            Backbone::<P, { world::PEER_CAP }, EXIT_ROUTES, SENT_MEMORY>::new(make(me), params)
        })
        .run()
    } else {
        World::new(sc, seed, make).run()
    }
}

/// Run with policy `make(node, name)`, wrapped in encounter-weighted spraying when
/// `encounter`; `names` are the result labels without and with it.
fn maybe_ebr<P: ForwardingPolicy>(
    sc: Scenario,
    seed: u64,
    encounter: bool,
    names: [&'static str; 2],
    make: impl Fn(NodeId, &'static str) -> P,
) -> RunOutput {
    if encounter {
        (
            names[1],
            go(sc, seed, |me| {
                EncounterWeighted::<P, { world::PEER_CAP }>::new(
                    make(me, names[1]),
                    EncounterParams::default(),
                    names[1],
                )
            }),
        )
    } else {
        (names[0], go(sc, seed, |me| make(me, names[0])))
    }
}

/// Run one scenario with one seed.
#[must_use]
pub fn run(sc: &Scenario, seed: u64) -> Summary {
    let started = Instant::now();
    let sc = sc.clone();
    let (name, (sc, msgs, fan, counters)) = match sc.routing.clone() {
        config::Routing::Epidemic => ("epidemic", go(sc, seed, |_| Epidemic)),
        config::Routing::SprayAndWait { copies, encounter } => maybe_ebr(
            sc,
            seed,
            encounter,
            ["spray-and-wait", "ebr-spray-and-wait"],
            move |_, _| SprayAndWait { copies },
        ),
        config::Routing::SprayAndFocus {
            copies,
            law_aware: false,
            gated,
            encounter,
        } => maybe_ebr(
            sc,
            seed,
            encounter,
            if gated {
                ["spray-focus-gated", "ebr-spray-focus-gated"]
            } else {
                ["spray-focus", "ebr-spray-focus"]
            },
            move |me: NodeId, name| {
                SprayAndFocus::new(
                    copies,
                    Prophet::<PROPHET_TABLE, { world::PEER_CAP }>::new(
                        me,
                        ProphetParams::default(),
                    ),
                    name,
                )
                .gated(gated)
            },
        ),
        config::Routing::SprayAndFocus {
            copies,
            law_aware: true,
            gated,
            encounter,
        } => maybe_ebr(
            sc,
            seed,
            encounter,
            if gated {
                [
                    "law-aware-spray-focus-gated",
                    "ebr-law-aware-spray-focus-gated",
                ]
            } else {
                ["law-aware-spray-focus", "ebr-law-aware-spray-focus"]
            },
            move |me: NodeId, name| {
                SprayAndFocus::new(
                    copies,
                    LawAwareProphet::<PROPHET_TABLE, { world::PEER_CAP }>::new(
                        me,
                        ProphetParams::default(),
                    ),
                    name,
                )
                .gated(gated)
            },
        ),
        config::Routing::LawAwareProphet {
            p_init,
            beta,
            gamma,
            time_unit_s,
        } => {
            let params = ProphetParams {
                p_init,
                beta,
                gamma,
                time_unit_ms: time_unit_s * 1000,
            };
            (
                "law-aware-prophet",
                go(sc, seed, |me: NodeId| {
                    LawAwareProphet::<PROPHET_TABLE, { world::PEER_CAP }>::new(me, params)
                }),
            )
        }
        config::Routing::Prophet {
            p_init,
            beta,
            gamma,
            time_unit_s,
        } => {
            let params = ProphetParams {
                p_init,
                beta,
                gamma,
                time_unit_ms: time_unit_s * 1000,
            };
            (
                "prophet",
                go(sc, seed, |me: NodeId| {
                    Prophet::<PROPHET_TABLE, { world::PEER_CAP }>::new(me, params)
                }),
            )
        }
    };
    let name = if sc.backbone.is_some() {
        format!("backbone-{name}")
    } else {
        name.to_owned()
    };
    metrics::summarise(
        sc,
        seed,
        &name,
        &msgs,
        &fan,
        counters,
        started.elapsed().as_secs_f64(),
    )
}
