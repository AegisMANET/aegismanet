//! Membership churn: arrivals, departures and flat batteries.

use disaster_sim::config::{Churn, Relocate};
use disaster_sim::{Scenario, Summary};

/// Engines are large; run on a thread with room for them, as the binary does.
fn run(sc: &Scenario, seed: u64) -> Summary {
    let sc = sc.clone();
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || disaster_sim::run(&sc, seed))
        .expect("thread")
        .join()
        .expect("run")
}

fn smoke() -> Scenario {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../am-scenarios/scenarios/smoke-200.toml"
    );
    let text = std::fs::read_to_string(path).expect("scenario");
    let mut sc: Scenario = toml::from_str(&text).expect("parse");
    sc.duration_s = 7200;
    sc.traffic.end_s = 5400;
    sc
}

#[test]
fn zero_churn_changes_nothing() {
    let plain = run(&smoke(), 1);
    let mut sc = smoke();
    sc.churn = Some(Churn::default());
    let churned = run(&sc, 1);
    assert_eq!(plain.all.created, churned.all.created);
    assert_eq!(plain.all.delivered, churned.all.delivered);
    assert_eq!(plain.counters.transmissions, churned.counters.transmissions);
    assert_eq!(churned.counters.arrivals + churned.counters.departures, 0);
}

#[test]
fn churn_moves_people_in_and_out() {
    let mut sc = smoke();
    sc.churn = Some(Churn {
        transient_fraction: 0.3,
        arrive_s: [0.0, 3600.0],
        dwell_s: [600.0, 1800.0],
        arrive_at_edge: true,
        evacuate_fraction: 0.2,
        evacuate_s: [0.0, 3600.0],
        battery_s: Some([1800.0, 5400.0]),
        recharge_fraction: 0.5,
        recharge_s: [600.0, 1200.0],
        relocate: None,
    });
    let s = run(&sc, 1);
    let c = &s.counters;
    assert!(c.arrivals > 20, "arrivals {}", c.arrivals);
    assert!(c.departures > 40, "departures {}", c.departures);
    assert!(
        c.battery_flat > 20 && c.recharged > 5,
        "{} {}",
        c.battery_flat,
        c.recharged
    );
    // Fewer than all 200 nodes present on average.
    let mean = c.present_node_minutes as f64 / 120.0;
    assert!(mean < 180.0 && mean > 50.0, "mean present {mean}");
    // Some messages were addressed to people who then left.
    let left = s.by_presence.get("left").expect("left group");
    assert!(left.created > 0);
    assert!(left.delivery_ratio <= s.by_presence["stayed"].delivery_ratio);
}

fn towns() -> Scenario {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../am-scenarios/scenarios/five-towns-backbone.toml"
    );
    let text = std::fs::read_to_string(path).expect("scenario");
    let mut sc: Scenario = toml::from_str(&text).expect("parse");
    sc.nodes = 250;
    sc.duration_s = 4 * 3600;
    sc.traffic.end_s = 3 * 3600;
    sc.traffic.contacts = Some(4);
    sc
}

fn evacuate(relocate: Relocate) -> Churn {
    Churn {
        evacuate_fraction: 0.3,
        evacuate_s: [600.0, 3600.0],
        relocate: Some(relocate),
        ..Churn::default()
    }
}

#[test]
fn care_of_addresses_reach_relocated_people() {
    let none = Relocate {
        travel_s: [600.0, 1200.0],
        reply_via: false,
        notice: false,
        oracle: false,
        at_gateway: false,
        directory: false,
    };
    let mut sc = towns();
    sc.churn = Some(evacuate(none.clone()));
    let s = run(&sc, 1);
    let c = &s.counters;
    assert!(
        c.relocated > 20 && c.signed_in > 0,
        "{} {}",
        c.relocated,
        c.signed_in
    );
    assert_eq!(c.notices_sent, 0);
    // Without care-of addresses, mail to someone who moved goes to the node they left.
    let moved = &s.by_presence["moved"];
    assert!(moved.created > 0);
    assert_eq!(moved.delivered, 0);

    sc.churn = Some(evacuate(Relocate {
        reply_via: true,
        notice: true,
        ..none
    }));
    let s = run(&sc, 1);
    let c = &s.counters;
    assert!(c.notices_sent > 0 && c.notices_delivered > 0);
    assert!(s.by_presence["moved"].delivered > 0);

    // The gateways' directory: registrations reach it and gateways re-address mail.
    sc.churn = Some(evacuate(Relocate {
        directory: true,
        ..none
    }));
    let s = run(&sc, 1);
    let c = &s.counters;
    assert_eq!(c.notices_sent, 0);
    assert!(
        c.registered > 0 && c.redirected > 0,
        "{} {}",
        c.registered,
        c.redirected
    );
    assert!(s.by_presence["moved"].delivered > 0);
}
