//! Neighbour discovery by beacons (`[discovery]`): contacts come up only once a node
//! is heard, beacons cost airtime, and lazy exchanges on costly radios open on need.
//! Also shared channels (`[air]`): collisions, carrier sense and working slots.

use disaster_sim::discovery::DiscoveryCfg;
use disaster_sim::{Scenario, Summary};

fn run(sc: &Scenario, seed: u64) -> Summary {
    let sc = sc.clone();
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || disaster_sim::run(&sc, seed))
        .expect("thread")
        .join()
        .expect("run")
}

/// The 200-node smoke scenario, one hour.
fn smoke(discovery: Option<&str>) -> Scenario {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../am-scenarios/scenarios/smoke-200.toml"
    );
    let text = std::fs::read_to_string(path).expect("scenario");
    let mut sc: Scenario = toml::from_str(&text).expect("parse");
    sc.duration_s = 3600;
    sc.traffic.end_s = 2400;
    sc.discovery = discovery.map(|d| toml::from_str::<DiscoveryCfg>(d).expect("discovery"));
    sc
}

#[test]
fn oracle_runs_send_no_beacons() {
    let s = run(&smoke(None), 1);
    assert_eq!(s.counters.disc_beacons, 0);
    assert_eq!(s.counters.disc_found, 0);
    assert!(s.counters.disc_latency_s.is_none());
}

#[test]
fn contacts_wait_to_be_heard_and_beacons_cost_airtime() {
    let s = run(&smoke(Some("")), 1);
    let c = &s.counters;
    assert!(c.disc_beacons > 0 && c.disc_beacon_airtime_ms > 0);
    assert!(c.disc_found > 0);
    assert_eq!(c.contacts, c.disc_found, "every contact was heard first");
    let [mean, median, p90] = c.disc_latency_s.expect("latency");
    assert!(mean > 0.0 && median <= p90);
    // Slower beacons find neighbours later.
    let slow = run(&smoke(Some("interval_s = 600.0\noverhear = false")), 1);
    assert!(slow.counters.disc_latency_s.expect("latency")[0] > mean);
}

#[test]
fn suppression_skips_beacons_after_other_frames() {
    let s = run(&smoke(Some("suppress = true")), 1);
    assert!(s.counters.disc_suppressed > 0);
}

#[test]
fn lazy_exchanges_close_when_idle_and_reopen_on_need() {
    let s = run(
        &smoke(Some("hint = true\nlazy_bps = 1200\nlazy_refresh_s = 600.0")),
        1,
    );
    let c = &s.counters;
    assert!(
        c.disc_closes > 0,
        "idle exchanges on the 1200 bit/s radio close"
    );
    assert!(c.disc_declined + c.disc_hint_opens > 0);
}

#[test]
fn same_seed_same_result() {
    let a = run(
        &smoke(Some("hint = true\nlazy_bps = 1200\nsuppress = true")),
        3,
    );
    let b = run(
        &smoke(Some("hint = true\nlazy_bps = 1200\nsuppress = true")),
        3,
    );
    assert_eq!(a.counters.disc_beacons, b.counters.disc_beacons);
    assert_eq!(a.counters.disc_found, b.counters.disc_found);
    assert_eq!(a.all.delivered, b.all.delivered);
}

fn with_air(air: &str) -> Scenario {
    let mut sc = smoke(Some("budget = 0.05\nsuppress = true"));
    sc.air = Some(toml::from_str(air).expect("air"));
    sc
}

#[test]
fn shared_channel_loses_frames_to_collisions() {
    let ideal = run(&smoke(Some("budget = 0.05\nsuppress = true")), 1);
    assert_eq!(ideal.counters.ch_collisions, 0);
    let aloha = run(&with_air("carrier_sense = false"), 1);
    assert!(aloha.counters.ch_collisions > 0);
    let shared = run(&with_air(""), 1);
    assert!(shared.counters.ch_waits > 0, "carrier sense defers");
    assert!(
        shared.counters.ch_collisions < aloha.counters.ch_collisions,
        "carrier sense avoids some collisions"
    );
    assert_eq!(shared.counters.ch_slot_airtime_ms, 0);
}

#[test]
fn slots_move_data_off_the_calling_channel() {
    let s = run(&with_air("slots = 2"), 1);
    let c = &s.counters;
    assert!(c.ch_qsy > 0);
    assert!(c.ch_slot_airtime_ms > c.ch_calling_airtime_ms);
}

#[test]
fn sticky_pairs_move_their_hellos_to_the_slot() {
    let plain = run(&with_air("slots = 2"), 1);
    let sticky = run(
        &with_air("slots = 2\nsticky = true\nhello_on_slot = true"),
        1,
    );
    assert!(sticky.counters.ch_qsy > 0);
    assert!(
        sticky.counters.ch_calling_airtime_ms < plain.counters.ch_calling_airtime_ms,
        "hellos left the calling channel"
    );
}

#[test]
fn duty_cycled_radios_can_stay_on_the_calling_channel() {
    // The smoke scenario has a duty-cycled LoRa radio and a VHF amateur radio; with
    // the option off only the amateur radio moves to slots.
    let all = run(&with_air("slots = 2"), 1);
    let ham_only = run(&with_air("slots = 2\nslots_on_duty_cycled = false"), 1);
    assert!(ham_only.counters.ch_qsy > 0);
    assert!(ham_only.counters.ch_qsy < all.counters.ch_qsy);
}
