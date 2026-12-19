//! Backbone splits: gateways that do not know each other, internet cuts, and how radio
//! beacons and the address book heal them (`[backbone.split]`).

use disaster_sim::split::SplitCfg;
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

/// Five towns joined by HF amateur links, two gateways each, small and short.
fn towns(split: SplitCfg) -> Scenario {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../am-scenarios/scenarios/five-towns-backbone.toml"
    );
    let text = std::fs::read_to_string(path).expect("scenario");
    let mut sc: Scenario = toml::from_str(&text).expect("parse");
    sc.nodes = 300;
    sc.duration_s = 3 * 3600;
    sc.traffic.end_s = 3600;
    sc.traffic.msgs_per_hour = 100.0;
    sc.backbone
        .get_or_insert_with(|| toml::from_str("").expect("defaults"))
        .split = Some(split);
    sc
}

fn disjoint(beacons: bool) -> SplitCfg {
    SplitCfg {
        groups: 5,
        cut_from_s: 0,
        cut_until_s: 0,
        book: true,
        beacons,
    }
}

#[test]
fn towns_that_never_met_join_only_through_radio_beacons() {
    let without = run(&towns(disjoint(false)), 1);
    assert_eq!(without.counters.backbone_heal_s, None);
    assert_eq!(without.counters.beacons_sent, 0);
    let with = run(&towns(disjoint(true)), 1);
    let healed = with.counters.backbone_heal_s.expect("healed");
    assert!(healed < 3600, "healed after {healed} s");
    assert!(with.counters.beacon_splits_seen > 0);
}

#[test]
fn after_a_long_cut_the_address_book_or_beacons_reconnect() {
    // Cut for two hours, four times the record lifetime: the far side's records lapse.
    let cut = |book, beacons| SplitCfg {
        groups: 2,
        cut_from_s: 1800,
        cut_until_s: 1800 + 7200,
        book,
        beacons,
    };
    let forgot = run(&towns(cut(false, false)), 1);
    assert_eq!(
        forgot.counters.backbone_heal_s, None,
        "nothing left to dial"
    );
    for (book, beacons) in [(true, false), (false, true)] {
        let s = run(&towns(cut(book, beacons)), 1);
        let healed = s.counters.backbone_heal_s.expect("healed");
        assert!(healed < 3600, "book {book}, beacons {beacons}: {healed} s");
    }
}
