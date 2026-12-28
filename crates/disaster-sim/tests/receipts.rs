//! Delivery receipts: copies of a message that arrived stop being carried.

use disaster_sim::{Scenario, Summary};

/// Engines are large; run on a thread with room for them, as the binary does.
fn run(receipts: bool) -> Summary {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../am-scenarios/scenarios/smoke-200.toml"
    );
    let text = std::fs::read_to_string(path).expect("scenario");
    let mut sc: Scenario = toml::from_str(&text).expect("parse");
    sc.duration_s = 7200;
    sc.traffic.end_s = 5400;
    sc.receipts = receipts;
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || disaster_sim::run(&sc, 1))
        .expect("thread")
        .join()
        .expect("run")
}

#[test]
fn receipts_clear_copies_and_cost_no_delivery() {
    let without = run(false);
    let with = run(true);
    assert_eq!(without.counters.receipt_bytes, 0);
    assert!(with.counters.receipt_bytes > 0);
    let (a, b) = (
        without.counters.final_store_occupancy,
        with.counters.final_store_occupancy,
    );
    assert!(b < a / 2, "copies left: {a} without, {b} with");
    let (a, b) = (without.all.delivery_ratio, with.all.delivery_ratio);
    assert!(b >= a, "delivery: {a} without, {b} with");
}
