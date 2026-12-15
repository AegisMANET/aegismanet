//! Advertise the leaf service and echo every write back as a notification.
//!
//! A hardware check for the peripheral backends: run it, then connect with a BLE
//! scanner app (nRF Connect, LightBlue), subscribe to TX and write to RX.
//!
//! ```text
//! cargo run -p am-ble --example advertise
//! ```

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let cfg = am_ble::PeripheralConfig {
        service: "da3f255c-5621-474c-a0c1-ca0a6b9f7b5f".into(),
        rx: "da3f255d-5621-474c-a0c1-ca0a6b9f7b5f".into(),
        tx: "da3f255e-5621-474c-a0c1-ca0a6b9f7b5f".into(),
        info: "da3f255f-5621-474c-a0c1-ca0a6b9f7b5f".into(),
        info_value: b"{\"example\":true}".to_vec(),
        local_name: "AegisMANET test".into(),
        coded: true,
        adapter: std::env::args().nth(1),
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let per = am_ble::Peripheral::start(cfg, tx).expect("start");
    while let Some(ev) = rx.recv().await {
        println!("{ev:?}");
        if let am_ble::BleEvent::Write { central, data } = ev {
            per.notify(&central, data);
        }
    }
}
