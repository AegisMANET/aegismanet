//! Port classification for TNC auto-detection.

use am_host::registry::Confidence;
use am_transport_kiss::detect::{classify, tcp_listening, Attach, PortInfo};

fn usb(path: &str, vid: u16, pid: u16, product: Option<&str>) -> PortInfo {
    PortInfo {
        path: path.into(),
        attach: Attach::Usb {
            vid,
            pid,
            manufacturer: None,
            product: product.map(Into::into),
        },
    }
}

#[test]
fn known_radios_and_adapters() {
    let d = classify(&usb("/dev/ttyACM0", 0x2166, 0x9023, Some("TH-D75"))).unwrap();
    assert_eq!(d.label, "Kenwood TH-D75");
    assert_eq!(d.confidence, Confidence::Likely);
    assert_eq!(d.detail, "/dev/ttyACM0, USB 2166:9023");
    let drv = d.driver.unwrap();
    assert_eq!(drv.kind, "kiss");
    let link = drv.config["link"].as_table().unwrap();
    assert_eq!(link["type"].as_str(), Some("serial"));
    assert_eq!(link["path"].as_str(), Some("/dev/ttyACM0"));

    let ftdi = classify(&usb("/dev/cu.usbserial-A10K", 0x0403, 0x6001, None)).unwrap();
    assert_eq!(ftdi.confidence, Confidence::Possible);
    assert!(ftdi.label.contains("FTDI"));

    let tnc = classify(&usb("COM7", 0x0483, 0x5740, Some("Mobilinkd TNC4"))).unwrap();
    assert_eq!(tnc.confidence, Confidence::Likely);

    // A sound-card interface: recognised, but no KISS driver suggested.
    let aioc = classify(&usb(
        "/dev/ttyACM1",
        0x1209,
        0x7388,
        Some("All-In-One-Cable"),
    ))
    .unwrap();
    assert!(aioc.driver.is_none());
    assert!(aioc.note.unwrap().contains("Direwolf"));
}

#[test]
fn noise_is_skipped_or_ranked_low() {
    for p in [
        "/dev/tty.usbserial-A10K",
        "/dev/cu.Bluetooth-Incoming-Port",
        "/dev/cu.debug-console",
    ] {
        let port = PortInfo {
            path: p.into(),
            attach: Attach::Unknown,
        };
        assert!(classify(&port).is_none(), "{p}");
    }
    let uart = PortInfo {
        path: "/dev/ttyS0".into(),
        attach: Attach::Board,
    };
    assert_eq!(classify(&uart).unwrap().confidence, Confidence::Unlikely);
}

#[test]
fn tcp_probe() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    assert!(tcp_listening(&addr));
    drop(l);
    assert!(!tcp_listening(&addr));
    assert!(!tcp_listening("not an address"));
}
