extern crate std;

use super::*;
use alloc::vec;

// 2026-12-19 14:30 UTC
const T: u64 = 1_797_690_600;

fn general() -> Form {
    let mut f = Form::new(FormKind::GeneralMessage);
    f.text("incident", "Valley flood").unwrap();
    f.text("to", "Logistics, EOC").unwrap();
    f.text("from", "Shelter 3 manager").unwrap();
    f.text("subject", "Water").unwrap();
    f.set("time", Value::Time(T)).unwrap();
    f.text(
        "message",
        "Drinking water for 200 people runs out tomorrow noon.\nRoad from the north is open.",
    )
    .unwrap();
    f
}

fn welfare() -> Form {
    let mut f = Form::new(FormKind::Welfare);
    f.text("name", "Ana Garcia").unwrap();
    f.choose("status", "Safe").unwrap();
    f.set("time", Value::Time(T)).unwrap();
    f.text("location", "Sports hall shelter").unwrap();
    f.set("with", Value::Count(2)).unwrap();
    f
}

fn resource() -> Form {
    let mut f = Form::new(FormKind::ResourceRequest);
    f.text("requested_by", "Shelter 3 manager").unwrap();
    f.set("time", Value::Time(T)).unwrap();
    f.choose("urgency", "urgent").unwrap();
    f.text("items", "400 l drinking water\n50 blankets")
        .unwrap();
    f.text("deliver_to", "Sports hall, Calle Mayor 1").unwrap();
    f.set("needed_by", Value::Time(T + 18 * 3600)).unwrap();
    f
}

#[test]
fn round_trips() {
    for form in [general(), welfare(), resource()] {
        form.complete().unwrap();
        assert_eq!(Form::decode(&form.encode()).unwrap(), form);
        assert_eq!(
            Form::from_text(&form.to_text()).unwrap(),
            form,
            "{}",
            form.to_text()
        );
    }
}

#[test]
fn text_rendering() {
    assert_eq!(
        welfare().to_text(),
        "WELFARE REPORT\nName: Ana Garcia\nStatus: safe\nDate and time: 2026-12-19 14:30 UTC\n\
         Where (place, shelter): Sports hall shelter\nPeople with them: 2\n"
    );
    assert!(general().to_text().contains("Message: Drinking water for 200 people runs out tomorrow noon.\n  Road from the north is open.\n"));
}

/// Pins the encoding: a decoder written from the crate docs must read this.
#[test]
fn test_vector() {
    let mut f = Form::new(FormKind::Welfare);
    f.text("name", "Ana").unwrap();
    f.choose("status", "safe").unwrap();
    f.set("time", Value::Time(T)).unwrap();
    let b = f.encode();
    assert_eq!(
        b,
        vec![
            0x83, 0x03, 0x01, 0xa3, // [3, 1, {3 entries
            0x01, 0x63, b'A', b'n', b'a', // 1: "Ana"
            0x02, 0x00, // 2: 0 (safe)
            0x03, 0x1a, 0x6b, 0x26, 0x94, 0xe8, // 3: 1797690600
        ]
    );
}

#[test]
fn smaller_than_text() {
    for form in [general(), welfare(), resource()] {
        let cbor = form.encode().len();
        let text = form.to_text().len();
        std::eprintln!(
            "{}: {cbor} B as a form, {text} B as labelled text",
            form.kind.name()
        );
        assert!(cbor < text);
    }
    // The short forms save most: a welfare report is under half its text.
    assert!(welfare().encode().len() * 2 < welfare().to_text().len());
}

#[test]
fn checks() {
    let mut f = Form::new(FormKind::GeneralMessage);
    assert_eq!(f.complete(), Err(FormError::Missing("to")));
    assert_eq!(
        f.text("nope", "x").unwrap_err(),
        FormError::UnknownField("nope".into())
    );
    assert_eq!(
        f.set("time", Value::Text("noon".into())).unwrap_err(),
        FormError::WrongType("time")
    );
    assert_eq!(
        f.text("subject", &"x".repeat(97)).unwrap_err(),
        FormError::TooLong("subject")
    );
    let mut w = Form::new(FormKind::Welfare);
    assert_eq!(
        w.choose("status", "fine").unwrap_err(),
        FormError::BadChoice("status")
    );
    assert_eq!(
        w.set("status", Value::Choice(9)).unwrap_err(),
        FormError::BadChoice("status")
    );
    // Empty text clears a field.
    w.text("name", "A").unwrap().text("name", "").unwrap();
    assert!(w.get("name").is_none());
}

#[test]
fn decoding_is_strict_but_skips_unknown_keys() {
    // Unknown key 99 with a nested value is skipped.
    let b = [
        0x83, 0x03, 0x01, 0xa2, 0x01, 0x61, b'A', 0x18, 0x63, 0x82, 0x01, 0x02,
    ];
    let f = Form::decode(&b).unwrap();
    assert_eq!(f.get("name"), Some(&Value::Text("A".into())));
    assert_eq!(
        Form::decode(&[0x83, 0x09, 0x01, 0xa0]),
        Err(FormError::UnknownKind(9))
    );
    assert_eq!(
        Form::decode(&[0x83, 0x03, 0x02, 0xa0]),
        Err(FormError::UnknownVersion(2))
    );
    assert!(matches!(
        Form::decode(&[0x83, 0x03, 0x01, 0xa0, 0x00]),
        Err(FormError::Malformed(_))
    ));
    assert!(matches!(
        Form::decode(&[0x82, 0x03, 0x01]),
        Err(FormError::Malformed(_))
    ));
    // A choice out of range.
    assert_eq!(
        Form::decode(&[0x83, 0x03, 0x01, 0xa1, 0x02, 0x09]),
        Err(FormError::BadChoice("status"))
    );
    // Wrong type for a known key.
    assert!(Form::decode(&[0x83, 0x03, 0x01, 0xa1, 0x01, 0x05]).is_err());
}

#[test]
fn dates() {
    assert_eq!(utc(0), "1970-01-01 00:00 UTC");
    assert_eq!(utc(T), "2026-12-19 14:30 UTC");
    assert_eq!(parse_utc("2026-12-19 14:30 UTC"), Some(T));
    assert_eq!(parse_utc("2000-02-29 12:34 UTC"), Some(951_827_640));
    assert_eq!(parse_utc("2026-13-01 00:00 UTC"), None);
    assert_eq!(parse_utc("2026-12-19 14:30"), None);
}

#[test]
fn field_tables_are_consistent() {
    for k in FormKind::ALL {
        assert_eq!(FormKind::from_u8(k as u8), Some(k));
        let fs = k.fields();
        for (i, d) in fs.iter().enumerate() {
            assert!(fs[..i]
                .iter()
                .all(|e| e.key != d.key && e.name != d.name && e.label != d.label));
            assert!(!d.label.contains(": "));
        }
    }
}
