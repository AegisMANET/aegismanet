//! ADIF 3 contact records, so operators can import link contacts into their logging
//! programs (or upload them to services such as Cloudlog themselves).
//!
//! A record holds who was worked, when, on which frequency and in which mode. It never
//! holds message content: the log is for the operator's station records, not a copy
//! of the traffic.

use std::fmt::Write as _;

/// One contact between this station and another, as a link driver saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    /// The other station's callsign.
    pub call: String,
    /// This station's callsign.
    pub station_call: String,
    /// Start of the contact, Unix seconds (UTC).
    pub start_unix: u64,
    /// End of the contact, Unix seconds (UTC), if known.
    pub end_unix: Option<u64>,
    /// Dial frequency, Hz.
    pub freq_hz: u64,
    /// ADIF mode (for example `DYNAMIC`, `PKT`, `FM`).
    pub mode: String,
    /// ADIF submode, if any.
    pub submode: Option<String>,
    /// Signal report sent, if any.
    pub rst_sent: Option<String>,
    /// Signal report received (for example an SNR such as `-12`), if any.
    pub rst_rcvd: Option<String>,
}

/// The ADIF band name for a frequency, if it falls in an amateur band.
pub fn band(freq_hz: u64) -> Option<&'static str> {
    const BANDS: &[(u64, u64, &str)] = &[
        (135_700, 137_800, "2190m"),
        (472_000, 479_000, "630m"),
        (1_800_000, 2_000_000, "160m"),
        (3_500_000, 4_000_000, "80m"),
        (5_060_000, 5_450_000, "60m"),
        (7_000_000, 7_300_000, "40m"),
        (10_100_000, 10_150_000, "30m"),
        (14_000_000, 14_350_000, "20m"),
        (18_068_000, 18_168_000, "17m"),
        (21_000_000, 21_450_000, "15m"),
        (24_890_000, 24_990_000, "12m"),
        (28_000_000, 29_700_000, "10m"),
        (50_000_000, 54_000_000, "6m"),
        (70_000_000, 71_000_000, "4m"),
        (144_000_000, 148_000_000, "2m"),
        (222_000_000, 225_000_000, "1.25m"),
        (420_000_000, 450_000_000, "70cm"),
        (902_000_000, 928_000_000, "33cm"),
        (1_240_000_000, 1_300_000_000, "23cm"),
        (2_300_000_000, 2_450_000_000, "13cm"),
    ];
    BANDS
        .iter()
        .find(|(lo, hi, _)| (*lo..=*hi).contains(&freq_hz))
        .map(|b| b.2)
}

/// The ADIF file header.
pub fn header(program: &str, version: &str) -> String {
    let mut s = String::from("AegisMANET contact log\n");
    field(&mut s, "ADIF_VER", "3.1.4");
    field(&mut s, "PROGRAMID", program);
    field(&mut s, "PROGRAMVERSION", version);
    s.push_str("<EOH>\n");
    s
}

/// One contact as an ADIF record.
pub fn record(c: &Contact) -> String {
    let mut s = String::new();
    field(&mut s, "CALL", &c.call);
    field(&mut s, "STATION_CALLSIGN", &c.station_call);
    let (date, time) = date_time(c.start_unix);
    field(&mut s, "QSO_DATE", &date);
    field(&mut s, "TIME_ON", &time);
    if let Some(end) = c.end_unix {
        let (date, time) = date_time(end);
        field(&mut s, "QSO_DATE_OFF", &date);
        field(&mut s, "TIME_OFF", &time);
    }
    if let Some(b) = band(c.freq_hz) {
        field(&mut s, "BAND", b);
    }
    field(&mut s, "FREQ", &mhz(c.freq_hz));
    field(&mut s, "MODE", &c.mode);
    if let Some(m) = &c.submode {
        field(&mut s, "SUBMODE", m);
    }
    if let Some(r) = &c.rst_sent {
        field(&mut s, "RST_SENT", r);
    }
    if let Some(r) = &c.rst_rcvd {
        field(&mut s, "RST_RCVD", r);
    }
    s.push_str("<EOR>\n");
    s
}

/// A whole log: header then one record per contact.
pub fn log(program: &str, version: &str, contacts: &[Contact]) -> String {
    let mut s = header(program, version);
    for c in contacts {
        s.push_str(&record(c));
    }
    s
}

/// `<NAME:len>value `, with the length counted in bytes as ADIF requires. Angle
/// brackets cannot be escaped in ADIF, so they are dropped from values.
fn field(s: &mut String, name: &str, value: &str) {
    let v: String = value
        .chars()
        .filter(|c| *c != '<' && *c != '>' && !c.is_control())
        .collect();
    let _ = write!(s, "<{name}:{}>{v} ", v.len());
}

fn mhz(hz: u64) -> String {
    format!("{}.{:06}", hz / 1_000_000, hz % 1_000_000)
}

/// `YYYYMMDD` and `HHMMSS` in UTC.
fn date_time(unix: u64) -> (String, String) {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    let (y, m, d) = civil(days);
    (
        format!("{y:04}{m:02}{d:02}"),
        format!("{:02}{:02}{:02}", secs / 3600, secs / 60 % 60, secs % 60),
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian date (H. Hinnant's algorithm).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(date_time(0), ("19700101".into(), "000000".into()));
        // 2000-02-29 12:34:56 UTC
        assert_eq!(date_time(951_827_696), ("20000229".into(), "123456".into()));
        // 2026-12-19 00:00:00 UTC
        assert_eq!(date_time(1_797_638_400).0, "20261219");
    }

    #[test]
    fn bands_and_frequency() {
        assert_eq!(band(14_105_000), Some("20m"));
        assert_eq!(band(144_800_000), Some("2m"));
        assert_eq!(band(433_775_000), Some("70cm"));
        assert_eq!(band(869_525_000), None);
        assert_eq!(mhz(14_105_500), "14.105500");
    }

    #[test]
    fn record_fields() {
        let c = Contact {
            call: "N0CALL".into(),
            station_call: "EA0XYZ<x>".into(),
            start_unix: 951_827_696,
            end_unix: Some(951_827_756),
            freq_hz: 14_105_000,
            mode: "DYNAMIC".into(),
            submode: None,
            rst_sent: None,
            rst_rcvd: Some("-12".into()),
        };
        let r = record(&c);
        assert_eq!(
            r,
            "<CALL:6>N0CALL <STATION_CALLSIGN:7>EA0XYZx <QSO_DATE:8>20000229 \
             <TIME_ON:6>123456 <QSO_DATE_OFF:8>20000229 <TIME_OFF:6>123556 \
             <BAND:3>20m <FREQ:9>14.105000 <MODE:7>DYNAMIC <RST_RCVD:3>-12 <EOR>\n"
        );
        let l = log("am-node", "0.1.0", &[c]);
        assert!(l.contains("<ADIF_VER:5>3.1.4 "));
        assert!(l.contains("<EOH>\n<CALL:6>"));
    }
}
