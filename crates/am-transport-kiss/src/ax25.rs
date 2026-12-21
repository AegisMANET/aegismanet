//! Minimal AX.25 UI frames: enough to put our payload on air with the station's
//! callsign in every frame, which is how this driver meets the station-identification
//! rule.

/// Destination used for AegisMANET frames.
pub const DEST: &str = "AEGIS";

const CONTROL_UI: u8 = 0x03;
const PID_NONE: u8 = 0xF0;

/// A callsign with SSID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    /// Callsign, up to 6 characters, upper case.
    pub call: String,
    /// SSID 0-15.
    pub ssid: u8,
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.ssid == 0 {
            f.write_str(&self.call)
        } else {
            write!(f, "{}-{}", self.call, self.ssid)
        }
    }
}

impl Address {
    /// Parse `CALL` or `CALL-SSID`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().to_ascii_uppercase();
        let (call, ssid) = match s.split_once('-') {
            Some((c, n)) => (c.to_string(), n.parse().ok().filter(|n| *n <= 15)?),
            None => (s, 0),
        };
        let ok =
            !call.is_empty() && call.len() <= 6 && call.chars().all(|c| c.is_ascii_alphanumeric());
        ok.then_some(Self { call, ssid })
    }

    fn encode(&self, last: bool, out: &mut Vec<u8>) {
        let mut c = self.call.clone().into_bytes();
        c.resize(6, b' ');
        out.extend(c.iter().map(|b| b << 1));
        out.push(0x60 | ((self.ssid & 0x0f) << 1) | u8::from(last));
    }

    fn decode(b: &[u8]) -> Self {
        let call: String = b[..6]
            .iter()
            .map(|x| char::from(x >> 1))
            .collect::<String>()
            .trim_end()
            .to_string();
        Self {
            call,
            ssid: (b[6] >> 1) & 0x0f,
        }
    }
}

/// Destination of plain-text station identification frames.
pub const ID_DEST: &str = "ID";

/// A UI frame from `src` to `AEGIS` carrying `info`.
#[must_use]
pub fn encode_ui(src: &Address, info: &[u8]) -> Vec<u8> {
    encode_ui_to(DEST, src, info)
}

/// A plain-text identification frame (`DE <full callsign>`) from `src` to `ID`, for
/// callsigns the AX.25 address cannot carry in full (issue 75).
#[must_use]
pub fn encode_id(src: &Address, full_call: &str) -> Vec<u8> {
    encode_ui_to(ID_DEST, src, format!("DE {full_call}").as_bytes())
}

fn encode_ui_to(dest: &str, src: &Address, info: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + info.len());
    Address {
        call: dest.into(),
        ssid: 0,
    }
    .encode(false, &mut out);
    src.encode(true, &mut out);
    out.push(CONTROL_UI);
    out.push(PID_NONE);
    out.extend_from_slice(info);
    out
}

/// Decode a UI frame addressed to `AEGIS` (no digipeaters): (source, info).
#[must_use]
pub fn decode_ui(frame: &[u8]) -> Option<(Address, &[u8])> {
    if frame.len() < 16 || frame[13] & 1 == 0 || frame[14] != CONTROL_UI || frame[15] != PID_NONE {
        return None;
    }
    let dest = Address::decode(&frame[..7]);
    (dest.call == DEST).then(|| (Address::decode(&frame[7..14]), &frame[16..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_round_trip() {
        let me = Address::parse("ea4xx-7").unwrap();
        let f = encode_ui(&me, b"hello");
        let (src, info) = decode_ui(&f).unwrap();
        assert_eq!(src, me);
        assert_eq!(src.to_string(), "EA4XX-7");
        assert_eq!(Address::parse("ea4xx").unwrap().to_string(), "EA4XX");
        assert_eq!(info, b"hello");
        assert!(Address::parse("TOOLONG1").is_none());
        assert!(Address::parse("EA4XX-16").is_none());
    }

    #[test]
    fn other_destinations_ignored() {
        let mut f = encode_ui(&Address::parse("N0CALL").unwrap(), b"x");
        f[0] = b'B' << 1;
        assert!(decode_ui(&f).is_none());
    }
}
