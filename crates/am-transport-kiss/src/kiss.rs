//! KISS framing (K9NG/KA9Q): `FEND` delimits frames, `FESC` escapes.

const FEND: u8 = 0xC0;
const FESC: u8 = 0xDB;
const TFEND: u8 = 0xDC;
const TFESC: u8 = 0xDD;

/// Data frame command on port `port`.
#[must_use]
pub const fn data_cmd(port: u8) -> u8 {
    (port & 0x0f) << 4
}

/// Encode one data frame for `port`.
#[must_use]
pub fn encode(port: u8, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 4);
    out.push(FEND);
    out.push(data_cmd(port));
    for &b in data {
        match b {
            FEND => out.extend([FESC, TFEND]),
            FESC => out.extend([FESC, TFESC]),
            b => out.push(b),
        }
    }
    out.push(FEND);
    out
}

/// Streaming decoder.
#[derive(Debug, Default)]
pub struct Decoder {
    buf: Vec<u8>,
    esc: bool,
    overflow: bool,
    max: usize,
}

impl Decoder {
    /// A decoder that drops frames longer than `max` bytes.
    #[must_use]
    pub const fn new(max: usize) -> Self {
        Self {
            buf: Vec::new(),
            esc: false,
            overflow: false,
            max,
        }
    }

    /// Feed bytes; returns complete frames as (command byte, data).
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        for &b in bytes {
            match (self.esc, b) {
                (_, FEND) => {
                    self.esc = false;
                    if !self.overflow {
                        if let Some((&cmd, data)) = self.buf.split_first() {
                            out.push((cmd, data.to_vec()));
                        }
                    }
                    self.overflow = false;
                    self.buf.clear();
                }
                _ if self.overflow => {}
                (false, FESC) => self.esc = true,
                (true, TFEND) => {
                    self.esc = false;
                    self.buf.push(FEND);
                }
                (true, TFESC) => {
                    self.esc = false;
                    self.buf.push(FESC);
                }
                (true, other) => {
                    // Protocol error: keep the byte, as most TNCs do.
                    self.esc = false;
                    self.buf.push(other);
                }
                (false, other) => self.buf.push(other),
            }
            if self.buf.len() > self.max + 1 {
                self.buf.clear();
                self.overflow = true;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_with_escapes() {
        let data = [1, FEND, 2, FESC, 3, TFEND];
        let enc = encode(0, &data);
        assert_eq!(
            enc,
            [FEND, 0, 1, FESC, TFEND, 2, FESC, TFESC, 3, TFEND, FEND]
        );
        let mut d = Decoder::new(1024);
        // Split across feeds, with a leading FEND as many TNCs send.
        let mut got = d.feed(&[FEND]);
        got.extend(d.feed(&enc[..4]));
        got.extend(d.feed(&enc[4..]));
        assert_eq!(got, vec![(0, data.to_vec())]);
    }

    #[test]
    fn oversize_dropped() {
        let mut d = Decoder::new(4);
        assert!(d.feed(&encode(0, &[0; 10])).is_empty());
        assert_eq!(d.feed(&encode(0, &[9])), vec![(0, vec![9])]);
    }
}
