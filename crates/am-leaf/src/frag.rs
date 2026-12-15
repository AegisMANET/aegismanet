//! Fragmentation for GATT: frames are split into fragments that fit one ATT write or
//! notification (ATT MTU minus 3), each with a one-byte header, and joined again.

use alloc::vec;
use alloc::vec::Vec;

use crate::MAX_FRAME;

/// Fragment header: bit 7 = first fragment, bit 6 = last fragment, bits 0-5 = sequence
/// number modulo 64 (to detect a lost fragment).
const FIRST: u8 = 0x80;
const LAST: u8 = 0x40;

/// Splits frames into GATT-sized fragments (ATT MTU minus 3 bytes of ATT header).
#[derive(Debug, Default)]
pub struct Fragmenter {
    seq: u8,
}

impl Fragmenter {
    /// Fragments of `frame` for an ATT MTU of `att_mtu`.
    ///
    /// # Panics
    /// If `att_mtu` is below 5 (the BLE minimum is 23).
    pub fn split(&mut self, frame: &[u8], att_mtu: usize) -> Vec<Vec<u8>> {
        assert!(att_mtu >= 5, "ATT MTU too small");
        let room = att_mtu - 3 - 1;
        let chunks: Vec<&[u8]> = if frame.is_empty() {
            vec![&[][..]]
        } else {
            frame.chunks(room).collect()
        };
        let n = chunks.len();
        chunks
            .into_iter()
            .enumerate()
            .map(|(i, c)| {
                let mut h = self.seq & 0x3f;
                self.seq = self.seq.wrapping_add(1);
                if i == 0 {
                    h |= FIRST;
                }
                if i + 1 == n {
                    h |= LAST;
                }
                let mut f = Vec::with_capacity(c.len() + 1);
                f.push(h);
                f.extend_from_slice(c);
                f
            })
            .collect()
    }
}

/// Reassembles fragments; drops a frame on a gap or overflow.
#[derive(Debug, Default)]
pub struct Reassembler {
    buf: Vec<u8>,
    next: Option<u8>,
}

impl Reassembler {
    /// Feed one fragment; returns a complete frame when the last fragment arrives.
    pub fn push(&mut self, frag: &[u8]) -> Option<Vec<u8>> {
        let (&h, body) = frag.split_first()?;
        let seq = h & 0x3f;
        if h & FIRST != 0 {
            self.buf.clear();
        } else if self.next != Some(seq) {
            self.buf.clear();
            self.next = None;
            return None;
        }
        self.next = Some((seq + 1) & 0x3f);
        if self.buf.len() + body.len() > MAX_FRAME {
            self.buf.clear();
            self.next = None;
            return None;
        }
        self.buf.extend_from_slice(body);
        if h & LAST != 0 {
            self.next = None;
            return Some(core::mem::take(&mut self.buf));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn fragments_round_trip() {
        let mut f = Fragmenter::default();
        let mut r = Reassembler::default();
        for len in [0, 1, 19, 20, 21, 100, 1000] {
            let frame: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let frags = f.split(&frame, 23);
            assert!(frags.iter().all(|x| x.len() <= 20));
            let mut out = None;
            for x in &frags {
                out = r.push(x);
            }
            assert_eq!(out.unwrap(), frame);
        }
    }

    #[test]
    fn gap_drops_frame() {
        let mut f = Fragmenter::default();
        let mut r = Reassembler::default();
        let frags = f.split(&[7u8; 60], 23);
        assert!(frags.len() >= 3);
        assert!(r.push(&frags[0]).is_none());
        assert!(r.push(&frags[2]).is_none());
        assert!(r.push(frags.last().unwrap()).is_none());
        let again = f.split(&[1, 2, 3], 23);
        assert_eq!(r.push(&again[0]), Some(vec![1, 2, 3]));
    }
}
