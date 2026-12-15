//! The recovery card: the root seed as 52 base32 characters (RFC 4648 alphabet), shown as
//! thirteen groups of four. 256 bits of seed plus a 4-bit checksum fill 52 characters
//! exactly, so most typing mistakes are caught.
//!
//! The card alone recovers the identity. Optionally it is also the archive's second
//! factor: the archive key derivation then mixes in [`card_secret`], derived from the
//! seed, so a stolen archive without the card cannot be opened at any password strength.

use alloc::string::String;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::keys::RootKey;
use crate::Error;

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const CODE_LEN: usize = 52;

/// The archive's second factor for a root seed: `HKDF-SHA256(seed, "aegis-archive-card")`.
#[must_use]
pub fn card_secret(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, seed)
        .expand(b"aegis-archive-card", out.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

fn checksum(seed: &[u8; 32]) -> u8 {
    let mut h = blake3::Hasher::new();
    h.update(b"aegis-recovery-card");
    h.update(seed);
    h.finalize().as_bytes()[0] >> 4
}

/// A recovery card's contents.
pub struct RecoveryCard(Zeroizing<[u8; 32]>);

impl core::fmt::Debug for RecoveryCard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecoveryCard(..)")
    }
}

impl RecoveryCard {
    /// The card for a root key.
    #[must_use]
    pub fn for_root(root: &RootKey) -> Self {
        Self(root.seed())
    }

    /// The root key on the card.
    #[must_use]
    pub fn root(&self) -> RootKey {
        RootKey::from_seed(&self.0)
    }

    /// The seed.
    #[must_use]
    pub fn seed(&self) -> &[u8; 32] {
        &self.0
    }

    /// The code to print, in groups of four: `ABCD-EFGH-…`.
    #[must_use]
    pub fn code(&self) -> Zeroizing<String> {
        let mut bits = Zeroizing::new([0u8; 33]);
        bits[..32].copy_from_slice(self.0.as_ref());
        bits[32] = checksum(&self.0) << 4;
        let mut s = Zeroizing::new(String::with_capacity(CODE_LEN + 12));
        for i in 0..CODE_LEN {
            if i > 0 && i % 4 == 0 {
                s.push('-');
            }
            let bit = i * 5;
            let (byte, off) = (bit / 8, bit % 8);
            let w = (u16::from(bits[byte]) << 8) | u16::from(*bits.get(byte + 1).unwrap_or(&0));
            let v = ((w >> (11 - off)) & 0x1f) as usize;
            s.push(ALPHABET[v] as char);
        }
        s
    }

    /// Read a code as typed or scanned: case, spaces and hyphens do not matter, and `0`,
    /// `1` and `8` are read as `O`, `I` and `B`.
    ///
    /// # Errors
    /// [`Error::BadRecoveryCode`] for a wrong length, a character outside the alphabet,
    /// or a checksum mismatch.
    pub fn parse(code: &str) -> Result<Self, Error> {
        let mut bits = Zeroizing::new([0u8; 33]);
        let mut n = 0usize;
        for c in code.chars() {
            if c == '-' || c.is_whitespace() {
                continue;
            }
            let c = match c.to_ascii_uppercase() {
                '0' => 'O',
                '1' => 'I',
                '8' => 'B',
                c => c,
            };
            let v = ALPHABET
                .iter()
                .position(|&a| a as char == c)
                .ok_or(Error::BadRecoveryCode)?;
            if n >= CODE_LEN {
                return Err(Error::BadRecoveryCode);
            }
            let bit = n * 5;
            let (byte, off) = (bit / 8, bit % 8);
            let w = (v as u16) << (11 - off);
            bits[byte] |= (w >> 8) as u8;
            if byte + 1 < bits.len() {
                bits[byte + 1] |= w as u8;
            }
            n += 1;
        }
        if n != CODE_LEN || bits[32] & 0x0f != 0 {
            return Err(Error::BadRecoveryCode);
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bits[..32]);
        if checksum(&seed) != bits[32] >> 4 {
            return Err(Error::BadRecoveryCode);
        }
        Ok(Self(seed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_round_trip_and_typos() {
        for s in [[0u8; 32], [0xff; 32], [0x5a; 32]] {
            let card = RecoveryCard::for_root(&RootKey::from_seed(&s));
            let code = card.code();
            assert_eq!(code.len(), 52 + 12);
            let back = RecoveryCard::parse(&code.to_lowercase().replace('-', " ")).unwrap();
            assert_eq!(back.seed(), &s);
        }
        let card = RecoveryCard::for_root(&RootKey::from_seed(&[7; 32]));
        let code: String = card.code().replace('-', "");
        assert_eq!(card.root().public(), RootKey::from_seed(&[7; 32]).public());
        assert!(RecoveryCard::parse(&code[1..]).is_err());
        assert!(RecoveryCard::parse(&alloc::format!("{code}A")).is_err());
        assert!(RecoveryCard::parse("!!!!").is_err());
        assert_ne!(*card_secret(&[7; 32]), [7; 32]);
    }

    #[test]
    fn checksum_catches_most_typos() {
        // A 4-bit checksum catches a random single-character change 15 times in 16.
        let card = RecoveryCard::for_root(&RootKey::from_seed(&[7; 32]));
        let code: String = card.code().replace('-', "");
        let mut caught = 0;
        for i in 0..51 {
            let mut t = code.clone().into_bytes();
            t[i] = if t[i] == b'A' { b'B' } else { b'A' };
            if RecoveryCard::parse(core::str::from_utf8(&t).unwrap()).is_err() {
                caught += 1;
            }
        }
        assert!(caught >= 40, "{caught}");
    }
}
