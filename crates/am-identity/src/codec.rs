//! A small, canonical byte encoding for signed structures: fixed-width big-endian
//! integers, fixed-size arrays, and strings with a one-byte length. Every structure has
//! exactly one encoding, so a signature over it is unambiguous and equal documents
//! compare equal byte for byte.

use alloc::vec::Vec;

use crate::Error;

pub(crate) struct W(pub Vec<u8>);

impl W {
    pub fn new(label: &[u8]) -> Self {
        let mut v = Vec::with_capacity(256);
        v.extend_from_slice(label);
        Self(v)
    }
    pub fn u8(&mut self, x: u8) -> &mut Self {
        self.0.push(x);
        self
    }
    pub fn u32(&mut self, x: u32) -> &mut Self {
        self.0.extend_from_slice(&x.to_be_bytes());
        self
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
    /// A string or byte run of at most 255 bytes, with its length.
    pub fn short(&mut self, b: &[u8]) -> &mut Self {
        debug_assert!(b.len() <= 255);
        self.u8(b.len() as u8).bytes(b)
    }
}

pub(crate) struct R<'a> {
    b: &'a [u8],
}

impl<'a> R<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.b.len() < n {
            return Err(Error::Malformed);
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.arr()?))
    }
    pub fn arr<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    pub fn short(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    /// Everything but the last `n` bytes.
    pub fn before(&mut self, n: usize) -> Result<&'a [u8], Error> {
        self.take(self.b.len().checked_sub(n).ok_or(Error::Malformed)?)
    }
    pub fn end(&self) -> Result<(), Error> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}
