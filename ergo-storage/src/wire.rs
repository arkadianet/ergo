//! Checked, bounded byte primitives for the local file formats.

use std::io::Result;

use crate::invalid;

/// A cursor over one already bounded record.
pub struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    /// Read only within these bytes.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// Remaining bytes. Use this before reserving by a recorded count.
    pub fn left(&self) -> usize {
        self.rest.len()
    }

    /// Require exact consumption of this record.
    pub fn end(self) -> Result<()> {
        if !self.rest.is_empty() {
            return Err(invalid("trailing bytes in storage record"));
        }
        Ok(())
    }

    /// Return a borrowed field, advancing only on success.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (value, rest) = self
            .rest
            .split_at_checked(n)
            .ok_or_else(|| invalid("short storage record"))?;
        self.rest = rest;
        Ok(value)
    }

    /// Read an array of known length.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("checked field length"))
    }

    /// Check a magic number, padding, version or reserved field.
    pub fn expect(&mut self, bytes: &[u8]) -> Result<()> {
        if self.take(bytes.len())? != bytes {
            return Err(invalid("unexpected bytes in storage record"));
        }
        Ok(())
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// Canonical unsigned base-128 integer, least significant digit first.
    pub fn var(&mut self) -> Result<u64> {
        let mut n = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.u8()?;
            if shift == 63 && byte > 1 {
                return Err(invalid("variable-length integer overflow"));
            }
            n |= u64::from(byte & 127) << shift;
            if byte < 128 {
                if shift > 0 && byte == 0 {
                    return Err(invalid("noncanonical variable-length integer"));
                }
                return Ok(n);
            }
        }
        Err(invalid("unterminated variable-length integer"))
    }

    /// Read a bounded size before using it for allocation or iteration.
    pub fn size(&mut self, max: usize) -> Result<usize> {
        let n = self.var()?;
        if n > max as u64 {
            return Err(invalid("length exceeds storage format limit"));
        }
        Ok(n as usize)
    }

    /// Borrow a length-prefixed field of at most `max` bytes.
    pub fn blob(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.size(max)?;
        self.take(n)
    }
}

/// Append a canonical unsigned base-128 integer.
pub fn put_var(dst: &mut Vec<u8>, mut n: u64) {
    while n >= 128 {
        dst.push(n as u8 | 128);
        n >>= 7;
    }
    dst.push(n as u8);
}

/// Length of the unsigned base-128 representation.
pub fn var_len(n: u64) -> usize {
    ((64 - (n | 1).leading_zeros()) as usize).div_ceil(7)
}

/// Append a length and its bytes.
pub fn put_blob(dst: &mut Vec<u8>, bytes: &[u8]) {
    put_var(dst, bytes.len() as u64);
    dst.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_integer_width_round_trips_only_the_minimal_encoding() {
        for n in (0..64)
            .flat_map(|i| [(1u64 << i) - 1, 1u64 << i])
            .chain([u64::MAX])
        {
            let mut bytes = vec![];
            put_var(&mut bytes, n);
            assert_eq!(bytes.len(), var_len(n));
            let mut r = Cursor::new(&bytes);
            assert_eq!(r.var().unwrap(), n);
            r.end().unwrap();
            for end in 0..bytes.len() {
                assert!(Cursor::new(&bytes[..end]).var().is_err());
            }
            *bytes.last_mut().unwrap() |= 128;
            bytes.push(0);
            assert!(Cursor::new(&bytes).var().is_err());
        }
        let mut huge = [0xff; 10];
        huge[9] = 2;
        assert!(Cursor::new(&huge).var().is_err());
        assert!(Cursor::new(&[1]).size(0).is_err());
        assert!(Cursor::new(&[2, 1]).blob(2).is_err());
    }
}
