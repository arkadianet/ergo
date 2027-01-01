use super::Stream;
use crate::{finish, fs, hash, hasher, invalid, wire::Cursor, PAGE};
use std::fs::File;
use std::io::Result;
use zstd::dict::{DecoderDictionary, EncoderDictionary};

const PREFIX: usize = 80;
const MAGIC: &[u8; 8] = b"ERGOBLK1";
pub const MAX_DICTIONARY: usize = 128 * 1024;

/// One store prepares one dictionary for both streams. Zstd contexts on
/// different workers hold shared handles to the prepared tables.
pub struct Dictionary {
    bytes: Box<[u8]>,
    hash: [u8; 32],
    pub(super) zstd_id: u32,
    pub(super) compress: EncoderDictionary<'static>,
    pub(super) decompress: DecoderDictionary<'static>,
}

impl Dictionary {
    /// Use only on a new store, or on bytes checked against the store's hash.
    pub fn new(bytes: Box<[u8]>) -> Result<Self> {
        check_length(bytes.len())?;
        Ok(Self {
            hash: hash(&bytes),
            zstd_id: zstd::zstd_safe::get_dict_id_from_dict(&bytes).map_or(0, |id| id.get()),
            compress: EncoderDictionary::try_copy(&bytes, 3)?,
            decompress: DecoderDictionary::try_copy(&bytes)?,
            bytes,
        })
    }

    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }

    /// The start of the first frame in every file using this dictionary.
    pub fn first_frame(&self) -> u32 {
        (PREFIX + self.bytes.len()).next_multiple_of(PAGE) as u32
    }

    /// The complete padded prefix, including a byte-for-byte dictionary copy.
    pub fn prefix(&self, store: [u8; 16], stream: Stream, number: u64) -> Result<Vec<u8>> {
        if number == 0 {
            return Err(invalid("zero block file number"));
        }
        let mut buf = Vec::with_capacity(self.first_frame() as usize);
        buf.extend_from_slice(MAGIC);
        buf.extend_from_slice(&[1, 0, stream as u8, 0]);
        buf.extend_from_slice(&number.to_le_bytes());
        buf.extend_from_slice(&(self.bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&self.hash);
        buf.extend_from_slice(&store);
        buf.extend_from_slice(&[0; 4]);
        buf.extend_from_slice(&crc32fast::hash(&buf).to_le_bytes());
        debug_assert_eq!(buf.len(), PREFIX);
        buf.extend_from_slice(&self.bytes);
        buf.resize(self.first_frame() as usize, 0);
        Ok(buf)
    }

    /// Initialize from one trusted catalog entry. Other files use
    /// [`verify_copy`](Self::verify_copy) against this same dictionary.
    pub fn load(
        file: &File,
        store: [u8; 16],
        stream: Stream,
        number: u64,
        expected: [u8; 32],
    ) -> Result<Self> {
        let n = header(file, store, stream, number, expected)?;
        let mut bytes = vec![0; n].into_boxed_slice();
        fs::read_exact_at(file, &mut bytes, PREFIX as u64)?;
        if hash(&bytes) != expected {
            return Err(invalid("block dictionary hash mismatch"));
        }
        check_padding(file, n)?;
        Self::new(bytes)
    }

    /// Verify another physical copy without preparing or retaining it.
    pub fn verify_copy(
        &self,
        file: &File,
        store: [u8; 16],
        stream: Stream,
        number: u64,
    ) -> Result<()> {
        let n = header(file, store, stream, number, self.hash)?;
        if n != self.bytes.len() {
            return Err(invalid("block dictionary length mismatch"));
        }
        let mut buf = [0; PAGE];
        let mut state = hasher();
        for offset in (0..n).step_by(PAGE) {
            let chunk = &mut buf[..PAGE.min(n - offset)];
            fs::read_exact_at(file, chunk, (PREFIX + offset) as u64)?;
            state.update(chunk);
        }
        if finish(state) != self.hash {
            return Err(invalid("block dictionary copy is corrupt"));
        }
        check_padding(file, n)
    }
}

fn check_length(n: usize) -> Result<()> {
    if !(1..=MAX_DICTIONARY).contains(&n) {
        return Err(invalid("invalid block dictionary length"));
    }
    Ok(())
}

fn header(
    file: &File,
    store: [u8; 16],
    stream: Stream,
    number: u64,
    expected: [u8; 32],
) -> Result<usize> {
    let mut buf = [0; PREFIX];
    fs::read_exact_at(file, &mut buf, 0)?;
    let mut c = Cursor::new(&buf);
    c.expect(MAGIC)?;
    c.expect(&[1, 0, stream as u8, 0])?;
    if number == 0 || c.u64()? != number {
        return Err(invalid("block file number mismatch"));
    }
    let n = c.u32()? as usize;
    check_length(n)?;
    c.expect(&expected)?;
    if c.take(16)? != store {
        return Err(invalid("block file belongs to another store"));
    }
    c.expect(&[0; 4])?;
    if c.u32()? != crc32fast::hash(&buf[..PREFIX - 4]) {
        return Err(invalid("block prefix CRC mismatch"));
    }
    Ok(n)
}

fn check_padding(file: &File, n: usize) -> Result<()> {
    let at = PREFIX + n;
    let mut buf = [0; PAGE];
    let padding = &mut buf[..at.next_multiple_of(PAGE) - at];
    fs::read_exact_at(file, padding, at as u64)?;
    if padding.iter().any(|b| *b != 0) {
        return Err(invalid("nonzero block prefix padding"));
    }
    Ok(())
}
