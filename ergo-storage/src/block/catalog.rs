//! Exact redb key/value bytes. No paths, database handles or native layouts.

use super::{Section, Stream, MAX_FILE_DATA, MAX_FRAME, MIN_FRAME};
use crate::{
    invalid,
    seal::Seal,
    wire::{put_var, Cursor},
    PAGE,
};
use std::io::Result;

/// Stored under `block_files` in `state_meta`. The high water mark survives
/// removal of the last file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Store {
    pub id: [u8; 16],
    pub dictionary: [u8; 32],
    pub next: u64,
}

impl Store {
    pub fn allocate(&mut self) -> Result<u64> {
        let number = self.next;
        self.next = number
            .checked_add(1)
            .filter(|_| number != 0)
            .ok_or_else(|| invalid("block file numbers exhausted"))?;
        Ok(number)
    }

    pub fn encode(self) -> Result<[u8; 58]> {
        if self.next == 0 {
            return Err(invalid("invalid next block file number"));
        }
        let mut bytes = [0; 58];
        bytes[0] = 1;
        bytes[2..18].copy_from_slice(&self.id);
        bytes[18..50].copy_from_slice(&self.dictionary);
        bytes[50..].copy_from_slice(&self.next.to_le_bytes());
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut c = Cursor::new(bytes);
        c.expect(&[1, 0])?;
        let meta = Self {
            id: c.array()?,
            dictionary: c.array()?,
            next: c.u64()?,
        };
        c.end()?;
        if meta.next == 0 {
            return Err(invalid("invalid next block file number"));
        }
        Ok(meta)
    }
}

/// One `block_files_v1` value. Active file ends exclude durability padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileInfo {
    pub stream: Stream,
    pub end: u32,
    pub seal: Option<Seal>,
}

impl FileInfo {
    pub(super) fn check(self) -> Result<()> {
        if !(PAGE as u32..=MAX_FILE_DATA).contains(&self.end)
            || self
                .seal
                .is_some_and(|s| s.data_len() != u64::from(self.end))
        {
            return Err(invalid("invalid block file data length"));
        }
        Ok(())
    }

    pub fn encode(self) -> Result<[u8; 38]> {
        self.check()?;
        let mut bytes = [0; 38];
        bytes[0] = self.stream as u8;
        bytes[2..6].copy_from_slice(&self.end.to_le_bytes());
        if let Some(seal) = self.seal {
            bytes[1] = 1;
            bytes[6..].copy_from_slice(&seal.hash());
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut c = Cursor::new(bytes);
        let stream = Stream::try_from(c.u8()?)?;
        let sealed = c.u8()?;
        let end = c.u32()?;
        let hash = c.array()?;
        c.end()?;
        let seal = match sealed {
            0 if hash == [0; 32] => None,
            1 => Some(Seal::new(end / PAGE as u32, hash)?),
            _ => return Err(invalid("invalid block file status or hash")),
        };
        let info = Self { stream, end, seal };
        info.check()?;
        Ok(info)
    }
}

/// Reference to a physical frame. `length` includes the header and table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Location {
    pub number: u64,
    pub offset: u32,
    pub length: u32,
    pub hash: [u8; 32],
}

impl Location {
    fn check(self) -> Result<()> {
        if self.number == 0
            || self.offset < PAGE as u32
            || !(MIN_FRAME..=MAX_FRAME).contains(&(self.length as usize))
            || self.offset > MAX_FILE_DATA - self.length
        {
            return Err(invalid("invalid block frame location"));
        }
        Ok(())
    }

    /// Check the pinned file and the actual prefix length before allocating.
    pub fn check_file(self, stream: Stream, info: FileInfo, first_frame: u32) -> Result<()> {
        self.check()?;
        info.check()?;
        if info.stream != stream
            || self.offset < first_frame
            || self.offset + self.length > info.end
        {
            return Err(invalid("frame outside committed block file"));
        }
        Ok(())
    }
}

/// `block_frames_v1`. The logical interval may shrink after a fork.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    pub stream: Stream,
    pub first: u32,
    pub last: u32,
    pub at: Location,
}

impl Applied {
    /// Lower bound for a stream and inclusive height. All real numbers are positive.
    pub fn seek(stream: Stream, height: u32) -> [u8; 17] {
        let mut bytes = [0; 17];
        bytes[0] = stream as u8;
        bytes[1..5].copy_from_slice(&height.to_be_bytes());
        bytes
    }

    fn check(self) -> Result<()> {
        if self.first == 0 || self.first > self.last {
            return Err(invalid("invalid applied block interval"));
        }
        self.at.check()
    }

    pub fn encode(self) -> Result<([u8; 17], [u8; 40])> {
        self.check()?;
        let mut key = Self::seek(self.stream, self.last);
        key[5..13].copy_from_slice(&self.at.number.to_be_bytes());
        key[13..].copy_from_slice(&self.at.offset.to_be_bytes());
        let mut value = [0; 40];
        value[..4].copy_from_slice(&self.first.to_le_bytes());
        value[4..8].copy_from_slice(&self.at.length.to_le_bytes());
        value[8..].copy_from_slice(&self.at.hash);
        Ok((key, value))
    }

    pub fn decode(key: &[u8], value: &[u8]) -> Result<Self> {
        let mut k = Cursor::new(key);
        let mut v = Cursor::new(value);
        let row = Self {
            stream: Stream::try_from(k.u8()?)?,
            last: u32::from_be_bytes(k.array()?),
            first: v.u32()?,
            at: Location {
                number: u64::from_be_bytes(k.array()?),
                offset: u32::from_be_bytes(k.array()?),
                length: v.u32()?,
                hash: v.array()?,
            },
        };
        k.end()?;
        v.end()?;
        row.check()?;
        Ok(row)
    }
}

/// A present `block_by_id_v1` row always overrides both other lookups.
/// Absence is represented by absence of a key, never by `Deleted`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ById {
    Deleted,
    Present {
        section: Section,
        frames: Vec<Location>,
    },
}

impl ById {
    fn check(section: Section, frames: &[Location]) -> Result<()> {
        Stream::for_kind(section.kind)?;
        if frames.is_empty() || frames.len() > section.length.max(1) as usize {
            return Err(invalid("invalid by-ID block frame count"));
        }
        for f in frames {
            f.check()?;
        }
        for pair in frames.windows(2) {
            let [a, b] = [pair[0], pair[1]];
            if a.number > b.number || (a.number == b.number && a.offset + a.length > b.offset) {
                return Err(invalid("overlapping or unordered block frame locations"));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let Self::Present { section, frames } = self else {
            return Ok(vec![0]);
        };
        Self::check(*section, frames)?;
        let mut out = vec![1, section.kind];
        out.extend_from_slice(&section.height.to_le_bytes());
        out.extend_from_slice(&section.length.to_le_bytes());
        put_var(&mut out, frames.len() as u64);
        for f in frames {
            out.extend_from_slice(&f.number.to_le_bytes());
            out.extend_from_slice(&f.offset.to_le_bytes());
            out.extend_from_slice(&f.length.to_le_bytes());
            out.extend_from_slice(&f.hash);
        }
        Ok(out)
    }

    pub fn decode(id: [u8; 32], value: &[u8]) -> Result<Self> {
        if value == [0] {
            return Ok(Self::Deleted);
        }
        let mut c = Cursor::new(value);
        c.expect(&[1])?;
        let section = Section {
            id,
            kind: c.u8()?,
            height: c.u32()?,
            length: c.u32()?,
        };
        let n = c.size(section.length.max(1) as usize)?;
        if n.checked_mul(48) != Some(c.left()) {
            return Err(invalid("by-ID block reference length mismatch"));
        }
        let mut frames = Vec::new();
        frames.try_reserve_exact(n).map_err(std::io::Error::other)?;
        for _ in 0..n {
            frames.push(Location {
                number: c.u64()?,
                offset: c.u32()?,
                length: c.u32()?,
                hash: c.array()?,
            });
        }
        Self::check(section, &frames)?;
        Ok(Self::Present { section, frames })
    }
}
