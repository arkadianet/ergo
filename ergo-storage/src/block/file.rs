//! A page boundary separates the last durable write from any later writes.
//! The file stores no mutable end pointer. Only the caller's catalog can
//! decide which version of the file survived a crash.

use super::{
    catalog::{FileInfo, Location},
    Decoder, Dictionary, Frame, Packed, Part, Stream, HEADER, MAX_FILE_DATA,
};
use crate::{fs, hash, invalid, seal::Seal, PAGE};
use std::fs::{File, OpenOptions};
use std::io::Result;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const PAGE_LEN: u32 = PAGE as u32;

/// A handle pins the physical file. Every read additionally needs the
/// descriptor from its own transaction, even while the file is growing.
pub struct BlockFile {
    file: File,
    path: PathBuf,
    number: u64,
    stream: Stream,
    start: u32,
}

impl BlockFile {
    /// Open read-only, validating this file's entire dictionary copy.
    pub fn open(
        dir: &Path,
        store: [u8; 16],
        number: u64,
        stream: Stream,
        dict: &Dictionary,
    ) -> Result<Self> {
        Self::access(dir, store, number, stream, dict, false)
    }

    fn access(
        dir: &Path,
        store: [u8; 16],
        number: u64,
        stream: Stream,
        dict: &Dictionary,
        write: bool,
    ) -> Result<Self> {
        let path = dir.join(stream.name(number));
        let file = OpenOptions::new().read(true).write(write).open(&path)?;
        dict.verify_copy(&file, store, stream, number)?;
        Ok(Self {
            file,
            path,
            number,
            stream,
            start: dict.first_frame(),
        })
    }

    pub fn number(&self) -> u64 {
        self.number
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn stream(&self) -> Stream {
        self.stream
    }

    fn check(&self, info: FileInfo) -> Result<()> {
        info.check()?;
        if self.stream != info.stream || info.end < self.start {
            return Err(invalid("block file and catalog disagree"));
        }
        Ok(())
    }

    /// Check the durable prefix without modifying the file. Active ends in
    /// the live, light-commit view need not have their padding yet.
    pub fn check_recovered(&self, info: FileInfo) -> Result<()> {
        self.check(info)?;
        if let Some(seal) = info.seal {
            return seal.check_len(&self.file);
        }
        let padded = info.end.next_multiple_of(PAGE_LEN);
        if self.file.metadata()?.len() < u64::from(padded) {
            return Err(invalid("short durable block file"));
        }
        self.check_gap(info.end, padded)
    }

    fn check_gap(&self, at: u32, end: u32) -> Result<()> {
        let mut buf = [0; PAGE];
        let gap = &mut buf[..(end - at) as usize];
        fs::read_exact_at(&self.file, gap, u64::from(at))?;
        if gap.iter().any(|b| *b != 0) {
            return Err(invalid("nonzero bytes in block file padding"));
        }
        Ok(())
    }

    /// A query checks both CRCs. Read-back, inspection and repair also
    /// compare the hash with the independent location in the catalog.
    pub fn read(
        &self,
        info: FileInfo,
        at: Location,
        decoder: &mut Decoder<'_>,
        verify_hash: bool,
    ) -> Result<Frame> {
        decoder.decode(self.stream, &self.load(info, at, verify_hash)?)
    }

    /// Read a frame once. The predicate only sees checked descriptors.
    /// Read-back and repair must use the unconditional, hash-checked path.
    pub fn read_if(
        &self,
        info: FileInfo,
        at: Location,
        decoder: &mut Decoder<'_>,
        needed: impl FnOnce(&[Part]) -> bool,
    ) -> Result<super::ReadFrame> {
        decoder.select(self.stream, &self.load(info, at, false)?, needed)
    }

    /// Check presence without decoding the payload. Verify the entire
    /// encoded frame against the catalog before trusting its part table.
    pub fn read_parts(&self, info: FileInfo, at: Location) -> Result<Vec<Part>> {
        Frame::checked_parts(self.stream, &self.load(info, at, true)?)
    }

    fn load(&self, info: FileInfo, at: Location, verify_hash: bool) -> Result<Vec<u8>> {
        if self.number != at.number {
            return Err(invalid("wrong block file number for frame"));
        }
        at.check_file(self.stream, info, self.start)?;
        let mut buf = vec![0; at.length as usize];
        fs::read_exact_at(&self.file, &mut buf, u64::from(at.offset))?;
        if verify_hash && hash(&buf) != at.hash {
            return Err(invalid("block frame catalog hash mismatch"));
        }
        Ok(buf)
    }

    /// Inspect all frames, including those only partly reachable after
    /// pruning or rollback. On success the caller can compare the reported
    /// locations with every surviving catalog reference.
    pub fn inspect(
        &self,
        info: FileInfo,
        decoder: &mut Decoder<'_>,
        mut visit: impl FnMut(Location, &Frame) -> Result<()>,
    ) -> Result<()> {
        self.inspect_with_prefix(info, decoder, |at, frame, _| visit(at, frame))
    }

    /// Supply the exact header and descriptors for an active recovery
    /// record, reusing the bytes that were already read for inspection.
    pub fn inspect_with_prefix(
        &self,
        info: FileInfo,
        decoder: &mut Decoder<'_>,
        mut visit: impl FnMut(Location, &Frame, &[u8]) -> Result<()>,
    ) -> Result<()> {
        self.check(info)?;
        if let Some(seal) = info.seal {
            seal.verify(&self.file)?;
        }
        let mut offset = self.start;
        let mut bytes = Vec::new();
        while offset < info.end {
            let mut prefix = [0; HEADER];
            let n = HEADER.min((info.end - offset) as usize);
            fs::read_exact_at(&self.file, &mut prefix[..n], u64::from(offset))?;
            if prefix[0] == 0 {
                let next = offset.next_multiple_of(PAGE_LEN);
                if next == offset || next > info.end || (next == info.end && info.seal.is_none()) {
                    return Err(invalid("invalid block frame padding boundary"));
                }
                self.check_gap(offset, next)?;
                offset = next;
                continue;
            }
            let length = Frame::encoded_len(self.stream, &prefix[..n])? as u32;
            if length > info.end - offset {
                return Err(invalid("frame beyond catalog end"));
            }
            bytes.resize(length as usize, 0);
            bytes[..HEADER].copy_from_slice(&prefix);
            fs::read_exact_at(
                &self.file,
                &mut bytes[HEADER..],
                u64::from(offset) + HEADER as u64,
            )?;
            let frame = decoder.decode(self.stream, &bytes)?;
            let location = Location {
                number: self.number,
                offset,
                length,
                hash: hash(&bytes),
            };
            visit(
                location,
                &frame,
                super::frame::recovery_prefix(self.stream, &bytes)?,
            )?;
            offset += length;
        }
        Ok(())
    }
}

/// A single writer for one active file. The owner serializes all operations
/// with the database writer. An I/O error poisons this writer until restart.
pub struct ActiveFile {
    handle: Arc<BlockFile>,
    end: u32,
    cursor: u32,
    new: bool,
    dirty: bool,
    stopped: bool,
}

impl ActiveFile {
    /// The directory itself must already be durable. Refuse to overwrite
    /// an existing file, including one left by an abandoned transaction.
    pub fn create(
        dir: &Path,
        store: [u8; 16],
        number: u64,
        stream: Stream,
        dict: &Dictionary,
    ) -> Result<Self> {
        let prefix = dict.prefix(store, stream, number)?;
        let path = dir.join(stream.name(number));
        let file = fs::create_new(&path)?;
        if let Err(e) = fs::write_all_at(&file, &path, &prefix, 0)
            .and_then(|_| dict.verify_copy(&file, store, stream, number))
        {
            // Only this successful create_new owns the path. If cleanup
            // also fails, startup reclaims the uncommitted file.
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(e);
        }
        let start = dict.first_frame();
        let handle = Arc::new(BlockFile {
            file,
            path,
            number,
            stream,
            start,
        });
        Ok(Self {
            handle,
            end: start,
            cursor: start,
            new: true,
            dirty: true,
            stopped: false,
        })
    }

    /// Only on exclusive recovery, before a store starts serving requests.
    /// Discard a possible later append or abandoned seal, leaving the full
    /// final page of the committed version untouched.
    pub fn resume(
        dir: &Path,
        store: [u8; 16],
        number: u64,
        info: FileInfo,
        dict: &Dictionary,
    ) -> Result<Self> {
        if info.seal.is_some() {
            return Err(invalid("attempt to append to a sealed block file"));
        }
        let handle = Arc::new(BlockFile::access(
            dir,
            store,
            number,
            info.stream,
            dict,
            true,
        )?);
        handle.check_recovered(info)?;
        let cursor = info.end.next_multiple_of(PAGE_LEN);
        let dirty = handle.file.metadata()?.len() > u64::from(cursor);
        if dirty {
            fs::set_len(&handle.file, &handle.path, u64::from(cursor))?;
        }
        Ok(Self {
            handle,
            end: info.end,
            cursor,
            new: false,
            dirty,
            stopped: false,
        })
    }

    pub fn reader(&self) -> Arc<BlockFile> {
        self.handle.clone()
    }

    pub fn info(&self) -> FileInfo {
        FileInfo {
            stream: self.handle.stream,
            end: self.end,
            seal: None,
        }
    }

    pub fn ensure_writable(&self) -> Result<()> {
        if self.stopped {
            return Err(std::io::Error::other(
                "block file stopped after a write failure",
            ));
        }
        Ok(())
    }

    /// None means seal this file and retry the complete frame in a new one.
    pub fn append(&mut self, packed: &Packed) -> Result<Option<Location>> {
        self.ensure_writable()?;
        let handle = &self.handle;
        if packed.stream != handle.stream
            || Frame::encoded_len(handle.stream, &packed.bytes)? != packed.bytes.len()
        {
            return Err(invalid("invalid frame passed to block writer"));
        }
        let length = packed.bytes.len() as u32;
        if length > MAX_FILE_DATA - self.cursor {
            return Ok(None);
        }
        let at = Location {
            number: handle.number,
            offset: self.cursor,
            length,
            hash: packed.hash,
        };
        self.stopped = true;
        fs::write_all_at(
            &handle.file,
            &handle.path,
            &packed.bytes,
            u64::from(at.offset),
        )?;
        self.cursor += length;
        self.end = self.cursor;
        self.dirty = true;
        self.stopped = false;
        Ok(Some(at))
    }

    fn pad(&mut self) -> Result<()> {
        let h = &self.handle;
        let padded = self.cursor.next_multiple_of(PAGE_LEN);
        if self.cursor != padded {
            let gap = &[0; PAGE][..(padded - self.cursor) as usize];
            fs::write_all_at(&h.file, &h.path, gap, u64::from(self.cursor))?;
            self.cursor = padded;
        }
        Ok(())
    }

    fn persist(&mut self) -> Result<()> {
        let h = &self.handle;
        fs::sync_data(&h.file, &h.path)?;
        if self.new {
            fs::sync_dir(h.path.parent().expect("block file has a directory"))?;
            self.new = false;
        }
        self.dirty = false;
        self.stopped = false;
        Ok(())
    }

    /// Prepare for a durable commit. Never write the last page again.
    pub fn sync(&mut self) -> Result<()> {
        self.ensure_writable()?;
        if self.dirty {
            self.stopped = true;
            self.pad()?;
            self.persist()?;
        }
        Ok(())
    }

    /// Finish this file once. Even when an enclosing transaction is light,
    /// its next durable successor need only sync the new active file.
    #[cfg(test)]
    pub(super) fn seal(self) -> Result<FileInfo> {
        self.seal_checked(|_| Ok(()))
    }

    /// Validate active frame hashes in the same pass that computes parity.
    pub fn seal_checked(mut self, check: impl FnMut(&[u8]) -> Result<()>) -> Result<FileInfo> {
        self.ensure_writable()?;
        self.pad()?;
        let h = &self.handle;
        let seal = Seal::append_checked(&h.file, &h.path, self.cursor / PAGE_LEN, check)?;
        self.persist()?;
        Ok(FileInfo {
            stream: self.handle.stream,
            end: self.cursor,
            seal: Some(seal),
        })
    }
}
