//! Protection for an immutable sequence of pages.
//!
//! A caller publishes the returned page count and digest outside the file.
//! This lets us reject a plausible but wrong reconstruction, even if it
//! happens to satisfy every internal checksum.

use crate::{finish, fs, hasher, invalid, PAGE};
use std::fs::File;
use std::io::{self, Result};
use std::path::Path;

const MAX_PAGES: u32 = 1 << 28;
const GROUP: u32 = 16_384;
const STRANDS: u32 = 64;
const CHUNK: usize = 256 * PAGE;

/// The independently published identity of a file including its parity bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Seal {
    pages: u32,
    hash: [u8; 32],
}

impl Seal {
    /// Decode an external descriptor without trusting its size.
    pub fn new(pages: u32, hash: [u8; 32]) -> Result<Self> {
        if !(1..=MAX_PAGES).contains(&pages) {
            return Err(invalid("invalid sealed file page count"));
        }
        Ok(Self { pages, hash })
    }

    /// Data pages, excluding checksums and parity.
    pub fn pages(self) -> u32 {
        self.pages
    }

    /// Hash of every byte in the finished file.
    pub fn hash(self) -> [u8; 32] {
        self.hash
    }

    /// Exclusive end of the data pages.
    pub fn data_len(self) -> u64 {
        u64::from(self.pages) * PAGE as u64
    }

    fn parity_start(self) -> u64 {
        self.data_len() + u64::from(self.pages) * 4
    }

    /// Exact expected length, including checksums and parity.
    pub fn file_len(self) -> u64 {
        self.parity_start() + u64::from(self.pages.div_ceil(STRANDS)) * PAGE as u64
    }

    fn groups(self) -> impl Iterator<Item = Group> {
        (0..self.pages).step_by(GROUP as usize).map(move |start| {
            let n = (self.pages - start).min(GROUP);
            Group {
                at: u64::from(start) * PAGE as u64,
                count: n as usize,
                sums: self.data_len() + u64::from(start) * 4,
                parity: self.parity_start() + u64::from(start / STRANDS) * PAGE as u64,
                width: n.div_ceil(STRANDS) as usize,
            }
        })
    }

    /// Only check the size. Normal reads also check the page or frame CRC.
    pub fn check_len(self, file: &File) -> Result<()> {
        if file.metadata()?.len() != self.file_len() {
            return Err(invalid("sealed file length differs from its descriptor"));
        }
        Ok(())
    }

    /// Append checksums and parity to a private, page-aligned file.
    /// The writer is still responsible for syncing before publication.
    pub fn append(file: &File, path: &Path, pages: u32) -> Result<Self> {
        Self::append_checked(file, path, pages, |_| Ok(()))
    }

    pub(crate) fn append_checked(
        file: &File,
        path: &Path,
        pages: u32,
        mut check: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<Self> {
        let mut seal = Self::new(pages, [0; 32])?;
        if file.metadata()?.len() != seal.data_len() {
            return Err(invalid("wrong length before sealing"));
        }
        let mut state = hasher();
        let mut expected_sums = hasher();
        let mut expected_parity = hasher();
        for group in seal.groups() {
            let mut sums = Vec::with_capacity(group.count * 4);
            let mut parity = vec![0; group.width * PAGE];
            group.for_each(file, |n, page| {
                check(page)?;
                state.update(page);
                sums.extend_from_slice(&crc32fast::hash(page).to_le_bytes());
                xor(group.lane(&mut parity, n), page);
                Ok(())
            })?;
            expected_sums.update(&sums);
            expected_parity.update(&parity);
            fs::write_all_at(file, path, &sums, group.sums)?;
            fs::write_all_at(file, path, &parity, group.parity)?;
        }
        seal.check_len(file)?;
        // The two streams need to appear consecutively in the file hash.
        // Check the read-back against what was sent, so a damaged footer
        // cannot become the published reference.
        for (begin, end, expected) in [
            (seal.data_len(), seal.parity_start(), expected_sums),
            (seal.parity_start(), seal.file_len(), expected_parity),
        ] {
            let mut seen = hasher();
            visit(file, begin, end, |_, bytes| {
                state.update(bytes);
                seen.update(bytes);
                Ok(())
            })?;
            if finish(seen) != finish(expected) {
                return Err(invalid("seal failed read-back"));
            }
        }
        seal.hash = finish(state);
        Ok(seal)
    }

    /// Full read-back against a trusted descriptor. I/O failures propagate.
    pub fn verify(self, file: &File) -> Result<()> {
        self.check_len(file)?;
        let mut state = hasher();
        visit(file, 0, self.file_len(), |_, bytes| {
            state.update(bytes);
            Ok(())
        })?;
        if finish(state) != self.hash {
            return Err(invalid("sealed file hash mismatch"));
        }
        Ok(())
    }

    /// Reconstruct a separate file, sync it, then verify every byte.
    ///
    /// The caller can publish the result by rename followed by directory
    /// sync. The old file remains open and untouched. An existing destination
    /// is never overwritten. The caller decides whether to fetch a replacement
    /// or rebuild when damage exceeds the available redundancy.
    pub fn repair_to(self, source: &File, path: &Path) -> Result<()> {
        let len = source.metadata()?.len();
        if len < self.data_len() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let output = fs::create_new(path)?;
        let result = (|| {
            // Recreate parity and the CRC table from intact data first. A
            // broken table can implicate perfectly good data pages.
            let mut chunk = vec![0; self.data_len().min(CHUNK as u64) as usize];
            for group in self.groups() {
                group.copy_data(source, &output, path, &mut chunk)?;
            }
            drop(chunk);
            if Self::append(&output, path, self.pages)? != self {
                if len < self.file_len() {
                    return Err(invalid("damaged data and truncated seal"));
                }
                for group in self.groups() {
                    group.repair(source, &output, path)?;
                }
                fs::set_len(&output, path, self.data_len())?;
                if Self::append(&output, path, self.pages)? != self {
                    return Err(invalid("repair did not restore the published hash"));
                }
            }
            fs::sync(&output, path)?;
            self.verify(&output)
        })();
        drop(output);
        if result.is_err() {
            let _ = fs::remove_file(path);
        }
        result
    }
}

struct Group {
    at: u64,
    count: usize,
    sums: u64,
    parity: u64,
    width: usize,
}

impl Group {
    fn lane<'a>(&self, parity: &'a mut [u8], page: usize) -> &'a mut [u8] {
        let offset = page % self.width * PAGE;
        &mut parity[offset..offset + PAGE]
    }

    fn for_each(
        &self,
        file: &File,
        mut use_page: impl FnMut(usize, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let end = self.at + (self.count * PAGE) as u64;
        visit(file, self.at, end, |at, bytes| {
            let n = (at - self.at) as usize / PAGE;
            let (pages, tail) = bytes.as_chunks::<PAGE>();
            debug_assert!(tail.is_empty());
            for (i, page) in pages.iter().enumerate() {
                use_page(n + i, page)?;
            }
            Ok(())
        })
    }

    /// Keep the sequential read path until the device reports an
    /// error. Retry each page of that chunk, including any partial read.
    /// Bound the erasure map to one parity group.
    fn copy_data(&self, source: &File, output: &File, path: &Path, chunk: &mut [u8]) -> Result<()> {
        let mut missing = vec![None; self.width];
        for start in (0..self.count).step_by(CHUNK / PAGE) {
            let at = self.at + (start * PAGE) as u64;
            let bytes = &mut chunk[..((self.count - start) * PAGE).min(CHUNK)];
            if fs::read_exact_at(source, bytes, at).is_err() {
                for (i, page) in bytes.as_chunks_mut::<PAGE>().0.iter_mut().enumerate() {
                    if let Err(error) = fs::read_exact_at(source, page, at + (i * PAGE) as u64) {
                        let n = start + i;
                        if missing[n % self.width].replace(n).is_some() {
                            return Err(error);
                        }
                        page.fill(0);
                    }
                }
            }
            fs::write_all_at(output, path, bytes, at)?;
        }
        self.restore(source, output, path, &missing)
    }

    /// After a hash mismatch, locate readable but damaged data. Use the
    /// private copy so a sector already reconstructed stays readable.
    fn repair(&self, source: &File, output: &File, path: &Path) -> Result<()> {
        let mut sums = vec![0; self.count * 4];
        fs::read_exact_at(source, &mut sums, self.sums)?;
        let mut bad = vec![None; self.width];
        let mut unrecoverable = false;
        self.for_each(output, |n, page| {
            if crc32fast::hash(page).to_le_bytes() != sums[4 * n..4 * n + 4]
                && bad[n % self.width].replace(n).is_some()
            {
                unrecoverable = true;
            }
            Ok(())
        })?;
        if unrecoverable {
            return Err(invalid("multiple damaged pages in one parity lane"));
        }
        self.restore(source, output, path, &bad)
    }

    fn restore(
        &self,
        source: &File,
        output: &File,
        path: &Path,
        bad: &[Option<usize>],
    ) -> Result<()> {
        if bad.iter().all(Option::is_none) {
            return Ok(());
        }
        let mut parity = vec![0; self.width * PAGE];
        // Another lane's parity may be unreadable. The new footer will
        // be recomputed from fully restored data and checked by hash.
        for &n in bad.iter().flatten() {
            fs::read_exact_at(
                source,
                self.lane(&mut parity, n),
                self.parity + ((n % self.width) * PAGE) as u64,
            )?;
        }
        self.for_each(output, |n, page| {
            if bad[n % self.width].is_some_and(|missing| missing != n) {
                xor(self.lane(&mut parity, n), page);
            }
            Ok(())
        })?;
        for &n in bad.iter().flatten() {
            let at = self.at + (n * PAGE) as u64;
            fs::write_all_at(output, path, self.lane(&mut parity, n), at)?;
        }
        Ok(())
    }
}

fn visit(
    file: &File,
    mut at: u64,
    end: u64,
    mut chunk: impl FnMut(u64, &[u8]) -> Result<()>,
) -> Result<()> {
    let mut buf = vec![0; (end - at).min(CHUNK as u64) as usize];
    while at < end {
        let n = (end - at).min(buf.len() as u64) as usize;
        fs::read_exact_at(file, &mut buf[..n], at)?;
        chunk(at, &buf[..n])?;
        at += n as u64;
    }
    Ok(())
}

fn xor(out: &mut [u8], data: &[u8]) {
    debug_assert_eq!(out.len(), PAGE);
    debug_assert_eq!(data.len(), PAGE);
    for (x, &y) in out.iter_mut().zip(data) {
        *x ^= y;
    }
}

#[cfg(test)]
mod tests;
