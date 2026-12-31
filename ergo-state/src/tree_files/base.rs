//! A checkpoint: every node of the tree at one record, sorted by id.
//!
//! ```text
//! page 0    header: what tree this is, up to which record
//! page 1..  blocks of whole 4 KiB pages, each with a checksum:
//!           crc32 u32 | count u16 | 0 u16 | count * (id u64, len u32) | nodes
//! then      index: count * (first id u64, page u32), then the end page u32
//! last 64   footer: where the index is, how many nodes, checksums
//! ```
//! All numbers are little-endian. A node is found with one read: the index of
//! first ids is in memory (12 bytes for about 27 nodes).

use std::fs::File;
use std::path::{Path, PathBuf};

use super::fs::{self, read_exact_at};
use super::{damaged, io_error, StoreId, TreeTip, FORMAT_VERSION, TIP_LEN};
use crate::store::StateError;

pub(super) const PAGE: usize = 4096;
const MAGIC: &[u8; 8] = b"ERGOTREE";
const FOOTER_MAGIC: &[u8; 8] = b"ERGOTEND";
const HEADER_LEN: usize = 8 + 4 + 16 + TIP_LEN;
const FOOTER_LEN: usize = 64;
const BLOCK_HEADER: usize = 8;
const ENTRY: usize = 12;
/// Pages read at once when the whole file is read in order.
const SCAN_PAGES: u32 = 256;
/// The writer waits for the disk each time it has written this much, so that
/// the end of the file does not hold up the journal.
const SYNC_BYTES: usize = 8 << 20;

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
}

/// Called each time some megabytes are on disk; an error ends the writing.
pub(super) type Progress<'a> = &'a mut dyn FnMut() -> Result<(), StateError>;

pub(crate) struct BaseWriter<'a> {
    file: File,
    path: PathBuf,
    out: Vec<u8>,
    /// Where `out` goes in the file.
    offset: u64,
    not_synced: usize,
    sync: bool,
    progress: Progress<'a>,
    entries: Vec<u8>,
    nodes: Vec<u8>,
    count: u16,
    first: u64,
    last: Option<u64>,
    first_ids: Vec<u64>,
    pages: Vec<u32>,
    next_page: u32,
    node_count: u64,
    tip: TreeTip,
}

impl<'a> BaseWriter<'a> {
    pub(super) fn create(
        path: &Path,
        id: &StoreId,
        tip: &TreeTip,
        sync: bool,
        progress: Progress<'a>,
    ) -> Result<Self, StateError> {
        let file = super::create_file(path)?;
        let mut header = vec![0; PAGE];
        header[..8].copy_from_slice(MAGIC);
        header[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        header[12..28].copy_from_slice(&id.0);
        header[28..HEADER_LEN].copy_from_slice(&tip.to_bytes());
        let crc = crc32fast::hash(&header[..HEADER_LEN]);
        header[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&crc.to_le_bytes());
        Ok(Self {
            file,
            path: path.to_path_buf(),
            out: header,
            offset: 0,
            not_synced: 0,
            sync,
            progress,
            entries: Vec::new(),
            nodes: Vec::new(),
            count: 0,
            first: 0,
            last: None,
            first_ids: Vec::new(),
            pages: Vec::new(),
            next_page: 1,
            node_count: 0,
            tip: *tip,
        })
    }

    /// Add a node. Ids must grow.
    pub(crate) fn push(&mut self, id: u64, node: &[u8]) -> Result<(), StateError> {
        if self.last.is_some_and(|last| last >= id) {
            return Err(StateError::InternalInvariant {
                what: "state tree checkpoint: node ids do not grow",
            });
        }
        let used = BLOCK_HEADER + self.entries.len() + self.nodes.len();
        if self.count > 0 && used + ENTRY + node.len() > PAGE {
            self.end_block()?;
        }
        if self.count == 0 {
            self.first = id;
        }
        let len = u32::try_from(node.len()).map_err(|_| StateError::InternalInvariant {
            what: "state tree checkpoint: a node is too large",
        })?;
        self.entries.extend_from_slice(&id.to_le_bytes());
        self.entries.extend_from_slice(&len.to_le_bytes());
        self.nodes.extend_from_slice(node);
        self.count += 1;
        self.last = Some(id);
        self.node_count += 1;
        Ok(())
    }

    fn end_block(&mut self) -> Result<(), StateError> {
        let start = self.out.len();
        self.out.extend_from_slice(&[0; 4]);
        self.out.extend_from_slice(&self.count.to_le_bytes());
        self.out.extend_from_slice(&[0; 2]);
        self.out.append(&mut self.entries);
        self.out.append(&mut self.nodes);
        let pages = (self.out.len() - start).div_ceil(PAGE);
        self.out.resize(start + pages * PAGE, 0);
        let crc = crc32fast::hash(&self.out[start + 4..]);
        self.out[start..start + 4].copy_from_slice(&crc.to_le_bytes());
        self.first_ids.push(self.first);
        self.pages.push(self.next_page);
        self.next_page = u32::try_from(pages)
            .ok()
            .and_then(|pages| self.next_page.checked_add(pages))
            .ok_or(StateError::InternalInvariant {
                what: "state tree checkpoint: the file is too large",
            })?;
        self.count = 0;
        if self.out.len() >= 1 << 20 {
            self.write_out()?;
        }
        Ok(())
    }

    fn write_out(&mut self) -> Result<(), StateError> {
        let failed = |error| io_error(&self.path, "write", error);
        fs::write_all_at(&self.file, &self.path, &self.out, self.offset).map_err(failed)?;
        self.offset += self.out.len() as u64;
        self.not_synced += self.out.len();
        self.out.clear();
        if self.not_synced >= SYNC_BYTES {
            if self.sync {
                fs::sync_data(&self.file, &self.path).map_err(failed)?;
            }
            self.not_synced = 0;
            (self.progress)()?;
        }
        Ok(())
    }

    /// Write the rest and wait for the disk.
    pub(super) fn finish(mut self) -> Result<Base, StateError> {
        if self.count > 0 {
            self.end_block()?;
        }
        self.pages.push(self.next_page);
        self.write_out()?;
        let mut index = Vec::with_capacity(self.first_ids.len() * ENTRY + 4);
        for (first, page) in self.first_ids.iter().zip(&self.pages) {
            index.extend_from_slice(&first.to_le_bytes());
            index.extend_from_slice(&page.to_le_bytes());
        }
        index.extend_from_slice(&self.next_page.to_le_bytes());
        let mut footer = [0; FOOTER_LEN];
        footer[..8].copy_from_slice(FOOTER_MAGIC);
        footer[8..16].copy_from_slice(&(self.first_ids.len() as u64).to_le_bytes());
        footer[16..24].copy_from_slice(&self.node_count.to_le_bytes());
        footer[24..32].copy_from_slice(&self.tip.seq.to_le_bytes());
        footer[40..44].copy_from_slice(&crc32fast::hash(&index).to_le_bytes());
        let crc = crc32fast::hash(&footer[..FOOTER_LEN - 4]);
        footer[FOOTER_LEN - 4..].copy_from_slice(&crc.to_le_bytes());
        index.extend_from_slice(&footer);
        self.out = index;
        self.write_out()?;
        if self.sync {
            fs::sync(&self.file, &self.path)
                .map_err(|error| io_error(&self.path, "sync", error))?;
        }
        self.first_ids.shrink_to_fit();
        self.pages.shrink_to_fit();
        Ok(Base {
            file: File::open(&self.path).map_err(|error| io_error(&self.path, "open", error))?,
            path: self.path,
            tip: self.tip,
            first_ids: self.first_ids,
            pages: self.pages,
            node_count: self.node_count,
        })
    }
}

#[derive(Debug)]
pub(super) struct Base {
    file: File,
    pub path: PathBuf,
    pub tip: TreeTip,
    first_ids: Vec<u64>,
    /// First page of each block, then the page after the last one.
    pages: Vec<u32>,
    pub node_count: u64,
}

impl Base {
    pub fn open(path: &Path, id: &StoreId) -> Result<Self, StateError> {
        let file = File::open(path).map_err(|error| io_error(path, "open", error))?;
        let len = file
            .metadata()
            .map_err(|error| io_error(path, "open", error))?
            .len();
        let short = || damaged(path, "the checkpoint is cut off");
        if len < (PAGE + FOOTER_LEN + 4) as u64 {
            return Err(short());
        }
        let read = |buffer: &mut [u8], at: u64| {
            read_exact_at(&file, buffer, at).map_err(|error| io_error(path, "read", error))
        };
        let mut header = [0; HEADER_LEN + 4];
        read(&mut header, 0)?;
        super::check_file_header(path, &header, MAGIC, id)?;
        let tip = TreeTip::from_bytes(&header[28..HEADER_LEN]);

        let mut footer = [0; FOOTER_LEN];
        read(&mut footer, len - FOOTER_LEN as u64)?;
        if &footer[..8] != FOOTER_MAGIC
            || crc32fast::hash(&footer[..FOOTER_LEN - 4]) != u32_at(&footer, FOOTER_LEN - 4)
            || u64_at(&footer, 24) != tip.seq
        {
            return Err(damaged(path, "the end of the checkpoint does not match"));
        }
        let blocks = u64_at(&footer, 8);
        let index_len = blocks
            .checked_mul(ENTRY as u64)
            .and_then(|bytes| bytes.checked_add(4))
            .filter(|bytes| *bytes <= len - (PAGE + FOOTER_LEN) as u64)
            .ok_or_else(short)?;
        let mut index = vec![0; index_len as usize];
        let index_at = len - FOOTER_LEN as u64 - index_len;
        read(&mut index, index_at)?;
        if crc32fast::hash(&index) != u32_at(&footer, 40) {
            return Err(damaged(path, "the index of the checkpoint does not match"));
        }
        let mut first_ids = Vec::with_capacity(blocks as usize);
        let mut pages = Vec::with_capacity(blocks as usize + 1);
        for entry in index[..index.len() - 4].as_chunks::<ENTRY>().0 {
            first_ids.push(u64_at(entry, 0));
            pages.push(u32_at(entry, 8));
        }
        pages.push(u32_at(&index, index.len() - 4));
        let grows = pages.is_sorted_by(|a, b| a < b) && first_ids.is_sorted_by(|a, b| a < b);
        let node_count = u64_at(&footer, 16);
        if pages[0] != 1
            || !grows
            || u64::from(*pages.last().expect("one page")) * PAGE as u64 != index_at
            || node_count > index_at / ENTRY as u64
        {
            return Err(damaged(path, "the index of the checkpoint makes no sense"));
        }
        Ok(Self {
            file,
            path: path.to_path_buf(),
            tip,
            first_ids,
            pages,
            node_count,
        })
    }

    pub fn blocks(&self) -> usize {
        self.first_ids.len()
    }

    pub fn bytes(&self) -> u64 {
        u64::from(*self.pages.last().expect("one page")) * PAGE as u64
    }

    fn check_block(&self, block: usize, bytes: &[u8]) -> Result<(), StateError> {
        if crc32fast::hash(&bytes[4..]) == u32_at(bytes, 0) {
            return Ok(());
        }
        Err(damaged(
            &self.path,
            format!(
                "the block at byte {} does not match its checksum",
                u64::from(self.pages[block]) * PAGE as u64
            ),
        ))
    }

    /// The nodes of a block, after its checksum has been checked. Lengths that
    /// do not fit are an error all the same.
    fn nodes<'a>(
        &self,
        block: usize,
        bytes: &'a [u8],
    ) -> Result<impl Iterator<Item = (u64, &'a [u8])>, StateError> {
        let count = usize::from(u16::from_le_bytes([bytes[4], bytes[5]]));
        let start = BLOCK_HEADER + count * ENTRY;
        let entries = bytes
            .get(BLOCK_HEADER..start)
            .unwrap_or_default()
            .as_chunks::<ENTRY>()
            .0;
        let len: u64 = entries.iter().map(|e| u64::from(u32_at(e, 8))).sum();
        let ids = || entries.iter().map(|entry| u64_at(entry, 0));
        let next = self.first_ids.get(block + 1);
        let in_order = ids().next() == Some(self.first_ids[block])
            && ids().is_sorted_by(|a, b| a < b)
            && next.is_none_or(|next| ids().next_back() < Some(*next));
        if entries.len() != count || start as u64 + len > bytes.len() as u64 || !in_order {
            return Err(damaged(
                &self.path,
                format!(
                    "the nodes at byte {} do not fit their block or its place",
                    u64::from(self.pages[block]) * PAGE as u64
                ),
            ));
        }
        let mut at = start;
        Ok(entries.iter().map(move |entry| {
            let start = at;
            at += u32_at(entry, 8) as usize;
            (u64_at(entry, 0), &bytes[start..at])
        }))
    }

    pub fn get(&self, id: u64) -> Result<Option<Vec<u8>>, StateError> {
        let Some(block) = self
            .first_ids
            .partition_point(|first| *first <= id)
            .checked_sub(1)
        else {
            return Ok(None);
        };
        let pages = (self.pages[block + 1] - self.pages[block]) as usize;
        let mut bytes = vec![0; pages * PAGE];
        read_exact_at(
            &self.file,
            &mut bytes,
            u64::from(self.pages[block]) * PAGE as u64,
        )
        .map_err(|error| io_error(&self.path, "read", error))?;
        self.check_block(block, &bytes)?;
        let found = self
            .nodes(block, &bytes)?
            .find(|(found, _)| *found == id)
            .map(|(_, node)| node.to_vec());
        Ok(found)
    }

    /// Visit the nodes of these blocks in the order of their ids.
    pub fn scan(
        &self,
        blocks: std::ops::Range<usize>,
        mut visit: impl FnMut(u64, &[u8]) -> Result<(), StateError>,
    ) -> Result<(), StateError> {
        let mut bytes = Vec::new();
        let mut from = blocks.start;
        while from < blocks.end {
            let start = self.pages[from];
            let mut to = from + 1;
            while to < blocks.end && self.pages[to + 1] - start <= SCAN_PAGES {
                to += 1;
            }
            bytes.resize((self.pages[to] - start) as usize * PAGE, 0);
            read_exact_at(&self.file, &mut bytes, u64::from(start) * PAGE as u64)
                .map_err(|error| io_error(&self.path, "read", error))?;
            for block in from..to {
                let at = |page: u32| (page - start) as usize * PAGE;
                let block_bytes = &bytes[at(self.pages[block])..at(self.pages[block + 1])];
                self.check_block(block, block_bytes)?;
                for (id, node) in self.nodes(block, block_bytes)? {
                    visit(id, node)?;
                }
            }
            from = to;
        }
        Ok(())
    }
}
