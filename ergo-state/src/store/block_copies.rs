//! Removal of the stored sections of duplicate blocks.
//!
//! They are kept while the node could still switch to the block and are of no
//! use below the rollback window. Other blocks beside the chain are kept.

use std::time::{Duration, Instant};

use ergo_ser::autolykos::AutolykosSolution;
use ergo_ser::header::Header;
use ergo_ser::modifier_id::ExpectedSections;
use redb::ReadableDatabase;

use super::{
    read_height_index_ids, StateError, StateStore, BLOCK_SECTIONS, CHAIN_INDEX, HEADERS,
    HEADERS_BY_HEIGHT, MODIFIER_TYPE_INDEX,
};

/// Heights one call looks at.
const HEIGHTS_PER_CALL: u32 = 100;

/// Pause after a failed removal.
const RETRY_AFTER: Duration = Duration::from_secs(600);

/// Position of the removal, for this session. A new session starts at the
/// lowest height the node can roll back to.
#[derive(Debug, Default)]
pub(super) struct CopyRemoval {
    next: Option<u32>,
    retry_at: Option<Instant>,
}

/// Whether `other` repeats `block`.
fn is_copy(block: &Header, other: &Header) -> bool {
    let (AutolykosSolution::V2 { nonce, .. }, AutolykosSolution::V2 { pk, nonce: same }) =
        (&block.solution, &other.solution)
    else {
        return false;
    };
    nonce == same && {
        let mut rekeyed = block.clone();
        rekeyed.solution = AutolykosSolution::V2 {
            pk: *pk,
            nonce: *nonce,
        };
        rekeyed == *other
    }
}

impl StateStore {
    /// Remove the sections of duplicate blocks the node can no longer switch to,
    /// for a few heights per call, and return how many were removed. The
    /// headers stay.
    pub fn remove_block_copies(&mut self) -> Result<usize, StateError> {
        let now = Instant::now();
        if self.copy_removal.retry_at.is_some_and(|at| now < at) {
            return Ok(0);
        }
        let result = self.remove_block_copies_inner();
        self.copy_removal.retry_at = result.is_err().then(|| now + RETRY_AFTER);
        result
    }

    fn remove_block_copies_inner(&mut self) -> Result<usize, StateError> {
        // The block at the floor stays applied whatever happens above it.
        let end = self.reorg_floor()?;
        let start = *self.copy_removal.next.get_or_insert(end);
        if start >= end {
            return Ok(0);
        }
        let next = end.min(start.saturating_add(HEIGHTS_PER_CALL));
        let mut found: Vec<[u8; 32]> = Vec::new();
        {
            let read_txn = self.db.begin_read()?;
            let index = read_txn.open_table(HEADERS_BY_HEIGHT)?;
            let applied = read_txn.open_table(CHAIN_INDEX)?;
            let headers = read_txn.open_table(HEADERS)?;
            let sections = match read_txn.open_table(BLOCK_SECTIONS) {
                Ok(table) => table,
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
                Err(e) => return Err(e.into()),
            };
            let header = |id: &[u8]| -> Result<Option<Header>, StateError> {
                Ok(headers.get(id)?.and_then(|row| {
                    let mut r = ergo_primitives::reader::VlqReader::new(row.value());
                    ergo_ser::header::read_header(&mut r).ok()
                }))
            };
            for height in start..next {
                let ids = read_height_index_ids(&index, height)?;
                if ids.len() < 2 {
                    continue;
                }
                let Some(block_id) = applied.get(u64::from(height))? else {
                    continue;
                };
                let Some(block) = header(block_id.value())? else {
                    continue;
                };
                for id in ids.iter().filter(|id| id.as_slice() != block_id.value()) {
                    let Some(other) = header(id)?.filter(|other| is_copy(&block, other)) else {
                        continue;
                    };
                    let expected = ExpectedSections::from_header(
                        id,
                        other.transactions_root.as_bytes(),
                        other.extension_root.as_bytes(),
                        other.ad_proofs_root.as_bytes(),
                    );
                    for section in expected.all_section_ids() {
                        if sections.get(section.as_slice())?.is_some() {
                            found.push(*section);
                        }
                    }
                }
            }
        }
        if !found.is_empty() {
            // Not durable by itself: the next durable commit takes it along.
            let mut write_txn = crate::begin_write_qr(&self.db)?;
            write_txn.set_durability(redb::Durability::None)?;
            {
                let mut sections = write_txn.open_table(BLOCK_SECTIONS)?;
                let mut types = write_txn.open_table(MODIFIER_TYPE_INDEX)?;
                for id in &found {
                    sections.remove(id.as_slice())?;
                    types.remove(id.as_slice())?;
                }
            }
            write_txn.commit()?;
            tracing::debug!(
                removed = found.len(),
                below = next,
                "removed the sections of duplicate blocks",
            );
        }
        self.copy_removal.next = Some(next);
        Ok(found.len())
    }
}
