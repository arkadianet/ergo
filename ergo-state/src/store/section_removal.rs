//! What the background removals of stored block sections share: finding the
//! sections of a range of heights, and removing them together with the position
//! reached.

use std::ops::Range;
use std::time::{Duration, Instant};

use ergo_ser::modifier_id::{
    compute_section_id, TYPE_AD_PROOFS, TYPE_BLOCK_TRANSACTIONS, TYPE_EXTENSION,
};

use super::{read_height_index_ids, sections, StateError, HEADERS, HEADERS_BY_HEIGHT, STATE_META};

/// Heights searched without finding a section before the position is saved.
pub(super) const SAVE_POSITION_EVERY: u32 = 10_000;

/// Pause after a failed removal.
pub(super) const RETRY_AFTER: Duration = Duration::from_secs(600);

/// How much one call of a background removal may do.
#[derive(Clone, Copy, Debug)]
pub struct SectionRemovalLimits {
    /// Heights to look at.
    pub heights: u32,
    /// Stop once this many section bytes were found. The height that reaches
    /// the limit is still done.
    pub bytes: usize,
    /// Stop searching after this long.
    pub time: Duration,
}

impl Default for SectionRemovalLimits {
    fn default() -> Self {
        Self {
            heights: 2_000,
            bytes: 8 << 20,
            time: Duration::from_millis(20),
        }
    }
}

/// The stored sections of the heights below `next`.
pub(super) struct StoredSections {
    pub ids: Vec<[u8; 32]>,
    pub bytes: usize,
    pub next: u32,
}

/// Look for the sections of `types` stored for any header at `heights`, from
/// the lowest height up and at least one. `None` when the store has no block
/// tables yet.
pub(super) fn find(
    files: &crate::block_files::BlockFiles,
    read_txn: &redb::ReadTransaction,
    heights: Range<u32>,
    types: &[u8],
    limits: SectionRemovalLimits,
    started: Instant,
) -> Result<Option<StoredSections>, StateError> {
    let missing_table = |e: &redb::TableError| matches!(e, redb::TableError::TableDoesNotExist(_));
    let (index, headers, sections) = match (
        read_txn.open_table(HEADERS_BY_HEIGHT),
        read_txn.open_table(HEADERS),
        sections::open_with(read_txn, Some(files)),
    ) {
        (Ok(index), Ok(headers), Ok(sections)) => (index, headers, sections),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) if missing_table(&e) => return Ok(None),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return Err(e.into()),
    };
    let mut ids: Vec<[u8; 32]> = Vec::new();
    let mut bytes = 0usize;
    let mut next = heights.start;
    while next < heights.end
        && next - heights.start < limits.heights
        && bytes < limits.bytes
        && (next == heights.start || started.elapsed() < limits.time)
    {
        for id in read_height_index_ids(&index, next)? {
            let Some(row) = headers.get(id.as_slice())? else {
                continue;
            };
            // The header of a stored section was parsed when it was stored.
            let Ok(header) = ergo_ser::header::read_header(
                &mut ergo_primitives::reader::VlqReader::new(row.value()),
            ) else {
                continue;
            };
            for (section_type, root) in [
                (TYPE_AD_PROOFS, header.ad_proofs_root.as_bytes()),
                (TYPE_BLOCK_TRANSACTIONS, header.transactions_root.as_bytes()),
                (TYPE_EXTENSION, header.extension_root.as_bytes()),
            ] {
                if !types.contains(&section_type) {
                    continue;
                }
                let section = compute_section_id(section_type, &id, root);
                if let Some(row) = sections.get(&section)? {
                    bytes = bytes.saturating_add(row.len());
                    ids.push(section);
                }
            }
        }
        next += 1;
    }
    Ok(Some(StoredSections { ids, bytes, next }))
}

/// Remove sections and save under `position_key` that the heights below `next`
/// are done. Not durable by itself: the next durable commit takes it along, and
/// a crash before that repeats the work.
pub(super) fn remove(
    db: &redb::Database,
    ids: &[[u8; 32]],
    position_key: &str,
    heights: Range<u32>,
    proof_only: bool,
) -> Result<(), StateError> {
    let next = heights.end;
    let write_txn = crate::redb_util::begin_write_light(db)?;
    let files = crate::block_files::of(db);
    sections::remove(&write_txn, files.as_deref(), ids)?;
    if files.is_some() {
        crate::block_files::BlockFiles::trim(&write_txn, heights.clone(), proof_only)?;
        crate::block_files::BlockFiles::forget_markers(&write_txn, ids, heights, proof_only)?;
    }
    write_txn
        .open_table(STATE_META)?
        .insert(position_key, next.to_le_bytes().as_slice())?;
    write_txn.commit()?;
    Ok(())
}

/// The position saved under `position_key`; the first height without one.
pub(super) fn saved_position(
    read_txn: &redb::ReadTransaction,
    position_key: &str,
) -> Result<u32, StateError> {
    match read_txn.open_table(STATE_META) {
        Ok(meta) => Ok(meta
            .get(position_key)?
            .and_then(|row| row.value().try_into().ok())
            .map_or(1, u32::from_le_bytes)),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(1),
        Err(e) => Err(e.into()),
    }
}
