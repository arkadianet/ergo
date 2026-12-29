//! `INDEXED_BOX` table I/O. One redb row per `BoxId` carrying the
//! serialized `IndexedErgoBox`.
//!
//! Apply path writes `INDEXED_BOX` rows directly via the redb table
//! API in `apply.rs`; this module only exposes the read path.

use redb::ReadTransaction;

use crate::address::lists_box;
use crate::error::IndexerError;
use crate::segment_id::tree_hash_from_bytes;
use crate::ser::boxes::decode_box_row;
use crate::store::tables::{INDEXED_ADDRESS, INDEXED_BOX, INDEXED_TX, RECEIVED_SCRIPTS};
use crate::BoxId;
use ergo_indexer_types::IndexedErgoBox;

type Rows = redb::ReadOnlyTable<&'static [u8], &'static [u8]>;

/// `RECEIVED_SCRIPTS`, which an index from an earlier version does not have
/// before it applies a block.
pub(crate) fn received_scripts(read_txn: &ReadTransaction) -> Result<Option<Rows>, IndexerError> {
    match read_txn.open_table(RECEIVED_SCRIPTS) {
        Ok(table) => Ok(Some(table)),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn read_box_in(
    read_txn: &ReadTransaction,
    box_id: &BoxId,
) -> Result<Option<IndexedErgoBox>, IndexerError> {
    let table = read_txn.open_table(INDEXED_BOX)?;
    let Some(guard) = table.get(box_id.as_bytes().as_slice())? else {
        return Ok(None);
    };
    let txs = read_txn.open_table(INDEXED_TX)?;
    let scripts = received_scripts(read_txn)?;
    decode_box_row(
        "indexed_box",
        box_id,
        guard.value(),
        &txs,
        scripts.as_ref(),
        None,
        // Opened only for a row that does not read.
        Some(&|read, number| {
            let owner = tree_hash_from_bytes(read.candidate.ergo_tree_bytes());
            read_txn
                .open_table(INDEXED_ADDRESS)
                .is_ok_and(|table| lists_box(&table, &owner, number))
        }),
    )
    .map(Some)
}
