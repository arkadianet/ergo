//! redb table definitions for the indexer.
//!
//! Every table is declared here so the schema-version check on open
//! catches a missing table as `DbCorruption`. Per-table read/write
//! helpers live in the sibling modules.

use redb::TableDefinition;

pub(crate) const INDEXED_BOX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("indexed_box");
pub(crate) const INDEXED_TX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("indexed_tx");
pub(crate) const INDEXED_ADDRESS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("indexed_address");
pub(crate) const INDEXED_TEMPLATE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("indexed_template");
pub(crate) const INDEXED_TOKEN: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("indexed_token");

/// Script bytes a box is filed under where they are not the serialized ones,
/// keyed by box id. A row is added when the box is spent or rolled back and
/// removed with the box. The table is created by the first block applied, so an
/// index from an earlier version may not have it.
pub(crate) const RECEIVED_SCRIPTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("received_scripts");

pub(crate) const NUMERIC_BOX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("numeric_box");
pub(crate) const NUMERIC_TX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("numeric_tx");

/// Address box and tx spill rows, keyed by `box_segment_id` / `tx_segment_id`
/// of the address's tree hash. Before schema 4 this table also held template
/// and token spill rows; see [`LEGACY_SHARED_SEGMENTS`].
pub(crate) const ADDRESS_SEGMENTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("segments");
/// Template spill rows, keyed by `template_hash ‖ u32be(n)` (schema 4).
pub(crate) const TEMPLATE_SEGMENTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("template_segments");
/// Token spill rows, keyed by `token_id ‖ u32be(n)` (schema 4).
pub(crate) const TOKEN_SEGMENTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("token_segments");
/// The same physical table as [`ADDRESS_SEGMENTS`], under its schema 2-3
/// layout, where template and token spill rows were also stored in it, keyed by
/// `box_segment_id` of the template hash or token unique id. Only the schema
/// migrations read it under this name.
pub(crate) const LEGACY_SHARED_SEGMENTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("segments");

pub(crate) const INDEXER_META: TableDefinition<&str, &[u8]> = TableDefinition::new("indexer_meta");
pub(crate) const INDEXER_UNDO: TableDefinition<u64, &[u8]> = TableDefinition::new("indexer_undo");

/// All tables created on a fresh DB. Used by the wipe/resume path in
/// `IndexerStore::open` to ensure schema parity — opening a DB whose
/// schema_version matches but is missing one of these is treated as
/// `DbCorruption`.
pub(crate) fn create_all(write_txn: &redb::WriteTransaction) -> Result<(), Box<redb::Error>> {
    write_txn
        .open_table(INDEXED_BOX)
        .map_err(|e| Box::new(e.into()))?;
    write_txn
        .open_table(INDEXED_TX)
        .map_err(|e| Box::new(e.into()))?;
    write_txn
        .open_table(INDEXED_ADDRESS)
        .map_err(|e| Box::new(e.into()))?;
    write_txn
        .open_table(INDEXED_TEMPLATE)
        .map_err(|e| Box::new(e.into()))?;
    write_txn
        .open_table(INDEXED_TOKEN)
        .map_err(|e| Box::new(e.into()))?;
    write_txn
        .open_table(NUMERIC_BOX)
        .map_err(|e| Box::new(e.into()))?;
    write_txn
        .open_table(NUMERIC_TX)
        .map_err(|e| Box::new(e.into()))?;
    write_txn
        .open_table(ADDRESS_SEGMENTS)
        .map_err(|e| Box::new(e.into()))?;
    write_txn
        .open_table(TEMPLATE_SEGMENTS)
        .map_err(|e| Box::new(e.into()))?;
    write_txn
        .open_table(TOKEN_SEGMENTS)
        .map_err(|e| Box::new(e.into()))?;
    write_txn
        .open_table(INDEXER_META)
        .map_err(|e| Box::new(e.into()))?;
    write_txn
        .open_table(INDEXER_UNDO)
        .map_err(|e| Box::new(e.into()))?;
    Ok(())
}
