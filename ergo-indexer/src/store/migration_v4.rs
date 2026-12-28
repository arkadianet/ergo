//! Schema 3 → 4: each parent kind gets its own spill table.
//!
//! Schema 3 kept the spill rows of addresses, templates and tokens in one
//! table, `segments`, keyed by `box_segment_id` / `tx_segment_id` of the
//! parent id. Schema 4 keeps the address rows there, unchanged, and moves
//! template and token rows to `template_segments` and `token_segments`, keyed
//! by `parent ‖ u32be(n)` (see `crate::spill`).
//!
//! The step is one write transaction: a crash or cancel leaves the database at
//! schema 3, and the step reruns from the start. It checks every row it relies
//! on:
//!
//! - Every address list must be in order: each spilled row present and
//!   decoding to 512 entries that continue the list, and the head continuing
//!   them. A list that fails that check is rebuilt from the address's own
//!   transactions. The rebuilt list must be in order, every box must resolve
//!   to its own number, and the list must end in exactly the stored head and
//!   have the stored page count, or the migration fails and the database
//!   stays at schema 3. Each parent row must sit under its own id.
//! - Rows any address refers to are never moved or removed: the address
//!   table keeps every row its addresses use.
//! - Template and token rows are checked the same way as they move. If any
//!   cannot be moved intact, the template and token lists are rebuilt from
//!   the box table instead (the chain-free rebuild in `crate::rebuild`),
//!   before the indexer applies another block.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use ergo_primitives::digest::Digest32;
use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;
use redb::{ReadOnlyTable, ReadableDatabase, ReadableTable, ReadableTableMetadata};

use super::boxes::received_scripts;
use super::meta;
use super::tables::{
    ADDRESS_SEGMENTS, INDEXED_ADDRESS, INDEXED_BOX, INDEXED_TEMPLATE, INDEXED_TOKEN, INDEXED_TX,
    NUMERIC_BOX, NUMERIC_TX, TEMPLATE_SEGMENTS, TOKEN_SEGMENTS,
};
use crate::address::{read_indexed_address, IndexedAddress};
use crate::error::IndexerError;
use crate::rebuild::{read_box, read_box_id};
use crate::segment::{write_segment, Segment, SEGMENT_THRESHOLD};
use crate::segment_id::{box_segment_id, token_unique_id, tree_hash_from_bytes, tx_segment_id};
use crate::ser::txs::deserialize_indexed_tx;
use crate::spill::{decode_spill, RawSpillKey};
use crate::template::read_indexed_template;
use crate::token::read_indexed_token;

type Rows = ReadOnlyTable<&'static [u8], &'static [u8]>;

pub(crate) fn migrate_cancellable(
    db: &redb::Database,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<(), IndexerError> {
    migrate_controlled(db, &|| {
        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            Err(IndexerError::MigrationCancelled)
        } else {
            Ok(())
        }
    })
}

#[cfg(test)]
pub(super) fn migrate_schema_3_to_4(db: &redb::Database) -> Result<(), IndexerError> {
    migrate_controlled(db, &|| Ok(()))
}

fn invalid(detail: impl Into<String>) -> IndexerError {
    IndexerError::SegmentTopologyError {
        detail: format!("schema-3 migration: {}", detail.into()),
    }
}

/// Whether consecutive list entries must strictly increase. Address and
/// template lists hold each box once; a token list holds a box once per
/// occurrence of the token in it, so equal neighbours are allowed.
#[derive(Clone, Copy)]
enum Order {
    Strict,
    AllowEqual,
}

impl Order {
    fn ok(self, prev: u64, next: u64) -> bool {
        match self {
            Self::Strict => prev < next,
            Self::AllowEqual => prev <= next,
        }
    }
}

/// Check one spilled page: 512 entries, in order, after `prev_last`. Returns
/// the page's last entry (unsigned), or `None` when the page is invalid.
fn check_page(boxes: &[i64], prev_last: Option<u64>, order: Order) -> Option<u64> {
    if boxes.len() != SEGMENT_THRESHOLD || boxes.contains(&i64::MIN) {
        return None;
    }
    let first = boxes[0].unsigned_abs();
    if prev_last.is_some_and(|prev| !order.ok(prev, first)) {
        return None;
    }
    if boxes
        .windows(2)
        .any(|pair| !order.ok(pair[0].unsigned_abs(), pair[1].unsigned_abs()))
    {
        return None;
    }
    Some(boxes[SEGMENT_THRESHOLD - 1].unsigned_abs())
}

/// The head is in order and continues the spilled pages.
fn head_ok(head: &[i64], prev_last: Option<u64>, order: Order) -> bool {
    if head.contains(&i64::MIN)
        || head
            .windows(2)
            .any(|pair| !order.ok(pair[0].unsigned_abs(), pair[1].unsigned_abs()))
    {
        return false;
    }
    match (head.first(), prev_last) {
        (Some(first), Some(prev)) => order.ok(prev, first.unsigned_abs()),
        _ => true,
    }
}

fn key_digest(bytes: &[u8]) -> Result<Digest32, IndexerError> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| IndexerError::DbRowLength {
        context: "schema-3 migration parent key",
        expected: 32,
        got: bytes.len(),
    })?;
    Ok(Digest32::from_bytes(arr))
}

fn decode_address(bytes: &[u8]) -> Result<IndexedAddress, IndexerError> {
    let mut r = VlqReader::new(bytes);
    let addr = read_indexed_address(&mut r).map_err(|source| IndexerError::DbDecode {
        context: "schema-3 migration address",
        source,
    })?;
    if !r.is_empty() {
        return Err(invalid("trailing bytes in address row"));
    }
    Ok(addr)
}

/// Whether an address's stored box rows are all present and continue its
/// list in order.
fn address_rows_valid(old_rows: &Rows, addr: &IndexedAddress) -> Result<bool, IndexerError> {
    let mut prev = None;
    for n in 0..addr.segment.box_segment_count {
        let Some(row) = old_rows.get(box_segment_id(&addr.tree_hash, n).as_bytes().as_slice())?
        else {
            return Ok(false);
        };
        let Ok(page) = decode_spill(row.value()) else {
            return Ok(false);
        };
        match check_page(&page.boxes, prev, Order::Strict) {
            Some(last) => prev = Some(last),
            None => return Ok(false),
        }
    }
    Ok(head_ok(&addr.segment.boxes, prev, Order::Strict))
}

/// Read-only tables an address's box list is rebuilt from.
struct Primary {
    numeric_tx: Rows,
    txs: Rows,
    numeric_box: Rows,
    boxes: Rows,
    scripts: Option<Rows>,
    old_rows: Rows,
}

/// Rebuild an address's box list from its own tx list and rewrite its spilled
/// box pages that differ. The list is every output of those transactions
/// whose tree hash is the address's, in global order, negated when spent (box
/// 0 stays 0, as in the list itself). Apply appends a transaction to the tx
/// list of every output's owner, and other parents never write tx rows, so
/// the tx list is a complete and independent source.
///
/// The list is derived and compared one page at a time, so memory stays at
/// one page however long the list is, and `check` runs every 1,024
/// transactions. The derived list must fill exactly the stored page count and
/// end in exactly the stored head; otherwise the step fails, and the pages
/// written so far are discarded with its transaction. Returns how many pages
/// were rewritten.
fn repair_address(
    p: &Primary,
    rows: &mut redb::Table<&[u8], &[u8]>,
    writer: &mut VlqWriter,
    addr: &IndexedAddress,
    check: &impl Fn() -> Result<(), IndexerError>,
) -> Result<u32, IndexerError> {
    let fail = |detail: String| IndexerError::AddressRepairFailed {
        tree_hash: hex::encode(addr.tree_hash.as_bytes()),
        detail,
    };
    let pages = addr.segment.box_segment_count.max(0);
    let mut page: Vec<i64> = Vec::with_capacity(SEGMENT_THRESHOLD);
    let mut page_number = 0_i32;
    let mut tail: Vec<i64> = Vec::new();
    let mut derived = 0_u64;
    let mut previous: Option<i64> = None;
    let mut rewritten = 0_u32;

    // The tx list: spilled pages first, then the head.
    let mut txs_done = 0_u64;
    for tx_page in (0..addr.segment.tx_segment_count).map(Some).chain([None]) {
        let numbers = match tx_page {
            Some(n) => {
                let row = p
                    .old_rows
                    .get(tx_segment_id(&addr.tree_hash, n).as_bytes().as_slice())?
                    .ok_or_else(|| fail(format!("tx page {n} is missing")))?;
                decode_spill(row.value())?.txs
            }
            None => addr.segment.txs.clone(),
        };
        for tx_number in numbers {
            if txs_done.is_multiple_of(1024) {
                check()?;
            }
            txs_done += 1;
            let tx_number =
                u64::try_from(tx_number).map_err(|_| fail(format!("tx number {tx_number}")))?;
            let tx_id = p
                .numeric_tx
                .get(tx_number.to_be_bytes().as_slice())?
                .ok_or_else(|| fail(format!("tx {tx_number} has no id")))
                .and_then(|row| key_digest(row.value()))?;
            let tx = p
                .txs
                .get(tx_id.as_bytes().as_slice())?
                .ok_or_else(|| fail(format!("tx {tx_number} is missing")))?;
            let tx =
                deserialize_indexed_tx(tx.value()).map_err(|source| IndexerError::DbDecode {
                    context: "schema-3 migration tx",
                    source,
                })?;
            for &output in &tx.output_nums {
                let number = u64::try_from(output).map_err(|_| fail(format!("box {output}")))?;
                let box_id = read_box_id(&p.numeric_box, number)?
                    .ok_or_else(|| fail(format!("box {number} has no id")))?;
                let indexed = read_box(&p.boxes, &box_id, &p.txs, p.scripts.as_ref(), number)?;
                if indexed.global_index != output {
                    return Err(fail(format!(
                        "box number {output} resolves to a box numbered {}",
                        indexed.global_index
                    )));
                }
                if tree_hash_from_bytes(indexed.box_data.candidate.ergo_tree_bytes())
                    != addr.tree_hash
                {
                    continue;
                }
                // Each box is listed once, in global order.
                if previous.is_some_and(|prev| prev >= output) {
                    return Err(fail(format!(
                        "its transactions list box {output} after box {}",
                        previous.unwrap_or_default()
                    )));
                }
                previous = Some(output);
                let entry = if indexed.is_spent() { -output } else { output };
                derived += 1;
                if page_number >= pages {
                    tail.push(entry);
                    if tail.len() > addr.segment.boxes.len() {
                        return Err(fail(format!(
                            "its transactions give more than the stored {pages} pages and {} head entries",
                            addr.segment.boxes.len()
                        )));
                    }
                    continue;
                }
                page.push(entry);
                if page.len() == SEGMENT_THRESHOLD {
                    rewritten += write_page_if_changed(p, rows, writer, addr, page_number, &page)?;
                    page.clear();
                    page_number += 1;
                }
            }
        }
    }
    if page_number != pages || tail != addr.segment.boxes {
        return Err(fail(format!(
            "its transactions give {derived} entries; the stored list has {pages} pages and {} head entries",
            addr.segment.boxes.len()
        )));
    }
    Ok(rewritten)
}

/// Write box page `n` of an address unless the stored page already equals it.
fn write_page_if_changed(
    p: &Primary,
    rows: &mut redb::Table<&[u8], &[u8]>,
    writer: &mut VlqWriter,
    addr: &IndexedAddress,
    n: i32,
    page: &[i64],
) -> Result<u32, IndexerError> {
    let key = box_segment_id(&addr.tree_hash, n);
    let stored = match p.old_rows.get(key.as_bytes().as_slice())? {
        Some(row) => decode_spill(row.value()).ok(),
        None => None,
    };
    if stored.is_some_and(|s| s.boxes == page && s.txs.is_empty()) {
        return Ok(0);
    }
    crate::apply::write_then_insert(rows, writer, key.as_bytes(), |w| {
        write_segment(
            w,
            &Segment {
                txs: Vec::new(),
                boxes: page.to_vec(),
                box_segment_count: 0,
                tx_segment_count: 0,
            },
        );
        Ok(())
    })?;
    Ok(1)
}

/// Move one template's or token's rows from the old table to its own table,
/// checking each. A row at a key in `address_keys` belongs to the address
/// table and stays there. Returns `false` when a row is missing, out of order
/// or left in place; the parent's other rows are still moved out.
#[allow(clippy::too_many_arguments)]
fn move_rows(
    old_table: &mut redb::Table<&[u8], &[u8]>,
    address_keys: &HashSet<Digest32>,
    target: &mut redb::Table<&[u8], &[u8]>,
    old_parent: &Digest32,
    new_parent: &Digest32,
    pages: i32,
    head: &[i64],
    order: Order,
    check: &impl Fn() -> Result<(), IndexerError>,
) -> Result<bool, IndexerError> {
    let mut valid = true;
    let mut prev = None;
    for n in 0..pages {
        check()?;
        let key = box_segment_id(old_parent, n);
        if address_keys.contains(&key) {
            valid = false;
            continue;
        }
        let removed = old_table.remove(key.as_bytes().as_slice())?;
        let Some(row) = removed else {
            valid = false;
            continue;
        };
        let bytes = row.value().to_vec();
        drop(row);
        if !valid {
            continue;
        }
        let last = decode_spill(&bytes)
            .ok()
            .and_then(|page| check_page(&page.boxes, prev, order));
        match last {
            Some(last) => {
                prev = Some(last);
                target.insert(RawSpillKey::new(new_parent, n).as_bytes(), bytes.as_slice())?;
            }
            None => valid = false,
        }
    }
    Ok(valid && head_ok(head, prev, order))
}

fn migrate_controlled(
    db: &redb::Database,
    check: &impl Fn() -> Result<(), IndexerError>,
) -> Result<(), IndexerError> {
    check()?;
    let start = Instant::now();
    let mut last_log = start;
    let mut write = ergo_state::begin_write_qr(db)?;
    write.set_durability(redb::Durability::Immediate)?;
    let read = db.begin_read()?;
    let addresses = read.open_table(INDEXED_ADDRESS)?;
    let templates = read.open_table(INDEXED_TEMPLATE)?;
    let tokens = read.open_table(INDEXED_TOKEN)?;
    let primary = Primary {
        numeric_tx: read.open_table(NUMERIC_TX)?,
        txs: read.open_table(INDEXED_TX)?,
        numeric_box: read.open_table(NUMERIC_BOX)?,
        boxes: read.open_table(INDEXED_BOX)?,
        scripts: received_scripts(&read)?,
        old_rows: read.open_table(ADDRESS_SEGMENTS)?,
    };
    tracing::info!(
        event = "indexer_schema_migration_started",
        from = 3,
        to = 4,
        "moving template and token spill rows to their own tables"
    );

    // Addresses whose rows fail the check, to rebuild; and every key of an
    // address box row, which the move below must leave in place.
    let mut repair: Vec<Digest32> = Vec::new();
    let mut address_keys: HashSet<Digest32> = HashSet::new();
    let mut address_rows = 0_u64;
    let mut missing_tx_rows = 0_u64;
    let mut scanned_addresses = 0_u64;
    for row in addresses.iter()? {
        check()?;
        let (key, value) = row?;
        let addr = decode_address(value.value())?;
        if key_digest(key.value())? != addr.tree_hash {
            return Err(invalid("address row key does not match its tree hash"));
        }
        scanned_addresses += 1;
        address_rows += addr.segment.box_segment_count.max(0) as u64
            + addr.segment.tx_segment_count.max(0) as u64;
        if !address_rows_valid(&primary.old_rows, &addr)? {
            repair.push(addr.tree_hash);
        }
        address_keys.extend(
            (0..addr.segment.box_segment_count).map(|n| box_segment_id(&addr.tree_hash, n)),
        );
        // No other kind writes tx rows, so a missing one predates this step.
        // It is reported, not repaired: the tx list has no other source here.
        let mut missing = 0_u64;
        for n in 0..addr.segment.tx_segment_count {
            let key = tx_segment_id(&addr.tree_hash, n);
            if primary.old_rows.get(key.as_bytes().as_slice())?.is_none() {
                missing += 1;
            }
        }
        if missing > 0 {
            tracing::warn!(
                event = "indexer_schema_migration_tx_rows_missing",
                tree_hash = %hex::encode(addr.tree_hash.as_bytes()),
                missing,
                "address tx list has missing pages"
            );
            missing_tx_rows += missing;
        }
        if last_log.elapsed() >= Duration::from_secs(10) {
            tracing::info!(
                event = "indexer_schema_migration_progress",
                phase = "addresses",
                scanned_addresses,
                elapsed_secs = start.elapsed().as_secs_f64(),
                "schema-3 migration progress"
            );
            last_log = Instant::now();
        }
    }

    let mut secondary_damaged = false;
    let mut repaired_pages = 0_u32;
    let mut moved_templates = 0_u64;
    let mut moved_tokens = 0_u64;
    {
        let mut old_table = write.open_table(ADDRESS_SEGMENTS)?;
        let mut template_rows = write.open_table(TEMPLATE_SEGMENTS)?;
        let mut token_rows = write.open_table(TOKEN_SEGMENTS)?;
        let mut writer = VlqWriter::new();

        for id in &repair {
            check()?;
            let addr = decode_address(
                addresses
                    .get(id.as_bytes().as_slice())?
                    .ok_or_else(|| invalid("address vanished"))?
                    .value(),
            )?;
            repaired_pages += repair_address(&primary, &mut old_table, &mut writer, &addr, check)?;
        }

        for row in templates.iter()? {
            let (key, value) = row?;
            let id = key_digest(key.value())?;
            let mut r = VlqReader::new(value.value());
            let t = read_indexed_template(&mut r).map_err(|source| IndexerError::DbDecode {
                context: "schema-3 migration template",
                source,
            })?;
            if t.template_hash != id {
                return Err(invalid("template row key does not match its template hash"));
            }
            if t.segment.box_segment_count == 0 {
                secondary_damaged |= !head_ok(&t.segment.boxes, None, Order::Strict);
                continue;
            }
            if !move_rows(
                &mut old_table,
                &address_keys,
                &mut template_rows,
                &id,
                &id,
                t.segment.box_segment_count,
                &t.segment.boxes,
                Order::Strict,
                check,
            )? {
                secondary_damaged = true;
            }
            moved_templates += 1;
        }

        for row in tokens.iter()? {
            let (key, value) = row?;
            let id = key_digest(key.value())?;
            let mut r = VlqReader::new(value.value());
            let t = read_indexed_token(&mut r).map_err(|source| IndexerError::DbDecode {
                context: "schema-3 migration token",
                source,
            })?;
            if token_unique_id(&t.token_id) != id {
                return Err(invalid("token row key does not match its token id"));
            }
            if t.segment.box_segment_count == 0 {
                secondary_damaged |= !head_ok(&t.segment.boxes, None, Order::AllowEqual);
                continue;
            }
            if !move_rows(
                &mut old_table,
                &address_keys,
                &mut token_rows,
                &id,
                &t.token_id,
                t.segment.box_segment_count,
                &t.segment.boxes,
                Order::AllowEqual,
                check,
            )? {
                secondary_damaged = true;
            }
            moved_tokens += 1;
        }

        // Every address box row is now present (checked or rewritten); tx
        // rows were counted above. Anything beyond is a row no parent uses.
        let remaining = old_table.len()?;
        let expected = address_rows - missing_tx_rows;
        if remaining > expected {
            tracing::warn!(
                event = "indexer_schema_migration_orphan_rows",
                orphans = remaining - expected,
                "address spill table holds rows no parent refers to"
            );
        } else if remaining < expected {
            tracing::warn!(
                event = "indexer_schema_migration_rows_missing",
                missing = expected - remaining,
                "address spill table lacks rows its parents refer to"
            );
        }
    }

    if secondary_damaged {
        // Rebuild every template and token list into the new tables, from the
        // start (phase 0), before the next block.
        meta::set_secondary_repair_pending(&write)?;
        meta::clear_secondary_repair_next_gi(&write)?;
    }
    meta::write_schema_version(&write, 4)?;
    check()?;
    let commit_start = Instant::now();
    write.commit()?;
    tracing::info!(
        event = "indexer_schema_migration_complete",
        from = 3,
        to = 4,
        moved_templates,
        moved_tokens,
        repaired_addresses = repair.len(),
        repaired_pages,
        missing_tx_rows,
        secondary_rebuild = secondary_damaged,
        commit_secs = commit_start.elapsed().as_secs_f64(),
        elapsed_secs = start.elapsed().as_secs_f64(),
        "spill rows moved to per-kind tables"
    );
    Ok(())
}

/// Test fixture helper: rewrite a schema-4 database into the schema-3 layout
/// (template and token spill rows in the shared table, keyed by
/// `box_segment_id` of the template hash or token unique id) and mark it
/// schema 3. The exact inverse of the move.
#[cfg(test)]
pub(crate) fn to_schema_3_layout(db: &redb::Database) -> Result<(), IndexerError> {
    let write = db.begin_write()?;
    {
        let mut unique_ids = std::collections::HashMap::new();
        for row in write.open_table(INDEXED_TOKEN)?.iter()? {
            let (key, value) = row?;
            let mut r = VlqReader::new(value.value());
            let token = read_indexed_token(&mut r).map_err(|source| IndexerError::DbDecode {
                context: "test token",
                source,
            })?;
            unique_ids.insert(token.token_id, key_digest(key.value())?);
        }
        let mut shared_rows = write.open_table(ADDRESS_SEGMENTS)?;
        for (table, tokens) in [(TEMPLATE_SEGMENTS, false), (TOKEN_SEGMENTS, true)] {
            for row in write.open_table(table)?.iter()? {
                let (key, value) = row?;
                let key = key.value();
                let parent = key_digest(&key[..32])?;
                let n = u32::from_be_bytes(key[32..36].try_into().expect("36-byte key")) as i32;
                let parent = if tokens { unique_ids[&parent] } else { parent };
                shared_rows.insert(
                    box_segment_id(&parent, n).as_bytes().as_slice(),
                    value.value(),
                )?;
            }
        }
    }
    write.delete_table(TEMPLATE_SEGMENTS)?;
    write.delete_table(TOKEN_SEGMENTS)?;
    meta::write_schema_version(&write, 3)?;
    write.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests;
