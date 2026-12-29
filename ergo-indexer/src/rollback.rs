//! Per-block rollback for boxes + txs — inverse of `apply_block`.
//!
//! Inverts `apply_block` by walking the rolled-back block's
//! transactions in reverse and undoing each apply step:
//!
//! - each output's `IndexedErgoBox` + `NUMERIC_BOX` entry is removed;
//! - each input's `spending_tx_id` / `spending_height` /
//!   `spending_proof` is cleared on the spent box record (the box
//!   record's `global_index` stays positive, so there is nothing to
//!   "flip back");
//! - the tx record + `NUMERIC_TX` entry are removed;
//! - per touched address, the `BalanceInfo` decrements/increments
//!   applied by the original block are reversed;
//! - per touched address, the box-segment append (per output) is undone
//!   via `pop_box_entry`, and the box-segment sign-flip (per input) is
//!   undone via `unflip_box_segment_entry`. Spill merge-back fires when
//!   a pop underflows the head buffer;
//! - per touched address per tx, the tx-segment append is undone via
//!   `pop_tx_entry`;
//! - meta is restored from the `UndoEntry` snapshot and the undo entry
//!   itself is deleted.
//!
//! Genesis (height == 1) skips the input-clear pass, mirroring the
//! `apply_block` skip per `ExtraIndexer.scala:318`.
//!
//! Atomicity: meta restore + per-row deletes + undo removal all live
//! in a single redb `WriteTransaction`. On any error we drop the txn
//! (no commit), so on-disk state stays exactly as it was before the
//! call.

use std::collections::{HashMap, HashSet};

use ergo_primitives::digest::Digest32;
use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::ergo_box::ErgoBox;
use ergo_ser::transaction::{transaction_id, Transaction};
use redb::ReadableTable;
use tracing::{info, warn};

use crate::address::{lists_box, read_indexed_address, IndexedAddress};
use crate::apply::{candidate_token_deltas, flush_addresses, load_address_into_map, IndexerBlock};
use crate::error::{BoxMissingContext, IndexerError};
use crate::segment::Segment;
use crate::segment_buffer::{
    flush_staged_spills, pop_box_entry, pop_tx_entry, tolerate_secondary_drift,
    unflip_box_segment_entry,
};
use crate::segment_id::tree_hash_from_bytes;
use crate::ser::boxes::{decode_box_row, listed_reading, number_in_row, serialize_indexed_box};
use crate::ser::txs::deserialize_indexed_tx;
use crate::spill::{AddressSpills, SpillStaging, SpillTable, TemplateSpills, TokenSpills};
use crate::store::storage_rent::{
    insert_unspent as storage_rent_insert, remove_unspent as storage_rent_remove,
    UNSPENT_BY_CREATION_HEIGHT,
};
use crate::store::tables::RECEIVED_SCRIPTS;
use crate::store::tables::{
    INDEXED_ADDRESS, INDEXED_BOX, INDEXED_TEMPLATE, INDEXED_TOKEN, INDEXED_TX, INDEXER_UNDO,
    NUMERIC_BOX, NUMERIC_TX,
};
use crate::store::{meta as meta_io, undo::UndoEntry, IndexerMeta, IndexerStore};
use crate::template::{
    flush_templates, load_template_into_map, read_indexed_template, template_hash_for_box_bytes,
    IndexedTemplate,
};
use crate::token::{flush_tokens, is_mint, load_required_token_into_map, IndexedToken};
use crate::{BoxId, TxId};
use ergo_indexer_types::{is_protocol_genesis_box, IndexedErgoBox, TokenId};

/// Roll back the indexer's current tip block.
///
/// Caller responsibilities:
/// - `meta.indexed_height > 0` (cannot roll back below genesis);
/// - `block.height == meta.indexed_height` (we roll back exactly the
///   block whose meta-mirror is on disk);
/// - `Some(block.header_id) == meta.indexed_header_id` (the block bytes
///   the caller fetched match the applied tip — guards against a
///   chain-side reorg racing with our rollback).
///
/// Returns the post-rollback `IndexerMeta` on success.
pub fn rollback_one_block(
    store: &IndexerStore,
    meta: &IndexerMeta,
    block: &IndexerBlock<'_>,
) -> Result<IndexerMeta, IndexerError> {
    rollback_one_block_with_changes(store, meta, block, false).map(|(meta, _)| meta)
}

pub(crate) fn rollback_one_block_with_changes(
    store: &IndexerStore,
    meta: &IndexerMeta,
    block: &IndexerBlock<'_>,
    capture_changes: bool,
) -> Result<(IndexerMeta, Option<crate::events::BlockChanges>), IndexerError> {
    if meta.indexed_height == 0 {
        return Err(IndexerError::NothingToRollback { height: 0 });
    }

    let height_u64 = meta.indexed_height;
    if (block.height as u64) != height_u64 {
        return Err(IndexerError::HeightMismatch {
            expected: height_u64,
            got: block.height as u64,
        });
    }
    if Some(block.header_id) != meta.indexed_header_id {
        let expected_hex = meta
            .indexed_header_id
            .map(|h| hex::encode(h.as_bytes()))
            .unwrap_or_default();
        return Err(IndexerError::HeaderMismatch {
            expected: expected_hex,
            got: hex::encode(block.header_id.as_bytes()),
            height: height_u64,
        });
    }
    roll_back(
        store,
        meta,
        &ids_in_block(block)?,
        Some(block),
        capture_changes,
    )
}

/// The ids a rollback needs of one transaction. The rows of the index hold
/// everything else.
pub(crate) struct TxIds {
    tx_id: TxId,
    inputs: Vec<BoxId>,
    outputs: Vec<BoxId>,
}

fn ids_in_block(block: &IndexerBlock<'_>) -> Result<Vec<TxIds>, IndexerError> {
    let of_tx = |tx: &Transaction| {
        let tx_id = transaction_id(tx)?;
        let outputs = tx.output_candidates.iter().enumerate();
        let outputs = outputs
            .map(|(index, candidate)| {
                ErgoBox {
                    candidate: candidate.clone(),
                    transaction_id: tx_id,
                    index: index as u16,
                }
                .box_id()
            })
            .collect::<Result<_, _>>()?;
        Ok(TxIds {
            tx_id: *tx_id.as_digest(),
            inputs: tx.inputs.iter().map(|input| input.box_id).collect(),
            outputs,
        })
    };
    block
        .transactions
        .iter()
        .map(of_tx)
        .collect::<Result<_, _>>()
        .map_err(|source| IndexerError::HashDerivation {
            context: "rollback_one_block: ids",
            source,
        })
}

/// The ids of the indexed tip block from the index alone, for a block whose
/// transactions cannot be read any more. `None` when the rows leave one open:
/// in the first block, and for a spent box of the protocol genesis, which the
/// index does not hold.
pub(crate) fn ids_in_index(
    store: &IndexerStore,
    meta: &IndexerMeta,
) -> Result<Option<Vec<TxIds>>, IndexerError> {
    if meta.indexed_height <= 1 {
        return Ok(None);
    }
    let Some(undo) = store.read_undo(meta.indexed_height)? else {
        return Ok(None);
    };
    let box_id = |number: i64| match u64::try_from(number) {
        Ok(number) => store.read_numeric_box(number),
        Err(_) => Ok(None),
    };
    let mut block = Vec::new();
    for number in undo.prev_global_tx_index..meta.global_tx_index {
        let Some(tx_id) = store.read_numeric_tx(number)? else {
            return Ok(None);
        };
        let Some(tx) = store.read_tx(&tx_id)? else {
            return Ok(None);
        };
        let mut inputs = Vec::with_capacity(tx.input_nums.len());
        for number in tx.input_nums {
            let Some(id) = box_id(number)? else {
                return Ok(None);
            };
            // A genesis box counts as number 0, which another box has.
            if number == 0
                && store.read_box(&id)?.and_then(|first| first.spending_tx_id) != Some(tx_id)
            {
                return Ok(None);
            }
            inputs.push(id);
        }
        let mut outputs = Vec::with_capacity(tx.output_nums.len());
        for number in tx.output_nums {
            let Some(id) = box_id(number)? else {
                return Ok(None);
            };
            outputs.push(id);
        }
        block.push(TxIds {
            tx_id,
            inputs,
            outputs,
        });
    }
    Ok(Some(block))
}

/// Roll back the indexed tip block, whose transactions have these ids. `block`
/// is the block itself where it can be read.
pub(crate) fn roll_back(
    store: &IndexerStore,
    meta: &IndexerMeta,
    transactions: &[TxIds],
    block: Option<&IndexerBlock<'_>>,
    capture_changes: bool,
) -> Result<(IndexerMeta, Option<crate::events::BlockChanges>), IndexerError> {
    let height_u64 = meta.indexed_height;
    let block_height = i32::try_from(height_u64).map_err(|_| IndexerError::CounterRange {
        field: "indexed_height",
    })?;
    let header_id = meta.indexed_header_id.unwrap_or(Digest32::ZERO);

    // Capture identity fields before any mutation so the `_failed`
    // event below carries the pre-attempt values, never rebuilt-state
    // values.
    let header_id_hex = hex::encode(header_id.as_bytes());
    info!(
        event = "indexer_rollback_started",
        from_height = height_u64,
        header_id = %header_id_hex,
        "indexer rollback started",
    );

    let mut changes = capture_changes.then(Vec::new);
    let result: Result<IndexerMeta, IndexerError> =
        roll_back_inner(store, meta, transactions, block, block_height, &mut changes);

    match &result {
        Ok(new_meta) => {
            // Emit `_completed` only after the inner function's
            // commit succeeded — `Ok` is returned downstream of
            // `write_txn.commit()`.
            info!(
                event = "indexer_rollback_completed",
                from_height = height_u64,
                header_id = %header_id_hex,
                new_indexed_height = new_meta.indexed_height,
                "indexer rollback completed",
            );
        }
        Err(e) => {
            warn!(
                event = "indexer_rollback_failed",
                from_height = height_u64,
                header_id = %header_id_hex,
                error = %e,
                "indexer rollback failed",
            );
        }
    }

    result.map(|meta| {
        let changes = changes.map(|boxes| crate::events::BlockChanges {
            header_id,
            height: block_height as u32,
            boxes,
        });
        (meta, changes)
    })
}

type ByteTable<'txn> = redb::Table<'txn, &'static [u8], &'static [u8]>;

/// The rows a rollback finds a box and its owner by.
struct Lists<'a, 'txn> {
    txs: &'a ByteTable<'txn>,
    scripts: &'a ByteTable<'txn>,
    addresses: &'a ByteTable<'txn>,
    /// The owners this rollback has changed already.
    touched: &'a HashMap<Digest32, IndexedAddress>,
    unspent: &'a redb::Table<'txn, (u32, i64), &'static [u8]>,
}

impl Lists<'_, '_> {
    /// Whether the list of `owner` can have box `number`.
    fn has(&self, owner: &Digest32, number: i64) -> bool {
        match self.touched.get(owner) {
            Some(address) => address.segment.may_have_box(number),
            None => lists_box(self.addresses, owner, number),
        }
    }

    /// Whether `read` has the creation height the unspent box `number` is
    /// listed with.
    fn has_height_of(&self, read: &ErgoBox, number: i64) -> bool {
        self.unspent
            .get((read.candidate.creation_height, number))
            .is_ok_and(|row| row.is_some())
    }
}

/// The lists the boxes of a block that cannot be read are in, by box number.
/// They are looked up all at once, the first time one is not where the bytes of
/// the box say. A rollback writes the lists at its end only, so until then the
/// rows are those the block left.
struct ByNumber {
    boxes: HashSet<i64>,
    owners: Option<HashMap<i64, Digest32>>,
    templates: Option<HashMap<i64, Digest32>>,
}

impl ByNumber {
    fn new(transactions: &[TxIds], boxes: &ByteTable<'_>) -> Result<Self, IndexerError> {
        let mut numbers = HashSet::new();
        for id in transactions
            .iter()
            .flat_map(|tx| tx.inputs.iter().chain(&tx.outputs))
        {
            if let Some(row) = boxes.get(id.as_bytes().as_slice())? {
                numbers.extend(number_in_row(id, row.value()));
            }
        }
        Ok(Self {
            boxes: numbers,
            owners: None,
            templates: None,
        })
    }

    fn owner(
        &mut self,
        number: i64,
        table: &ByteTable<'_>,
    ) -> Result<Option<Digest32>, IndexerError> {
        if self.owners.is_none() {
            self.owners = Some(self.find(table, |r| {
                let owner = read_indexed_address(r).ok()?;
                Some((owner.tree_hash, owner.segment))
            })?);
        }
        Ok(self.owners.as_ref().and_then(|at| at.get(&number)).copied())
    }

    fn template(
        &mut self,
        number: i64,
        table: &ByteTable<'_>,
    ) -> Result<Option<Digest32>, IndexerError> {
        if self.templates.is_none() {
            self.templates = Some(self.find(table, |r| {
                let template = read_indexed_template(r).ok()?;
                Some((template.template_hash, template.segment))
            })?);
        }
        let templates = self.templates.as_ref();
        Ok(templates.and_then(|at| at.get(&number)).copied())
    }

    fn find(
        &self,
        table: &ByteTable<'_>,
        read: impl Fn(&mut VlqReader) -> Option<(Digest32, Segment)>,
    ) -> Result<HashMap<i64, Digest32>, IndexerError> {
        let mut found = HashMap::new();
        for row in table.iter()? {
            let (_, row) = row?;
            let Some((list, segment)) = read(&mut VlqReader::new(row.value())) else {
                continue;
            };
            for entry in segment.boxes {
                let number = entry.saturating_abs();
                if self.boxes.contains(&number) {
                    found.insert(number, list);
                }
            }
        }
        Ok(found)
    }
}

/// The box in `row` and the owner it is listed under.
///
/// With `block` at hand the script of the box names its owner. Without it the
/// other rows of the index tell: the owner's list has the number of the box, and
/// an unspent box is listed with its creation height.
fn box_and_owner(
    box_id: &BoxId,
    row: &[u8],
    block: Option<&IndexerBlock<'_>>,
    lists: &Lists<'_, '_>,
    by_number: Option<&mut ByNumber>,
) -> Result<(IndexedErgoBox, Digest32), IndexerError> {
    let owner = |read: &ErgoBox| tree_hash_from_bytes(read.candidate.ergo_tree_bytes());
    let read = decode_box_row(
        "indexed_box",
        box_id,
        row,
        lists.txs,
        Some(lists.scripts),
        block,
        Some(&|read, number| lists.has(&owner(read), number)),
    );
    if let Ok(read) = &read {
        let owner = owner(&read.box_data);
        if block.is_some() || lists.has(&owner, read.global_index) {
            return Ok((read.clone(), owner));
        }
    }
    let number = match &read {
        Ok(read) => Some(read.global_index),
        Err(_) => number_in_row(box_id, row),
    };
    let found = match (by_number, number) {
        (Some(by_number), Some(number)) => by_number.owner(number, lists.addresses)?,
        _ => None,
    };
    let Some(found) = found else {
        return read.map(|read| {
            let owner = owner(&read.box_data);
            (read, owner)
        });
    };
    let read = match read {
        Ok(read)
            if read.spending_tx_id.is_some()
                || lists.has_height_of(&read.box_data, read.global_index) =>
        {
            read
        }
        read => {
            let listed = |read: &ErgoBox, number| lists.has_height_of(read, number);
            match listed_reading(box_id, row, lists.txs, &listed) {
                Some(read) => read,
                None => read?,
            }
        }
    };
    Ok((read, found))
}

/// The template `existing` is listed under. In a block that cannot be read,
/// where `by_number` is given, an earlier version can have read a script this one
/// does not and listed the box under a template this one cannot name: it is found
/// by the number of the box. When no list has it, `skipped` asks for a rebuild of
/// the template lists.
fn template_of(
    existing: &IndexedErgoBox,
    by_number: Option<&mut ByNumber>,
    table: &ByteTable<'_>,
    touched: &HashMap<Digest32, IndexedTemplate>,
    skipped: &mut bool,
) -> Result<Option<Digest32>, IndexerError> {
    let own = template_hash_for_box_bytes(existing.box_data.candidate.ergo_tree_bytes())?;
    let number = existing.global_index;
    let (Some(hash), Some(by_number)) = (own, by_number) else {
        return Ok(own);
    };
    let listed = match touched.get(&hash) {
        Some(template) => template.segment.may_have_box(number),
        None => table
            .get(hash.as_bytes().as_slice())?
            .and_then(|row| read_indexed_template(&mut VlqReader::new(row.value())).ok())
            .is_some_and(|template| template.segment.may_have_box(number)),
    };
    if listed {
        return Ok(own);
    }
    let found = by_number.template(number, table)?;
    *skipped |= found.is_none();
    Ok(found)
}

/// Perform rollback inside one writer, including checkpoint comparison.
/// The caller emits completion only after this function commits.
fn roll_back_inner(
    store: &IndexerStore,
    expected_meta: &IndexerMeta,
    transactions: &[TxIds],
    block: Option<&IndexerBlock<'_>>,
    block_height: i32,
    changes: &mut Option<Vec<crate::events::BoxChange>>,
) -> Result<IndexerMeta, IndexerError> {
    let height_u64 = expected_meta.indexed_height;
    let write_txn = store.begin_write()?;
    meta_io::check_mutation_checkpoint(&write_txn, expected_meta)?;
    // Mirror apply: set if any secondary unflip is skipped on a drift, flushed
    // to the sticky repair marker before commit.
    let mut secondary_skipped = false;

    // Read + remove the undo entry up front. If it's missing the chain
    // already rejects the reorg as too deep, so failing loudly here
    // mirrors that contract.
    let undo_entry: UndoEntry = {
        let mut undo_table = write_txn.open_table(INDEXER_UNDO)?;
        let guard = undo_table
            .get(height_u64)?
            .ok_or(IndexerError::UndoMissing(height_u64))?;
        let entry = UndoEntry::decode(guard.value())?;
        drop(guard);
        undo_table.remove(height_u64)?;
        entry
    };

    let mut touched_addresses: HashMap<Digest32, IndexedAddress> = HashMap::new();
    let mut touched_templates: HashMap<Digest32, IndexedTemplate> = HashMap::new();
    let mut touched_tokens: HashMap<TokenId, IndexedToken> = HashMap::new();
    // Token ids whose mint contributions were fully reversed in this
    // block. After all per-tx work, any such token whose segment is
    // now empty (no head boxes, no spill segments) must be deleted from
    // INDEXED_TOKEN — the mint that originally created the record was
    // in the rolled-back block. Built up across txs; consumed at flush.
    let mut mint_reversed_in_block: HashSet<TokenId> = HashSet::new();
    let mut spills = SpillStaging::default();

    {
        let mut box_table = write_txn.open_table(INDEXED_BOX)?;
        let mut tx_table = write_txn.open_table(INDEXED_TX)?;
        let mut script_table = write_txn.open_table(RECEIVED_SCRIPTS)?;
        let mut num_box_table = write_txn.open_table(NUMERIC_BOX)?;
        let mut num_tx_table = write_txn.open_table(NUMERIC_TX)?;
        let mut addr_table = write_txn.open_table(INDEXED_ADDRESS)?;
        let mut template_table = write_txn.open_table(INDEXED_TEMPLATE)?;
        let mut token_table = write_txn.open_table(INDEXED_TOKEN)?;
        let mut address_spills = SpillTable::<AddressSpills>::open(&write_txn)?;
        let mut template_spills = SpillTable::<TemplateSpills>::open(&write_txn)?;
        let mut token_spills = SpillTable::<TokenSpills>::open(&write_txn)?;
        // Storage-rent eligibility index inverse: symmetric to apply —
        // deletes on output rollback (the output's row created during
        // apply is removed) and inserts on input rollback (the unspent
        // state of the consumed box is restored). All values are derived
        // from the unchanged `IndexedErgoBox` rows, so the `INDEXER_UNDO`
        // payload does not need to carry them separately.
        let mut storage_rent_table = write_txn.open_table(UNSPENT_BY_CREATION_HEIGHT)?;

        let mut by_number = match block {
            Some(_) => None,
            None => Some(ByNumber::new(transactions, &box_table)?),
        };
        macro_rules! box_and_owner {
            ($box_id:expr, $row:expr) => {
                box_and_owner(
                    $box_id,
                    $row,
                    block,
                    &Lists {
                        txs: &tx_table,
                        scripts: &script_table,
                        addresses: &addr_table,
                        touched: &touched_addresses,
                        unspent: &storage_rent_table,
                    },
                    by_number.as_mut(),
                )
            };
        }

        for tx in transactions.iter().rev() {
            let tx_id = tx.tx_id;

            // Mirror apply.rs's per-tx touched set: each tree_hash that
            // got a tx-segment append needs exactly one tx-segment pop
            // in the inverse.
            let mut tx_touched_order: Vec<Digest32> = Vec::new();
            let mut tx_touched_seen: HashSet<Digest32> = HashSet::new();

            // Recompute the per-tx EIP-4 input_tokens accumulator that
            // apply.rs built up incrementally during step 1. Mint
            // detection in apply only fired for outputs whose tokenId
            // was NOT in this set, so the rollback inverse needs the
            // same set to identify which output tokens to reverse.
            // Genesis (height == 1) had no input processing in apply,
            // so input_tokens is empty there too.
            let input_tokens: HashSet<TokenId> = if block_height > 1 {
                let mut set = HashSet::new();
                for spent in &tx.inputs {
                    let existing_opt = {
                        let raw = box_table.get(spent.as_bytes().as_slice())?;
                        raw.map(|g| box_and_owner!(spent, g.value())).transpose()?
                    };
                    let Some((existing, _)) = existing_opt else {
                        // Same protocol-genesis bypass as the spend
                        // step below: those 3 IDs were never inserted
                        // into `box_table`, so they contribute no token
                        // ids to the EIP-4 mint-detection set.
                        if is_protocol_genesis_box(spent.as_bytes()) {
                            continue;
                        }
                        return Err(IndexerError::BoxMissing {
                            box_id: hex::encode(spent.as_bytes()),
                            height: height_u64,
                            context: BoxMissingContext::RollbackInputTokens,
                        });
                    };
                    for t in &existing.box_data.candidate.tokens {
                        set.insert(t.token_id);
                    }
                }
                set
            } else {
                HashSet::new()
            };

            // Step 1 (inverse): remove outputs in reverse creation order.
            for &box_id in tx.outputs.iter().rev() {
                let raw = box_table
                    .get(box_id.as_bytes().as_slice())?
                    .ok_or_else(|| IndexerError::BoxMissing {
                        box_id: hex::encode(box_id.as_bytes()),
                        height: height_u64,
                        context: BoxMissingContext::RollbackOutput,
                    })?;
                let (existing, owner_tree_hash) = box_and_owner!(&box_id, raw.value())?;
                drop(raw);
                if let Some(changes) = changes {
                    changes.push(crate::events::BoxChange {
                        kind: crate::events::BoxChangeKind::Reverted,
                        box_id,
                        tx_id,
                        record: existing.clone(),
                    });
                }
                let value_delta = existing.box_data.candidate.value as i64;
                let token_deltas = candidate_token_deltas(&existing.box_data.candidate);
                let global_index = existing.global_index;
                box_table.remove(box_id.as_bytes().as_slice())?;
                script_table.remove(box_id.as_bytes().as_slice())?;
                let num_key = (global_index as u64).to_be_bytes();
                num_box_table.remove(num_key.as_slice())?;
                // Storage-rent eligibility delete (inverse of apply
                // step 2's insert). Same compound key the original
                // insert used: the box's own `creationHeight` plus its
                // immutable `global_box_index`.
                storage_rent_remove(
                    &mut storage_rent_table,
                    existing.box_data.candidate.creation_height,
                    global_index,
                )?;

                // Inverse of apply step 2's `add_box` + `append_box_entry`.
                let addr =
                    load_address_into_map(&addr_table, &mut touched_addresses, owner_tree_hash)?;
                addr.balance
                    .as_mut()
                    .ok_or_else(|| IndexerError::AddressBalanceMissing {
                        tree_hash: hex::encode(owner_tree_hash.as_bytes()),
                    })?
                    .subtract_box(value_delta, &token_deltas);
                let popped = pop_box_entry(addr, &mut spills.address, &address_spills)?;
                if popped != global_index {
                    return Err(IndexerError::SegmentTopologyError {
                        detail: format!(
                            "rollback_one_block: box-segment pop mismatch for {}: expected {global_index}, got {popped}",
                            hex::encode(owner_tree_hash.as_bytes()),
                        ),
                    });
                }

                let template_hash = template_of(
                    &existing,
                    by_number.as_mut(),
                    &template_table,
                    &touched_templates,
                    &mut secondary_skipped,
                )?;
                if let Some(template_hash) = template_hash {
                    let template = load_template_into_map(
                        &template_table,
                        &mut touched_templates,
                        template_hash,
                    )?;
                    let popped_template =
                        pop_box_entry(template, &mut spills.template, &template_spills)?;
                    if popped_template != global_index {
                        return Err(IndexerError::SegmentTopologyError {
                            detail: format!(
                                "rollback_one_block: template box-segment pop mismatch for {}: expected {global_index}, got {popped_template}",
                                hex::encode(template_hash.as_bytes()),
                            ),
                        });
                    }
                }

                // Token box-segment rollback (mirror of apply step 2's
                // per-output token segment append). For every token
                // that this output carried, pop one entry from the
                // token's box-segment. Missing emission metadata aborts the
                // write transaction, preserving the checkpoint and undo row.
                for token in &existing.box_data.candidate.tokens {
                    let record = load_required_token_into_map(
                        &token_table,
                        &mut touched_tokens,
                        token.token_id,
                    )?;
                    let popped_token = pop_box_entry(record, &mut spills.token, &token_spills)?;
                    if popped_token != global_index {
                        return Err(IndexerError::SegmentTopologyError {
                            detail: format!(
                                "rollback_one_block: token box-segment pop mismatch for {}: expected {global_index}, got {popped_token}",
                                hex::encode(token.token_id.as_bytes()),
                            ),
                        });
                    }
                }

                // EIP-4 mint reversal (mirror of apply step 2's per-tx
                // mint detection). For every minted token in this
                // output, subtract this output's contribution from the
                // record's emission_amount. Marks the token id for
                // post-flush deletion review — if all of this block's
                // mint contributions reverse and the segment is now
                // empty, the record was created by the rolled-back
                // block and must be removed.
                let first_input_box_id_opt = tx.inputs.first().copied();
                for token in &existing.box_data.candidate.tokens {
                    if let Some(first_input_box_id) = first_input_box_id_opt {
                        if is_mint(&token.token_id, &first_input_box_id, &input_tokens) {
                            let record = touched_tokens.get_mut(&token.token_id).ok_or_else(|| {
                                IndexerError::SegmentTopologyError {
                                    detail: format!(
                                        "rollback_one_block: mint reversal: token {} missing from touched_tokens map (segment-pop pass should have loaded it)",
                                        hex::encode(token.token_id.as_bytes()),
                                    ),
                                }
                            })?;
                            let current = record.emission_amount.unwrap_or(0);
                            record.emission_amount = Some(current.saturating_sub(token.amount));
                            mint_reversed_in_block.insert(token.token_id);
                        }
                    }
                }

                if tx_touched_seen.insert(owner_tree_hash) {
                    tx_touched_order.push(owner_tree_hash);
                }
            }

            // Step 2 (inverse): clear spending fields on inputs.
            // Genesis (height == 1) had no input lookup in apply, so
            // mirror that and skip on rollback too.
            if block_height > 1 {
                for spent in tx.inputs.iter().rev() {
                    let existing_opt = {
                        let raw = box_table.get(spent.as_bytes().as_slice())?;
                        raw.map(|g| box_and_owner!(spent, g.value())).transpose()?
                    };
                    let Some((mut existing, owner_tree_hash)) = existing_opt else {
                        // Mirror apply's protocol-genesis bypass: those
                        // 3 IDs are never inserted into `box_table`, so
                        // their spend on apply was a no-op and the
                        // matching rollback must be a no-op too.
                        if is_protocol_genesis_box(spent.as_bytes()) {
                            continue;
                        }
                        return Err(IndexerError::BoxMissing {
                            box_id: hex::encode(spent.as_bytes()),
                            height: height_u64,
                            context: BoxMissingContext::RollbackInput,
                        });
                    };
                    let value_delta = existing.box_data.candidate.value as i64;
                    let token_deltas = candidate_token_deltas(&existing.box_data.candidate);
                    let spent_global_index = existing.global_index;
                    existing.spending_tx_id = None;
                    existing.spending_height = None;
                    existing.spending_proof = None;
                    if let Some(changes) = changes {
                        changes.push(crate::events::BoxChange {
                            kind: crate::events::BoxChangeKind::Unspent,
                            box_id: *spent,
                            tx_id,
                            record: existing.clone(),
                        });
                    }
                    let bytes =
                        serialize_indexed_box(&existing).map_err(|e| IndexerError::DbDecode {
                            context: "indexed_box encode",
                            source: e,
                        })?;
                    box_table.insert(spent.as_bytes().as_slice(), bytes.as_slice())?;
                    // Storage-rent eligibility re-insert (inverse of
                    // apply step 1's delete). The 5-tuple
                    // `(creationHeight, box_id, global_box_index,
                    // box_value, box_bytes_len)` is reconstructed
                    // entirely from the in-hand `existing`
                    // `IndexedErgoBox` — no `INDEXER_UNDO` payload
                    // extension required.
                    let restored_bytes =
                        existing
                            .box_data
                            .bytes()
                            .map_err(|e| IndexerError::Serialize {
                                context: "box bytes for storage_rent",
                                source: e,
                            })?;
                    let restored_bytes_len: i32 =
                        i32::try_from(restored_bytes.len()).map_err(|_| {
                            IndexerError::LengthExceedsI32 {
                                context: "serialized_box",
                                len: restored_bytes.len(),
                            }
                        })?;
                    storage_rent_insert(
                        &mut storage_rent_table,
                        existing.box_data.candidate.creation_height,
                        spent_global_index,
                        spent,
                        existing.box_data.candidate.value,
                        restored_bytes_len,
                    )?;

                    // Inverse of apply step 1's `subtract_box` + `flip_box_segment_entry`.
                    let addr = load_address_into_map(
                        &addr_table,
                        &mut touched_addresses,
                        owner_tree_hash,
                    )?;
                    addr.balance
                        .as_mut()
                        .ok_or_else(|| IndexerError::AddressBalanceMissing {
                            tree_hash: hex::encode(owner_tree_hash.as_bytes()),
                        })?
                        .add_box(value_delta, &token_deltas);
                    unflip_box_segment_entry(
                        addr,
                        spent_global_index,
                        &mut spills.address,
                        &address_spills,
                    )?;

                    let template_hash = template_of(
                        &existing,
                        by_number.as_mut(),
                        &template_table,
                        &touched_templates,
                        &mut secondary_skipped,
                    )?;
                    if let Some(template_hash) = template_hash {
                        let template = load_template_into_map(
                            &template_table,
                            &mut touched_templates,
                            template_hash,
                        )?;
                        // Secondary index — mirror the apply-side
                        // degrade-not-halt: if the apply skipped this
                        // template's flip on a drift gap, the rollback unflip
                        // would otherwise halt here; tolerate it the same way.
                        let unflip = unflip_box_segment_entry(
                            template,
                            spent_global_index,
                            &mut spills.template,
                            &template_spills,
                        );
                        if tolerate_secondary_drift(
                            "template",
                            &template_hash,
                            spent_global_index,
                            unflip,
                        )? {
                            secondary_skipped = true;
                        }
                    }

                    // Token box-segment sign-flip rollback (mirror of
                    // apply step 1's per-token flip on spend). For each
                    // token the spent box carried, flip the entry from
                    // -gi back to +gi.
                    for token in &existing.box_data.candidate.tokens {
                        let record = load_required_token_into_map(
                            &token_table,
                            &mut touched_tokens,
                            token.token_id,
                        )?;
                        // Secondary index — degrade-not-halt on drift.
                        let unflip = unflip_box_segment_entry(
                            record,
                            spent_global_index,
                            &mut spills.token,
                            &token_spills,
                        );
                        if tolerate_secondary_drift(
                            "token",
                            &token.token_id,
                            spent_global_index,
                            unflip,
                        )? {
                            secondary_skipped = true;
                        }
                    }

                    if tx_touched_seen.insert(owner_tree_hash) {
                        tx_touched_order.push(owner_tree_hash);
                    }
                }
            }

            // Step 3 (inverse): pop tx-segment entry from each touched
            // address, then remove tx record + NUMERIC_TX entry.
            let raw_tx = tx_table.get(tx_id.as_bytes().as_slice())?.ok_or_else(|| {
                IndexerError::TxMissing {
                    tx_id: hex::encode(tx_id.as_bytes()),
                    height: height_u64,
                }
            })?;
            let existing_tx =
                deserialize_indexed_tx(raw_tx.value()).map_err(|e| IndexerError::DbDecode {
                    context: "indexed_tx",
                    source: e,
                })?;
            drop(raw_tx);
            let tx_global = existing_tx.global_index;

            for tree_hash in tx_touched_order.iter().rev() {
                let addr = touched_addresses.get_mut(tree_hash).ok_or_else(|| {
                    IndexerError::SegmentTopologyError {
                        detail: format!(
                            "rollback_one_block: tx-segment pop: missing touched address {}",
                            hex::encode(tree_hash.as_bytes()),
                        ),
                    }
                })?;
                let popped = pop_tx_entry(addr, &mut spills.address, &address_spills)?;
                if popped != tx_global {
                    return Err(IndexerError::SegmentTopologyError {
                        detail: format!(
                            "rollback_one_block: tx-segment pop mismatch for {}: expected {tx_global}, got {popped}",
                            hex::encode(tree_hash.as_bytes()),
                        ),
                    });
                }
            }

            tx_table.remove(tx_id.as_bytes().as_slice())?;
            let num_key = (tx_global as u64).to_be_bytes();
            num_tx_table.remove(num_key.as_slice())?;
        }

        // Scala deletes parents only when all head and spilled history is
        // empty. Remove them from the touched maps so the flushes below
        // cannot reinsert them. These deletes share the rollback writer.
        let empty_addresses: Vec<_> = touched_addresses
            .iter()
            .filter_map(|(tree_hash, addr)| {
                let segment = &addr.segment;
                (segment.boxes.is_empty()
                    && segment.txs.is_empty()
                    && segment.box_segment_count == 0
                    && segment.tx_segment_count == 0)
                    .then_some(*tree_hash)
            })
            .collect();
        for tree_hash in empty_addresses {
            let addr = touched_addresses.remove(&tree_hash).unwrap();
            debug_assert!(addr
                .balance
                .as_ref()
                .is_some_and(|balance| balance.nano_ergs == 0 && balance.tokens.is_empty()));
            addr_table.remove(tree_hash.as_bytes().as_slice())?;
        }

        let empty_templates: Vec<_> = touched_templates
            .iter()
            .filter_map(|(template_hash, template)| {
                (template.segment.boxes.is_empty() && template.segment.box_segment_count == 0)
                    .then_some(*template_hash)
            })
            .collect();
        for template_hash in empty_templates {
            touched_templates.remove(&template_hash);
            template_table.remove(template_hash.as_bytes().as_slice())?;
        }

        // One short-lived writer reused across all four flush passes —
        // every row clears it via `write_then_insert` before emit, so
        // the writer's prior contents (or stale bytes from an earlier
        // row's `?`) cannot leak into the next row.
        let mut writer = VlqWriter::new();
        flush_addresses(&mut addr_table, &mut writer, &touched_addresses)?;
        flush_templates(&mut template_table, &mut writer, &touched_templates)?;

        // Tokens whose mint contributions were fully reversed in this
        // block AND whose segment is now empty must be deleted — the
        // mint that created the record was in the rolled-back block.
        // Token records that still hold segment entries (from earlier
        // blocks) are preserved.
        let mut tokens_to_remove: HashSet<TokenId> = HashSet::new();
        for token_id in &mint_reversed_in_block {
            if let Some(record) = touched_tokens.get(token_id) {
                if record.segment.boxes.is_empty() && record.segment.box_segment_count == 0 {
                    tokens_to_remove.insert(*token_id);
                }
            }
        }
        flush_tokens(
            &mut token_table,
            &mut writer,
            &touched_tokens,
            &tokens_to_remove,
        )?;

        flush_staged_spills(&mut address_spills, &mut writer, &spills.address)?;
        flush_staged_spills(&mut template_spills, &mut writer, &spills.template)?;
        flush_staged_spills(&mut token_spills, &mut writer, &spills.token)?;
    }

    let next = IndexerMeta {
        indexed_height: height_u64 - 1,
        indexed_header_id: undo_entry.prev_indexed_header_id,
        global_tx_index: undo_entry.prev_global_tx_index,
        global_box_index: undo_entry.prev_global_box_index,
    };
    meta_io::write_meta(&write_txn, &next)?;
    if secondary_skipped {
        meta_io::set_secondary_repair_pending(&write_txn)?;
    }

    write_txn.commit()?;

    Ok(next)
}
