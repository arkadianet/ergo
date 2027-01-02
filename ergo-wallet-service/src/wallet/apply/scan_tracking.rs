//! `/scan/*` block-apply tracking: persists pre-computed scan-match
//! records and spend transitions atomically in the chain write-txn,
//! independent of the pubkey-wallet hook in `mod.rs`.
//!
//! Sibling of `mod.rs`; pure impl relocation.

use crate::wallet::tables::*;
use crate::wallet::types::ScanMatchRecord;
use crate::wallet::types::{ScanBoxStatus, ScanTrackedBox, ScanTxRecord};
use redb::{ReadableTable, WriteTransaction};

use super::{is_scan_invalidated, BlockTx};

// ---- `/scan/*` block-apply tracking ----
//
// Independent of the pubkey-wallet hook above and of the
// `WALLET_SCAN_INVALIDATED` flag (which governs wallet-pubkey rescan, not
// scans): registered scans track every applied block forward. Matching itself
// runs on the main thread via the hook (the `ergo-wallet` matcher); here we
// only persist the pre-computed match records + spend transitions, atomically
// in the chain write-txn.

fn scan_ser<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, redb::Error> {
    bincode::serialize(v)
        .map_err(|e| redb::Error::Io(std::io::Error::other(format!("scan serialize: {e}"))))
}

fn scan_de_box(raw: &[u8]) -> Result<ScanTrackedBox, redb::Error> {
    bincode::deserialize(raw).map_err(|e| {
        redb::Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("ScanTrackedBox deserialize: {e}"),
        ))
    })
}

fn scan_de_ids(raw: &[u8]) -> Result<Vec<u16>, redb::Error> {
    bincode::deserialize(raw).map_err(|e| {
        redb::Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("scan index deserialize: {e}"),
        ))
    })
}

/// Live chain-apply variant: skips ALL scan-table writes while
/// `WALLET_SCAN_INVALIDATED` is set (a scan-registry read failure, or a
/// non-replayable reorg), mirroring [`super::apply_block_to_wallet`] /
/// [`crate::wallet::maturity::promote_matured_boxes`]. Otherwise a block whose
/// match pass failed (empty matches) would still mutate the scan tables, and
/// tracking would keep advancing while `/wallet/status` reports `scan_invalidated`. A
/// `/wallet/rescan` (which calls [`apply_block_to_scans_rescan`]) rebuilds them.
pub fn apply_block_to_scans(
    txn: &WriteTransaction,
    scan_matches: &[ScanMatchRecord],
    txs: &[BlockTx<'_>],
    block_height: u32,
    block_id: &[u8; 32],
) -> Result<(), redb::Error> {
    if is_scan_invalidated(txn)? {
        return Ok(());
    }
    apply_block_to_scans_rescan(txn, scan_matches, txs, block_height, block_id)
}

/// Persist a block's scan matches into the scan-box tables, inside the SAME
/// write txn as chain apply. Two phases (mirroring the wallet hook): phase 1
/// creates each matched output as an `Unspent` [`ScanTrackedBox`] (one row per
/// `(scan, box)`) and unions the scans into the box→scans reverse index; phase
/// 2 marks any input that spends a scan-tracked box as `Spent`.
///
/// A box created AND spent within the same block is handled, because phase 1
/// runs before phase 2.
///
/// Privileged: bypasses the `WALLET_SCAN_INVALIDATED` check (the rescan IS the
/// recovery path), so the rescan rebuild calls this directly.
pub fn apply_block_to_scans_rescan(
    txn: &WriteTransaction,
    scan_matches: &[ScanMatchRecord],
    txs: &[BlockTx<'_>],
    block_height: u32,
    block_id: &[u8; 32],
) -> Result<(), redb::Error> {
    apply_scan_txs(txn, scan_matches, txs, block_height, block_id)
}

pub(in crate::wallet) fn apply_scan_txs(
    txn: &WriteTransaction,
    scan_matches: &[ScanMatchRecord],
    txs: &[impl super::TxView],
    block_height: u32,
    block_id: &[u8; 32],
) -> Result<(), redb::Error> {
    let mut boxes_tbl = txn.open_table(WALLET_SCAN_BOXES)?;
    let mut index_tbl = txn.open_table(WALLET_SCAN_BOX_INDEX)?;
    let mut encoded = Vec::new();
    let mut matched_by_box = std::collections::BTreeMap::new();
    let mut ids = Vec::new();
    let mut bytes = Vec::new();

    // Install all creations first so an input later in the same block sees them.
    for rec in scan_matches {
        matched_by_box.insert(rec.box_id, rec.scan_ids.as_slice());
        ids.clear();
        if let Some(g) = index_tbl.get(rec.box_id)? {
            ids = scan_de_ids(&g.value())?;
        }
        ids.extend_from_slice(&rec.scan_ids);
        ids.sort_unstable();
        ids.dedup();
        super::encode_row(&mut encoded, &ids, "scan")?;
        index_tbl.insert(rec.box_id, &encoded)?;

        bytes.clone_from(&rec.box_bytes);
        let mut tb = ScanTrackedBox {
            scan_id: 0,
            box_id: rec.box_id,
            inclusion_height: rec.inclusion_height,
            creation_out_index: rec.creation_out_index,
            box_bytes: bytes,
            status: ScanBoxStatus::Unspent,
        };
        for &sid in &rec.scan_ids {
            tb.scan_id = sid;
            super::encode_row(&mut encoded, &tb, "scan")?;
            boxes_tbl.insert(scan_box_key(sid, &rec.box_id), &encoded)?;
        }
        bytes = tb.box_bytes;
    }

    // Finish each transaction's spend transitions and scan-id union together.
    // A block with no new matches can still spend previously tracked boxes.
    let mut txs_tbl = txn.open_table(WALLET_SCAN_TXS)?;
    let mut record = ScanTxRecord {
        tx_id: [0; 32],
        block_height,
        block_id: *block_id,
        scan_ids: Vec::new(),
        created: Vec::new(),
        spent: Vec::new(),
    };
    for tx in txs {
        record.tx_id = tx.id();
        record.created.clear();
        record.spent.clear();
        record.scan_ids.clear();
        for &input in tx.inputs() {
            let ids = match index_tbl.get(input)? {
                Some(g) => scan_de_ids(&g.value())?,
                None => continue,
            };
            record.spent.push(input);
            record.scan_ids.extend_from_slice(&ids);
            for sid in ids {
                let key = scan_box_key(sid, &input);
                let mut tb = match boxes_tbl.get(key)? {
                    Some(g) => scan_de_box(&g.value())?,
                    None => continue,
                };
                if matches!(tb.status, ScanBoxStatus::Unspent) {
                    tb.status = ScanBoxStatus::Spent {
                        spent_in_tx: record.tx_id,
                        spent_at: block_height,
                    };
                    super::encode_row(&mut encoded, &tb, "scan")?;
                    boxes_tbl.insert(key, &encoded)?;
                }
            }
        }
        if !matched_by_box.is_empty() {
            for output in tx.outputs() {
                if let Some(ids) = matched_by_box.get(&output.box_id) {
                    record.created.push(output.box_id);
                    record.scan_ids.extend_from_slice(ids);
                }
            }
        }
        if record.scan_ids.is_empty() {
            continue;
        }
        record.scan_ids.sort_unstable();
        record.scan_ids.dedup();
        super::encode_row(&mut encoded, &record, "scan")?;
        txs_tbl.insert(wallet_tx_key(block_height, &record.tx_id), &encoded)?;
    }
    Ok(())
}

/// Roll back a block's scan tracking (mirror of [`apply_block_to_scans`]),
/// inside the SAME write txn as chain rollback. For each tx in REVERSE order:
///   - un-spend inputs that were spent AT this height by THIS tx;
///   - remove output boxes created in this block (looked up via the reverse
///     index, so the original match records aren't needed at rollback).
///
/// Reorg rolls back tip-down, so a box created here but spent in a later block
/// is first un-spent (that later block's rollback) and then removed here.
pub fn rollback_scans_from_block(
    txn: &WriteTransaction,
    txs: &[BlockTx<'_>],
    block_height: u32,
) -> Result<(), redb::Error> {
    let mut boxes_tbl = txn.open_table(WALLET_SCAN_BOXES)?;
    let mut index_tbl = txn.open_table(WALLET_SCAN_BOX_INDEX)?;
    let mut txs_tbl = txn.open_table(WALLET_SCAN_TXS)?;

    for tx in txs.iter().rev() {
        // Remove this tx's scan-tx row (if present) — mirror of apply.
        txs_tbl.remove(wallet_tx_key(block_height, &tx.tx_id))?;

        // Un-spend inputs spent at this height by this tx.
        for input_box_id in tx.inputs {
            let ids = match index_tbl.get(*input_box_id)? {
                Some(g) => scan_de_ids(&g.value())?,
                None => continue,
            };
            for sid in ids {
                let key = scan_box_key(sid, input_box_id);
                let raw = match boxes_tbl.get(key)? {
                    Some(g) => g.value(),
                    None => continue,
                };
                let mut tb = scan_de_box(&raw)?;
                if let ScanBoxStatus::Spent {
                    spent_at,
                    spent_in_tx,
                } = &tb.status
                {
                    if *spent_at == block_height && spent_in_tx == &tx.tx_id {
                        tb.status = ScanBoxStatus::Unspent;
                        boxes_tbl.insert(key, scan_ser(&tb)?)?;
                    }
                }
            }
        }
        // Remove outputs created by this tx (via the reverse index).
        for output in tx.outputs {
            let ids = match index_tbl.get(output.box_id)? {
                Some(g) => scan_de_ids(&g.value())?,
                None => continue,
            };
            for sid in ids {
                boxes_tbl.remove(scan_box_key(sid, &output.box_id))?;
            }
            index_tbl.remove(output.box_id)?;
        }
    }
    Ok(())
}

/// Rewind scan tracking to `start_height` without replaying the removed
/// blocks. Rows created at or above the boundary are removed, and boxes that
/// were spent at or above it return to `Unspent`. This is the range-rewind
/// counterpart used by a retained-history reorg, where the orphaned block
/// transactions are no longer available to [`rollback_scans_from_block`].
pub fn rewind_scans_from_height(
    txn: &WriteTransaction,
    start_height: u32,
) -> Result<(), redb::Error> {
    use crate::wallet::store::{edit_history, RowEdit};

    let mut boxes = txn.open_table(WALLET_SCAN_BOXES)?;
    let mut index = txn.open_table(WALLET_SCAN_BOX_INDEX)?;
    let mut encoded = Vec::new();
    edit_history(&mut boxes, |_, raw| -> Result<_, redb::Error> {
        let mut tracked = scan_de_box(raw)?;
        if tracked.inclusion_height >= start_height {
            let id = tracked.box_id;
            let Some(row) = index.get(id)? else {
                return Ok(RowEdit::Remove);
            };
            let mut ids = scan_de_ids(&row.value())?;
            drop(row);
            ids.retain(|&scan_id| scan_id != tracked.scan_id);
            if ids.is_empty() {
                index.remove(id)?;
            } else {
                super::encode_row(&mut encoded, &ids, "scan")?;
                index.insert(id, &encoded)?;
            }
            return Ok(RowEdit::Remove);
        }
        if matches!(tracked.status, ScanBoxStatus::Spent { spent_at, .. } if spent_at >= start_height)
        {
            tracked.status = ScanBoxStatus::Unspent;
            super::encode_row(raw, &tracked, "scan")?;
            return Ok(RowEdit::Update);
        }
        Ok(RowEdit::Keep)
    })?;
    txn.open_table(WALLET_SCAN_TXS)?
        .retain_in(wallet_tx_key(start_height, &[0; 32]).., |_, _| false)?;
    Ok(())
}

/// Drop ALL scan-tracked boxes + the reverse index, inside the chain
/// write-txn. Called from the reorg paths that cannot replay a block's txs
/// (pruned / unreadable section) and so can't selectively roll scans back:
/// rather than leave orphaned-fork boxes visible via `/scan/*Boxes`, we clear
/// the scan tables so scans re-track forward from the new tip. (Those paths
/// already force-invalidate the wallet for a full rescan; rebuilding scan
/// history is a follow-up — there is no scan rescan yet.)
pub fn clear_scan_tracking(txn: &WriteTransaction) -> Result<(), redb::Error> {
    macro_rules! clear_table {
        ($table:expr) => {
            match txn.open_table($table) {
                Ok(table) => {
                    drop(table);
                    txn.delete_table($table)?;
                }
                Err(redb::TableError::TableDoesNotExist(_)) => {}
                Err(error) => return Err(error.into()),
            }
        };
    }
    clear_table!(WALLET_SCAN_BOXES);
    clear_table!(WALLET_SCAN_BOX_INDEX);
    clear_table!(WALLET_SCAN_TXS);
    Ok(())
}

pub fn clear_scan_registry(txn: &WriteTransaction) -> Result<(), redb::Error> {
    clear_scan_tracking(txn)?;
    match txn.open_table(WALLET_SCANS) {
        Ok(table) => {
            drop(table);
            txn.delete_table(WALLET_SCANS)?;
        }
        Err(redb::TableError::TableDoesNotExist(_)) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}
