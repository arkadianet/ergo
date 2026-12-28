//! Mining-reward maturity gating per Scala `WalletScanLogic.scala:92`.
//!
//! On every block apply, the Immature boxes whose `matures_at` the new
//! tip reaches become Confirmed; `WALLET_IMMATURE_BOXES` lists them by
//! that height. This is invoked AFTER `apply_block_to_wallet` so the
//! new tip's outputs are first inserted as Immature (if miner-reward
//! shape), THEN any previously-immature boxes that mature THIS block
//! get promoted.
//!
//! Called from the chain apply hook in the SAME redb write txn.

#![allow(clippy::result_large_err)] // redb::Error shape is fixed upstream

use crate::wallet::tables::*;
use crate::wallet::types::{BoxStatus, WalletBox};
use redb::{ReadableTable, WriteTransaction};

/// Record that `box_id` matures at `matures_at`. Every write of an
/// [`BoxStatus::Immature`] box goes with this, in the same transaction.
pub(crate) fn note_immature(
    txn: &WriteTransaction,
    box_id: &[u8; 32],
    matures_at: u32,
) -> Result<(), redb::Error> {
    txn.open_table(WALLET_IMMATURE_BOXES)?
        .insert(immature_box_key(matures_at, box_id), ())?;
    Ok(())
}

/// Make the table of immature boxes hold a row for each of them, from
/// `WALLET_BOXES`. Rows that no box needs are dropped.
pub(crate) fn rebuild_immature_boxes(txn: &WriteTransaction) -> Result<(), redb::Error> {
    let boxes_tbl = txn.open_table(WALLET_BOXES)?;
    let mut immature_tbl = txn.open_table(WALLET_IMMATURE_BOXES)?;
    let mut wanted = std::collections::BTreeSet::new();
    for entry in boxes_tbl.iter()? {
        let (box_id, value) = entry?;
        if let BoxStatus::Immature { matures_at } = decode_box(&value.value())?.status {
            wanted.insert(immature_box_key(matures_at, &box_id.value()));
        }
    }
    immature_tbl.retain(|key, ()| wanted.remove(&key))?;
    for key in wanted {
        immature_tbl.insert(key, ())?;
    }
    Ok(())
}

fn decode_box(raw: &[u8]) -> Result<WalletBox, redb::Error> {
    bincode::deserialize(raw).map_err(|e| {
        redb::Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("WalletBox deserialize: {e}"),
        ))
    })
}

fn encode_box(wallet_box: &WalletBox) -> Result<Vec<u8>, redb::Error> {
    bincode::serialize(wallet_box)
        .map_err(|e| redb::Error::Io(std::io::Error::other(format!("WalletBox serialize: {e}"))))
}

/// Promote all Immature boxes whose `matures_at <= new_tip_height`
/// to Confirmed. Reads only the rows of `WALLET_IMMATURE_BOXES` up to that
/// height, so the work does not grow with the boxes the wallet has held.
///
/// Live-apply maturity promotion. Same invalidated-gating as
/// `apply_block_to_wallet` — no-op when scan is invalidated.
/// Rescan replay uses `promote_matured_boxes_rescan` (bypasses check).
pub fn promote_matured_boxes(
    txn: &WriteTransaction,
    new_tip_height: u32,
) -> Result<usize, redb::Error> {
    if crate::wallet::apply::is_scan_invalidated(txn)? {
        return Ok(0);
    }
    promote_matured_boxes_rescan(txn, new_tip_height)
}

/// Privileged rescan-replay variant. Used by
/// `WalletScanService::rescan_full_rebuild` inside the per-block
/// txn during replay.
pub fn promote_matured_boxes_rescan(
    txn: &WriteTransaction,
    new_tip_height: u32,
) -> Result<usize, redb::Error> {
    let mut immature_tbl = txn.open_table(WALLET_IMMATURE_BOXES)?;
    let due = immature_box_key(new_tip_height, &[0xff; 32]);
    let mature: Vec<[u8; 36]> = immature_tbl
        .range(..=due)?
        .map(|entry| entry.map(|(key, _)| key.value()))
        .collect::<Result<_, _>>()?;
    if mature.is_empty() {
        return Ok(0);
    }
    let mut boxes_tbl = txn.open_table(WALLET_BOXES)?;
    let mut promoted = 0usize;
    for key in mature {
        immature_tbl.remove(key)?;
        let mut box_id = [0u8; 32];
        box_id.copy_from_slice(&key[4..]);
        let existing = boxes_tbl.get(box_id)?.map(|row| decode_box(&row.value()));
        let Some(mut wallet_box) = existing.transpose()? else {
            continue;
        };
        match wallet_box.status {
            BoxStatus::Immature { matures_at } if matures_at <= new_tip_height => {
                wallet_box.status = BoxStatus::Confirmed;
                boxes_tbl.insert(box_id, encode_box(&wallet_box)?)?;
                promoted += 1;
            }
            _ => {}
        }
    }
    Ok(promoted)
}

/// On rollback, un-promote any boxes that should now be Immature
/// again. A box that was Confirmed before rollback but whose
/// `creation_height + REWARD_MATURITY_MAINNET` exceeds the new tip
/// height after rollback transitions back to Immature.
///
/// Only applies to boxes with provenance = MinerReward — non-reward
/// boxes don't have maturity gating.
pub fn unpromote_matured_boxes(
    txn: &WriteTransaction,
    new_tip_height: u32,
) -> Result<usize, redb::Error> {
    use crate::wallet::apply::REWARD_MATURITY_MAINNET;
    use crate::wallet::types::BoxProvenance;

    let mut boxes_tbl = txn.open_table(WALLET_BOXES)?;
    let mut unpromoted = 0usize;
    let mut to_unpromote: Vec<[u8; 32]> = Vec::new();

    for entry in boxes_tbl.iter()? {
        let (k, v) = entry?;
        let wb = decode_box(&v.value())?;
        if !matches!(wb.provenance, BoxProvenance::MinerReward) {
            continue;
        }
        if !matches!(wb.status, BoxStatus::Confirmed) {
            continue;
        }
        let matures_at =
            crate::wallet::utxo_scan::reward_creation_height(txn, wb.box_id, wb.creation_height)?
                .saturating_add(REWARD_MATURITY_MAINNET);
        if matures_at > new_tip_height {
            to_unpromote.push(k.value());
        }
    }

    for box_id in to_unpromote {
        let existing: Option<Vec<u8>> = boxes_tbl.get(box_id)?.map(|g| g.value().to_owned());
        if let Some(raw_bytes) = existing {
            let mut wb = decode_box(&raw_bytes)?;
            let matures_at = crate::wallet::utxo_scan::reward_creation_height(
                txn,
                wb.box_id,
                wb.creation_height,
            )?
            .saturating_add(REWARD_MATURITY_MAINNET);
            wb.status = BoxStatus::Immature { matures_at };
            boxes_tbl.insert(box_id, encode_box(&wb)?)?;
            note_immature(txn, &box_id, matures_at)?;
            unpromoted += 1;
        }
    }
    Ok(unpromoted)
}
