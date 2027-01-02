//! Wallet apply / rollback hook. Called from the chain state
//! integration so wallet state advances atomically with chain state —
//! both writes share the same `WriteTransaction`, both commit or both abort.
//!
//! Classification per Scala `WalletScanLogic.scala:92-93,168,183-209`:
//! - Output with ErgoTree bytes in `WalletState::tracked_p2pk_trees`
//!   → record as Confirmed (or Immature if miner-reward shape).
//! - Output whose ErgoTree matches the mining-reward template (top-
//!   level `{ height > rewardWithdrawal && proveDlog(p) }`) AND
//!   goes to a tracked pubkey → MinerReward { matures_at }.
//! - Input box_id present in `WALLET_BOXES` → mark Spent.
//! - Everything else: ignored.

#![allow(clippy::result_large_err)] // redb::Error shape is fixed upstream

use crate::wallet::tables::*;
use crate::wallet::types::{BoxProvenance, BoxStatus, WalletBox, WalletTransaction};
use redb::{ReadableTable, WriteTransaction};
use std::collections::{BTreeMap, BTreeSet};

/// Mining-reward maturity per Scala `WalletScanLogic`:
/// mainnet = 720 blocks. Hardcoded to mainnet; testnet/devnet
/// support requires integrators surfacing a network-aware constant.
pub const REWARD_MATURITY_MAINNET: u32 = 720;

/// Minimal block-tx view the apply hook needs. The chain integration
/// constructs this from its full transaction representation.
pub struct BlockTx<'a> {
    pub tx_id: [u8; 32],
    pub inputs: &'a [[u8; 32]], // box ids referenced
    pub outputs: &'a [BlockOutput<'a>],
}

pub struct BlockOutput<'a> {
    pub box_id: [u8; 32],
    pub output_index: u16,
    /// Canonical ErgoTree bytes (the bytes that go on disk in the
    /// block's BlockTransactions section). For a miner-reward box,
    /// these are the WRAPPER-script bytes (not bare P2PK) — Scala
    /// `WalletScanLogic.scala:183-209` recognizes mining rewards via
    /// the wrapper shape, NOT via tracked-tree membership.
    pub ergo_tree_bytes: &'a [u8],
    pub value: u64,
    pub assets: Vec<([u8; 32], u64)>,
    /// If `Some(pk)`, this output's ErgoTree matched the canonical
    /// mining-reward template `{ HEIGHT >= rewardUnlockHeight &&
    /// proveDlog(pk) }`, and `pk` is the 33-byte compressed pubkey
    /// embedded in the proveDlog branch. The apply hook checks
    /// `pk ∈ wallet.cached_pubkeys` to decide whether THIS wallet
    /// owns the reward.
    ///
    /// `None` means: not a miner-reward shape. The output is then
    /// classified by bare-P2PK tracked-tree membership against
    /// `wallet.tracked_p2pk_trees` (which is the Owned/Custom
    /// branch).
    ///
    /// Integrator extracts both the shape match and the embedded
    /// pubkey at parse time. If the integrator mis-classifies (e.g.,
    /// a non-reward wrapper script that happens to embed a tracked
    /// pubkey is flagged as MinerReward), the consequence is wrong
    /// maturity window — not a spending-correctness break.
    pub miner_reward_pubkey: Option<[u8; 33]>,
    /// Full serialized box bytes (`serialize_ergo_box`), stored in
    /// `WALLET_BOX_BYTES` for matched wallet boxes so the reserved-scan reads
    /// (`/scan/{unspent,spent}Boxes/9|10`) can surface the box. May be empty —
    /// the live builder reuses the box-id serialization to fill it for free, but
    /// callers that don't have the bytes pass `&[]`, in which case the read
    /// degrades to empty `bytes` until a `/wallet/rescan` backfills it.
    pub box_bytes: &'a [u8],
}

// Both the public borrowed hook and the owned storage payload use the same
// apply logic. Iterating these views needs no block-sized adapter, and a
// token list is copied only when a box actually belongs to this wallet.
pub(super) struct OutputRef<'a> {
    box_id: [u8; 32],
    output_index: u16,
    ergo_tree_bytes: &'a [u8],
    value: u64,
    assets: &'a [([u8; 32], u64)],
    miner_reward_pubkey: Option<[u8; 33]>,
    box_bytes: &'a [u8],
}

pub(super) trait TxView {
    fn id(&self) -> [u8; 32];
    fn inputs(&self) -> &[[u8; 32]];
    fn outputs(&self) -> impl Iterator<Item = OutputRef<'_>>;
}

impl TxView for BlockTx<'_> {
    fn id(&self) -> [u8; 32] {
        self.tx_id
    }
    fn inputs(&self) -> &[[u8; 32]] {
        self.inputs
    }
    fn outputs(&self) -> impl Iterator<Item = OutputRef<'_>> {
        self.outputs.iter().map(|o| OutputRef {
            box_id: o.box_id,
            output_index: o.output_index,
            ergo_tree_bytes: o.ergo_tree_bytes,
            value: o.value,
            assets: &o.assets,
            miner_reward_pubkey: o.miner_reward_pubkey,
            box_bytes: o.box_bytes,
        })
    }
}

impl TxView for crate::wallet::types::OwnedBlockTxData {
    fn id(&self) -> [u8; 32] {
        self.tx_id
    }
    fn inputs(&self) -> &[[u8; 32]] {
        &self.inputs
    }
    fn outputs(&self) -> impl Iterator<Item = OutputRef<'_>> {
        self.outputs.iter().map(|o| OutputRef {
            box_id: o.box_id,
            output_index: o.output_index,
            ergo_tree_bytes: &o.ergo_tree_bytes,
            value: o.value,
            assets: &o.assets,
            miner_reward_pubkey: o.miner_reward_pubkey,
            box_bytes: &o.box_bytes,
        })
    }
}

pub struct BoundBlockTxs<'a> {
    outputs: Vec<Vec<BlockOutput<'a>>>,
    meta: Vec<([u8; 32], &'a [[u8; 32]])>,
}

impl<'a> BoundBlockTxs<'a> {
    pub fn as_block_txs(&self) -> Vec<BlockTx<'_>> {
        self.meta
            .iter()
            .zip(self.outputs.iter())
            .map(|((tx_id, inputs), outputs)| BlockTx {
                tx_id: *tx_id,
                inputs,
                outputs: outputs.as_slice(),
            })
            .collect()
    }
}

pub fn owned_to_block_txs(owned: &[crate::wallet::types::OwnedBlockTxData]) -> BoundBlockTxs<'_> {
    let outputs = owned
        .iter()
        .map(|data| {
            data.outputs
                .iter()
                .map(|output| BlockOutput {
                    box_id: output.box_id,
                    output_index: output.output_index,
                    ergo_tree_bytes: &output.ergo_tree_bytes,
                    value: output.value,
                    assets: output.assets.clone(),
                    miner_reward_pubkey: output.miner_reward_pubkey,
                    box_bytes: &output.box_bytes,
                })
                .collect()
        })
        .collect();
    let meta = owned
        .iter()
        .map(|data| (data.tx_id, data.inputs.as_slice()))
        .collect();
    BoundBlockTxs { outputs, meta }
}

/// Apply a single full block to the wallet tables. Called inside
/// the SAME redb write txn as chain apply.
///
/// Order matters: for each tx in block-order, process inputs THEN
/// outputs (so a same-block create-then-spend correctly transitions
/// the created box through Confirmed → Spent in one txn).
///
/// Live chain-apply path. Checks the persistent
/// `WALLET_SCAN_INVALIDATED` flag and SKIPS ALL wallet side-effects
/// (input-marking, output-classification, maturity-promotion, AND
/// `WALLET_SCAN_HEIGHT` advance) when set. The chain-apply
/// integrator should still proceed with chain state; only the
/// wallet hook no-ops.
///
/// Use this from the chain-apply hook. For rescan replay, use
/// `apply_block_to_wallet_rescan` (the privileged variant that
/// bypasses the invalidated check).
///
/// The apply hook is data-driven, not type-driven: the integrator
/// passes the wallet's `tracked_p2pk_trees` (a `BTreeSet<Vec<u8>>`
/// of canonical P2PK tree bytes) and `cached_pubkeys` (a
/// `BTreeMap<u64, [u8; 33]>` of derivation-index → pubkey bytes)
/// directly. This keeps the persistence core independent of live wallet
/// state and chain-runtime types.
pub fn apply_block_to_wallet(
    txn: &WriteTransaction,
    tracked_p2pk_trees: &BTreeSet<Vec<u8>>,
    cached_pubkeys: &BTreeMap<u64, [u8; 33]>,
    block_height: u32,
    block_id: &[u8; 32],
    txs: &[BlockTx<'_>],
) -> Result<(), redb::Error> {
    if is_scan_invalidated(txn)? {
        return Ok(()); // pause ALL wallet side-effects
    }
    apply_block_to_wallet_rescan(
        txn,
        tracked_p2pk_trees,
        cached_pubkeys,
        block_height,
        block_id,
        txs,
    )
}

/// Privileged rescan-replay variant. Bypasses the invalidated check
/// since rescan IS the recovery path from invalidated state. The
/// caller (`WalletScanService::rescan_full_rebuild`) is responsible
/// for setting/clearing `WALLET_SCAN_INVALIDATED` around the full
/// replay loop.
pub fn apply_block_to_wallet_rescan(
    txn: &WriteTransaction,
    tracked_p2pk_trees: &BTreeSet<Vec<u8>>,
    cached_pubkeys: &BTreeMap<u64, [u8; 33]>,
    block_height: u32,
    block_id: &[u8; 32],
    txs: &[BlockTx<'_>],
) -> Result<(), redb::Error> {
    apply_wallet_txs(
        txn,
        tracked_p2pk_trees,
        cached_pubkeys,
        block_height,
        block_id,
        txs,
        false,
    )
}

/// Apply one block's effect for keys that are *new to an already populated*
/// wallet, without touching the scan cursor.
///
/// Used to backfill a key from blocks the wallet has already passed (or never
/// scanned, after an indexer-assisted restore). The caller supplies only the
/// new keys' trees and pubkeys, so outputs to the wallet's older keys are
/// neither re-inserted nor reclassified; inputs that spend an older key's box
/// find it already spent and change nothing. A transaction the wallet had
/// already recorded keeps its earlier outputs and inputs: the record is the
/// union of both, in the transaction's own order, which is exactly what one
/// scan with every key would have written.
pub fn apply_block_to_wallet_backfill(
    txn: &WriteTransaction,
    tracked_p2pk_trees: &BTreeSet<Vec<u8>>,
    cached_pubkeys: &BTreeMap<u64, [u8; 33]>,
    block_height: u32,
    block_id: &[u8; 32],
    txs: &[BlockTx<'_>],
) -> Result<(), redb::Error> {
    apply_wallet_txs(
        txn,
        tracked_p2pk_trees,
        cached_pubkeys,
        block_height,
        block_id,
        txs,
        true,
    )
}

/// The caller checks invalidation for live blocks. Backfill merges old
/// transaction tags and leaves the cursor where it was.
pub(super) fn apply_wallet_txs(
    txn: &WriteTransaction,
    tracked_p2pk_trees: &BTreeSet<Vec<u8>>,
    cached_pubkeys: &BTreeMap<u64, [u8; 33]>,
    block_height: u32,
    block_id: &[u8; 32],
    txs: &[impl TxView],
    backfill: bool,
) -> Result<(), redb::Error> {
    if !txs.is_empty() {
        let mut boxes = txn.open_table(WALLET_BOXES)?;
        let mut by_tx = txn.open_table(WALLET_BOXES_BY_TX)?;
        let mut box_bytes = txn.open_table(WALLET_BOX_BYTES)?;
        let mut transactions = txn.open_table(WALLET_TXS)?;
        let mut encoded = Vec::new();
        let mut assets = Vec::new();
        let mut record = WalletTransaction {
            tx_id: [0; 32],
            block_height,
            block_id: *block_id,
            wallet_outputs: Vec::new(),
            wallet_inputs: Vec::new(),
        };

        for tx in txs {
            let tx_id = tx.id();
            record.tx_id = tx_id;
            record.wallet_inputs.clear();
            record.wallet_outputs.clear();
            for &input in tx.inputs() {
                // This one lookup serves both spend marking and transaction
                // tagging. Even an already-spent hit belongs in the latter.
                let Some(row) = boxes.get(input)? else {
                    continue;
                };
                let mut wb: WalletBox = bincode::deserialize(&row.value()).map_err(|e| {
                    redb::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("WalletBox deserialize: {e}"),
                    ))
                })?;
                drop(row);
                record.wallet_inputs.push(input);
                if !matches!(wb.status, BoxStatus::Spent { .. }) {
                    wb.status = BoxStatus::Spent {
                        spent_in_tx: tx_id,
                        spent_at: block_height,
                    };
                    encode_row(&mut encoded, &wb, "WalletBox")?;
                    boxes.insert(input, &encoded)?;
                }
            }

            for output in tx.outputs() {
                let (status, provenance) = if let Some(pk) = output.miner_reward_pubkey {
                    if !cached_pubkeys.values().any(|tracked| tracked == &pk) {
                        continue;
                    }
                    let matures_at = block_height.saturating_add(REWARD_MATURITY_MAINNET);
                    (
                        BoxStatus::Immature { matures_at },
                        BoxProvenance::MinerReward,
                    )
                } else if tracked_p2pk_trees.contains(output.ergo_tree_bytes) {
                    (BoxStatus::Confirmed, BoxProvenance::Owned)
                } else {
                    continue;
                };
                assets.clear();
                assets.extend_from_slice(output.assets);
                let wb = WalletBox {
                    box_id: output.box_id,
                    creation_tx_id: tx_id,
                    creation_output_index: output.output_index,
                    creation_height: block_height,
                    value: output.value,
                    assets,
                    status,
                    provenance,
                };
                encode_row(&mut encoded, &wb, "WalletBox")?;
                assets = wb.assets;
                boxes.insert(output.box_id, &encoded)?;
                if let BoxStatus::Immature { matures_at } = status {
                    super::maturity::note_immature(txn, &output.box_id, matures_at)?;
                }
                by_tx.insert(box_by_tx_key(&tx_id, output.output_index), output.box_id)?;
                if !output.box_bytes.is_empty() {
                    encoded.clear();
                    encoded.extend_from_slice(output.box_bytes);
                    box_bytes.insert(output.box_id, &encoded)?;
                }
                record.wallet_outputs.push(output.box_id);
            }

            let key = wallet_tx_key(block_height, &tx_id);
            let merged = if backfill {
                transactions
                    .get(key)?
                    .map(|row| merge_backfill(tx, &record, &row.value()))
                    .transpose()?
            } else {
                None
            };
            let row = match &merged {
                Some(prior) => prior,
                None if record.wallet_inputs.is_empty() && record.wallet_outputs.is_empty() => {
                    continue
                }
                None => &record,
            };
            encode_row(&mut encoded, row, "WalletTransaction")?;
            transactions.insert(key, &encoded)?;
        }
    }
    if !backfill {
        set_scan_cursor(txn, block_height, (block_height > 0).then_some(block_id))?;
    }
    Ok(())
}

/// Preserve the original record's block identity. Union old and newly
/// recognized ids in transaction order before writing the row once.
fn merge_backfill(
    tx: &impl TxView,
    record: &WalletTransaction,
    previous: &[u8],
) -> Result<WalletTransaction, redb::Error> {
    let mut prior: WalletTransaction = bincode::deserialize(previous).map_err(|e| {
        redb::Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("WalletTransaction deserialize: {e}"),
        ))
    })?;
    let outputs: BTreeSet<_> = prior
        .wallet_outputs
        .into_iter()
        .chain(record.wallet_outputs.iter().copied())
        .collect();
    let inputs: BTreeSet<_> = prior
        .wallet_inputs
        .into_iter()
        .chain(record.wallet_inputs.iter().copied())
        .collect();
    prior.wallet_outputs = tx
        .outputs()
        .map(|o| o.box_id)
        .filter(|id| outputs.contains(id))
        .collect();
    prior.wallet_inputs = tx
        .inputs()
        .iter()
        .copied()
        .filter(|id| inputs.contains(id))
        .collect();
    Ok(prior)
}

pub(super) fn encode_row(
    bytes: &mut Vec<u8>,
    row: &impl serde::Serialize,
    name: &str,
) -> Result<(), redb::Error> {
    bytes.clear();
    bincode::serialize_into(bytes, row)
        .map_err(|e| redb::Error::Io(std::io::Error::other(format!("{name} serialize: {e}"))))
}

/// Read the persistent "scan invalidated" flag. Returns false if
/// the table doesn't exist yet (fresh wallet) or contains false.
pub fn is_scan_invalidated(txn: &WriteTransaction) -> Result<bool, redb::Error> {
    match txn.open_table(WALLET_SCAN_INVALIDATED) {
        Ok(t) => Ok(t.get(())?.map(|g| g.value()).unwrap_or(false)),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub fn set_scan_cursor(
    txn: &WriteTransaction,
    height: u32,
    header_id: Option<&[u8; 32]>,
) -> Result<(), redb::Error> {
    let mut height_table = txn.open_table(WALLET_SCAN_HEIGHT)?;
    let mut header_table = txn.open_table(WALLET_SCAN_HEADER_ID)?;
    height_table.insert((), height)?;
    if let Some(header_id) = header_id {
        header_table.insert((), *header_id)?;
    } else {
        header_table.remove(())?;
    }
    Ok(())
}

/// Rewind the cursor after per-block rollback has lowered its height.
///
/// Per-block rollback owns lowering the height and removes the header row;
/// this final call owns restoring the surviving tip identity. A missing header
/// at an equal height is therefore a repairable intermediate state.
pub fn rewind_scan_cursor(
    txn: &WriteTransaction,
    target_height: u32,
    target_header_id: Option<&[u8; 32]>,
) -> Result<(), redb::Error> {
    let current = {
        let height_table = txn.open_table(WALLET_SCAN_HEIGHT)?;
        let current = height_table.get(())?.map(|row| row.value());
        current
    };
    let Some(current) = current else {
        return Ok(());
    };
    if current < target_height {
        return Ok(());
    }
    if current > target_height {
        return set_scan_cursor(txn, target_height, target_header_id);
    }
    let stored = {
        let header_table = txn.open_table(WALLET_SCAN_HEADER_ID)?;
        let stored = header_table.get(())?.map(|row| row.value());
        stored
    };
    match (stored, target_header_id) {
        (None, Some(header_id)) => set_scan_cursor(txn, target_height, Some(header_id)),
        (None, None) => Ok(()),
        (Some(stored), Some(expected)) if stored == *expected => Ok(()),
        _ => Err(redb::Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "wallet scan cursor header mismatch",
        ))),
    }
}

/// Trait the integrator implements to give rollback access to the
/// rescan-cancellation primitive. Wiring is explicit so the
/// integrator can't omit it.
///
/// Production impl (in `ergo-node/src/wallet_boot.rs`): revokes
/// the active rescan identity immediately. When cancellation requires
/// invalidation, `WALLET_SCAN_INVALIDATED = true` is written via the supplied
/// `txn`, so rollback's table changes and durable invalidation commit atomically.
/// A replacement rescan owns a different identity; the cancelled task cannot
/// regain ownership or clear its successor's flags and durable invalidation.
pub trait RescanGuard {
    /// Abort any in-progress rescan AND invalidate wallet scan
    /// state IF (and only if) a rescan was actually running.
    /// Called from `rollback_block_from_wallet` on EVERY rollback
    /// (success or failure) — the wallet may have been partially
    /// reorged by an active rescan, so any rescan-in-progress
    /// becomes invalid once the underlying chain rolls back. A
    /// successful rollback without an active rescan is a no-op:
    /// wallet state is consistent with the rolled-back chain, no
    /// invalidation needed.
    fn abort_in_progress(&self, txn: &WriteTransaction) -> Result<(), redb::Error>;

    /// Unconditionally invalidate wallet scan state. Called from
    /// `StateStore::rollback_to`'s failure branches (missing block
    /// section, block-section read error) where wallet history
    /// cannot be reliably maintained against chain state. The next
    /// restart sees `WALLET_SCAN_INVALIDATED = true` and triggers
    /// a full rescan. Distinct from `abort_in_progress` because
    /// this path must invalidate even when no rescan was active —
    /// the wallet is stale by construction, not by interrupted
    /// work.
    fn force_invalidate(&self, txn: &WriteTransaction) -> Result<(), redb::Error>;
}

/// Rollback a previously-applied block from the wallet tables.
/// Called inside the SAME redb write txn as chain rollback, after
/// the chain rollback completes — wallet state regresses to match.
///
/// For each tx in REVERSE order:
/// - Outputs that were inserted into WALLET_BOXES are removed.
/// - Inputs whose target box transitioned to Spent at this height
///   transition back to their pre-spend status.
///
/// Determining the pre-spend status: we stored it implicitly by
/// keeping the box around in the Spent state. To rollback, we
/// transition Spent → Confirmed (or Immature, if the box was
/// originally a miner reward — we re-derive from creation_height
/// and the box's provenance flag).
pub fn rollback_block_from_wallet(
    txn: &WriteTransaction,
    block_height: u32,
    txs: &[BlockTx<'_>],
    rescan_guard: &dyn RescanGuard,
) -> Result<(), redb::Error> {
    // `abort_in_progress` is conditional: it sets
    // `WALLET_SCAN_INVALIDATED = true` only if a rescan was actually
    // running. Successful rollback without an active rescan keeps
    // wallet state consistent with the rolled-back chain — no
    // invalidation needed. If a rescan WAS running, it was working
    // against a chain state that's now gone, so its accumulated
    // state is invalid and `WALLET_SCAN_INVALIDATED` must be set.
    // Both writes go through `txn` so they commit atomically with
    // rollback's table changes. The distinct `force_invalidate`
    // call is used by `StateStore::rollback_to`'s failure branches
    // (missing section / read error) where wallet history cannot
    // be replayed.
    rescan_guard.abort_in_progress(txn)?;
    crate::wallet::utxo_scan::invalidate_below_anchor(txn, block_height)?;
    let mut boxes_tbl = txn.open_table(WALLET_BOXES)?;
    let mut idx_tbl = txn.open_table(WALLET_BOXES_BY_TX)?;
    let mut box_bytes_tbl = txn.open_table(WALLET_BOX_BYTES)?;
    let mut txs_tbl = txn.open_table(WALLET_TXS)?;

    // Reverse-order pass.
    for tx in txs.iter().rev() {
        // Remove wallet_tx row (if present).
        txs_tbl.remove(wallet_tx_key(block_height, &tx.tx_id))?;

        // Un-spend inputs: any input that transitioned at this
        // block height should revert to its prior status.
        for input_box_id in tx.inputs {
            let existing: Option<Vec<u8>> = boxes_tbl.get(*input_box_id)?.map(|g| g.value());
            if let Some(raw_bytes) = existing {
                let mut wb: WalletBox = bincode::deserialize(&raw_bytes).map_err(|e| {
                    redb::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("WalletBox deserialize: {e}"),
                    ))
                })?;
                if let BoxStatus::Spent {
                    spent_in_tx,
                    spent_at,
                } = &wb.status
                {
                    if *spent_at == block_height && spent_in_tx == &tx.tx_id {
                        // Revert: if the box was originally a miner
                        // reward AND it's still inside the maturity
                        // window relative to the new tip, status =
                        // Immature; else Confirmed. We're inside the
                        // rollback, so block_height is the height we
                        // just rolled back FROM. The new tip is
                        // block_height - 1. The box matures at
                        // creation_height + REWARD_MATURITY_MAINNET.
                        wb.status = match wb.provenance {
                            BoxProvenance::MinerReward => {
                                let matures_at = crate::wallet::utxo_scan::reward_creation_height(
                                    txn,
                                    wb.box_id,
                                    wb.creation_height,
                                )?
                                .saturating_add(REWARD_MATURITY_MAINNET);
                                if matures_at > block_height.saturating_sub(1) {
                                    BoxStatus::Immature { matures_at }
                                } else {
                                    BoxStatus::Confirmed
                                }
                            }
                            _ => BoxStatus::Confirmed,
                        };
                        let bytes = bincode::serialize(&wb).map_err(|e| {
                            redb::Error::Io(std::io::Error::other(format!(
                                "WalletBox serialize: {e}"
                            )))
                        })?;
                        boxes_tbl.insert(*input_box_id, bytes)?;
                        if let BoxStatus::Immature { matures_at } = wb.status {
                            super::maturity::note_immature(txn, input_box_id, matures_at)?;
                        }
                    }
                }
            }
        }

        // Remove outputs that were created in this tx.
        for output in tx.outputs {
            boxes_tbl.remove(output.box_id)?;
            box_bytes_tbl.remove(output.box_id)?;
            idx_tbl.remove(box_by_tx_key(&tx.tx_id, output.output_index))?;
        }
    }

    // Roll back scan height — but only LOWER an existing row, never create or
    // raise one. A keyless / scan-only wallet never advanced WALLET_SCAN_HEIGHT
    // at apply (the `has_wallet_tracking` gate), so a reorg must not conjure a
    // bogus height for it (which `/wallet/status` + `/wallet/balances` would
    // then report as `walletHeight`). And a wallet frozen behind the tip
    // (e.g. mid-rescan) must not be dragged forward by a rollback.
    let target = block_height.saturating_sub(1);
    let mut scan_height_tbl = txn.open_table(WALLET_SCAN_HEIGHT)?;
    let current = scan_height_tbl.get(())?.map(|g| g.value());
    if let Some(current) = current {
        if current > target {
            let mut header_table = txn.open_table(WALLET_SCAN_HEADER_ID)?;
            header_table.remove(())?;
            scan_height_tbl.insert((), target)?;
        }
    }
    Ok(())
}

pub mod scan_tracking;

pub use scan_tracking::{
    apply_block_to_scans, apply_block_to_scans_rescan, clear_scan_registry, clear_scan_tracking,
    rewind_scans_from_height, rollback_scans_from_block,
};

#[cfg(test)]
mod scan_tests;
