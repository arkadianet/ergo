//! Wallet-owned metadata and atomic publication for verified UTXO discovery.
//! Chain traversal and root verification belong to the stopped-node adapter.

use super::tables::*;
use super::types::{BoxProvenance, BoxStatus, WalletBox};
use super::WalletStoreError;
use redb::{Database, ReadTransaction, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const DISCOVERY_JOB: TableDefinition<(), Vec<u8>> =
    TableDefinition::new("wallet_utxo_discovery_job");
pub const DISCOVERY_STAGING: TableDefinition<[u8; 32], Vec<u8>> =
    TableDefinition::new("wallet_utxo_discovery_staging");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryCoverage {
    pub version: u32,
    pub anchor_height: u32,
    pub anchor_header_id: String,
    pub state_root: String,
    /// Historical transactions before this height have not been reconstructed.
    pub history_complete: bool,
    pub matched_boxes: u64,
    /// Public keys included in the verified UTXO traversal. Older coverage
    /// without this field needs discovery again before claiming complete funds.
    #[serde(default)]
    pub covered_pubkeys: Vec<String>,
}

fn corrupt(reason: impl Into<String>) -> WalletStoreError {
    WalletStoreError::decode(reason)
}

pub fn coverage(txn: &ReadTransaction) -> Result<Option<DiscoveryCoverage>, WalletStoreError> {
    match txn.open_table(WALLET_UTXO_DISCOVERY) {
        Ok(table) => table
            .get(())?
            .map(|v| serde_json::from_slice(&v.value()).map_err(|e| corrupt(e.to_string())))
            .transpose(),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn uncovered_pubkeys(
    txn: &ReadTransaction,
    meta: &DiscoveryCoverage,
) -> Result<Vec<String>, WalletStoreError> {
    Ok(missing_keys(txn, meta)?
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(hex::encode)
        .collect())
}

// Keep the comparison byte-for-byte (legacy coverage uses lower-case hex).
// Validate every tracked row before allowing a short-circuiting existence test.
fn missing_keys<'a>(
    txn: &ReadTransaction,
    meta: &'a DiscoveryCoverage,
) -> Result<impl Iterator<Item = [u8; 33]> + 'a, WalletStoreError> {
    let covered: BTreeSet<_> = meta.covered_pubkeys.iter().map(String::as_bytes).collect();
    let keys = super::reader::WalletReader::new(txn).validated_tracked_pubkeys()?;
    Ok(keys.into_iter().filter_map(move |(_, pk)| {
        let mut encoded = [0; 66];
        hex::encode_to_slice(pk, &mut encoded).expect("two hex digits per byte");
        (!covered.contains(encoded.as_slice())).then_some(pk)
    }))
}

pub fn requires_discovery(txn: &ReadTransaction) -> Result<bool, WalletStoreError> {
    match coverage(txn)? {
        Some(meta) => Ok(missing_keys(txn, &meta)?.next().is_some()),
        None => Ok(false),
    }
}

pub fn inclusion_height_known(
    txn: &ReadTransaction,
    id: [u8; 32],
) -> Result<bool, WalletStoreError> {
    match txn.open_table(WALLET_DISCOVERED_BOXES) {
        Ok(table) => Ok(table.get(id)?.is_none()),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(true),
        Err(e) => Err(e.into()),
    }
}

/// Publish only after the chain adapter has verified the entire committed UTXO tree.
pub fn publish_discovery(
    db: &Database,
    result: &DiscoveryCoverage,
) -> Result<(), WalletStoreError> {
    let txn = super::store::begin_write_quick(db)?;
    {
        let staged = txn.open_table(DISCOVERY_STAGING)?;
        use redb::ReadableTableMetadata;
        if staged.len()? != result.matched_boxes {
            return Err(corrupt(
                "checkpoint contains unexpected staged boxes; use --restart",
            ));
        }
        super::store::clear_wallet_history(&txn)?;
        let mut boxes = txn.open_table(WALLET_BOXES)?;
        let mut index = txn.open_table(WALLET_BOXES_BY_TX)?;
        let mut unknown = txn.open_table(WALLET_DISCOVERED_BOXES)?;
        let mut immature = txn.open_table(WALLET_IMMATURE_BOXES)?;
        let mut encoded = Vec::new();
        let mut assets = Vec::new();
        for entry in staged.iter()? {
            let (id, bytes) = entry?;
            let raw = bytes.value();
            let mut reader = ergo_primitives::reader::VlqReader::new(&raw).trusted();
            let b = ergo_ser::ergo_box::read_ergo_box(&mut reader)
                .map_err(|e| corrupt(e.to_string()))?;
            let reward = ergo_wallet::proving::miner_reward::extract_miner_reward_pubkey(
                b.candidate.ergo_tree_bytes(),
            )
            .is_some();
            let matures_at = b
                .candidate
                .creation_height
                .saturating_add(super::apply::REWARD_MATURITY_MAINNET);
            assets.clear();
            assets.extend(
                b.candidate
                    .tokens
                    .iter()
                    .map(|t| (*t.token_id.as_bytes(), t.amount)),
            );
            let wb = WalletBox {
                box_id: id.value(),
                creation_tx_id: *b.transaction_id.as_bytes(),
                creation_output_index: b.index,
                // First observation, NOT a fabricated historical inclusion height.
                creation_height: result.anchor_height,
                value: b.candidate.value,
                assets,
                status: if reward && matures_at > result.anchor_height {
                    BoxStatus::Immature { matures_at }
                } else {
                    BoxStatus::Confirmed
                },
                provenance: if reward {
                    BoxProvenance::MinerReward
                } else {
                    BoxProvenance::Owned
                },
            };
            encoded.clear();
            bincode::serialize_into(&mut encoded, &wb).map_err(|e| corrupt(e.to_string()))?;
            assets = wb.assets;
            boxes.insert(wb.box_id, &encoded)?;
            if let BoxStatus::Immature { matures_at } = wb.status {
                immature.insert(immature_box_key(matures_at, &wb.box_id), ())?;
            }
            index.insert(
                box_by_tx_key(&wb.creation_tx_id, wb.creation_output_index),
                wb.box_id,
            )?;
            unknown.insert(wb.box_id, b.candidate.creation_height)?;
        }
    }
    txn.open_table(WALLET_SCAN_HEIGHT)?
        .insert((), result.anchor_height)?;
    let header_id: [u8; 32] = hex::decode(&result.anchor_header_id)
        .map_err(|e| corrupt(e.to_string()))?
        .try_into()
        .map_err(|_| corrupt("invalid anchor header ID"))?;
    if result.anchor_height > 0 {
        txn.open_table(WALLET_SCAN_HEADER_ID)?
            .insert((), header_id)?;
    } else {
        txn.open_table(WALLET_SCAN_HEADER_ID)?.remove(())?;
    }
    txn.open_table(WALLET_UTXO_DISCOVERY)?.insert(
        (),
        serde_json::to_vec(&result).map_err(|e| corrupt(e.to_string()))?,
    )?;
    txn.open_table(WALLET_SCAN_INVALIDATED)?.insert((), false)?;
    txn.open_table(WALLET_RESCAN_STATE)?.insert(
        (),
        bincode::serialize(&super::store::RescanState::Idle).map_err(|e| corrupt(e.to_string()))?,
    )?;
    // Staging already holds the exact box-id -> wire bytes table. Publish
    // those pages atomically with the derived indexes and fresh checkpoint.
    // clear_wallet_history checked the destination schema and emptied it.
    txn.delete_table(WALLET_BOX_BYTES)?;
    txn.rename_table(DISCOVERY_STAGING, WALLET_BOX_BYTES)?;
    txn.open_table(DISCOVERY_STAGING)?;
    txn.open_table(DISCOVERY_JOB)?.remove(())?;
    txn.commit()?;
    Ok(())
}

/// Record that history at or below `anchor_height` was deliberately not
/// reconstructed because the operator declared the wallet had no activity
/// there. Same row, same status reporting as a verified UTXO discovery, but
/// with no state root and no matched boxes: nothing was traversed. Every
/// currently tracked key counts as covered.
pub fn declare_start(
    txn: &redb::WriteTransaction,
    anchor_height: u32,
    anchor_header_id: &[u8; 32],
) -> Result<(), WalletStoreError> {
    let mut covered_pubkeys = Vec::new();
    for entry in txn.open_table(WALLET_TRACKED_PUBKEYS)?.iter()? {
        let (key, _) = entry?;
        let (_, pubkey) = parse_tracked_pubkey_key(&key.value());
        covered_pubkeys.push(hex::encode(pubkey));
    }
    let meta = DiscoveryCoverage {
        version: 1,
        anchor_height,
        anchor_header_id: hex::encode(anchor_header_id),
        state_root: String::new(),
        history_complete: false,
        matched_boxes: 0,
        covered_pubkeys,
    };
    txn.open_table(WALLET_UTXO_DISCOVERY)?.insert(
        (),
        serde_json::to_vec(&meta).map_err(|e| corrupt(e.to_string()))?,
    )?;
    Ok(())
}

/// Count `pubkey` as covered by an existing incomplete-history record, for a
/// key the caller has established needs no replay. No record, no change.
pub fn cover_pubkey(
    txn: &redb::WriteTransaction,
    pubkey: &[u8; 33],
) -> Result<(), WalletStoreError> {
    let mut table = txn.open_table(WALLET_UTXO_DISCOVERY)?;
    let Some(row) = table.get(())? else {
        return Ok(());
    };
    let mut meta: DiscoveryCoverage =
        serde_json::from_slice(&row.value()).map_err(|e| corrupt(e.to_string()))?;
    drop(row);
    let pubkey = hex::encode(pubkey);
    if !meta.covered_pubkeys.contains(&pubkey) {
        meta.covered_pubkeys.push(pubkey);
        table.insert(
            (),
            serde_json::to_vec(&meta).map_err(|e| corrupt(e.to_string()))?,
        )?;
    }
    Ok(())
}

/// Rollback below the discovery anchor cannot reconstruct boxes already spent
/// before that anchor. Invalidate rather than silently presenting partial funds.
pub fn invalidate_below_anchor(
    txn: &redb::WriteTransaction,
    removed_height: u32,
) -> Result<(), redb::Error> {
    let table = txn.open_table(WALLET_UTXO_DISCOVERY)?;
    if let Some(row) = table.get(())? {
        let invalidate = match serde_json::from_slice::<DiscoveryCoverage>(&row.value()) {
            Ok(meta) => removed_height <= meta.anchor_height,
            Err(error) => {
                tracing::warn!(%error, "unreadable wallet discovery coverage; invalidating wallet during rollback");
                true
            }
        };
        if invalidate {
            txn.open_table(WALLET_SCAN_INVALIDATED)?.insert((), true)?;
        }
    }
    Ok(())
}

pub(crate) fn reward_creation_height(
    txn: &redb::WriteTransaction,
    id: [u8; 32],
    fallback: u32,
) -> Result<u32, redb::Error> {
    Ok(txn
        .open_table(WALLET_DISCOVERED_BOXES)?
        .get(id)?
        .map_or(fallback, |v| v.value()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::WalletStore;
    use ergo_primitives::{digest::ModifierId, reader::VlqReader};
    use ergo_ser::{
        ergo_box::{ErgoBox, ErgoBoxCandidate},
        ergo_tree::read_ergo_tree,
        register::AdditionalRegisters,
    };
    use redb::ReadableTableMetadata;

    fn staged_box(script: &[u8], height: u32) -> ([u8; 32], Vec<u8>) {
        let candidate = ErgoBoxCandidate::new(
            1_000_000,
            read_ergo_tree(&mut VlqReader::new(script)).unwrap(),
            height,
            vec![],
            AdditionalRegisters::empty(),
        )
        .unwrap();
        let b = ErgoBox::new(candidate, ModifierId::from_bytes([height as u8; 32]), 0);
        (*b.box_id().unwrap().as_bytes(), b.bytes().unwrap())
    }

    #[test]
    fn coverage_sorts_unique_missing_keys_and_checks_every_metadata_row() {
        let db = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .unwrap();
        let mut write = WalletStore::begin_write(&db).unwrap();
        for (index, byte) in [3, 2, 1, 3].into_iter().enumerate() {
            write
                .insert_tracked_pubkey(
                    index as u64,
                    [byte; 33],
                    &crate::wallet::TrackedPubkeyMeta {
                        derivation_path: vec![],
                        derivation_path_label: String::new(),
                        added_at_height: 0,
                    },
                )
                .unwrap();
        }
        write.commit().unwrap();
        let meta = DiscoveryCoverage {
            version: 1,
            anchor_height: 1,
            anchor_header_id: hex::encode([1; 32]),
            state_root: String::new(),
            history_complete: false,
            matched_boxes: 0,
            covered_pubkeys: vec![hex::encode([2; 33])],
        };
        let txn = db.begin_write().unwrap();
        txn.open_table(WALLET_UTXO_DISCOVERY)
            .unwrap()
            .insert((), serde_json::to_vec(&meta).unwrap())
            .unwrap();
        txn.commit().unwrap();
        let read = super::super::store::read_redb(&db).unwrap();
        assert!(requires_discovery(&read).unwrap());
        assert_eq!(
            uncovered_pubkeys(&read, &meta).unwrap(),
            [hex::encode([1; 33]), hex::encode([3; 33])]
        );
        drop(read);
        let txn = db.begin_write().unwrap();
        txn.open_table(WALLET_TRACKED_PUBKEYS)
            .unwrap()
            .insert(tracked_pubkey_key(4, &[4; 33]), vec![0])
            .unwrap();
        txn.commit().unwrap();
        let read = super::super::store::read_redb(&db).unwrap();
        assert!(requires_discovery(&read).is_err());
        assert!(uncovered_pubkeys(&read, &meta).is_err());
    }

    #[test]
    fn published_bytes_survive_a_reopen_and_an_empty_followup_replaces_them() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.redb");
        let pk = ergo_wallet::miner_pubkey_for_seed(&[42; 32]).unwrap();
        let tree = ergo_ser::address::build_p2pk_tree_bytes(&pk).unwrap();
        let (id, bytes) = staged_box(&tree, 1);
        let mut meta = DiscoveryCoverage {
            version: 1,
            anchor_height: 1,
            anchor_header_id: hex::encode([1; 32]),
            state_root: String::new(),
            history_complete: false,
            matched_boxes: 1,
            covered_pubkeys: vec![hex::encode(pk)],
        };
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            txn.open_table(DISCOVERY_STAGING)
                .unwrap()
                .insert(id, &bytes)
                .unwrap();
            txn.commit().unwrap();
            publish_discovery(&db, &meta).unwrap();
        }
        let db = Database::open(&path).unwrap();
        let before = super::super::store::read_redb(&db).unwrap();
        assert!(before
            .open_table(DISCOVERY_STAGING)
            .unwrap()
            .is_empty()
            .unwrap());
        meta.matched_boxes = 0;
        publish_discovery(&db, &meta).unwrap();
        assert_eq!(
            before
                .open_table(WALLET_BOX_BYTES)
                .unwrap()
                .get(id)
                .unwrap()
                .unwrap()
                .value(),
            bytes
        );
        let after = super::super::store::read_redb(&db).unwrap();
        assert!(after
            .open_table(WALLET_BOX_BYTES)
            .unwrap()
            .is_empty()
            .unwrap());
        assert!(after.open_table(WALLET_BOXES).unwrap().is_empty().unwrap());
        assert!(after
            .open_table(DISCOVERY_STAGING)
            .unwrap()
            .is_empty()
            .unwrap());
    }

    #[test]
    fn publication_replaces_history_and_staging_atomically_including_maturity() {
        let db = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .unwrap();
        let pk = ergo_wallet::miner_pubkey_for_seed(&[42; 32]).unwrap();
        let tree = ergo_ser::address::build_p2pk_tree_bytes(&pk).unwrap();
        let (old_id, old) = staged_box(&tree, 1);
        let meta = DiscoveryCoverage {
            version: 1,
            anchor_height: 10,
            anchor_header_id: hex::encode([1; 32]),
            state_root: String::new(),
            history_complete: false,
            matched_boxes: 1,
            covered_pubkeys: vec![hex::encode(pk)],
        };
        let write = db.begin_write().unwrap();
        write
            .open_table(DISCOVERY_STAGING)
            .unwrap()
            .insert(old_id, &old)
            .unwrap();
        write.commit().unwrap();
        publish_discovery(&db, &meta).unwrap();

        let (id, bytes) = staged_box(&crate::address_index::reward_script(&pk), 950);
        let write = db.begin_write().unwrap();
        {
            let mut staged = write.open_table(DISCOVERY_STAGING).unwrap();
            staged.insert(id, &bytes).unwrap();
            staged.insert([0xff; 32], vec![0]).unwrap();
        }
        write
            .open_table(DISCOVERY_JOB)
            .unwrap()
            .insert((), vec![1])
            .unwrap();
        write.commit().unwrap();
        let mut next = meta.clone();
        next.anchor_height = 1000;
        next.anchor_header_id = hex::encode([2; 32]);
        next.matched_boxes = 2;
        assert!(publish_discovery(&db, &next).is_err());
        {
            let read = super::super::store::read_redb(&db).unwrap();
            assert_eq!(coverage(&read).unwrap(), Some(meta.clone()));
            assert_eq!(
                read.open_table(WALLET_BOX_BYTES)
                    .unwrap()
                    .get(old_id)
                    .unwrap()
                    .unwrap()
                    .value(),
                old
            );
            assert_eq!(
                read.open_table(DISCOVERY_STAGING).unwrap().len().unwrap(),
                2
            );
            assert!(read
                .open_table(DISCOVERY_JOB)
                .unwrap()
                .get(())
                .unwrap()
                .is_some());
        }
        let write = db.begin_write().unwrap();
        write
            .open_table(DISCOVERY_STAGING)
            .unwrap()
            .remove([0xff; 32])
            .unwrap();
        write.commit().unwrap();
        assert!(publish_discovery(&db, &next).is_err()); // Count mismatch.
        next.matched_boxes = 1;
        publish_discovery(&db, &next).unwrap();
        {
            let read = WalletStore::read(&db).unwrap();
            assert!(read.box_by_id(&old_id).unwrap().is_none());
            assert_eq!(read.box_bytes(&id).unwrap().unwrap(), bytes);
            let wb = read.box_by_id(&id).unwrap().unwrap();
            assert_eq!(wb.creation_height, 1000);
            assert_eq!(wb.status, BoxStatus::Immature { matures_at: 1670 });
            assert!(!read.inclusion_height_known(id).unwrap());
            assert_eq!(read.scan_cursor().unwrap().unwrap().height, 1000);
        }
        let read = super::super::store::read_redb(&db).unwrap();
        assert_eq!(coverage(&read).unwrap(), Some(next));
        assert!(read
            .open_table(DISCOVERY_STAGING)
            .unwrap()
            .is_empty()
            .unwrap());
        assert!(read.open_table(DISCOVERY_JOB).unwrap().is_empty().unwrap());
        drop(read);
        let write = db.begin_write().unwrap();
        use crate::wallet::maturity::promote_matured_boxes_rescan;
        assert_eq!(promote_matured_boxes_rescan(&write, 1669).unwrap(), 0);
        assert_eq!(promote_matured_boxes_rescan(&write, 1670).unwrap(), 1);
        assert_eq!(promote_matured_boxes_rescan(&write, 1671).unwrap(), 0);
        write.commit().unwrap();
    }
}
