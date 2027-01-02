use redb::ReadableDatabase;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use crate::wallet::apply::{
    apply_wallet_txs, clear_scan_registry, clear_scan_tracking, is_scan_invalidated,
    owned_to_block_txs, rewind_scans_from_height, rollback_block_from_wallet,
    rollback_scans_from_block, scan_tracking::apply_scan_txs, set_scan_cursor,
};
pub use crate::wallet::error::WalletStoreError;
use crate::wallet::maturity::{promote_matured_boxes_rescan, unpromote_matured_boxes};
use crate::wallet::reader::{
    committed_tip_in, ReservedScanBox, RewardKeyResolution, TrackedAddressMeta, WalletReader,
};
use crate::wallet::tables::{CHAIN_INDEX, WALLET_SCANS};
use crate::wallet::types::{
    Balance, BoxProvenance, BoxStatus, ScanTrackedBox, ScanTxRecord, TrackedPubkeyMeta,
    WalletApplyPayload, WalletBox, WalletTransaction,
};
use crate::wallet::WalletScanCursor;
use redb::{Database, ReadTransaction, ReadableTable, ReadableTableMetadata, WriteTransaction};

pub(crate) fn read_redb(db: &Database) -> Result<ReadTransaction, redb::TransactionError> {
    ReadableDatabase::begin_read(db)
}

#[allow(clippy::result_large_err)]
pub(crate) fn begin_write_quick(db: &Database) -> Result<WriteTransaction, redb::TransactionError> {
    let mut txn = db.begin_write()?;
    txn.set_quick_repair(true);
    Ok(txn)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredScan {
    pub id: u16,
    pub json: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanRegistrySnapshot {
    pub scans: Vec<StoredScan>,
    pub last_used_id: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RescanState {
    Idle,
    Running { from_height: u32 },
    Failed { height: u32, reason: String },
}

pub type TrackedPubkeyPath = (u64, [u8; 33], Vec<u32>);

pub trait WalletRead {
    fn box_bytes(&self, _box_id: &[u8; 32]) -> Result<Option<Vec<u8>>, WalletStoreError> {
        Ok(None)
    }
    /// Registered scans that track a box, ascending.
    fn scans_of_box(&self, _box_id: &[u8; 32]) -> Result<Vec<u16>, WalletStoreError> {
        Ok(Vec::new())
    }
    fn mining_job_records(&self) -> Result<Vec<(u64, Vec<u8>)>, WalletStoreError> {
        Err(WalletStoreError::decode(
            "mining job journal reads are unsupported",
        ))
    }
    fn mining_job_next_id(&self) -> Result<u64, WalletStoreError> {
        Err(WalletStoreError::decode(
            "mining job journal reads are unsupported",
        ))
    }
    fn discovery_coverage(
        &self,
    ) -> Result<Option<super::utxo_scan::DiscoveryCoverage>, WalletStoreError> {
        Ok(None)
    }
    fn discovery_uncovered_pubkeys(
        &self,
        _coverage: &super::utxo_scan::DiscoveryCoverage,
    ) -> Result<Vec<String>, WalletStoreError> {
        Ok(Vec::new())
    }
    fn inclusion_height_known(&self, _box_id: [u8; 32]) -> Result<bool, WalletStoreError> {
        Ok(true)
    }
    /// The block `init` created this wallet at, while the scan cursor is still
    /// exactly there. `None` for a wallet that was restored or has moved on.
    fn fresh_anchor(&self) -> Result<Option<(u32, [u8; 32])>, WalletStoreError> {
        Ok(None)
    }
    fn scan_cursor(&self) -> Result<Option<WalletScanCursor>, WalletStoreError>;
    fn chain_index_header(&self, height: u32) -> Result<Option<[u8; 32]>, WalletStoreError>;
    /// Highest header actually applied by this wallet at or below `height`.
    fn applied_header_at_or_below(
        &self,
        height: u32,
    ) -> Result<Option<(u32, [u8; 32])>, WalletStoreError>;
    fn scan_invalidated(&self) -> Result<bool, WalletStoreError>;
    fn rescan_state(&self) -> Result<RescanState, WalletStoreError>;
    fn all_boxes(&self) -> Result<Vec<WalletBox>, WalletStoreError>;
    /// Verify both sets of rows for interrupted-rescan recovery.
    fn has_wallet_history(&self) -> Result<bool, WalletStoreError> {
        let boxes = !self.all_boxes()?.is_empty();
        let transactions = !self.all_transactions()?.is_empty();
        Ok(boxes || transactions)
    }
    fn unspent_boxes(&self) -> Result<Vec<WalletBox>, WalletStoreError>;
    fn box_by_id(&self, box_id: &[u8; 32]) -> Result<Option<WalletBox>, WalletStoreError>;
    fn all_transactions(&self) -> Result<Vec<WalletTransaction>, WalletStoreError>;
    fn transaction_by_id(
        &self,
        tx_id: &[u8; 32],
    ) -> Result<Option<WalletTransaction>, WalletStoreError>;
    fn balance(&self) -> Result<Balance, WalletStoreError>;
    fn reserved_scan_boxes(
        &self,
        mining: bool,
        spent: bool,
    ) -> Result<Vec<ReservedScanBox>, WalletStoreError>;
    /// Payments and mature rewards, with their serialized bytes. The wallet
    /// view spans both reserved scans and can also include spent history.
    fn wallet_boxes_with_bytes(
        &self,
        unspent_only: bool,
    ) -> Result<Vec<ReservedScanBox>, WalletStoreError> {
        let mut boxes = Vec::new();
        for mining in [false, true] {
            boxes.extend(self.reserved_scan_boxes(mining, false)?);
            if !unspent_only {
                boxes.extend(self.reserved_scan_boxes(mining, true)?);
            }
        }
        boxes.retain(|b| !matches!(b.wallet_box.status, BoxStatus::Immature { .. }));
        Ok(boxes)
    }
    /// Tracked keys for scanning and hydration, with the same metadata
    /// integrity checks as an unlock read.
    fn validated_tracked_pubkeys(&self) -> Result<Vec<(u64, [u8; 33])>, WalletStoreError> {
        Ok(self
            .tracked_pubkeys_with_paths()?
            .into_iter()
            .map(|(index, pk, _)| (index, pk))
            .collect())
    }
    fn tracked_pubkeys_with_paths(&self) -> Result<Vec<TrackedPubkeyPath>, WalletStoreError>;
    fn tracked_addresses_with_meta(&self) -> Result<Vec<TrackedAddressMeta>, WalletStoreError>;
    fn visible_pubkeys(&self) -> Result<Vec<(u32, [u8; 33])>, WalletStoreError>;
    fn derivation_head(&self) -> Result<u64, WalletStoreError>;
    fn change_address_pubkey(&self) -> Result<Option<[u8; 33]>, WalletStoreError>;
    fn committed_tip(&self) -> Result<Option<(u32, [u8; 32])>, WalletStoreError>;
    fn scan_boxes(&self, scan_id: u16) -> Result<Vec<ScanTrackedBox>, WalletStoreError>;
    fn scan_boxes_with_tip(
        &self,
        scan_id: u16,
    ) -> Result<(u32, Vec<ScanTrackedBox>), WalletStoreError>;
    fn reserved_scan_boxes_with_tip(
        &self,
        mining: bool,
        spent: bool,
    ) -> Result<(u32, Vec<ReservedScanBox>), WalletStoreError>;
    fn scan_transactions(&self, scan_id: u16) -> Result<Vec<ScanTxRecord>, WalletStoreError>;
    /// What the registered scans recorded of a transaction in the block at
    /// `height`.
    fn scan_transaction(
        &self,
        _height: u32,
        _tx_id: &[u8; 32],
    ) -> Result<Option<ScanTxRecord>, WalletStoreError> {
        Ok(None)
    }
    /// [`Self::scan_transaction`] for a transaction of unknown height.
    fn find_scan_transaction(
        &self,
        _tx_id: &[u8; 32],
    ) -> Result<Option<ScanTxRecord>, WalletStoreError> {
        Ok(None)
    }
    fn resolve_reward_key(&self) -> Result<RewardKeyResolution, WalletStoreError>;
    fn registered_scan_count(&self) -> Result<usize, WalletStoreError>;
    fn scan_registry(&self) -> Result<ScanRegistrySnapshot, WalletStoreError>;
}

pub trait WalletWrite {
    fn mining_job_next_id(&self) -> Result<u64, WalletStoreError> {
        Err(WalletStoreError::decode(
            "mining job journal reads are unsupported",
        ))
    }
    fn set_mining_job_next_id(&mut self, _id: u64) -> Result<(), WalletStoreError> {
        Err(WalletStoreError::decode(
            "mining job journal writes are unsupported",
        ))
    }
    fn put_mining_job_record(&mut self, _id: u64, _record: &[u8]) -> Result<(), WalletStoreError> {
        Err(WalletStoreError::decode(
            "mining job journal writes are unsupported",
        ))
    }
    fn remove_mining_job_record(&mut self, _id: u64) -> Result<(), WalletStoreError> {
        Err(WalletStoreError::decode(
            "mining job journal writes are unsupported",
        ))
    }
    fn set_scan_invalidated(&mut self, invalidated: bool) -> Result<(), WalletStoreError>;
    fn clear_scan_registry(&mut self) -> Result<(), WalletStoreError>;
    fn set_rescan_state(&mut self, state: &RescanState) -> Result<(), WalletStoreError>;
    fn set_scan_cursor(
        &mut self,
        height: u32,
        header_id: Option<&[u8; 32]>,
    ) -> Result<(), WalletStoreError>;
    fn put_scan(
        &mut self,
        id: u16,
        json: Vec<u8>,
        last_used_id: u16,
    ) -> Result<(), WalletStoreError>;
    fn remove_scan(&mut self, id: u16, last_used_id: u16) -> Result<(), WalletStoreError>;
    fn stop_tracking_scan_box(
        &mut self,
        scan_id: u16,
        box_id: &[u8; 32],
    ) -> Result<bool, WalletStoreError>;
    fn replace_scan_box(
        &mut self,
        scan_ids: &[u16],
        box_id: [u8; 32],
        inclusion_height: u32,
        output_index: u16,
        box_bytes: Vec<u8>,
    ) -> Result<bool, WalletStoreError>;
    fn set_change_address(&mut self, pubkey: [u8; 33]) -> Result<(), WalletStoreError>;
    fn insert_tracked_pubkey(
        &mut self,
        path_idx: u64,
        pubkey: [u8; 33],
        meta: &TrackedPubkeyMeta,
    ) -> Result<(), WalletStoreError>;
    /// Track `pubkey` without discarding the wallet's history, whatever the
    /// store's key-addition policy. The caller has established that the key
    /// needs no replay: it never appeared on chain, its history is being
    /// backfilled in this same transaction, or the operator declared it fresh.
    /// A wallet with incomplete-history coverage records the key as covered,
    /// since that decision is exactly what coverage stands for.
    fn insert_tracked_pubkey_keep_history(
        &mut self,
        path_idx: u64,
        pubkey: [u8; 33],
        meta: &TrackedPubkeyMeta,
    ) -> Result<(), WalletStoreError>;
    /// Start a wallet that `init` just created at the given block: clear any
    /// leftover history, put the scan cursor there, and remember that the
    /// wallet is fresh so its first keys are tracked from this block instead
    /// of replaying the chain. Returns `false` (and changes nothing) for a
    /// store that does not rebuild history on key additions, whose cursor
    /// policy is its own.
    fn begin_fresh_wallet(
        &mut self,
        height: u32,
        header_id: &[u8; 32],
    ) -> Result<bool, WalletStoreError>;
    /// The block `begin_fresh_wallet` recorded, while the scan cursor is still
    /// exactly there. `None` for any other wallet.
    fn fresh_anchor(&self) -> Result<Option<(u32, [u8; 32])>, WalletStoreError>;
    fn clear_fresh_anchor(&mut self) -> Result<(), WalletStoreError>;
    /// Apply one block for keys new to a populated wallet (or to a store being
    /// seeded from an address index): no cursor movement and no contiguity
    /// requirement. See [`crate::wallet::apply::apply_block_to_wallet_backfill`].
    fn backfill_block(
        &mut self,
        height: u32,
        tracked_p2pk_trees: &BTreeSet<Vec<u8>>,
        cached_pubkeys: &BTreeMap<u64, [u8; 33]>,
        block: &crate::wallet::scan::RescanBlock,
    ) -> Result<(), WalletStoreError>;
    /// Promote mining rewards that have matured by `height`.
    fn promote_matured(&mut self, height: u32) -> Result<(), WalletStoreError>;
    /// Record that the wallet's chain view includes `header_id` at `height`,
    /// so a later reorg can name it as a retained ancestor. Standalone only.
    fn record_applied_header(
        &mut self,
        height: u32,
        header_id: &[u8; 32],
    ) -> Result<(), WalletStoreError>;
    /// Discard the wallet's history and restart it just after the declared
    /// block: the scan cursor goes to `(anchor_height, anchor_header_id)`, the
    /// scan is valid again, and an incomplete-history record notes that
    /// nothing at or below the anchor was reconstructed. The caller owns the
    /// claim that the wallet had no activity there.
    fn declare_history_start(
        &mut self,
        anchor_height: u32,
        anchor_header_id: &[u8; 32],
    ) -> Result<(), WalletStoreError>;
    fn rebuild_visible_addresses(&mut self) -> Result<(), WalletStoreError>;
    fn set_derivation_head(&mut self, head: u64) -> Result<(), WalletStoreError>;
    fn prepare_rescan(
        &mut self,
        start_height: u32,
        scan_rebuild: bool,
    ) -> Result<(), WalletStoreError>;
    /// Rewind wallet and scan state to a retained common ancestor, so the
    /// caller can resume at `ancestor_height + 1` without clearing the whole
    /// wallet. `ancestor_header_id` is `None` only for the genesis sentinel.
    fn rewind_to_ancestor(
        &mut self,
        ancestor_height: u32,
        ancestor_header_id: Option<&[u8; 32]>,
    ) -> Result<(), WalletStoreError>;
    fn apply_rescan_block(
        &mut self,
        height: u32,
        tracked_p2pk_trees: &BTreeSet<Vec<u8>>,
        cached_pubkeys: &BTreeMap<u64, [u8; 33]>,
        block: &crate::wallet::scan::RescanBlock,
        scan_records: Option<&[crate::wallet::types::ScanMatchRecord]>,
    ) -> Result<(), WalletStoreError>;
    fn finish_rescan(&mut self, start_height: u32) -> Result<(), WalletStoreError>;
    fn apply_block(
        &mut self,
        height: u32,
        header_id: &[u8; 32],
        payload: &WalletApplyPayload,
    ) -> Result<(), WalletStoreError>;
    fn rollback_block(
        &mut self,
        height: u32,
        txs: &[crate::wallet::types::OwnedBlockTxData],
        invalidate: bool,
    ) -> Result<(), WalletStoreError>;
    fn commit(self: Box<Self>) -> Result<(), WalletStoreError>;
}

pub trait WalletStore: Send + Sync {
    fn begin_read(&self) -> Result<Box<dyn WalletRead>, WalletStoreError>;

    fn read(&self) -> Result<Box<dyn WalletRead>, WalletStoreError> {
        self.begin_read()
    }

    fn persist_scan_invalidation(&self, invalidated: bool) -> Result<(), WalletStoreError> {
        let mut write = WalletStore::begin_write(self)?;
        write.set_scan_invalidated(invalidated)?;
        write.commit()
    }

    fn begin_write(&self) -> Result<Box<dyn WalletWrite>, WalletStoreError>;

    /// Whether adding a tracked key discards history and rescans from genesis
    /// (the seed-hosted standalone policy; see
    /// [`RedbWalletStore::rebuild_history_on_key_additions`]). Callers that can
    /// avoid the replay (an address-index lookup, a fresh key) only have
    /// anything to gain when this is true.
    fn rebuilds_history_on_key_additions(&self) -> bool {
        false
    }
}

#[derive(Clone)]
pub struct RedbWalletStore {
    db: Arc<Database>,
    standalone: bool,
    rebuild_history_on_key_additions: bool,
}

impl RedbWalletStore {
    pub fn new(db: Arc<Database>) -> Self {
        Self {
            db,
            standalone: false,
            rebuild_history_on_key_additions: false,
        }
    }

    pub fn open_standalone(path: impl AsRef<Path>) -> Result<Self, WalletStoreError> {
        let path = path.as_ref();
        let db = match Database::create(path) {
            Ok(db) => Arc::new(db),
            Err(redb::DatabaseError::UpgradeRequired(version)) => {
                return Err(WalletStoreError::decode(format!(
                    "{} uses legacy redb file format {version}; stop the daemon, retain a backup, and run `ergo-node migrate-redb <source> <new-destination>` before switching to the verified copy",
                    path.display(),
                )));
            }
            Err(error) => return Err(error.into()),
        };
        crate::wallet::migrate_standalone_schema(&db)?;
        Ok(Self {
            db,
            standalone: true,
            rebuild_history_on_key_additions: false,
        })
    }

    pub fn from_standalone_db(db: Arc<Database>) -> Result<Self, WalletStoreError> {
        crate::wallet::migrate_standalone_schema(&db)?;
        Ok(Self {
            db,
            standalone: true,
            rebuild_history_on_key_additions: false,
        })
    }

    /// Rebuild historical classifications when a tracked key row changes.
    ///
    /// A seed-hosted standalone wallet must replay earlier blocks after its
    /// first unlock or later key derivation. This opt-in policy commits the
    /// new key together with an empty, invalidated history and a genesis
    /// cursor, so a crash cannot publish new tracking beside a complete old
    /// balance. The embedding runtime must serialize these writes with sync
    /// passes to prevent a page captured before the change from applying
    /// afterward. Embedded and descriptor-only stores retain their existing
    /// policy unless this builder is called.
    pub fn rebuild_history_on_key_additions(mut self) -> Self {
        self.rebuild_history_on_key_additions = true;
        self
    }

    pub fn attach_write_transaction(txn: &WriteTransaction) -> RedbWalletWrite<'_> {
        RedbWalletWrite {
            owned: None,
            borrowed: Some(txn),
            standalone: false,
            rebuild_history_on_key_additions: false,
        }
    }

    pub fn attach_standalone_write_transaction(txn: &WriteTransaction) -> RedbWalletWrite<'_> {
        RedbWalletWrite {
            owned: None,
            borrowed: Some(txn),
            standalone: true,
            rebuild_history_on_key_additions: false,
        }
    }
}

impl WalletStore for RedbWalletStore {
    fn begin_read(&self) -> Result<Box<dyn WalletRead>, WalletStoreError> {
        Ok(Box::new(RedbWalletRead {
            txn: crate::wallet::store::read_redb(&self.db)?,
            standalone: self.standalone,
        }))
    }

    fn begin_write(&self) -> Result<Box<dyn WalletWrite>, WalletStoreError> {
        Ok(Box::new(RedbWalletWrite {
            owned: Some(begin_write_quick(&self.db)?),
            borrowed: None,
            standalone: self.standalone,
            rebuild_history_on_key_additions: self.rebuild_history_on_key_additions,
        }))
    }

    fn rebuilds_history_on_key_additions(&self) -> bool {
        self.rebuild_history_on_key_additions
    }
}

impl WalletStore for Database {
    fn begin_read(&self) -> Result<Box<dyn WalletRead>, WalletStoreError> {
        Ok(Box::new(RedbWalletRead {
            txn: ReadableDatabase::begin_read(self)?,
            standalone: false,
        }))
    }

    fn begin_write(&self) -> Result<Box<dyn WalletWrite>, WalletStoreError> {
        Ok(Box::new(RedbWalletWrite {
            owned: Some(begin_write_quick(self)?),
            borrowed: None,
            standalone: false,
            rebuild_history_on_key_additions: false,
        }))
    }
}

struct RedbWalletRead {
    txn: ReadTransaction,
    standalone: bool,
}

impl RedbWalletRead {
    fn reader(&self) -> WalletReader<'_> {
        WalletReader::new(&self.txn)
    }
}

fn decode_scan_transaction(row: &[u8]) -> Result<ScanTxRecord, WalletStoreError> {
    bincode::deserialize(row)
        .map_err(|error| WalletStoreError::Decode(format!("scan transaction decode: {error}")))
}

impl WalletRead for RedbWalletRead {
    fn box_bytes(&self, box_id: &[u8; 32]) -> Result<Option<Vec<u8>>, WalletStoreError> {
        match self.txn.open_table(crate::wallet::tables::WALLET_BOX_BYTES) {
            Ok(table) => Ok(table.get(box_id)?.map(|row| row.value())),
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
    fn scans_of_box(&self, box_id: &[u8; 32]) -> Result<Vec<u16>, WalletStoreError> {
        match self
            .txn
            .open_table(crate::wallet::tables::WALLET_SCAN_BOX_INDEX)
        {
            Ok(table) => match table.get(box_id)? {
                Some(row) => bincode::deserialize(row.value().as_slice()).map_err(|error| {
                    WalletStoreError::Decode(format!("scan index decode: {error}"))
                }),
                None => Ok(Vec::new()),
            },
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(Vec::new()),
            Err(error) => Err(error.into()),
        }
    }
    fn mining_job_records(&self) -> Result<Vec<(u64, Vec<u8>)>, WalletStoreError> {
        let table = match self.txn.open_table(super::mining_jobs::JOURNAL) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut records = Vec::new();
        for row in table.iter()? {
            let (id, value) = row?;
            if records.len() >= 256 || value.value().len() > 512 * 1024 {
                return Err(WalletStoreError::decode("job journal bounds exceeded"));
            }
            records.push((id.value(), value.value().to_vec()));
        }
        Ok(records)
    }
    fn mining_job_next_id(&self) -> Result<u64, WalletStoreError> {
        match self.txn.open_table(super::mining_jobs::META) {
            Ok(table) => Ok(table.get("next_id")?.map_or(1, |row| row.value())),
            Err(redb::TableError::TableDoesNotExist(_)) => Ok(1),
            Err(error) => Err(error.into()),
        }
    }
    fn discovery_coverage(
        &self,
    ) -> Result<Option<super::utxo_scan::DiscoveryCoverage>, WalletStoreError> {
        super::utxo_scan::coverage(&self.txn)
    }
    fn discovery_uncovered_pubkeys(
        &self,
        coverage: &super::utxo_scan::DiscoveryCoverage,
    ) -> Result<Vec<String>, WalletStoreError> {
        super::utxo_scan::uncovered_pubkeys(&self.txn, coverage)
    }
    fn inclusion_height_known(&self, box_id: [u8; 32]) -> Result<bool, WalletStoreError> {
        super::utxo_scan::inclusion_height_known(&self.txn, box_id)
    }
    fn fresh_anchor(&self) -> Result<Option<(u32, [u8; 32])>, WalletStoreError> {
        if !self.standalone {
            return Ok(None);
        }
        let anchor = match self
            .txn
            .open_table(crate::wallet::tables::WALLET_FRESH_ANCHOR)
        {
            Ok(table) => table.get(())?.map(|row| row.value()),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(error) => return Err(error.into()),
        };
        let Some((height, header_id)) = anchor else {
            return Ok(None);
        };
        let at_anchor = self
            .scan_cursor()?
            .is_some_and(|cursor| cursor.height == height && cursor.header_id == Some(header_id));
        Ok(at_anchor.then_some((height, header_id)))
    }

    fn scan_cursor(&self) -> Result<Option<WalletScanCursor>, WalletStoreError> {
        self.reader().scan_cursor().map_err(Into::into)
    }

    fn chain_index_header(&self, height: u32) -> Result<Option<[u8; 32]>, WalletStoreError> {
        match self.txn.open_table(CHAIN_INDEX) {
            Ok(table) => {
                if let Some(bytes) = table.get(height as u64)? {
                    if bytes.value().len() != 32 {
                        return Err(WalletStoreError::decode(
                            "chain index header row is not 32 bytes",
                        ));
                    }
                    let mut header_id = [0u8; 32];
                    header_id.copy_from_slice(bytes.value());
                    return Ok(Some(header_id));
                }
            }
            Err(redb::TableError::TableDoesNotExist(_)) => {}
            Err(error) => return Err(error.into()),
        }
        if self.standalone {
            match self
                .txn
                .open_table(crate::wallet::tables::WALLET_APPLIED_HEADERS)
            {
                Ok(table) => {
                    if let Some(bytes) = table.get(height as u64)? {
                        if bytes.value().len() != 32 {
                            return Err(WalletStoreError::decode(
                                "standalone applied-header row is not 32 bytes",
                            ));
                        }
                        let mut header_id = [0u8; 32];
                        header_id.copy_from_slice(bytes.value());
                        return Ok(Some(header_id));
                    }
                }
                Err(redb::TableError::TableDoesNotExist(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(None)
    }

    fn applied_header_at_or_below(
        &self,
        height: u32,
    ) -> Result<Option<(u32, [u8; 32])>, WalletStoreError> {
        let table = match self
            .txn
            .open_table(crate::wallet::tables::WALLET_APPLIED_HEADERS)
        {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut rows = table.range(..=u64::from(height))?;
        let Some(row) = rows.next_back() else {
            return Ok(None);
        };
        let (key, value) = row?;
        Ok(Some((
            key.value() as u32,
            applied_header_id(value.value(), key.value())?,
        )))
    }

    fn scan_invalidated(&self) -> Result<bool, WalletStoreError> {
        let persisted = match self
            .txn
            .open_table(crate::wallet::tables::WALLET_SCAN_INVALIDATED)
        {
            Ok(table) => table.get(())?.is_some_and(|row| row.value()),
            Err(redb::TableError::TableDoesNotExist(_)) => false,
            Err(error) => return Err(error.into()),
        };
        Ok(persisted || super::utxo_scan::requires_discovery(&self.txn)?)
    }

    fn rescan_state(&self) -> Result<RescanState, WalletStoreError> {
        let table = match self
            .txn
            .open_table(crate::wallet::tables::WALLET_RESCAN_STATE)
        {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(RescanState::Idle),
            Err(error) => return Err(error.into()),
        };
        let Some(row) = table.get(())? else {
            return Ok(RescanState::Idle);
        };
        bincode::deserialize(row.value().as_slice())
            .map_err(|error| WalletStoreError::Decode(format!("rescan state decode: {error}")))
    }

    fn all_boxes(&self) -> Result<Vec<WalletBox>, WalletStoreError> {
        self.reader().all_boxes().map_err(Into::into)
    }

    fn has_wallet_history(&self) -> Result<bool, WalletStoreError> {
        self.reader().has_wallet_history().map_err(Into::into)
    }

    fn unspent_boxes(&self) -> Result<Vec<WalletBox>, WalletStoreError> {
        self.reader().unspent_boxes().map_err(Into::into)
    }

    fn box_by_id(&self, box_id: &[u8; 32]) -> Result<Option<WalletBox>, WalletStoreError> {
        self.reader().box_by_id(box_id).map_err(Into::into)
    }

    fn all_transactions(&self) -> Result<Vec<WalletTransaction>, WalletStoreError> {
        self.reader().all_transactions().map_err(Into::into)
    }

    fn transaction_by_id(
        &self,
        tx_id: &[u8; 32],
    ) -> Result<Option<WalletTransaction>, WalletStoreError> {
        self.reader().transaction_by_id(tx_id).map_err(Into::into)
    }

    fn balance(&self) -> Result<Balance, WalletStoreError> {
        self.reader().balance().map_err(Into::into)
    }

    fn reserved_scan_boxes(
        &self,
        mining: bool,
        spent: bool,
    ) -> Result<Vec<ReservedScanBox>, WalletStoreError> {
        self.reader()
            .reserved_scan_boxes(mining, spent)
            .map_err(Into::into)
    }

    fn wallet_boxes_with_bytes(
        &self,
        unspent_only: bool,
    ) -> Result<Vec<ReservedScanBox>, WalletStoreError> {
        self.reader()
            .boxes_with_bytes(|wb| {
                matches!(
                    wb.provenance,
                    BoxProvenance::Owned | BoxProvenance::MinerReward
                ) && match wb.status {
                    BoxStatus::Confirmed => true,
                    BoxStatus::Spent { .. } => !unspent_only,
                    BoxStatus::Immature { .. } => false,
                }
            })
            .map_err(Into::into)
    }

    fn validated_tracked_pubkeys(&self) -> Result<Vec<(u64, [u8; 33])>, WalletStoreError> {
        self.reader()
            .validated_tracked_pubkeys()
            .map_err(Into::into)
    }

    fn tracked_pubkeys_with_paths(&self) -> Result<Vec<TrackedPubkeyPath>, WalletStoreError> {
        self.reader()
            .tracked_pubkeys_with_paths()
            .map_err(Into::into)
    }

    fn tracked_addresses_with_meta(&self) -> Result<Vec<TrackedAddressMeta>, WalletStoreError> {
        self.reader()
            .tracked_addresses_with_meta()
            .map_err(Into::into)
    }

    fn visible_pubkeys(&self) -> Result<Vec<(u32, [u8; 33])>, WalletStoreError> {
        let table = match self
            .txn
            .open_table(crate::wallet::tables::WALLET_VISIBLE_ADDRESSES)
        {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut visible = Vec::with_capacity(table.len()? as usize);
        for entry in table.iter()? {
            let (key, value) = entry?;
            visible.push((key.value(), value.value()));
        }
        Ok(visible)
    }

    fn derivation_head(&self) -> Result<u64, WalletStoreError> {
        let table = match self
            .txn
            .open_table(crate::wallet::tables::WALLET_DERIVATION_HEAD)
        {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
            Err(error) => return Err(error.into()),
        };
        Ok(table.get(())?.map(|row| row.value()).unwrap_or(0))
    }

    fn scan_boxes(&self, scan_id: u16) -> Result<Vec<ScanTrackedBox>, WalletStoreError> {
        let table = match self
            .txn
            .open_table(crate::wallet::tables::WALLET_SCAN_BOXES)
        {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let lo = crate::wallet::tables::scan_box_key(scan_id, &[0; 32]);
        let hi = crate::wallet::tables::scan_box_key(scan_id, &[0xff; 32]);
        let mut boxes = Vec::new();
        for entry in table.range(lo..=hi)? {
            let (_, value) = entry?;
            boxes.push(
                bincode::deserialize(value.value().as_slice()).map_err(|error| {
                    WalletStoreError::Decode(format!("scan box decode: {error}"))
                })?,
            );
        }
        Ok(boxes)
    }

    fn committed_tip(&self) -> Result<Option<(u32, [u8; 32])>, WalletStoreError> {
        match committed_tip_in(&self.txn) {
            Ok(Some(tip)) => Ok(Some(tip)),
            Ok(None) if self.standalone => {
                let cursor = self.scan_cursor()?;
                Ok(cursor.and_then(|cursor| {
                    cursor.header_id.map(|header_id| (cursor.height, header_id))
                }))
            }
            Ok(None) => Ok(None),
            Err(_) if self.standalone => {
                let cursor = self.scan_cursor()?;
                Ok(cursor.and_then(|cursor| {
                    cursor.header_id.map(|header_id| (cursor.height, header_id))
                }))
            }
            Err(error) => Err(error),
        }
    }

    fn scan_boxes_with_tip(
        &self,
        scan_id: u16,
    ) -> Result<(u32, Vec<ScanTrackedBox>), WalletStoreError> {
        let tip = self.committed_tip()?.map(|(height, _)| height).unwrap_or(0);
        Ok((tip, self.scan_boxes(scan_id)?))
    }

    fn reserved_scan_boxes_with_tip(
        &self,
        mining: bool,
        spent: bool,
    ) -> Result<(u32, Vec<ReservedScanBox>), WalletStoreError> {
        let tip = self.committed_tip()?.map(|(height, _)| height).unwrap_or(0);
        Ok((tip, self.reserved_scan_boxes(mining, spent)?))
    }

    fn scan_transactions(&self, scan_id: u16) -> Result<Vec<ScanTxRecord>, WalletStoreError> {
        let table = match self.txn.open_table(crate::wallet::tables::WALLET_SCAN_TXS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        let mut transactions = Vec::new();
        for entry in table.iter()? {
            let (_, value) = entry?;
            let record = decode_scan_transaction(&value.value())?;
            if record.scan_ids.contains(&scan_id) {
                transactions.push(record);
            }
        }
        Ok(transactions)
    }

    fn scan_transaction(
        &self,
        height: u32,
        tx_id: &[u8; 32],
    ) -> Result<Option<ScanTxRecord>, WalletStoreError> {
        let table = match self.txn.open_table(crate::wallet::tables::WALLET_SCAN_TXS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let row = table.get(crate::wallet::tables::wallet_tx_key(height, tx_id))?;
        row.map(|row| decode_scan_transaction(&row.value()))
            .transpose()
    }

    fn find_scan_transaction(
        &self,
        tx_id: &[u8; 32],
    ) -> Result<Option<ScanTxRecord>, WalletStoreError> {
        let table = match self.txn.open_table(crate::wallet::tables::WALLET_SCAN_TXS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        for entry in table.iter()? {
            let (key, value) = entry?;
            // The key is the height, then the id.
            if key.value()[4..] == tx_id[..] {
                return decode_scan_transaction(&value.value()).map(Some);
            }
        }
        Ok(None)
    }

    fn change_address_pubkey(&self) -> Result<Option<[u8; 33]>, WalletStoreError> {
        let table = match self
            .txn
            .open_table(crate::wallet::tables::WALLET_CHANGE_ADDRESS)
        {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        Ok(table.get(())?.map(|row| row.value()))
    }

    fn resolve_reward_key(&self) -> Result<RewardKeyResolution, WalletStoreError> {
        Ok(self.reader().resolve_eip3_reward_key())
    }

    fn registered_scan_count(&self) -> Result<usize, WalletStoreError> {
        let table = match self.txn.open_table(WALLET_SCANS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(0),
            Err(error) => return Err(error.into()),
        };
        Ok(table.len()? as usize)
    }

    fn scan_registry(&self) -> Result<ScanRegistrySnapshot, WalletStoreError> {
        let scans = match self.txn.open_table(WALLET_SCANS) {
            Ok(table) => {
                let mut scans = Vec::with_capacity(table.len()? as usize);
                for entry in table.iter()? {
                    let (key, value) = entry?;
                    scans.push(StoredScan {
                        id: key.value(),
                        json: value.value(),
                    });
                }
                scans
            }
            Err(redb::TableError::TableDoesNotExist(_)) => Vec::new(),
            Err(error) => return Err(error.into()),
        };
        let last_used_id = match self
            .txn
            .open_table(crate::wallet::tables::WALLET_LAST_USED_SCAN_ID)
        {
            Ok(table) => table.get(())?.map(|row| row.value()),
            Err(redb::TableError::TableDoesNotExist(_)) => None,
            Err(error) => return Err(error.into()),
        };
        Ok(ScanRegistrySnapshot {
            scans,
            last_used_id,
        })
    }
}

pub struct RedbWalletWrite<'a> {
    owned: Option<WriteTransaction>,
    borrowed: Option<&'a WriteTransaction>,
    standalone: bool,
    rebuild_history_on_key_additions: bool,
}

#[allow(clippy::result_large_err)]
fn read_wallet_cursor(txn: &WriteTransaction) -> Result<Option<WalletScanCursor>, redb::Error> {
    let height = match txn.open_table(crate::wallet::tables::WALLET_SCAN_HEIGHT) {
        Ok(table) => table.get(())?.map(|row| row.value()),
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let Some(height) = height else {
        return Ok(None);
    };
    let header_id = match txn.open_table(crate::wallet::tables::WALLET_SCAN_HEADER_ID) {
        Ok(table) => table.get(())?.map(|row| row.value()),
        Err(redb::TableError::TableDoesNotExist(_)) => None,
        Err(error) => return Err(error.into()),
    };
    Ok(Some(WalletScanCursor { height, header_id }))
}

#[allow(clippy::result_large_err)]
fn read_chain_index_header(
    txn: &WriteTransaction,
    height: u32,
    standalone: bool,
) -> Result<Option<[u8; 32]>, redb::Error> {
    let table = if standalone {
        txn.open_table(crate::wallet::tables::WALLET_APPLIED_HEADERS)
    } else {
        txn.open_table(CHAIN_INDEX)
    };
    let table = match table {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let Some(bytes) = table.get(height as u64)? else {
        return Ok(None);
    };
    let bytes = bytes.value();
    if bytes.len() != 32 {
        return Err(redb::Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("applied-header row at {height} is not 32 bytes"),
        )));
    }
    let mut header_id = [0u8; 32];
    header_id.copy_from_slice(bytes);
    Ok(Some(header_id))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WalletCursorContinuity {
    Contiguous,
    Gap,
    HeaderMismatch,
}

#[allow(clippy::result_large_err)]
fn wallet_apply_continuity(
    txn: &WriteTransaction,
    height: u32,
    header_id: &[u8; 32],
    standalone: bool,
) -> Result<WalletCursorContinuity, redb::Error> {
    if height == 0 {
        return Ok(WalletCursorContinuity::HeaderMismatch);
    }
    let cursor = read_wallet_cursor(txn)?;
    let expected_height = match cursor {
        Some(cursor) => match cursor.height.checked_add(1) {
            Some(expected) => expected,
            None => return Ok(WalletCursorContinuity::Gap),
        },
        None => 1,
    };
    if height != expected_height {
        return Ok(WalletCursorContinuity::Gap);
    }
    if read_chain_index_header(txn, height, standalone)?.as_ref() != Some(header_id) {
        return Ok(WalletCursorContinuity::HeaderMismatch);
    }
    if let Some(cursor) = cursor {
        if cursor.height == 0 {
            if cursor.header_id.is_some() {
                return Ok(WalletCursorContinuity::HeaderMismatch);
            }
        } else {
            let Some(cursor_header_id) = cursor.header_id else {
                return Ok(WalletCursorContinuity::HeaderMismatch);
            };
            if read_chain_index_header(txn, cursor.height, standalone)?.as_ref()
                != Some(&cursor_header_id)
            {
                return Ok(WalletCursorContinuity::HeaderMismatch);
            }
        }
    }
    Ok(WalletCursorContinuity::Contiguous)
}

impl<'a> RedbWalletWrite<'a> {
    fn txn(&self) -> &WriteTransaction {
        self.owned
            .as_ref()
            .or(self.borrowed)
            .expect("wallet write transaction missing")
    }
}

/// Decode a 32-byte applied-header row, reporting a redb error (not a silent
/// `None`) when the row is the wrong width — a corrupt index must fail the
/// caller rather than degrade into "no header recorded here".
#[allow(clippy::result_large_err)]
fn applied_header_id(bytes: &[u8], height: u64) -> Result<[u8; 32], redb::Error> {
    if bytes.len() != 32 {
        return Err(redb::Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("standalone applied-header row at {height} is not 32 bytes"),
        )));
    }
    let mut header_id = [0u8; 32];
    header_id.copy_from_slice(bytes);
    Ok(header_id)
}

/// Write *both* directions of the standalone applied-header index inside the
/// caller's transaction: `height -> block id` and `block id -> height`.
#[allow(clippy::result_large_err)]
fn put_applied_header(
    txn: &WriteTransaction,
    height: u32,
    block_id: &[u8; 32],
) -> Result<(), redb::Error> {
    txn.open_table(crate::wallet::tables::WALLET_APPLIED_HEADERS)?
        .insert(height as u64, block_id.as_slice())?;
    txn.open_table(crate::wallet::tables::WALLET_APPLIED_HEADER_IDS)?
        .insert(*block_id, height as u64)?;
    Ok(())
}

/// Drop *both* directions of the standalone applied-header index for one
/// height (single-block rollback).
#[allow(clippy::result_large_err)]
fn remove_applied_header(txn: &WriteTransaction, height: u32) -> Result<(), redb::Error> {
    let block_id = {
        let mut applied = txn.open_table(crate::wallet::tables::WALLET_APPLIED_HEADERS)?;
        let row = applied.remove(height as u64)?;
        let block_id = match row {
            Some(row) => Some(applied_header_id(row.value(), height as u64)?),
            None => None,
        };
        block_id
    };
    if let Some(block_id) = block_id {
        txn.open_table(crate::wallet::tables::WALLET_APPLIED_HEADER_IDS)?
            .remove(block_id)?;
    }
    Ok(())
}

/// Truncate the standalone applied-header index to `[0, from_height)`, keeping
/// both directions consistent. Used by rescan preparation and reorg rewinds.
#[allow(clippy::result_large_err)]
pub(crate) fn clear_standalone_headers(
    txn: &WriteTransaction,
    from_height: u32,
) -> Result<(), redb::Error> {
    let mut applied = txn.open_table(crate::wallet::tables::WALLET_APPLIED_HEADERS)?;
    let mut index = txn.open_table(crate::wallet::tables::WALLET_APPLIED_HEADER_IDS)?;
    if from_height == 0 {
        // Preserve the corruption check, but don't materialize the entire
        // history or perform two point deletes for every block since genesis.
        for row in applied.iter()? {
            let (height, value) = row?;
            applied_header_id(value.value(), height.value())?;
        }
        txn.delete_table(applied)?;
        txn.delete_table(index)?;
    } else {
        for row in applied.extract_from_if(u64::from(from_height).., |_, _| true)? {
            let (height, value) = row?;
            index.remove(applied_header_id(value.value(), height.value())?)?;
        }
    }
    Ok(())
}

pub(super) enum RowEdit {
    Keep,
    Remove,
    Update,
}

/// Edit history in key order without keeping the whole affected suffix in
/// memory. Only changed rows count towards the batch. The exclusive bound
/// is valid whether we replaced or removed the last row. All batches still
/// belong to the same redb write transaction.
pub(super) fn edit_history<const N: usize, E: From<redb::StorageError>>(
    table: &mut redb::Table<'_, [u8; N], Vec<u8>>,
    mut edit: impl FnMut([u8; N], &mut Vec<u8>) -> Result<RowEdit, E>,
) -> Result<(), E> {
    use std::ops::Bound::{Excluded, Unbounded};
    const MAX_PENDING: usize = 256;
    let mut lower = Unbounded;
    let mut pending = Vec::new();
    loop {
        for row in table.range((lower, Unbounded))? {
            let (key, value) = row?;
            let key = key.value();
            let mut bytes = value.value();
            match edit(key, &mut bytes)? {
                RowEdit::Keep => continue,
                RowEdit::Remove => pending.push((key, None)),
                RowEdit::Update => pending.push((key, Some(bytes))),
            }
            if pending.len() == MAX_PENDING {
                lower = Excluded(key);
                break;
            }
        }
        let done = pending.len() < MAX_PENDING;
        for (key, value) in pending.drain(..) {
            if let Some(bytes) = value {
                table.insert(key, bytes)?;
            } else {
                table.remove(key)?;
            }
        }
        if done {
            return Ok(());
        }
    }
}

/// Drop the old trees as a unit. Opening each typed table first preserves
/// schema checks. redb walks the pages and reports I/O errors before commit.
/// Reopen empty tables for readers of an empty wallet, including at genesis.
pub(crate) fn clear_wallet_history(txn: &WriteTransaction) -> Result<(), WalletStoreError> {
    use crate::wallet::tables::*;
    fn clear<K: redb::Key + 'static, V: redb::Value + 'static>(
        txn: &WriteTransaction,
        definition: redb::TableDefinition<'_, K, V>,
    ) -> Result<(), WalletStoreError> {
        let table = txn.open_table(definition)?;
        if !table.is_empty()? {
            txn.delete_table(table)?;
            txn.open_table(definition)?;
        }
        Ok(())
    }
    clear(txn, WALLET_BOXES)?;
    clear(txn, WALLET_BOX_BYTES)?;
    clear(txn, WALLET_BOXES_BY_TX)?;
    clear(txn, WALLET_TXS)?;
    clear(txn, WALLET_IMMATURE_BOXES)?;
    clear(txn, WALLET_DISCOVERED_BOXES)
}

/// Standalone duplicate detection: refuse a block id that is already recorded
/// at a *different* height. The reverse index makes this a point lookup
/// (O(log n)); re-scanning the whole forward table here would make every
/// applied block cost O(n) and a full rescan quadratic.
#[allow(clippy::result_large_err)]
fn ensure_unique_applied_header(
    txn: &WriteTransaction,
    height: u32,
    block_id: &[u8; 32],
) -> Result<(), WalletStoreError> {
    let index = txn.open_table(crate::wallet::tables::WALLET_APPLIED_HEADER_IDS)?;
    let Some(row) = index.get(block_id)? else {
        return Ok(());
    };
    let existing = row.value();
    if existing != height as u64 {
        return Err(WalletStoreError::decode(format!(
            "standalone block id was already applied at height {existing}"
        )));
    }
    Ok(())
}

struct RollbackGuard {
    invalidate: bool,
}

impl crate::wallet::RescanGuard for RollbackGuard {
    fn abort_in_progress(&self, _txn: &WriteTransaction) -> Result<(), redb::Error> {
        Ok(())
    }

    fn force_invalidate(&self, txn: &WriteTransaction) -> Result<(), redb::Error> {
        if self.invalidate {
            txn.open_table(crate::wallet::tables::WALLET_SCAN_INVALIDATED)?
                .insert((), true)?;
        }
        Ok(())
    }
}

impl WalletWrite for RedbWalletWrite<'_> {
    fn mining_job_next_id(&self) -> Result<u64, WalletStoreError> {
        Ok(self
            .txn()
            .open_table(super::mining_jobs::META)?
            .get("next_id")?
            .map_or(1, |row| row.value()))
    }
    fn set_mining_job_next_id(&mut self, id: u64) -> Result<(), WalletStoreError> {
        self.txn()
            .open_table(super::mining_jobs::META)?
            .insert("next_id", id)?;
        Ok(())
    }
    fn put_mining_job_record(&mut self, id: u64, record: &[u8]) -> Result<(), WalletStoreError> {
        self.txn()
            .open_table(super::mining_jobs::JOURNAL)?
            .insert(id, record)?;
        Ok(())
    }
    fn remove_mining_job_record(&mut self, id: u64) -> Result<(), WalletStoreError> {
        self.txn()
            .open_table(super::mining_jobs::JOURNAL)?
            .remove(id)?;
        Ok(())
    }
    fn set_scan_invalidated(&mut self, invalidated: bool) -> Result<(), WalletStoreError> {
        self.txn()
            .open_table(crate::wallet::tables::WALLET_SCAN_INVALIDATED)?
            .insert((), invalidated)?;
        Ok(())
    }

    fn clear_scan_registry(&mut self) -> Result<(), WalletStoreError> {
        clear_scan_registry(self.txn())?;
        Ok(())
    }

    fn set_rescan_state(&mut self, state: &RescanState) -> Result<(), WalletStoreError> {
        let bytes = bincode::serialize(state)
            .map_err(|error| WalletStoreError::Decode(format!("rescan state encode: {error}")))?;
        self.txn()
            .open_table(crate::wallet::tables::WALLET_RESCAN_STATE)?
            .insert((), bytes)?;
        Ok(())
    }

    fn set_scan_cursor(
        &mut self,
        height: u32,
        header_id: Option<&[u8; 32]>,
    ) -> Result<(), WalletStoreError> {
        set_scan_cursor(self.txn(), height, header_id)?;
        Ok(())
    }

    fn put_scan(
        &mut self,
        id: u16,
        json: Vec<u8>,
        last_used_id: u16,
    ) -> Result<(), WalletStoreError> {
        self.txn().open_table(WALLET_SCANS)?.insert(id, json)?;
        self.txn()
            .open_table(crate::wallet::tables::WALLET_LAST_USED_SCAN_ID)?
            .insert((), last_used_id)?;
        Ok(())
    }

    fn remove_scan(&mut self, id: u16, last_used_id: u16) -> Result<(), WalletStoreError> {
        self.txn().open_table(WALLET_SCANS)?.remove(id)?;
        self.txn()
            .open_table(crate::wallet::tables::WALLET_LAST_USED_SCAN_ID)?
            .insert((), last_used_id)?;

        let mut boxes = self
            .txn()
            .open_table(crate::wallet::tables::WALLET_SCAN_BOXES)?;
        let lo = crate::wallet::tables::scan_box_key(id, &[0; 32]);
        let hi = crate::wallet::tables::scan_box_key(id, &[0xff; 32]);
        let mut box_ids: Vec<[u8; 32]> = Vec::new();
        for entry in boxes.range(lo..=hi)? {
            let (key, _) = entry?;
            let key = key.value();
            let mut box_id = [0; 32];
            box_id.copy_from_slice(&key[2..]);
            box_ids.push(box_id);
        }
        for box_id in &box_ids {
            boxes.remove(crate::wallet::tables::scan_box_key(id, box_id))?;
        }
        drop(boxes);

        let mut index = self
            .txn()
            .open_table(crate::wallet::tables::WALLET_SCAN_BOX_INDEX)?;
        for box_id in box_ids {
            let mut ids: Vec<u16> = match index.get(&box_id)? {
                Some(value) => {
                    let ids = bincode::deserialize(value.value().as_slice()).map_err(|error| {
                        WalletStoreError::Decode(format!("scan index decode: {error}"))
                    })?;
                    drop(value);
                    ids
                }
                None => continue,
            };
            ids.retain(|scan_id| *scan_id != id);
            if ids.is_empty() {
                index.remove(&box_id)?;
            } else {
                index.insert(
                    box_id,
                    bincode::serialize(&ids).map_err(|error| {
                        WalletStoreError::Decode(format!("scan index encode: {error}"))
                    })?,
                )?;
            }
        }
        drop(index);

        let mut transactions = self
            .txn()
            .open_table(crate::wallet::tables::WALLET_SCAN_TXS)?;
        let mut updates = Vec::new();
        let mut deletes = Vec::new();
        for entry in transactions.iter()? {
            let (key, value) = entry?;
            let mut record: ScanTxRecord =
                bincode::deserialize(value.value().as_slice()).map_err(|error| {
                    WalletStoreError::Decode(format!("scan transaction decode: {error}"))
                })?;
            if !record.scan_ids.contains(&id) {
                continue;
            }
            record.scan_ids.retain(|scan_id| *scan_id != id);
            if record.scan_ids.is_empty() {
                deletes.push(key.value());
            } else {
                updates.push((
                    key.value(),
                    bincode::serialize(&record).map_err(|error| {
                        WalletStoreError::Decode(format!("scan transaction encode: {error}"))
                    })?,
                ));
            }
        }
        for (key, value) in updates {
            transactions.insert(key, value)?;
        }
        for key in deletes {
            transactions.remove(key)?;
        }
        Ok(())
    }

    fn stop_tracking_scan_box(
        &mut self,
        scan_id: u16,
        box_id: &[u8; 32],
    ) -> Result<bool, WalletStoreError> {
        let index = self
            .txn()
            .open_table(crate::wallet::tables::WALLET_SCAN_BOX_INDEX)?;
        let ids: Vec<u16> = match index.get(box_id)? {
            Some(value) => {
                let ids = bincode::deserialize(value.value().as_slice()).map_err(|error| {
                    WalletStoreError::Decode(format!("scan index decode: {error}"))
                })?;
                drop(value);
                ids
            }
            None => return Ok(false),
        };
        drop(index);
        self.txn()
            .open_table(crate::wallet::tables::WALLET_SCAN_BOXES)?
            .remove(crate::wallet::tables::scan_box_key(scan_id, box_id))?;
        let mut index = self
            .txn()
            .open_table(crate::wallet::tables::WALLET_SCAN_BOX_INDEX)?;
        let remaining: Vec<u16> = ids.into_iter().filter(|id| *id != scan_id).collect();
        if remaining.is_empty() {
            index.remove(box_id)?;
        } else {
            index.insert(
                *box_id,
                bincode::serialize(&remaining).map_err(|error| {
                    WalletStoreError::Decode(format!("scan index encode: {error}"))
                })?,
            )?;
        }
        Ok(true)
    }

    fn replace_scan_box(
        &mut self,
        scan_ids: &[u16],
        box_id: [u8; 32],
        inclusion_height: u32,
        output_index: u16,
        box_bytes: Vec<u8>,
    ) -> Result<bool, WalletStoreError> {
        let mut index = self
            .txn()
            .open_table(crate::wallet::tables::WALLET_SCAN_BOX_INDEX)?;
        let old_ids: Vec<u16> = match index.get(&box_id)? {
            Some(value) => bincode::deserialize(value.value().as_slice())
                .map_err(|error| WalletStoreError::Decode(format!("scan index decode: {error}")))?,
            None => Vec::new(),
        };
        if scan_ids.is_empty() && old_ids.is_empty() {
            return Ok(false);
        }
        let mut boxes = self
            .txn()
            .open_table(crate::wallet::tables::WALLET_SCAN_BOXES)?;
        for old_id in old_ids {
            boxes.remove(crate::wallet::tables::scan_box_key(old_id, &box_id))?;
        }
        for scan_id in scan_ids {
            let record = ScanTrackedBox {
                scan_id: *scan_id,
                box_id,
                inclusion_height,
                creation_out_index: output_index,
                box_bytes: box_bytes.clone(),
                status: crate::wallet::types::ScanBoxStatus::Unspent,
            };
            boxes.insert(
                crate::wallet::tables::scan_box_key(*scan_id, &box_id),
                bincode::serialize(&record).map_err(|error| {
                    WalletStoreError::Decode(format!("scan box encode: {error}"))
                })?,
            )?;
        }
        if scan_ids.is_empty() {
            index.remove(&box_id)?;
        } else {
            index.insert(
                box_id,
                bincode::serialize(scan_ids).map_err(|error| {
                    WalletStoreError::Decode(format!("scan index encode: {error}"))
                })?,
            )?;
        }
        Ok(true)
    }

    fn set_change_address(&mut self, pubkey: [u8; 33]) -> Result<(), WalletStoreError> {
        self.txn()
            .open_table(crate::wallet::tables::WALLET_CHANGE_ADDRESS)?
            .insert((), pubkey)?;
        Ok(())
    }

    fn insert_tracked_pubkey(
        &mut self,
        path_idx: u64,
        pubkey: [u8; 33],
        meta: &TrackedPubkeyMeta,
    ) -> Result<(), WalletStoreError> {
        let meta_bytes = bincode::serialize(meta).map_err(|error| {
            WalletStoreError::Decode(format!("tracked pubkey metadata encode: {error}"))
        })?;
        let key = crate::wallet::tables::tracked_pubkey_key(path_idx, &pubkey);
        let reset_history = self.rebuild_history_on_key_additions && {
            let tracked = self
                .txn()
                .open_table(crate::wallet::tables::WALLET_TRACKED_PUBKEYS)?;
            let changed = tracked
                .get(&key)?
                .is_none_or(|row| row.value().as_slice() != meta_bytes.as_slice());
            changed
        };
        if read_wallet_cursor(self.txn())?.is_none()
            && self
                .txn()
                .open_table(crate::wallet::tables::WALLET_TRACKED_PUBKEYS)?
                .is_empty()?
        {
            let tip = if self.standalone {
                None
            } else {
                let table = self
                    .txn()
                    .open_table(crate::wallet::tables::CHAIN_STATE_META)?;
                let row = table.get("chain_state")?;
                row.map(|row| crate::wallet::reader::decode_committed_tip(row.value()))
                    .transpose()
                    .map_err(|error| WalletStoreError::Decode(error.to_string()))?
            };
            let height = tip.as_ref().map_or(0, |tip| tip.0);
            let id = tip.as_ref().filter(|_| height > 0).map(|tip| &tip.1);
            set_scan_cursor(self.txn(), height, id)?;
        }
        self.txn()
            .open_table(crate::wallet::tables::WALLET_TRACKED_PUBKEYS)?
            .insert(key, meta_bytes)?;
        if reset_history {
            self.prepare_rescan(0, true)?;
            self.set_rescan_state(&RescanState::Idle)?;
        }
        Ok(())
    }

    fn insert_tracked_pubkey_keep_history(
        &mut self,
        path_idx: u64,
        pubkey: [u8; 33],
        meta: &TrackedPubkeyMeta,
    ) -> Result<(), WalletStoreError> {
        let meta_bytes = bincode::serialize(meta).map_err(|error| {
            WalletStoreError::Decode(format!("tracked pubkey metadata encode: {error}"))
        })?;
        self.txn()
            .open_table(crate::wallet::tables::WALLET_TRACKED_PUBKEYS)?
            .insert(
                crate::wallet::tables::tracked_pubkey_key(path_idx, &pubkey),
                meta_bytes,
            )?;
        super::utxo_scan::cover_pubkey(self.txn(), &pubkey)
    }

    fn begin_fresh_wallet(
        &mut self,
        height: u32,
        header_id: &[u8; 32],
    ) -> Result<bool, WalletStoreError> {
        if !self.standalone || !self.rebuild_history_on_key_additions || height == 0 {
            return Ok(false);
        }
        // Anything already stored belongs to no wallet this seed controls.
        self.prepare_rescan(0, true)?;
        set_scan_cursor(self.txn(), height, Some(header_id))?;
        put_applied_header(self.txn(), height, header_id)?;
        self.set_scan_invalidated(false)?;
        self.set_rescan_state(&RescanState::Idle)?;
        self.txn()
            .open_table(crate::wallet::tables::WALLET_FRESH_ANCHOR)?
            .insert((), (height, *header_id))?;
        Ok(true)
    }

    fn fresh_anchor(&self) -> Result<Option<(u32, [u8; 32])>, WalletStoreError> {
        if !self.standalone {
            return Ok(None);
        }
        let anchor = self
            .txn()
            .open_table(crate::wallet::tables::WALLET_FRESH_ANCHOR)?
            .get(())?
            .map(|row| row.value());
        let Some((height, header_id)) = anchor else {
            return Ok(None);
        };
        let at_anchor = read_wallet_cursor(self.txn())?
            .is_some_and(|cursor| cursor.height == height && cursor.header_id == Some(header_id));
        Ok(at_anchor.then_some((height, header_id)))
    }

    fn clear_fresh_anchor(&mut self) -> Result<(), WalletStoreError> {
        if !self.standalone {
            return Ok(());
        }
        self.txn()
            .open_table(crate::wallet::tables::WALLET_FRESH_ANCHOR)?
            .remove(())?;
        Ok(())
    }

    fn backfill_block(
        &mut self,
        height: u32,
        tracked_p2pk_trees: &BTreeSet<Vec<u8>>,
        cached_pubkeys: &BTreeMap<u64, [u8; 33]>,
        block: &crate::wallet::scan::RescanBlock,
    ) -> Result<(), WalletStoreError> {
        apply_wallet_txs(
            self.txn(),
            tracked_p2pk_trees,
            cached_pubkeys,
            height,
            &block.block_id,
            &block.txs,
            true,
        )?;
        Ok(())
    }

    fn promote_matured(&mut self, height: u32) -> Result<(), WalletStoreError> {
        promote_matured_boxes_rescan(self.txn(), height)?;
        Ok(())
    }

    fn record_applied_header(
        &mut self,
        height: u32,
        header_id: &[u8; 32],
    ) -> Result<(), WalletStoreError> {
        if self.standalone {
            ensure_unique_applied_header(self.txn(), height, header_id)?;
            put_applied_header(self.txn(), height, header_id)?;
        }
        Ok(())
    }

    fn declare_history_start(
        &mut self,
        anchor_height: u32,
        anchor_header_id: &[u8; 32],
    ) -> Result<(), WalletStoreError> {
        self.prepare_rescan(0, true)?;
        set_scan_cursor(
            self.txn(),
            anchor_height,
            (anchor_height > 0).then_some(anchor_header_id),
        )?;
        if anchor_height > 0 {
            self.record_applied_header(anchor_height, anchor_header_id)?;
        }
        super::utxo_scan::declare_start(self.txn(), anchor_height, anchor_header_id)?;
        self.set_scan_invalidated(false)?;
        self.set_rescan_state(&RescanState::Idle)
    }

    fn rebuild_visible_addresses(&mut self) -> Result<(), WalletStoreError> {
        let tracked = self
            .txn()
            .open_table(crate::wallet::tables::WALLET_TRACKED_PUBKEYS)?;
        let mut all_tracked = Vec::with_capacity(tracked.len()? as usize);
        for entry in tracked.iter()? {
            let (key, value) = entry?;
            let key_bytes: [u8; 41] = key.value();
            let (index, pubkey) = crate::wallet::tables::parse_tracked_pubkey_key(&key_bytes);
            let metadata: TrackedPubkeyMeta = bincode::deserialize(value.value().as_slice())
                .map_err(|error| {
                    WalletStoreError::Decode(format!("tracked pubkey metadata decode: {error}"))
                })?;
            all_tracked.push((index, pubkey, metadata.derivation_path));
        }
        drop(tracked);
        let mut visible = self
            .txn()
            .open_table(crate::wallet::tables::WALLET_VISIBLE_ADDRESSES)?;
        visible.retain(|_, _| false)?;
        for (index, pubkey) in crate::state::visible_pubkeys_with_paths(&all_tracked)
            .into_iter()
            .enumerate()
        {
            let index = u32::try_from(index)
                .map_err(|_| WalletStoreError::decode("visible address count exceeds u32"))?;
            visible.insert(index, pubkey)?;
        }
        Ok(())
    }

    fn set_derivation_head(&mut self, head: u64) -> Result<(), WalletStoreError> {
        self.txn()
            .open_table(crate::wallet::tables::WALLET_DERIVATION_HEAD)?
            .insert((), head)?;
        Ok(())
    }

    fn prepare_rescan(
        &mut self,
        start_height: u32,
        scan_rebuild: bool,
    ) -> Result<(), WalletStoreError> {
        if self.standalone {
            clear_standalone_headers(self.txn(), start_height)?;
        }
        if start_height == 0 {
            self.txn()
                .open_table(crate::wallet::tables::WALLET_UTXO_DISCOVERY)?
                .remove(())?;
            self.set_scan_invalidated(true)?;
            if scan_rebuild {
                clear_scan_tracking(self.txn())?;
            }
            clear_wallet_history(self.txn())?;
            set_scan_cursor(self.txn(), 0, None)?;
            return Ok(());
        }

        {
            use crate::wallet::tables::*;
            let mut boxes = self.txn().open_table(WALLET_BOXES)?;
            let discovered = self.txn().open_table(WALLET_DISCOVERED_BOXES)?;
            let mut box_bytes = self.txn().open_table(WALLET_BOX_BYTES)?;
            let mut by_tx = self.txn().open_table(WALLET_BOXES_BY_TX)?;
            let mut immature = self.txn().open_table(WALLET_IMMATURE_BOXES)?;
            edit_history(&mut boxes, |id, bytes| -> Result<_, WalletStoreError> {
                let mut wb: WalletBox = bincode::deserialize(bytes).map_err(|error| {
                    WalletStoreError::Decode(format!("wallet box decode: {error}"))
                })?;
                if wb.creation_height >= start_height {
                    box_bytes.remove(id)?;
                    by_tx.remove(box_by_tx_key(&wb.creation_tx_id, wb.creation_output_index))?;
                    if let BoxStatus::Immature { matures_at } = wb.status {
                        immature.remove(immature_box_key(matures_at, &id))?;
                    }
                    return Ok(RowEdit::Remove);
                }

                match wb.status {
                    BoxStatus::Immature { .. } => return Ok(RowEdit::Keep),
                    BoxStatus::Spent { spent_at, .. } if spent_at < start_height => {
                        return Ok(RowEdit::Keep)
                    }
                    _ => {}
                }
                let mut restored = BoxStatus::Confirmed;
                if wb.provenance == BoxProvenance::MinerReward {
                    let created = discovered
                        .get(id)?
                        .map_or(wb.creation_height, |row| row.value());
                    let matures_at =
                        created.saturating_add(crate::wallet::apply::REWARD_MATURITY_MAINNET);
                    if matures_at >= start_height {
                        immature.insert(immature_box_key(matures_at, &id), ())?;
                        restored = BoxStatus::Immature { matures_at };
                    }
                }
                if wb.status == restored {
                    return Ok(RowEdit::Keep);
                }
                wb.status = restored;
                bytes.clear();
                bincode::serialize_into(bytes, &wb).map_err(|error| {
                    WalletStoreError::Decode(format!("wallet box encode: {error}"))
                })?;
                Ok(RowEdit::Update)
            })?;
            self.txn()
                .open_table(WALLET_TXS)?
                .retain_in(wallet_tx_key(start_height, &[0; 32]).., |_, _| false)?;
        }
        let height = start_height.saturating_sub(1);
        let header_id = if height == 0 {
            None
        } else {
            let indexed_id = read_chain_index_header(self.txn(), height, self.standalone)?
                .ok_or_else(|| {
                    WalletStoreError::Decode(format!("rescan boundary {height} is missing"))
                })?;
            if let Some(cursor) = read_wallet_cursor(self.txn())? {
                if cursor.height == height && cursor.header_id != Some(indexed_id) {
                    return Err(WalletStoreError::Decode(format!(
                        "rescan boundary cursor identity changed at {height}"
                    )));
                }
            }
            Some(indexed_id)
        };
        set_scan_cursor(self.txn(), height, header_id.as_ref())?;
        Ok(())
    }

    fn rewind_to_ancestor(
        &mut self,
        ancestor_height: u32,
        ancestor_header_id: Option<&[u8; 32]>,
    ) -> Result<(), WalletStoreError> {
        let cursor = read_wallet_cursor(self.txn())?
            .ok_or_else(|| WalletStoreError::decode("wallet rewind has no durable scan cursor"))?;
        if cursor.height == ancestor_height {
            let matches = match (cursor.header_id.as_ref(), ancestor_header_id) {
                (None, None) => true,
                (Some(current), Some(ancestor)) => current == ancestor,
                _ => false,
            };
            if matches {
                return Ok(());
            }
            return Err(WalletStoreError::decode(format!(
                "wallet rewind ancestor identity changed at height {ancestor_height}"
            )));
        }
        if cursor.height < ancestor_height {
            return Err(WalletStoreError::decode(format!(
                "wallet rewind ancestor {} is ahead of cursor {}",
                ancestor_height, cursor.height
            )));
        }
        if ancestor_height == 0 {
            if ancestor_header_id.is_some() {
                return Err(WalletStoreError::decode(
                    "genesis wallet rewind must not carry a header identity",
                ));
            }
        } else {
            let Some(expected) = ancestor_header_id else {
                return Err(WalletStoreError::decode(format!(
                    "wallet rewind ancestor {ancestor_height} has no header identity"
                )));
            };
            if read_chain_index_header(self.txn(), ancestor_height, self.standalone)?.as_ref()
                != Some(expected)
            {
                return Err(WalletStoreError::decode(format!(
                    "wallet rewind ancestor {ancestor_height} is outside retained applied history"
                )));
            }
        }
        let start_height = ancestor_height
            .checked_add(1)
            .ok_or_else(|| WalletStoreError::decode("wallet rewind ancestor height overflows"))?;
        set_scan_cursor(self.txn(), ancestor_height, ancestor_header_id)?;
        self.prepare_rescan(start_height, false)?;
        rewind_scans_from_height(self.txn(), start_height)?;
        Ok(())
    }

    fn apply_rescan_block(
        &mut self,
        height: u32,
        tracked_p2pk_trees: &BTreeSet<Vec<u8>>,
        cached_pubkeys: &BTreeMap<u64, [u8; 33]>,
        block: &crate::wallet::scan::RescanBlock,
        scan_records: Option<&[crate::wallet::types::ScanMatchRecord]>,
    ) -> Result<(), WalletStoreError> {
        if self.standalone {
            let cursor = read_wallet_cursor(self.txn())?
                .ok_or_else(|| WalletStoreError::decode("standalone wallet cursor is missing"))?;
            if cursor.height.saturating_add(1) != height {
                return Err(WalletStoreError::decode(format!(
                    "standalone wallet cursor {} cannot apply height {height}",
                    cursor.height
                )));
            }
            ensure_unique_applied_header(self.txn(), height, &block.block_id)?;
        }
        apply_wallet_txs(
            self.txn(),
            tracked_p2pk_trees,
            cached_pubkeys,
            height,
            &block.block_id,
            &block.txs,
            false,
        )?;
        promote_matured_boxes_rescan(self.txn(), height)?;
        if let Some(records) = scan_records {
            apply_scan_txs(self.txn(), records, &block.txs, height, &block.block_id)?;
        }
        if self.standalone {
            put_applied_header(self.txn(), height, &block.block_id)?;
        }
        Ok(())
    }

    fn finish_rescan(&mut self, start_height: u32) -> Result<(), WalletStoreError> {
        if start_height == 0 {
            self.set_scan_invalidated(false)?;
        }
        Ok(())
    }

    fn apply_block(
        &mut self,
        height: u32,
        header_id: &[u8; 32],
        payload: &WalletApplyPayload,
    ) -> Result<(), WalletStoreError> {
        let txs = &payload.block_txs_owned;
        let apply_wallet = if payload.has_wallet_tracking() {
            match wallet_apply_continuity(self.txn(), height, header_id, self.standalone)? {
                WalletCursorContinuity::Contiguous => true,
                WalletCursorContinuity::Gap if payload.allow_non_contiguous_wallet => false,
                WalletCursorContinuity::Gap => {
                    self.set_scan_invalidated(true)?;
                    if payload.has_registered_scans {
                        apply_scan_txs(self.txn(), &payload.scan_matches, txs, height, header_id)?;
                    }
                    return Ok(());
                }
                WalletCursorContinuity::HeaderMismatch => {
                    self.set_scan_invalidated(true)?;
                    return Ok(());
                }
            }
        } else {
            false
        };
        // All three live hooks share the same invalidation flag in this
        // transaction. The discontinuity cases above have their own policy.
        if (apply_wallet || payload.has_registered_scans) && !is_scan_invalidated(self.txn())? {
            if apply_wallet {
                apply_wallet_txs(
                    self.txn(),
                    &payload.tracked_p2pk_trees,
                    &payload.cached_pubkeys,
                    height,
                    header_id,
                    txs,
                    false,
                )?;
                promote_matured_boxes_rescan(self.txn(), height)?;
            }
            if payload.has_registered_scans {
                apply_scan_txs(self.txn(), &payload.scan_matches, txs, height, header_id)?;
            }
        }
        if self.standalone && apply_wallet {
            ensure_unique_applied_header(self.txn(), height, header_id)?;
            put_applied_header(self.txn(), height, header_id)?;
        }
        Ok(())
    }

    fn rollback_block(
        &mut self,
        height: u32,
        txs: &[crate::wallet::types::OwnedBlockTxData],
        invalidate: bool,
    ) -> Result<(), WalletStoreError> {
        let bound = owned_to_block_txs(txs);
        let block_txs = bound.as_block_txs();
        let guard = RollbackGuard { invalidate };
        rollback_block_from_wallet(self.txn(), height, &block_txs, &guard)?;
        unpromote_matured_boxes(self.txn(), height.saturating_sub(1))?;
        rollback_scans_from_block(self.txn(), &block_txs, height)?;
        if self.standalone {
            remove_applied_header(self.txn(), height)?;
        }
        if invalidate {
            self.set_scan_invalidated(true)?;
            clear_scan_tracking(self.txn())?;
        }
        Ok(())
    }

    fn commit(self: Box<Self>) -> Result<(), WalletStoreError> {
        let owned = self.owned.ok_or_else(|| {
            WalletStoreError::Decode("borrowed wallet transaction cannot commit".to_string())
        })?;
        owned.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::tables::{wallet_tx_key, WALLET_SCAN_TXS};
    use crate::wallet::types::ScanMatchRecord;
    use crate::wallet::types::{ScanTxRecord, TrackedPubkeyMeta};
    use std::collections::{BTreeMap, BTreeSet};

    fn seed_chain_index(db: &Database, entries: &[(u32, [u8; 32])]) {
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(CHAIN_INDEX).unwrap();
            for (height, header_id) in entries {
                table.insert(*height as u64, header_id.as_slice()).unwrap();
            }
        }
        txn.commit().unwrap();
    }

    fn payload() -> (
        WalletApplyPayload,
        Vec<crate::wallet::types::OwnedBlockTxData>,
    ) {
        let txs = vec![crate::wallet::types::OwnedBlockTxData {
            tx_id: [1; 32],
            inputs: vec![],
            outputs: vec![crate::wallet::types::OwnedBlockOutput {
                box_id: [2; 32],
                output_index: 0,
                ergo_tree_bytes: vec![3],
                value: 1,
                assets: vec![],
                miner_reward_pubkey: None,
                box_bytes: vec![],
            }],
        }];
        let payload = WalletApplyPayload {
            tracked_p2pk_trees: BTreeSet::from([vec![3]]),
            cached_pubkeys: BTreeMap::new(),
            block_txs_owned: txs.clone(),
            scan_matches: Vec::new(),
            has_registered_scans: false,
            allow_non_contiguous_wallet: false,
        };
        (payload, txs)
    }

    fn tracked_meta(path: u32) -> TrackedPubkeyMeta {
        TrackedPubkeyMeta {
            derivation_path: vec![path],
            derivation_path_label: String::new(),
            added_at_height: 0,
        }
    }

    fn seed_history(store: &RedbWalletStore) {
        let mut write = store.begin_write().unwrap();
        write
            .insert_tracked_pubkey(0, [1; 33], &tracked_meta(1))
            .unwrap();
        write.rebuild_visible_addresses().unwrap();
        write.set_change_address([1; 33]).unwrap();
        write.set_derivation_head(7).unwrap();
        write.put_scan(11, b"{\"scanId\":11}".to_vec(), 11).unwrap();
        let (payload, transactions) = payload();
        let block = crate::wallet::scan::RescanBlock {
            block_id: [0x42; 32],
            txs: transactions
                .into_iter()
                .map(|tx| crate::wallet::scan::RescanTx {
                    tx_id: tx.tx_id,
                    inputs: tx.inputs,
                    outputs: tx.outputs,
                })
                .collect(),
        };
        write
            .apply_rescan_block(
                1,
                &payload.tracked_p2pk_trees,
                &payload.cached_pubkeys,
                &block,
                None,
            )
            .unwrap();
        write
            .replace_scan_box(&[11], [2; 32], 1, 0, vec![])
            .unwrap();
        write.set_scan_invalidated(false).unwrap();
        write
            .set_rescan_state(&RescanState::Failed {
                height: 1,
                reason: "previous sync failure".into(),
            })
            .unwrap();
        write.commit().unwrap();
    }

    fn assert_seeded_history(read: &dyn WalletRead) {
        assert_eq!(read.scan_cursor().unwrap().unwrap().height, 1);
        assert_eq!(read.chain_index_header(1).unwrap(), Some([0x42; 32]));
        assert_eq!(read.all_boxes().unwrap().len(), 1);
        assert_eq!(read.all_transactions().unwrap().len(), 1);
        assert_eq!(read.scan_boxes(11).unwrap().len(), 1);
        assert!(!read.scan_invalidated().unwrap());
        assert!(matches!(
            read.rescan_state().unwrap(),
            RescanState::Failed { height: 1, .. }
        ));
    }

    #[test]
    fn history_probe_still_validates_rows_after_a_hit_in_either_table() {
        use crate::wallet::tables::{WALLET_BOXES, WALLET_TXS};
        let db = Arc::new(
            Database::builder()
                .create_with_backend(redb::backends::InMemoryBackend::new())
                .unwrap(),
        );
        let store = RedbWalletStore::from_standalone_db(db.clone()).unwrap();
        assert!(!store.read().unwrap().has_wallet_history().unwrap());
        seed_history(&store);
        assert!(store.read().unwrap().has_wallet_history().unwrap());

        let txn = db.begin_write().unwrap();
        txn.open_table(WALLET_TXS)
            .unwrap()
            .insert([0xff; 36], vec![0])
            .unwrap();
        txn.commit().unwrap();
        assert!(store.read().unwrap().has_wallet_history().is_err());

        let txn = db.begin_write().unwrap();
        txn.open_table(WALLET_TXS)
            .unwrap()
            .remove([0xff; 36])
            .unwrap();
        txn.open_table(WALLET_BOXES)
            .unwrap()
            .insert([0xff; 32], vec![0])
            .unwrap();
        txn.commit().unwrap();
        assert!(store.read().unwrap().has_wallet_history().is_err());
    }

    #[test]
    fn opt_in_key_changes_reset_history_and_tracking_in_one_commit() {
        // Both adding a key and changing the persisted path of an existing
        // key invalidate the historical projection. Identity-preserving
        // writes are exercised separately below.
        for (index, key, path, expected_keys) in [(1, [2; 33], 2, 2), (0, [1; 33], 9, 1)] {
            let dir = tempfile::tempdir().unwrap();
            let path_on_disk = dir.path().join("wallet.redb");
            let store = RedbWalletStore::open_standalone(&path_on_disk).unwrap();
            seed_history(&store);
            let store = store.rebuild_history_on_key_additions();
            let old_snapshot = store.read().unwrap();
            let mut write = store.begin_write().unwrap();
            write
                .insert_tracked_pubkey(index, key, &tracked_meta(path))
                .unwrap();
            write.rebuild_visible_addresses().unwrap();
            // No reader sees the new tracking before the reset commits.
            let before_commit = store.read().unwrap();
            assert_seeded_history(before_commit.as_ref());
            assert_eq!(before_commit.tracked_pubkeys_with_paths().unwrap().len(), 1);
            drop(before_commit);
            write.commit().unwrap();

            assert_seeded_history(old_snapshot.as_ref());
            drop(old_snapshot);
            let read = store.read().unwrap();
            assert_eq!(
                read.tracked_pubkeys_with_paths().unwrap().len(),
                expected_keys
            );
            assert!(read.tracked_pubkeys_with_paths().unwrap().iter().any(
                |(stored_index, stored_key, stored_path)| {
                    *stored_index == index && *stored_key == key && *stored_path == vec![path]
                }
            ));
            assert_eq!(read.scan_cursor().unwrap().unwrap().height, 0);
            assert_eq!(read.scan_cursor().unwrap().unwrap().header_id, None);
            assert_eq!(read.chain_index_header(1).unwrap(), None);
            assert_eq!(read.applied_header_at_or_below(1).unwrap(), None);
            assert!(read.all_boxes().unwrap().is_empty());
            assert!(read.all_transactions().unwrap().is_empty());
            assert!(read.scan_boxes(11).unwrap().is_empty());
            assert!(read.scan_invalidated().unwrap());
            assert_eq!(read.rescan_state().unwrap(), RescanState::Idle);
            // A history rebuild preserves configuration and key metadata.
            assert_eq!(read.scan_registry().unwrap().scans.len(), 1);
            assert_eq!(read.change_address_pubkey().unwrap(), Some([1; 33]));
            assert_eq!(read.derivation_head().unwrap(), 7);
            drop(read);
            drop(store);
            let reopened = RedbWalletStore::open_standalone(&path_on_disk).unwrap();
            assert!(reopened.read().unwrap().scan_invalidated().unwrap());
            assert_eq!(
                reopened
                    .read()
                    .unwrap()
                    .tracked_pubkeys_with_paths()
                    .unwrap()
                    .len(),
                expected_keys
            );
        }
    }

    #[test]
    fn aborted_opt_in_key_insert_preserves_tracking_and_synced_history() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbWalletStore::open_standalone(dir.path().join("wallet.redb")).unwrap();
        seed_history(&store);
        let store = store.rebuild_history_on_key_additions();
        {
            let mut write = store.begin_write().unwrap();
            write
                .insert_tracked_pubkey(1, [2; 33], &tracked_meta(2))
                .unwrap();
            write.rebuild_visible_addresses().unwrap();
            // Dropping the write transaction aborts its history reset too.
        }
        let read = store.read().unwrap();
        assert_seeded_history(read.as_ref());
        assert_eq!(read.tracked_pubkeys_with_paths().unwrap().len(), 1);
        assert_eq!(read.visible_pubkeys().unwrap(), vec![(0, [1; 33])]);
    }

    #[test]
    fn unchanged_opt_in_key_row_preserves_synced_history() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbWalletStore::open_standalone(dir.path().join("wallet.redb")).unwrap();
        seed_history(&store);
        let store = store.rebuild_history_on_key_additions();
        let mut write = store.begin_write().unwrap();
        write
            .insert_tracked_pubkey(0, [1; 33], &tracked_meta(1))
            .unwrap();
        write.rebuild_visible_addresses().unwrap();
        write.commit().unwrap();
        assert_seeded_history(store.read().unwrap().as_ref());
    }

    #[test]
    fn default_key_insert_preserves_existing_history() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbWalletStore::open_standalone(dir.path().join("wallet.redb")).unwrap();
        seed_history(&store);
        let mut write = store.begin_write().unwrap();
        write
            .insert_tracked_pubkey(1, [2; 33], &tracked_meta(2))
            .unwrap();
        write.rebuild_visible_addresses().unwrap();
        write.commit().unwrap();
        let read = store.read().unwrap();
        assert_seeded_history(read.as_ref());
        assert_eq!(read.tracked_pubkeys_with_paths().unwrap().len(), 2);
    }

    #[test]
    fn keep_history_key_insert_preserves_history_under_the_rebuild_policy() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbWalletStore::open_standalone(dir.path().join("wallet.redb")).unwrap();
        seed_history(&store);
        let store = store.rebuild_history_on_key_additions();
        assert!(store.rebuilds_history_on_key_additions());
        let mut write = store.begin_write().unwrap();
        write
            .insert_tracked_pubkey_keep_history(1, [2; 33], &tracked_meta(2))
            .unwrap();
        write.rebuild_visible_addresses().unwrap();
        write.commit().unwrap();
        let read = store.read().unwrap();
        assert_seeded_history(read.as_ref());
        assert_eq!(read.tracked_pubkeys_with_paths().unwrap().len(), 2);
    }

    #[test]
    fn a_fresh_wallet_is_anchored_once_and_only_while_the_cursor_is_there() {
        let anchor_id = [0x77; 32];
        // A store that keeps history on key additions has no use for it.
        let dir = tempfile::tempdir().unwrap();
        let plain = RedbWalletStore::open_standalone(dir.path().join("plain.redb")).unwrap();
        let mut write = plain.begin_write().unwrap();
        assert!(!write.begin_fresh_wallet(9, &anchor_id).unwrap());
        write.commit().unwrap();
        assert!(plain.read().unwrap().scan_cursor().unwrap().is_none());

        let store = RedbWalletStore::open_standalone(dir.path().join("wallet.redb"))
            .unwrap()
            .rebuild_history_on_key_additions();
        seed_history(&store);
        let mut write = store.begin_write().unwrap();
        assert!(write.begin_fresh_wallet(9, &anchor_id).unwrap());
        assert_eq!(write.fresh_anchor().unwrap(), Some((9, anchor_id)));
        write.commit().unwrap();
        let read = store.read().unwrap();
        assert_eq!(read.fresh_anchor().unwrap(), Some((9, anchor_id)));
        assert_eq!(read.scan_cursor().unwrap().unwrap().height, 9);
        assert_eq!(
            read.scan_cursor().unwrap().unwrap().header_id,
            Some(anchor_id)
        );
        assert_eq!(
            read.applied_header_at_or_below(9).unwrap(),
            Some((9, anchor_id))
        );
        assert!(!read.scan_invalidated().unwrap());
        // Whatever was stored before belongs to no wallet this seed controls.
        assert!(read.all_boxes().unwrap().is_empty());
        assert!(read.all_transactions().unwrap().is_empty());
        drop(read);

        // The anchor means "the cursor is still where the wallet was born".
        let mut write = store.begin_write().unwrap();
        write.set_scan_cursor(10, Some(&[0x78; 32])).unwrap();
        assert_eq!(write.fresh_anchor().unwrap(), None);
        write.commit().unwrap();
        assert_eq!(store.read().unwrap().fresh_anchor().unwrap(), None);

        let mut write = store.begin_write().unwrap();
        write.set_scan_cursor(9, Some(&anchor_id)).unwrap();
        assert_eq!(write.fresh_anchor().unwrap(), Some((9, anchor_id)));
        write.clear_fresh_anchor().unwrap();
        assert_eq!(write.fresh_anchor().unwrap(), None);
    }

    #[test]
    fn a_declared_start_clears_history_and_records_what_was_not_reconstructed() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbWalletStore::open_standalone(dir.path().join("wallet.redb"))
            .unwrap()
            .rebuild_history_on_key_additions();
        seed_history(&store);
        let mut write = store.begin_write().unwrap();
        write.set_scan_invalidated(true).unwrap();
        write.commit().unwrap();

        let mut write = store.begin_write().unwrap();
        write.declare_history_start(6, &[0x66; 32]).unwrap();
        write.commit().unwrap();
        let read = store.read().unwrap();
        assert_eq!(read.scan_cursor().unwrap().unwrap().height, 6);
        assert_eq!(
            read.scan_cursor().unwrap().unwrap().header_id,
            Some([0x66; 32])
        );
        assert_eq!(read.chain_index_header(6).unwrap(), Some([0x66; 32]));
        assert!(read.all_boxes().unwrap().is_empty());
        assert!(read.all_transactions().unwrap().is_empty());
        assert!(!read.scan_invalidated().unwrap());
        assert_eq!(read.rescan_state().unwrap(), RescanState::Idle);
        let coverage = read.discovery_coverage().unwrap().unwrap();
        assert_eq!(coverage.anchor_height, 6);
        assert_eq!(coverage.anchor_header_id, hex::encode([0x66; 32]));
        assert!(!coverage.history_complete);
        assert_eq!(coverage.covered_pubkeys, vec![hex::encode([1; 33])]);
        drop(read);

        // A key added later without a replay (the caller has established it
        // needs none) is counted as covered, so the record never turns the
        // scan invalid on its account.
        let mut write = store.begin_write().unwrap();
        write
            .insert_tracked_pubkey_keep_history(1, [2; 33], &tracked_meta(2))
            .unwrap();
        write.commit().unwrap();
        let read = store.read().unwrap();
        assert!(!read.scan_invalidated().unwrap());
        assert_eq!(
            read.discovery_coverage()
                .unwrap()
                .unwrap()
                .covered_pubkeys
                .len(),
            2
        );
        drop(read);
        let mut write = store.begin_write().unwrap();
        write.prepare_rescan(0, true).unwrap();
        write.commit().unwrap();
        assert!(
            store
                .read()
                .unwrap()
                .discovery_coverage()
                .unwrap()
                .is_none(),
            "a full rebuild replaces the declared start with real history"
        );
    }

    #[test]
    fn backfilled_blocks_merge_into_a_recorded_transaction_in_chain_order() {
        use crate::wallet::scan::{RescanBlock, RescanTx};
        use crate::wallet::types::OwnedBlockOutput;
        fn output(id: u8, index: u16, tree: u8) -> OwnedBlockOutput {
            OwnedBlockOutput {
                box_id: [id; 32],
                output_index: index,
                ergo_tree_bytes: vec![tree],
                value: u64::from(id),
                assets: vec![],
                miner_reward_pubkey: None,
                box_bytes: vec![],
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = RedbWalletStore::open_standalone(dir.path().join("wallet.redb")).unwrap();
        // Box 0x10 pays key A (tree 1) at height 1; at height 2 it is spent in
        // a transaction that pays key A, key B (tree 2) and a stranger.
        let first = RescanBlock {
            block_id: [0xA1; 32],
            txs: vec![RescanTx {
                tx_id: [0xF1; 32],
                inputs: vec![],
                outputs: vec![output(0x10, 0, 1)],
            }],
        };
        let spend = RescanBlock {
            block_id: [0xA2; 32],
            txs: vec![RescanTx {
                tx_id: [0xF2; 32],
                inputs: vec![[0x10; 32]],
                outputs: vec![output(0x20, 0, 9), output(0x21, 1, 2), output(0x22, 2, 1)],
            }],
        };
        let tree_a = BTreeSet::from([vec![1]]);
        let keys_a = BTreeMap::from([(0u64, [1u8; 33])]);
        let tree_b = BTreeSet::from([vec![2]]);
        let keys_b = BTreeMap::from([(1u64, [2u8; 33])]);
        let both_trees = BTreeSet::from([vec![1], vec![2]]);
        let both_keys = BTreeMap::from([(0u64, [1u8; 33]), (1u64, [2u8; 33])]);

        // What one scan with both keys writes.
        let reference =
            RedbWalletStore::open_standalone(dir.path().join("reference.redb")).unwrap();
        let mut write = reference.begin_write().unwrap();
        write.set_scan_cursor(0, None).unwrap();
        write
            .apply_rescan_block(1, &both_trees, &both_keys, &first, None)
            .unwrap();
        write
            .apply_rescan_block(2, &both_trees, &both_keys, &spend, None)
            .unwrap();
        write.commit().unwrap();

        // Key A scanned first, key B added afterwards from the same blocks.
        let mut write = store.begin_write().unwrap();
        write.set_scan_cursor(0, None).unwrap();
        write
            .apply_rescan_block(1, &tree_a, &keys_a, &first, None)
            .unwrap();
        write
            .apply_rescan_block(2, &tree_a, &keys_a, &spend, None)
            .unwrap();
        write.commit().unwrap();
        let mut write = store.begin_write().unwrap();
        write.backfill_block(1, &tree_b, &keys_b, &first).unwrap();
        write.backfill_block(2, &tree_b, &keys_b, &spend).unwrap();
        write.commit().unwrap();

        let got = store.read().unwrap();
        let want = reference.read().unwrap();
        let debug = |read: &dyn WalletRead| {
            let mut boxes = read.all_boxes().unwrap();
            boxes.sort_by_key(|wallet_box| wallet_box.box_id);
            let mut txs = read.all_transactions().unwrap();
            txs.sort_by_key(|tx| (tx.block_height, tx.tx_id));
            (format!("{boxes:?}"), format!("{txs:?}"))
        };
        assert_eq!(debug(got.as_ref()), debug(want.as_ref()));
        // The transaction record names both keys' outputs, in output order.
        let record = got.transaction_by_id(&[0xF2; 32]).unwrap().unwrap();
        assert_eq!(record.wallet_outputs, vec![[0x21; 32], [0x22; 32]]);
        assert_eq!(record.wallet_inputs, vec![[0x10; 32]]);
        assert_eq!(
            got.scan_cursor().unwrap().unwrap().height,
            2,
            "a backfill never moves the cursor"
        );
    }

    #[test]
    fn matured_rewards_are_promoted_once_the_backfill_reaches_their_height() {
        use crate::wallet::scan::{RescanBlock, RescanTx};
        use crate::wallet::types::OwnedBlockOutput;
        let dir = tempfile::tempdir().unwrap();
        let store = RedbWalletStore::open_standalone(dir.path().join("wallet.redb")).unwrap();
        let block = RescanBlock {
            block_id: [0xB1; 32],
            txs: vec![RescanTx {
                tx_id: [0xF3; 32],
                inputs: vec![],
                outputs: vec![OwnedBlockOutput {
                    box_id: [0x30; 32],
                    output_index: 0,
                    ergo_tree_bytes: vec![7],
                    value: 5,
                    assets: vec![],
                    miner_reward_pubkey: Some([3; 33]),
                    box_bytes: vec![],
                }],
            }],
        };
        let keys = BTreeMap::from([(0u64, [3u8; 33])]);
        let mut write = store.begin_write().unwrap();
        write
            .backfill_block(10, &BTreeSet::new(), &keys, &block)
            .unwrap();
        write.promote_matured(729).unwrap();
        write.commit().unwrap();
        assert!(matches!(
            store.read().unwrap().all_boxes().unwrap()[0].status,
            BoxStatus::Immature { matures_at: 730 }
        ));
        let mut write = store.begin_write().unwrap();
        write.promote_matured(730).unwrap();
        write.commit().unwrap();
        assert!(matches!(
            store.read().unwrap().all_boxes().unwrap()[0].status,
            BoxStatus::Confirmed
        ));
    }

    /// The id of a block, transaction or box of [`miner_block`].
    fn miner_id(kind: u8, height: u32) -> [u8; 32] {
        let mut id = [kind; 32];
        id[..4].copy_from_slice(&height.to_be_bytes());
        id
    }

    /// The block at `height` of a miner that also gets and spends ordinary
    /// boxes: a reward in every tenth block, a payment in every seventh, and in
    /// every eleventh a spend of the payment seven blocks before.
    fn miner_block(height: u32) -> Vec<crate::wallet::scan::RescanTx> {
        let id = miner_id;
        let output = |kind: u8, height: u32, reward: bool| crate::wallet::types::OwnedBlockOutput {
            box_id: id(kind, height),
            output_index: 0,
            ergo_tree_bytes: vec![if reward { 9 } else { 7 }],
            value: 1_000,
            assets: vec![],
            miner_reward_pubkey: reward.then_some([3; 33]),
            box_bytes: vec![kind],
        };
        let mut txs = Vec::new();
        let mut tx = |kind: u8, inputs: Vec<[u8; 32]>, outputs| {
            txs.push(crate::wallet::scan::RescanTx {
                tx_id: id(kind, height),
                inputs,
                outputs,
            });
        };
        if height.is_multiple_of(10) {
            tx(0xA0, vec![], vec![output(1, height, true)]);
        }
        if height.is_multiple_of(7) {
            tx(0xA1, vec![], vec![output(2, height, false)]);
        }
        if height.is_multiple_of(11) {
            tx(0xA2, vec![id(2, height - height % 7)], vec![]);
        }
        if height == 725 {
            tx(0xA3, vec![id(1, 10)], vec![]);
        }
        txs
    }

    fn apply_miner_blocks(store: &RedbWalletStore, tip: u32) {
        let trees = BTreeSet::from([vec![7u8]]);
        let keys = BTreeMap::from([(0u64, [3u8; 33])]);
        let mut write = store.begin_write().unwrap();
        write.prepare_rescan(0, false).unwrap();
        for height in 1..=tip {
            let block = crate::wallet::scan::RescanBlock {
                block_id: miner_id(0xBB, height),
                txs: miner_block(height),
            };
            write
                .apply_rescan_block(height, &trees, &keys, &block, None)
                .unwrap();
        }
        write.commit().unwrap();
    }

    fn history_rows(store: &RedbWalletStore) -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
        use crate::wallet::tables::*;
        use redb::TableHandle;
        let txn = crate::wallet::store::read_redb(&store.db).unwrap();
        let mut rows = Vec::new();
        macro_rules! dump {
            ($table:expr) => {
                for row in txn.open_table($table).unwrap().iter().unwrap() {
                    let (key, value) = row.unwrap();
                    rows.push((
                        $table.name(),
                        bincode::serialize(key.value().as_slice()).unwrap(),
                        bincode::serialize(&value.value().to_vec()).unwrap(),
                    ));
                }
            };
        }
        dump!(WALLET_BOXES);
        dump!(WALLET_BOX_BYTES);
        dump!(WALLET_BOXES_BY_TX);
        dump!(WALLET_TXS);
        // Spent or removed rewards can leave inert entries until their due
        // height. Every active reward must be scheduled at the right height.
        let immature = txn.open_table(WALLET_IMMATURE_BOXES).unwrap();
        for wb in WalletReader::new(&txn).all_boxes().unwrap() {
            if let BoxStatus::Immature { matures_at } = wb.status {
                let key = immature_box_key(matures_at, &wb.box_id);
                assert!(immature.get(key).unwrap().is_some());
            }
        }
        rows
    }

    #[test]
    fn a_rewind_leaves_what_the_blocks_up_to_the_ancestor_wrote() {
        let dir = tempfile::tempdir().unwrap();
        for ancestor in [738u32, 732, 725, 724, 715, 60] {
            let open = |name: String| {
                RedbWalletStore::open_standalone(dir.path().join(format!("{name}-{ancestor}")))
                    .unwrap()
            };
            let rewound = open("rewound".to_owned());
            apply_miner_blocks(&rewound, 740);
            let mut header = [0xBB; 32];
            header[..4].copy_from_slice(&ancestor.to_be_bytes());
            let mut write = rewound.begin_write().unwrap();
            write.rewind_to_ancestor(ancestor, Some(&header)).unwrap();
            write.commit().unwrap();
            let direct = open("direct".to_owned());
            apply_miner_blocks(&direct, ancestor);
            assert!(
                history_rows(&rewound) == history_rows(&direct),
                "{ancestor}"
            );

            // Rewards that are immature again mature at their own height.
            for store in [&rewound, &direct] {
                let mut write = store.begin_write().unwrap();
                write.promote_matured(ancestor + 720).unwrap();
                write.commit().unwrap();
            }
            assert!(
                history_rows(&rewound) == history_rows(&direct),
                "{ancestor}"
            );
            assert!(!direct
                .read()
                .unwrap()
                .all_boxes()
                .unwrap()
                .iter()
                .any(|wallet_box| matches!(wallet_box.status, BoxStatus::Immature { .. })));
        }
    }

    /// A box found in the UTXO set carries the height it was found at. Its
    /// maturity counts from the height in the box.
    #[test]
    fn a_rewind_keeps_a_discovered_reward_that_had_matured() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbWalletStore::open_standalone(dir.path().join("wallet.redb")).unwrap();
        apply_miner_blocks(&store, 740);
        let mut found = [1u8; 32];
        found[..4].copy_from_slice(&730u32.to_be_bytes());
        let txn = store.db.begin_write().unwrap();
        txn.open_table(crate::wallet::tables::WALLET_DISCOVERED_BOXES)
            .unwrap()
            .insert(found, 5u32)
            .unwrap();
        {
            let mut boxes = txn.open_table(crate::wallet::tables::WALLET_BOXES).unwrap();
            let raw = boxes.get(found).unwrap().unwrap().value();
            let mut wallet_box: WalletBox = bincode::deserialize(&raw).unwrap();
            wallet_box.status = BoxStatus::Confirmed;
            boxes
                .insert(found, bincode::serialize(&wallet_box).unwrap())
                .unwrap();
        }
        txn.commit().unwrap();
        let mut header = [0xBB; 32];
        header[..4].copy_from_slice(&739u32.to_be_bytes());
        let mut write = store.begin_write().unwrap();
        write.rewind_to_ancestor(739, Some(&header)).unwrap();
        write.commit().unwrap();
        let boxes = store.read().unwrap().all_boxes().unwrap();
        let kept = boxes.iter().find(|b| b.box_id == found).unwrap();
        assert!(matches!(kept.status, BoxStatus::Confirmed));
    }

    /// Taking blocks back one at a time gives a reward that is immature again
    /// its place in the list by height, also one that was spent when that
    /// height was reached.
    #[test]
    fn a_rollback_lists_the_rewards_that_are_immature_again() {
        use crate::wallet::tables::WALLET_IMMATURE_BOXES;
        let dir = tempfile::tempdir().unwrap();
        let store = RedbWalletStore::open_standalone(dir.path().join("wallet.redb")).unwrap();
        apply_miner_blocks(&store, 740);
        for height in (725..=740).rev() {
            let txs: Vec<_> = miner_block(height)
                .into_iter()
                .map(|tx| crate::wallet::types::OwnedBlockTxData {
                    tx_id: tx.tx_id,
                    inputs: tx.inputs,
                    outputs: tx.outputs,
                })
                .collect();
            let mut write = store.begin_write().unwrap();
            write.rollback_block(height, &txs, false).unwrap();
            write.commit().unwrap();
        }
        let txn = store.db.begin_write().unwrap();
        let listed = |txn: &redb::WriteTransaction| -> Vec<[u8; 36]> {
            let table = txn.open_table(WALLET_IMMATURE_BOXES).unwrap();
            let rows = table.iter().unwrap();
            rows.map(|row| row.unwrap().0.value()).collect()
        };
        let kept = listed(&txn);
        crate::wallet::maturity::rebuild_immature_boxes(&txn).unwrap();
        let needed = listed(&txn);
        assert_eq!(needed.len(), 72, "rewards 10 to 720");
        assert!(needed.iter().all(|row| kept.contains(row)));
        txn.abort().unwrap();
    }

    #[test]
    fn promotion_reads_only_the_boxes_that_mature() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbWalletStore::open_standalone(dir.path().join("wallet.redb")).unwrap();
        apply_miner_blocks(&store, 20);
        // Reading this row would fail.
        let txn = store.db.begin_write().unwrap();
        txn.open_table(crate::wallet::tables::WALLET_BOXES)
            .unwrap()
            .insert([0xEE; 32], vec![1u8])
            .unwrap();
        assert_eq!(promote_matured_boxes_rescan(&txn, 729).unwrap(), 0);
        assert_eq!(promote_matured_boxes_rescan(&txn, 730).unwrap(), 1);
        assert_eq!(promote_matured_boxes_rescan(&txn, 800).unwrap(), 1);
        txn.abort().unwrap();
    }

    #[test]
    fn opening_a_store_lists_its_immature_boxes_again() {
        use crate::wallet::tables::WALLET_IMMATURE_BOXES;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.redb");
        let store = RedbWalletStore::open_standalone(&path).unwrap();
        apply_miner_blocks(&store, 20);
        // As a build without the table leaves it, plus a row of no box.
        let txn = store.db.begin_write().unwrap();
        {
            let mut table = txn.open_table(WALLET_IMMATURE_BOXES).unwrap();
            assert_eq!(table.len().unwrap(), 2);
            table.retain(|_, _| false).unwrap();
            table.insert([7; 36], ()).unwrap();
        }
        txn.commit().unwrap();
        drop(store);
        let store = RedbWalletStore::open_standalone(&path).unwrap();
        let txn = store.db.begin_write().unwrap();
        assert_eq!(
            txn.open_table(WALLET_IMMATURE_BOXES)
                .unwrap()
                .len()
                .unwrap(),
            2
        );
        assert_eq!(promote_matured_boxes_rescan(&txn, 740).unwrap(), 2);
        txn.abort().unwrap();
    }

    #[test]
    fn standalone_store_persists_applied_header_cursor_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.redb");
        let header_id = [0x42; 32];
        {
            let store = RedbWalletStore::open_standalone(&path).unwrap();
            let mut write = store.begin_write().unwrap();
            write.prepare_rescan(0, false).unwrap();
            write
                .apply_rescan_block(
                    1,
                    &BTreeSet::new(),
                    &BTreeMap::new(),
                    &crate::wallet::scan::RescanBlock {
                        block_id: header_id,
                        txs: Vec::new(),
                    },
                    None,
                )
                .unwrap();
            write.commit().unwrap();
            assert_eq!(
                store.read().unwrap().scan_cursor().unwrap().unwrap().height,
                1
            );
        }
        let reopened = RedbWalletStore::open_standalone(&path).unwrap();
        let read = reopened.read().unwrap();
        assert_eq!(
            read.scan_cursor().unwrap().unwrap(),
            crate::wallet::WalletScanCursor {
                height: 1,
                header_id: Some(header_id),
            }
        );
        assert_eq!(read.chain_index_header(1).unwrap(), Some(header_id));
        assert_eq!(read.applied_header_at_or_below(0).unwrap(), None);
        assert_eq!(
            read.applied_header_at_or_below(1).unwrap(),
            Some((1, header_id))
        );
        assert_eq!(
            read.applied_header_at_or_below(10).unwrap(),
            Some((1, header_id))
        );
        let txn = crate::wallet::store::read_redb(&reopened.db).unwrap();
        assert!(txn
            .open_table(crate::wallet::tables::WALLET_SCHEMA_VERSION_TABLE)
            .unwrap()
            .get(())
            .unwrap()
            .map(|row| row.value())
            .is_some());
    }

    #[test]
    fn redb_store_applies_and_rolls_back_wallet_payload() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("state.redb")).unwrap());
        let header_id = [4; 32];
        seed_chain_index(db.as_ref(), &[(1, header_id)]);
        let store = RedbWalletStore::new(db);
        let (payload, txs) = payload();
        let mut write = store.begin_write().unwrap();
        write.apply_block(1, &header_id, &payload).unwrap();
        write.commit().unwrap();

        let read = store.begin_read().unwrap();
        assert_eq!(read.scan_cursor().unwrap().unwrap().height, 1);
        assert_eq!(
            read.scan_cursor().unwrap().unwrap().header_id,
            Some(header_id)
        );
        assert_eq!(read.all_boxes().unwrap().len(), 1);
        assert_eq!(read.all_transactions().unwrap().len(), 1);
        drop(read);

        let mut write = store.begin_write().unwrap();
        write.rollback_block(1, &txs, false).unwrap();
        write.commit().unwrap();
        let read = store.begin_read().unwrap();
        assert_eq!(read.scan_cursor().unwrap().unwrap().height, 0);
        assert!(read.all_boxes().unwrap().is_empty());
        assert!(read.all_transactions().unwrap().is_empty());
    }

    #[test]
    fn duplicate_wallet_payload_does_not_advance_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("state.redb")).unwrap());
        let header_id = [4; 32];
        seed_chain_index(db.as_ref(), &[(1, header_id)]);
        let store = RedbWalletStore::new(db);
        let (mut payload, _) = payload();
        let mut write = store.begin_write().unwrap();
        write.apply_block(1, &header_id, &payload).unwrap();
        write.commit().unwrap();
        payload.allow_non_contiguous_wallet = true;
        let mut write = store.begin_write().unwrap();
        write.apply_block(1, &header_id, &payload).unwrap();
        write.commit().unwrap();
        let read = store.read().unwrap();
        assert_eq!(read.scan_cursor().unwrap().unwrap().height, 1);
        assert_eq!(read.all_boxes().unwrap().len(), 1);
    }

    #[test]
    fn rescan_prepare_rejects_a_reorged_boundary_instead_of_substituting_it() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("state.redb")).unwrap());
        seed_chain_index(db.as_ref(), &[(1, [9; 32])]);
        let store = RedbWalletStore::new(db);
        let mut write = store.begin_write().unwrap();
        write.set_scan_cursor(1, Some(&[4; 32])).unwrap();
        write.commit().unwrap();

        let mut write = store.begin_write().unwrap();
        assert!(write.prepare_rescan(2, false).is_err());
        drop(write);

        let read = store.read().unwrap();
        assert_eq!(
            read.scan_cursor().unwrap().unwrap(),
            crate::wallet::WalletScanCursor {
                height: 1,
                header_id: Some([4; 32]),
            }
        );
    }

    #[test]
    fn partial_rescan_gap_keeps_scan_rows() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("state.redb")).unwrap());
        let header_id = [4; 32];
        seed_chain_index(db.as_ref(), &[(1, header_id), (3, [6; 32])]);
        let store = RedbWalletStore::new(db);
        let (mut payload, _) = payload();
        let mut write = store.begin_write().unwrap();
        write.apply_block(1, &header_id, &payload).unwrap();
        write.commit().unwrap();
        payload.allow_non_contiguous_wallet = true;
        payload.has_registered_scans = true;
        payload.scan_matches = vec![ScanMatchRecord {
            box_id: [8; 32],
            scan_ids: vec![11],
            box_bytes: Vec::new(),
            inclusion_height: 3,
            creation_out_index: 0,
        }];
        let mut write = store.begin_write().unwrap();
        write.apply_block(3, &[6; 32], &payload).unwrap();
        write.commit().unwrap();
        let read = store.read().unwrap();
        assert_eq!(read.scan_cursor().unwrap().unwrap().height, 1);
        assert_eq!(read.all_boxes().unwrap().len(), 1);
        assert_eq!(read.scan_boxes(11).unwrap().len(), 1);
    }

    #[test]
    fn ahead_wallet_payload_does_not_rewind_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("state.redb")).unwrap());
        seed_chain_index(db.as_ref(), &[(3, [6; 32])]);
        let store = RedbWalletStore::new(db);
        let (mut payload, _) = payload();
        let mut write = store.begin_write().unwrap();
        write.set_scan_cursor(3, Some(&[6; 32])).unwrap();
        write.commit().unwrap();
        payload.allow_non_contiguous_wallet = true;
        let mut write = store.begin_write().unwrap();
        write.apply_block(2, &[5; 32], &payload).unwrap();
        write.commit().unwrap();
        let read = store.read().unwrap();
        assert_eq!(read.scan_cursor().unwrap().unwrap().height, 3);
        assert!(read.all_boxes().unwrap().is_empty());
    }

    #[test]
    fn non_contiguous_wallet_payload_commits_invalidation_and_scan_rows() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("state.redb")).unwrap());
        let header_id = [4; 32];
        seed_chain_index(db.as_ref(), &[(1, header_id), (3, [6; 32])]);
        let store = RedbWalletStore::new(db);
        let (mut payload, _) = payload();
        let mut write = store.begin_write().unwrap();
        write.apply_block(1, &header_id, &payload).unwrap();
        write.commit().unwrap();
        payload.has_registered_scans = true;
        payload.scan_matches = vec![ScanMatchRecord {
            box_id: [9; 32],
            scan_ids: vec![11],
            box_bytes: Vec::new(),
            inclusion_height: 3,
            creation_out_index: 0,
        }];
        let mut write = store.begin_write().unwrap();
        write.apply_block(3, &[6; 32], &payload).unwrap();
        write.commit().unwrap();
        let read = store.read().unwrap();
        assert!(read.scan_invalidated().unwrap());
        assert_eq!(read.scan_cursor().unwrap().unwrap().height, 1);
        assert_eq!(read.scan_boxes(11).unwrap().len(), 1);
    }

    #[test]
    fn header_mismatch_does_not_apply_wallet_payload() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("state.redb")).unwrap());
        seed_chain_index(db.as_ref(), &[(1, [9; 32])]);
        let store = RedbWalletStore::new(db);
        let (payload, _) = payload();
        let mut write = store.begin_write().unwrap();
        write.apply_block(1, &[4; 32], &payload).unwrap();
        write.commit().unwrap();
        let read = store.read().unwrap();
        assert!(read.scan_invalidated().unwrap());
        assert!(read.scan_cursor().unwrap().is_none());
        assert!(read.all_boxes().unwrap().is_empty());
    }

    #[test]
    fn scan_only_payload_is_not_gated_by_wallet_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbWalletStore::new(Arc::new(
            Database::create(dir.path().join("state.redb")).unwrap(),
        ));
        let (mut payload, _) = payload();
        payload.tracked_p2pk_trees.clear();
        payload.cached_pubkeys.clear();
        payload.has_registered_scans = true;
        payload.scan_matches = vec![ScanMatchRecord {
            box_id: [2; 32],
            scan_ids: vec![11],
            box_bytes: Vec::new(),
            inclusion_height: 5,
            creation_out_index: 0,
        }];
        let mut write = store.begin_write().unwrap();
        write.apply_block(5, &[4; 32], &payload).unwrap();
        write.commit().unwrap();
        let read = store.read().unwrap();
        assert!(read.scan_cursor().unwrap().is_none());
        assert_eq!(read.scan_boxes(11).unwrap().len(), 1);
    }

    #[test]
    fn rollback_block_with_invalidate_sets_scan_invalidated() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("state.redb")).unwrap());
        let header_id = [4; 32];
        seed_chain_index(db.as_ref(), &[(1, header_id)]);
        let store = RedbWalletStore::new(db);
        let (payload, txs) = payload();
        let mut write = store.begin_write().unwrap();
        write.apply_block(1, &header_id, &payload).unwrap();
        write.commit().unwrap();
        let mut write = store.begin_write().unwrap();
        write.rollback_block(1, &txs, true).unwrap();
        write.commit().unwrap();
        assert!(store.begin_read().unwrap().scan_invalidated().unwrap());
    }

    #[test]
    fn redb_store_reads_and_writes_scan_registry() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbWalletStore::new(Arc::new(
            Database::create(dir.path().join("state.redb")).unwrap(),
        ));
        let mut write = store.begin_write().unwrap();
        write.put_scan(11, b"{\"scanId\":11}".to_vec(), 11).unwrap();
        write.commit().unwrap();
        let read = store.read().unwrap();
        let registry = read.scan_registry().unwrap();
        assert_eq!(registry.scans[0].id, 11);
        assert_eq!(registry.last_used_id, Some(11));
    }

    #[test]
    fn clear_scan_registry_preserves_wallet_facts_and_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("state.redb")).unwrap());
        {
            let txn = db.begin_write().unwrap();
            txn.open_table(WALLET_SCAN_TXS)
                .unwrap()
                .insert(
                    wallet_tx_key(3, &[4; 32]),
                    bincode::serialize(&ScanTxRecord {
                        tx_id: [4; 32],
                        block_height: 3,
                        block_id: [5; 32],
                        scan_ids: vec![11],
                        created: vec![[6; 32]],
                        spent: vec![],
                    })
                    .unwrap(),
                )
                .unwrap();
            txn.commit().unwrap();
        }
        let store = RedbWalletStore::new(db.clone());
        let mut write = store.begin_write().unwrap();
        write.put_scan(11, b"{\"scanId\":11}".to_vec(), 11).unwrap();
        write
            .replace_scan_box(&[11], [6; 32], 3, 0, vec![])
            .unwrap();
        write.set_scan_cursor(7, Some(&[7; 32])).unwrap();
        write
            .insert_tracked_pubkey(
                0,
                [1; 33],
                &TrackedPubkeyMeta {
                    derivation_path: Vec::new(),
                    derivation_path_label: String::new(),
                    added_at_height: 0,
                },
            )
            .unwrap();
        write.commit().unwrap();

        let mut write = store.begin_write().unwrap();
        write.clear_scan_registry().unwrap();
        write.commit().unwrap();

        let read = store.read().unwrap();
        assert!(read.scan_registry().unwrap().scans.is_empty());
        assert_eq!(read.scan_registry().unwrap().last_used_id, Some(11));
        assert!(read.scan_boxes(11).unwrap().is_empty());
        assert!(read.scan_transactions(11).unwrap().is_empty());
        assert_eq!(read.scan_cursor().unwrap().unwrap().height, 7);
        assert_eq!(read.tracked_pubkeys_with_paths().unwrap().len(), 1);
    }

    #[test]
    fn redb_store_reads_and_writes_invalidation_flag() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbWalletStore::new(Arc::new(
            Database::create(dir.path().join("state.redb")).unwrap(),
        ));
        assert!(!store.begin_read().unwrap().scan_invalidated().unwrap());
        let mut write = store.begin_write().unwrap();
        write.set_scan_invalidated(true).unwrap();
        write.commit().unwrap();
        assert!(store.begin_read().unwrap().scan_invalidated().unwrap());
    }

    #[test]
    fn standalone_rejects_a_block_id_reused_at_another_height() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbWalletStore::open_standalone(dir.path().join("wallet.redb")).unwrap();
        let block_id = [0x77; 32];
        let mut write = store.begin_write().unwrap();
        write.prepare_rescan(0, true).unwrap();
        write
            .apply_rescan_block(
                1,
                &BTreeSet::new(),
                &BTreeMap::new(),
                &crate::wallet::scan::RescanBlock {
                    block_id,
                    txs: Vec::new(),
                },
                None,
            )
            .unwrap();
        write.commit().unwrap();
        let mut write = store.begin_write().unwrap();
        assert!(write
            .apply_rescan_block(
                2,
                &BTreeSet::new(),
                &BTreeMap::new(),
                &crate::wallet::scan::RescanBlock {
                    block_id,
                    txs: Vec::new(),
                },
                None,
            )
            .is_err());
    }

    #[test]
    fn standalone_rewind_uses_the_ancestor_and_drops_later_headers() {
        let dir = tempfile::tempdir().unwrap();
        let store = RedbWalletStore::open_standalone(dir.path().join("wallet.redb")).unwrap();
        let mut write = store.begin_write().unwrap();
        write.prepare_rescan(0, true).unwrap();
        for height in 1..=3u32 {
            write
                .apply_rescan_block(
                    height,
                    &BTreeSet::new(),
                    &BTreeMap::new(),
                    &crate::wallet::scan::RescanBlock {
                        block_id: [height as u8; 32],
                        txs: Vec::new(),
                    },
                    None,
                )
                .unwrap();
        }
        write.commit().unwrap();
        let mut write = store.begin_write().unwrap();
        write.rewind_to_ancestor(1, Some(&[1; 32])).unwrap();
        write.commit().unwrap();
        let read = store.read().unwrap();
        assert_eq!(read.scan_cursor().unwrap().unwrap().height, 1);
        assert_eq!(read.chain_index_header(1).unwrap(), Some([1; 32]));
        assert_eq!(read.chain_index_header(2).unwrap(), None);
        assert_eq!(read.chain_index_header(3).unwrap(), None);
        assert!(read.scan_invalidated().unwrap());
        drop(read);
        // Truncation must drop the reverse index too, otherwise a block that
        // was rolled out of the forward table would still look "already
        // applied" when the replacement fork re-applies it.
        let mut write = store.begin_write().unwrap();
        for height in 2..=3u32 {
            write
                .apply_rescan_block(
                    height,
                    &BTreeSet::new(),
                    &BTreeMap::new(),
                    &crate::wallet::scan::RescanBlock {
                        block_id: [0xF0 + height as u8; 32],
                        txs: Vec::new(),
                    },
                    None,
                )
                .unwrap();
        }
        write.commit().unwrap();
        assert_eq!(applied_header_rows(&store), 3);
    }

    fn applied_header_rows(store: &RedbWalletStore) -> u64 {
        let txn = crate::wallet::store::read_redb(&store.db).unwrap();
        txn.open_table(crate::wallet::tables::WALLET_APPLIED_HEADERS)
            .unwrap()
            .len()
            .unwrap()
    }

    fn applied_header_id_rows(db: &Database) -> u64 {
        let txn = crate::wallet::store::read_redb(db).unwrap();
        txn.open_table(crate::wallet::tables::WALLET_APPLIED_HEADER_IDS)
            .unwrap()
            .len()
            .unwrap()
    }

    /// Large-history duplicate detection: the block-id -> height reverse index
    /// must make the check a point lookup. The test measures the indexed path
    /// against a local replica of the removed O(n)-per-block full scan over the
    /// same table, so reintroducing the scan fails the 10x margin instead of
    /// silently making a full rescan quadratic again. Each path is timed
    /// several times and its fastest run counts: a single timing on a shared
    /// CI runner can include page faults, cache misses and preemption, and the
    /// first read of the transaction pays for opening its tables.
    #[test]
    fn standalone_duplicate_detection_is_index_backed_at_scale() {
        const BLOCKS: u32 = 4096;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.redb");
        let store = RedbWalletStore::open_standalone(&path).unwrap();
        let mut write = store.begin_write().unwrap();
        write.prepare_rescan(0, true).unwrap();
        for height in 1..=BLOCKS {
            write
                .apply_rescan_block(
                    height,
                    &BTreeSet::new(),
                    &BTreeMap::new(),
                    &crate::wallet::scan::RescanBlock {
                        block_id: id_for(height),
                        txs: Vec::new(),
                    },
                    None,
                )
                .unwrap();
        }
        write.commit().unwrap();
        assert_eq!(applied_header_rows(&store), BLOCKS as u64);
        assert_eq!(
            applied_header_id_rows(&store.db),
            BLOCKS as u64,
            "reverse index must have one row per applied header"
        );

        let txn = store.db.begin_write().unwrap();
        {
            {
                let index = txn
                    .open_table(crate::wallet::tables::WALLET_APPLIED_HEADER_IDS)
                    .unwrap();
                assert_eq!(index.get(&id_for(7)).unwrap().unwrap().value(), 7);
            }
            const RUNS: usize = 5;
            let indexed = (0..RUNS)
                .map(|_| {
                    let started = std::time::Instant::now();
                    // The same id at a different height is still a duplicate.
                    assert!(ensure_unique_applied_header(&txn, BLOCKS + 1, &id_for(7)).is_err());
                    // An unseen id is accepted for a fresh height.
                    ensure_unique_applied_header(&txn, BLOCKS + 1, &[0x5A; 32]).unwrap();
                    // Re-applying the same id at its own height is a no-op, not a dup.
                    ensure_unique_applied_header(&txn, 7, &id_for(7)).unwrap();
                    started.elapsed()
                })
                .min()
                .unwrap();

            // Replica of the removed full-table duplicate scan.
            let scanned = (0..RUNS)
                .map(|_| {
                    let started = std::time::Instant::now();
                    let mut scanned_matches = 0usize;
                    {
                        let table = txn
                            .open_table(crate::wallet::tables::WALLET_APPLIED_HEADERS)
                            .unwrap();
                        for entry in table.iter().unwrap() {
                            let (key, value) = entry.unwrap();
                            if key.value() != (BLOCKS + 1) as u64
                                && value.value() == id_for(7).as_slice()
                            {
                                scanned_matches += 1;
                            }
                        }
                    }
                    let elapsed = started.elapsed();
                    assert_eq!(scanned_matches, 1);
                    elapsed
                })
                .min()
                .unwrap();
            assert!(
                indexed * 10 < scanned,
                "duplicate detection must not scan the applied-header table: \
                 indexed={indexed:?} scanned={scanned:?}"
            );
        }
        txn.abort().unwrap();
    }

    /// A store written before the reverse index existed (or one whose index
    /// was cleared out of band) must not silently lose duplicate detection:
    /// the open-time migration rebuilds it from the forward table.
    #[test]
    fn standalone_open_rebuilds_a_missing_block_id_index() {
        const BLOCKS: u32 = 8;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.redb");
        {
            let store = RedbWalletStore::open_standalone(&path).unwrap();
            let mut write = store.begin_write().unwrap();
            write.prepare_rescan(0, true).unwrap();
            for height in 1..=BLOCKS {
                write
                    .apply_rescan_block(
                        height,
                        &BTreeSet::new(),
                        &BTreeMap::new(),
                        &crate::wallet::scan::RescanBlock {
                            block_id: id_for(height),
                            txs: Vec::new(),
                        },
                        None,
                    )
                    .unwrap();
            }
            write.commit().unwrap();
        }
        // Simulate an older build: drop the derived reverse index.
        {
            let db = Database::open(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut index = txn
                    .open_table(crate::wallet::tables::WALLET_APPLIED_HEADER_IDS)
                    .unwrap();
                let keys: Vec<[u8; 32]> = index
                    .iter()
                    .unwrap()
                    .map(|entry| entry.unwrap().0.value())
                    .collect();
                for key in keys {
                    index.remove(key).unwrap();
                }
            }
            txn.commit().unwrap();
        }
        {
            let store = RedbWalletStore::open_standalone(&path).unwrap();
            assert_eq!(applied_header_id_rows(&store.db), BLOCKS as u64);
        }
        // Duplicate detection works again after the rebuild.
        let store = RedbWalletStore::open_standalone(&path).unwrap();
        let mut write = store.begin_write().unwrap();
        assert!(write
            .apply_rescan_block(
                BLOCKS + 1,
                &BTreeSet::new(),
                &BTreeMap::new(),
                &crate::wallet::scan::RescanBlock {
                    block_id: id_for(4),
                    txs: Vec::new(),
                },
                None,
            )
            .is_err());
    }

    fn id_for(height: u32) -> [u8; 32] {
        let mut block_id = [0u8; 32];
        block_id[..4].copy_from_slice(&height.to_be_bytes());
        block_id[4..8].copy_from_slice(b"wltd");
        block_id
    }
}

#[cfg(test)]
mod legacy_format_tests {
    use super::*;
    #[test]
    fn opening_legacy_wallet_requires_copy_migration_and_preserves_source() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.redb");
        {
            let db = redb_legacy::Database::create(&path).unwrap();
            let write = db.begin_write().unwrap();
            write
                .open_table(redb_legacy::TableDefinition::<(), u32>::new(
                    "wallet_scan_height",
                ))
                .unwrap()
                .insert((), 12)
                .unwrap();
            write.commit().unwrap();
        }
        let original = std::fs::read(&path).unwrap();
        let error = match RedbWalletStore::open_standalone(&path) {
            Ok(_) => panic!("legacy wallet must require explicit copy migration"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("ergo-node migrate-redb"),
            "{error}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
