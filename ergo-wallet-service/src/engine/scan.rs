//! The `/scan/*` surface: `register` / `deregister` / `listAll` (registry
//! ops), `unspentBoxes` / `spentBoxes` (tracked-box reads), and
//! `stopTracking` / `addBox` / `p2sRule` (box-level + address-rule writes),
//! plus the registry loader and the rescan scan matcher.
//!
//! The redb tables `WALLET_SCANS` + `WALLET_LAST_USED_SCAN_ID` are the durable
//! registry store; `WALLET_SCAN_BOXES` + `WALLET_SCAN_BOX_INDEX` hold the
//! tracked boxes. Each command loads the tested [`ScanRegistry`] semantic
//! core, applies the op, and write-throughs the change. Callers serialize
//! wallet commands (the node's single writer task does), so the
//! read-then-write in each command is race-free.
//!
//! The API carries the predicate opaquely as JSON ([`ScanRequestDto`] /
//! [`ScanDto`]); the DTO <-> domain conversion (which also validates the
//! `trackingRule` predicate) happens here.

use ergo_wallet_protocol::scala::scan::{ScanBoxEntry, ScanBoxFilter, ScanDto, ScanRequestDto};
use ergo_wallet_protocol::WalletAdminError;
use thiserror::Error;

use crate::scan::{
    Scan, ScanRegister, ScanRegistry, ScanRequest, ScanningPredicate, WalletInteraction,
    MAX_SCAN_NAME_LENGTH, MINING_SCAN_ID, PAYMENTS_SCAN_ID,
};
use crate::wallet::reader::ReservedScanBox;
use crate::wallet::store::{WalletRead, WalletStoreError};
#[cfg(test)]
use crate::wallet::tables::*;
use crate::wallet::types::{BoxProvenance, BoxStatus, ScanBoxStatus};
#[cfg(test)]
use crate::wallet::types::{ScanTrackedBox, ScanTxRecord};
#[cfg(test)]
use redb::ReadableTable;

use super::mempool::PoolTransaction;
use super::{MempoolOverlay, RescanCoordinator, WalletEngine};

fn internal(e: impl std::fmt::Display) -> WalletAdminError {
    WalletAdminError::Internal(e.to_string())
}

/// Refuse a `/scan/*` mutation while a full `/wallet/rescan` scan rebuild is in
/// flight. The rebuild snapshots the scan registry up front and repopulates the
/// scan tables block-by-block in a background task; a registry mutation
/// committed mid-rebuild (a new scan never backfilled, or a deregister/manual
/// row resurrected by later replay) would leave the registry and scan tables
/// out of sync. Reject for the rebuild window — the caller retries once it
/// completes.
fn reject_during_scan_rebuild(rescan: &RescanCoordinator) -> Result<(), WalletAdminError> {
    if rescan.scan_rebuild_in_progress() {
        return Err(WalletAdminError::BadRequest(
            "scan rebuild in progress (full /wallet/rescan); retry after it completes".to_string(),
        ));
    }
    Ok(())
}

/// See [`WalletEngine::scan_transactions_with_pool`].
#[derive(Debug)]
pub struct ScanListing {
    /// The wallet's height, for which the listing holds.
    pub height: u32,
    pub confirmed: Vec<ergo_wallet_protocol::scala::types::WalletTransactionEntry>,
    pub pool: Vec<PoolTransaction>,
}

impl WalletEngine {
    pub fn register_scan(&mut self, request: ScanRequestDto) -> Result<u16, WalletAdminError> {
        reject_during_scan_rebuild(&self.rescan)?;
        register_impl_with_store(self.store.as_ref(), request)
    }

    pub fn deregister_scan(&mut self, scan_id: u16) -> Result<(), WalletAdminError> {
        reject_during_scan_rebuild(&self.rescan)?;
        deregister_impl_with_store(self.store.as_ref(), scan_id)
    }

    pub fn list_scans(&self) -> Result<Vec<ScanDto>, WalletAdminError> {
        list_impl(self.store.as_ref())
    }

    pub fn scan_unspent_boxes(
        &self,
        scan_id: u16,
        filter: ScanBoxFilter,
    ) -> Result<Vec<ScanBoxEntry>, WalletAdminError> {
        self.require_valid_scan()?;
        // The chain accessor supplies the committed tip used for confirmations;
        // the wallet store supplies the box snapshot. The live mempool view feeds
        // the off-chain overlay (minConfirmations=-1).
        read_scan_boxes(
            self.store.as_ref(),
            None,
            scan_id,
            false,
            &filter,
            Some(self.mempool.as_ref()),
        )
    }

    pub fn scan_spent_boxes(
        &self,
        scan_id: u16,
        filter: ScanBoxFilter,
    ) -> Result<Vec<ScanBoxEntry>, WalletAdminError> {
        self.require_valid_scan()?;
        // spentBoxes has no off-chain component (Scala `getScanSpentBoxes`), but the
        // view is threaded through uniformly; the overlay self-gates on want_spent.
        read_scan_boxes(
            self.store.as_ref(),
            None,
            scan_id,
            true,
            &filter,
            Some(self.mempool.as_ref()),
        )
    }

    /// The wallet's own boxes, unspent ones only or all.
    pub fn wallet_boxes(
        &self,
        unspent_only: bool,
        filter: ScanBoxFilter,
    ) -> Result<Vec<ScanBoxEntry>, WalletAdminError> {
        self.require_valid_scan()?;
        read_owned_boxes(
            self.store.as_ref(),
            None,
            OwnedView::Wallet { unspent_only },
            &filter,
            Some(self.mempool.as_ref()),
        )
    }

    /// The given wallet boxes in the given order.
    pub fn wallet_boxes_by_id(
        &self,
        box_ids: &[String],
    ) -> Result<Vec<ScanBoxEntry>, WalletAdminError> {
        self.require_valid_scan()?;
        let read = self.store.read().map_err(internal)?;
        selected_boxes(read.as_ref(), box_ids)
    }

    /// One page of a registered scan's transactions: those in blocks, then those
    /// in the node's pool, both as of one block. `None` while the wallet has
    /// not read the block the pool was listed at, or the node replaced the
    /// wallet's: a transaction could then be in neither, or in both.
    pub fn scan_transactions_with_pool(
        &self,
        scan_id: u16,
        page: ergo_wallet_protocol::scala::types::Page,
        filter: ergo_wallet_protocol::scala::query::TransactionFilter,
    ) -> Result<Option<ScanListing>, WalletAdminError> {
        let read = self.store.read().map_err(internal)?;
        let cursor = read.scan_cursor().map_err(internal)?;
        drop(read);
        let height = cursor.as_ref().map_or(0, |cursor| cursor.height);
        let at = (height, cursor.and_then(|cursor| cursor.header_id));
        if self
            .mempool
            .listed_at()
            .is_some_and(|tip| at != (tip.height, Some(tip.header_id)))
        {
            return Ok(None);
        }
        let confirmed = self.transactions_by_scan_id(u32::from(scan_id), page, filter)?;
        let pool = if filter.takes_unconfirmed(height) {
            let skipped = page.offset.saturating_sub(confirmed.total) as usize;
            let room = (page.limit as usize).saturating_sub(confirmed.items.len());
            self.scan_pool_transactions(scan_id, skipped, room)?
        } else {
            Vec::new()
        };
        Ok(Some(ScanListing {
            height,
            confirmed: confirmed.items,
            pool,
        }))
    }

    /// Id and bytes of the pool transactions with an output that a registered
    /// scan matches, by id. One this scan already has in a block is left out.
    fn scan_pool_transactions(
        &self,
        scan_id: u16,
        skipped: usize,
        room: usize,
    ) -> Result<Vec<PoolTransaction>, WalletAdminError> {
        if room == 0 {
            return Ok(Vec::new());
        }
        let read = self.store.read().map_err(internal)?;
        let registry = registry_in(read.as_ref())?;
        let mut ids: std::collections::BTreeSet<[u8; 32]> = self
            .mempool
            .pool_outputs()
            .values()
            .filter(|output| registry.matching_scan_ids(output).contains(&scan_id))
            .map(|output| *output.transaction_id.as_bytes())
            .collect();
        if !ids.is_empty() {
            for row in read.scan_transactions(scan_id).map_err(internal)? {
                ids.remove(&row.tx_id);
            }
        }
        ids.into_iter()
            .skip(skipped)
            .take(room)
            .map(|id| {
                let digest = ergo_primitives::digest::Digest32::from_bytes(id);
                let bytes = self.mempool.pool_transaction(&digest).ok_or_else(|| {
                    WalletAdminError::NodeUnavailable("a pool transaction without its bytes".into())
                })?;
                Ok((hex::encode(id), bytes))
            })
            .collect()
    }

    pub fn scan_stop_tracking(
        &mut self,
        scan_id: u16,
        box_id: String,
    ) -> Result<(), WalletAdminError> {
        reject_during_scan_rebuild(&self.rescan)?;
        stop_tracking_impl(self.store.as_ref(), scan_id, &box_id)
    }

    /// `/scan/addBox`. `decode_box` decodes the request's `box` member (the
    /// embedding transport owns its wire shape); it runs only after the scan
    /// ids are validated, so an invalid id is reported before a malformed box.
    pub fn scan_add_box<F>(
        &mut self,
        scan_ids: &[u16],
        decode_box: F,
    ) -> Result<String, WalletAdminError>
    where
        F: FnOnce() -> Result<ergo_ser::ergo_box::ErgoBox, WalletAdminError>,
    {
        reject_during_scan_rebuild(&self.rescan)?;
        add_box_impl_with_store(self.store.as_ref(), scan_ids, decode_box)
    }

    pub fn scan_p2s_rule(&mut self, p2s: String) -> Result<u16, WalletAdminError> {
        reject_during_scan_rebuild(&self.rescan)?;
        p2s_rule_impl_with_store(self.store.as_ref(), self.config.network, &p2s)
    }
}

/// Registry recovery must distinguish bad data from transient read errors.
#[derive(Debug, Error)]
pub(crate) enum ScanRegistryLoadError {
    #[error("corrupt scan registry: {0}")]
    Corrupt(String),
    #[error("wallet store read failed while loading scan registry: {0}")]
    Read(String),
}

pub(crate) use crate::wallet::WalletScanMatcher as RescanScanMatcher;

pub(crate) fn empty_rescan_matcher() -> RescanScanMatcher {
    RescanScanMatcher::empty()
}

/// Build a rescan scan-matcher snapshot. Registry decode failures are
/// classified separately from transient wallet-store read failures so callers
/// can clear only a genuinely corrupt registry.
#[cfg(test)]
pub(crate) fn build_rescan_matcher(
    store: &dyn crate::wallet::WalletStore,
) -> Result<Option<RescanScanMatcher>, WalletAdminError> {
    let registry = load_registry(store)?;
    Ok(build_rescan_matcher_from_registry(registry))
}

pub(crate) fn build_rescan_matcher_from_store(
    store: &dyn crate::wallet::WalletStore,
) -> Result<Option<RescanScanMatcher>, ScanRegistryLoadError> {
    let registry = load_registry_from_store_classified(store)?;
    Ok(build_rescan_matcher_from_registry(registry))
}

fn build_rescan_matcher_from_registry(registry: ScanRegistry) -> Option<RescanScanMatcher> {
    (!registry.is_empty()).then(|| RescanScanMatcher::from_registry(registry))
}

/// Convert the opaque API request to the domain `ScanRequest`. A malformed
/// predicate / interaction is a client error (HTTP 400). Semantic validation
/// (name length, rule value) happens in [`register_request`], shared with the
/// `/scan/p2sRule` path.
fn request_from_dto(dto: ScanRequestDto) -> Result<ScanRequest, WalletAdminError> {
    let value = serde_json::to_value(&dto).map_err(internal)?;
    serde_json::from_value(value)
        .map_err(|e| WalletAdminError::BadRequest(format!("invalid scan request: {e}")))
}

/// Convert a domain `Scan` back to the opaque API DTO.
fn dto_from_scan(scan: &Scan) -> Result<ScanDto, WalletAdminError> {
    let value = serde_json::to_value(scan).map_err(internal)?;
    serde_json::from_value(value).map_err(internal)
}

/// Load all persisted scans plus the `lastUsedScanId` counter into a registry.
/// Missing tables/rows (a fresh node) yield an empty registry whose counter
/// defaults to [`PAYMENTS_SCAN_ID`], so the first allocated user id is 11.
///
pub(crate) fn load_registry(
    store: &dyn crate::wallet::WalletStore,
) -> Result<ScanRegistry, WalletAdminError> {
    load_registry_from_store(store)
}

pub(crate) fn load_registry_from_store(
    store: &dyn crate::wallet::WalletStore,
) -> Result<ScanRegistry, WalletAdminError> {
    load_registry_from_store_classified(store)
        .map_err(|error| WalletAdminError::Internal(error.to_string()))
}

fn classify_registry_store_error(error: WalletStoreError) -> ScanRegistryLoadError {
    match error {
        WalletStoreError::Decode(message) => ScanRegistryLoadError::Corrupt(message),
        other => ScanRegistryLoadError::Read(other.to_string()),
    }
}

fn load_registry_from_store_classified(
    store: &dyn crate::wallet::WalletStore,
) -> Result<ScanRegistry, ScanRegistryLoadError> {
    let read = store
        .read()
        .map_err(|error| ScanRegistryLoadError::Read(error.to_string()))?;
    crate::wallet::scan::read_registry(read.as_ref()).map_err(classify_registry_store_error)
}

fn registry_in(read: &dyn crate::wallet::WalletRead) -> Result<ScanRegistry, WalletAdminError> {
    crate::wallet::scan::read_registry(read)
        .map_err(classify_registry_store_error)
        .map_err(internal)
}

fn register_impl_with_store(
    store: &dyn crate::wallet::WalletStore,
    request: ScanRequestDto,
) -> Result<u16, WalletAdminError> {
    let request = request_from_dto(request)?;
    register_request(store, request)
}

#[cfg(test)]
fn register_impl(db: &redb::Database, request: ScanRequestDto) -> Result<u16, WalletAdminError> {
    register_impl_with_store(db, request)
}

/// Validate + allocate + persist a domain `ScanRequest`. Shared by
/// `/scan/register` (after DTO conversion) and `/scan/p2sRule` (which builds
/// the request directly from an address).
fn register_request(
    store: &dyn crate::wallet::WalletStore,
    request: ScanRequest,
) -> Result<u16, WalletAdminError> {
    // Scala `ScanRequest.toScan` rejects an over-long scan name (> 255 UTF-8
    // bytes) as a bad request before storing.
    if request.scan_name.len() > MAX_SCAN_NAME_LENGTH {
        return Err(WalletAdminError::BadRequest(format!(
            "scan name too long: {} bytes (max {MAX_SCAN_NAME_LENGTH})",
            request.scan_name.len()
        )));
    }
    // Reject a structurally-valid rule whose `contains`/`equals` value is not a
    // serialized constant — Scala rejects these at the registration codec, so a
    // malformed rule never gets stored (and never silently fails to match).
    request
        .tracking_rule
        .validate()
        .map_err(|e| WalletAdminError::BadRequest(format!("invalid tracking rule: {e}")))?;

    let mut registry = load_registry(store)?;
    let scan = registry.register(request).map_err(internal)?;

    // Persist the new scan and the advanced counter atomically (Scala
    // `addScan` writes both the scan key and `lastUsedScanId` in one batch).
    let value = serde_json::to_vec(&scan).map_err(internal)?;
    let mut write = store.begin_write().map_err(internal)?;
    write
        .put_scan(scan.scan_id, value, registry.last_used_scan_id())
        .map_err(internal)?;
    write.commit().map_err(internal)?;
    Ok(scan.scan_id)
}

/// Scala `/scan/p2sRule`: decode the address, register an
/// `equals(R1, ByteArrayConstant(serialized ErgoTree))` scan named after the
/// address itself, with `walletInteraction=off` + `removeOffchain=true`.
///
/// Address classes: P2PK and P2S decode to their canonical tree bytes; P2SH
/// is rejected (Scala registers the synthetic P2SH wrapper script — this
/// build's address path refuses P2SH outright, same posture as the indexer).
fn p2s_rule_impl_with_store(
    store: &dyn crate::wallet::WalletStore,
    network: ergo_ser::address::NetworkPrefix,
    p2s: &str,
) -> Result<u16, WalletAdminError> {
    let tree_bytes = ergo_ser::address::decode_address_to_tree_bytes(p2s, network)
        .map_err(|e| WalletAdminError::BadRequest(format!("can't parse {p2s}: {e}")))?;
    // Scala `addressEncoder.fromString` parses the P2S script (and 400s if it
    // can't). Our `decode_address_to_tree_bytes` only base58/checksum-decodes
    // and returns P2S content verbatim, so reject a payload that isn't EXACTLY
    // one ErgoTree here rather than registering an `equals(R1, <garbage>)` scan
    // that can never match a real box. Two failure modes:
    //   - the bytes don't parse as an ErgoTree at all; or
    //   - they parse as a tree PREFIX with trailing bytes — a real box's R1 is
    //     the exact tree bytes, so the over-long payload would never match.
    {
        let mut r = ergo_primitives::reader::VlqReader::new(&tree_bytes);
        ergo_ser::ergo_tree::read_ergo_tree(&mut r)
            .map_err(|e| WalletAdminError::BadRequest(format!("can't parse {p2s} script: {e}")))?;
        if r.remaining() != 0 {
            return Err(WalletAdminError::BadRequest(format!(
                "{p2s} script has {} trailing byte(s) after the ErgoTree",
                r.remaining()
            )));
        }
    }
    // The equals value is a serialized `Coll[Byte]` constant: type code 0x0e,
    // VLQ length, then the tree bytes (Scala `ByteArrayConstant`).
    let mut value = vec![0x0e];
    ergo_primitives::vlq::encode_vlq_into(tree_bytes.len() as u64, &mut value);
    value.extend_from_slice(&tree_bytes);
    let request = ScanRequest {
        scan_name: p2s.to_string(),
        tracking_rule: ScanningPredicate::Equals {
            register: ScanRegister::R1,
            value,
        },
        wallet_interaction: Some(WalletInteraction::Off),
        remove_offchain: Some(true),
    };
    register_request(store, request)
}

fn deregister_impl_with_store(
    store: &dyn crate::wallet::WalletStore,
    scan_id: u16,
) -> Result<(), WalletAdminError> {
    let mut registry = load_registry(store)?;
    // Scala `removeScan` is not idempotent: a missing id is a failure. The
    // `/scan/deregister` route maps that to HTTP 400 (BadRequest).
    registry
        .deregister(scan_id)
        .map_err(|_| WalletAdminError::BadRequest(format!("no scan with id {scan_id}")))?;

    // Remove the scan key and persist the counter. The counter is never
    // decremented (deregister leaves `last_used_scan_id` unchanged), so this is
    // a no-op rewrite in the normal case. But when the counter row was
    // lost/under-set, `load_registry` lifts it to the highest scan id; writing
    // it here makes that recovery durable, so deregistering the highest scan
    // can't drop the counter and let the next register reuse the removed id.
    let mut write = store.begin_write().map_err(internal)?;
    write
        .remove_scan(scan_id, registry.last_used_scan_id())
        .map_err(internal)?;
    write.commit().map_err(internal)?;
    Ok(())
}

#[cfg(test)]
fn deregister_impl(db: &redb::Database, scan_id: u16) -> Result<(), WalletAdminError> {
    deregister_impl_with_store(db, scan_id)
}

fn list_impl(store: &dyn crate::wallet::WalletStore) -> Result<Vec<ScanDto>, WalletAdminError> {
    load_registry(store)?
        .list()
        .iter()
        .map(dto_from_scan)
        .collect()
}

/// Parse a 32-byte box id from its hex form (client input → 400 on error).
fn parse_box_id(box_id_hex: &str) -> Result<[u8; 32], WalletAdminError> {
    let bytes = hex::decode(box_id_hex)
        .map_err(|e| WalletAdminError::BadRequest(format!("invalid boxId hex: {e}")))?;
    bytes.try_into().map_err(|v: Vec<u8>| {
        WalletAdminError::BadRequest(format!("boxId must be 32 bytes, got {}", v.len()))
    })
}

/// Reject operations addressed at a reserved scan id. Our scan tables hold
/// user scans only (Scala's unified TrackedBox store also carries the wallet's
/// Mining/Payments scans, so its `/scan/addBox` can mutate wallet balance —
/// deliberately unsupported here; wallet boxes are managed by block apply).
fn require_user_scan_id(scan_id: u16) -> Result<(), WalletAdminError> {
    if scan_id <= PAYMENTS_SCAN_ID {
        return Err(WalletAdminError::BadRequest(format!(
            "scan id {scan_id} is reserved (1..={PAYMENTS_SCAN_ID}); only user scans can be managed via /scan"
        )));
    }
    Ok(())
}

/// Scala `WalletRegistry.removeScan` semantics: rewrite the box's scan set
/// without `scan_id`. Unknown box is a 400; a box the scan wasn't tracking
/// still succeeds (set-minus no-op); the index row is deleted when the set
/// empties.
///
/// Deliberate divergence: surviving sibling rows are left UNTOUCHED. Scala
/// routes through `updateScans`, which rebuilds every remaining row as a
/// fresh unspent `TrackedBox(box, creationHeight, scans)` — so a spent box
/// "un-spends" for the scans that still track it, an upstream accident we
/// don't replicate. Documented in the openapi header's scan note.
fn stop_tracking_impl(
    store: &dyn crate::wallet::WalletStore,
    scan_id: u16,
    box_id_hex: &str,
) -> Result<(), WalletAdminError> {
    require_user_scan_id(scan_id)?;
    let box_id = parse_box_id(box_id_hex)?;
    let mut write = store.begin_write().map_err(internal)?;
    let found = write
        .stop_tracking_scan_box(scan_id, &box_id)
        .map_err(internal)?;
    if !found {
        return Err(WalletAdminError::BadRequest(format!(
            "no box with id {box_id_hex} found in the scan database"
        )));
    }
    write.commit().map_err(internal)?;
    Ok(())
}

fn bad_request(e: impl std::fmt::Display) -> WalletAdminError {
    WalletAdminError::BadRequest(e.to_string())
}

/// Scala `/scan/addBox` (`WalletRegistry.updateScans`): REPLACE the box's scan
/// set with `scan_ids`, writing each as a fresh `Unspent` row at the box's
/// `creationHeight` — including scans kept across the update (a re-add resets
/// Spent back to Unspent, exactly as Scala rebuilds the `TrackedBox`). An
/// empty `scan_ids` untracks the box entirely; empty-on-untracked is Scala's
/// "can't remove a box which does not exist" error, surfaced as 400 here
/// (Scala's actor swallows it — an acknowledged `todo` in the reference).
///
/// Divergences (documented): scan ids must be registered user scans — adding
/// to an unregistered id would persist rows invisible to reads (hide-on-read)
/// forever (ids never reused), and reserved ids (<= 10) address the wallet's
/// own tables in this build, not the scan tables.
fn add_box_impl_with_store<F>(
    store: &dyn crate::wallet::WalletStore,
    scan_ids: &[u16],
    decode_box: F,
) -> Result<String, WalletAdminError>
where
    F: FnOnce() -> Result<ergo_ser::ergo_box::ErgoBox, WalletAdminError>,
{
    // Set semantics (Scala `Set[ScanId]`): dedupe + order-stabilize.
    let mut new_ids: Vec<u16> = scan_ids.to_vec();
    new_ids.sort_unstable();
    new_ids.dedup();

    let registry = load_registry(store)?;
    for &sid in &new_ids {
        require_user_scan_id(sid)?;
        if registry.get(sid).is_none() {
            return Err(WalletAdminError::BadRequest(format!(
                "no scan with id {sid} is registered"
            )));
        }
    }

    // Decode the box (the embedding transport owns its JSON wire shape; the
    // node decodes it in Preserve mode so the computed box id keeps its
    // on-chain identity), then fix its identity.
    let ergo_box = decode_box()?;
    let creation_height = ergo_box.candidate.creation_height;
    let box_id = *ergo_box
        .box_id()
        .map_err(|e| bad_request(format!("box id: {e}")))?
        .as_bytes();
    let box_bytes = ergo_ser::ergo_box::serialize_ergo_box(&ergo_box)
        .map_err(|e| bad_request(format!("box serialize: {e}")))?;

    let mut write = store.begin_write().map_err(internal)?;
    let replaced = write
        .replace_scan_box(&new_ids, box_id, creation_height, ergo_box.index, box_bytes)
        .map_err(internal)?;
    if !replaced {
        return Err(WalletAdminError::BadRequest(
            "can't remove a box which does not exist".to_string(),
        ));
    }
    write.commit().map_err(internal)?;
    Ok(hex::encode(box_id))
}

#[cfg(test)]
fn add_box_impl(
    db: &redb::Database,
    scan_ids: &[u16],
    box_json: &serde_json::Value,
) -> Result<String, WalletAdminError> {
    add_box_impl_with_store(db, scan_ids, || {
        ergo_rest_json::decode::decode_on_chain_ergo_box_json(box_json)
            .map_err(WalletAdminError::BadRequest)
    })
}

#[cfg(test)]
fn p2s_rule_impl(
    db: &redb::Database,
    network: ergo_ser::address::NetworkPrefix,
    p2s: &str,
) -> Result<u16, WalletAdminError> {
    p2s_rule_impl_with_store(db, network, p2s)
}

pub(super) fn scan_tx_to_entry(
    row: crate::wallet::types::ScanTxRecord,
) -> ergo_wallet_protocol::scala::types::WalletTransactionEntry {
    ergo_wallet_protocol::scala::types::WalletTransactionEntry {
        tx_id: hex::encode(row.tx_id),
        block_height: row.block_height,
        block_id: hex::encode(row.block_id),
        wallet_outputs: row.created.iter().map(hex::encode).collect(),
        wallet_inputs: row.spent.iter().map(hex::encode).collect(),
        scan_ids: row.scan_ids,
    }
}

/// Transactions associated with a user scan, from `WALLET_SCAN_TXS` —
/// Scala's `getScanTransactions` filters all wallet txs by scan-id membership;
/// here the rows are pre-tagged at block apply and filtered the same way.
/// Unregistered / deregistered user scans read as empty (hide-on-read, parity
/// with the box endpoints).
pub(crate) fn scan_transactions_impl(
    store: &dyn crate::wallet::WalletStore,
    scan_id: u16,
    page: ergo_wallet_protocol::scala::types::Page,
    heights: &std::ops::RangeInclusive<u32>,
) -> Result<ergo_wallet_protocol::scala::types::WalletTransactionsPage, WalletAdminError> {
    if scan_id == MINING_SCAN_ID || scan_id == PAYMENTS_SCAN_ID {
        return Ok(Default::default());
    }
    require_user_scan_id(scan_id)?;
    let read = store.read().map_err(internal)?;
    if registry_in(read.as_ref())?.get(scan_id).is_none() {
        return Ok(Default::default());
    }

    let records = read.scan_transactions(scan_id).map_err(internal)?;

    // Table order is (height, tx_id) ascending. Single pass: count every
    // membership match for `total`, but materialize entries only inside the
    // page window — `total` needs the full scan anyway (Scala likewise
    // filters its whole wallet-tx set), but out-of-window rows are dropped
    // without buffering or hex-rendering.
    let offset = page.offset as usize;
    let limit = page.limit as usize;
    let mut match_count: usize = 0;
    let mut items = Vec::new();
    for rec in records {
        if !heights.contains(&rec.block_height) {
            continue;
        }
        let in_window = match_count >= offset && items.len() < limit;
        match_count += 1;
        if in_window {
            items.push(scan_tx_to_entry(rec));
        }
    }
    Ok(ergo_wallet_protocol::scala::types::WalletTransactionsPage {
        total: match_count as u32,
        items,
    })
}

/// Every scan a box belongs to: 9 for a mining reward of the wallet, 10 for its
/// other boxes, then the registered scans that track it.
pub(super) fn scans_of(
    read: &dyn crate::wallet::store::WalletRead,
    box_id: &[u8; 32],
) -> Result<Vec<u16>, WalletAdminError> {
    let own = read
        .box_by_id(box_id)
        .map_err(internal)?
        .map(|own| match own.provenance {
            BoxProvenance::MinerReward => MINING_SCAN_ID,
            _ => PAYMENTS_SCAN_ID,
        });
    let mut scans: Vec<u16> = own.into_iter().collect();
    scans.extend(read.scans_of_box(box_id).map_err(internal)?);
    Ok(scans)
}

/// The wallet's keys, to classify a pool box the way a block's boxes are.
struct OwnKeys {
    pubkeys: std::collections::HashSet<[u8; 33]>,
    trees: std::collections::HashSet<Vec<u8>>,
}

impl OwnKeys {
    fn read(read: &dyn crate::wallet::store::WalletRead) -> Result<Self, WalletAdminError> {
        let tracked = read.validated_tracked_pubkeys().map_err(internal)?;
        let pubkeys: std::collections::HashSet<_> = tracked.into_iter().map(|(_, pk)| pk).collect();
        let trees = pubkeys
            .iter()
            .filter_map(|pk| ergo_ser::address::build_p2pk_tree_bytes(pk).ok())
            .collect();
        Ok(Self { pubkeys, trees })
    }

    /// The reserved scan of a box that is the wallet's.
    fn reserved_scan(&self, ergo_box: &ergo_ser::ergo_box::ErgoBox) -> Option<u16> {
        let tree = ergo_box.candidate.ergo_tree_bytes();
        if self.trees.contains(tree) {
            return Some(PAYMENTS_SCAN_ID);
        }
        ergo_wallet::proving::miner_reward::extract_miner_reward_pubkey(tree)
            .filter(|pk| self.pubkeys.contains(pk))
            .map(|_| MINING_SCAN_ID)
    }

    /// As [`scans_of`] answers once the box is in a block.
    fn scans_of_pool_box(
        &self,
        registry: &ScanRegistry,
        ergo_box: &ergo_ser::ergo_box::ErgoBox,
    ) -> Vec<u16> {
        let mut scans: Vec<u16> = self.reserved_scan(ergo_box).into_iter().collect();
        scans.extend(registry.matching_scan_ids(ergo_box));
        scans
    }
}

#[derive(Clone, Copy)]
enum OwnedView {
    /// Payments and mature rewards for the wallet endpoints.
    Wallet { unspent_only: bool },
    /// A single reserved scan. Mining also lists immature rewards.
    Reserved { mining: bool, spent: bool },
}

fn sort_boxes(entries: &mut [ScanBoxEntry]) {
    entries.sort_by(|a, b| {
        a.inclusion_height
            .cmp(&b.inclusion_height)
            .then_with(|| a.box_id.cmp(&b.box_id))
    });
}

fn page_of(entries: Vec<ScanBoxEntry>, filter: &ScanBoxFilter) -> Vec<ScanBoxEntry> {
    let offset = filter.offset.max(0) as usize;
    let limit = filter.limit.max(0) as usize;
    entries.into_iter().skip(offset).take(limit).collect()
}

/// Read a scan's boxes (unspent if `want_spent` is false, spent if true),
/// applying the confirmation/inclusion-height filters and pagination, rendering
/// each to a [`ScanBoxEntry`].
///
/// Confirmations are computed against the live committed chain-tip height
/// (Scala `state.fullHeight`) — NOT the wallet's rescan-frozen scan height.
/// `tip_override` is `None` in production: the tip is then read from the SAME
/// redb snapshot as `WALLET_SCAN_BOXES`, so a block committing mid-read can't
/// give a freshly-tracked box negative confirmations (which the default
/// `minConfirmations=0` would then hide). Tests pass `Some(height)` to drive
/// confirmations deterministically without seeding chain-state meta.
fn read_scan_boxes(
    store: &dyn crate::wallet::WalletStore,
    tip_override: Option<u32>,
    scan_id: u16,
    want_spent: bool,
    filter: &ScanBoxFilter,
    mempool: Option<&dyn MempoolOverlay>,
) -> Result<Vec<ScanBoxEntry>, WalletAdminError> {
    // Reserved scan ids 9 (Mining) / 10 (Payments) surface the wallet's OWN
    // boxes, which live in WALLET_BOXES — the scan tables only hold user scans.
    if scan_id == MINING_SCAN_ID || scan_id == PAYMENTS_SCAN_ID {
        return read_owned_boxes(
            store,
            tip_override,
            OwnedView::Reserved {
                mining: scan_id == MINING_SCAN_ID,
                spent: want_spent,
            },
            filter,
            mempool,
        );
    }
    require_user_scan_id(scan_id)?;

    // Hide boxes belonging to a user scan that isn't currently registered.
    // Deregistration purges the scan's rows and reverse-index entries in the
    // same transaction; this guard also handles legacy orphaned rows.
    //
    // Deliberate divergence from Scala: `ErgoWalletService.removeScan` neither
    // purges nor hides, so Scala keeps serving boxes tagged with a removed id.
    // This build removes them and fails closed for an unknown user scan.
    let read = store.read().map_err(internal)?;
    let registry = registry_in(read.as_ref())?;
    if registry.get(scan_id).is_none() {
        return Ok(Vec::new());
    }

    let (current_height, tracked_boxes) = match tip_override {
        Some(height) => (height, read.scan_boxes(scan_id).map_err(internal)?),
        None => read.scan_boxes_with_tip(scan_id).map_err(internal)?,
    };

    let mut entries: Vec<ScanBoxEntry> = Vec::new();
    // Only retain ids common to the pool and this scan. Check all statuses
    // before filtering, so a spent or out-of-window box stays off the overlay.
    let pool = mempool
        .filter(|_| !want_spent && filter.min_confirmations == -1)
        .map(|mp| (mp, mp.pool_outputs()));
    let mut on_chain_ids = std::collections::HashSet::new();
    for tb in tracked_boxes {
        if let Some((_, outputs)) = &pool {
            let id = ergo_primitives::digest::Digest32::from_bytes(tb.box_id);
            if outputs.contains_key(&id) {
                on_chain_ids.insert(id);
            }
        }

        let spent = matches!(tb.status, ScanBoxStatus::Spent { .. });
        if spent != want_spent {
            continue;
        }

        // Inclusion-height window. A `-1` max means unbounded.
        let h = tb.inclusion_height as i64;
        if h < filter.min_inclusion_height as i64 {
            continue;
        }
        if filter.max_inclusion_height >= 0 && h > filter.max_inclusion_height as i64 {
            continue;
        }

        // Confirmations window. `-1` bounds are unbounded.
        let confirmations = current_height as i64 - tb.inclusion_height as i64;
        if filter.min_confirmations >= 0 && confirmations < filter.min_confirmations as i64 {
            continue;
        }
        if filter.max_confirmations >= 0 && confirmations > filter.max_confirmations as i64 {
            continue;
        }

        // `value` is the leading u64 of the serialized box; read just that
        // rather than parsing the whole box (clients get the full box via `bytes`).
        let value = ergo_primitives::reader::VlqReader::new(&tb.box_bytes)
            .get_u64()
            .map_err(internal)?;

        entries.push(ScanBoxEntry {
            box_id: hex::encode(tb.box_id),
            value,
            inclusion_height: Some(tb.inclusion_height),
            confirmations_num: Some(confirmations),
            spent,
            onchain: true,
            spent_in: match &tb.status {
                ScanBoxStatus::Spent {
                    spent_in_tx,
                    spent_at,
                } => Some((hex::encode(spent_in_tx), *spent_at)),
                ScanBoxStatus::Unspent => None,
            },
            immature: false,
            scans: scans_of(read.as_ref(), &tb.box_id)?,
            bytes: hex::encode(&tb.box_bytes),
            origin: None,
        });
    }

    // Off-chain (mempool) overlay. Scala `getScanUnspentBoxes` merges the
    // off-chain boxes only when `considerUnconfirmed` (minConfirmations == -1),
    // and only into the UNSPENT list (`getScanSpentBoxes` has no off-chain
    // component). Off-chain boxes carry no inclusion height / confirmations and
    // sort to the front (None < Some) before pagination — `(unspent ++
    // unconfirmed).sortBy(inclusionHeightOpt)`.
    if let Some((mp, outputs)) = pool {
        let own = OwnKeys::read(read.as_ref())?;
        for (box_id, b) in outputs.iter() {
            if on_chain_ids.contains(box_id) {
                continue;
            }
            let scan_ids = own.scans_of_pool_box(&registry, b);
            if !scan_ids.contains(&scan_id) {
                continue;
            }
            // removeOffchain retention (Scala `OffChainRegistry.
            // updateOnTransaction`): a pool-created box spent within the pool
            // is dropped from the unspent list UNLESS it belongs to >1 scan,
            // or to a single USER scan (> PaymentsScanId), AND some tracking
            // scan opted out of off-chain removal (remove_offchain == false).
            if mp.is_spent_by_pool(box_id) {
                let qualifies =
                    scan_ids.len() > 1 || (scan_ids.len() == 1 && scan_ids[0] > PAYMENTS_SCAN_ID);
                let leave = qualifies
                    && scan_ids.iter().any(|sid| {
                        registry
                            .get(*sid)
                            .map(|s| !s.remove_offchain)
                            .unwrap_or(false)
                    });
                if !leave {
                    continue;
                }
            }
            let bytes = ergo_ser::ergo_box::serialize_ergo_box(b).map_err(internal)?;
            entries.push(ScanBoxEntry {
                box_id: hex::encode(box_id.as_bytes()),
                value: b.candidate.value,
                inclusion_height: None,
                confirmations_num: None,
                spent: false,
                onchain: false,
                spent_in: None,
                immature: false,
                scans: scan_ids,
                bytes: hex::encode(&bytes),
                origin: None,
            });
        }
    }

    // Order by inclusion height before paginating, matching Scala
    // `getScanUnspentBoxes`/`...SpentBoxes` (`sortBy(inclusionHeightOpt)`); box
    // id breaks ties deterministically (table order is by box id, not height).
    // `Option` orders None first, so off-chain boxes lead, matching Scala.
    sort_boxes(&mut entries);
    Ok(page_of(entries, filter))
}

/// The collection endpoint has already selected the inputs. Read just their
/// rows, preserving request order and the default unspent view's filters.
fn selected_boxes(
    read: &dyn WalletRead,
    box_ids: &[String],
) -> Result<Vec<ScanBoxEntry>, WalletAdminError> {
    let tip = read
        .committed_tip()
        .map_err(internal)?
        .map_or(0, |(h, _)| h);
    let filter = ScanBoxFilter::default();
    let mut seen = std::collections::HashSet::with_capacity(box_ids.len());
    box_ids
        .iter()
        .map(|id| {
            let mut key = [0; 32];
            hex::decode_to_slice(id, &mut key).map_err(|_| WalletAdminError::BoxNotFound)?;
            if !seen.insert(key) {
                return Err(WalletAdminError::BoxNotFound);
            }
            let wallet_box = read
                .box_by_id(&key)
                .map_err(internal)?
                .filter(|wb| {
                    matches!(wb.status, BoxStatus::Confirmed)
                        && matches!(
                            wb.provenance,
                            BoxProvenance::Owned | BoxProvenance::MinerReward
                        )
                })
                .ok_or(WalletAdminError::BoxNotFound)?;
            let row = ReservedScanBox {
                wallet_box,
                box_bytes: read.box_bytes(&key).map_err(internal)?.unwrap_or_default(),
            };
            owned_box_entry(read, tip, &filter, &row)?
                .filter(|entry| entry.box_id == *id)
                .ok_or(WalletAdminError::BoxNotFound)
        })
        .collect()
}

fn owned_box_entry(
    read: &dyn WalletRead,
    current_height: u32,
    filter: &ScanBoxFilter,
    rb: &ReservedScanBox,
) -> Result<Option<ScanBoxEntry>, WalletAdminError> {
    let wb = &rb.wallet_box;
    let reserved = if wb.provenance == BoxProvenance::MinerReward {
        MINING_SCAN_ID
    } else {
        PAYMENTS_SCAN_ID
    };
    let known = read.inclusion_height_known(wb.box_id).map_err(internal)?;
    let inclusion_height = known.then_some(wb.creation_height);
    let confirmations = inclusion_height.map(|h| current_height as i64 - h as i64);
    if let Some(h) = inclusion_height {
        if (h as i64) < filter.min_inclusion_height as i64 {
            return Ok(None);
        }
        if filter.max_inclusion_height >= 0 && h as i64 > filter.max_inclusion_height as i64 {
            return Ok(None);
        }
    }
    if let Some(confirmations) = confirmations {
        if filter.min_confirmations >= 0 && confirmations < filter.min_confirmations as i64 {
            return Ok(None);
        }
        if filter.max_confirmations >= 0 && confirmations > filter.max_confirmations as i64 {
            return Ok(None);
        }
    }
    Ok(Some(ScanBoxEntry {
        box_id: hex::encode(wb.box_id),
        value: wb.value,
        inclusion_height,
        confirmations_num: confirmations,
        spent: matches!(wb.status, BoxStatus::Spent { .. }),
        onchain: true,
        spent_in: match &wb.status {
            BoxStatus::Spent {
                spent_in_tx,
                spent_at,
            } => Some((hex::encode(spent_in_tx), *spent_at)),
            _ => None,
        },
        immature: matches!(wb.status, BoxStatus::Immature { .. }),
        scans: {
            let mut ids = vec![reserved];
            ids.extend(read.scans_of_box(&wb.box_id).map_err(internal)?);
            ids
        },
        bytes: hex::encode(&rb.box_bytes),
        origin: rb
            .box_bytes
            .is_empty()
            .then(|| (hex::encode(wb.creation_tx_id), wb.creation_output_index)),
    }))
}

/// Read the wallet or one reserved scan from a single snapshot. Classify
/// pool outputs once and paginate the combined result in inclusion order.
fn read_owned_boxes(
    store: &dyn crate::wallet::WalletStore,
    tip_override: Option<u32>,
    view: OwnedView,
    filter: &ScanBoxFilter,
    mempool: Option<&dyn MempoolOverlay>,
) -> Result<Vec<ScanBoxEntry>, WalletAdminError> {
    let read = store.read().map_err(internal)?;
    let current_height = match tip_override {
        Some(height) => height,
        None => read
            .committed_tip()
            .map_err(internal)?
            .map_or(0, |(height, _)| height),
    };
    let boxes = match view {
        OwnedView::Wallet { unspent_only } => read.wallet_boxes_with_bytes(unspent_only),
        OwnedView::Reserved { mining, spent } => read.reserved_scan_boxes(mining, spent),
    }
    .map_err(internal)?;
    let pool = mempool.filter(|_| {
        filter.min_confirmations == -1 && !matches!(view, OwnedView::Reserved { spent: true, .. })
    });
    let mut entries: Vec<ScanBoxEntry> = Vec::new();
    for rb in boxes {
        let wb = &rb.wallet_box;
        if matches!(view, OwnedView::Wallet { unspent_only: true })
            && pool.is_some_and(|mp| {
                mp.is_spent_by_pool(&ergo_primitives::digest::Digest32::from_bytes(wb.box_id))
            })
        {
            continue;
        }
        if let Some(entry) = owned_box_entry(read.as_ref(), current_height, filter, &rb)? {
            entries.push(entry);
        }
    }

    if let Some(mp) = pool {
        // Off-chain rewards are immature and only belong to scan 9.
        let mining = matches!(view, OwnedView::Reserved { mining: true, .. });
        let reserved = if mining {
            MINING_SCAN_ID
        } else {
            PAYMENTS_SCAN_ID
        };
        let own = OwnKeys::read(read.as_ref())?;
        let registry = registry_in(read.as_ref())?;
        // Check every eligible pool id against all on-chain statuses
        // by key, including spent and filtered-out wallet boxes.
        for (box_id, b) in mp.pool_outputs().iter() {
            if own.reserved_scan(b) != Some(reserved) || mp.is_spent_by_pool(box_id) {
                continue;
            }
            if read
                .box_by_id(box_id.as_bytes())
                .map_err(internal)?
                .is_some()
            {
                continue; // already confirmed on-chain — dedup
            }
            let bytes = ergo_ser::ergo_box::serialize_ergo_box(b).map_err(internal)?;
            entries.push(ScanBoxEntry {
                box_id: hex::encode(box_id.as_bytes()),
                value: b.candidate.value,
                inclusion_height: None,
                confirmations_num: None,
                spent: false,
                onchain: false,
                spent_in: None,
                immature: mining,
                scans: {
                    let mut ids = vec![reserved];
                    ids.extend(registry.matching_scan_ids(b));
                    ids
                },
                bytes: hex::encode(&bytes),
                origin: None,
            });
        }
    }

    sort_boxes(&mut entries);
    Ok(page_of(entries, filter))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::tables::wallet_tx_key;
    use crate::wallet::RedbWalletStore;
    use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
    use std::sync::Arc;

    fn temp_db() -> (tempfile::TempDir, redb::Database) {
        let dir = tempfile::tempdir().unwrap();
        let db = redb::Database::create(dir.path().join("wallet.redb")).unwrap();
        (dir, db)
    }

    /// A `containsAsset` tracking rule with the given fill byte.
    fn contains_asset_rule(fill: u8) -> serde_json::Value {
        serde_json::json!({
            "predicate": "containsAsset",
            "assetId": hex::encode([fill; 32]),
        })
    }

    fn req(name: &str, fill: u8) -> ScanRequestDto {
        ScanRequestDto {
            scan_name: name.to_string(),
            tracking_rule: contains_asset_rule(fill),
            wallet_interaction: None,
            remove_offchain: None,
        }
    }

    #[test]
    fn register_allocates_id_11_and_persists() {
        let (_dir, db) = temp_db();
        let id = register_impl(&db, req("a", 0x11)).unwrap();
        assert_eq!(id, 11, "first user scan id is PaymentsScanId + 1");

        let scans = list_impl(&db).unwrap();
        assert_eq!(scans.len(), 1);
        assert_eq!(scans[0].scan_id, 11);
        assert_eq!(scans[0].scan_name, "a");
        // Defaults resolved (Scala): walletInteraction=shared, removeOffchain=true.
        assert_eq!(scans[0].wallet_interaction, "shared");
        assert!(scans[0].remove_offchain);
    }

    #[test]
    fn ids_are_monotonic_across_deregister() {
        let (_dir, db) = temp_db();
        assert_eq!(register_impl(&db, req("a", 0x11)).unwrap(), 11);
        assert_eq!(register_impl(&db, req("b", 0x22)).unwrap(), 12);

        deregister_impl(&db, 11).unwrap();
        // Counter is not rolled back: the next id continues at 13, not 11.
        assert_eq!(register_impl(&db, req("c", 0x33)).unwrap(), 13);

        let ids: Vec<u16> = list_impl(&db).unwrap().iter().map(|s| s.scan_id).collect();
        assert_eq!(ids, vec![12, 13], "11 stays gone; list is ascending by id");
    }

    #[test]
    fn deregister_missing_is_bad_request() {
        let (_dir, db) = temp_db();
        let err = deregister_impl(&db, 99).unwrap_err();
        assert!(matches!(err, WalletAdminError::BadRequest(_)));
        // After register+deregister, a second deregister also 400s (not idempotent).
        register_impl(&db, req("a", 0x11)).unwrap();
        deregister_impl(&db, 11).unwrap();
        assert!(matches!(
            deregister_impl(&db, 11).unwrap_err(),
            WalletAdminError::BadRequest(_)
        ));
    }

    #[test]
    fn malformed_tracking_rule_is_bad_request() {
        let (_dir, db) = temp_db();
        let bad = ScanRequestDto {
            scan_name: "a".to_string(),
            tracking_rule: serde_json::json!({"predicate": "notARealPredicate"}),
            wallet_interaction: None,
            remove_offchain: None,
        };
        assert!(matches!(
            register_impl(&db, bad).unwrap_err(),
            WalletAdminError::BadRequest(_)
        ));
    }

    #[test]
    fn invalid_wallet_interaction_is_bad_request() {
        let (_dir, db) = temp_db();
        let bad = ScanRequestDto {
            scan_name: "a".to_string(),
            tracking_rule: contains_asset_rule(0x11),
            wallet_interaction: Some("bogus".to_string()),
            remove_offchain: None,
        };
        assert!(matches!(
            register_impl(&db, bad).unwrap_err(),
            WalletAdminError::BadRequest(_)
        ));
    }

    #[test]
    fn over_long_scan_name_is_bad_request() {
        let (_dir, db) = temp_db();
        // 256 bytes > MAX_SCAN_NAME_LENGTH (255) — Scala `toScan` rejects this.
        let long_name = "x".repeat(MAX_SCAN_NAME_LENGTH + 1);
        let bad = ScanRequestDto {
            scan_name: long_name,
            tracking_rule: contains_asset_rule(0x11),
            wallet_interaction: None,
            remove_offchain: None,
        };
        assert!(matches!(
            register_impl(&db, bad).unwrap_err(),
            WalletAdminError::BadRequest(_)
        ));
        assert!(list_impl(&db).unwrap().is_empty());
        // A name exactly at the limit is accepted.
        let ok = ScanRequestDto {
            scan_name: "y".repeat(MAX_SCAN_NAME_LENGTH),
            tracking_rule: contains_asset_rule(0x22),
            wallet_interaction: None,
            remove_offchain: None,
        };
        assert_eq!(register_impl(&db, ok).unwrap(), 11);
    }

    #[test]
    fn register_with_malformed_predicate_value_is_rejected_and_not_persisted() {
        let (_dir, db) = temp_db();
        // Structurally valid `contains`, value is valid hex but NOT a serialized
        // constant (0x00 is not a valid type code). Scala rejects this at the
        // registration codec; we reject it too, and persist nothing.
        let bad = ScanRequestDto {
            scan_name: "a".to_string(),
            tracking_rule: serde_json::json!({"predicate": "contains", "value": "00"}),
            wallet_interaction: None,
            remove_offchain: None,
        };
        assert!(matches!(
            register_impl(&db, bad).unwrap_err(),
            WalletAdminError::BadRequest(_)
        ));
        assert!(
            list_impl(&db).unwrap().is_empty(),
            "a rejected registration persists nothing"
        );
    }

    #[test]
    fn scans_survive_reopen_of_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wallet.redb");
        {
            let db = redb::Database::create(&path).unwrap();
            register_impl(&db, req("a", 0x11)).unwrap();
            register_impl(&db, req("b", 0x22)).unwrap();
        } // db dropped — flush to disk

        // Reopen the same file: scans AND the counter persist.
        let db = redb::Database::create(&path).unwrap();
        let scans = list_impl(&db).unwrap();
        assert_eq!(
            scans.iter().map(|s| s.scan_id).collect::<Vec<_>>(),
            vec![11, 12]
        );
        // Next allocation continues from the persisted counter.
        assert_eq!(register_impl(&db, req("c", 0x33)).unwrap(), 13);
    }

    #[test]
    fn deregister_persists_recovered_counter_so_highest_id_is_not_reused() {
        let (_dir, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap(); // 11
        register_impl(&db, req("b", 0x22)).unwrap(); // 12 (counter = 12)

        // Simulate a lost counter row (corruption / pre-counter state): scans
        // 11 and 12 remain, but the `lastUsedScanId` row is gone.
        {
            let w = db.begin_write().unwrap();
            {
                let mut counter = w.open_table(WALLET_LAST_USED_SCAN_ID).unwrap();
                counter.remove(()).unwrap();
            }
            w.commit().unwrap();
        }

        // Deregister the highest scan (12). The lifted counter must be persisted
        // here, or the next register recomputes from the remaining max (11) and
        // reuses 12.
        deregister_impl(&db, 12).unwrap();
        assert_eq!(
            register_impl(&db, req("c", 0x33)).unwrap(),
            13,
            "recovered counter persisted on deregister; id 12 is not reused"
        );
    }

    // ----- box reads -----

    /// Insert a scan-tracked box directly (box_bytes = a VLQ value, so the
    /// reader's value-extraction works without a full box).
    fn put_tracked_box(
        db: &redb::Database,
        scan_id: u16,
        box_fill: u8,
        height: u32,
        value: u64,
        spent: bool,
    ) {
        use ergo_primitives::writer::VlqWriter;
        let mut w = VlqWriter::new();
        w.put_u64(value);
        let tb = ScanTrackedBox {
            scan_id,
            box_id: [box_fill; 32],
            inclusion_height: height,
            creation_out_index: 0,
            box_bytes: w.result(),
            status: if spent {
                ScanBoxStatus::Spent {
                    spent_in_tx: [9u8; 32],
                    spent_at: height + 1,
                }
            } else {
                ScanBoxStatus::Unspent
            },
        };
        let wtxn = db.begin_write().unwrap();
        {
            let mut t = wtxn.open_table(WALLET_SCAN_BOXES).unwrap();
            t.insert(
                scan_box_key(scan_id, &[box_fill; 32]),
                bincode::serialize(&tb).unwrap(),
            )
            .unwrap();
        }
        wtxn.commit().unwrap();
    }

    fn filter() -> ScanBoxFilter {
        ScanBoxFilter {
            min_confirmations: 0,
            max_confirmations: -1,
            min_inclusion_height: 0,
            max_inclusion_height: -1,
            limit: 500,
            offset: 0,
        }
    }

    // ----- mempool (off-chain) overlay -----

    /// A `MempoolView` over a fixed set of pool outputs + spent-input ids,
    /// for the off-chain overlay tests.
    struct FakePool {
        outputs:
            std::sync::Arc<std::collections::HashMap<ergo_primitives::digest::Digest32, ErgoBox>>,
        spent: std::collections::HashSet<ergo_primitives::digest::Digest32>,
    }
    impl MempoolOverlay for FakePool {
        fn is_spent_by_pool(&self, box_id: &ergo_primitives::digest::Digest32) -> bool {
            self.spent.contains(box_id)
        }
        fn pool_spending_tx(
            &self,
            _box_id: &ergo_primitives::digest::Digest32,
        ) -> Option<ergo_primitives::digest::Digest32> {
            None
        }
        fn pool_outputs(
            &self,
        ) -> std::sync::Arc<std::collections::HashMap<ergo_primitives::digest::Digest32, ErgoBox>>
        {
            self.outputs.clone()
        }
    }

    /// An `ErgoBox` carrying a single token with id `[fill; 32]` — matches a
    /// `containsAsset` scan registered via `req(_, fill)`.
    fn pool_box_with_token(fill: u8, value: u64) -> ErgoBox {
        use ergo_ser::ergo_tree::ErgoTree;
        use ergo_ser::opcode::Expr;
        use ergo_ser::register::AdditionalRegisters;
        use ergo_ser::sigma_type::SigmaType;
        use ergo_ser::sigma_value::SigmaValue;
        use ergo_ser::token::{Token, TokenId};
        let tree = ErgoTree {
            version: 0,
            has_size: true,
            constant_segregation: true,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: vec![(SigmaType::SBoolean, SigmaValue::Boolean(true))],
            body: Expr::Const {
                tpe: SigmaType::SBoolean,
                val: SigmaValue::Boolean(true),
            },
        };
        let tokens = vec![Token {
            token_id: TokenId::from_bytes([fill; 32]),
            amount: 1,
        }];
        let cand =
            ErgoBoxCandidate::new(value, tree, 1, tokens, AdditionalRegisters::empty()).unwrap();
        ErgoBox {
            candidate: cand,
            transaction_id: ergo_primitives::digest::ModifierId::from_bytes([7u8; 32]),
            index: 0,
        }
    }

    fn pool_of(boxes: Vec<ErgoBox>) -> (FakePool, Vec<ergo_primitives::digest::Digest32>) {
        let mut outputs = std::collections::HashMap::new();
        let mut ids = Vec::new();
        for b in boxes {
            let id = b.box_id().unwrap();
            ids.push(id);
            outputs.insert(id, b);
        }
        (
            FakePool {
                outputs: std::sync::Arc::new(outputs),
                spent: std::collections::HashSet::new(),
            },
            ids,
        )
    }

    #[test]
    fn mempool_overlay_includes_matching_offchain_box_when_unconfirmed() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap(); // scan 11, containsAsset 0x11
        put_tracked_box(&db, 11, 0xA1, 100, 1_000_000, false); // on-chain unspent
        let (pool, ids) = pool_of(vec![pool_box_with_token(0x11, 5_000_000)]);
        let pid = ids[0];

        let mut f = filter();
        f.min_confirmations = -1;
        let r = read_scan_boxes(&db, Some(110), 11, false, &f, Some(&pool)).unwrap();

        assert_eq!(r.len(), 2, "on-chain + off-chain");
        // Off-chain box sorts FIRST (null inclusion height < Some), per Scala.
        let off = &r[0];
        assert_eq!(off.box_id, hex::encode(pid.as_bytes()));
        assert_eq!(off.inclusion_height, None);
        assert_eq!(off.confirmations_num, None);
        assert!(!off.spent);
        assert_eq!(off.value, 5_000_000);
    }

    #[test]
    fn mempool_overlay_gated_off_unless_min_confirmations_neg_one() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap();
        put_tracked_box(&db, 11, 0xA1, 100, 1_000_000, false);
        let (pool, _) = pool_of(vec![pool_box_with_token(0x11, 5_000_000)]);

        // minConfirmations = 0 (default) must NOT pull off-chain boxes.
        let r = read_scan_boxes(&db, Some(110), 11, false, &filter(), Some(&pool)).unwrap();
        assert_eq!(r.len(), 1, "only on-chain at minConfirmations=0");
    }

    #[test]
    fn mempool_overlay_never_applies_to_spent_reads() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap();
        let (pool, _) = pool_of(vec![pool_box_with_token(0x11, 5_000_000)]);

        // spentBoxes has no off-chain component in Scala, even at -1.
        let mut f = filter();
        f.min_confirmations = -1;
        let r = read_scan_boxes(&db, Some(110), 11, true, &f, Some(&pool)).unwrap();
        assert_eq!(r.len(), 0);
    }

    #[test]
    fn mempool_overlay_skips_box_not_matching_scan() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap(); // tracks asset 0x11
        let (pool, _) = pool_of(vec![pool_box_with_token(0x99, 5_000_000)]); // asset 0x99

        let mut f = filter();
        f.min_confirmations = -1;
        let r = read_scan_boxes(&db, Some(110), 11, false, &f, Some(&pool)).unwrap();
        assert_eq!(r.len(), 0, "pool box matches no scan");
    }

    #[test]
    fn mempool_overlay_dedups_box_already_on_chain() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap();
        let pbox = pool_box_with_token(0x11, 5_000_000);
        let pid = pbox.box_id().unwrap();
        // Same box id already recorded on-chain (confirmed in the gap).
        let mut id_arr = [0u8; 32];
        id_arr.copy_from_slice(pid.as_bytes());
        {
            use ergo_primitives::writer::VlqWriter;
            let mut w = VlqWriter::new();
            w.put_u64(5_000_000);
            let tb = ScanTrackedBox {
                scan_id: 11,
                box_id: id_arr,
                inclusion_height: 100,
                creation_out_index: 0,
                box_bytes: w.result(),
                status: ScanBoxStatus::Unspent,
            };
            let wtxn = db.begin_write().unwrap();
            {
                let mut t = wtxn.open_table(WALLET_SCAN_BOXES).unwrap();
                t.insert(scan_box_key(11, &id_arr), bincode::serialize(&tb).unwrap())
                    .unwrap();
            }
            wtxn.commit().unwrap();
        }
        let (pool, _) = pool_of(vec![pbox]);

        let mut f = filter();
        f.min_confirmations = -1;
        let r = read_scan_boxes(&db, Some(110), 11, false, &f, Some(&pool)).unwrap();
        assert_eq!(r.len(), 1, "box already on-chain must not be duplicated");
        assert_eq!(r[0].inclusion_height, Some(100), "on-chain row wins");
    }

    #[test]
    fn mempool_overlay_dedups_box_on_chain_even_when_filtered_out() {
        // A box already on-chain but EXCLUDED from the filtered result (here it
        // is Spent, so an unspent read drops it) must still dedup against the
        // pool overlay — otherwise a stale pool snapshot re-surfaces it as
        // off-chain with null height. Dedup is against ALL scan rows, not just
        // the filtered `entries`.
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap();
        let pbox = pool_box_with_token(0x11, 5_000_000);
        let pid = pbox.box_id().unwrap();
        let mut id_arr = [0u8; 32];
        id_arr.copy_from_slice(pid.as_bytes());
        {
            use ergo_primitives::writer::VlqWriter;
            let mut w = VlqWriter::new();
            w.put_u64(5_000_000);
            let tb = ScanTrackedBox {
                scan_id: 11,
                box_id: id_arr,
                inclusion_height: 100,
                creation_out_index: 0,
                box_bytes: w.result(),
                status: ScanBoxStatus::Spent {
                    spent_in_tx: [9u8; 32],
                    spent_at: 105,
                },
            };
            let wtxn = db.begin_write().unwrap();
            {
                let mut t = wtxn.open_table(WALLET_SCAN_BOXES).unwrap();
                t.insert(scan_box_key(11, &id_arr), bincode::serialize(&tb).unwrap())
                    .unwrap();
            }
            wtxn.commit().unwrap();
        }
        let (pool, _) = pool_of(vec![pbox]);

        let mut f = filter();
        f.min_confirmations = -1;
        let r = read_scan_boxes(&db, Some(110), 11, false, &f, Some(&pool)).unwrap();
        assert!(
            r.is_empty(),
            "a box on-chain (even spent/filtered out) must not be re-surfaced off-chain"
        );
    }

    /// A `containsAsset` scan request with `removeOffchain=false`.
    fn req_keep(name: &str, fill: u8) -> ScanRequestDto {
        ScanRequestDto {
            scan_name: name.to_string(),
            tracking_rule: contains_asset_rule(fill),
            wallet_interaction: None,
            remove_offchain: Some(false),
        }
    }

    fn pool_with_spent(b: ErgoBox) -> FakePool {
        let id = b.box_id().unwrap();
        let mut outputs = std::collections::HashMap::new();
        outputs.insert(id, b);
        let mut spent = std::collections::HashSet::new();
        spent.insert(id);
        FakePool {
            outputs: std::sync::Arc::new(outputs),
            spent,
        }
    }

    #[test]
    fn mempool_overlay_default_removeoffchain_drops_pool_spent_box() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap(); // removeOffchain defaults true
        let pool = pool_with_spent(pool_box_with_token(0x11, 5_000_000));

        let mut f = filter();
        f.min_confirmations = -1;
        let r = read_scan_boxes(&db, Some(110), 11, false, &f, Some(&pool)).unwrap();
        assert_eq!(
            r.len(),
            0,
            "a pool-created box spent within the pool is dropped under removeOffchain=true"
        );
    }

    #[test]
    fn mempool_overlay_removeoffchain_false_keeps_pool_spent_user_box() {
        let (_d, db) = temp_db();
        register_impl(&db, req_keep("a", 0x11)).unwrap(); // removeOffchain=false
        let pbox = pool_box_with_token(0x11, 5_000_000);
        let pid = pbox.box_id().unwrap();
        let pool = pool_with_spent(pbox);

        let mut f = filter();
        f.min_confirmations = -1;
        let r = read_scan_boxes(&db, Some(110), 11, false, &f, Some(&pool)).unwrap();
        assert_eq!(
            r.len(),
            1,
            "removeOffchain=false retains the pool-spent box"
        );
        assert_eq!(r[0].box_id, hex::encode(pid.as_bytes()));
        assert!(!r[0].spent);
    }

    #[test]
    fn read_splits_unspent_and_spent_and_renders_value() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap(); // 11
        register_impl(&db, req("b", 0x22)).unwrap(); // 12
        put_tracked_box(&db, 11, 0xA1, 100, 1_000_000, false); // unspent
        put_tracked_box(&db, 11, 0xA2, 101, 2_000_000, true); // spent
        put_tracked_box(&db, 12, 0xB1, 100, 9, false); // other scan

        let unspent = read_scan_boxes(&db, Some(110), 11, false, &filter(), None).unwrap();
        assert_eq!(unspent.len(), 1);
        assert_eq!(unspent[0].box_id, hex::encode([0xA1u8; 32]));
        assert_eq!(unspent[0].value, 1_000_000);
        assert_eq!(unspent[0].inclusion_height, Some(100));
        assert_eq!(unspent[0].confirmations_num, Some(10)); // 110 - 100
        assert!(!unspent[0].spent);

        let spent = read_scan_boxes(&db, Some(110), 11, true, &filter(), None).unwrap();
        assert_eq!(spent.len(), 1);
        assert_eq!(spent[0].box_id, hex::encode([0xA2u8; 32]));
        assert!(spent[0].spent);
    }

    #[test]
    fn read_applies_inclusion_height_and_confirmation_filters() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap();
        put_tracked_box(&db, 11, 0x01, 100, 1, false);
        put_tracked_box(&db, 11, 0x02, 200, 1, false);

        // minInclusionHeight = 150 keeps only the height-200 box.
        let mut f = filter();
        f.min_inclusion_height = 150;
        let r = read_scan_boxes(&db, Some(300), 11, false, &f, None).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].inclusion_height, Some(200));

        // maxConfirmations = 150 at tip 300 keeps the height-200 box (conf 100),
        // dropping height-100 (conf 200).
        let mut f = filter();
        f.max_confirmations = 150;
        let r = read_scan_boxes(&db, Some(300), 11, false, &f, None).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].inclusion_height, Some(200));
    }

    #[test]
    fn read_paginates_with_offset_and_limit() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap();
        for i in 0..5u8 {
            put_tracked_box(&db, 11, i, 100 + i as u32, 1, false);
        }
        let mut f = filter();
        f.offset = 1;
        f.limit = 2;
        let r = read_scan_boxes(&db, Some(200), 11, false, &f, None).unwrap();
        assert_eq!(r.len(), 2);
        // Boxes iterate ascending by box id; offset 1 skips box 0x00.
        assert_eq!(r[0].box_id, hex::encode([1u8; 32]));
        assert_eq!(r[1].box_id, hex::encode([2u8; 32]));
    }

    #[test]
    fn read_empty_when_no_scan_box_table() {
        let (_d, db) = temp_db();
        // Register the scan so the read reaches the (absent) box table rather
        // than short-circuiting on the registration guard.
        register_impl(&db, req("a", 0x11)).unwrap();
        assert!(read_scan_boxes(&db, Some(100), 11, false, &filter(), None)
            .unwrap()
            .is_empty());
    }

    // ----- stopTracking -----

    /// The tracked row for `(scan_id, box)` if present.
    fn tracked(db: &redb::Database, scan_id: u16, box_fill: u8) -> Option<ScanTrackedBox> {
        let r = redb::ReadableDatabase::begin_read(db).unwrap();
        let t = match r.open_table(WALLET_SCAN_BOXES) {
            Ok(t) => t,
            Err(_) => return None,
        };
        t.get(scan_box_key(scan_id, &[box_fill; 32]))
            .unwrap()
            .map(|g| bincode::deserialize(&g.value()).unwrap())
    }

    /// Seed the reverse index row for a box (production invariant: every
    /// tracked `(scan, box)` row has its box -> scan-ids index entry).
    fn put_index(db: &redb::Database, box_fill: u8, ids: &[u16]) {
        let w = db.begin_write().unwrap();
        {
            let mut t = w.open_table(WALLET_SCAN_BOX_INDEX).unwrap();
            t.insert([box_fill; 32], bincode::serialize(&ids.to_vec()).unwrap())
                .unwrap();
        }
        w.commit().unwrap();
    }

    fn index_ids(db: &redb::Database, box_fill: u8) -> Option<Vec<u16>> {
        let r = redb::ReadableDatabase::begin_read(db).unwrap();
        let t = match r.open_table(WALLET_SCAN_BOX_INDEX) {
            Ok(t) => t,
            Err(_) => return None,
        };
        t.get([box_fill; 32])
            .unwrap()
            .map(|g| bincode::deserialize(&g.value()).unwrap())
    }

    fn box_row_exists(db: &redb::Database, scan_id: u16, box_fill: u8) -> bool {
        let r = redb::ReadableDatabase::begin_read(db).unwrap();
        let t = match r.open_table(WALLET_SCAN_BOXES) {
            Ok(t) => t,
            Err(_) => return false,
        };
        t.get(scan_box_key(scan_id, &[box_fill; 32]))
            .unwrap()
            .is_some()
    }

    /// Deregistering a scan must PURGE its tracked-box rows (and prune the
    /// reverse index), not just hide them on read — otherwise orphaned
    /// `WALLET_SCAN_BOXES` rows accumulate forever (scan ids are never reused).
    /// A box still tracked by a surviving scan must keep its row + index entry.
    #[test]
    fn deregister_purges_orphaned_scan_box_rows() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap(); // scan 11
        register_impl(&db, req("b", 0x22)).unwrap(); // scan 12
                                                     // A1/A2: tracked only by 11; B1: only by 12; C1: shared by 11 & 12.
        put_tracked_box(&db, 11, 0xA1, 100, 1, false);
        put_tracked_box(&db, 11, 0xA2, 100, 1, false);
        put_tracked_box(&db, 12, 0xB1, 100, 1, false);
        put_tracked_box(&db, 11, 0xC1, 100, 1, false);
        put_tracked_box(&db, 12, 0xC1, 100, 1, false);
        put_index(&db, 0xA1, &[11]);
        put_index(&db, 0xA2, &[11]);
        put_index(&db, 0xB1, &[12]);
        put_index(&db, 0xC1, &[11, 12]);

        deregister_impl(&db, 11).unwrap();

        // scan-11 rows purged.
        assert!(!box_row_exists(&db, 11, 0xA1), "A1 row should be purged");
        assert!(!box_row_exists(&db, 11, 0xA2), "A2 row should be purged");
        assert!(!box_row_exists(&db, 11, 0xC1), "C1@11 row should be purged");
        // scan-12 rows survive.
        assert!(box_row_exists(&db, 12, 0xB1), "B1 row must survive");
        assert!(box_row_exists(&db, 12, 0xC1), "C1@12 row must survive");
        // reverse index: 11-only boxes removed; shared box keeps 12 only.
        assert_eq!(index_ids(&db, 0xA1), None);
        assert_eq!(index_ids(&db, 0xA2), None);
        assert_eq!(index_ids(&db, 0xB1), Some(vec![12]));
        assert_eq!(index_ids(&db, 0xC1), Some(vec![12]));
    }

    #[test]
    fn stop_tracking_removes_row_and_index_entry() {
        let (_d, db) = temp_db();
        put_tracked_box(&db, 11, 0xA1, 100, 1, false);
        put_tracked_box(&db, 12, 0xA1, 100, 1, false);
        put_index(&db, 0xA1, &[11, 12]);

        stop_tracking_impl(&db, 11, &hex::encode([0xA1u8; 32])).unwrap();

        assert!(tracked(&db, 11, 0xA1).is_none(), "scan 11 row removed");
        assert!(tracked(&db, 12, 0xA1).is_some(), "scan 12 row untouched");
        assert_eq!(index_ids(&db, 0xA1), Some(vec![12]));
    }

    #[test]
    fn stop_tracking_last_scan_deletes_index_row() {
        let (_d, db) = temp_db();
        put_tracked_box(&db, 11, 0xA1, 100, 1, false);
        put_index(&db, 0xA1, &[11]);

        stop_tracking_impl(&db, 11, &hex::encode([0xA1u8; 32])).unwrap();

        assert!(tracked(&db, 11, 0xA1).is_none());
        assert_eq!(index_ids(&db, 0xA1), None, "empty index row deleted");
    }

    #[test]
    fn stop_tracking_unknown_box_is_bad_request() {
        // Scala WalletRegistry.removeScan fails when the box isn't in the
        // database at all.
        let (_d, db) = temp_db();
        let err = stop_tracking_impl(&db, 11, &hex::encode([0xB9u8; 32])).unwrap_err();
        assert!(matches!(err, WalletAdminError::BadRequest(_)));
    }

    #[test]
    fn stop_tracking_succeeds_when_scan_was_not_tracking_the_box() {
        // Scala parity: removeScan computes `scans - scanId` and rewrites —
        // success even if scanId wasn't in the set, as long as the box exists.
        let (_d, db) = temp_db();
        put_tracked_box(&db, 12, 0xA1, 100, 1, false);
        put_index(&db, 0xA1, &[12]);

        stop_tracking_impl(&db, 11, &hex::encode([0xA1u8; 32])).unwrap();
        assert!(tracked(&db, 12, 0xA1).is_some(), "scan 12 untouched");
        assert_eq!(index_ids(&db, 0xA1), Some(vec![12]));
    }

    #[test]
    fn stop_tracking_rejects_reserved_scan_id_and_bad_box_id() {
        let (_d, db) = temp_db();
        // Reserved ids are not managed via /scan in this build.
        assert!(matches!(
            stop_tracking_impl(&db, 10, &hex::encode([0xA1u8; 32])).unwrap_err(),
            WalletAdminError::BadRequest(_)
        ));
        // Malformed box id hex / wrong length.
        assert!(matches!(
            stop_tracking_impl(&db, 11, "zz").unwrap_err(),
            WalletAdminError::BadRequest(_)
        ));
        assert!(matches!(
            stop_tracking_impl(&db, 11, "abcd").unwrap_err(),
            WalletAdminError::BadRequest(_)
        ));
    }

    // ----- addBox -----

    /// A valid `ErgoTransactionOutput` JSON body: canonical P2PK tree over the
    /// secp256k1 generator point, no assets/registers.
    fn box_json(value: u64, creation_height: u32, tx_fill: u8, index: u16) -> serde_json::Value {
        serde_json::json!({
            "value": value,
            "ergoTree": "0008cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "assets": [],
            "creationHeight": creation_height,
            "additionalRegisters": {},
            "transactionId": hex::encode([tx_fill; 32]),
            "index": index,
        })
    }

    /// The tracked row for `(scan_id, box_id)` (explicit 32-byte id).
    fn tracked_id(db: &redb::Database, scan_id: u16, box_id: &[u8; 32]) -> Option<ScanTrackedBox> {
        let r = redb::ReadableDatabase::begin_read(db).unwrap();
        let t = match r.open_table(WALLET_SCAN_BOXES) {
            Ok(t) => t,
            Err(_) => return None,
        };
        t.get(scan_box_key(scan_id, box_id))
            .unwrap()
            .map(|g| bincode::deserialize(&g.value()).unwrap())
    }

    fn index_ids_id(db: &redb::Database, box_id: &[u8; 32]) -> Option<Vec<u16>> {
        let r = redb::ReadableDatabase::begin_read(db).unwrap();
        let t = match r.open_table(WALLET_SCAN_BOX_INDEX) {
            Ok(t) => t,
            Err(_) => return None,
        };
        t.get(*box_id)
            .unwrap()
            .map(|g| bincode::deserialize(&g.value()).unwrap())
    }

    /// Flip an existing tracked row to Spent (simulating a block-apply spend).
    fn mark_spent(db: &redb::Database, scan_id: u16, box_id: &[u8; 32]) {
        let mut tb = tracked_id(db, scan_id, box_id).expect("row exists");
        tb.status = ScanBoxStatus::Spent {
            spent_in_tx: [9u8; 32],
            spent_at: 555,
        };
        let w = db.begin_write().unwrap();
        {
            let mut t = w.open_table(WALLET_SCAN_BOXES).unwrap();
            t.insert(
                scan_box_key(scan_id, box_id),
                bincode::serialize(&tb).unwrap(),
            )
            .unwrap();
        }
        w.commit().unwrap();
    }

    fn id_from_hex(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn add_box_creates_unspent_rows_and_index() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap(); // 11
        register_impl(&db, req("b", 0x22)).unwrap(); // 12

        let id_hex = add_box_impl(&db, &[11, 12], &box_json(1_000_000, 840, 0x77, 3)).unwrap();
        let box_id = id_from_hex(&id_hex);

        for sid in [11u16, 12] {
            let tb = tracked_id(&db, sid, &box_id).expect("row created");
            assert!(matches!(tb.status, ScanBoxStatus::Unspent));
            assert_eq!(tb.inclusion_height, 840, "Scala uses box.creationHeight");
            assert_eq!(tb.creation_out_index, 3);
            // The serialized box's leading VLQ u64 is the value (read path relies on it).
            let v = ergo_primitives::reader::VlqReader::new(&tb.box_bytes)
                .get_u64()
                .unwrap();
            assert_eq!(v, 1_000_000);
        }
        assert_eq!(index_ids_id(&db, &box_id), Some(vec![11, 12]));
    }

    #[test]
    fn add_box_replaces_scan_set() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap(); // 11
        register_impl(&db, req("b", 0x22)).unwrap(); // 12
        register_impl(&db, req("c", 0x33)).unwrap(); // 13

        let j = box_json(5, 100, 0x77, 0);
        let id_hex = add_box_impl(&db, &[11, 12], &j).unwrap();
        let box_id = id_from_hex(&id_hex);

        // Scala updateScans REPLACES the set: [11,12] -> [12,13].
        add_box_impl(&db, &[12, 13], &j).unwrap();
        assert!(tracked_id(&db, 11, &box_id).is_none(), "11 dropped");
        assert!(tracked_id(&db, 12, &box_id).is_some(), "12 kept");
        assert!(tracked_id(&db, 13, &box_id).is_some(), "13 added");
        assert_eq!(index_ids_id(&db, &box_id), Some(vec![12, 13]));
    }

    #[test]
    fn add_box_readd_resets_spent_status() {
        // Scala replaces the whole TrackedBox with a fresh unspent row, even
        // for scans kept across the update.
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap();
        let j = box_json(5, 100, 0x77, 0);
        let box_id = id_from_hex(&add_box_impl(&db, &[11], &j).unwrap());
        mark_spent(&db, 11, &box_id);

        add_box_impl(&db, &[11], &j).unwrap();
        assert!(matches!(
            tracked_id(&db, 11, &box_id).unwrap().status,
            ScanBoxStatus::Unspent
        ));
    }

    #[test]
    fn add_box_empty_scan_ids_untracks_box() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap();
        let j = box_json(5, 100, 0x77, 0);
        let box_id = id_from_hex(&add_box_impl(&db, &[11], &j).unwrap());

        // Empty set: Scala updateScans(∅) removes the box entirely.
        add_box_impl(&db, &[], &j).unwrap();
        assert!(tracked_id(&db, 11, &box_id).is_none());
        assert_eq!(index_ids_id(&db, &box_id), None);

        // Empty set on an untracked box: Scala throws ("can't remove a box
        // which does not exist") — surfaced as 400 here, not swallowed.
        assert!(matches!(
            add_box_impl(&db, &[], &j).unwrap_err(),
            WalletAdminError::BadRequest(_)
        ));
    }

    #[test]
    fn add_box_rejects_unknown_or_reserved_scan_ids() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap();
        let j = box_json(5, 100, 0x77, 0);
        // Unregistered user id: rows would be invisible to reads (hide-on-read)
        // and ids are never reused — reject rather than persist orphans.
        assert!(matches!(
            add_box_impl(&db, &[99], &j).unwrap_err(),
            WalletAdminError::BadRequest(_)
        ));
        // Reserved id (wallet/mining scans live in the wallet tables here).
        assert!(matches!(
            add_box_impl(&db, &[10], &j).unwrap_err(),
            WalletAdminError::BadRequest(_)
        ));
        // Nothing persisted by the rejected calls.
        use redb::ReadableTableMetadata;
        let r = redb::ReadableDatabase::begin_read(&db).unwrap();
        let empty = match r.open_table(WALLET_SCAN_BOXES) {
            Ok(t) => t.len().unwrap() == 0,
            Err(_) => true,
        };
        assert!(empty);
    }

    #[test]
    fn add_box_accepts_on_chain_soft_fork_tree() {
        // /scan/addBox attaches a box that already exists on chain, so the
        // decode must be Preserve-mode: live mainnet h=545684 tx[1] out[0]
        // carries a version-5 soft-fork tree (`cd07021a8e6f59fd4a`) that
        // Submit-mode rejects. Preserve also keeps register wire bytes
        // verbatim, so the computed box id matches the chain and block-apply
        // spend-marking can find the row.
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap();
        let mut j = box_json(5, 100, 0x77, 0);
        j["ergoTree"] = serde_json::json!("cd07021a8e6f59fd4a");

        let id_hex = add_box_impl(&db, &[11], &j).expect("on-chain soft-fork box accepted");
        let box_id = id_from_hex(&id_hex);
        assert!(matches!(
            tracked_id(&db, 11, &box_id).unwrap().status,
            ScanBoxStatus::Unspent
        ));
    }

    #[test]
    fn add_box_rejects_malformed_box_json() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap();

        // Bad ergoTree hex.
        let mut j = box_json(5, 100, 0x77, 0);
        j["ergoTree"] = serde_json::json!("zz");
        assert!(matches!(
            add_box_impl(&db, &[11], &j).unwrap_err(),
            WalletAdminError::BadRequest(_)
        ));

        // Missing transactionId (required to compute the box id).
        let mut j = box_json(5, 100, 0x77, 0);
        j.as_object_mut().unwrap().remove("transactionId");
        assert!(matches!(
            add_box_impl(&db, &[11], &j).unwrap_err(),
            WalletAdminError::BadRequest(_)
        ));
    }

    // ----- p2sRule -----

    /// The canonical P2PK tree over the secp256k1 generator (same tree
    /// `box_json` pays to), as hex.
    const GEN_P2PK_TREE: &str =
        "0008cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    #[test]
    fn p2s_rule_registers_equals_scan_that_matches_the_address() {
        use ergo_ser::address::NetworkPrefix;
        let (_d, db) = temp_db();
        let tree = hex::decode(GEN_P2PK_TREE).unwrap();
        let addr = ergo_ser::address::encode_address_from_tree_bytes(NetworkPrefix::Mainnet, &tree)
            .unwrap();

        let id = p2s_rule_impl(&db, NetworkPrefix::Mainnet, &addr).unwrap();
        assert_eq!(id, 11, "first user scan id");

        // Scala builds ScanRequest(p2s, equals(R1, tree), Off, true).
        let scans = list_impl(&db).unwrap();
        assert_eq!(scans[0].scan_name, addr);
        assert_eq!(scans[0].wallet_interaction, "off");
        assert!(scans[0].remove_offchain);
        let rule = &scans[0].tracking_rule;
        assert_eq!(rule["predicate"], "equals");
        let mut expected = vec![0x0e];
        ergo_primitives::vlq::encode_vlq_into(tree.len() as u64, &mut expected);
        expected.extend_from_slice(&tree);
        assert_eq!(rule["value"], hex::encode(&expected));

        // Load-bearing property: a box paying to that address MATCHES the scan.
        let parsed: ergo_rest_json::types::ScalaErgoBoxInput =
            serde_json::from_value(box_json(5, 100, 0x77, 0)).unwrap();
        let candidate = ergo_rest_json::decode::decode_output(&parsed.output).unwrap();
        let b = ergo_ser::ergo_box::ErgoBox {
            candidate,
            transaction_id: ergo_primitives::digest::ModifierId::from_bytes([0x77; 32]),
            index: 0,
        };
        assert_eq!(load_registry(&db).unwrap().matching_scan_ids(&b), vec![11]);
    }

    #[test]
    fn p2s_rule_rejects_bad_or_wrong_network_address() {
        use ergo_ser::address::NetworkPrefix;
        let (_d, db) = temp_db();
        // Garbage.
        assert!(matches!(
            p2s_rule_impl(&db, NetworkPrefix::Mainnet, "not-an-address").unwrap_err(),
            WalletAdminError::BadRequest(_)
        ));
        // Valid testnet address presented to a mainnet node.
        let tree = hex::decode(GEN_P2PK_TREE).unwrap();
        let testnet =
            ergo_ser::address::encode_address_from_tree_bytes(NetworkPrefix::Testnet, &tree)
                .unwrap();
        assert!(matches!(
            p2s_rule_impl(&db, NetworkPrefix::Mainnet, &testnet).unwrap_err(),
            WalletAdminError::BadRequest(_)
        ));
        // Nothing registered by the rejected calls.
        assert!(list_impl(&db).unwrap().is_empty());
    }

    #[test]
    fn p2s_rule_rejects_address_with_unparseable_script() {
        use ergo_ser::address::NetworkPrefix;
        let (_d, db) = temp_db();
        // A well-formed P2S address (valid base58 + checksum + network) whose
        // payload is NOT a parseable ErgoTree (`0x00` = v0 header, no body).
        // Scala's addressEncoder.fromString parses the script and 400s here; we
        // must too, rather than registering an un-decodable scan.
        let addr = ergo_ser::address::encode_p2s(NetworkPrefix::Mainnet, &[0x00]);
        assert!(
            matches!(
                p2s_rule_impl(&db, NetworkPrefix::Mainnet, &addr).unwrap_err(),
                WalletAdminError::BadRequest(_)
            ),
            "an unparseable P2S script must be rejected, not registered"
        );

        // A valid ErgoTree PREFIX followed by trailing bytes parses Ok but isn't
        // a whole tree — a real box's R1 is exact tree bytes, so it can't match.
        let mut prefix_plus = hex::decode(GEN_P2PK_TREE).unwrap();
        prefix_plus.push(0xFF);
        let trailing = ergo_ser::address::encode_p2s(NetworkPrefix::Mainnet, &prefix_plus);
        assert!(
            matches!(
                p2s_rule_impl(&db, NetworkPrefix::Mainnet, &trailing).unwrap_err(),
                WalletAdminError::BadRequest(_)
            ),
            "a P2S payload with trailing bytes after the tree must be rejected"
        );

        assert!(list_impl(&db).unwrap().is_empty(), "nothing registered");
    }

    // ----- RescanScanMatcher (scan participation in /wallet/rescan) -----

    /// `box_json` plus a single `assets` entry, so a `containsAsset` scan rule
    /// over `[token_fill; 32]` matches the box.
    fn box_json_with_asset(token_fill: u8) -> serde_json::Value {
        let mut j = box_json(1_000_000, 100, 0x77, 0);
        j["assets"] = serde_json::json!([
            { "tokenId": hex::encode([token_fill; 32]), "amount": 1u64 }
        ]);
        j
    }

    /// Serialize an `ErgoTransactionOutput` JSON body to its on-chain box
    /// bytes — exactly what the rescan replay hands the matcher.
    fn serialize_box_json(j: &serde_json::Value) -> Vec<u8> {
        let parsed: ergo_rest_json::types::ScalaErgoBoxInput =
            serde_json::from_value(j.clone()).unwrap();
        let candidate = ergo_rest_json::decode::decode_output(&parsed.output).unwrap();
        let b = ergo_ser::ergo_box::ErgoBox {
            candidate,
            transaction_id: ergo_primitives::digest::ModifierId::from_bytes(id_from_hex(
                &parsed.transaction_id,
            )),
            index: parsed.index,
        };
        ergo_ser::ergo_box::serialize_ergo_box(&b).unwrap()
    }

    #[test]
    fn rescan_matcher_routes_serialized_boxes_through_the_registry() {
        use crate::wallet::scan::ScanRescanMatcher;
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap(); // scan 11: containsAsset [0x11;32]

        let matcher = build_rescan_matcher(&db)
            .unwrap()
            .expect("≥1 scan ⇒ matcher built");

        // A box carrying token 0x11 matches scan 11; a no-asset box matches
        // nothing. The result is one entry per input box, in the same order —
        // the contract `rescan_full_rebuild` relies on.
        let hit = serialize_box_json(&box_json_with_asset(0x11));
        let miss = serialize_box_json(&box_json(5, 100, 0x77, 0));
        let out = matcher
            .match_boxes(&[hit.as_slice(), miss.as_slice()])
            .unwrap();
        assert_eq!(out, vec![vec![11u16], vec![]]);
    }

    #[test]
    fn rescan_matcher_errors_on_unparseable_box() {
        use crate::wallet::scan::ScanRescanMatcher;
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap();
        let matcher = build_rescan_matcher(&db).unwrap().unwrap();

        // Garbage bytes can't be a box: abort the rescan rather than silently
        // dropping a scan match.
        let good = serialize_box_json(&box_json_with_asset(0x11));
        let bad: &[u8] = &[0xFF, 0xFF, 0xFF];
        let out = matcher.match_boxes(&[bad, good.as_slice()]);
        assert!(out.is_err());
    }

    fn set_embedded_scan_id(db: &redb::Database, key: u16, embedded_id: u16) {
        let txn = db.begin_write().unwrap();
        let raw = {
            let table = txn.open_table(WALLET_SCANS).unwrap();
            let value = table.get(key).unwrap().unwrap();
            let raw = value.value().to_vec();
            raw
        };
        let mut value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        value["scanId"] = serde_json::json!(embedded_id);
        txn.open_table(WALLET_SCANS)
            .unwrap()
            .insert(key, serde_json::to_vec(&value).unwrap())
            .unwrap();
        txn.commit().unwrap();
    }

    #[test]
    fn rescan_matcher_rejects_unparseable_box_and_invalidates_rescan() {
        use crate::wallet::scan::{
            OwnedBlockOutput, RescanBlock, RescanTx, ScanRescanMatcher, WalletScanService,
        };
        use std::sync::Arc;

        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap();
        let matcher = build_rescan_matcher(&db).unwrap().unwrap();
        let bad: &[u8] = &[0xFF, 0xFF, 0xFF];

        assert!(matcher.match_boxes(&[bad]).is_err());

        let block = RescanBlock {
            block_id: [0xE1; 32],
            txs: vec![RescanTx {
                tx_id: [0x01; 32],
                inputs: vec![],
                outputs: vec![OwnedBlockOutput {
                    box_id: [0xA1; 32],
                    output_index: 0,
                    ergo_tree_bytes: vec![0x00],
                    value: 1_000_000,
                    assets: vec![],
                    miner_reward_pubkey: None,
                    box_bytes: bad.to_vec(),
                }],
            }],
        };
        let db = Arc::new(db);
        let store = crate::wallet::RedbWalletStore::new(db.clone());
        let read_block = move |h: u32| -> Result<
            Option<RescanBlock>,
            crate::wallet::scan::RescanReadError,
        > { Ok((h == 1).then_some(block.clone())) };

        let result = WalletScanService::rescan_full_rebuild_store(
            &store,
            std::collections::BTreeSet::new(),
            std::collections::BTreeMap::new(),
            0,
            1,
            read_block,
            || Ok(1),
            || false,
            Some(&matcher),
        );

        assert!(result.is_err());
        let txn = redb::ReadableDatabase::begin_read(db.as_ref()).unwrap();
        let table = txn
            .open_table(crate::wallet::tables::WALLET_SCAN_INVALIDATED)
            .unwrap();
        assert_eq!(
            table.get(()).unwrap().map(|value| value.value()),
            Some(true)
        );
    }

    #[test]
    fn build_rescan_matcher_errors_on_unreadable_registry() {
        // A corrupt WALLET_SCANS row makes load_registry fail. build_rescan_matcher
        // must surface that as Err (not collapse to Ok(None)) so the rescan command
        // refuses rather than clearing WALLET_SCAN_INVALIDATED without rebuilding.
        let (_d, db) = temp_db();
        {
            let w = db.begin_write().unwrap();
            w.open_table(WALLET_SCANS)
                .unwrap()
                .insert(11u16, vec![0xFFu8, 0x00])
                .unwrap();
            w.commit().unwrap();
        }
        assert!(build_rescan_matcher(&db).is_err());
    }

    #[test]
    fn build_rescan_matcher_rejects_key_payload_id_mismatch() {
        let (_dir, db) = temp_db();
        assert_eq!(register_impl(&db, req("a", 0x11)).unwrap(), 11);
        set_embedded_scan_id(&db, 11, 12);
        let error = build_rescan_matcher(&db).err().unwrap();
        assert!(error.to_string().contains("does not match embedded scanId"));
    }

    #[test]
    fn build_rescan_matcher_rejects_duplicate_embedded_scan_ids() {
        let (_dir, db) = temp_db();
        assert_eq!(register_impl(&db, req("a", 0x11)).unwrap(), 11);
        assert_eq!(register_impl(&db, req("b", 0x22)).unwrap(), 12);
        set_embedded_scan_id(&db, 11, 11);
        set_embedded_scan_id(&db, 12, 11);
        let error = build_rescan_matcher(&db).err().unwrap();
        assert!(error.to_string().contains("duplicate embedded scan id"));
    }

    #[test]
    fn build_rescan_matcher_rejects_reserved_embedded_ids() {
        for reserved_id in [9u16, 10u16] {
            let (_dir, db) = temp_db();
            assert_eq!(register_impl(&db, req("reserved", 0x11)).unwrap(), 11);
            set_embedded_scan_id(&db, 11, reserved_id);
            let error = build_rescan_matcher(&db).err().unwrap();
            assert!(error.to_string().contains("reserved or invalid scan id"));
        }
    }

    #[test]
    fn build_rescan_matcher_rejects_invalid_tracking_rule() {
        let (_dir, db) = temp_db();
        assert_eq!(register_impl(&db, req("invalid", 0x11)).unwrap(), 11);
        let txn = db.begin_write().unwrap();
        let mut value: serde_json::Value = {
            let raw = txn
                .open_table(WALLET_SCANS)
                .unwrap()
                .get(11)
                .unwrap()
                .unwrap()
                .value()
                .to_vec();
            serde_json::from_slice(&raw).unwrap()
        };
        value["trackingRule"] = serde_json::json!({
            "predicate": "equals",
            "value": "00"
        });
        txn.open_table(WALLET_SCANS)
            .unwrap()
            .insert(11, serde_json::to_vec(&value).unwrap())
            .unwrap();
        txn.commit().unwrap();

        let store = RedbWalletStore::new(Arc::new(db));
        let error = build_rescan_matcher_from_store(&store).err().unwrap();
        assert!(error.to_string().contains("invalid tracking rule"));
    }

    #[test]
    fn build_rescan_matcher_is_none_without_scans() {
        let (_d, db) = temp_db();
        assert!(
            build_rescan_matcher(&db).unwrap().is_none(),
            "a node with no registered scans does no scan rescan"
        );
    }

    #[test]
    fn scan_mutation_guard_rejects_during_rebuild() {
        let coordinator = RescanCoordinator::new();
        // Guard passes when no rebuild is in flight...
        assert!(reject_during_scan_rebuild(&coordinator).is_ok());
        // ...and rejects scan mutations while a rebuild snapshot is live.
        coordinator.set_scan_rebuild_for_test(true);
        let gated = reject_during_scan_rebuild(&coordinator);
        assert!(
            matches!(gated, Err(WalletAdminError::BadRequest(_))),
            "scan mutation must be rejected during rebuild, got {gated:?}"
        );
    }

    // ----- transactionsByScanId (scan-tx reads) -----

    fn put_scan_tx(
        db: &redb::Database,
        height: u32,
        tx_fill: u8,
        scan_ids: Vec<u16>,
        created_fill: Option<u8>,
        spent_fill: Option<u8>,
    ) {
        let rec = ScanTxRecord {
            tx_id: [tx_fill; 32],
            block_height: height,
            block_id: [0xE0; 32],
            scan_ids,
            created: created_fill.map(|f| vec![[f; 32]]).unwrap_or_default(),
            spent: spent_fill.map(|f| vec![[f; 32]]).unwrap_or_default(),
        };
        let w = db.begin_write().unwrap();
        {
            let mut t = w.open_table(WALLET_SCAN_TXS).unwrap();
            t.insert(
                wallet_tx_key(height, &[tx_fill; 32]),
                bincode::serialize(&rec).unwrap(),
            )
            .unwrap();
        }
        w.commit().unwrap();
    }

    fn page(offset: u32, limit: u32) -> ergo_wallet_protocol::scala::types::Page {
        ergo_wallet_protocol::scala::types::Page { offset, limit }
    }

    #[test]
    fn scan_transactions_filters_by_membership_and_renders_entries() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap(); // 11
        register_impl(&db, req("b", 0x22)).unwrap(); // 12
        put_scan_tx(&db, 100, 0x01, vec![11], Some(0xA1), None);
        put_scan_tx(&db, 101, 0x02, vec![11, 12], None, Some(0xA1));
        put_scan_tx(&db, 102, 0x03, vec![12], Some(0xB1), None);

        let p = scan_transactions_impl(&db, 11, page(0, 50), &(0..=u32::MAX)).unwrap();
        assert_eq!(p.total, 2, "txs tagged with 11 only");
        assert_eq!(p.items.len(), 2);
        assert_eq!(p.items[0].tx_id, hex::encode([0x01u8; 32]));
        assert_eq!(p.items[0].block_height, 100);
        assert_eq!(p.items[0].block_id, hex::encode([0xE0u8; 32]));
        assert_eq!(p.items[0].wallet_outputs, vec![hex::encode([0xA1u8; 32])]);
        assert!(p.items[0].wallet_inputs.is_empty());
        assert_eq!(p.items[0].scan_ids, vec![11]);
        assert_eq!(p.items[1].tx_id, hex::encode([0x02u8; 32]));
        assert_eq!(p.items[1].scan_ids, vec![11, 12]);
        assert_eq!(p.items[1].wallet_inputs, vec![hex::encode([0xA1u8; 32])]);

        // Pagination applies AFTER the membership filter.
        let p = scan_transactions_impl(&db, 11, page(1, 50), &(0..=u32::MAX)).unwrap();
        assert_eq!(p.total, 2);
        assert_eq!(p.items.len(), 1);
        assert_eq!(p.items[0].tx_id, hex::encode([0x02u8; 32]));

        // The discriminating case: scan 12 matches tx2 (table position 2) and
        // tx3 (position 3). offset=1 over the FILTERED set yields exactly
        // [tx3]; a paginate-then-filter bug would yield [tx2, tx3] (offset
        // consumed by non-matching tx1 instead).
        let p = scan_transactions_impl(&db, 12, page(1, 50), &(0..=u32::MAX)).unwrap();
        assert_eq!(p.total, 2);
        assert_eq!(p.items.len(), 1);
        assert_eq!(p.items[0].tx_id, hex::encode([0x03u8; 32]));
    }

    #[test]
    fn scan_transactions_outside_the_heights_are_neither_listed_nor_counted() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap(); // 11
        for (height, tx) in [(100, 1), (101, 2), (102, 3)] {
            put_scan_tx(&db, height, tx, vec![11], Some(0xA0 + tx), None);
        }
        let heights = |p: ergo_wallet_protocol::scala::types::WalletTransactionsPage| {
            let listed: Vec<_> = p.items.iter().map(|tx| tx.block_height).collect();
            (p.total, listed)
        };
        let read = |page, range| heights(scan_transactions_impl(&db, 11, page, &range).unwrap());
        assert_eq!(read(page(0, 50), 101..=101), (1, vec![101]));
        assert_eq!(read(page(1, 50), 101..=500), (2, vec![102]));
    }

    #[test]
    fn scan_transactions_hides_unregistered_user_scans() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap(); // 11
        put_scan_tx(&db, 100, 0x01, vec![11], Some(0xA1), None);

        // Registered: visible.
        assert_eq!(
            scan_transactions_impl(&db, 11, page(0, 50), &(0..=u32::MAX))
                .unwrap()
                .total,
            1
        );

        // Deregistered: rows linger but reads hide them (hide-on-read parity
        // with the box endpoints).
        deregister_impl(&db, 11).unwrap();
        let p = scan_transactions_impl(&db, 11, page(0, 50), &(0..=u32::MAX)).unwrap();
        assert_eq!(p.total, 0);
        assert!(p.items.is_empty());

        // Never-registered user id is empty.
        assert_eq!(
            scan_transactions_impl(&db, 99, page(0, 50), &(0..=u32::MAX))
                .unwrap()
                .total,
            0
        );
        // Reserved ids read through their empty reserved projection.
        assert_eq!(
            scan_transactions_impl(&db, 9, page(0, 50), &(0..=u32::MAX))
                .unwrap()
                .total,
            0
        );
        assert_eq!(
            scan_transactions_impl(&db, 10, page(0, 50), &(0..=u32::MAX))
                .unwrap()
                .total,
            0
        );
    }

    #[test]
    fn read_hides_boxes_of_unregistered_or_deregistered_scan() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap(); // scan 11
        put_tracked_box(&db, 11, 0xA1, 100, 1_000_000, false);
        // While registered, the box is visible.
        assert_eq!(
            read_scan_boxes(&db, Some(110), 11, false, &filter(), None)
                .unwrap()
                .len(),
            1
        );

        // Deregister 11. Its tracked rows linger in WALLET_SCAN_BOXES (we don't
        // purge on deregister), but reads must not surface them.
        deregister_impl(&db, 11).unwrap();
        assert!(read_scan_boxes(&db, Some(110), 11, false, &filter(), None)
            .unwrap()
            .is_empty());

        // A user-range id that was never registered also returns nothing, even
        // with rows seeded directly.
        put_tracked_box(&db, 12, 0xB1, 100, 5, false);
        assert!(read_scan_boxes(&db, Some(110), 12, false, &filter(), None)
            .unwrap()
            .is_empty());
    }

    fn scan_tx_records(db: &redb::Database) -> Vec<ScanTxRecord> {
        let read = redb::ReadableDatabase::begin_read(db).unwrap();
        let t = read.open_table(WALLET_SCAN_TXS).unwrap();
        t.iter()
            .unwrap()
            .map(|e| {
                let (_, v) = e.unwrap();
                bincode::deserialize::<ScanTxRecord>(&v.value()).unwrap()
            })
            .collect()
    }

    #[test]
    fn deregister_strips_scan_id_from_tx_tags_and_deletes_emptied_records() {
        let (_d, db) = temp_db();
        register_impl(&db, req("a", 0x11)).unwrap(); // 11
        register_impl(&db, req("b", 0x22)).unwrap(); // 12
        put_scan_tx(&db, 100, 0x01, vec![11], Some(0xA1), None); // 11 only
        put_scan_tx(&db, 101, 0x02, vec![11, 12], None, Some(0xA1)); // shared
        put_scan_tx(&db, 102, 0x03, vec![12], Some(0xB1), None); // 12 only

        deregister_impl(&db, 11).unwrap();

        let recs = scan_tx_records(&db);
        // The 11-only record is deleted; the shared record drops 11; 12-only stays.
        assert_eq!(recs.len(), 2, "the 11-only tag record was deleted");
        assert!(
            !recs.iter().any(|r| r.tx_id == [0x01; 32]),
            "11-only record removed"
        );
        let shared = recs.iter().find(|r| r.tx_id == [0x02; 32]).unwrap();
        assert_eq!(
            shared.scan_ids,
            vec![12],
            "11 stripped from the shared record"
        );
        let only12 = recs.iter().find(|r| r.tx_id == [0x03; 32]).unwrap();
        assert_eq!(only12.scan_ids, vec![12], "12-only record untouched");
    }
}

#[cfg(test)]
mod reserved_scan_read_tests {
    use super::*;
    use crate::wallet::tables::{WALLET_BOXES, WALLET_BOX_BYTES};
    use crate::wallet::types::{BoxProvenance, BoxStatus, WalletBox};

    fn temp_db() -> (tempfile::TempDir, redb::Database) {
        let dir = tempfile::tempdir().unwrap();
        let db = redb::Database::create(dir.path().join("wallet.redb")).unwrap();
        (dir, db)
    }

    fn filter() -> ScanBoxFilter {
        ScanBoxFilter {
            min_confirmations: 0,
            max_confirmations: -1,
            min_inclusion_height: 0,
            max_inclusion_height: -1,
            limit: 500,
            offset: 0,
        }
    }

    fn put_wallet_box(
        db: &redb::Database,
        box_id: [u8; 32],
        value: u64,
        height: u32,
        status: BoxStatus,
        provenance: BoxProvenance,
    ) {
        let wb = WalletBox {
            box_id,
            creation_tx_id: [0u8; 32],
            creation_output_index: 0,
            creation_height: height,
            value,
            assets: Vec::new(),
            status,
            provenance,
        };
        let w = db.begin_write().unwrap();
        {
            w.open_table(WALLET_BOXES)
                .unwrap()
                .insert(box_id, bincode::serialize(&wb).unwrap())
                .unwrap();
            w.open_table(WALLET_BOX_BYTES)
                .unwrap()
                .insert(box_id, vec![box_id[0], 0xAA])
                .unwrap();
        }
        w.commit().unwrap();
    }

    #[test]
    fn reserved_id_reads_bridge_wallet_boxes() {
        let (_d, db) = temp_db();
        put_wallet_box(
            &db,
            [0x91; 32],
            1_000,
            100,
            BoxStatus::Immature { matures_at: 820 },
            BoxProvenance::MinerReward,
        );
        put_wallet_box(
            &db,
            [0x92; 32],
            2_000,
            101,
            BoxStatus::Spent {
                spent_in_tx: [9; 32],
                spent_at: 150,
            },
            BoxProvenance::MinerReward,
        );
        put_wallet_box(
            &db,
            [0xA1; 32],
            3_000,
            102,
            BoxStatus::Confirmed,
            BoxProvenance::Owned,
        );

        let mining_unspent =
            read_scan_boxes(&db, Some(200), MINING_SCAN_ID, false, &filter(), None).unwrap();
        assert_eq!(mining_unspent.len(), 1);
        assert_eq!(mining_unspent[0].box_id, hex::encode([0x91; 32]));
        assert_eq!(mining_unspent[0].value, 1_000);
        assert_eq!(mining_unspent[0].inclusion_height, Some(100));
        assert_eq!(mining_unspent[0].confirmations_num, Some(100));
        assert!(!mining_unspent[0].spent);
        assert_eq!(mining_unspent[0].bytes, hex::encode([0x91u8, 0xAA]));

        let mining_spent =
            read_scan_boxes(&db, Some(200), MINING_SCAN_ID, true, &filter(), None).unwrap();
        assert_eq!(mining_spent.len(), 1);
        assert_eq!(mining_spent[0].box_id, hex::encode([0x92; 32]));
        assert!(mining_spent[0].spent);

        let payments_unspent =
            read_scan_boxes(&db, Some(200), PAYMENTS_SCAN_ID, false, &filter(), None).unwrap();
        assert_eq!(payments_unspent.len(), 1);
        assert_eq!(payments_unspent[0].box_id, hex::encode([0xA1; 32]));
        assert_eq!(payments_unspent[0].value, 3_000);
        assert!(
            read_scan_boxes(&db, Some(200), PAYMENTS_SCAN_ID, true, &filter(), None)
                .unwrap()
                .is_empty()
        );

        let page = ergo_wallet_protocol::scala::types::Page {
            offset: 0,
            limit: 50,
        };
        assert_eq!(
            scan_transactions_impl(&db, MINING_SCAN_ID, page, &(0..=u32::MAX))
                .unwrap()
                .total,
            0
        );
        assert_eq!(
            scan_transactions_impl(&db, PAYMENTS_SCAN_ID, page, &(0..=u32::MAX))
                .unwrap()
                .total,
            0
        );
    }

    #[test]
    fn discovered_reserved_boxes_have_unknown_inclusion_and_skip_height_filters() {
        let (_dir, db) = temp_db();
        for (scan, provenance) in [
            (MINING_SCAN_ID, BoxProvenance::MinerReward),
            (PAYMENTS_SCAN_ID, BoxProvenance::Owned),
        ] {
            let id = [scan as u8; 32];
            put_wallet_box(&db, id, 1_000_000, 1000, BoxStatus::Confirmed, provenance);
            let txn = db.begin_write().unwrap();
            txn.open_table(crate::wallet::tables::WALLET_DISCOVERED_BOXES)
                .unwrap()
                .insert(id, 1)
                .unwrap();
            txn.commit().unwrap();
            let mut f = filter();
            f.min_inclusion_height = 2000;
            f.max_inclusion_height = 3000;
            f.min_confirmations = 50;
            f.max_confirmations = 100;
            let rows = read_scan_boxes(&db, Some(1001), scan, false, &f, None).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].inclusion_height, None);
            assert_eq!(rows[0].confirmations_num, None);
            // Removing only the discovery marker restores normal filtering.
            let txn = db.begin_write().unwrap();
            txn.open_table(crate::wallet::tables::WALLET_DISCOVERED_BOXES)
                .unwrap()
                .remove(id)
                .unwrap();
            txn.commit().unwrap();
            assert!(read_scan_boxes(&db, Some(1001), scan, false, &f, None)
                .unwrap()
                .is_empty());
        }
    }

    // ----- reserved-id off-chain (mempool) overlay -----

    use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};

    /// A fixed pool with an optional pending spend.
    struct FakePool {
        outputs:
            std::sync::Arc<std::collections::HashMap<ergo_primitives::digest::Digest32, ErgoBox>>,
        spent: Option<ergo_primitives::digest::Digest32>,
    }
    impl MempoolOverlay for FakePool {
        fn is_spent_by_pool(&self, box_id: &ergo_primitives::digest::Digest32) -> bool {
            self.spent.as_ref() == Some(box_id)
        }
        fn pool_spending_tx(
            &self,
            _box_id: &ergo_primitives::digest::Digest32,
        ) -> Option<ergo_primitives::digest::Digest32> {
            None
        }
        fn pool_outputs(
            &self,
        ) -> std::sync::Arc<std::collections::HashMap<ergo_primitives::digest::Digest32, ErgoBox>>
        {
            self.outputs.clone()
        }
    }

    fn pool_of(b: ErgoBox) -> FakePool {
        let id = b.box_id().unwrap();
        let mut outputs = std::collections::HashMap::new();
        outputs.insert(id, b);
        FakePool {
            outputs: std::sync::Arc::new(outputs),
            spent: None,
        }
    }

    /// Build a pool `ErgoBox` whose ErgoTree is exactly `tree_bytes`
    /// (round-trips through parse → re-serialize in `ErgoBoxCandidate::new`).
    fn pool_box_from_tree(tree_bytes: &[u8], value: u64) -> ErgoBox {
        use ergo_ser::register::AdditionalRegisters;
        let mut r = ergo_primitives::reader::VlqReader::new(tree_bytes);
        let tree = ergo_ser::ergo_tree::read_ergo_tree(&mut r).unwrap();
        let cand =
            ErgoBoxCandidate::new(value, tree, 1, vec![], AdditionalRegisters::empty()).unwrap();
        ErgoBox {
            candidate: cand,
            transaction_id: ergo_primitives::digest::ModifierId::from_bytes([7u8; 32]),
            index: 0,
        }
    }

    fn track_pubkey(db: &redb::Database, idx: u64, pk: [u8; 33]) {
        use crate::wallet::tables::{tracked_pubkey_key, WALLET_TRACKED_PUBKEYS};
        use crate::wallet::types::TrackedPubkeyMeta;
        let meta = TrackedPubkeyMeta {
            derivation_path: Vec::new(),
            derivation_path_label: String::new(),
            added_at_height: 0,
        };
        let w = db.begin_write().unwrap();
        {
            let mut t = w.open_table(WALLET_TRACKED_PUBKEYS).unwrap();
            t.insert(
                tracked_pubkey_key(idx, &pk),
                bincode::serialize(&meta).unwrap(),
            )
            .unwrap();
        }
        w.commit().unwrap();
    }

    fn tracked_pk() -> [u8; 33] {
        hex::decode("0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2")
            .unwrap()
            .try_into()
            .unwrap()
    }

    #[test]
    fn selected_ids_follow_request_order_and_default_unspent_visibility() {
        let (_dir, db) = temp_db();
        let spent = BoxStatus::Spent {
            spent_in_tx: [7; 32],
            spent_at: 9,
        };
        for (id, height, status, provenance) in [
            (0xab, 0, BoxStatus::Confirmed, BoxProvenance::Owned),
            (0xcd, 9, BoxStatus::Confirmed, BoxProvenance::MinerReward),
            (3, 0, spent, BoxProvenance::Owned),
            (
                4,
                0,
                BoxStatus::Immature { matures_at: 720 },
                BoxProvenance::MinerReward,
            ),
            (
                5,
                0,
                BoxStatus::Confirmed,
                BoxProvenance::Custom { scan_id: 11 },
            ),
            (6, 1, BoxStatus::Confirmed, BoxProvenance::Owned),
        ] {
            put_wallet_box(&db, [id; 32], u64::from(id), height, status, provenance);
        }
        // The default tip is zero. The discovered box has unknown height
        // and remains visible, while a known positive height is filtered out.
        let txn = db.begin_write().unwrap();
        txn.open_table(WALLET_DISCOVERED_BOXES)
            .unwrap()
            .insert([0xcd; 32], 1)
            .unwrap();
        txn.open_table(WALLET_BOX_BYTES)
            .unwrap()
            .remove([0xab; 32])
            .unwrap();
        txn.commit().unwrap();
        let read = crate::wallet::WalletStore::read(&db).unwrap();
        let id = |n: u8| hex::encode([n; 32]);
        let rows = selected_boxes(read.as_ref(), &[id(0xcd), id(0xab)]).unwrap();
        assert_eq!(rows[0].box_id, id(0xcd));
        assert_eq!(rows[0].scans, [MINING_SCAN_ID]);
        assert_eq!(rows[0].bytes, "cdaa");
        assert_eq!(rows[0].inclusion_height, None);
        assert_eq!(rows[1].box_id, id(0xab));
        assert_eq!(rows[1].scans, [PAYMENTS_SCAN_ID]);
        assert!(rows[1].origin.is_some());
        for invalid in [
            id(3),
            id(4),
            id(5),
            id(6),
            id(7),
            id(0xab),
            id(0xcd).to_uppercase(),
            "zz".into(),
        ] {
            assert!(matches!(
                selected_boxes(read.as_ref(), &[id(0xab), invalid]),
                Err(WalletAdminError::BoxNotFound)
            ));
        }
    }

    #[test]
    fn wallet_view_merges_both_provenances_before_paginating() {
        let (_d, db) = temp_db();
        let pk = tracked_pk();
        track_pubkey(&db, 0, pk);
        let tree = ergo_ser::address::build_p2pk_tree_bytes(&pk).unwrap();
        let mut pool = pool_of(pool_box_from_tree(&tree, 4_000_000));
        pool.spent = Some(ergo_primitives::digest::Digest32::from_bytes([2; 32]));
        let spent = BoxStatus::Spent {
            spent_in_tx: [0xaa; 32],
            spent_at: 6,
        };
        for (i, status, provenance) in [
            (
                1,
                BoxStatus::Immature { matures_at: 700 },
                BoxProvenance::MinerReward,
            ),
            (2, BoxStatus::Confirmed, BoxProvenance::Owned),
            (3, spent, BoxProvenance::MinerReward),
            (4, BoxStatus::Confirmed, BoxProvenance::MinerReward),
            (5, spent, BoxProvenance::Owned),
            (
                6,
                BoxStatus::Confirmed,
                BoxProvenance::Custom { scan_id: 11 },
            ),
        ] {
            put_wallet_box(&db, [i; 32], u64::from(i), u32::from(i), status, provenance);
        }
        let query = |unspent_only, f: &ScanBoxFilter| {
            read_owned_boxes(
                &db,
                Some(7),
                OwnedView::Wallet { unspent_only },
                f,
                Some(&pool),
            )
            .unwrap()
        };
        let mut f = filter();
        let all = query(false, &f);
        assert_eq!(
            all.iter().map(|b| b.value).collect::<Vec<_>>(),
            [2, 3, 4, 5]
        );
        assert_eq!(all[0].scans, [PAYMENTS_SCAN_ID]);
        assert_eq!(all[1].scans, [MINING_SCAN_ID]);
        assert!(all[1].spent && all[3].spent);
        assert_eq!(query(true, &f).len(), 2);
        f.min_confirmations = -1;
        let unspent = query(true, &f);
        assert_eq!(unspent.len(), 2);
        assert!(!unspent[0].onchain);
        assert_eq!(unspent[1].value, 4);
        f.offset = 1;
        f.limit = 2;
        let page = query(false, &f);
        assert_eq!(page.iter().map(|b| b.value).collect::<Vec<_>>(), [2, 3]);
    }

    #[test]
    fn reserved_payments_overlay_includes_owned_pool_box() {
        let (_d, db) = temp_db();
        let pk = tracked_pk();
        track_pubkey(&db, 0, pk);
        let tree = ergo_ser::address::build_p2pk_tree_bytes(&pk).unwrap();
        let pbox = pool_box_from_tree(&tree, 4_000_000);
        let pid = pbox.box_id().unwrap();
        let pool = pool_of(pbox);
        let mut f = filter();
        f.min_confirmations = -1;
        let r = read_scan_boxes(&db, Some(200), PAYMENTS_SCAN_ID, false, &f, Some(&pool)).unwrap();
        assert_eq!(r.len(), 1, "Owned pool box surfaces under payments (10)");
        assert_eq!(r[0].box_id, hex::encode(pid.as_bytes()));
        assert_eq!(r[0].inclusion_height, None);
        assert_eq!(r[0].confirmations_num, None);
        assert_eq!(r[0].value, 4_000_000);

        // An Owned box must NOT appear under mining (9).
        let m = read_scan_boxes(&db, Some(200), MINING_SCAN_ID, false, &f, Some(&pool)).unwrap();
        assert!(m.is_empty(), "Owned box must not surface under mining (9)");
    }

    #[test]
    fn reserved_mining_overlay_includes_reward_pool_box() {
        let (_d, db) = temp_db();
        // Canonical mainnet miner-reward tree (54 bytes) with its embedded pk.
        let reward_tree = hex::decode(
            "100204a00b08cd0274e729bb6615cbda94d9d176a2f1525068f12b330e38bbbf387232797dfd891fea02d192a39a8cc7a70173007301",
        )
        .unwrap();
        let reward_pk: [u8; 33] =
            hex::decode("0274e729bb6615cbda94d9d176a2f1525068f12b330e38bbbf387232797dfd891f")
                .unwrap()
                .try_into()
                .unwrap();
        track_pubkey(&db, 0, reward_pk);
        let pbox = pool_box_from_tree(&reward_tree, 67_500_000_000);
        let pid = pbox.box_id().unwrap();
        let pool = pool_of(pbox);
        let mut f = filter();

        f.min_confirmations = -1;
        let r = read_scan_boxes(&db, Some(200), MINING_SCAN_ID, false, &f, Some(&pool)).unwrap();
        assert_eq!(r.len(), 1, "reward pool box surfaces under mining (9)");
        assert_eq!(r[0].box_id, hex::encode(pid.as_bytes()));
        assert_eq!(r[0].inclusion_height, None);

        // A reward box (wrapper tree, not a bare p2pk) must NOT appear under 10.
        let p = read_scan_boxes(&db, Some(200), PAYMENTS_SCAN_ID, false, &f, Some(&pool)).unwrap();
        assert!(
            p.is_empty(),
            "reward box must not surface under payments (10)"
        );
    }

    #[test]
    fn reserved_overlay_dedups_box_already_on_chain() {
        // A wallet box already in WALLET_BOXES (here Spent) must not be
        // re-surfaced off-chain from a stale pool snapshot, even though an
        // unspent reserved read filters the spent on-chain row out.
        let (_d, db) = temp_db();
        let pk = tracked_pk();
        track_pubkey(&db, 0, pk);
        let tree = ergo_ser::address::build_p2pk_tree_bytes(&pk).unwrap();
        let pbox = pool_box_from_tree(&tree, 4_000_000);
        let pid = pbox.box_id().unwrap();
        let mut id_arr = [0u8; 32];
        id_arr.copy_from_slice(pid.as_bytes());
        put_wallet_box(
            &db,
            id_arr,
            4_000_000,
            100,
            BoxStatus::Spent {
                spent_in_tx: [9u8; 32],
                spent_at: 105,
            },
            BoxProvenance::Owned,
        );
        let pool = pool_of(pbox);
        let mut f = filter();
        f.min_confirmations = -1;
        let r = read_scan_boxes(&db, Some(200), PAYMENTS_SCAN_ID, false, &f, Some(&pool)).unwrap();
        assert!(
            r.is_empty(),
            "a wallet box already on-chain must not re-appear off-chain under 10"
        );
    }

    /// A pool box shows every scan it will belong to once it is in a block, in
    /// the wallet's listing and in that of the registered scan.
    #[test]
    fn a_pool_box_shows_all_its_scans() {
        let (_d, db) = temp_db();
        let pk = tracked_pk();
        track_pubkey(&db, 0, pk);
        let network = ergo_ser::address::NetworkPrefix::Mainnet;
        let address = ergo_ser::address::encode_p2pk_from_pubkey(network, &pk).unwrap();
        assert_eq!(p2s_rule_impl(&db, network, &address).unwrap(), 11);
        let tree = ergo_ser::address::build_p2pk_tree_bytes(&pk).unwrap();
        let pool = pool_of(pool_box_from_tree(&tree, 4_000_000));
        let mut f = filter();
        f.min_confirmations = -1;
        for scan in [PAYMENTS_SCAN_ID, 11] {
            let rows = read_scan_boxes(&db, Some(200), scan, false, &f, Some(&pool)).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].scans, [PAYMENTS_SCAN_ID, 11], "listed by {scan}");
        }
    }

    #[test]
    fn reserved_overlay_gated_off_unless_unconfirmed() {
        let (_d, db) = temp_db();
        let pk = tracked_pk();
        track_pubkey(&db, 0, pk);
        let tree = ergo_ser::address::build_p2pk_tree_bytes(&pk).unwrap();
        let pool = pool_of(pool_box_from_tree(&tree, 4_000_000));
        let r = read_scan_boxes(
            &db,
            Some(200),
            PAYMENTS_SCAN_ID,
            false,
            &filter(),
            Some(&pool),
        )
        .unwrap();
        assert!(r.is_empty());
    }
}
