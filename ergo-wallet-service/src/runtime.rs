#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ergo_primitives::digest::ModifierId;
use thiserror::Error;

use crate::chain::{
    BlocksSinceRequest, BlocksSinceResponse, ChainBlock, ChainClient, ChainClientError,
    ChainCursor, CommittedTip,
};
use crate::wallet::scan::{
    RescanBlock, RescanReadError, RescanTx, ScannedBlock, WalletScanService,
};
use crate::wallet::{
    Balance, OwnedBlockOutput, RescanError, RescanState, WalletBox, WalletRead, WalletScanMatcher,
    WalletStore, WalletStoreError, WalletTransaction,
};

pub const DEFAULT_SYNC_BATCH: u32 = 256;
pub const MAX_SYNC_BATCH: u32 = 65_536;
pub const MAX_BLOCKS_PER_REQUEST: u32 = 1_024;
const MAX_STALE_TIP_RETRIES: usize = 3;

#[derive(Debug, Error)]
pub enum WalletServiceError {
    #[error("wallet store failure: {0}")]
    Store(#[from] WalletStoreError),
    #[error("chain client failure: {0}")]
    Chain(#[from] ChainClientError),
    #[error("wallet rescan failure: {0}")]
    Rescan(#[from] RescanError),
    #[error("invalid wallet request: {0}")]
    InvalidRequest(String),
    #[error("wallet rewind boundary is outside retained history: {0}")]
    RewindUnavailable(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletStatus {
    pub committed_tip: Option<CommittedTip>,
    pub wallet_height: u32,
    pub rescan_state: RescanState,
    pub scan_invalidated: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RescanRequest {
    pub from_height: u32,
    pub max_blocks: u32,
}

impl RescanRequest {
    pub fn new(from_height: u32, max_blocks: u32) -> Self {
        Self {
            from_height,
            max_blocks,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RescanReport {
    pub from_height: u32,
    pub to_height: u32,
    pub blocks_processed: u32,
    pub completed: bool,
    pub tip: CommittedTip,
}

#[derive(Clone)]
pub struct WalletService {
    store: Arc<dyn WalletStore>,
    chain: Arc<dyn ChainClient>,
}

pub type WalletRuntime = WalletService;
pub type WalletRuntimeError = WalletServiceError;
pub type WalletRuntimeStatus = WalletStatus;

/// One coherent snapshot of a wallet's keys and registered scans. Hold it
/// only while tracking changes are fenced (a rescan or a daemon sync pass).
/// No database read transaction is held while fetching or applying blocks.
pub struct BlockScanner {
    trees: BTreeSet<Vec<u8>>,
    pubkeys: BTreeMap<u64, [u8; 33]>,
    reward_keys: BTreeSet<[u8; 33]>,
    matcher: Option<WalletScanMatcher>,
}

impl BlockScanner {
    fn load(read: &dyn WalletRead, include_scans: bool) -> Result<Self, WalletServiceError> {
        let mut trees = BTreeSet::new();
        let mut pubkeys = BTreeMap::new();
        for (index, pubkey) in read.validated_tracked_pubkeys()? {
            let tree = ergo_ser::address::build_p2pk_tree_bytes(&pubkey).map_err(|error| {
                WalletServiceError::InvalidRequest(format!(
                    "tracked pubkey {index} cannot build a P2PK tree: {error:?}"
                ))
            })?;
            trees.insert(tree);
            pubkeys.insert(index, pubkey);
        }
        let matcher = include_scans
            .then(|| WalletScanMatcher::from_read(read))
            .transpose()?
            .filter(|matcher| !matcher.registry().is_empty());
        let reward_keys = pubkeys.values().copied().collect();
        Ok(Self {
            trees,
            pubkeys,
            reward_keys,
            matcher,
        })
    }

    /// Verify every output before filtering. Keep all input ids for spend
    /// detection, including in transactions with no relevant outputs.
    pub fn scan(&self, block: ChainBlock) -> Result<ScannedBlock, WalletServiceError> {
        convert_block(block, Some(self))
    }

    /// Apply the result of this scanner's matching pass in the caller's
    /// transaction. Only the caller decides when to publish the cursor.
    pub fn apply(
        &self,
        write: &mut dyn crate::wallet::WalletWrite,
        scanned: &ScannedBlock,
    ) -> Result<(), WalletStoreError> {
        write.apply_rescan_block(
            scanned.height,
            &self.trees,
            &self.pubkeys,
            &scanned.block,
            scanned.records.as_deref(),
        )
    }
}

impl WalletService {
    pub fn new(store: Arc<dyn WalletStore>, chain: Arc<dyn ChainClient>) -> Self {
        Self { store, chain }
    }

    pub fn store(&self) -> &Arc<dyn WalletStore> {
        &self.store
    }

    pub fn chain(&self) -> &Arc<dyn ChainClient> {
        &self.chain
    }

    /// Capture keys and scan rules together for a serialized sync pass.
    pub fn block_scanner(&self) -> Result<BlockScanner, WalletServiceError> {
        BlockScanner::load(self.store.read()?.as_ref(), true)
    }

    pub fn status(&self) -> Result<WalletStatus, WalletServiceError> {
        let read = self.store.read()?;
        let wallet_height = read.scan_cursor()?.map(|cursor| cursor.height).unwrap_or(0);
        let rescan_state = read.rescan_state()?;
        let scan_invalidated = read.scan_invalidated()?;
        let committed_tip = match self.chain.committed_tip() {
            Ok(tip) => Some(tip),
            Err(ChainClientError::Unsupported) => None,
            Err(error) => return Err(error.into()),
        };
        let error = match &rescan_state {
            RescanState::Idle if scan_invalidated => Some("scan_invalidated".to_string()),
            RescanState::Running { .. } => Some("rescan_running".to_string()),
            RescanState::Failed { reason, .. } => Some(format!("rescan_failed: {reason}")),
            RescanState::Idle => None,
        };
        Ok(WalletStatus {
            committed_tip,
            wallet_height,
            rescan_state,
            scan_invalidated,
            error,
        })
    }

    pub fn balance(&self) -> Result<Balance, WalletServiceError> {
        Ok(self.store.read()?.balance()?)
    }

    pub fn confirmed_balance(&self) -> Result<Balance, WalletServiceError> {
        let mut balance = self.balance()?;
        balance.immature_nano_ergs = 0;
        Ok(balance)
    }

    pub fn boxes(&self) -> Result<Vec<WalletBox>, WalletServiceError> {
        Ok(self.store.read()?.all_boxes()?)
    }

    pub fn confirmed_boxes(&self) -> Result<Vec<WalletBox>, WalletServiceError> {
        Ok(self.store.read()?.unspent_boxes()?)
    }

    pub fn box_by_id(&self, box_id: &[u8; 32]) -> Result<Option<WalletBox>, WalletServiceError> {
        Ok(self.store.read()?.box_by_id(box_id)?)
    }

    /// Watch-only read projection: by-id lookups never expose immature or
    /// spent boxes. The list counterpart is [`Self::confirmed_boxes`].
    pub fn confirmed_box_by_id(
        &self,
        box_id: &[u8; 32],
    ) -> Result<Option<WalletBox>, WalletServiceError> {
        Ok(self
            .store
            .read()?
            .box_by_id(box_id)?
            .filter(|wallet_box| matches!(wallet_box.status, crate::wallet::BoxStatus::Confirmed)))
    }

    /// Rewind wallet and scan state to a retained common ancestor. The next
    /// rescan starts at `ancestor.height + 1`; no full rebuild is performed.
    pub fn rewind_to_ancestor(
        &self,
        ancestor: crate::chain::ChainCursor,
    ) -> Result<(), WalletServiceError> {
        let read = self.store.read()?;
        let cursor = read.scan_cursor()?.ok_or_else(|| {
            WalletServiceError::RewindUnavailable("wallet cursor is missing".to_string())
        })?;
        if cursor.height < ancestor.height {
            return Err(WalletServiceError::RewindUnavailable(format!(
                "ancestor {} is ahead of wallet cursor {}",
                ancestor.height, cursor.height
            )));
        }
        if ancestor.height == 0 && ancestor.header_id != crate::chain::GENESIS_CURSOR_ID {
            return Err(WalletServiceError::RewindUnavailable(
                "genesis ancestor does not use the genesis cursor identity".to_string(),
            ));
        }
        if ancestor.height > 0 {
            let indexed = read.chain_index_header(ancestor.height)?;
            if indexed != Some(ancestor.header_id) {
                return Err(WalletServiceError::RewindUnavailable(format!(
                    "ancestor {ancestor_height} is not in the applied-header index",
                    ancestor_height = ancestor.height
                )));
            }
        }
        drop(read);
        let ancestor_header_id = (ancestor.height > 0).then_some(ancestor.header_id);
        let mut write = self.store.begin_write()?;
        write.rewind_to_ancestor(ancestor.height, ancestor_header_id.as_ref())?;
        write.commit()?;
        Ok(())
    }

    pub fn transactions(&self) -> Result<Vec<WalletTransaction>, WalletServiceError> {
        Ok(self.store.read()?.all_transactions()?)
    }

    pub fn transaction_by_id(
        &self,
        tx_id: &[u8; 32],
    ) -> Result<Option<WalletTransaction>, WalletServiceError> {
        Ok(self.store.read()?.transaction_by_id(tx_id)?)
    }

    pub fn rescan(
        &self,
        from_height: u32,
        max_blocks: u32,
    ) -> Result<RescanReport, WalletServiceError> {
        self.rescan_request(RescanRequest::new(from_height, max_blocks))
    }

    pub fn rescan_full(&self) -> Result<RescanReport, WalletServiceError> {
        self.rescan_to_tip(0)
    }

    pub fn rescan_to_tip(&self, from_height: u32) -> Result<RescanReport, WalletServiceError> {
        self.rescan_to_tip_with_cancellation(from_height, || false)
    }

    /// Run an engine-owned rescan. Every durable write remains conditional on
    /// this job owning its generation, including error and unwind invalidation.
    pub fn rescan_to_tip_owned<F, O>(
        &self,
        from_height: u32,
        is_cancelled: F,
        still_owns_generation: O,
    ) -> Result<RescanReport, WalletServiceError>
    where
        F: FnMut() -> bool,
        O: Fn() -> bool + Send + Sync + 'static,
    {
        let guarded = Self::new(
            generation_guarded_store(self.store.clone(), Arc::new(still_owns_generation)),
            self.chain.clone(),
        );
        guarded.rescan_to_tip_with_cancellation(from_height, is_cancelled)
    }

    pub fn rescan_to_tip_with_cancellation<F>(
        &self,
        from_height: u32,
        is_cancelled: F,
    ) -> Result<RescanReport, WalletServiceError>
    where
        F: FnMut() -> bool,
    {
        self.rescan_to_tip_bounded(from_height, DEFAULT_SYNC_BATCH, is_cancelled)
    }

    fn rescan_to_tip_bounded<F>(
        &self,
        from_height: u32,
        max_blocks: u32,
        mut is_cancelled: F,
    ) -> Result<RescanReport, WalletServiceError>
    where
        F: FnMut() -> bool,
    {
        self.validate_batch_size(max_blocks)?;
        let batch_size = max_blocks.min(DEFAULT_SYNC_BATCH);
        self.set_rescan_state_if_active(
            &RescanState::Running { from_height },
            from_height,
            &mut is_cancelled,
        )
        .map_err(|error| self.fail_rescan(from_height, error.into()))?;
        let initial_tip = match self.chain.committed_tip() {
            Ok(tip) => tip,
            Err(error) => return Err(self.fail_rescan(from_height, error.into())),
        };
        let next_height = initial_tip.height.saturating_add(1);
        if from_height > next_height {
            let error = WalletServiceError::InvalidRequest(format!(
                "rescan start {from_height} is ahead of committed tip {}",
                initial_tip.height
            ));
            return Err(self.fail_rescan(from_height, error));
        }
        if from_height == next_height {
            if let Err(error) =
                self.set_rescan_state_if_active(&RescanState::Idle, from_height, &mut is_cancelled)
            {
                return Err(self.fail_rescan(from_height, error.into()));
            }
            return Ok(RescanReport {
                from_height,
                to_height: initial_tip.height,
                blocks_processed: 0,
                completed: true,
                tip: initial_tip,
            });
        }
        if from_height == 0 {
            if let Err(error) = self.store.persist_scan_invalidation(true) {
                let _ = self.set_rescan_state(&RescanState::Failed {
                    height: from_height,
                    reason: error.to_string(),
                });
                return Err(error.into());
            }
        }
        let setup = (|| {
            let read = self.store.read()?;
            let cursor = Self::cursor_for_height(read.as_ref(), from_height.saturating_sub(1))?;
            let scanner = BlockScanner::load(read.as_ref(), from_height == 0)?;
            WalletScanService::validate_start_in(read.as_ref(), from_height)?;
            Ok::<_, WalletServiceError>((cursor, scanner))
        })();
        let (mut next_cursor, scanner) = match setup {
            Ok(setup) => setup,
            Err(error) => return Err(self.fail_rescan(from_height, error)),
        };
        let mut last_tip = initial_tip.clone();
        let mut pending = Vec::new().into_iter();
        let read_block = |height: u32| {
            if pending.len() == 0 {
                pending = self
                    .fetch_page(next_cursor.clone(), batch_size, &scanner)
                    .map_err(|source| RescanReadError::Chain { height, source })?
                    .into_iter();
            }
            let scanned = pending.next().ok_or(RescanReadError::Missing { height })?;
            next_cursor = ChainCursor {
                height,
                header_id: scanned.block.block_id,
            };
            Ok(scanned)
        };
        let read_tip = || {
            let tip = self
                .chain
                .committed_tip()
                .map_err(|source| RescanReadError::Chain {
                    height: last_tip.height,
                    source,
                })?;
            last_tip = tip.clone();
            Ok(tip)
        };
        // Running was published before fetching. The cursor already records
        // progress in every block commit, so a batch needs no extra write.
        let result = WalletScanService::replay(
            self.store.as_ref(),
            &scanner.trees,
            &scanner.pubkeys,
            from_height,
            initial_tip,
            read_block,
            read_tip,
            &mut is_cancelled,
            from_height == 0,
            batch_size,
            |_, _| Ok(()),
        );
        let processed = match result {
            Ok(processed) => processed,
            Err(error) => {
                return Err(self.fail_rescan(from_height, map_rescan_error(error)));
            }
        };
        let observed_tip = match self.chain.committed_tip() {
            Ok(tip) => tip,
            Err(error) => return Err(self.fail_rescan(from_height, error.into())),
        };
        if observed_tip != last_tip {
            let error = ChainClientError::stale_tip(last_tip, observed_tip);
            return Err(self.fail_rescan(from_height, WalletServiceError::Chain(error)));
        }
        if let Err(error) =
            self.set_rescan_state_if_active(&RescanState::Idle, from_height, &mut is_cancelled)
        {
            return Err(self.fail_rescan(from_height, error.into()));
        }
        Ok(RescanReport {
            from_height,
            to_height: observed_tip.height,
            blocks_processed: processed,
            completed: true,
            tip: observed_tip,
        })
    }

    fn fail_rescan(&self, from_height: u32, error: WalletServiceError) -> WalletServiceError {
        let height = rescan_error_height(&error, from_height);
        let _ = self.store.persist_scan_invalidation(true);
        let state_result = self.set_rescan_state(&RescanState::Failed {
            height,
            reason: error.to_string(),
        });
        state_result
            .err()
            .map_or(error, |state_error| state_error.into())
    }

    fn fetch_page(
        &self,
        cursor: ChainCursor,
        limit: u32,
        scanner: &BlockScanner,
    ) -> Result<Vec<ScannedBlock>, ChainClientError> {
        let request = BlocksSinceRequest {
            cursor: cursor.clone(),
            limit: limit.min(MAX_BLOCKS_PER_REQUEST),
        };
        // A committed block can invalidate a coherent page while it is being
        // read. Nothing from that page has been applied, so retry the same
        // cursor. Bound the retries so cancellation and failures still return.
        let mut retries = 0;
        let response = loop {
            match self.chain.blocks_since(request.clone()) {
                Err(ChainClientError::StaleTip { .. }) if retries < MAX_STALE_TIP_RETRIES => {
                    retries += 1;
                }
                result => break result?,
            }
        };
        let forward = match response {
            BlocksSinceResponse::Forward(forward) => forward,
            BlocksSinceResponse::Ancestor(ancestor) => {
                return Err(ChainClientError::Failure(format!(
                    "chain reorged before wallet rescan height {}; ancestor is {}",
                    cursor.height.saturating_add(1),
                    ancestor.ancestor.height
                )));
            }
            BlocksSinceResponse::Pruned(pruned) => {
                return Err(ChainClientError::Failure(format!(
                    "wallet rescan height {} is below pruned floor {}",
                    cursor.height.saturating_add(1),
                    pruned.minimum_height
                )));
            }
        };
        if forward.blocks.is_empty() {
            return Err(ChainClientError::Failure(format!(
                "chain returned no blocks after cursor height {}",
                cursor.height
            )));
        }
        if forward.blocks.len() > limit.min(MAX_BLOCKS_PER_REQUEST) as usize {
            return Err(ChainClientError::Failure(
                "chain returned more blocks than requested".to_string(),
            ));
        }
        let mut expected_height = cursor.height.saturating_add(1);
        let mut expected_parent = (cursor.height > 0).then_some(cursor.header_id);
        let mut page = Vec::with_capacity(forward.blocks.len());
        for block in forward.blocks {
            if block.height != expected_height {
                return Err(ChainClientError::Failure(format!(
                    "chain returned height {} while wallet rescan expected {expected_height}",
                    block.height
                )));
            }
            if expected_parent.is_some_and(|parent| block.parent_id != parent) {
                return Err(ChainClientError::Failure(format!(
                    "chain parent mismatch at wallet rescan height {expected_height}"
                )));
            }
            expected_parent = Some(block.block_id);
            expected_height = expected_height.saturating_add(1);
            page.push(
                scanner
                    .scan(block)
                    .map_err(|error| ChainClientError::Failure(error.to_string()))?,
            );
        }
        Ok(page)
    }

    pub fn rescan_request(
        &self,
        request: RescanRequest,
    ) -> Result<RescanReport, WalletServiceError> {
        self.validate_batch_size(request.max_blocks)?;
        self.rescan_from(request.from_height, request.max_blocks)
    }

    pub fn sync_default(&self) -> Result<RescanReport, WalletServiceError> {
        self.sync(DEFAULT_SYNC_BATCH)
    }

    pub fn sync(&self, max_blocks: u32) -> Result<RescanReport, WalletServiceError> {
        self.validate_batch_size(max_blocks)?;
        let read = self.store.read()?;
        let cursor = read.scan_cursor()?;
        let invalidated = read.scan_invalidated()?;
        let tip = self.chain.committed_tip()?;
        if let Some(cursor) = cursor {
            if cursor.height > tip.height {
                return Err(WalletServiceError::InvalidRequest(format!(
                    "wallet cursor {} is ahead of committed tip {}",
                    cursor.height, tip.height
                )));
            }
        }
        let from_height = match (invalidated, cursor) {
            (true, _) | (_, None) => 0,
            (false, Some(cursor)) => cursor.height.saturating_add(1),
        };
        // An idle sync tick needs neither a Running/Idle round trip nor
        // another tip request. Keep the recovery path for non-idle states.
        if !invalidated
            && cursor.is_some_and(|c| {
                c.height == tip.height && c.header_id == (tip.height != 0).then_some(tip.header_id)
            })
            && read.rescan_state()? == RescanState::Idle
        {
            return Ok(RescanReport {
                from_height,
                to_height: tip.height,
                blocks_processed: 0,
                completed: true,
                tip,
            });
        }
        drop(read);
        self.rescan_from(from_height, max_blocks)
    }

    fn validate_batch_size(&self, max_blocks: u32) -> Result<(), WalletServiceError> {
        if max_blocks > MAX_SYNC_BATCH {
            return Err(WalletServiceError::InvalidRequest(format!(
                "max_blocks {max_blocks} exceeds {MAX_SYNC_BATCH}"
            )));
        }
        Ok(())
    }

    /// Check cancellation while holding the same writer transaction as the state update.
    fn set_rescan_state_if_active<F>(
        &self,
        state: &RescanState,
        height: u32,
        is_cancelled: &mut F,
    ) -> Result<(), RescanError>
    where
        F: FnMut() -> bool,
    {
        if is_cancelled() {
            return Err(RescanError::Cancelled { height });
        }
        let mut write = self.store.begin_write()?;
        if is_cancelled() {
            return Err(RescanError::Cancelled { height });
        }
        write.set_rescan_state(state)?;
        write.commit()?;
        Ok(())
    }

    fn set_rescan_state(&self, state: &RescanState) -> Result<(), WalletStoreError> {
        let mut write = self.store.begin_write()?;
        write.set_rescan_state(state)?;
        write.commit()?;
        Ok(())
    }

    fn rescan_from(
        &self,
        from_height: u32,
        max_blocks: u32,
    ) -> Result<RescanReport, WalletServiceError> {
        self.rescan_from_with_cancellation(from_height, max_blocks, || false)
    }

    fn rescan_from_with_cancellation<F>(
        &self,
        from_height: u32,
        max_blocks: u32,
        mut is_cancelled: F,
    ) -> Result<RescanReport, WalletServiceError>
    where
        F: FnMut() -> bool,
    {
        self.set_rescan_state_if_active(
            &RescanState::Running { from_height },
            from_height,
            &mut is_cancelled,
        )
        .map_err(|error| self.fail_rescan(from_height, error.into()))?;
        let tip = match self.chain.committed_tip() {
            Ok(tip) => tip,
            Err(error) => return Err(self.fail_rescan(from_height, error.into())),
        };
        let next_height = tip.height.saturating_add(1);
        if from_height > next_height {
            if let Err(error) =
                self.set_rescan_state_if_active(&RescanState::Idle, from_height, &mut is_cancelled)
            {
                return Err(self.fail_rescan(from_height, error.into()));
            }
            return Err(WalletServiceError::InvalidRequest(format!(
                "rescan start {from_height} is ahead of committed tip {}",
                tip.height
            )));
        }
        if max_blocks == 0 || from_height == next_height {
            if let Err(error) =
                self.set_rescan_state_if_active(&RescanState::Idle, from_height, &mut is_cancelled)
            {
                return Err(self.fail_rescan(from_height, error.into()));
            }
            return Ok(RescanReport {
                from_height,
                to_height: from_height.saturating_sub(1),
                blocks_processed: 0,
                completed: true,
                tip,
            });
        }
        let first_height = from_height.max(1);
        let batch_limit = max_blocks.min(DEFAULT_SYNC_BATCH);
        let boundary = first_height - 1;
        let batch_blocks = tip.height.saturating_sub(boundary).min(batch_limit);
        let last_height = boundary + batch_blocks;
        let result = (|| {
            let read = self.store.read()?;
            let cursor = Self::cursor_for_height(read.as_ref(), boundary)?;
            let scanner = BlockScanner::load(read.as_ref(), from_height == 0)?;
            drop(read);
            let blocks = self.fetch_blocks(cursor, first_height, last_height, &scanner)?;
            WalletScanService::validate_rescan_start(
                self.store.as_ref(),
                from_height,
                last_height,
            )?;
            // This request replays only the prefetched range. The real tip
            // is checked separately below. Consume each block exactly once.
            let end = CommittedTip::new(
                last_height,
                blocks.last().map_or([0; 32], |b| b.block.block_id),
            );
            let mut blocks = blocks.into_iter();
            let scan_result = WalletScanService::replay(
                self.store.as_ref(),
                &scanner.trees,
                &scanner.pubkeys,
                from_height,
                end.clone(),
                |height| {
                    blocks
                        .next()
                        .ok_or_else(|| RescanReadError::Missing { height }.into())
                },
                || Ok(end.clone()),
                &mut is_cancelled,
                from_height == 0,
                batch_limit,
                |_, _| Ok(()),
            );
            scan_result.map_err(WalletServiceError::Rescan)
        })();
        let processed = match result {
            Ok(processed) => processed,
            Err(error) => return Err(self.fail_rescan(from_height, error)),
        };
        let observed_tip = match self.chain.committed_tip() {
            Ok(tip) => tip,
            Err(error) => return Err(self.fail_rescan(from_height, error.into())),
        };
        if observed_tip.height < tip.height
            || (observed_tip.height == tip.height && observed_tip.header_id != tip.header_id)
        {
            let error = WalletServiceError::Chain(ChainClientError::stale_tip(tip, observed_tip));
            return Err(self.fail_rescan(from_height, error));
        }
        if let Err(error) =
            self.set_rescan_state_if_active(&RescanState::Idle, from_height, &mut is_cancelled)
        {
            return Err(self.fail_rescan(from_height, error.into()));
        }
        Ok(RescanReport {
            from_height,
            to_height: last_height,
            blocks_processed: processed,
            completed: last_height == observed_tip.height,
            tip: observed_tip,
        })
    }

    fn cursor_for_height(
        read: &dyn WalletRead,
        height: u32,
    ) -> Result<crate::chain::ChainCursor, WalletServiceError> {
        if height == 0 {
            return Ok(ChainCursor::genesis());
        }
        let cursor = read.scan_cursor()?.ok_or_else(|| {
            WalletServiceError::InvalidRequest("wallet scan cursor is missing".to_string())
        })?;
        if cursor.height != height {
            let header_id = read.chain_index_header(height)?.ok_or_else(|| {
                WalletServiceError::InvalidRequest(format!("rescan boundary {height} is missing"))
            })?;
            return Ok(ChainCursor { height, header_id });
        }
        let header_id = cursor.header_id.ok_or_else(|| {
            WalletServiceError::InvalidRequest("wallet cursor has no header identity".to_string())
        })?;
        Ok(crate::chain::ChainCursor { height, header_id })
    }

    fn fetch_blocks(
        &self,
        initial_cursor: ChainCursor,
        first_height: u32,
        last_height: u32,
        scanner: &BlockScanner,
    ) -> Result<Vec<ScannedBlock>, WalletServiceError> {
        let mut result = Vec::with_capacity((last_height - (first_height - 1)) as usize);
        let mut next_height = first_height;
        let mut cursor = initial_cursor;
        while next_height <= last_height {
            let remaining = last_height.saturating_sub(next_height).saturating_add(1);
            let response = self.chain.blocks_since(BlocksSinceRequest {
                cursor: cursor.clone(),
                limit: remaining.min(MAX_BLOCKS_PER_REQUEST),
            })?;
            let blocks = match response {
                BlocksSinceResponse::Forward(forward) => forward.blocks,
                BlocksSinceResponse::Ancestor(ancestor) => {
                    return Err(WalletServiceError::Chain(ChainClientError::Failure(
                        format!(
                            "chain reorged before wallet rescan height {next_height}; ancestor is {}",
                            ancestor.ancestor.height
                        ),
                    )));
                }
                BlocksSinceResponse::Pruned(pruned) => {
                    return Err(WalletServiceError::Chain(ChainClientError::Failure(
                        format!(
                            "wallet rescan height {next_height} is below pruned floor {}",
                            pruned.minimum_height
                        ),
                    )));
                }
            };
            if blocks.is_empty() {
                return Err(WalletServiceError::Chain(ChainClientError::Failure(
                    format!("chain returned no block at wallet rescan height {next_height}"),
                )));
            }
            if blocks.len() > remaining.min(MAX_BLOCKS_PER_REQUEST) as usize {
                return Err(ChainClientError::Failure(
                    "chain returned more blocks than requested".to_owned(),
                )
                .into());
            }
            let mut expected_height = next_height;
            let mut expected_parent = (cursor.height > 0).then_some(cursor.header_id);
            let mut last_block_id = None;
            for block in blocks {
                if block.height < expected_height {
                    continue;
                }
                if block.height > expected_height {
                    return Err(WalletServiceError::Chain(ChainClientError::Failure(
                        format!(
                            "chain skipped wallet rescan height {expected_height}, next was {}",
                            block.height
                        ),
                    )));
                }
                if expected_parent.is_some_and(|parent| block.parent_id != parent) {
                    return Err(WalletServiceError::Chain(ChainClientError::Failure(
                        format!("chain parent mismatch at wallet rescan height {expected_height}"),
                    )));
                }
                expected_parent = Some(block.block_id);
                last_block_id = Some(block.block_id);
                result.push(scanner.scan(block)?);
                if expected_height == last_height {
                    return Ok(result);
                }
                expected_height += 1;
            }
            let Some(last_block_id) = last_block_id else {
                return Err(WalletServiceError::Chain(ChainClientError::Failure(
                    format!("chain made no progress at wallet rescan height {next_height}"),
                )));
            };
            next_height = expected_height;
            cursor = ChainCursor {
                height: next_height.saturating_sub(1),
                header_id: last_block_id,
            };
        }
        Ok(result)
    }

    pub fn convert_block(&self, block: ChainBlock) -> Result<RescanBlock, WalletServiceError> {
        Ok(convert_block(block, None)?.block)
    }
}

/// Without a scanner the public conversion API returns every readable output,
/// as required by address-index backfill. A scan can discard unrelated scripts,
/// tokens and serialized bytes immediately, before buffering the next block.
fn convert_block(
    block: ChainBlock,
    scanner: Option<&BlockScanner>,
) -> Result<ScannedBlock, WalletServiceError> {
    let matcher = scanner.and_then(|s| s.matcher.as_ref());
    let mut records = matcher.map(|_| Vec::new());
    let mut txs = Vec::with_capacity(block.transactions.len());
    for transaction in block.transactions {
        let tx_id = transaction.tx_id;
        let modifier_id = ModifierId::from_bytes(tx_id);
        let mut outputs = Vec::new();
        for output in transaction.outputs {
            let Some(ergo_box) = crate::chain::read_chain_box(&output.bytes, &output.box_id)
                .map_err(|error| {
                    WalletServiceError::InvalidRequest(format!(
                        "decode output {} of transaction {}: {error}",
                        hex::encode(output.box_id),
                        hex::encode(tx_id)
                    ))
                })?
            else {
                continue;
            };
            if ergo_box.transaction_id != modifier_id || ergo_box.index != output.index {
                return Err(WalletServiceError::InvalidRequest(format!(
                    "chain output identity mismatch at {}:{}",
                    hex::encode(tx_id),
                    output.index
                )));
            }
            let tree = ergo_box.candidate.ergo_tree_bytes();
            let reward = ergo_wallet::proving::miner_reward::extract_miner_reward_pubkey(tree);
            let owned = scanner.is_none_or(|s| match reward {
                Some(pk) => s.reward_keys.contains(&pk),
                None => s.trees.contains(tree),
            });
            let mut bytes = output.bytes;
            if let (Some(matcher), Some(records)) = (matcher, &mut records) {
                let scan_ids = matcher.registry().matching_scan_ids(&ergo_box);
                if !scan_ids.is_empty() {
                    records.push(crate::wallet::ScanMatchRecord {
                        box_id: output.box_id,
                        scan_ids,
                        inclusion_height: block.height,
                        creation_out_index: output.index,
                        box_bytes: if owned {
                            bytes.clone()
                        } else {
                            std::mem::take(&mut bytes)
                        },
                    });
                } else if !owned {
                    continue;
                }
            } else if !owned {
                continue;
            }
            outputs.push(OwnedBlockOutput {
                box_id: output.box_id,
                output_index: output.index,
                ergo_tree_bytes: tree.to_vec(),
                value: ergo_box.candidate.value,
                assets: ergo_box
                    .candidate
                    .tokens
                    .iter()
                    .map(|t| (*t.token_id.as_bytes(), t.amount))
                    .collect(),
                miner_reward_pubkey: reward,
                box_bytes: bytes,
            });
        }
        txs.push(RescanTx {
            tx_id,
            inputs: transaction.inputs.into_iter().map(|i| i.box_id).collect(),
            outputs,
        });
    }
    Ok(ScannedBlock {
        height: block.height,
        block: RescanBlock {
            block_id: block.block_id,
            txs,
        },
        records,
    })
}

fn map_rescan_error(error: RescanError) -> WalletServiceError {
    match error {
        RescanError::Read(RescanReadError::Chain { source, .. }) => {
            WalletServiceError::Chain(source)
        }
        RescanError::TipChanged { expected, actual } => {
            WalletServiceError::Chain(ChainClientError::StaleTip { expected, actual })
        }
        other => WalletServiceError::Rescan(other),
    }
}

fn rescan_error_height(error: &WalletServiceError, fallback: u32) -> u32 {
    match error {
        WalletServiceError::Rescan(RescanError::Read(RescanReadError::Missing { height }))
        | WalletServiceError::Rescan(RescanError::Read(RescanReadError::Corrupt {
            height, ..
        }))
        | WalletServiceError::Rescan(RescanError::Read(RescanReadError::Storage {
            height, ..
        }))
        | WalletServiceError::Rescan(RescanError::Read(RescanReadError::Chain {
            height, ..
        }))
        | WalletServiceError::Rescan(RescanError::Cancelled { height })
        | WalletServiceError::Rescan(RescanError::Matcher { height, .. }) => *height,
        WalletServiceError::Rescan(RescanError::TipChanged { expected, .. }) => expected.height,
        WalletServiceError::Chain(ChainClientError::StaleTip { expected, .. }) => expected.height,
        _ => fallback,
    }
}

pub(crate) fn generation_guarded_store(
    store: Arc<dyn WalletStore>,
    still_owns: Arc<dyn Fn() -> bool + Send + Sync>,
) -> Arc<dyn WalletStore> {
    Arc::new(GenerationWalletStore {
        inner: store,
        still_owns,
    })
}

/// The owner check runs after acquiring the underlying writer and immediately
/// before commit. A cancelled predecessor cannot publish over its successor.
struct GenerationWalletStore {
    inner: Arc<dyn WalletStore>,
    still_owns: Arc<dyn Fn() -> bool + Send + Sync>,
}
fn revoked_generation() -> WalletStoreError {
    WalletStoreError::decode("wallet rescan generation was revoked")
}
impl WalletStore for GenerationWalletStore {
    fn begin_read(&self) -> Result<Box<dyn crate::wallet::WalletRead>, WalletStoreError> {
        self.inner.begin_read()
    }
    fn begin_write(&self) -> Result<Box<dyn crate::wallet::WalletWrite>, WalletStoreError> {
        if !(self.still_owns)() {
            return Err(revoked_generation());
        }
        let inner = self.inner.begin_write()?;
        if !(self.still_owns)() {
            return Err(revoked_generation());
        }
        Ok(Box::new(GenerationWalletWrite {
            inner,
            still_owns: self.still_owns.clone(),
        }))
    }
    fn rebuilds_history_on_key_additions(&self) -> bool {
        self.inner.rebuilds_history_on_key_additions()
    }
}
struct GenerationWalletWrite {
    inner: Box<dyn crate::wallet::WalletWrite>,
    still_owns: Arc<dyn Fn() -> bool + Send + Sync>,
}
impl crate::wallet::WalletWrite for GenerationWalletWrite {
    fn mining_job_next_id(&self) -> Result<u64, WalletStoreError> {
        self.inner.mining_job_next_id()
    }
    fn set_mining_job_next_id(&mut self, id: u64) -> Result<(), WalletStoreError> {
        self.inner.set_mining_job_next_id(id)
    }
    fn put_mining_job_record(&mut self, id: u64, record: &[u8]) -> Result<(), WalletStoreError> {
        self.inner.put_mining_job_record(id, record)
    }
    fn remove_mining_job_record(&mut self, id: u64) -> Result<(), WalletStoreError> {
        self.inner.remove_mining_job_record(id)
    }
    fn set_scan_invalidated(&mut self, invalidated: bool) -> Result<(), WalletStoreError> {
        self.inner.set_scan_invalidated(invalidated)
    }
    fn clear_scan_registry(&mut self) -> Result<(), WalletStoreError> {
        self.inner.clear_scan_registry()
    }
    fn set_rescan_state(&mut self, state: &RescanState) -> Result<(), WalletStoreError> {
        self.inner.set_rescan_state(state)
    }
    fn set_scan_cursor(
        &mut self,
        height: u32,
        header_id: Option<&[u8; 32]>,
    ) -> Result<(), WalletStoreError> {
        self.inner.set_scan_cursor(height, header_id)
    }
    fn put_scan(
        &mut self,
        id: u16,
        json: Vec<u8>,
        last_used_id: u16,
    ) -> Result<(), WalletStoreError> {
        self.inner.put_scan(id, json, last_used_id)
    }
    fn remove_scan(&mut self, id: u16, last_used_id: u16) -> Result<(), WalletStoreError> {
        self.inner.remove_scan(id, last_used_id)
    }
    fn stop_tracking_scan_box(
        &mut self,
        scan_id: u16,
        box_id: &[u8; 32],
    ) -> Result<bool, WalletStoreError> {
        self.inner.stop_tracking_scan_box(scan_id, box_id)
    }
    fn replace_scan_box(
        &mut self,
        scan_ids: &[u16],
        box_id: [u8; 32],
        inclusion_height: u32,
        output_index: u16,
        box_bytes: Vec<u8>,
    ) -> Result<bool, WalletStoreError> {
        self.inner
            .replace_scan_box(scan_ids, box_id, inclusion_height, output_index, box_bytes)
    }
    fn set_change_address(&mut self, pubkey: [u8; 33]) -> Result<(), WalletStoreError> {
        self.inner.set_change_address(pubkey)
    }
    fn insert_tracked_pubkey(
        &mut self,
        path_idx: u64,
        pubkey: [u8; 33],
        meta: &crate::wallet::TrackedPubkeyMeta,
    ) -> Result<(), WalletStoreError> {
        self.inner.insert_tracked_pubkey(path_idx, pubkey, meta)
    }
    fn insert_tracked_pubkey_keep_history(
        &mut self,
        path_idx: u64,
        pubkey: [u8; 33],
        meta: &crate::wallet::TrackedPubkeyMeta,
    ) -> Result<(), WalletStoreError> {
        self.inner
            .insert_tracked_pubkey_keep_history(path_idx, pubkey, meta)
    }
    fn begin_fresh_wallet(
        &mut self,
        height: u32,
        header_id: &[u8; 32],
    ) -> Result<bool, WalletStoreError> {
        self.inner.begin_fresh_wallet(height, header_id)
    }
    fn fresh_anchor(&self) -> Result<Option<(u32, [u8; 32])>, WalletStoreError> {
        self.inner.fresh_anchor()
    }
    fn clear_fresh_anchor(&mut self) -> Result<(), WalletStoreError> {
        self.inner.clear_fresh_anchor()
    }
    fn backfill_block(
        &mut self,
        height: u32,
        tracked_p2pk_trees: &BTreeSet<Vec<u8>>,
        cached_pubkeys: &BTreeMap<u64, [u8; 33]>,
        block: &crate::wallet::scan::RescanBlock,
    ) -> Result<(), WalletStoreError> {
        self.inner
            .backfill_block(height, tracked_p2pk_trees, cached_pubkeys, block)
    }
    fn promote_matured(&mut self, height: u32) -> Result<(), WalletStoreError> {
        self.inner.promote_matured(height)
    }
    fn record_applied_header(
        &mut self,
        height: u32,
        header_id: &[u8; 32],
    ) -> Result<(), WalletStoreError> {
        self.inner.record_applied_header(height, header_id)
    }
    fn declare_history_start(
        &mut self,
        anchor_height: u32,
        anchor_header_id: &[u8; 32],
    ) -> Result<(), WalletStoreError> {
        self.inner
            .declare_history_start(anchor_height, anchor_header_id)
    }
    fn rebuild_visible_addresses(&mut self) -> Result<(), WalletStoreError> {
        self.inner.rebuild_visible_addresses()
    }
    fn set_derivation_head(&mut self, head: u64) -> Result<(), WalletStoreError> {
        self.inner.set_derivation_head(head)
    }
    fn prepare_rescan(
        &mut self,
        start_height: u32,
        scan_rebuild: bool,
    ) -> Result<(), WalletStoreError> {
        self.inner.prepare_rescan(start_height, scan_rebuild)
    }
    fn rewind_to_ancestor(
        &mut self,
        ancestor_height: u32,
        ancestor_header_id: Option<&[u8; 32]>,
    ) -> Result<(), WalletStoreError> {
        self.inner
            .rewind_to_ancestor(ancestor_height, ancestor_header_id)
    }
    fn apply_rescan_block(
        &mut self,
        height: u32,
        tracked_p2pk_trees: &BTreeSet<Vec<u8>>,
        cached_pubkeys: &BTreeMap<u64, [u8; 33]>,
        block: &crate::wallet::scan::RescanBlock,
        scan_records: Option<&[crate::wallet::types::ScanMatchRecord]>,
    ) -> Result<(), WalletStoreError> {
        self.inner.apply_rescan_block(
            height,
            tracked_p2pk_trees,
            cached_pubkeys,
            block,
            scan_records,
        )
    }
    fn finish_rescan(&mut self, start_height: u32) -> Result<(), WalletStoreError> {
        self.inner.finish_rescan(start_height)
    }
    fn apply_block(
        &mut self,
        height: u32,
        header_id: &[u8; 32],
        payload: &crate::wallet::WalletApplyPayload,
    ) -> Result<(), WalletStoreError> {
        self.inner.apply_block(height, header_id, payload)
    }
    fn rollback_block(
        &mut self,
        height: u32,
        txs: &[crate::wallet::types::OwnedBlockTxData],
        invalidate: bool,
    ) -> Result<(), WalletStoreError> {
        self.inner.rollback_block(height, txs, invalidate)
    }
    fn commit(self: Box<Self>) -> Result<(), WalletStoreError> {
        if !(self.still_owns)() {
            return Err(revoked_generation());
        }
        self.inner.commit()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;

    use super::*;
    use crate::chain::{
        ChainAsset, ChainOutput, ChainSnapshot, ChainTransaction, SubmitRequest, SubmitResponse,
        UtxoLookup,
    };
    use crate::scan::{ScanRequest, WalletInteraction};
    use crate::wallet::reader::{ReservedScanBox, RewardKeyResolution, TrackedAddressMeta};
    use crate::wallet::store::{ScanRegistrySnapshot, TrackedPubkeyPath, WalletWrite};
    use crate::wallet::types::{BoxProvenance, BoxStatus, ScanTrackedBox, ScanTxRecord};
    use crate::wallet::{RedbWalletStore, WalletRead};
    use redb::Database;

    #[derive(Clone)]
    struct RuntimeFacts {
        cursor: Option<crate::wallet::WalletScanCursor>,
        invalidated: bool,
        rescan_state: RescanState,
        tip: Option<(u32, [u8; 32])>,
        balance: Balance,
        boxes: Vec<WalletBox>,
        transactions: Vec<WalletTransaction>,
    }

    #[derive(Clone)]
    struct ReadOnlyStore {
        facts: Arc<Mutex<RuntimeFacts>>,
    }

    impl ReadOnlyStore {
        fn new(facts: RuntimeFacts) -> Self {
            Self {
                facts: Arc::new(Mutex::new(facts)),
            }
        }
    }

    impl WalletStore for ReadOnlyStore {
        fn begin_read(&self) -> Result<Box<dyn WalletRead>, WalletStoreError> {
            Ok(Box::new(ReadOnly {
                facts: self.facts.clone(),
            }))
        }

        fn begin_write(&self) -> Result<Box<dyn WalletWrite>, WalletStoreError> {
            Err(WalletStoreError::Decode("read-only test store".to_string()))
        }
    }

    struct ReadOnly {
        facts: Arc<Mutex<RuntimeFacts>>,
    }

    impl WalletRead for ReadOnly {
        fn scan_cursor(&self) -> Result<Option<crate::wallet::WalletScanCursor>, WalletStoreError> {
            Ok(self.facts.lock().unwrap().cursor)
        }

        fn chain_index_header(&self, _height: u32) -> Result<Option<[u8; 32]>, WalletStoreError> {
            Ok(None)
        }

        fn applied_header_at_or_below(
            &self,
            _height: u32,
        ) -> Result<Option<(u32, [u8; 32])>, WalletStoreError> {
            Ok(None)
        }

        fn scan_invalidated(&self) -> Result<bool, WalletStoreError> {
            Ok(self.facts.lock().unwrap().invalidated)
        }

        fn rescan_state(&self) -> Result<RescanState, WalletStoreError> {
            Ok(self.facts.lock().unwrap().rescan_state.clone())
        }

        fn all_boxes(&self) -> Result<Vec<WalletBox>, WalletStoreError> {
            Ok(self.facts.lock().unwrap().boxes.clone())
        }

        fn unspent_boxes(&self) -> Result<Vec<WalletBox>, WalletStoreError> {
            Ok(self
                .facts
                .lock()
                .unwrap()
                .boxes
                .iter()
                .filter(|wallet_box| matches!(wallet_box.status, BoxStatus::Confirmed))
                .cloned()
                .collect())
        }

        fn box_by_id(&self, box_id: &[u8; 32]) -> Result<Option<WalletBox>, WalletStoreError> {
            Ok(self
                .facts
                .lock()
                .unwrap()
                .boxes
                .iter()
                .find(|wallet_box| &wallet_box.box_id == box_id)
                .cloned())
        }

        fn all_transactions(&self) -> Result<Vec<WalletTransaction>, WalletStoreError> {
            Ok(self.facts.lock().unwrap().transactions.clone())
        }

        fn transaction_by_id(
            &self,
            tx_id: &[u8; 32],
        ) -> Result<Option<WalletTransaction>, WalletStoreError> {
            Ok(self
                .facts
                .lock()
                .unwrap()
                .transactions
                .iter()
                .find(|transaction| &transaction.tx_id == tx_id)
                .cloned())
        }

        fn balance(&self) -> Result<Balance, WalletStoreError> {
            Ok(self.facts.lock().unwrap().balance.clone())
        }

        fn reserved_scan_boxes(
            &self,
            _mining: bool,
            _spent: bool,
        ) -> Result<Vec<ReservedScanBox>, WalletStoreError> {
            Ok(Vec::new())
        }

        fn tracked_pubkeys_with_paths(&self) -> Result<Vec<TrackedPubkeyPath>, WalletStoreError> {
            Ok(Vec::new())
        }

        fn tracked_addresses_with_meta(&self) -> Result<Vec<TrackedAddressMeta>, WalletStoreError> {
            Ok(Vec::new())
        }

        fn visible_pubkeys(&self) -> Result<Vec<(u32, [u8; 33])>, WalletStoreError> {
            Ok(Vec::new())
        }

        fn derivation_head(&self) -> Result<u64, WalletStoreError> {
            Ok(0)
        }

        fn change_address_pubkey(&self) -> Result<Option<[u8; 33]>, WalletStoreError> {
            Ok(None)
        }

        fn committed_tip(&self) -> Result<Option<(u32, [u8; 32])>, WalletStoreError> {
            Ok(self.facts.lock().unwrap().tip)
        }

        fn scan_boxes(&self, _scan_id: u16) -> Result<Vec<ScanTrackedBox>, WalletStoreError> {
            Ok(Vec::new())
        }

        fn scan_boxes_with_tip(
            &self,
            _scan_id: u16,
        ) -> Result<(u32, Vec<ScanTrackedBox>), WalletStoreError> {
            Ok((0, Vec::new()))
        }

        fn reserved_scan_boxes_with_tip(
            &self,
            mining: bool,
            spent: bool,
        ) -> Result<(u32, Vec<ReservedScanBox>), WalletStoreError> {
            Ok((0, self.reserved_scan_boxes(mining, spent)?))
        }

        fn scan_transactions(&self, _scan_id: u16) -> Result<Vec<ScanTxRecord>, WalletStoreError> {
            Ok(Vec::new())
        }

        fn resolve_reward_key(&self) -> Result<RewardKeyResolution, WalletStoreError> {
            Ok(RewardKeyResolution::Pending)
        }

        fn registered_scan_count(&self) -> Result<usize, WalletStoreError> {
            Ok(0)
        }

        fn scan_registry(&self) -> Result<ScanRegistrySnapshot, WalletStoreError> {
            Ok(ScanRegistrySnapshot::default())
        }
    }

    struct FakeChain {
        tip: CommittedTip,
        blocks: Vec<ChainBlock>,
    }

    impl ChainClient for FakeChain {
        fn committed_tip(&self) -> Result<CommittedTip, ChainClientError> {
            Ok(self.tip.clone())
        }

        fn snapshot(&self) -> Result<ChainSnapshot, ChainClientError> {
            Ok(ChainSnapshot {
                tip: self.tip.clone(),
                headers: Vec::new(),
                active_parameters: serde_json::json!({}),
                reemission_inputs: Vec::new(),
                snapshot_id: self.tip.header_id,
            })
        }

        fn blocks_since(
            &self,
            request: BlocksSinceRequest,
        ) -> Result<BlocksSinceResponse, ChainClientError> {
            let blocks: Vec<ChainBlock> = self
                .blocks
                .iter()
                .filter(|block| block.height > request.cursor.height)
                .take(request.limit as usize)
                .cloned()
                .collect();
            if blocks.is_empty() {
                return Ok(BlocksSinceResponse::Pruned(
                    crate::chain::PrunedBlocksSince {
                        tip: self.tip.clone(),
                        minimum_height: self.tip.height,
                    },
                ));
            }
            Ok(BlocksSinceResponse::Forward(
                crate::chain::ForwardBlocksSince {
                    tip: self.tip.clone(),
                    blocks,
                },
            ))
        }

        fn lookup_utxo(
            &self,
            box_id: [u8; 32],
            expected_tip: CommittedTip,
        ) -> Result<UtxoLookup, ChainClientError> {
            Ok(UtxoLookup {
                tip: expected_tip,
                utxo: Some(crate::chain::Utxo {
                    box_id,
                    bytes: vec![1],
                    value: 1,
                    assets: Vec::<ChainAsset>::new(),
                    creation_tx_id: [2; 32],
                    creation_output_index: 0,
                    creation_height: 1,
                }),
            })
        }

        fn submit(&self, request: SubmitRequest) -> Result<SubmitResponse, ChainClientError> {
            Ok(SubmitResponse::Accepted {
                tip: self.tip.clone(),
                tx_id: [request.transaction.len() as u8; 32],
            })
        }
    }

    struct RecordingChain {
        inner: FakeChain,
        cursors: Arc<Mutex<Vec<ChainCursor>>>,
    }

    struct TransientStaleChain {
        inner: FakeChain,
        stale_responses: usize,
        requests: AtomicUsize,
    }

    impl ChainClient for TransientStaleChain {
        fn committed_tip(&self) -> Result<CommittedTip, ChainClientError> {
            self.inner.committed_tip()
        }
        fn snapshot(&self) -> Result<ChainSnapshot, ChainClientError> {
            self.inner.snapshot()
        }
        fn blocks_since(
            &self,
            request: BlocksSinceRequest,
        ) -> Result<BlocksSinceResponse, ChainClientError> {
            if self.requests.fetch_add(1, Ordering::SeqCst) < self.stale_responses {
                return Err(ChainClientError::StaleTip {
                    expected: CommittedTip::new(1, [1; 32]),
                    actual: self.inner.tip.clone(),
                });
            }
            self.inner.blocks_since(request)
        }
        fn lookup_utxo(
            &self,
            box_id: [u8; 32],
            expected_tip: CommittedTip,
        ) -> Result<UtxoLookup, ChainClientError> {
            self.inner.lookup_utxo(box_id, expected_tip)
        }
        fn submit(&self, request: SubmitRequest) -> Result<SubmitResponse, ChainClientError> {
            self.inner.submit(request)
        }
    }

    #[test]
    fn rescan_retries_transient_tip_advance() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("wallet.redb")).unwrap());
        let store = Arc::new(RedbWalletStore::new(db));
        let chain = Arc::new(TransientStaleChain {
            inner: FakeChain {
                tip: CommittedTip::new(2, [2; 32]),
                blocks: (1..=2)
                    .map(|height| ChainBlock {
                        block_id: [height as u8; 32],
                        height,
                        parent_id: [height as u8 - 1; 32],
                        header_bytes: Vec::new(),
                        transactions: Vec::new(),
                    })
                    .collect(),
            },
            stale_responses: 1,
            requests: AtomicUsize::new(0),
        });
        let service = WalletService::new(store.clone(), chain.clone());
        let report = service.rescan_full().unwrap();
        assert_eq!(report.blocks_processed, 2);
        assert!(report.completed);
        assert_eq!(chain.requests.load(Ordering::SeqCst), 2);
        assert_eq!(
            store.read().unwrap().rescan_state().unwrap(),
            RescanState::Idle
        );
        assert!(!store.read().unwrap().scan_invalidated().unwrap());
    }

    #[test]
    fn rescan_bounds_repeated_stale_tip_failures() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("wallet.redb")).unwrap());
        let store = Arc::new(RedbWalletStore::new(db));
        let chain = Arc::new(TransientStaleChain {
            inner: FakeChain {
                tip: CommittedTip::new(2, [2; 32]),
                blocks: Vec::new(),
            },
            stale_responses: usize::MAX,
            requests: AtomicUsize::new(0),
        });
        let service = WalletService::new(store.clone(), chain.clone());
        assert!(matches!(
            service.rescan_full(),
            Err(WalletServiceError::Chain(ChainClientError::StaleTip { .. }))
        ));
        assert_eq!(
            chain.requests.load(Ordering::SeqCst),
            MAX_STALE_TIP_RETRIES + 1
        );
        assert!(matches!(
            store.read().unwrap().rescan_state().unwrap(),
            RescanState::Failed { .. }
        ));
        assert!(store.read().unwrap().scan_invalidated().unwrap());
    }

    impl ChainClient for RecordingChain {
        fn committed_tip(&self) -> Result<CommittedTip, ChainClientError> {
            self.inner.committed_tip()
        }

        fn snapshot(&self) -> Result<ChainSnapshot, ChainClientError> {
            self.inner.snapshot()
        }

        fn blocks_since(
            &self,
            request: BlocksSinceRequest,
        ) -> Result<BlocksSinceResponse, ChainClientError> {
            self.cursors.lock().unwrap().push(request.cursor.clone());
            self.inner.blocks_since(request)
        }

        fn lookup_utxo(
            &self,
            box_id: [u8; 32],
            expected_tip: CommittedTip,
        ) -> Result<UtxoLookup, ChainClientError> {
            self.inner.lookup_utxo(box_id, expected_tip)
        }

        fn submit(&self, request: SubmitRequest) -> Result<SubmitResponse, ChainClientError> {
            self.inner.submit(request)
        }
    }

    struct ReorgAfterFetchChain {
        new_tip: CommittedTip,
        blocks: Vec<ChainBlock>,
        tip: Arc<Mutex<CommittedTip>>,
        flipped: Arc<AtomicBool>,
    }

    impl ChainClient for ReorgAfterFetchChain {
        fn committed_tip(&self) -> Result<CommittedTip, ChainClientError> {
            Ok(self.tip.lock().unwrap().clone())
        }

        fn snapshot(&self) -> Result<ChainSnapshot, ChainClientError> {
            Ok(ChainSnapshot {
                tip: self.committed_tip()?,
                headers: Vec::new(),
                active_parameters: serde_json::json!({}),
                reemission_inputs: Vec::new(),
                snapshot_id: self.committed_tip()?.header_id,
            })
        }

        fn blocks_since(
            &self,
            request: BlocksSinceRequest,
        ) -> Result<BlocksSinceResponse, ChainClientError> {
            let tip = self.committed_tip()?;
            let blocks: Vec<_> = self
                .blocks
                .iter()
                .filter(|block| block.height > request.cursor.height)
                .take(request.limit as usize)
                .cloned()
                .collect();
            if !self.flipped.swap(true, Ordering::SeqCst) {
                *self.tip.lock().unwrap() = self.new_tip.clone();
            }
            Ok(BlocksSinceResponse::Forward(
                crate::chain::ForwardBlocksSince { tip, blocks },
            ))
        }

        fn lookup_utxo(
            &self,
            _box_id: [u8; 32],
            _expected_tip: CommittedTip,
        ) -> Result<UtxoLookup, ChainClientError> {
            Err(ChainClientError::Unsupported)
        }

        fn submit(&self, _request: SubmitRequest) -> Result<SubmitResponse, ChainClientError> {
            Err(ChainClientError::Unsupported)
        }
    }

    struct StateProbeChain {
        inner: FakeChain,
        store: Arc<RedbWalletStore>,
    }

    impl ChainClient for StateProbeChain {
        fn committed_tip(&self) -> Result<CommittedTip, ChainClientError> {
            self.inner.committed_tip()
        }

        fn snapshot(&self) -> Result<ChainSnapshot, ChainClientError> {
            self.inner.snapshot()
        }

        fn blocks_since(
            &self,
            request: BlocksSinceRequest,
        ) -> Result<BlocksSinceResponse, ChainClientError> {
            assert_eq!(
                self.store.read().unwrap().rescan_state().unwrap(),
                RescanState::Running { from_height: 0 }
            );
            self.inner.blocks_since(request)
        }

        fn lookup_utxo(
            &self,
            box_id: [u8; 32],
            expected_tip: CommittedTip,
        ) -> Result<UtxoLookup, ChainClientError> {
            self.inner.lookup_utxo(box_id, expected_tip)
        }

        fn submit(&self, request: SubmitRequest) -> Result<SubmitResponse, ChainClientError> {
            self.inner.submit(request)
        }
    }

    struct FailNthWriteStore {
        inner: RedbWalletStore,
        writes: AtomicUsize,
    }

    impl WalletStore for FailNthWriteStore {
        fn begin_read(&self) -> Result<Box<dyn WalletRead>, WalletStoreError> {
            self.inner.begin_read()
        }

        fn begin_write(&self) -> Result<Box<dyn WalletWrite>, WalletStoreError> {
            let attempt = self.writes.fetch_add(1, Ordering::SeqCst);
            if attempt == 2 {
                return Err(WalletStoreError::Decode(
                    "injected apply failure".to_string(),
                ));
            }
            self.inner.begin_write()
        }
    }

    #[test]
    fn confirmed_balance_box_and_transaction_reads_use_service_types() {
        let wallet_box = WalletBox {
            box_id: [7; 32],
            creation_tx_id: [8; 32],
            creation_output_index: 0,
            creation_height: 4,
            value: 100,
            assets: vec![([9; 32], 3)],
            status: BoxStatus::Confirmed,
            provenance: BoxProvenance::Owned,
        };
        let transaction = WalletTransaction {
            tx_id: [8; 32],
            block_height: 4,
            block_id: [10; 32],
            wallet_outputs: vec![[7; 32]],
            wallet_inputs: Vec::new(),
        };
        let store = Arc::new(ReadOnlyStore::new(RuntimeFacts {
            cursor: Some(crate::wallet::WalletScanCursor {
                height: 4,
                header_id: Some([10; 32]),
            }),
            invalidated: false,
            rescan_state: RescanState::Idle,
            tip: Some((4, [10; 32])),
            balance: Balance {
                confirmed_nano_ergs: 100,
                immature_nano_ergs: 50,
                tokens: [([9; 32], 3)].into_iter().collect(),
            },
            boxes: vec![wallet_box.clone()],
            transactions: vec![transaction.clone()],
        }));
        let chain = Arc::new(FakeChain {
            tip: CommittedTip::new(4, [10; 32]),
            blocks: Vec::new(),
        });
        let service = WalletService::new(store, chain);
        // The store rejects every writer. A sync at this exact tip is read-only.
        let idle = service.sync_default().unwrap();
        assert!(idle.completed);
        assert_eq!(
            (idle.from_height, idle.to_height, idle.blocks_processed),
            (5, 4, 0)
        );
        assert_eq!(
            service.confirmed_balance().unwrap().confirmed_nano_ergs,
            100
        );
        assert_eq!(service.confirmed_balance().unwrap().immature_nano_ergs, 0);
        assert_eq!(
            service
                .box_by_id(&[7; 32])
                .unwrap()
                .map(|wallet_box| wallet_box.box_id),
            Some([7; 32])
        );
        assert_eq!(
            service
                .transaction_by_id(&[8; 32])
                .unwrap()
                .map(|transaction| transaction.tx_id),
            Some([8; 32])
        );
        assert_eq!(service.status().unwrap().wallet_height, 4);
    }

    fn scan_fixture() -> (Arc<dyn WalletStore>, ChainBlock) {
        use ergo_primitives::digest::ModifierId;
        use ergo_ser::ergo_box::{serialize_ergo_box, ErgoBox, ErgoBoxCandidate};
        use ergo_ser::ergo_tree::ErgoTree;
        use ergo_ser::opcode::Expr;
        use ergo_ser::register::AdditionalRegisters;
        use ergo_ser::sigma_type::SigmaType;
        use ergo_ser::sigma_value::SigmaValue;
        use ergo_ser::token::Token;

        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("wallet.redb")).unwrap());
        let store: Arc<dyn WalletStore> = Arc::new(RedbWalletStore::new(db));
        let scan = ScanRequest {
            scan_name: "asset".to_string(),
            tracking_rule: crate::scan::predicate::ScanningPredicate::ContainsAsset {
                asset_id: [0x11; 32],
            },
            wallet_interaction: Some(WalletInteraction::Shared),
            remove_offchain: Some(true),
        }
        .into_scan(11);
        let mut write = store.begin_write().unwrap();
        write
            .put_scan(11, serde_json::to_vec(&scan).unwrap(), 11)
            .unwrap();
        write.commit().unwrap();

        let tree = ErgoTree {
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            version: 0,
            has_size: true,
            constant_segregation: true,
            constants: vec![(SigmaType::SBoolean, SigmaValue::Boolean(true))],
            body: Expr::Const {
                tpe: SigmaType::SBoolean,
                val: SigmaValue::Boolean(true),
            },
        };
        let candidate = ErgoBoxCandidate::new(
            1_000_000,
            tree,
            1,
            vec![Token {
                token_id: ergo_ser::token::TokenId::from_bytes([0x11; 32]),
                amount: 1,
            }],
            AdditionalRegisters::empty(),
        )
        .unwrap();
        let ergo_box = ErgoBox {
            candidate,
            transaction_id: ModifierId::from_bytes([7; 32]),
            index: 0,
        };
        let bytes = serialize_ergo_box(&ergo_box).unwrap();
        let box_id = *ergo_box.box_id().unwrap().as_bytes();
        (
            store,
            ChainBlock {
                block_id: [1; 32],
                height: 1,
                parent_id: [0; 32],
                header_bytes: Vec::new(),
                transactions: vec![ChainTransaction {
                    tx_id: [7; 32],
                    inputs: Vec::new(),
                    outputs: vec![ChainOutput {
                        box_id,
                        index: 0,
                        bytes,
                    }],
                    bytes: None,
                }],
            },
        )
    }

    #[test]
    fn service_rescan_rebuilds_registered_scan_rows() {
        let (store, block) = scan_fixture();
        let output = &block.transactions[0].outputs[0];
        let box_id = output.box_id;
        let bytes = output.bytes.clone();
        let spend = ChainBlock {
            block_id: [2; 32],
            height: 2,
            parent_id: block.block_id,
            header_bytes: Vec::new(),
            transactions: vec![ChainTransaction {
                tx_id: [8; 32],
                inputs: vec![crate::chain::ChainInput { box_id, index: 0 }],
                outputs: Vec::new(),
                bytes: None,
            }],
        };
        let chain = Arc::new(FakeChain {
            tip: CommittedTip::new(2, [2; 32]),
            blocks: vec![block, spend],
        });
        let service = WalletService::new(store.clone(), chain);
        let report = service.rescan_full().unwrap();
        assert_eq!(report.blocks_processed, 2);
        let read = store.read().unwrap();
        assert!(read.all_boxes().unwrap().is_empty());
        let boxes = read.scan_boxes(11).unwrap();
        assert_eq!(boxes.len(), 1);
        assert_eq!(boxes[0].box_bytes, bytes);
        assert!(matches!(
            boxes[0].status,
            crate::wallet::ScanBoxStatus::Spent { spent_at: 2, .. }
        ));
        let txs = read.scan_transactions(11).unwrap();
        assert_eq!(txs.len(), 2);
        assert_eq!(txs[0].created, [box_id]);
        assert_eq!(txs[1].spent, [box_id]);
    }

    #[test]
    fn scanner_checks_unrelated_outputs_and_keeps_bytes_for_both_owners() {
        let (store, block) = scan_fixture();
        let mut scanner = BlockScanner::load(store.read().unwrap().as_ref(), false).unwrap();
        let unrelated = scanner.scan(block.clone()).unwrap();
        assert!(unrelated.block.txs[0].outputs.is_empty());
        assert!(unrelated.records.is_none());

        let mut bad_id = block.clone();
        bad_id.transactions[0].outputs[0].box_id[0] ^= 1;
        assert!(matches!(
            scanner.scan(bad_id),
            Err(WalletServiceError::InvalidRequest(_))
        ));
        let mut bad_index = block.clone();
        bad_index.transactions[0].outputs[0].index += 1;
        assert!(matches!(
            scanner.scan(bad_index),
            Err(WalletServiceError::InvalidRequest(_))
        ));
        let mut bad_tx = block.clone();
        bad_tx.transactions[0].tx_id[0] ^= 1;
        assert!(matches!(
            scanner.scan(bad_tx),
            Err(WalletServiceError::InvalidRequest(_))
        ));

        let full = convert_block(block.clone(), None).unwrap();
        let output = &full.block.txs[0].outputs[0];
        scanner.trees.insert(output.ergo_tree_bytes.clone());
        scanner.matcher = BlockScanner::load(store.read().unwrap().as_ref(), true)
            .unwrap()
            .matcher;
        let both = scanner.scan(block).unwrap();
        assert_eq!(both.block.txs[0].outputs[0].box_bytes, output.box_bytes);
        assert_eq!(both.records.unwrap()[0].box_bytes, output.box_bytes);
    }

    #[test]
    fn empty_registry_rescan_clears_orphaned_scan_rows() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("wallet.redb")).unwrap());
        let store: Arc<dyn WalletStore> = Arc::new(RedbWalletStore::new(db));
        let mut write = store.begin_write().unwrap();
        write
            .replace_scan_box(&[11], [9; 32], 1, 0, vec![1, 2, 3])
            .unwrap();
        write.commit().unwrap();
        let chain = Arc::new(FakeChain {
            tip: CommittedTip::new(1, [1; 32]),
            blocks: vec![ChainBlock {
                block_id: [1; 32],
                height: 1,
                parent_id: [0; 32],
                header_bytes: Vec::new(),
                transactions: Vec::new(),
            }],
        });
        let service = WalletService::new(store.clone(), chain);
        service.rescan_full().unwrap();
        assert!(store.read().unwrap().scan_boxes(11).unwrap().is_empty());
    }

    #[test]
    fn bounded_genesis_rebuild_publishes_an_empty_cursor_without_fetching() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(RedbWalletStore::open_standalone(dir.path().join("wallet.redb")).unwrap());
        let cursors = Arc::new(Mutex::new(Vec::new()));
        let chain = Arc::new(RecordingChain {
            inner: FakeChain {
                tip: CommittedTip::new(0, [0; 32]),
                blocks: Vec::new(),
            },
            cursors: cursors.clone(),
        });
        let service = WalletService::new(store.clone(), chain);
        let report = service.rescan(0, 1).unwrap();
        assert!(report.completed);
        assert_eq!((report.to_height, report.blocks_processed), (0, 0));
        assert!(cursors.lock().unwrap().is_empty());
        let read = store.read().unwrap();
        assert_eq!(read.scan_cursor().unwrap().unwrap().height, 0);
        assert!(!read.scan_invalidated().unwrap());
        assert_eq!(read.rescan_state().unwrap(), RescanState::Idle);
    }

    #[test]
    fn bounded_rescan_at_next_height_is_zero_work() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("wallet.redb")).unwrap());
        let store = Arc::new(RedbWalletStore::new(db));
        let cursors = Arc::new(Mutex::new(Vec::new()));
        let chain = Arc::new(RecordingChain {
            inner: FakeChain {
                tip: CommittedTip::new(2, [2; 32]),
                blocks: Vec::new(),
            },
            cursors: cursors.clone(),
        });
        let service = WalletService::new(store.clone(), chain);

        let report = service.rescan(3, 1).unwrap();
        assert_eq!(report.blocks_processed, 0);
        assert_eq!(report.to_height, 2);
        assert!(report.completed);
        assert_eq!(report.tip, CommittedTip::new(2, [2; 32]));

        let to_tip = service.rescan_to_tip(3).unwrap();
        assert_eq!(to_tip.blocks_processed, 0);
        assert_eq!(to_tip.to_height, 2);
        assert!(to_tip.completed);
        assert!(cursors.lock().unwrap().is_empty());
        assert_eq!(
            store.read().unwrap().rescan_state().unwrap(),
            RescanState::Idle
        );
    }

    #[test]
    fn bounded_rescan_persists_running_before_fetch() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("wallet.redb")).unwrap());
        let store = Arc::new(RedbWalletStore::new(db));
        let chain = StateProbeChain {
            inner: FakeChain {
                tip: CommittedTip::new(1, [1; 32]),
                blocks: vec![ChainBlock {
                    block_id: [1; 32],
                    height: 1,
                    parent_id: [0; 32],
                    header_bytes: Vec::new(),
                    transactions: Vec::new(),
                }],
            },
            store: store.clone(),
        };
        let service = WalletService::new(store, Arc::new(chain));
        assert_eq!(service.rescan(0, 1).unwrap().blocks_processed, 1);
    }

    #[test]
    fn bounded_rescan_rejects_a_same_height_reorg_with_stale_tip() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("wallet.redb")).unwrap());
        let store = Arc::new(RedbWalletStore::new(db));
        let old_tip = CommittedTip::new(1, [1; 32]);
        let new_tip = CommittedTip::new(1, [9; 32]);
        let chain = Arc::new(ReorgAfterFetchChain {
            new_tip: new_tip.clone(),
            blocks: vec![ChainBlock {
                block_id: old_tip.header_id,
                height: 1,
                parent_id: [0; 32],
                header_bytes: Vec::new(),
                transactions: Vec::new(),
            }],
            tip: Arc::new(Mutex::new(old_tip.clone())),
            flipped: Arc::new(AtomicBool::new(false)),
        });
        let service = WalletService::new(store.clone(), chain);

        assert!(matches!(
            service.rescan(0, 1),
            Err(WalletServiceError::Chain(ChainClientError::StaleTip {
                expected,
                actual,
            })) if expected == old_tip && actual == new_tip
        ));
        assert!(matches!(
            store.read().unwrap().rescan_state().unwrap(),
            RescanState::Failed { .. }
        ));
        assert!(store.read().unwrap().scan_invalidated().unwrap());
    }

    #[test]
    fn bounded_rescan_persists_failed_on_apply_error() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("wallet.redb")).unwrap());
        let store = Arc::new(FailNthWriteStore {
            inner: RedbWalletStore::new(db),
            writes: AtomicUsize::new(0),
        });
        let chain = Arc::new(FakeChain {
            tip: CommittedTip::new(1, [1; 32]),
            blocks: vec![ChainBlock {
                block_id: [1; 32],
                height: 1,
                parent_id: [0; 32],
                header_bytes: Vec::new(),
                transactions: Vec::new(),
            }],
        });
        let service = WalletService::new(store.clone(), chain);

        assert!(service.rescan(0, 1).is_err());
        assert!(matches!(
            store.read().unwrap().rescan_state().unwrap(),
            RescanState::Failed { .. }
        ));
        assert!(store.read().unwrap().scan_invalidated().unwrap());
    }

    #[test]
    fn rescan_is_bounded_and_uses_the_chain_client() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("wallet.redb")).unwrap());
        let store: Arc<dyn WalletStore> = Arc::new(RedbWalletStore::new(db));
        let chain = Arc::new(FakeChain {
            tip: CommittedTip::new(2, [2; 32]),
            blocks: vec![
                ChainBlock {
                    block_id: [1; 32],
                    height: 1,
                    parent_id: [9; 32],
                    header_bytes: Vec::new(),
                    transactions: Vec::new(),
                },
                ChainBlock {
                    block_id: [2; 32],
                    height: 2,
                    parent_id: [1; 32],
                    header_bytes: Vec::new(),
                    transactions: Vec::new(),
                },
            ],
        });
        let service = WalletService::new(store.clone(), chain);
        let report = service.rescan(0, 1).unwrap();
        assert_eq!(report.blocks_processed, 1);
        assert!(!report.completed);
        assert_eq!(report.to_height, 1);
        assert_eq!(
            store.read().unwrap().scan_cursor().unwrap().unwrap().height,
            1
        );
        assert_eq!(
            store.read().unwrap().rescan_state().unwrap(),
            RescanState::Idle
        );
    }

    #[test]
    fn service_partial_rescan_rewinds_and_replays_three_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("wallet.redb")).unwrap());
        // Embedded mode shares the node's retained canonical chain index.
        let txn = db.begin_write().unwrap();
        for height in 1..=5u64 {
            txn.open_table(crate::wallet::tables::CHAIN_INDEX)
                .unwrap()
                .insert(height, [height as u8; 32].as_slice())
                .unwrap();
        }
        txn.commit().unwrap();
        let store: Arc<dyn WalletStore> = Arc::new(RedbWalletStore::new(db));
        let cursors = Arc::new(Mutex::new(Vec::new()));
        let chain = Arc::new(RecordingChain {
            inner: FakeChain {
                tip: CommittedTip::new(5, [5; 32]),
                blocks: (1..=5)
                    .map(|height| ChainBlock {
                        height,
                        block_id: [height as u8; 32],
                        parent_id: [(height - 1) as u8; 32],
                        header_bytes: Vec::new(),
                        transactions: vec![],
                    })
                    .collect(),
            },
            cursors: cursors.clone(),
        });
        let service = WalletService::new(store.clone(), chain);
        service.rescan_full().unwrap();
        cursors.lock().unwrap().clear();
        let report = service.rescan_to_tip(3).unwrap();
        assert_eq!(report.blocks_processed, 3);
        assert!(report.completed);
        assert_eq!(
            cursors.lock().unwrap().as_slice(),
            &[ChainCursor {
                height: 2,
                header_id: [2; 32]
            }]
        );
        assert!(!store.read().unwrap().scan_invalidated().unwrap());
    }

    #[test]
    fn rescan_to_tip_processes_large_tips_in_bounded_batches() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("wallet.redb")).unwrap());
        let store: Arc<dyn WalletStore> = Arc::new(RedbWalletStore::new(db));
        let mut blocks = Vec::new();
        let mut parent = [0; 32];
        for height in 1..=600 {
            let block_id = [((height % 255) + 1) as u8; 32];
            blocks.push(ChainBlock {
                block_id,
                height,
                parent_id: parent,
                header_bytes: Vec::new(),
                transactions: Vec::new(),
            });
            parent = block_id;
        }
        let cursors = Arc::new(Mutex::new(Vec::new()));
        let chain = Arc::new(RecordingChain {
            inner: FakeChain {
                tip: CommittedTip::new(600, parent),
                blocks,
            },
            cursors: cursors.clone(),
        });
        let service = WalletService::new(store.clone(), chain);
        let report = service.rescan_full().unwrap();
        assert!(report.completed);
        assert_eq!(report.blocks_processed, 600);
        assert_eq!(report.to_height, 600);
        assert_eq!(
            store.read().unwrap().scan_cursor().unwrap().unwrap().height,
            600
        );
        assert_eq!(
            store.read().unwrap().rescan_state().unwrap(),
            RescanState::Idle
        );
        assert!(!store.read().unwrap().scan_invalidated().unwrap());
        let cursors = cursors.lock().unwrap();
        assert_eq!(cursors.len(), 3);
        assert_eq!(
            cursors[0],
            ChainCursor {
                height: 0,
                header_id: [0; 32]
            }
        );
        assert_eq!(
            cursors[1],
            ChainCursor {
                height: 256,
                header_id: [2; 32]
            }
        );
        assert_eq!(
            cursors[2],
            ChainCursor {
                height: 512,
                header_id: [3; 32]
            }
        );
    }

    #[test]
    fn rescan_fetch_failure_is_persisted_as_failed_and_invalidated() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::create(dir.path().join("wallet.redb")).unwrap());
        let store: Arc<dyn WalletStore> = Arc::new(RedbWalletStore::new(db));
        let chain = Arc::new(FakeChain {
            tip: CommittedTip::new(2, [2; 32]),
            blocks: vec![ChainBlock {
                block_id: [1; 32],
                height: 1,
                parent_id: [0; 32],
                header_bytes: Vec::new(),
                transactions: Vec::new(),
            }],
        });
        let service = WalletService::new(store.clone(), chain);
        assert!(service.rescan_full().is_err());
        assert!(matches!(
            store.read().unwrap().rescan_state().unwrap(),
            RescanState::Failed { .. }
        ));
        assert!(store.read().unwrap().scan_invalidated().unwrap());
    }

    #[test]
    fn chain_client_remains_object_safe_for_runtime() {
        let client: &dyn ChainClient = &FakeChain {
            tip: CommittedTip::new(3, [4; 32]),
            blocks: Vec::new(),
        };
        assert_eq!(client.committed_tip().unwrap().height, 3);
    }
}

#[cfg(test)]
mod generation_store_tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn revoked_generation_aborts_pending_writes_and_preserves_successor() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            crate::wallet::RedbWalletStore::open_standalone(dir.path().join("wallet.redb"))
                .unwrap(),
        );
        let owns = Arc::new(AtomicBool::new(true));
        let owner = owns.clone();
        let guarded = generation_guarded_store(
            store.clone(),
            Arc::new(move || owner.load(Ordering::SeqCst)),
        );
        let mut pending = guarded.begin_write().unwrap();
        pending.set_rescan_state(&RescanState::Idle).unwrap();
        pending.set_scan_invalidated(false).unwrap();
        owns.store(false, Ordering::SeqCst);
        assert!(pending.commit().is_err());
        let mut successor = store.begin_write().unwrap();
        successor
            .set_rescan_state(&RescanState::Running { from_height: 9 })
            .unwrap();
        successor.set_scan_invalidated(false).unwrap();
        successor.commit().unwrap();
        assert!(guarded.persist_scan_invalidation(true).is_err());
        let read = store.read().unwrap();
        assert_eq!(
            read.rescan_state().unwrap(),
            RescanState::Running { from_height: 9 }
        );
        assert!(!read.scan_invalidated().unwrap());
    }
}
