//! `ScalaCompatBridge` — the read-side half of the Scala-compat API
//! surface. Implements `ergo_api::ChainParamsView` and
//! `ergo_api::NodeChainQuery` against the snapshot handle and a
//! lock-free `ChainStoreReader`.
//!
//! Kept in a sibling submodule of `api_bridge.rs` to keep the parent
//! file navigable. The `use super::*;` wildcard inherits
//! api_bridge.rs's full import environment so this is a pure
//! relocation — no visibility changes needed.

#[cfg(test)]
mod mempool_tests;
mod pool_fee_stats;

use super::*;
use ergo_api::compat::traits::{PoolScanOutcome, PoolTxFilter};
use ergo_api::compat::ChainReadError;
use ergo_ser::difficulty::decode_compact_bits;

/// Boot-time, immutable inputs to the Scala-compat surface. The values
/// here either don't change after the node starts (network, app version,
/// launch time) or are configured once and reflected as-is (rest API URL).
#[derive(Clone, Debug)]
pub struct ScalaCompatStatic {
    pub name: String,
    pub app_version: String,
    pub network: String,
    pub state_type: crate::config::StateType,
    pub voting_length: u32,
    pub launch_time_unix_ms: u64,
    pub rest_api_url: Option<String>,
    /// The same configured admission floor used by the mempool.
    pub min_relay_fee_nano_erg: u64,
}

/// Implements `ergo_api::NodeChainQuery` against the snapshot handle and
/// a lock-free read handle to the chain store. `/info` reads are
/// snapshot-only; id-keyed lookups go through the store reader. The two
/// paths are independent — neither blocks the main loop.
pub struct ScalaCompatBridge {
    handle: SnapshotHandle,
    static_cfg: Arc<ScalaCompatStatic>,
    store_reader: ChainStoreReader,
    /// Network difficulty schedule for the NiPoPoW on-demand prover
    /// (`/nipopow/proof/*`). Wired from `chain_spec.difficulty` at
    /// boot, mirroring `StateStore::set_difficulty_params`.
    difficulty_params: ergo_chain_spec::DifficultyParams,
    fee_ranking: std::sync::Mutex<Option<pool_fee_stats::PoolFeeRankingCache>>,
    /// The extra index, when it is enabled.
    indexer: Option<Arc<dyn ergo_indexer::IndexerQuery>>,
}

/// One state of the pool, with its ranking when there is a fee model.
struct FeeView {
    snap: Arc<crate::snapshot::NodeSnapshot>,
    model: Option<(
        pool_fee_stats::FeeCapacityModel,
        Arc<[pool_fee_stats::PoolFeeEntry]>,
    )>,
}

impl ScalaCompatBridge {
    pub fn new(
        handle: SnapshotHandle,
        static_cfg: ScalaCompatStatic,
        store_reader: ChainStoreReader,
        difficulty_params: ergo_chain_spec::DifficultyParams,
    ) -> Self {
        Self {
            handle,
            static_cfg: Arc::new(static_cfg),
            store_reader,
            difficulty_params,
            fee_ranking: std::sync::Mutex::new(None),
            indexer: None,
        }
    }

    /// Report the extra index in `/info` as `isExplorer`.
    pub fn with_indexer(mut self, indexer: Option<Arc<dyn ergo_indexer::IndexerQuery>>) -> Self {
        self.indexer = indexer;
        self
    }

    fn ranked_pool(
        &self,
        snap: &Arc<crate::snapshot::NodeSnapshot>,
    ) -> Arc<[pool_fee_stats::PoolFeeEntry]> {
        let mut cache = self
            .fee_ranking
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(cached) = cache.as_ref() {
            if cached
                .snapshot
                .upgrade()
                .is_some_and(|previous| Arc::ptr_eq(&previous, snap))
            {
                return cached.ranked.clone();
            }
        }
        let ranked: Arc<[_]> =
            pool_fee_stats::rank_pool_by_fee_per_byte(&snap.pool_full_txs, &pool_costs(snap))
                .into();
        *cache = Some(pool_fee_stats::PoolFeeRankingCache {
            snapshot: Arc::downgrade(snap),
            ranked: ranked.clone(),
        });
        ranked
    }

    fn observed_fee_model(
        &self,
        snap: &crate::snapshot::NodeSnapshot,
    ) -> Option<pool_fee_stats::FeeCapacityModel> {
        if self.static_cfg.state_type != crate::config::StateType::Utxo {
            return None;
        }
        fee_model(snap, self.store_reader.committed_tip().ok().flatten())
    }

    /// The pool and the recent blocks as fees are judged by.
    fn fee_view(&self) -> FeeView {
        let snap = self.handle.load_full();
        let model = self.observed_fee_model(&snap);
        FeeView {
            model: model.map(|model| (model, self.ranked_pool(&snap))),
            snap,
        }
    }

    /// The fee to get in within `minutes`, the relay floor without a forecast.
    fn fee_within(&self, pool: &FeeView, minutes: u32, tx_size_bytes: u32) -> u64 {
        let wait_ms = u64::from(minutes).saturating_mul(60_000);
        self.fee_estimate(pool, wait_ms, tx_size_bytes, 0)
            .recommended_fee_nano_erg
            .and_then(|fee| fee.parse().ok())
            .unwrap_or(self.static_cfg.min_relay_fee_nano_erg)
            .min(i64::MAX as u64)
    }

    fn fee_estimate(
        &self,
        pool: &FeeView,
        target_wait_ms: u64,
        tx_size_bytes: u32,
        tx_cost_units: u64,
    ) -> ergo_api::types::ApiFeeEstimate {
        let target_wait_ms = target_wait_ms.min(pool_fee_stats::MAX_ESTIMATE_WAIT_MS);
        let floor = self.static_cfg.min_relay_fee_nano_erg;
        let mut estimate = ergo_api::types::ApiFeeEstimate {
            available: false, confidence: "insufficient_data".into(),
            reason: Some("need at least four fresh contiguous canonical blocks, three valid timestamp intervals and three confirmed fee-paying transactions".into()),
            sample_blocks: pool.snap.recent_blocks.len() as u32,
            confirmed_fee_paying_transactions: pool.snap.recent_blocks.iter().filter_map(|b| b.fee_observation.as_ref())
                .fold(0u32, |count, sample| count.saturating_add(sample.fee_paying_transactions)),
            observed_block_interval_ms: None, block_byte_capacity: None, block_cost_capacity: None,
            observed_median_fee_per_byte_nano_erg: None,
            target_wait_ms, target_feasible: false, tx_size_bytes, tx_cost_units,
            recommended_fee_nano_erg: None, estimated_wait_ms: None, estimate_capped: false,
        };
        if self.static_cfg.state_type != crate::config::StateType::Utxo {
            estimate.reason = Some("observed fee estimates require UTXO state".into());
            return estimate;
        }
        if tx_size_bytes == 0 {
            estimate.reason = Some("transaction size must be nonzero".into());
            return estimate;
        }
        let Some((model, ranked)) = &pool.model else {
            return estimate;
        };
        if u64::from(tx_size_bytes) > model.bytes_per_block || tx_cost_units > model.cost_per_block
        {
            estimate.reason = Some("transaction exceeds the projected per-block capacity".into());
            return estimate;
        }
        let fee = model.recommendation(ranked, target_wait_ms, tx_size_bytes, tx_cost_units, floor);
        let (wait_ms, capped) = model.wait_for_fee(ranked, fee, tx_size_bytes, tx_cost_units);
        estimate.available = true;
        estimate.confidence = if model.sample_blocks >= 16 && model.confirmed_transactions >= 32 {
            "medium"
        } else {
            "low"
        }
        .into();
        estimate.reason = None;
        estimate.sample_blocks = model.sample_blocks;
        estimate.confirmed_fee_paying_transactions = model.confirmed_transactions;
        estimate.observed_block_interval_ms = Some(model.interval_ms);
        estimate.block_byte_capacity = Some(model.bytes_per_block);
        estimate.block_cost_capacity = Some(model.cost_per_block);
        estimate.observed_median_fee_per_byte_nano_erg =
            model.median_fee_rate.map(|rate| rate.to_string());
        estimate.target_feasible = target_wait_ms >= model.interval_ms;
        estimate.recommended_fee_nano_erg = Some(fee.to_string());
        estimate.estimated_wait_ms = Some(wait_ms);
        estimate.estimate_capped = capped;
        estimate
    }

    pub fn into_dyn(self) -> Arc<dyn NodeChainQuery> {
        Arc::new(self)
    }

    /// Hand the bridge to the API as a `ChainParamsView`. Same
    /// instance — the `Arc` holds it once.
    pub fn into_chain_params(self: Arc<Self>) -> Arc<dyn ergo_api::ChainParamsView> {
        self
    }
}

impl ergo_api::ChainParamsView for ScalaCompatBridge {
    fn storage_fee_factor_for_validation_at(&self, h: u32) -> Option<i32> {
        debug_assert!(
            h > 0,
            "ChainParamsView called with h == 0; the storage-rent handler must short-circuit before this point"
        );
        if h == 0 {
            return None;
        }
        let prev = h - 1;
        self.store_reader
            .active_params_at(prev)
            .ok()
            .flatten()
            .map(|p| p.storage_fee_factor)
    }

    fn compute_storage_fee(&self, box_bytes_len: i32, storage_fee_factor: i32) -> i32 {
        ergo_validation::storage_rent::compute_storage_fee(box_bytes_len, storage_fee_factor)
    }
}

impl NodeChainQuery for ScalaCompatBridge {
    fn applied_chain_at_heights(
        &self,
        heights: &[u32],
    ) -> Result<Option<ergo_rest_json::mining_inspection::MiningAppliedChainJson>, ChainReadError>
    {
        use ergo_rest_json::mining_inspection::{MiningAppliedChainJson, MiningChainTipJson};
        self.store_reader
            .applied_chain_at_heights(heights)
            .map(|snapshot| {
                snapshot.map(|s| MiningAppliedChainJson {
                    tip: MiningChainTipJson {
                        height: s.tip_height,
                        block_id: hex::encode(s.tip_id),
                    },
                    blocks: s
                        .blocks
                        .into_iter()
                        .map(|(h, id)| (h, id.map(hex::encode)))
                        .collect(),
                })
            })
            .map_err(|e| ChainReadError::from(BridgeError::from(e)))
    }

    fn snapshots_info(&self) -> Vec<(i32, String)> {
        // Mirrored into the published snapshot once per sync_tick from the
        // action loop's Mode-2 serve cache (`SnapshotState`), so this REST
        // read always agrees with the P2P `SnapshotsInfo` reply.
        self.handle.load().snapshot_manifests.clone()
    }

    fn info(&self) -> ScalaInfo {
        let snap = self.handle.load();
        let cfg = &self.static_cfg;

        // Read the active protocol parameter set straight from the
        // snapshot. The snapshot builder reads it once per sync_tick
        // from `voted_params` at the current full-block tip; the table
        // is populated atomically with each epoch-start block's apply
        // and reconciled on every `StateStore::open`. There is no
        // runtime fallback to launch defaults.
        //
        // Known cosmetic gap: `subblocks_per_block` is `u32` in our DTO
        // but `Option[Int]` in Scala. For pre-EIP37 epochs (active
        // `epoch_start_height < 843_776`) Scala emits `null`, we emit
        // `0`. Live mainnet is post-EIP37 and the API is loopback-only,
        // so steady-state operators see byte-exact parity.
        let p = &snap.active_params;
        let parameters = Parameters {
            output_cost: p.output_cost as u64,
            token_access_cost: p.token_access_cost as u64,
            max_block_cost: p.max_block_cost as u64,
            height: p.epoch_start_height,
            max_block_size: p.max_block_size as u32,
            data_input_cost: p.data_input_cost as u64,
            block_version: p.block_version,
            input_cost: p.input_cost as u64,
            storage_fee_factor: p.storage_fee_factor,
            subblocks_per_block: p.subblocks_per_block.unwrap_or(0) as u32,
            min_value_per_byte: p.min_value_per_byte as u64,
        };

        ScalaInfo {
            last_mempool_update_time: snap.last_mempool_update_unix_ms,
            current_time: unix_now_ms(),
            network: cfg.network.clone(),
            name: cfg.name.clone(),
            state_type: cfg.state_type.as_str().to_owned(),
            // Decoded from the best-header tip's nBits. `u64` is a
            // Scala-surface cap only — native truth is the full-precision
            // String on `ApiTip`; this saturates if difficulty ever
            // exceeds `u64` (well above observed mainnet).
            difficulty: u64::try_from(decode_compact_bits(snap.tip.best_header.n_bits))
                .unwrap_or(u64::MAX),
            best_full_header_id: snap.tip.best_full_block.header_id.clone(),
            best_header_id: snap.tip.best_header.header_id.clone(),
            peers_count: snap.status.peer_count,
            unconfirmed_count: snap.mempool.size,
            app_version: cfg.app_version.clone(),
            // Both EIPs are required to sync mainnet at all, so reporting
            // `true` is accurate any time this node successfully validates
            // post-activation blocks. If we add testnet config later that
            // disables either, gate these on the active config.
            eip37_supported: true,
            state_root: snap.tip.best_full_block.state_root_avl.clone(),
            genesis_block_id: hex::encode(snap.genesis_block_id),
            rest_api_url: cfg.rest_api_url.clone(),
            previous_full_header_id: snap.tip.best_full_block.parent_id.clone(),
            full_height: snap.tip.best_full_block.height,
            headers_height: snap.tip.best_header.height,
            state_version: snap.tip.best_full_block.header_id.clone(),
            full_blocks_score: score_to_u128(&snap.best_full_block_score),
            // SyncState::best_known_header_height() via the snapshot — the network-best-height notion Scala's maxPeerHeight tracks.
            max_peer_height: snap.max_peer_height,
            launch_time: cfg.launch_time_unix_ms,
            // Clients call `/blockchain/*` only when this is set. True while
            // the index syncs, when those routes say so; false once it halted.
            is_explorer: self.indexer.as_ref().is_some_and(|indexer| {
                !matches!(indexer.status(), ergo_indexer::IndexerStatus::Halted(_))
            }),
            last_seen_message_time: snap.last_seen_message_unix_ms,
            eip27_supported: true,
            headers_score: score_to_u128(&snap.best_header_score),
            parameters,
            is_mining: snap.mining_enabled,
        }
    }

    fn votes_history(&self) -> ergo_api::types::ApiVotesHistory {
        // Legacy best-effort: a failed read still answers with an empty history.
        self.try_votes_history()
            .unwrap_or_else(|_| ergo_api::types::ApiVotesHistory {
                epoch_length: self.static_cfg.voting_length,
                current_height: self.handle.load().tip.best_full_block.height,
                changes: Vec::new(),
            })
    }

    fn try_votes_history(&self) -> Result<ergo_api::types::ApiVotesHistory, ChainReadError> {
        let current_height = self.handle.load().tip.best_full_block.height;
        let rows = self.store_reader.voted_params_history().map_err(|e| {
            warn!(handler = "votes_history", error = %e, "voted-params store read failed");
            ChainReadError::from(super::error::BridgeError::from(e))
        })?;
        Ok(build_votes_history(
            &rows,
            self.static_cfg.voting_length,
            current_height,
        ))
    }

    fn header_ids_at_height(&self, height: u32) -> Vec<String> {
        self.try_header_ids_at_height(height).unwrap_or_default()
    }

    fn try_header_ids_at_height(&self, height: u32) -> Result<Vec<String>, ChainReadError> {
        // HEADERS_BY_HEIGHT lists the best-header-chain id first, followed
        // by validated orphans at this height, matching Scala's heightIdsKey.
        self.store_reader.header_ids_at_height_all(height)
            .map(|ids| ids.into_iter().map(hex::encode).collect())
            .map_err(|e| {
                warn!(handler = "header_ids_at_height_all", height, error = %e, "scala-compat handler failed");
                ChainReadError::from(BridgeError::from(e))
            })
    }

    fn full_block_by_id(&self, header_id_hex: &str) -> Option<ScalaFullBlock> {
        self.try_full_block_by_id(header_id_hex).ok().flatten()
    }

    fn try_full_block_by_id(
        &self,
        header_id_hex: &str,
    ) -> Result<Option<ScalaFullBlock>, ChainReadError> {
        // A malformed id names no block at all — absent, not a failure.
        let Some(header_id) = parse_header_id(header_id_hex) else {
            return Ok(None);
        };
        assemble_full_block(&self.store_reader, &header_id).map_err(|e| {
            warn!(handler = "full_block_by_id", header_id = %header_id_hex, error = %e, "scala-compat handler failed");
            ChainReadError::from(e)
        })
    }

    fn header_by_id(&self, header_id_hex: &str) -> Option<ScalaHeader> {
        self.try_header_by_id(header_id_hex).ok().flatten()
    }

    fn try_header_by_id(&self, header_id_hex: &str) -> Result<Option<ScalaHeader>, ChainReadError> {
        let Some(header_id) = parse_header_id(header_id_hex) else {
            return Ok(None);
        };
        load_and_encode_header(&self.store_reader, &header_id).map_err(|e| {
            warn!(handler = "header_by_id", header_id = %header_id_hex, error = %e, "scala-compat handler failed");
            ChainReadError::from(e)
        })
    }

    fn block_transactions_by_id(&self, header_id_hex: &str) -> Option<ScalaBlockTransactions> {
        self.try_block_transactions_by_id(header_id_hex)
            .ok()
            .flatten()
    }

    fn try_block_transactions_by_id(
        &self,
        header_id_hex: &str,
    ) -> Result<Option<ScalaBlockTransactions>, ChainReadError> {
        let Some(header_id) = parse_header_id(header_id_hex) else {
            return Ok(None);
        };
        load_and_encode_block_transactions(&self.store_reader, &header_id).map_err(|e| {
            warn!(handler = "block_transactions_by_id", header_id = %header_id_hex, error = %e, "scala-compat handler failed");
            ChainReadError::from(e)
        })
    }

    fn nipopow_header_by_id(
        &self,
        header_id_hex: &str,
    ) -> Option<ergo_rest_json::types::ScalaPopowHeader> {
        let header_id = parse_header_id(header_id_hex)?;
        let ph = match self.store_reader.popow_header_by_id(&header_id) {
            Ok(Some(ph)) => ph,
            Ok(None) => return None,
            Err(e) => {
                warn!(handler = "nipopow_header_by_id", header_id = %header_id_hex, error = %e, "scala-compat handler failed");
                return None;
            }
        };
        match super::nipopow::encode_popow_header(&ph) {
            Ok(dto) => Some(dto),
            Err(e) => {
                warn!(handler = "nipopow_header_by_id", header_id = %header_id_hex, error = %e, "popow header encode failed");
                None
            }
        }
    }

    fn nipopow_header_at_height(
        &self,
        height: u32,
    ) -> Option<ergo_rest_json::types::ScalaPopowHeader> {
        let ph = match self.store_reader.popow_header_at_height(height) {
            Ok(Some(ph)) => ph,
            Ok(None) => return None,
            Err(e) => {
                warn!(handler = "nipopow_header_at_height", height, error = %e, "scala-compat handler failed");
                return None;
            }
        };
        match super::nipopow::encode_popow_header(&ph) {
            Ok(dto) => Some(dto),
            Err(e) => {
                warn!(handler = "nipopow_header_at_height", height, error = %e, "popow header encode failed");
                None
            }
        }
    }

    fn try_nipopow_header_at_height(
        &self,
        height: u32,
    ) -> Result<Option<ergo_rest_json::types::ScalaPopowHeader>, ChainReadError> {
        let ph = self.store_reader.popow_header_at_height(height).map_err(|e| {
            warn!(handler = "try_nipopow_header_at_height", height, error = %e, "v1 store read failed");
            ChainReadError::from(super::error::BridgeError::from(e))
        })?;
        ph.as_ref()
            .map(super::nipopow::encode_popow_header)
            .transpose()
            .map_err(ChainReadError::from)
    }

    fn nipopow_proof(
        &self,
        m: u32,
        k: u32,
        header_id_hex: Option<&str>,
    ) -> Result<ergo_rest_json::types::ScalaNipopowProof, String> {
        // Handler pre-validates hex; belt-and-braces here because the
        // trait is also reachable from tests/other bridges.
        let header_id_opt = match header_id_hex {
            Some(hex_str) => Some(
                parse_header_id(hex_str).ok_or_else(|| "Wrong modifierId format".to_string())?,
            ),
            None => None,
        };
        // One consistent meta read supplies BOTH the best-header height
        // and the availability mode — mixing the snapshot's height with
        // the store's mode could tear across a bootstrap transition.
        let meta = self
            .store_reader
            .chain_state_meta()
            .map_err(|e| format!("chain state unavailable: {e}"))?
            .ok_or_else(|| "chain state unavailable: store is empty".to_string())?;
        let is_dense = !matches!(
            meta.header_availability,
            ergo_state::chain::HeaderAvailability::PoPowSparse { .. }
        );
        let proof = self
            .store_reader
            .prove_nipopow(
                m,
                k,
                header_id_opt,
                meta.best_header_height,
                is_dense,
                &self.difficulty_params,
            )
            .map_err(|e| e.to_string())?;
        super::nipopow::encode_nipopow_proof(&proof).map_err(|e| e.to_string())
    }

    fn proof_for_tx(&self, header_id_hex: &str, tx_id_hex: &str) -> Option<ScalaMerkleProof> {
        self.try_proof_for_tx(header_id_hex, tx_id_hex)
            .ok()
            .flatten()
    }

    fn try_proof_for_tx(
        &self,
        header_id_hex: &str,
        tx_id_hex: &str,
    ) -> Result<Option<ScalaMerkleProof>, ChainReadError> {
        let (Some(header_id), Some(tx_id)) =
            (parse_header_id(header_id_hex), parse_header_id(tx_id_hex))
        else {
            return Ok(None);
        };
        build_proof_for_tx(&self.store_reader, &header_id, &tx_id).map_err(|e| {
            warn!(handler = "proof_for_tx", header_id = %header_id_hex, tx_id = %tx_id_hex, error = %e, "scala-compat handler failed");
            ChainReadError::from(e)
        })
    }

    fn modifier_by_id(&self, modifier_id_hex: &str) -> Option<ScalaBlockSection> {
        self.try_modifier_by_id(modifier_id_hex).ok().flatten()
    }

    fn try_modifier_by_id(
        &self,
        modifier_id_hex: &str,
    ) -> Result<Option<ScalaBlockSection>, ChainReadError> {
        let Some(id) = parse_header_id(modifier_id_hex) else {
            return Ok(None);
        };
        load_and_encode_modifier_by_id(&self.store_reader, &id).map_err(|e| {
            warn!(handler = "modifier_by_id", modifier_id = %modifier_id_hex, error = %e, "scala-compat handler failed");
            ChainReadError::from(e)
        })
    }

    fn last_headers(&self, count: u32) -> Vec<ScalaHeader> {
        if count == 0 {
            return Vec::new();
        }
        let tip = self.handle.load().tip.best_header.height;
        // Saturating sub: if `count` exceeds the chain length, start at 1
        // (genesis). Inclusive range, ascending.
        let lo = tip.saturating_sub(count - 1).max(1);
        load_headers_in_range(&self.store_reader, lo, tip)
    }

    fn chain_slice(&self, from_height: u32, to_height: u32) -> Vec<ScalaHeader> {
        let tip = self.handle.load().tip.best_header.height;
        if tip == 0 {
            return Vec::new();
        }
        // Scala: `top = headerIdsAtHeight(toHeight).headOption.flatMap(...).orElse(bestHeaderOpt)`.
        // We approximate "header exists at this height" via the canonical
        // chain index — equivalent for non-fork chains, matches
        // `header_ids_at_height`'s scope for forked ones. The handler
        // passes `u32::MAX` for negative `toHeight` so this branch falls
        // through to tip, identical to Scala's `orElse(bestHeaderOpt)`.
        let top = match self.store_reader.get_header_id_at_height(to_height) {
            Ok(Some(_)) => to_height,
            _ => tip,
        };
        if top == 0 {
            return Vec::new();
        }
        // headerChainBack(MaxHeaders, top, _.height <= from + 1) — start
        // header always included, parents added until predicate triggers
        // (and the triggering header is included). For a canonical chain
        // this collapses to a contiguous height range.
        const MAX_HEADERS: u32 = 16_384;
        let lo = if top <= from_height.saturating_add(1) {
            // Predicate triggers at start; only the start header is returned.
            top
        } else {
            // Lowest height included is from + 1, capped at MAX_HEADERS
            // entries from top walking back, and never below 1.
            let raw_lo = from_height.saturating_add(1);
            let cap_lo = top.saturating_sub(MAX_HEADERS - 1);
            raw_lo.max(cap_lo).max(1)
        };
        load_headers_in_range(&self.store_reader, lo, top)
    }

    fn try_last_headers(&self, count: u32) -> Result<Vec<ScalaHeader>, ChainReadError> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let tip = self.handle.load().tip.best_header.height;
        let lo = tip.saturating_sub(count - 1).max(1);
        super::block_reassembly::try_load_headers_in_range(&self.store_reader, lo, tip)
            .map_err(ChainReadError::from)
    }

    fn try_chain_slice(
        &self,
        from_height: u32,
        to_height: u32,
    ) -> Result<Vec<ScalaHeader>, ChainReadError> {
        let tip = self.handle.load().tip.best_header.height;
        if tip == 0 {
            return Ok(Vec::new());
        }
        let top = match self
            .store_reader
            .get_header_id_at_height(to_height)
            .map_err(|e| ChainReadError::from(super::error::BridgeError::from(e)))?
        {
            Some(_) => to_height,
            None => tip,
        };
        if top == 0 {
            return Ok(Vec::new());
        }
        // Preserve chain_slice's exclusive lower bound and trailing-header cap.
        const MAX_HEADERS: u32 = 16_384;
        let lo = if top <= from_height.saturating_add(1) {
            top
        } else {
            let raw_lo = from_height.saturating_add(1);
            let cap_lo = top.saturating_sub(MAX_HEADERS - 1);
            raw_lo.max(cap_lo).max(1)
        };
        super::block_reassembly::try_load_headers_in_range(&self.store_reader, lo, top)
            .map_err(ChainReadError::from)
    }

    fn peers_all(&self) -> Vec<ScalaPeer> {
        self.handle
            .load()
            .peers
            .iter()
            .map(project_scala_peer)
            .collect()
    }

    fn peers_connected(&self) -> Vec<ScalaPeer> {
        self.handle
            .load()
            .peers
            .iter()
            .filter(|p| p.state == ergo_api::types::ApiPeerState::Active)
            .map(project_scala_peer)
            .collect()
    }

    fn peers_blacklisted(&self) -> ScalaBlacklistedPeers {
        // Format each banned IP as Java `InetAddress.toString()`
        // emits — `/literal-ip` for raw IPs (no hostname bound).
        // Matches Scala's `ErgoPeersApiRoute.scala:98-102` wire
        // shape: bare-IP entries get the leading slash, while
        // hostnames (which we don't track) would be
        // `hostname/literal-ip`. Source: `NodeSnapshot.banned_ips`,
        // populated each tick by `PeerManager::currently_banned_ips`
        // (expired entries already filtered out at snapshot time).
        let snap = self.handle.load();
        let addresses = snap.banned_ips.iter().map(|ip| format!("/{ip}")).collect();
        ScalaBlacklistedPeers { addresses }
    }

    fn peers_status(&self) -> ergo_api::compat::types::ScalaPeersStatus {
        // `current_system_time` is the node's clock at response
        // time (Scala parity: `PeersStatusResponse.currentSystemTime`).
        // `last_incoming_message` sources from
        // `NodeSnapshot.last_seen_message_unix_ms` — already
        // computed by `snapshot_emit::build` as the max
        // `last_seen_message_unix_ms` across peers (most recent
        // inbound message arrival).
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let snap = self.handle.load();
        ergo_api::compat::types::ScalaPeersStatus {
            last_incoming_message: snap.last_seen_message_unix_ms,
            current_system_time: now,
        }
    }

    // (peers_blacklisted is implemented above — see the override
    // following peers_connected for the snapshot.banned_ips read +
    // /literal-ip formatting.)

    fn peers_sync_info(&self) -> Vec<ergo_api::compat::types::ScalaSyncInfoEntry> {
        // Per-peer projection from the snapshot's
        // `peer_sync: HashMap<SocketAddr, PeerSyncProjection>`.
        // Populated by `SyncCoordinator::on_sync_info` each time a
        // SyncInfo message arrives; evicted by
        // `on_peer_disconnected`.
        //
        // Two honesty filters:
        // (1) Peers without an observation yet (handshaking, no
        //     SyncInfo round-trip completed) are OMITTED — don't
        //     fabricate `status="unknown"`.
        // (2) Peers WITH an observation but no overlap with our
        //     best chain (V1: no height in SyncInfo; V2: no peer-
        //     header on our chain) are ALSO omitted — emitting
        //     `height=0` would fabricate a value we don't have.
        //     This is a coverage gap from the underlying P2P
        //     message format (V1 SyncInfo doesn't carry height,
        //     V2 carries headers from which we can only infer
        //     overlap-height); /peers/syncInfo surfaces only the
        //     peers we have a real height for.
        let snap = self.handle.load();
        snap.peer_sync
            .iter()
            .filter_map(|(addr, proj)| {
                let height = proj.peer_height?;
                Some(ergo_api::compat::types::ScalaSyncInfoEntry {
                    address: addr.to_string(),
                    height,
                    status: proj.status.to_string(),
                })
            })
            .collect()
    }

    fn peers_track_info(&self) -> ergo_api::compat::types::ScalaTrackInfo {
        // Snapshotted `DeliveryCounters` from
        // `state.coordinator.delivery()` — the publish loop
        // refreshes them each `sync_tick`. Saturating-cast already
        // applied at snapshot time so the wire u32 can't overflow.
        let snap = self.handle.load();
        ergo_api::compat::types::ScalaTrackInfo {
            num_requested: snap.delivery_counts.requested,
            num_received: snap.delivery_counts.received,
            num_failed: snap.delivery_counts.failed,
        }
    }

    fn pool_tx_ids(&self) -> Vec<String> {
        self.handle
            .load()
            .mempool_transactions
            .transactions
            .iter()
            .map(|t| t.tx_id.clone())
            .collect()
    }

    fn pool_contains(&self, tx_id_hex: &str) -> bool {
        self.handle
            .load()
            .mempool_transactions
            .transactions
            .iter()
            .any(|t| t.tx_id == tx_id_hex)
    }

    fn pool_size(&self) -> u32 {
        self.handle.load().mempool_transactions.transactions.len() as u32
    }

    fn pool_tx_ids_bounded(
        &self,
        max_items: u32,
        max_scan_rows: u32,
        max_scan_bytes: u64,
        filter: Option<&PoolTxFilter<'_>>,
        visit: &mut dyn FnMut(String) -> bool,
    ) -> PoolScanOutcome {
        if max_items == 0 {
            return PoolScanOutcome::ItemLimit;
        }
        if max_scan_rows == 0 || max_scan_bytes == 0 {
            return PoolScanOutcome::ScanLimit;
        }
        if let Some(filter) = filter {
            if !matches!(filter, PoolTxFilter::Ids(_)) {
                let snap = self.handle.load();
                let mut emitted = 0u32;
                let mut scanned = 0u32;
                let mut scanned_bytes = 0u64;
                for (id, bytes) in snap.pool_full_txs.iter() {
                    if scanned >= max_scan_rows {
                        return PoolScanOutcome::ScanLimit;
                    }
                    scanned = scanned.saturating_add(1);
                    scanned_bytes = scanned_bytes.saturating_add(bytes.len() as u64);
                    if scanned_bytes > max_scan_bytes {
                        return PoolScanOutcome::ScanLimit;
                    }
                    let Some(tx) = parse_pool_tx(bytes) else {
                        continue;
                    };
                    let id_hex = hex::encode(id.as_bytes());
                    if !pool_tx_matches_filter(&tx, Some(filter), &id_hex) {
                        continue;
                    }
                    emitted = emitted.saturating_add(1);
                    if !visit(id_hex) {
                        return PoolScanOutcome::Cancelled;
                    }
                    if emitted >= max_items {
                        return PoolScanOutcome::ItemLimit;
                    }
                }
                return PoolScanOutcome::Complete;
            }
        }
        let snap = self.handle.load();
        let mut emitted = 0u32;
        let mut scanned_bytes = 0u64;
        for (index, row) in snap.mempool_transactions.transactions.iter().enumerate() {
            if index as u64 >= u64::from(max_scan_rows) {
                return PoolScanOutcome::ScanLimit;
            }
            scanned_bytes = scanned_bytes.saturating_add(u64::from(row.size_bytes));
            if scanned_bytes > max_scan_bytes {
                return PoolScanOutcome::ScanLimit;
            }
            let matches = match filter {
                None => true,
                Some(PoolTxFilter::Ids(ids)) => ids.contains(&row.tx_id),
                Some(_) => false,
            };
            if !matches {
                continue;
            }
            emitted = emitted.saturating_add(1);
            if !visit(row.tx_id.clone()) {
                return PoolScanOutcome::Cancelled;
            }
            if emitted >= max_items {
                return PoolScanOutcome::ItemLimit;
            }
        }
        PoolScanOutcome::Complete
    }

    fn pool_txs_bounded(
        &self,
        offset: u32,
        max_items: u32,
        max_scan_rows: u32,
        max_scan_bytes: u64,
        filter: Option<&PoolTxFilter<'_>>,
        visit: &mut dyn FnMut(ergo_api::compat::types::ScalaUnconfirmedTransaction) -> bool,
    ) -> PoolScanOutcome {
        if max_items == 0 {
            return PoolScanOutcome::ItemLimit;
        }
        if max_scan_rows == 0 || max_scan_bytes == 0 {
            return PoolScanOutcome::ScanLimit;
        }
        let snap = self.handle.load();
        let start = match usize::try_from(offset) {
            Ok(start) => start,
            Err(_) => return PoolScanOutcome::Complete,
        };
        if start >= snap.pool_full_txs.len() {
            return PoolScanOutcome::Complete;
        }
        let mut emitted = 0u32;
        let mut scanned = 0u32;
        let mut scanned_bytes = 0u64;
        for (index, (id, bytes)) in snap.pool_full_txs.iter().enumerate().skip(start) {
            if scanned >= max_scan_rows {
                return PoolScanOutcome::ScanLimit;
            }
            scanned = scanned.saturating_add(1);
            scanned_bytes = scanned_bytes.saturating_add(bytes.len() as u64);
            if scanned_bytes > max_scan_bytes {
                return PoolScanOutcome::ScanLimit;
            }
            let id_hex = hex::encode(id.as_bytes());
            if matches!(filter, Some(PoolTxFilter::Ids(ids)) if !ids.contains(&id_hex)) {
                continue;
            }
            let Some(tx) = parse_pool_tx(bytes) else {
                continue;
            };
            if !pool_tx_matches_filter(&tx, filter, &id_hex) {
                continue;
            }
            let Some(transaction) = encode_pool_tx(id, bytes, &tx) else {
                continue;
            };
            let cost = snap
                .mempool_transactions
                .transactions
                .get(index)
                .filter(|row| row.tx_id == id_hex)
                .or_else(|| {
                    snap.mempool_transactions
                        .transactions
                        .iter()
                        .find(|row| row.tx_id == id_hex)
                })
                .map(|row| row.validation_cost_units);
            emitted = emitted.saturating_add(1);
            if !visit(ergo_api::compat::types::ScalaUnconfirmedTransaction { transaction, cost }) {
                return PoolScanOutcome::Cancelled;
            }
            if emitted >= max_items {
                return PoolScanOutcome::ItemLimit;
            }
        }
        PoolScanOutcome::Complete
    }

    fn pool_txs_paged(
        &self,
        offset: u32,
        limit: u32,
    ) -> Vec<ergo_api::compat::types::ScalaUnconfirmedTransaction> {
        let snap = self.handle.load();
        let costs = pool_costs(&snap);
        snap.pool_full_txs
            .iter()
            .skip(offset as usize)
            .take(limit as usize)
            .filter_map(|(id, bytes)| pool_bytes_to_scala_tx(id, bytes, &costs))
            .collect()
    }

    fn pool_tx_by_id(
        &self,
        tx_id_hex: &str,
    ) -> Option<ergo_api::compat::types::ScalaUnconfirmedTransaction> {
        let target_bytes: [u8; 32] = hex::decode(tx_id_hex).ok()?.try_into().ok()?;
        let snap = self.handle.load();
        let (id, bytes) = snap
            .pool_full_txs
            .iter()
            .find(|(id, _)| id.as_bytes() == &target_bytes)?;
        let tx = parse_pool_tx(bytes)?;
        let tx = encode_pool_tx(id, bytes, &tx)?;
        // Cost of this one row only; no per-request map of the whole pool.
        let cost = snap
            .mempool_transactions
            .transactions
            .iter()
            .find(|row| row.tx_id == tx.id)
            .map(|row| row.validation_cost_units);
        Some(ergo_api::compat::types::ScalaUnconfirmedTransaction {
            transaction: tx,
            cost,
        })
    }

    fn pool_txs_by_ergo_tree(
        &self,
        tree_bytes: &[u8],
    ) -> Vec<ergo_api::compat::types::ScalaUnconfirmedTransaction> {
        // Single snapshot load — every pool tx scanned against the
        // same point-in-time view. Parse-failures are silently
        // skipped, as `pool_txs_paged` skips malformed pool entries.
        let snap = self.handle.load();
        let costs = pool_costs(&snap);
        snap.pool_full_txs
            .iter()
            .filter_map(|(id, bytes)| {
                let tx = parse_pool_tx(bytes)?;
                let matches = tx
                    .output_candidates
                    .iter()
                    .any(|out| has_script(out, tree_bytes));
                if matches {
                    encode_pool_tx(id, bytes, &tx).map(|tx| with_pool_cost(tx, &costs))
                } else {
                    None
                }
            })
            .collect()
    }

    fn pool_txs_by_box_id(
        &self,
        box_id: &[u8; 32],
    ) -> Vec<ergo_api::compat::types::ScalaUnconfirmedTransaction> {
        let snap = self.handle.load();
        let costs = pool_costs(&snap);
        snap.pool_full_txs
            .iter()
            .filter_map(|(id, bytes)| {
                let tx = parse_pool_tx(bytes)?;
                let matches = tx.inputs.iter().any(|inp| inp.box_id.as_bytes() == box_id);
                if matches {
                    encode_pool_tx(id, bytes, &tx).map(|tx| with_pool_cost(tx, &costs))
                } else {
                    None
                }
            })
            .collect()
    }

    fn pool_txs_by_token_id(
        &self,
        token_id: &[u8; 32],
    ) -> Vec<ergo_api::compat::types::ScalaUnconfirmedTransaction> {
        let snap = self.handle.load();
        let costs = pool_costs(&snap);
        snap.pool_full_txs
            .iter()
            .filter_map(|(id, bytes)| {
                let tx = parse_pool_tx(bytes)?;
                let matches = tx
                    .output_candidates
                    .iter()
                    .any(|out| out.tokens.iter().any(|t| t.token_id.as_bytes() == token_id));
                if matches {
                    encode_pool_tx(id, bytes, &tx).map(|tx| with_pool_cost(tx, &costs))
                } else {
                    None
                }
            })
            .collect()
    }

    fn pool_fee_histogram(
        &self,
        bins: u32,
        maxtime_ms: u64,
    ) -> Vec<ergo_api::compat::types::ScalaFeeHistogramBin> {
        let snap = self.handle.load();
        let bin_count = (bins.max(1) as usize).min(pool_fee_stats::MAX_HISTOGRAM_BINS);
        let mut out = vec![
            ergo_api::compat::types::ScalaFeeHistogramBin {
                n_txns: 0,
                total_fee: 0
            };
            bin_count + 1
        ];
        let snapshot_age_ms = snap
            .produced_at
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        for tx in &snap.mempool_transactions.transactions {
            let age_ms = tx.first_seen_age_ms.saturating_add(snapshot_age_ms);
            let index = pool_fee_stats::bin_for_wait_ms(age_ms, bin_count, maxtime_ms);
            let factor = match snap.mempool_transactions.weight_function {
                ergo_api::types::ApiWeightFunction::Cost => tx.validation_cost_units,
                ergo_api::types::ApiWeightFunction::Size => u64::from(tx.size_bytes),
                ergo_api::types::ApiWeightFunction::Min => {
                    tx.validation_cost_units.max(u64::from(tx.size_bytes))
                }
            }
            .max(1);
            let fee_per_factor = (u128::from(tx.fee_nano_erg) * 1024 / u128::from(factor))
                .min(i64::MAX as u128) as u64;
            out[index].n_txns = out[index].n_txns.saturating_add(1);
            out[index].total_fee = out[index]
                .total_fee
                .saturating_add(fee_per_factor)
                .min(i64::MAX as u64);
        }
        out
    }

    fn pool_recommended_fee(&self, wait_time_minutes: u32, tx_size_bytes: u32) -> u64 {
        self.fee_within(&self.fee_view(), wait_time_minutes, tx_size_bytes)
    }

    fn pool_expected_wait_time_ms(&self, fee: u64, tx_size_bytes: u32) -> u64 {
        self.pool_wait_estimate_ms(fee, tx_size_bytes).unwrap_or(0)
    }

    fn pool_wait_estimate_ms(&self, fee: u64, tx_size_bytes: u32) -> Option<u64> {
        if tx_size_bytes == 0 {
            return None;
        }
        let snap = self.handle.load();
        let model = self.observed_fee_model(&snap)?;
        let ranked = self.ranked_pool(&snap);
        Some(model.wait_for_fee(&ranked, fee, tx_size_bytes, 0).0)
    }

    fn pool_fee_estimate(
        &self,
        target_wait_ms: u64,
        tx_size_bytes: u32,
        tx_cost_units: u64,
    ) -> Option<ergo_api::types::ApiFeeEstimate> {
        let pool = self.fee_view();
        Some(self.fee_estimate(&pool, target_wait_ms, tx_size_bytes, tx_cost_units))
    }

    fn pool_fee_forecast(
        &self,
        target_wait_ms: u64,
        tx_size_bytes: u32,
        tx_cost_units: u64,
        waits_minutes: &[u32],
    ) -> Option<(ergo_api::types::ApiFeeEstimate, Vec<u64>)> {
        let pool = self.fee_view();
        let fees = waits_minutes
            .iter()
            .map(|minutes| self.fee_within(&pool, *minutes, tx_size_bytes))
            .collect();
        let estimate = self.fee_estimate(&pool, target_wait_ms, tx_size_bytes, tx_cost_units);
        Some((estimate, fees))
    }

    fn pool_txs_by_registers(
        &self,
        registers: &std::collections::BTreeMap<String, String>,
    ) -> Vec<ergo_api::compat::types::ScalaUnconfirmedTransaction> {
        // Parse the request map once: (R-index 0..=5, expected bytes).
        // If any name fails to resolve to R4..R9 or any value fails
        // hex-decode, return an empty result — bridge can't honour an
        // unparseable filter, and the API handler doesn't pre-validate
        // map values (only the JSON shape).
        let mut filter: Vec<(usize, Vec<u8>)> = Vec::with_capacity(registers.len());
        for (name, hex_str) in registers {
            let idx = match name.as_str() {
                "R4" => 0,
                "R5" => 1,
                "R6" => 2,
                "R7" => 3,
                "R8" => 4,
                "R9" => 5,
                _ => return Vec::new(),
            };
            let bytes = match hex::decode(hex_str) {
                Ok(b) => b,
                Err(_) => return Vec::new(),
            };
            filter.push((idx, bytes));
        }

        let snap = self.handle.load();
        let costs = pool_costs(&snap);
        snap.pool_full_txs
            .iter()
            .filter_map(|(id, bytes)| {
                let tx = parse_pool_tx(bytes)?;
                let matches = tx.output_candidates.iter().any(|out| {
                    let Ok(slices) = out.split_registers() else {
                        return false;
                    };
                    filter.iter().all(|(idx, expected)| {
                        slices.get(*idx).map(|s| s == expected).unwrap_or(false)
                    })
                });
                if matches {
                    encode_pool_tx(id, bytes, &tx).map(|tx| with_pool_cost(tx, &costs))
                } else {
                    None
                }
            })
            .collect()
    }

    fn header_ids_paged(&self, limit: u32, offset: u32) -> Vec<String> {
        if limit == 0 {
            return Vec::new();
        }
        // Scala: `(offset until (offset + limit)).flatMap(bestHeaderIdAtHeight)`.
        // Half-open range, ascending, missing heights silently dropped.
        let lo = offset;
        let hi = offset.saturating_add(limit).saturating_sub(1);
        match self.store_reader.scan_header_chain_range(lo, hi) {
            Ok(entries) => entries.into_iter().map(|(_, id)| hex::encode(id)).collect(),
            Err(e) => {
                warn!(handler = "header_ids_paged", limit, offset, error = %e, "scala-compat handler failed");
                Vec::new()
            }
        }
    }

    fn utxo_box_by_id(&self, box_id_hex: &str) -> Option<ScalaOutput> {
        let id = parse_box_id(box_id_hex)?;
        let raw = match self.store_reader.lookup_box(&id) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return None,
            Err(e) => {
                warn!(handler = "utxo_box_by_id", box_id = %box_id_hex, error = %e, "scala-compat lookup failed");
                return None;
            }
        };
        match encode_scala_output_from_raw(&raw, &id) {
            Ok(out) => Some(out),
            Err(e) => {
                warn!(handler = "utxo_box_by_id", box_id = %box_id_hex, error = %e, "scala-compat decode failed");
                None
            }
        }
    }

    fn utxo_box_bytes_by_id(
        &self,
        box_id_hex: &str,
    ) -> Option<ergo_api::compat::traits::UtxoBoxBytes> {
        let id = parse_box_id(box_id_hex)?;
        match self.store_reader.lookup_box(&id) {
            Ok(Some(bytes)) => Some(ergo_api::compat::traits::UtxoBoxBytes {
                box_id: hex::encode(id),
                bytes: hex::encode(bytes),
            }),
            Ok(None) => None,
            Err(e) => {
                warn!(handler = "utxo_box_bytes_by_id", box_id = %box_id_hex, error = %e, "scala-compat lookup failed");
                None
            }
        }
    }

    fn utxo_genesis_boxes(&self) -> Vec<ScalaOutput> {
        // Scala's `genesisBoxes` returns the three deterministic state
        // boxes derived from chain settings. The rust node embeds the
        // mainnet and testnet box sets under `test-vectors/<net>/` and
        // the bridge encodes them on each call. Volume is fixed at
        // three boxes so per-call work is negligible.
        let raw_boxes = match self.static_cfg.network.as_str() {
            "mainnet" => crate::genesis::mainnet_genesis_boxes(),
            "testnet" => crate::genesis::testnet_genesis_boxes(),
            other => {
                warn!(network = other, "utxo_genesis_boxes: unsupported network");
                return Vec::new();
            }
        };
        raw_boxes
            .into_iter()
            .filter_map(|(id, raw)| match encode_scala_output_from_raw(&raw, &id) {
                Ok(out) => Some(out),
                Err(e) => {
                    warn!(handler = "utxo_genesis_boxes", box_id = %hex::encode(id), error = %e, "scala-compat encode failed");
                    None
                }
            })
            .collect()
    }

    fn utxo_with_pool_box_by_id(&self, box_id_hex: &str) -> Option<ScalaOutput> {
        let id = parse_box_id(box_id_hex)?;
        // Committed UTXO wins (Scala `super.boxById(id).orElse(pool)`).
        if let Some(out) = self.utxo_box_by_id(box_id_hex) {
            return Some(out);
        }
        self.pool_output_by_box_id(&id).ok().flatten()
    }

    fn pool_output_by_box_id(
        &self,
        box_id: &[u8; 32],
    ) -> Result<Option<ScalaOutput>, ChainReadError> {
        let snap = self.handle.load();
        let Some(pool_box) = snap.pool_outputs.get(&Digest32::from_bytes(*box_id)) else {
            return Ok(None);
        };
        encode_output(
            &pool_box.candidate,
            hex::encode(box_id),
            hex::encode(pool_box.transaction_id.as_bytes()),
            pool_box.index,
        )
        .map(Some)
        .map_err(|e| ChainReadError::Corrupt(format!("pool output encode: {e}")))
    }

    fn pool_output_boxes(&self) -> Result<Vec<ScalaOutput>, ChainReadError> {
        let snap = self.handle.load();
        let mut boxes = Vec::new();
        for (id, bytes) in snap.pool_full_txs.iter() {
            let tx = parse_pool_tx(bytes)
                .and_then(|tx| encode_pool_tx(id, bytes, &tx))
                .ok_or_else(|| {
                    ChainReadError::Corrupt(format!(
                        "pool transaction {} does not encode",
                        hex::encode(id.as_bytes())
                    ))
                })?;
            boxes.extend(tx.outputs);
        }
        Ok(boxes)
    }

    fn pool_input_by_box_id(
        &self,
        box_id: &[u8; 32],
    ) -> Result<Option<(ergo_api::compat::types::ScalaInput, ScalaOutput)>, ChainReadError> {
        let snap = self.handle.load();
        let Some(spender) = snap.pool_inputs.get(&Digest32::from_bytes(*box_id)) else {
            return Ok(None);
        };
        // The input and spender indexes come from the same pool snapshot, so
        // a spender without its transaction bytes is a broken snapshot.
        let Some((_, bytes)) = snap.pool_full_txs.iter().find(|(id, _)| id == spender) else {
            return Err(ChainReadError::Corrupt(format!(
                "pool transaction {} is indexed but absent",
                hex::encode(spender.as_bytes())
            )));
        };
        let tx = parse_pool_tx(bytes).ok_or_else(|| {
            ChainReadError::Corrupt(format!(
                "pool transaction {} does not parse",
                hex::encode(spender.as_bytes())
            ))
        })?;
        let Some(input) = tx
            .inputs
            .iter()
            .find(|input| input.box_id.as_bytes() == box_id)
        else {
            return Err(ChainReadError::Corrupt(format!(
                "pool transaction {} does not spend the indexed box",
                hex::encode(spender.as_bytes())
            )));
        };
        let input = crate::api_bridge::compat::encode_input(input)
            .map_err(|e| ChainReadError::Corrupt(format!("pool input encode: {e}")))?;
        // The spent box as the committed state holds it; a pool tx that
        // spends another pool tx's output has none.
        let raw = match self.store_reader.lookup_box(box_id) {
            Ok(Some(raw)) => raw,
            Ok(None) => return Ok(None),
            Err(e) => return Err(ChainReadError::Unavailable(format!("utxo lookup: {e}"))),
        };
        let spent = encode_scala_output_from_raw(&raw, box_id)
            .map_err(|e| ChainReadError::Corrupt(format!("utxo box decode: {e}")))?;
        Ok(Some((input, spent)))
    }

    fn utxo_with_pool_box_bytes_by_id(
        &self,
        box_id_hex: &str,
    ) -> Option<ergo_api::compat::traits::UtxoBoxBytes> {
        let id = parse_box_id(box_id_hex)?;
        // Committed UTXO wins; reuse the store path (raw store bytes).
        if let Some(env) = self.utxo_box_bytes_by_id(box_id_hex) {
            return Some(env);
        }
        let snap = self.handle.load();
        let id_digest = Digest32::from_bytes(id);
        let pool_box = snap.pool_outputs.get(&id_digest)?;
        // No verbatim wire bytes survive parsing for whole boxes (the
        // parser only preserves register hex on `ErgoBoxCandidate`).
        // Re-serialize via `write_ergo_box` — round-trip through this
        // writer is byte-equal for any box that came in off the wire,
        // since `write_ergo_box_candidate` re-emits the preserved
        // `register_bytes` and `ergo_tree_bytes` verbatim.
        let mut w = VlqWriter::with_capacity(256);
        if let Err(e) = ergo_ser::ergo_box::write_ergo_box(&mut w, pool_box) {
            warn!(handler = "utxo_with_pool_box_bytes_by_id", box_id = %box_id_hex, error = %e, "scala-compat serialize failed");
            return None;
        }
        Some(ergo_api::compat::traits::UtxoBoxBytes {
            box_id: hex::encode(id),
            bytes: hex::encode(w.result()),
        })
    }

    fn utxo_with_pool_boxes_by_ids(&self, box_ids_hex: &[String]) -> Vec<ScalaOutput> {
        // Scala's `flatMap` drops both malformed-hex ids and unknown ids;
        // we mirror by routing each id through the single-id overlay.
        box_ids_hex
            .iter()
            .filter_map(|id| self.utxo_with_pool_box_by_id(id))
            .collect()
    }

    fn prove_boxes(
        &self,
        box_ids: &[[u8; 32]],
    ) -> Result<Option<ergo_api::compat::traits::BoxProof>, ChainReadError> {
        if self.static_cfg.state_type != crate::config::StateType::Utxo {
            return Ok(None);
        }
        let unavailable = |e| ChainReadError::Unavailable(format!("box proof: {e}"));
        // One read transaction: the proof, its root and its block belong
        // together, and blocks go on being applied beside it.
        let Some(state) = self
            .store_reader
            .committed_snapshot()
            .map_err(unavailable)?
        else {
            return Ok(None);
        };
        let proof = state.prove_boxes(box_ids).map_err(|error| match error {
            ergo_state::store::StateError::BoxProofReadLimit => ChainReadError::BoxProofReadLimit,
            other => unavailable(other),
        })?;
        let present = box_ids
            .iter()
            .map(|id| Ok(state.lookup_box(id)?.is_some()))
            .collect::<Result<_, _>>()
            .map_err(unavailable)?;
        Ok(Some(ergo_api::compat::traits::BoxProof {
            header_id: state.best_full_block_id(),
            height: state.best_full_block_height(),
            state_root: *state.state_root().as_bytes(),
            proof,
            present,
        }))
    }
}

/// Project an internal `ApiPeer` (operator-surface DTO) into the Scala
/// `Peer` shape. The internal `state` value `"active"` corresponds to
/// Scala's `Connected`; the connection-type capitalization differs
/// between the two surfaces and must be re-mapped here.
///
/// `lastSeen` is approximated as `unix_now_ms() - last_seen_seconds * 1000`.
/// This drifts from the true value by at most the snapshot age (sub-second
/// in practice). Tightening this would require carrying an absolute
/// `last_seen_unix_ms` on `ApiPeer`, which we can do later if a client
/// needs sharper than ~1s precision.
/// Parse pool tx bytes (preserved canonical wire form) into the
/// Scala `ScalaTransaction` DTO. Returns `None` when the bytes
/// fail to round-trip — keeps the live-node surface lossy-skip
/// matching Scala's `flatMap(getById)` semantics rather than
/// surfacing 500 on a single bad entry.
fn pool_bytes_to_scala_tx(
    id: &Digest32,
    bytes: &[u8],
    costs: &std::collections::HashMap<&str, u64>,
) -> Option<ergo_api::compat::types::ScalaUnconfirmedTransaction> {
    let tx = parse_pool_tx(bytes)?;
    encode_pool_tx(id, bytes, &tx).map(|tx| with_pool_cost(tx, costs))
}

/// The DTO of the pool transaction `id`, of which `tx` is a reading by
/// [`parse_pool_tx`]. The bytes are read again where that reading is not the
/// pool's.
fn encode_pool_tx(
    id: &Digest32,
    bytes: &[u8],
    tx: &ergo_ser::transaction::Transaction,
) -> Option<ergo_api::compat::types::ScalaTransaction> {
    use crate::api_bridge::compat::encode_transaction;
    let encoded = encode_transaction(tx).ok();
    if encoded
        .as_ref()
        .is_some_and(|tx| tx.id == hex::encode(id.as_bytes()))
    {
        return encoded;
    }
    match ergo_ser::transaction::read_transaction_with_id(bytes, id.as_bytes()) {
        Ok(tx) => encode_transaction(&tx).ok(),
        Err(_) => encoded,
    }
}

/// Parse a pool tx's wire bytes into the internal `Transaction`
/// without re-encoding to `ScalaTransaction`. Used by the indexed
/// mempool-overlay queries (`pool_txs_by_ergo_tree` /
/// `pool_txs_by_box_id` / `pool_txs_by_token_id` /
/// `pool_txs_by_registers`) where the bridge needs to inspect the
/// parsed shape and only then decide whether to encode the
/// matched tx into the response array.
fn parse_pool_tx(bytes: &[u8]) -> Option<ergo_ser::transaction::Transaction> {
    ergo_ser::transaction::read_transaction_of_any_version(bytes)
        .ok()
        .map(|(tx, _)| tx)
}

/// Whether an output has this script.
fn has_script(output: &ergo_ser::ergo_box::ErgoBoxCandidate, script: &[u8]) -> bool {
    output.serialized_ergo_tree_bytes() == script || output.ergo_tree_bytes() == script
}

fn pool_tx_matches_filter(
    tx: &ergo_ser::transaction::Transaction,
    filter: Option<&PoolTxFilter<'_>>,
    id_hex: &str,
) -> bool {
    match filter {
        None => true,
        Some(PoolTxFilter::Ids(ids)) => ids.contains(id_hex),
        Some(PoolTxFilter::ErgoTree(expected)) => tx
            .output_candidates
            .iter()
            .any(|out| has_script(out, expected)),
        Some(PoolTxFilter::BoxId(expected)) => tx
            .inputs
            .iter()
            .any(|input| input.box_id.as_bytes() == *expected),
        Some(PoolTxFilter::TokenId(expected)) => tx.output_candidates.iter().any(|out| {
            out.tokens
                .iter()
                .any(|token| token.token_id.as_bytes() == *expected)
        }),
        Some(PoolTxFilter::Registers(expected)) => tx.output_candidates.iter().any(|out| {
            let Ok(slices) = out.split_registers() else {
                return false;
            };
            expected.iter().all(|(name, expected)| {
                let index = match name.as_str() {
                    "R4" => 0,
                    "R5" => 1,
                    "R6" => 2,
                    "R7" => 3,
                    "R8" => 4,
                    "R9" => 5,
                    _ => return false,
                };
                slices.get(index).is_some_and(|actual| *actual == *expected)
            })
        }),
    }
}

fn project_scala_peer(p: &ergo_api::types::ApiPeer) -> ScalaPeer {
    let connection_type = match p.direction {
        ergo_api::types::ApiPeerDirection::Inbound => Some("Incoming".to_string()),
        ergo_api::types::ApiPeerDirection::Outbound => Some("Outgoing".to_string()),
    };
    let last_seen = unix_now_ms().saturating_sub(p.last_seen_seconds.saturating_mul(1000));
    ScalaPeer {
        address: p.addr.clone(),
        // As the peer advertised it, unchecked.
        rest_api_url: p.rest_api_url.clone(),
        name: p.node_name.clone(),
        last_seen,
        connection_type,
    }
}

fn parse_header_id(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let bytes = hex::decode(s).ok()?;
    bytes.try_into().ok()
}

/// Diff a `voted_params` history (ascending by epoch-start height) into the
/// parameter-change timeline. Pure — the bridge supplies the rows from the
/// store, keeping the diff independently testable. `rows[0]` is the genesis
/// row, which has no predecessor and is never diffed. Only boundaries where at
/// least one parameter actually changed produce an event.
pub(super) fn build_votes_history(
    rows: &[ergo_validation::ActiveProtocolParameters],
    epoch_length: u32,
    current_height: u32,
) -> ergo_api::types::ApiVotesHistory {
    use ergo_validation::voting::votable_param_descriptors;

    let mut changes = Vec::new();
    let mut prev: Option<&ergo_validation::ActiveProtocolParameters> = None;
    for row in rows {
        if let Some(p) = prev {
            let prev_vals: std::collections::BTreeMap<u8, i32> = votable_param_descriptors(p)
                .into_iter()
                .map(|d| (d.id, d.current))
                .collect();
            let mut params = Vec::new();
            for d in votable_param_descriptors(row) {
                let from = prev_vals.get(&d.id).copied();
                if from != Some(d.current) {
                    params.push(ergo_api::types::ApiParamChange {
                        id: d.id,
                        name: d.name.to_string(),
                        description: d.description.to_string(),
                        from: from.map(|v| v as i64),
                        to: d.current as i64,
                    });
                }
            }
            // blockVersion (123): advanced by soft-fork activation, not a
            // numeric parameter vote, but it IS a governance event worth
            // showing (e.g. the v3 → v4 transition).
            if p.block_version != row.block_version {
                params.push(ergo_api::types::ApiParamChange {
                    id: 123,
                    name: "blockVersion".to_string(),
                    description: "Block format version — advanced by soft-fork \
                                  activation, not a numeric parameter vote."
                        .to_string(),
                    from: Some(p.block_version as i64),
                    to: row.block_version as i64,
                });
            }
            if !params.is_empty() {
                params.sort_by_key(|c| c.id);
                changes.push(ergo_api::types::ApiVoteChangeEvent {
                    height: row.epoch_start_height,
                    params,
                });
            }
        }
        prev = Some(row);
    }

    ergo_api::types::ApiVotesHistory {
        epoch_length,
        current_height,
        changes,
    }
}

/// Same shape as [`parse_header_id`] — both ids are 32-byte blake2b256
/// digests rendered as 64-char unprefixed lowercase hex. Kept as a
/// separate name so call sites at the trait boundary read by intent.
fn parse_box_id(s: &str) -> Option<[u8; 32]> {
    parse_header_id(s)
}

/// Build a `ScalaOutput` from the canonical box bytes the store returned.
///
/// `additionalRegisters` hex is sliced from `candidate.register_bytes()`
/// (verbatim wire bytes preserved by the parser), not re-serialized.
/// The returned `boxId` is the precomputed `id` parameter — the caller
/// already used it as the lookup key, so we don't pay another
/// blake2b256 over the bytes here.
pub(super) fn encode_scala_output_from_raw(
    raw: &[u8],
    id: &[u8; 32],
) -> Result<ScalaOutput, BridgeError> {
    let mut r = VlqReader::new(raw);
    let parsed = read_ergo_box(&mut r).map_err(|source| BridgeError::Parse {
        what: "ergo_box",
        source,
    })?;
    if !r.is_empty() {
        return Err(BridgeError::LeftoverBytes {
            what: "ergo_box",
            remaining: r.remaining(),
        });
    }
    encode_output(
        &parsed.candidate,
        hex::encode(id),
        hex::encode(parsed.transaction_id.as_bytes()),
        parsed.index,
    )
}

/// Observe committed canonical blocks only. A stopped/stale snapshot or a
/// recent-block tail that does not reach the committed tip supplies no forecast.
fn fee_model(
    snap: &crate::snapshot::NodeSnapshot,
    committed_tip: Option<(u32, [u8; 32])>,
) -> Option<pool_fee_stats::FeeCapacityModel> {
    if snap.produced_at.elapsed() > std::time::Duration::from_secs(60) {
        return None;
    }
    let newest = snap.recent_blocks.first()?;
    let (committed_height, committed_id) = committed_tip?;
    if newest.height != committed_height || newest.header_id != hex::encode(committed_id) {
        return None;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_millis() as u64;
    if now.saturating_sub(newest.ts_unix_ms) > 3_600_000
        || newest.ts_unix_ms > now.saturating_add(120_000)
    {
        return None;
    }
    pool_fee_stats::FeeCapacityModel::from_blocks(
        &snap.recent_blocks,
        u64::try_from(snap.active_params.max_block_size).ok()?,
        u64::try_from(snap.active_params.max_block_cost).ok()?,
    )
}

// Build once per response from the SAME snapshot as the transaction bytes.
// This avoids quadratic scans when returning a full mempool page.
fn pool_costs(snap: &crate::snapshot::NodeSnapshot) -> std::collections::HashMap<&str, u64> {
    snap.mempool_transactions
        .transactions
        .iter()
        .map(|tx| (tx.tx_id.as_str(), tx.validation_cost_units))
        .collect()
}

fn with_pool_cost(
    transaction: ergo_api::compat::types::ScalaTransaction,
    costs: &std::collections::HashMap<&str, u64>,
) -> ergo_api::compat::types::ScalaUnconfirmedTransaction {
    let cost = costs.get(transaction.id.as_str()).copied();
    ergo_api::compat::types::ScalaUnconfirmedTransaction { transaction, cost }
}

#[cfg(test)]
mod votes_history_tests {
    use super::{build_votes_history, ScalaCompatBridge, ScalaCompatStatic};
    use ergo_api::types::{ApiInfo, ApiVotesHistory, ApiWeightFunction};
    use ergo_api::NodeChainQuery;
    use ergo_chain_spec::{ChainSpec, Network};
    use ergo_validation::scala_launch;
    use std::sync::Arc;

    // ----- helpers -----

    fn votes_history_for_network(network: Network) -> ApiVotesHistory {
        bridge_value_for_network(network, crate::config::StateType::Utxo, |bridge| {
            bridge.votes_history()
        })
    }

    fn bridge_value_for_network<T>(
        network: Network,
        state_type: crate::config::StateType,
        read: impl FnOnce(ScalaCompatBridge) -> T,
    ) -> T {
        let spec = ChainSpec::for_network(network);
        let tmp = tempfile::tempdir().unwrap();
        let store = ergo_state::store::StateStore::open(&tmp.path().join("state.redb")).unwrap();
        let snap = crate::snapshot::NodeSnapshot::empty(
            ApiInfo {
                agent_name: "test".into(),
                node_name: "test".into(),
                network: network.as_str().into(),
                version: "test".into(),
                started_at_unix_ms: 0,
                uptime_seconds: 0,
                target_block_interval_ms: spec.block_timing.desired_interval_ms,
            },
            ApiWeightFunction::Cost,
        );
        let bridge = ScalaCompatBridge::new(
            Arc::new(arc_swap::ArcSwap::from_pointee(snap)),
            ScalaCompatStatic {
                name: "test".into(),
                app_version: "test".into(),
                network: network.as_str().into(),
                state_type,
                launch_time_unix_ms: 0,
                voting_length: spec.voting.voting_length,
                rest_api_url: None,
                min_relay_fee_nano_erg: 0,
            },
            store.reader_handle(),
            spec.difficulty,
        );
        read(bridge)
    }

    #[test]
    fn info_reports_an_enabled_index_that_has_not_halted() {
        use ergo_indexer::{IndexerHaltReason, IndexerHandle};
        for (indexer, expected) in [
            (None, false),
            (Some(IndexerHandle::syncing(5)), true),
            (
                Some(IndexerHandle::halted(IndexerHaltReason::DbCorruption)),
                false,
            ),
        ] {
            let info = bridge_value_for_network(
                Network::Mainnet,
                crate::config::StateType::Utxo,
                |bridge| {
                    bridge
                        .with_indexer(
                            indexer.map(|i| Arc::new(i) as Arc<dyn ergo_indexer::IndexerQuery>),
                        )
                        .info()
                },
            );
            assert_eq!(info.is_explorer, expected);
        }
    }

    #[test]
    fn info_reports_the_configured_state_backend() {
        for state_type in [
            crate::config::StateType::Utxo,
            crate::config::StateType::Digest,
        ] {
            let info =
                bridge_value_for_network(Network::Mainnet, state_type, |bridge| bridge.info());
            assert_eq!(info.state_type, state_type.as_str());
        }
    }

    // ----- happy path -----

    #[test]
    fn votes_history_devnet_epoch_length_matches_chain_spec() {
        assert_eq!(
            votes_history_for_network(Network::Devnet).epoch_length,
            33_554_432
        );
    }

    /// Only boundaries where a parameter actually changed appear, each decoded
    /// (id/name/description) with the correct from→to, ascending by height.
    #[test]
    fn build_votes_history_reports_only_changed_boundaries_with_decoded_deltas() {
        let genesis = scala_launch(); // height 0 (no predecessor → never diffed)
        let mut e1 = scala_launch();
        e1.epoch_start_height = 1024; // identical to genesis → no event

        let mut e2 = scala_launch();
        e2.epoch_start_height = 2048;
        e2.storage_fee_factor = genesis.storage_fee_factor + 25_000; // id 1 changes

        let mut e3 = scala_launch();
        e3.epoch_start_height = 3072; // identical to e2 → no event
        e3.storage_fee_factor = e2.storage_fee_factor;

        let mut e4 = scala_launch();
        e4.epoch_start_height = 4096;
        e4.storage_fee_factor = e2.storage_fee_factor;
        e4.block_version = genesis.block_version + 1; // blockVersion fork event

        let rows = vec![genesis.clone(), e1, e2.clone(), e3, e4];
        let h = build_votes_history(&rows, 1024, 4096);

        assert_eq!(h.epoch_length, 1024);
        assert_eq!(h.current_height, 4096);
        assert_eq!(h.changes.len(), 2, "only 2048 and 4096 changed");

        let at_2048 = &h.changes[0];
        assert_eq!(at_2048.height, 2048);
        assert_eq!(at_2048.params.len(), 1);
        let sff = &at_2048.params[0];
        assert_eq!(sff.id, 1);
        assert_eq!(sff.name, "storageFeeFactor");
        assert_eq!(sff.from, Some(genesis.storage_fee_factor as i64));
        assert_eq!(sff.to, e2.storage_fee_factor as i64);
        assert!(!sff.description.is_empty());

        let at_4096 = &h.changes[1];
        assert_eq!(at_4096.height, 4096);
        assert_eq!(at_4096.params.len(), 1);
        assert_eq!(at_4096.params[0].id, 123);
        assert_eq!(at_4096.params[0].name, "blockVersion");
        assert_eq!(at_4096.params[0].from, Some(genesis.block_version as i64));
        assert_eq!(at_4096.params[0].to, (genesis.block_version + 1) as i64);
    }

    #[test]
    fn build_votes_history_empty_when_only_genesis() {
        let h = build_votes_history(&[scala_launch()], 1024, 0);
        assert!(h.changes.is_empty());
    }

    // ----- oracle parity -----

    #[test]
    fn votes_history_mainnet_epoch_length_is_1024() {
        // Scala ergo-scala/src/main/resources/application.conf:239 (mainnet default).
        assert_eq!(
            votes_history_for_network(Network::Mainnet).epoch_length,
            1024
        );
    }

    #[test]
    fn votes_history_testnet_epoch_length_is_128() {
        // Scala ergo-scala/src/main/resources/testnet.conf:46.
        assert_eq!(
            votes_history_for_network(Network::Testnet).epoch_length,
            128
        );
    }
}

#[cfg(test)]
mod peer_tests {
    /// The peers list names the REST address a peer advertises, for clients
    /// that look for public nodes.
    #[test]
    fn a_peer_keeps_its_advertised_rest_address() {
        let mut peer: ergo_api::types::ApiPeer = serde_json::from_value(serde_json::json!({
            "addr": "203.0.113.7:9030",
            "direction": "outbound",
            "state": "active",
            "sync_version": "v2",
            "connected_seconds": 1,
            "last_seen_seconds": 1,
            "score": 0,
            "rest_api_url": "https://node.example",
        }))
        .unwrap();
        let listed = super::project_scala_peer(&peer);
        assert_eq!(listed.rest_api_url.as_deref(), Some("https://node.example"));
        peer.rest_api_url = None;
        assert_eq!(super::project_scala_peer(&peer).rest_api_url, None);
    }
}
