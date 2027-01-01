//! Boot phase: sync coordinator/executor construction, IBD + background
//! persist pipeline, indexer boot, shadow-validation wiring, store
//! hydration/recovery, and the NiPoPoW bootstrap-resume classification.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use ergo_indexer::{IndexerHandle, IndexerQuery, IndexerTask, IndexerWorker};
use ergo_mempool::weight;
use ergo_primitives::digest::blake2b256;
use ergo_primitives::reader::VlqReader;
use ergo_ser::header::read_header;
use ergo_state::{ChainStateRead, HeaderSectionStore};
use ergo_sync::coordinator::SyncCoordinator;
use ergo_sync::executor::SyncExecutor;
use tracing::{info, warn};

use crate::config::NodeConfig;
use crate::indexer_chain::ChainReaderAdapter;

use super::super::handle::StopRequest;
use super::super::NodeError;

fn report_sync_boot_failure(
    store: &ergo_state::StateBackendKind,
    operation: &'static str,
    error: &(dyn std::error::Error + 'static),
) {
    let chain = store.chain_state_meta();
    ergo_state::storage_observability::report_storage_failure(
        &ergo_state::storage_observability::StorageFailureContext {
            subsystem: "node",
            component: "sync_boot",
            database_path: Some(store.database_path()),
            operation,
            best_full_block_height: Some(chain.best_full_block_height),
            best_header_height: Some(chain.best_header_height),
            attempted_height: None,
        },
        error,
    );
}

/// Logged once at every start with `nipopow_bootstrap = true`: a hand-written
/// config never sees the caveat `ergo-node init` prints.
const NIPOPOW_TRUST_NOTICE: &str = "NiPoPoW bootstrap is enabled: the header chain below the \
     proof comes from a proof served by [node.nipopow] p2p_nipopows peers. This node checks the \
     proof's structure, each included header's proof of work, and that the difficulty near its \
     tip fits the retarget rule, not every header since genesis. Before relying on this node, \
     compare its best header id and UTXO state root with a node you trust";

fn check_configured_genesis(
    store: &ergo_state::StateBackendKind,
    genesis_id: Option<[u8; 32]>,
) -> Result<(), String> {
    let Some(expected) = genesis_id else {
        return Ok(());
    };
    let chain = store.chain_state_meta();
    if chain.best_header_height < 1
        || matches!(
            chain.header_availability,
            ergo_state::chain::HeaderAvailability::PoPowSparse { .. }
        )
    {
        return Ok(());
    }
    let actual = store
        .get_header_id_at_height(1)
        .map_err(|e| format!("boot: failed to read canonical genesis header id: {e}"))?
        .ok_or_else(|| {
            format!(
                "boot: Dense store has no canonical header at height 1 (best_header_height = {})",
                chain.best_header_height
            )
        })?;
    if actual != expected {
        return Err(format!(
            "boot: configured genesis id mismatch: expected {}, got {}",
            hex::encode(expected),
            hex::encode(actual)
        ));
    }
    let bytes = store
        .get_header(&actual)
        .map_err(|e| format!("boot: failed to read stored genesis header: {e}"))?
        .ok_or_else(|| {
            format!(
                "boot: Dense store is missing stored genesis header {}",
                hex::encode(actual)
            )
        })?;
    let computed = blake2b256(&bytes);
    if computed.as_bytes() != &actual {
        return Err(format!(
            "boot: stored genesis header hash mismatch: expected {}, got {}",
            hex::encode(actual),
            hex::encode(computed.as_bytes())
        ));
    }
    let mut reader = VlqReader::new(&bytes);
    let header = read_header(&mut reader)
        .map_err(|e| format!("boot: failed to decode stored genesis header: {e}"))?;
    if reader.remaining() != 0 {
        return Err(format!(
            "boot: stored genesis header has {} trailing bytes",
            reader.remaining()
        ));
    }
    if header.height != 1 || header.parent_id.as_bytes() != &[0u8; 32] {
        return Err(format!(
            "boot: stored genesis header fields mismatch: height={}, parent_id={}",
            header.height,
            hex::encode(header.parent_id.as_bytes())
        ));
    }
    Ok(())
}

/// Shadow-validation task, spawned only after boot succeeds.
type ShadowFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// Everything [`setup`] produces, threaded into [`super::run_inner_with_backend`]'s
/// `NodeState` construction and (for `chain_meta`/`bootstrap_kind`) the
/// handshake + identity building that follows.
pub(super) struct SyncSetup {
    pub coordinator: SyncCoordinator,
    pub executor: SyncExecutor,
    pub indexer_handle: Option<Arc<dyn IndexerQuery>>,
    pub indexer_task_handle: Option<IndexerWorker>,
    pub indexer_event_observer:
        Option<Arc<crate::realtime_indexer_bridge::RealtimeIndexerObserver>>,
    pub indexer_cancel: Arc<AtomicBool>,
    pub shadow_state: Option<Arc<super::super::shadow_watch::ShadowState>>,
    pub shadow_future: Option<ShadowFuture>,
    pub chain_meta: ergo_state::chain::ChainStateMeta,
    pub bootstrap_kind: crate::node::identity::BootstrapKind,
    pub popow_bootstrap: Option<ergo_sync::popow_bootstrap::PopowBootstrap>,
    pub last_seen_active_params: ergo_validation::ActiveProtocolParameters,
    pub last_seen_validation_settings: ergo_validation::ErgoValidationSettings,
}

/// `weight::from_config` also lives here so `run_inner_with_backend` can
/// build the mempool right after this phase without re-deriving the sort
/// policy validation performed at config load.
///
/// `NodeConfig::load` rejects an invalid `mempool_sort_policy` before this
/// ever runs, so the typical production path always hits `Ok`. Returning a
/// typed error rather than panicking matches the same `api_key_hash`
/// invariant-guard pattern in `api_wiring::bind` — a caller that builds a
/// `NodeConfig` literal bypassing `load()` (tests, embedders) gets a clean
/// boot failure instead of a panic.
pub(super) fn mempool_weight_fn(
    config: &NodeConfig,
) -> Result<Box<dyn ergo_mempool::weight::WeightFunction>, NodeError> {
    weight::from_config(&config.mempool_sort_policy).map_err(|e| -> NodeError {
        format!(
            "config invariant broken: mempool_sort_policy {:?} failed \
             weight::from_config; NodeConfig::load would have rejected this, \
             so the caller built a NodeConfig literal that bypassed validation: {e}",
            config.mempool_sort_policy
        )
        .into()
    })
}

pub(super) fn setup(
    config: &NodeConfig,
    store: &mut ergo_state::StateBackendKind,
    boot_sentinel: u32,
    at_tip: bool,
    stop: &StopRequest,
) -> Result<SyncSetup, NodeError> {
    // Mode 6 (headers-only) — when `verify_transactions = false`, the
    // sync coordinator never requests block sections and never tracks
    // pending blocks. Default false keeps Modes 1/2/3/5 on the
    // full-validation path.
    let headers_only = !config.verify_transactions;
    let mut coordinator = SyncCoordinator::new_with_timing(
        store.chain_state_meta().best_full_block_height,
        config.download_window,
        headers_only,
        config
            .chain_spec
            .block_timing
            .header_freshness_threshold_ms(),
    );
    if !headers_only && matches!(store, ergo_state::StateBackendKind::Digest(_)) {
        coordinator.set_requires_proofs(true);
    }
    coordinator.set_ignores_ad_proofs(config.ad_proofs_suffix_length.is_none());
    // Operator escape hatch (sibling of ERGO_BAN_HEADERS): force the
    // headers-chain-synced latch at boot so block downloads start even
    // when every header on the target chain is stale. Needed when a
    // halted network is re-driven from a checkpoint: nobody has mined
    // for days, so the freshness edge in `check_headers_synced` can
    // never fire, and the caught-up-to-peers fallback needs peers that
    // agree with our tip — unavailable while peers sit on an abandoned
    // branch (testnet 431,366 recovery). Session-scoped and opt-in;
    // blocks are still fully validated — this only affects WHEN
    // download begins, never WHAT is accepted.
    if std::env::var_os("ERGO_ASSUME_HEADERS_SYNCED").is_some() {
        coordinator.sync_state_mut().mark_headers_chain_synced();
        warn!("ERGO_ASSUME_HEADERS_SYNCED: headers-chain-synced latch forced for this session");
    }
    // Mode 2 / Mode 4 boot gate: when configured for UTXO
    // bootstrap AND the install has never run on this store,
    // suppress the section-download pipeline (same gates as
    // headers_only) until the snapshot install advances
    // `best_full_block_height`.
    //
    // The "install has never run" predicate combines two signals:
    // 1. `best_full_block_height == 0` — no full block has ever
    //    been applied. Necessary because a successful install
    //    bumps best_full to `snapshot_height`, so a restart at
    //    height > 0 must not re-engage the install machinery.
    // 2. `!was_utxo_bootstrapped()` — the persistent provenance
    //    marker. Catches the pathological case where the
    //    marker is armed but best_full_block_height somehow
    //    rolled back to 0 (e.g., wallet replay path bug, manual
    //    state surgery). Without this, re-installing on a store
    //    that already has a snapshot would corrupt state.
    //
    // The install path flips `bootstrap_in_progress` back to
    // false once it succeeds. The contract: an operator
    // can leave `utxo_bootstrap = true` in config across N
    // restarts and the node boots cleanly every time, only
    // doing the install on the first boot.
    // The UTXO snapshot-install provenance marker only exists on the
    // UTXO backend. The digest backend never bootstraps from a UTXO
    // snapshot (config-gated: `utxo_bootstrap` is false for Mode 5), so
    // it reports "never installed" and the install gate stays off.
    let install_already_committed = match store.as_utxo() {
        Some(s) => s.was_utxo_bootstrapped().map_err(|e| {
            Box::new(std::io::Error::other(format!(
                "boot: cannot read utxo_bootstrap_installed marker (state corruption): {e}"
            ))) as NodeError
        })?,
        None => false,
    };
    let best_full_for_install_gate = store.chain_state_meta().best_full_block_height;
    // Persistence-invariant cross-check: the
    // `UTXO_BOOTSTRAP_INSTALLED_V1` marker is written ONLY by
    // `install_snapshot_state`, which atomically bumps
    // `best_full_block_height` to `snapshot_height` in the same
    // write_txn. The combination
    // `(marker = true, best_full_block_height = 0)` is therefore
    // impossible under normal operation. Treat it as
    // state corruption and refuse to boot rather than silently
    // skip the install path and continue against stale snapshot
    // AVL / state metadata.
    if install_already_committed && best_full_for_install_gate == 0 {
        return Err(Box::new(std::io::Error::other(
            "boot: state corruption — UTXO_BOOTSTRAP_INSTALLED_V1 marker is armed \
             but best_full_block_height = 0. The marker is written atomically with \
             the snapshot install which advances best_full to snapshot_height; \
             these two signals must agree. Inspect the data dir before retrying."
                .to_string(),
        )) as NodeError);
    }
    let bootstrap_in_progress = crate::node::identity::should_engage_utxo_install(
        config.utxo_bootstrap,
        best_full_for_install_gate,
        install_already_committed,
    );
    if config.utxo_bootstrap && install_already_committed {
        info!(
            best_full_block_height = best_full_for_install_gate,
            "Mode 2/4: snapshot already installed; skipping install path, resuming sync",
        );
    }
    coordinator.set_bootstrap_in_progress(bootstrap_in_progress);
    // Mirror the boot-time prune sentinel into sync_state so the
    // coordinator's request-side gate skips header-validated
    // sections below it. Only mirror when sentinel > 1 — the
    // default `1` means "no sentinel-active operation has
    // occurred"; leaving sync_state's mirror at its default
    // (`0`) keeps the on_inv prune-aware lookup path off the
    // archive hot path. The coordinator's gate covers Mode 2 /
    // NiPoPoW bootstrap cases via the sync_tick post-apply
    // mirror, which also skips trivial values.
    if boot_sentinel > 1 {
        coordinator
            .sync_state_mut()
            .set_prune_sentinel(boot_sentinel);
    }
    info!(
        download_window = config.download_window,
        headers_only, bootstrap_in_progress, "sync window configured"
    );
    let mut executor = SyncExecutor::new(
        ergo_validation::context::ProtocolParams::mainnet_default(),
        config.chain_spec.difficulty.clone(),
    );
    executor.set_genesis_id(config.genesis_id);
    if let Err(e) = check_configured_genesis(store, config.genesis_id) {
        return Err(e.into());
    }
    executor.set_script_validation_checkpoint(config.script_validation_checkpoint);
    if let Some((h, id)) = config.script_validation_checkpoint {
        info!(
            max_height = h,
            checkpoint_id = %hex::encode(id),
            "script-validation checkpoint: skipping ErgoScript eval below max_height",
        );
    } else {
        info!("script-validation checkpoint: disabled (full validation)");
    }
    // Header-level checkpoint (Scala `hdrCheckpoint`). Independent of the
    // script-validation checkpoint above: it skips nothing, it only binds one
    // header id on the header chain — which is what makes it usable as the
    // trust anchor for a Mode 2 snapshot install (no full block below the
    // snapshot height is ever applied, so a full-block-level checkpoint can
    // never fire on that path).
    executor.set_header_checkpoint(config.header_checkpoint);
    match config.header_checkpoint {
        Some(c) => info!(
            height = c.height,
            block_id = %hex::encode(c.block_id),
            "header checkpoint: header at this height must match block_id",
        ),
        None => info!("header checkpoint: disabled (no [chain] checkpoint configured)"),
    }
    let reemission_rules =
        super::build_reemission_rules(&config.chain_spec, config.check_reemission_rules);
    match &reemission_rules {
        Some(r) => info!(
            activation_height = r.activation_height,
            "EIP-27 re-emission rules: enforced on block validation",
        ),
        None => info!("EIP-27 re-emission rules: disabled (no re-emission on this network)"),
    }
    executor.set_reemission_rules(reemission_rules);

    // 6. Both backends recover the newest unflushed blocks from peers.
    // Only UTXO nodes need a separate worker for the state tree.
    if config.ibd_flush_interval > 0 {
        match &mut *store {
            ergo_state::StateBackendKind::Utxo(s) => {
                s.set_ibd_mode(true, config.ibd_flush_interval)?
            }
            ergo_state::StateBackendKind::Digest(s) => {
                s.set_ibd_mode(true, config.ibd_flush_interval)?
            }
        }
        info!(
            flush_interval = config.ibd_flush_interval,
            "IBD durability enabled"
        );
    }
    if let Some(s) = store.as_utxo_mut() {
        // 6b. Background persist pipeline — decouples redb writes from the
        // block processing hot path. Queue depth 64 lets the persist thread
        // coalesce up to MAX_BATCH_BLOCKS (50) jobs into a single redb txn
        // when the main thread feeds faster than commit, fewer when the blocks
        // are large for the database's cache; tip-sync naturally
        // degrades to 1 job per batch when the queue stays empty between
        // blocks. In-flight memory is bounded by queue_depth × per-job
        // serialized AVL/undo size (~100-500KB), so 64 ≈ 32MB upper bound.
        s.enable_persist_pipeline(64)?;
        info!(
            queue_depth = 64,
            "persist pipeline started in background thread"
        );
    }

    // 6c. Indexer boot (opt-in via [indexer] enabled in config).
    // `boot` returns `None` only when disabled — otherwise we get a
    // syncing, migrating or halted handle. The worker completes migration
    // before polling; halted handles answer
    // status reads but never write.
    //
    // The cancel flag is allocated unconditionally so `RunHandle` can
    // signal it on shutdown regardless of whether a task was actually
    // spawned. `indexer_task_handle` is `Some` only when a task is live.
    let indexer_cancel = Arc::new(AtomicBool::new(false));
    let mut indexer_event_observer = None;
    let legacy = config.data_dir.join(&config.indexer_config.db_filename);
    let index_dir = ergo_indexer::files::directory(&legacy);
    let (indexer_handle, indexer_task_handle) = if config.indexer_config.enabled
        && (index_dir.try_exists()? || !legacy.try_exists()?)
    {
        use ergo_indexer::files::{Anchor, Feed, Service, Wire};
        let feed = Feed::new(32 << 20);
        let offered = feed.clone();
        executor.set_index_feed(move |b| {
            offered.offer(
                Anchor {
                    height: b.height,
                    head: b.header_id,
                },
                Wire {
                    header: b.header,
                    transactions: b.transactions,
                },
            );
        });
        if config.api_bind.is_some() {
            indexer_event_observer = Some(Arc::new(
                crate::realtime_indexer_bridge::RealtimeIndexerObserver::new(
                    config.chain_spec.network_params.address_prefix,
                ),
            ));
        }
        let volume = index_dir.clone();
        let service = Service {
            path: index_dir,
            genesis: crate::genesis::genesis_boxes_for(config.chain_spec.network)
                .into_iter()
                .map(|(id, _)| id)
                .collect(),
            keep: config.keep_versions,
            // Honor the operator's existing setting for the retained
            // layer budget, including a smaller at-tip allowance.
            memory: config.redb_cache_budgets.indexer.bytes(at_tip),
            idle: Duration::from_millis(config.indexer_config.poll_idle_ms),
            feed,
            observer: indexer_event_observer
                .clone()
                .map(|o| o as Arc<dyn ergo_indexer::IndexerObserver>),
            replay_through: store.chain_state_meta().best_full_block_height,
        };
        let db = store.db_arc();
        let (queries, worker) = service.start(
            store.reader_handle(),
            indexer_cancel.clone(),
            move || ergo_state::maintenance::history_converted(&db).map_err(std::io::Error::other),
            move |temporary| super::super::index_space::room(&volume, temporary),
        )?;
        (
            Some(Arc::new(queries) as Arc<dyn IndexerQuery>),
            Some(worker),
        )
    } else {
        match IndexerHandle::boot_with_cache(
            &config.indexer_config,
            &config.data_dir,
            config.redb_cache_budgets.indexer,
            at_tip.then(|| store.chain_state_meta().best_full_block_height),
        ) {
            Some(handle) if !matches!(handle.status(), ergo_indexer::IndexerStatus::Halted(_)) => {
                info!(
                    poll_idle_ms = config.indexer_config.poll_idle_ms,
                    db = %config.indexer_config.db_filename,
                    "indexer enabled",
                );
                let gate = store.as_utxo().and_then(|store| store.flush_gate());
                let chain = ChainReaderAdapter::with_gate(store.reader_handle(), gate);
                let stop = stop.clone();
                let mut task = IndexerTask::new(handle.clone(), chain)
                    .on_database_lost(move || stop.index_lost());
                if config.api_bind.is_some() {
                    let observer = Arc::new(
                        crate::realtime_indexer_bridge::RealtimeIndexerObserver::new(
                            config.chain_spec.network_params.address_prefix,
                        ),
                    );
                    task = task.with_observer(observer.clone());
                    indexer_event_observer = Some(observer);
                }
                let cancel_for_task = indexer_cancel.clone();
                let poll_idle = Duration::from_millis(config.indexer_config.poll_idle_ms);
                let task_handle = task.spawn(cancel_for_task, poll_idle)?;
                (
                    Some(Arc::new(handle) as Arc<dyn IndexerQuery>),
                    Some(task_handle),
                )
            }
            Some(handle) => {
                warn!(
                    status = ?handle.status(),
                    "indexer enabled but boot halted; store unavailable, status-only",
                );
                (Some(Arc::new(handle) as Arc<dyn IndexerQuery>), None)
            }
            None => {
                info!("indexer disabled by config");
                (None, None)
            }
        }
    };

    // Shadow validation: live cross-check of this node's chain against a
    // configured Scala reference node, surfacing divergence as an event +
    // metric instead of a day of log archaeology. Opt-in; the task never
    // touches the apply path — it reads through its own `ChainStoreReader`
    // and writes only the shared `ShadowState` the snapshot emitter / event
    // differ project out.
    let (shadow_state, shadow_future): (
        Option<Arc<super::super::shadow_watch::ShadowState>>,
        Option<ShadowFuture>,
    ) = if config.shadow_config.enabled {
        match super::super::shadow_watch::HttpShadowReference::new(
            &config.shadow_config.reference_url,
            config.shadow_config.request_timeout_secs,
        ) {
            Ok(reference) => {
                let st = Arc::new(super::super::shadow_watch::ShadowState::default());
                let tip_reader = store.reader_handle();
                let ids_reader = store.reader_handle();
                let local = super::super::shadow_watch::LocalChainView {
                    // Committed full-block tip; 0 (skip-compare floor) on any
                    // read error — the shadow path never propagates store
                    // errors into alerts.
                    tip: move || {
                        tip_reader
                            .committed_tip()
                            .ok()
                            .flatten()
                            .map(|(h, _)| h)
                            .unwrap_or(0)
                    },
                    // Canonical best-chain id only: divergence is about the
                    // chain we FOLLOW, never validated orphans.
                    header_ids_at: move |h| {
                        ids_reader
                            .get_header_id_at_height(h)
                            .ok()
                            .flatten()
                            .map(|id| vec![hex::encode(id)])
                            .unwrap_or_default()
                    },
                };
                info!(
                    reference = %config.shadow_config.reference_url,
                    interval_secs = config.shadow_config.interval_secs,
                    lag_tolerance = config.shadow_config.lag_tolerance,
                    "shadow validation enabled"
                );
                // Retain an unpolled future until all fallible boot phases
                // finish. Dropping failed setup releases these store readers
                // without leaving a detached reference worker.
                let task = Box::pin(super::super::shadow_watch::run(
                    config.shadow_config.clone(),
                    reference,
                    local,
                    st.clone(),
                ));
                (Some(st), Some(task))
            }
            Err(error) => {
                // Fail loudly at boot: an enabled shadow that silently can't
                // watch would be the false comfort this mode exists to kill.
                return Err(format!("[shadow] reference client failed to build: {error}").into());
            }
        }
    } else {
        (None, None)
    };

    // 7. Hydrate + recover + build header index.
    //
    // The executor reads through the `StateBackendKind` enum — it is
    // backend-agnostic for the shared header/section + block-apply
    // paths — so these four calls dispatch to whichever backend `store`
    // holds.
    if let Err(e) = executor.hydrate_from_store(store) {
        report_sync_boot_failure(store, "hydrate_from_store", &e);
        return Err(Box::new(e));
    }
    if let Err(e) = executor.hydrate_block_context(store) {
        report_sync_boot_failure(store, "hydrate_block_context", &e);
        return Err(Box::new(e));
    }
    if let Err(e) = executor.load_header_index(store) {
        report_sync_boot_failure(store, "load_header_index", &e);
        return Err(Box::new(e));
    }
    let recovered = match executor.recover_coordinator(store, &mut coordinator) {
        Ok(n) => n,
        Err(e) => {
            report_sync_boot_failure(store, "recover_coordinator", &e);
            return Err(Box::new(e));
        }
    };
    if recovered > 0 {
        info!(
            recovered_blocks = recovered,
            "recovered pending blocks from store"
        );
    }

    // Fresh UTXO validation starts from the applied genesis parent. Repair a
    // legacy header-only download floor, if present, before serving requests;
    // applied, snapshot-installed and NiPoPoW-bootstrapped stores keep theirs.
    // Rebuild the pending range only when a floor was actually reset.
    if let Err(e) = crate::node::prune_activation::repair_unapplied_floor_and_rebuild_pending(
        store,
        &mut executor,
        &mut coordinator,
    ) {
        report_sync_boot_failure(store, "recover_coordinator", &e);
        return Err(Box::new(e));
    }

    // Committed chain-state snapshot. Nothing mutates committed state
    // between here and `NodeState` construction, so one owned snapshot
    // feeds the handshake `nipopow` feature, the heartbeat baselines, and
    // the NiPoPoW resume classification — backend-agnostic via the
    // `ChainStateRead` enum forward.
    let chain_meta = store.chain_state_meta();

    // Detect bootstrap source from chain_state for the identity label
    // projection. PoPowSparse header_availability is the signature of
    // `apply_popow_proof`; for the Dense + sentinel > 1 case we
    // additionally require the persistent `was_utxo_bootstrapped()`
    // provenance marker to confirm a Mode 2 install ever ran on this
    // store — otherwise the same shape is produced by an archive node
    // that later started pruning, and labelling it `utxo-bootstrapped`
    // would lie. Default to None when no bootstrap shape applies; the
    // label projection then refines to `post-prune archive` in that arm.
    // The bootstrap-kind label reads the UTXO snapshot-install
    // provenance marker, which only the UTXO backend carries. The
    // digest backend never UTXO- or NiPoPoW-bootstraps (Dense-only,
    // archive), so its label is unconditionally `None`.
    let bootstrap_kind = match store.as_utxo() {
        Some(s) => crate::node::identity::detect_bootstrap_kind(s, boot_sentinel).map_err(|e| {
            Box::new(std::io::Error::other(format!(
                "boot: bootstrap-kind detection failed (state corruption): {e}"
            ))) as NodeError
        })?,
        None => crate::node::identity::BootstrapKind::None,
    };

    let last_seen_active_params = store.active_params().clone();
    let last_seen_validation_settings = store.validation_settings().clone();
    // NiPoPoW reducer dispatch over the resume-state truth table. Fresh
    // arms a new reducer; ProofCommitted / NormalStore / Disabled skip
    // it, and so does PartialHeaderSync, where header sync continues.
    let popow_bootstrap = {
        let cs = &chain_meta;
        let resume = crate::node::identity::classify_nipopow_resume(
            config.nipopow_bootstrap,
            &cs.header_availability,
            cs.best_header_height,
            cs.best_full_block_height,
        );
        if config.nipopow_bootstrap {
            info!(
                best_header_height = cs.best_header_height,
                best_full_block_height = cs.best_full_block_height,
                resume_state = ?resume,
                "NiPoPoW bootstrap: resume-state classification",
            );
            tracing::warn!("{}", NIPOPOW_TRUST_NOTICE);
        }
        // The state of a UTXO node grows from genesis, or from a snapshot. Above
        // the gap of a header chain that starts at a proof, only a snapshot can
        // supply it.
        let state_from_genesis =
            config.state_type == crate::config::StateType::Utxo && !config.utxo_bootstrap;
        match resume {
            crate::node::identity::NipopowResumeState::Fresh if state_from_genesis => {
                tracing::warn!(
                    "[node.nipopow] nipopow_bootstrap is not used: without a UTXO snapshot this \
                     node applies every block from genesis, so it needs all headers. They are \
                     synced the ordinary way. For a fast start, also set [node.utxo] \
                     utxo_bootstrap = true",
                );
                None
            }
            crate::node::identity::NipopowResumeState::ProofCommitted
                if state_from_genesis && cs.best_full_block_height == 0 =>
            {
                tracing::error!(
                    best_header_height = cs.best_header_height,
                    "the headers of this data directory start at a NiPoPoW proof, and it holds no \
                     UTXO state, so no block can be applied. Set [node.utxo] utxo_bootstrap = true \
                     to download a snapshot, or start from an empty data directory",
                );
                None
            }
            crate::node::identity::NipopowResumeState::Fresh => {
                let reducer = ergo_sync::popow_bootstrap::PopowBootstrap::new(
                    config.p2p_nipopows,
                    config.genesis_id,
                    config.chain_spec.difficulty.clone(),
                );
                Some(reducer.with_proof_floor(config.chain_spec.popow_proof_floor))
            }
            crate::node::identity::NipopowResumeState::PartialHeaderSync => {
                // A proof applies to an empty store only, so the headers
                // already here are continued the ordinary way. This is how a
                // node that gave up on proofs looks after a restart.
                tracing::warn!(
                    best_header_height = cs.best_header_height,
                    "NiPoPoW bootstrap skipped: the data directory already holds headers from \
                     ordinary header sync, which continues. Start from an empty data directory \
                     to use a proof",
                );
                None
            }
            crate::node::identity::NipopowResumeState::Disabled
            | crate::node::identity::NipopowResumeState::NormalStore
            | crate::node::identity::NipopowResumeState::ProofCommitted => None,
        }
    };

    Ok(SyncSetup {
        coordinator,
        executor,
        indexer_handle,
        indexer_task_handle,
        indexer_event_observer,
        indexer_cancel,
        shadow_state,
        shadow_future,
        chain_meta,
        bootstrap_kind,
        popow_bootstrap,
        last_seen_active_params,
        last_seen_validation_settings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use ergo_state::chain::HeaderMeta;
    use ergo_state::store::StateStore;
    use ergo_state::{DigestStateStore, StateBackendKind};

    fn mainnet_header_bytes(height: u32) -> Vec<u8> {
        let rows: Vec<serde_json::Value> = serde_json::from_str(include_str!(
            "../../../../test-vectors/mainnet/headers_1_10.json"
        ))
        .unwrap();
        let row = rows
            .iter()
            .find(|row| row["height"].as_u64() == Some(u64::from(height)))
            .unwrap();
        hex::decode(row["bytes"].as_str().unwrap()).unwrap()
    }

    fn store_with_genesis_header() -> (tempfile::TempDir, StateStore, [u8; 32]) {
        let dir = tempfile::tempdir().unwrap();
        let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
        store.initialize_genesis(&[]).unwrap();
        let bytes = mainnet_header_bytes(1);
        let mut reader = VlqReader::new(&bytes);
        let header = read_header(&mut reader).unwrap();
        let actual = *blake2b256(&bytes).as_bytes();
        store
            .store_validated_header(
                &actual,
                &bytes,
                &HeaderMeta {
                    parent_id: [0u8; 32],
                    height: 1,
                    cumulative_score: vec![1],
                    pow_validity: 1,
                    timestamp: header.timestamp,
                },
                Some((1, vec![1])),
            )
            .unwrap();
        (dir, store, actual)
    }

    #[tokio::test]
    async fn failed_late_setup_drops_unstarted_shadow_store_readers() {
        let (dir, store, _) = store_with_genesis_header();
        let cli = crate::config::Cli::parse_from([
            "ergo-node",
            "--data-dir",
            dir.path().to_str().unwrap(),
        ]);
        let mut config = NodeConfig::load(cli).unwrap();
        config.indexer_config.enabled = false;
        config.shadow_config.enabled = true;
        // The reference future remains unpolled; no service is contacted.
        config.shadow_config.reference_url = "http://127.0.0.1:1".into();
        let mut store = StateBackendKind::Utxo(store);
        let sync = match setup(&config, &mut store, 0, false, &Default::default()) {
            Ok(sync) => sync,
            Err(error) => panic!("{error}"),
        };
        assert!(sync.shadow_future.is_some());
        // A later boot phase fails: everything set up so far is dropped.
        drop(sync);
        drop(store);
        StateStore::open(&dir.path().join("state.redb"))
            .expect("failed setup must not retain a detached shadow database owner");
    }

    #[tokio::test]
    async fn headers_from_ordinary_sync_are_continued_without_a_proof() {
        // What a node that gave up on proofs looks like after a restart.
        let (dir, store, _) = store_with_genesis_header();
        let mut config = NodeConfig::load(crate::config::Cli::parse_from([
            "ergo-node",
            "--data-dir",
            dir.path().to_str().unwrap(),
        ]))
        .unwrap();
        config.nipopow_bootstrap = true;
        config.indexer_config.enabled = false;
        let mut store = StateBackendKind::Utxo(store);
        let sync =
            setup(&config, &mut store, 0, false, &Default::default()).map_err(|e| e.to_string());
        assert!(sync.expect("boot must continue").popow_bootstrap.is_none());
    }

    #[tokio::test]
    async fn a_utxo_node_uses_a_proof_only_together_with_a_snapshot() {
        for (utxo_bootstrap, blocks_to_keep, uses_proof) in
            [(false, 1024, false), (true, 1024, true), (true, -1, true)]
        {
            let dir = tempfile::tempdir().unwrap();
            let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
            store.initialize_genesis(&[]).unwrap();
            let mut config = NodeConfig::load(crate::config::Cli::parse_from([
                "ergo-node",
                "--data-dir",
                dir.path().to_str().unwrap(),
            ]))
            .unwrap();
            config.indexer_config.enabled = false;
            config.nipopow_bootstrap = true;
            config.utxo_bootstrap = utxo_bootstrap;
            config.blocks_to_keep = blocks_to_keep;
            let mut store = StateBackendKind::Utxo(store);
            let sync = setup(&config, &mut store, 0, false, &Default::default())
                .map_err(|e| e.to_string());
            assert_eq!(
                sync.expect("boot must continue").popow_bootstrap.is_some(),
                uses_proof,
                "utxo_bootstrap {utxo_bootstrap}, blocks_to_keep {blocks_to_keep}"
            );
        }
    }

    #[test]
    fn configured_genesis_check_validates_stored_header() {
        let (_dir, store, actual) = store_with_genesis_header();
        let store = StateBackendKind::Utxo(store);

        assert!(check_configured_genesis(&store, Some(actual)).is_ok());
        assert!(check_configured_genesis(&store, Some([0x22; 32])).is_err());
    }

    #[test]
    fn configured_genesis_check_rejects_missing_stored_header() {
        let (_dir, mut store, actual) = store_with_genesis_header();
        store.test_remove_header_row_unsafe(&actual).unwrap();
        let store = StateBackendKind::Utxo(store);

        let err = check_configured_genesis(&store, Some(actual)).unwrap_err();
        assert!(err.contains("missing stored genesis header"));
    }

    #[test]
    fn configured_genesis_check_rejects_stored_hash_mismatch() {
        let (_dir, mut store, actual) = store_with_genesis_header();
        store
            .test_corrupt_header_bytes_unsafe(&actual, b"not a header")
            .unwrap();
        let store = StateBackendKind::Utxo(store);

        let err = check_configured_genesis(&store, Some(actual)).unwrap_err();
        assert!(err.contains("hash mismatch"));
    }

    #[test]
    fn configured_genesis_check_rejects_non_genesis_fields() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
        store.initialize_genesis(&[]).unwrap();
        let bytes = mainnet_header_bytes(2);
        let mut reader = VlqReader::new(&bytes);
        let header = read_header(&mut reader).unwrap();
        let actual = *blake2b256(&bytes).as_bytes();
        store
            .store_validated_header(
                &actual,
                &bytes,
                &HeaderMeta {
                    parent_id: *header.parent_id.as_bytes(),
                    height: 2,
                    cumulative_score: vec![1],
                    pow_validity: 1,
                    timestamp: header.timestamp,
                },
                None,
            )
            .unwrap();
        store
            .test_force_set_best_header_unsafe(actual, 2, vec![1])
            .unwrap();
        store.test_force_put_header_chain_index(1, &actual).unwrap();
        let store = StateBackendKind::Utxo(store);

        let err = check_configured_genesis(&store, Some(actual)).unwrap_err();
        assert!(err.contains("fields mismatch"));
    }

    #[tokio::test]
    async fn boot_requires_downloaded_proofs_only_for_digest_state() {
        for state_type in ["utxo", "digest"] {
            let dir = tempfile::tempdir().unwrap();
            let config_path = dir.path().join("node.toml");
            std::fs::write(&config_path, format!(
                "[node]\nstate_type = \"{state_type}\"\n[chain]\nscript_validation_checkpoint_height = 0\n[indexer]\nenabled = false\n[api.security]\napi_key_hash = \"{}\"\n",
                "42".repeat(32),
            )).unwrap();
            let cli = crate::config::Cli::parse_from([
                "ergo-node",
                "--config",
                config_path.to_str().unwrap(),
                "--data-dir",
                dir.path().to_str().unwrap(),
            ]);
            let config = NodeConfig::load(cli).unwrap();
            let path = dir.path().join("state.redb");
            let mut store = if state_type == "utxo" {
                StateBackendKind::Utxo(StateStore::open(&path).unwrap())
            } else {
                StateBackendKind::Digest(
                    DigestStateStore::open(
                        &path,
                        ergo_validation::scala_launch(),
                        config.chain_spec.voting,
                        ergo_chain_spec::GenesisParams::for_network(config.chain_spec.network)
                            .state_digest,
                    )
                    .unwrap(),
                )
            };
            let setup = setup(&config, &mut store, 0, false, &Default::default()).unwrap();
            assert_eq!(setup.coordinator.requires_proofs(), state_type == "digest");
            if let Some(utxo) = store.as_utxo() {
                assert_eq!(
                    utxo.ad_proofs_apply_policy(),
                    ergo_state::store::AdProofsApplyPolicy::Regenerate
                );
            }
        }
    }
}
