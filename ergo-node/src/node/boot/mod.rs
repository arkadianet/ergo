//! Node boot sequence: store/genesis/AVL bring-up, handshake +
//! peer-manager build, executor + coordinator instantiation, indexer
//! orchestration, address-book restore, REST API bind, mining bridge
//! wire-up, and the action-loop spawn that produces the live
//! `RunHandle`. Production callers reach this through [`run`]; tests
//! call [`run_inner`] directly so they can drive the handle without
//! signal plumbing.
//!
//! [`run_inner_with_backend`] is the backend-agnostic boot tail, split
//! into four ordered phases (each in its own submodule) threaded through
//! a plain sequence of `let` bindings — this function's own local
//! variables ARE the "boot context": every phase function takes exactly
//! the prior variables it reads and returns a small struct of the new
//! ones it produces, so [`run_inner_with_backend`] itself stays the one
//! place that assembles them in order:
//!
//! 1. [`peers::setup`] — peer manager, address-book restore, known-peer seeding.
//! 2. [`sync_setup::setup`] — coordinator/executor, IBD + persist pipeline,
//!    indexer boot, shadow-validation wiring, hydrate/recover, NiPoPoW
//!    resume classification.
//! 3. [`mining::build_subsystem`] — the `MiningHandle` + API bridge (gated
//!    on `[mining].enabled`).
//! 4. [`api_wiring::build_scaffold`] then [`api_wiring::bind`] — identity +
//!    read/submit-bridge scaffolding, then the REST API bind itself (split
//!    in two because the mining subsystem above needs the scaffold's
//!    voting-targets slot before `bind` can use the mining bridge).
//!
//! Everything not owned by one of those phases (handshake construction,
//! channel setup, mempool/throttle config, `NodeState` assembly, the
//! anchor-map builder spawn, the off-loop mining-engine spawn, and the
//! action-loop spawn) stays inline here as the orchestrating body.

mod api_wiring;
mod mining;
mod peers;
mod sync_setup;

use std::sync::Arc;
use std::time::{Duration, Instant};

use ergo_mempool::Mempool;
use ergo_p2p::handshake::{Handshake, PeerFeature, PeerSpec, Version};
use ergo_state::store::StateStore;
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

use crate::anchor_map::{self, run_anchor_map_builder, RestPeers};
use crate::anchor_scheduler::AnchorScheduler;
use crate::api_bridge::SubmitRequest;
use crate::config::NodeConfig;
use crate::genesis;
use crate::peer_loop::{self, PeerEvent};

use super::action_loop::action_loop;
use super::handle::RunHandle;
use super::identity::validate_runtime_mode_support;
use super::peer_actions::try_dial_peers;
use super::state::{NodeState, PeerRegistry};
use super::NodeError;

fn report_boot_storage_failure(
    db_path: &std::path::Path,
    operation: &'static str,
    error: &ergo_state::store::StateError,
) {
    ergo_state::storage_observability::report_storage_failure(
        &ergo_state::storage_observability::StorageFailureContext {
            subsystem: "node",
            component: "state_boot",
            database_path: Some(db_path),
            operation,
            best_full_block_height: None,
            best_header_height: None,
            attempted_height: None,
        },
        error,
    );
}

/// Open the state database, or say what is wrong with it and what to do. redb
/// panics on some damaged pages, which must not end the process without that.
fn open_state<T>(
    db_path: &std::path::Path,
    operation: &'static str,
    open: impl FnOnce() -> Result<T, ergo_state::store::StateError>,
) -> Result<T, NodeError> {
    let error = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(open)) {
        Ok(Ok(store)) => return Ok(store),
        Ok(Err(error)) => error,
        Err(_) => {
            return Err(format!(
                "reading the database failed. {}",
                crate::data_upgrade::damage_advice(db_path)
            )
            .into())
        }
    };
    report_boot_storage_failure(db_path, operation, &error);
    if error.is_damage() {
        return Err(format!("{error}. {}", crate::data_upgrade::damage_advice(db_path)).into());
    }
    Err(Box::new(error))
}

/// Production entry point: installs signal handlers up front, builds
/// the node via [`run_inner`], supervises the spawned action loop,
/// and shuts down cleanly when SIGINT/SIGTERM/SIGHUP fires.
///
/// Signal handlers are installed BEFORE `run_inner` so a signal during
/// startup (store open, genesis init, AVL load, address-book restore,
/// API bind) is queued by the OS handler and consumed by the supervisor
/// `select!` once startup completes — preserving clean shutdown across
/// the entire process lifetime, not just after the loop is spinning.
///
/// The supervisor also races the spawned loop's join handle: if the
/// action loop panics or returns early without a shutdown signal, we
/// surface that as a fatal `Err` rather than leaving the process alive
/// with the API task still serving against a dead state machine.
///
/// Tests bypass this and call [`run_inner`] directly so they own
/// shutdown through [`RunHandle::shutdown`] instead of sending signals.
pub async fn run(config: NodeConfig) -> Result<(), NodeError> {
    // Install signal handlers BEFORE `run_inner` so a signal during startup
    // (store open, genesis init, AVL load, address-book restore, API bind —
    // which can run for minutes on a large archive database) is captured by
    // the OS-level handler rather than falling through to the default
    // terminate-immediately action. `tokio::signal::unix::signal` installs
    // its handler synchronously at call time (before the returned stream is
    // ever polled), so a signal arriving during `run_inner` is buffered and
    // observed by the `select!` below the moment startup completes.
    #[cfg(unix)]
    let (mut sig_int, mut sig_term, mut sig_hup) = {
        use tokio::signal::unix::{signal, SignalKind};
        (
            signal(SignalKind::interrupt())
                .map_err(|e| format!("failed to install SIGINT handler: {e}"))?,
            signal(SignalKind::terminate())
                .map_err(|e| format!("failed to install SIGTERM handler: {e}"))?,
            // SIGHUP: sent by the terminal when the controlling process
            // (e.g. the parent cargo process) exits. Without a handler,
            // default action is terminate — catching it here lets us close
            // the DB cleanly.
            signal(SignalKind::hangup())
                .map_err(|e| format!("failed to install SIGHUP handler: {e}"))?,
        )
    };
    // Windows has no persistent signal-handle equivalent to Unix's `signal()`
    // — `ctrl_c()` only arms its OS-level hook once its future is first
    // polled. Spawn it immediately (before `run_inner`) so a Ctrl+C during
    // startup is captured; the supervisor `select!` below then awaits this
    // same task instead of calling `ctrl_c()` fresh (which would reopen the
    // startup gap).
    #[cfg(windows)]
    let mut ctrl_c_task = tokio::spawn(tokio::signal::ctrl_c());

    let mut handle = run_inner(config).await?;
    let shutdown_notify = handle.shutdown_notify.clone();

    #[cfg(unix)]
    {
        tokio::select! {
            biased;
            _ = sig_int.recv() => shutdown_log!("[node] SIGINT received, shutting down..."),
            _ = sig_term.recv() => shutdown_log!("[node] SIGTERM received, shutting down..."),
            _ = sig_hup.recv() => shutdown_log!("[node] SIGHUP received, shutting down..."),
            _ = shutdown_notify.notified() => shutdown_log!("[node] REST shutdown received, shutting down..."),
            loop_result = &mut handle.loop_handle => {
                let cause: NodeError = match loop_result {
                    Ok(Ok(())) => "action loop exited unexpectedly without shutdown signal".into(),
                    Ok(Err(e)) => e,
                    Err(join_err) => Box::new(join_err) as NodeError,
                };
                handle.drain_api_and_inbound().await;
                return Err(cause);
            }
        }
    }

    #[cfg(windows)]
    {
        tokio::select! {
            biased;
            _ = &mut ctrl_c_task => shutdown_log!("[node] Ctrl+C received, shutting down..."),
            _ = shutdown_notify.notified() => shutdown_log!("[node] REST shutdown received, shutting down..."),
            loop_result = &mut handle.loop_handle => {
                let cause: NodeError = match loop_result {
                    Ok(Ok(())) => "action loop exited unexpectedly without shutdown signal".into(),
                    Ok(Err(e)) => e,
                    Err(join_err) => Box::new(join_err) as NodeError,
                };
                handle.drain_api_and_inbound().await;
                return Err(cause);
            }
        }
    }

    handle.shutdown().await
}

/// The `data_dir_state_type` sentinel a given config expects on disk.
///
/// Three backends share the `state_type = "digest"` config string but
/// own incompatible on-disk schemas, so each stamps a distinct
/// sentinel: Mode 5 (Digest + verify) is the digest-verifier backend
/// (`DigestStateStore`, "digest-verifier"); the canonical Mode 6
/// (Digest + !verify, headers-only) reuses the `StateStore` AVL+ arena
/// schema and stamps "digest"; everything else maps to the raw
/// `state_type` string. The peek-gate compares the recorded sentinel
/// against this so a Mode 5 dir is never reopened as Mode 6 (or vice
/// versa) in place.
fn expected_sentinel(config: &NodeConfig) -> &'static str {
    let is_mode_5 = crate::config::is_canonical_mode_5_combo(
        config.state_type,
        config.verify_transactions,
        config.blocks_to_keep,
        config.utxo_bootstrap,
    );
    if is_mode_5 {
        "digest-verifier"
    } else {
        config.state_type.as_str()
    }
}

/// Build EIP-27 re-emission rule inputs from the chain spec. Returns
/// `Some` only on a network that enables re-emission AND carries the
/// verified pay-to-reemission contract tree (mainnet); `None` elsewhere
/// (the public testnet), which disables the consensus check — matching
/// `ChainSpec::reemission` being `None` there. Wired into the block
/// validator so every block transaction is checked against the EIP-27
/// burning condition (Scala `verifyReemissionSpending`).
fn build_reemission_rules(
    spec: &ergo_chain_spec::ChainSpec,
    check_rules: bool,
) -> Option<ergo_validation::ReemissionRuleInputs> {
    ergo_validation::ReemissionRuleInputs::from_chain_spec(spec, check_rules)
}

/// Build the node, spawn the action loop on a background task, and
/// return a [`RunHandle`] without blocking on shutdown.
///
/// Production [`run`] calls this then waits on signals; integration
/// tests in `ergo-node/tests/` call this directly so they can drive
/// the in-process `submit` / `read` handles and exit on demand via
/// [`RunHandle::shutdown`].
pub async fn run_inner(config: NodeConfig) -> Result<RunHandle, NodeError> {
    // Mode 3 activation gate (runtime mirror of the config-load gate).
    // `NodeConfig::load` already enforces this for the TOML path, but
    // tests and library embedders construct `NodeConfig` directly,
    // bypassing it. This guard ensures no caller can boot a node that
    // advertises a pruned mode the implementation doesn't yet honor.
    // Lift in the eviction follow-up commit.
    validate_runtime_mode_support(&config)?;
    let db_path = config.data_dir.join("state.redb");
    let data_directory_lock = crate::data_upgrade::prepare_startup(&config).await?;
    crate::incidents::set_incident_dir(config.data_dir.join("incidents"));

    // 1. Open store
    let cache_bytes = config
        .cache_bytes
        .unwrap_or(StateStore::DEFAULT_CACHE_BYTES);
    // Early mode-sentinel gate — runs BEFORE `open_with_cache` so a
    // mode mismatch fails fast, before any of the open-time
    // migrations (backfill_header_chain_index_if_needed,
    // reconcile_voted_params, codec migrations) can mutate an
    // incompatible data dir. If the sentinel exists and disagrees
    // with the configured `state_type`, refuse here. If the dir is
    // fresh or pre-sentinel, peek returns None and we proceed to
    // open; the stamp gets written by `verify_or_init_state_type`
    // after `open_with_cache` succeeds.
    //
    // The sentinel a fresh dir should carry for THIS config — Mode 5
    // (Digest + verify) is "digest-verifier" (the `DigestStateStore`
    // schema), every other config maps to its `state_type` string.
    // Comparing the recorded stamp against this catches a Mode 5 dir
    // reopened as Mode 6 (both `state_type = "digest"` in config but
    // incompatible on-disk schemas), which the bare `state_type`
    // comparison would have let through.
    let want_sentinel = expected_sentinel(&config);
    let mut index_plan = super::index_upgrade::Plan::for_node(&config, want_sentinel);
    let mut at_tip = false;
    let block_plan =
        super::block_upgrade::preflight(&db_path, &data_directory_lock, &mut index_plan).await?;
    if db_path.exists() {
        let found = open_state(&db_path, "peek_state_type", || StateStore::peek(&db_path))?;
        at_tip = starts_at_tip(found.last_block_unix_ms, crate::snapshot::unix_now_ms());
        if let Some(recorded) = found.state_type {
            if recorded != want_sentinel {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "data_dir initialized for state backend {recorded:?}, \
                         but config requests {want_sentinel:?} (state_type = \
                         {:?}); the UTXO, headers-only-digest, and \
                         digest-verifier backends are not interconvertible \
                         in-place — use a fresh data_dir for the new mode.",
                        config.state_type.as_str(),
                    ),
                )) as NodeError);
            }
        }
    }
    // A dirty database was recovered during the peek. Inspect it before
    // starting any format migration.
    let block_plan = match block_plan {
        Some(plan) => plan,
        None => super::block_upgrade::preflight(&db_path, &data_directory_lock, &mut index_plan)
            .await?
            .ok_or("state still needs recovery before checking upgrade space")?,
    };
    // Mode 5 (Digest Verifier) backend selection. The digest store has
    // its own incompatible schema (digest + chain-state history
    // ledgers, no AVL+ box arena), so it cannot reuse the UTXO
    // open/setup path below; instead it seeds the network's genesis
    // root and self-stamps the "digest-verifier" sentinel inside
    // `DigestStateStore::open`. Everything the UTXO arm does between
    // here and the hydration calls — `set_blocks_to_keep`,
    // `verify_or_init_state_type` (which would `StateTypeMismatch`
    // against the self-stamped sentinel), genesis init (no box arena),
    // the index back-fills, the prune-sentinel activation gate, and
    // `enable_persist_pipeline` — is UTXO-specific and is skipped.
    let mut launch_parameters =
        ergo_validation::scala_launch_for_network(config.chain_spec.network);
    if let Some(cap) = config.devnet_max_block_cost {
        // Runtime mirror of the `NodeConfig::load` gate: tests and library
        // embedders construct `NodeConfig` directly, so without this check a
        // devnet-only override could rewrite a consensus parameter on mainnet
        // or testnet, and a value above `i32::MAX` would wrap on the cast.
        if config.chain_spec.network != ergo_chain_spec::Network::Devnet
            || cap == 0
            || cap > i32::MAX as u32
        {
            return Err(format!(
                "NodeConfig: devnet_max_block_cost requires devnet and a positive \
                 Scala Int (got {cap} on {:?})",
                config.chain_spec.network
            )
            .into());
        }
        launch_parameters.max_block_cost = cap as i32;
    }
    let state_redb_cache_bytes = config.redb_cache_budgets.state.bytes(at_tip);
    info!(
        at_tip,
        state_redb_cache_bytes,
        index_layer_bytes = if config.indexer_config.enabled {
            file_index_budget(config.redb_cache_budgets.indexer).syncing
        } else {
            0
        },
        peers_redb_cache_bytes = config.redb_cache_budgets.peers,
        "redb page-cache budgets; cache eviction metrics enabled",
    );

    let is_mode_5 = crate::config::is_canonical_mode_5_combo(
        config.state_type,
        config.verify_transactions,
        config.blocks_to_keep,
        config.utxo_bootstrap,
    );
    if is_mode_5 {
        let mut store = super::block_upgrade::open(
            &db_path,
            &data_directory_lock,
            block_plan,
            index_plan,
            || {
                open_state(&db_path, "open_digest_state", || {
                    ergo_state::DigestStateStore::open_with_redb_cache(
                        &db_path,
                        launch_parameters.clone(),
                        config.chain_spec.voting,
                        ergo_chain_spec::GenesisParams::for_network(config.chain_spec.network)
                            .state_digest,
                        state_redb_cache_bytes,
                    )
                })
            },
        )
        .await?;
        store.set_keep_versions(config.keep_versions);
        info!(
            path = %db_path.display(),
            state_type = config.state_type.as_str(),
            "opened digest-verifier store (Mode 5)",
        );
        info!(
            height = store.height(),
            best_header_height = store.chain_state().best_header_height,
            "current chain state",
        );
        // The digest backend never prunes, so its minimal-full-block
        // height is the inert floor (1) — the same value the UTXO arm's
        // `read_minimal_full_block_height` returns on an archive store.
        let boot_sentinel = ergo_state::ChainStateRead::read_minimal_full_block_height(&store)
            .map_err(|e| {
                Box::new(std::io::Error::other(format!(
                    "boot: cannot read minimal_full_block_height on digest store: {e}"
                ))) as NodeError
            })?;
        return run_inner_with_backend(
            config,
            db_path,
            ergo_state::StateBackendKind::Digest(store),
            boot_sentinel,
            data_directory_lock,
        )
        .await;
    }

    // The node hosts no wallet: opening never creates or migrates wallet
    // tables; a legacy wallet's rows are read only by the handoff.
    let mut store = super::block_upgrade::open(
        &db_path,
        &data_directory_lock,
        block_plan,
        index_plan,
        || {
            open_state(&db_path, "open_state", || {
                StateStore::open_with_cache_budgets_launch_voting_without_wallet(
                    &db_path,
                    cache_bytes,
                    state_redb_cache_bytes,
                    launch_parameters.clone(),
                    config.chain_spec.voting,
                )
            })
        },
    )
    .await?;
    if let Some(cap) = config.devnet_max_block_cost {
        let genesis = store
            .active_params_at(0)?
            .ok_or_else(|| std::io::Error::other("devnet genesis parameters are missing"))?;
        if genesis.max_block_cost != cap as i32 {
            return Err(std::io::Error::other(
                "devnet_max_block_cost differs from the stored genesis; use a fresh data directory",
            )
            .into());
        }
    }
    // Mode 3: propagate `[node] blocks_to_keep` into the store so
    // `persist_apply` + `execute_batch` know whether to evict
    // sub-sentinel sections on every forward apply. MUST happen
    // BEFORE `enable_persist_pipeline` below — the pipeline worker
    // captures the value at spawn time.
    store.set_blocks_to_keep(config.blocks_to_keep);
    // Undo-retention window (`[node] keep_versions`, Scala keepVersions
    // parity). Same pre-pipeline ordering requirement as blocks_to_keep.
    store.set_rollback_window(config.keep_versions);
    store.set_ad_proofs_suffix_length(
        config.ad_proofs_suffix_length,
        config.remove_expired_ad_proofs,
    );
    // NiPoPoW prover reads the network's difficulty schedule (epoch
    // lengths + use_last_epochs) — override the mainnet open-default
    // so a testnet store proves with testnet epochs.
    store.set_difficulty_params(config.chain_spec.difficulty.clone());
    // The emission identity is labelled with, and tracked under the rules
    // of, the configured network. Also repairs testnet and devnet stores
    // that recorded mainnet (#666). Before the persist pipeline starts.
    store.set_network(config.chain_spec.network).map_err(|e| {
        report_boot_storage_failure(&db_path, "set_network", &e);
        Box::new(e) as NodeError
    })?;
    // Post-open stamp: write the sentinel for fresh + legacy dirs.
    // The early gate above already refused any mismatch on existing
    // sentinels; this call is a no-op when one is already present.
    store
        .verify_or_init_state_type(config.state_type.as_str())
        .map_err(|e| {
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("data_dir mode sentinel write failed: {e}"),
            )) as NodeError
        })?;
    info!(
        path = %db_path.display(),
        state_type = config.state_type.as_str(),
        avl_arena_cache_mb = cache_bytes / (1024 * 1024),
        "opened store",
    );
    info!(
        height = store.height(),
        best_header_height = store.chain_state().best_header_height,
        "current chain state",
    );
    // A headers-only node (Mode 6) opens the same store but never applies
    // blocks, so its height stays 0; only a UTXO node gets the hint.
    if sync_cache_hint_due(
        config.state_type == crate::config::StateType::Utxo,
        store.height(),
        store.chain_state().best_header_height,
        cache_bytes,
        state_redb_cache_bytes,
    ) {
        info!(
            avl_arena_cache_mb = cache_bytes / (1024 * 1024),
            state_redb_cache_mb = state_redb_cache_bytes / (1024 * 1024),
            "syncing with small state caches; on a host with memory to spare, \
             raise [store] cache_bytes and state_redb_cache_bytes (for example to \
             1 GiB each) to sync faster, and lower them again at the tip",
        );
    }

    // Operator escape hatch: `ERGO_BAN_HEADERS` (comma-separated hex-32
    // header ids) pre-marks headers session-invalid so `header_proc`
    // refuses them on arrival. Session-scoped (in-memory, gone on
    // restart without the env) and opt-in — exists for incident
    // recovery where a peer keeps gossiping the tip of a known-invalid
    // branch that this node must not adopt (e.g. testnet 431,367,
    // block `66bfa980…`: header is PoW-valid, body fails script
    // verification, and the serving peer's own best-header pointer
    // never rewound). Malformed entries are rejected at boot so a
    // typo'd ban list fails loudly instead of silently not banning.
    match std::env::var("ERGO_BAN_HEADERS") {
        Ok(list) => {
            for tok in list.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                let bytes = hex::decode(tok).map_err(|e| {
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("ERGO_BAN_HEADERS entry {tok:?} is not hex: {e}"),
                    )) as NodeError
                })?;
                let id: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "ERGO_BAN_HEADERS entry {tok:?} is {} bytes, expected 32",
                            bytes.len()
                        ),
                    )) as NodeError
                })?;
                store.mark_session_invalid(id);
                warn!(
                    header_id = tok,
                    "ERGO_BAN_HEADERS: header banned for this session"
                );
            }
        }
        Err(std::env::VarError::NotPresent) => {}
        // A set-but-non-UTF-8 value must not read as "not set" — that would
        // silently skip every ban, the exact failure this list fails loudly on.
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ERGO_BAN_HEADERS is set but not valid UTF-8",
            )) as NodeError);
        }
    }

    // 2. Initialize genesis if needed (use genesis_committed flag, not height)
    if !store.genesis_committed() {
        info!("initializing genesis state");
        let boxes = genesis::genesis_boxes_for(config.chain_spec.network);
        store.initialize_genesis(&boxes)?;

        info!(boxes = boxes.len(), "genesis initialized");
    }

    // 2b. Back-fill MODIFIER_TYPE_INDEX of a data dir that an earlier
    // version created. A new one has the sentinel that skips this from
    // its genesis on. Idempotent. Info-level progress and completion logs
    // come from inside `back_fill_modifier_type_index` (store layer).
    if let Err(e) = store.back_fill_modifier_type_index() {
        warn!(error = %e, "modifier-type-index back-fill failed");
    }

    // 2c. Back-fill HEADERS_BY_HEIGHT for any pre-existing data —
    // groups HEADER_META rows by height so `/blocks/at/{h}` can
    // surface fork orphans alongside the canonical chain header
    // (Scala `headerIdsAtHeight` parity from `HeadersProcessor.scala:264-276`).
    // Sentinel-gated: subsequent boots short-circuit. Idempotent.
    if let Err(e) = store.back_fill_headers_by_height_index() {
        warn!(error = %e, "headers-by-height index back-fill failed");
    }

    // 2d. Mode 3 — back-fill SECTION_HEIGHT_INDEX for any
    // pre-existing data. Powers the serve gate (a peer
    // requesting a section at height below the prune sentinel
    // gets a silent deny). Sentinel-gated like the two above;
    // runs even on archive boots so a future archive→pruned
    // transition has a populated index waiting.
    //
    // When `blocks_to_keep > 0`, back-fill failure is fail-loud
    // (the serve gate cannot operate without the index); when
    // pruning is off, log-and-continue so an archive boot isn't
    // blocked by a transient I/O or corruption issue in the
    // forward-looking index.
    match store.back_fill_section_height_index() {
        Ok(_) => {}
        Err(e) => {
            if config.blocks_to_keep > 0 {
                return Err(format!(
                    "section-height-index back-fill failed and \
                     pruning is enabled (blocks_to_keep={}); cannot \
                     boot safely: {e}",
                    config.blocks_to_keep,
                )
                .into());
            }
            warn!(
                error = %e,
                "section-height-index back-fill failed (archive \
                 boot — non-fatal, will retry next boot)",
            );
        }
    }
    // Mode 3 — prune-sentinel seeding happens at the
    // writer side (`install_snapshot_state` and `apply_popow_proof`
    // co-commit the sentinel inside their existing atomic txns),
    // not here. Reading `chain_state.best_full_block_height + 1`
    // post-open would lie about `snapshot_height` once forward
    // sync has advanced the tip — the writer-side approach pins
    // the boundary at install time, when the value is
    // unambiguously available.
    //
    // Mode 3 / Mode 2 / NiPoPoW activation gate: when any
    // sentinel-bearing operation has occurred (`blocks_to_keep
    // > 0` for live pruning, OR `sentinel > 1` from a prior
    // Mode 2 install / Mode 4 NiPoPoW dense-from), BOTH back-fill
    // sentinels MUST be stamped. Missing SECTION_HEIGHT_INDEX
    // rows would let the serve / receive / storage gates
    // fail-OPEN on Ok(None) lookups, breaking the "once pruned /
    // never resurrected" monotonicity. Missing HEADERS_BY_HEIGHT
    // rows would let eviction silently no-op while still
    // advancing the prune sentinel.
    //
    // Fail-loud on sentinel read errors: masking them with
    // `unwrap_or(1)` would skip the activation gate in the exact
    // corrupt-DB case the gate is meant to catch.
    //
    // `config.blocks_to_keep` override pin (Scala
    // `FullBlockPruningProcessor.scala:49-55`,
    // `updateBestFullBlock`'s `blocksToKeep < 0` arm):
    //
    //   if (nodeConfig.blocksToKeep < 0) {
    //     if (nodeConfig.utxoSettings.utxoBootstrap) {
    //       readMinimalFullBlockHeight()   // constant: keep the
    //                                      // installed snapshot's floor
    //     } else {
    //       GenesisHeight                  // reset to 1: no
    //                                      // pruning, no bootstrap
    //     }
    //   } else { ... }
    //
    // Both arms of that `if` are re-derivations of "never advance
    // past the archive floor" for a fresh session — Scala only
    // reaches this branch from `updateBestFullBlock`, called on
    // every full-block apply, so it re-asserts the constant (or
    // the genesis reset) on each one. Rust does not re-derive
    // anything at boot: `read_minimal_full_block_height` here is a
    // plain read of the persisted `STATE_META` sentinel, and
    // `compute_minimal_full_block_height` (`ergo-state/src/store/apply.rs:59-61`)
    // is the single writer for the `blocks_to_keep < 0` case,
    // returning `current_min` unchanged for BOTH the
    // utxo_bootstrap and archive-only shapes. That is equivalent
    // to Scala's two arms because they only diverge when
    // `current_min` is not already `GenesisHeight` (1) — i.e. a
    // node that ran Mode 2/4 bootstrap (sentinel > 1 from
    // `install_snapshot_state` / `apply_popow_proof`) and was then
    // reconfigured to plain archive (`utxo_bootstrap = false`,
    // `blocks_to_keep = -1`) with no fresh full-block apply since.
    // `archive_with_utxo_bootstrap_keeps_constant_sentinel_across_boot`
    // in `ergo-node/tests/mode4_acceptance.rs` pins the
    // `utxo_bootstrap = true` arm end-to-end through `run_inner`;
    // the reconfigured-to-plain-archive shape is the advisory
    // warning below, not a silent GenesisHeight reset — Rust never
    // writes the sentinel at boot, so it does not need to choose
    // between the two Scala arms, it just carries forward whatever
    // the last writer committed.
    let boot_sentinel = store.read_minimal_full_block_height().map_err(|e| {
        Box::new(std::io::Error::other(format!(
            "boot: cannot read minimal_full_block_height (state corruption blocks \
             Mode 3 activation check; refuse to boot rather than masking it as archive): {e}"
        ))) as NodeError
    })?;
    let sentinel_active = config.blocks_to_keep > 0 || boot_sentinel > 1;
    // Document a known split-brain state operationally — when the
    // operator's config says archive but the store has a
    // non-default sentinel, the wire/identity follow Scala parity
    // (advertise config.blocks_to_keep) while storage-side gates
    // (receive / serve / storage / rollback) fire on the sentinel.
    // Operator-actionable: either set utxo_bootstrap / nipopow_bootstrap
    // to acknowledge the bootstrap state, or use blocks_to_keep > 0
    // for explicit pruned mode. Logged at warn level so an
    // operator dashboard catches the split.
    if config.blocks_to_keep == -1
        && boot_sentinel > 1
        && !config.utxo_bootstrap
        && !config.nipopow_bootstrap
    {
        warn!(
            boot_sentinel,
            "Mode 3 advisory: store has a non-default prune sentinel but \
             config says archive with no bootstrap flag. Outward identity \
             will advertise archive (Scala parity); storage gates honor the \
             sentinel — set utxo_bootstrap / nipopow_bootstrap to align, or \
             move to blocks_to_keep > 0."
        );
    }
    if sentinel_active {
        if !store.section_height_backfill_complete()? {
            return Err(format!(
                "{}",
                ergo_state::store::StateError::SectionHeightBackfillRequired
            )
            .into());
        }
        store.back_fill_headers_by_height_index().map_err(|e| {
            Box::new(std::io::Error::other(format!(
                "HEADERS_BY_HEIGHT backfill failed (required when a prune \
                 sentinel is in force; eviction + receive/serve/storage gates \
                 depend on the height index being complete): {e}"
            ))) as NodeError
        })?;
        // Verify completeness beyond the sentinel bit. A
        // sentinel-active store whose indexes were partially
        // deleted (data-dir tampering, redb corruption) would
        // otherwise let eviction silently no-op or gates
        // black-hole valid traffic.
        store.verify_height_indexes_completeness().map_err(|e| {
            Box::new(std::io::Error::other(format!(
                "Mode 3 boot index verification failed: {e}"
            ))) as NodeError
        })?;
    }

    // UTXO setup complete — hand the backend (and the prune sentinel
    // the digest arm cannot produce) to the shared, backend-agnostic
    // boot tail.
    run_inner_with_backend(
        config,
        db_path,
        ergo_state::StateBackendKind::Utxo(store),
        boot_sentinel,
        data_directory_lock,
    )
    .await
}

/// Blocks an earlier version rejected are judged by the rules of this one, once.
fn recheck_earlier_rejections(store: &mut ergo_state::StateBackendKind) {
    use ergo_state::{ChainStateRead, HeaderSectionStore};
    match store.lift_outdated_rejections() {
        Ok(lifted) => {
            if let (Some((id, first)), Some((_, last))) = (lifted.first(), lifted.last()) {
                info!(
                    blocks = lifted.len(),
                    first_height = first,
                    last_height = last,
                    first_header_id = %hex::encode(id),
                    best_header_height = store.chain_state_meta().best_header_height,
                    "validating again the blocks an earlier version rejected",
                );
            }
        }
        Err(error) => warn!(
            %error,
            "could not look for blocks an earlier version rejected; their marks stay",
        ),
    }
}

fn repair_hint(db: &redb::Database, dir: &std::path::Path) {
    match ergo_state::maintenance::has_nearby_blocked_branch(db) {
        Ok(true) => warn!(
            "A heavier branch is blocked by validation marks. Stop the node and run ergo-node repair {}",
            dir.display()
        ),
        Ok(false) => {}
        Err(error) => tracing::debug!(%error, "Skipping validation mark check at startup"),
    }
}

/// The backend-agnostic boot tail shared by the UTXO and digest-verifier
/// arms: peer manager, address-book restore, coordinator + executor,
/// hydration, handshake, channels, mempool, REST API, and the action-loop
/// spawn that yields the live [`RunHandle`]. Reads committed chain state
/// through the [`StateBackendKind`] enum; UTXO-only subsystems (the
/// snapshot-install gate, indexer chain adapter, wallet bridge, mining
/// reward wiring) dispatch behind `as_utxo()` so the digest arm skips
/// them cleanly.
///
/// `boot_sentinel` is the Mode-3 prune sentinel the UTXO arm reads at
/// open; the digest backend never prunes, so it passes the inert floor.
async fn run_inner_with_backend(
    config: NodeConfig,
    db_path: std::path::PathBuf,
    mut store: ergo_state::StateBackendKind,
    boot_sentinel: u32,
    data_directory_lock: std::sync::Arc<crate::data_upgrade::DataDirectoryLock>,
) -> Result<RunHandle, NodeError> {
    recheck_earlier_rejections(&mut store);
    repair_hint(&store.db_arc(), &config.data_dir);

    // Phase 1: peer manager + address book + known-peer seeding.
    let (session_id, peer_manager) = peers::setup(&config)?;

    // Shared notify fired by `POST /node/shutdown`. Created before
    // the index task and the API server, which capture clones; the
    // outer `run()` waits on this alongside Ctrl+C / SIGTERM.
    let shutdown_notify = Arc::new(tokio::sync::Notify::new());

    // Phase 2: sync coordinator/executor, IBD/persist pipeline, indexer,
    // shadow validation, hydrate/recover, NiPoPoW resume classification.
    let block_upgrade =
        super::block_upgrade::Worker::start(&store, &db_path, &data_directory_lock)?;
    let sync = sync_setup::setup(&config, &mut store, boot_sentinel)?;
    let coordinator = sync.coordinator;
    let executor = sync.executor;

    // 7. Build handshake
    let declared_address = config.declared_addr.map(|sock| {
        // Encode IPv4 as 4 bytes, IPv6 as 16 bytes — matches Scala's
        // `serializer.toBytes` for `InetSocketAddress` (length-prefixed).
        let addr_bytes: Vec<u8> = match sock.ip() {
            std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
            std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        ergo_p2p::handshake::DeclaredAddress {
            addr: addr_bytes,
            port: sock.port() as u32,
        }
    });
    let mut our_handshake = Handshake {
        time: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64,
        peer_spec: PeerSpec {
            agent_name: config.agent_name.clone(),
            version: Version::CURRENT,
            node_name: config.node_name.clone(),
            declared_address,
            features: vec![
                PeerFeature::SessionId {
                    magic: config.chain_spec.network_params.magic,
                    session_id,
                },
                PeerFeature::Mode {
                    state_type: config.state_type.wire_byte(),
                    verify_tx: config.verify_transactions,
                    // Scala parity (`ModePeerFeature.scala:39`,
                    // `HeadersProcessor.scala:166-169`): a node that
                    // bootstrapped via NiPoPoW advertises
                    // `nipopow = Some(1)` so peers know it does NOT
                    // hold the full header chain (and therefore
                    // shouldn't be asked for one). We mirror that
                    // here by reading the persisted history mode at
                    // boot. A Dense store (no proof ever applied)
                    // advertises `None`; a PoPowSparse store
                    // advertises `Some(1)`.
                    nipopow: match sync.chain_meta.header_availability {
                        ergo_state::chain::HeaderAvailability::Dense => None,
                        ergo_state::chain::HeaderAvailability::PoPowSparse { .. } => Some(1),
                    },
                    // Scala parity (confirmed against
                    // `ModePeerFeature.scala:67-72`):
                    //   if utxoSettings.utxoBootstrap → UTXOSetBootstrapped (-2)
                    //   else → clientCapabilities.blocksToKeep
                    // Scala's `modifiersReq` handler does NOT filter
                    // by the requester's blocks_to_keep; it serves
                    // whatever modifier_id is asked for.
                    blocks_to_keep: if config.utxo_bootstrap {
                        -2
                    } else {
                        config.blocks_to_keep
                    },
                },
            ],
        },
    };

    let offers = ergo_p2p::extensions::Extensions {
        block_compression: config.block_compression,
        section_declines: config.section_declines,
        history_ranges: config.history_ranges,
        header_ranges: config.header_ranges,
        proofs: config.proofs,
        addr_v2: config.addr_v2,
        keepalive: config.keepalive,
        fee_filter: config.fee_filter && config.mempool_config.enabled,
        mempool_sync: config.mempool_sync && config.mempool_config.enabled,
    }
    .offers();
    if !offers.is_empty() {
        our_handshake
            .peer_spec
            .features
            .push(PeerFeature::P2pExtensions(offers));
    }

    // 8. Event channel
    // P2P → Header pipeline uses bounded(4096). Headers are small
    // (~200B) and the action loop
    // processes them in big batches (one batch_validate_headers
    // call per Modifier event), so a deep buffer absorbs burst
    // arrivals from 60+ concurrent peers without back-pressuring
    // the per-peer read tasks.
    let (event_tx, event_rx) = mpsc::channel::<PeerEvent>(4096);
    // Audit M-5: payload bytes in flight through the channel are capped
    // (256 MiB) — readers block on acquisition (TCP backpressure) instead
    // of queueing unbounded 8 MB frames behind a busy action loop.
    let event_byte_budget = crate::peer_loop::new_event_byte_budget();

    // API submission channel. Bounded so a misbehaving client can't
    // queue-pressure the main loop. Capacity
    // of 256 absorbs a small burst while staying drainable in well
    // under one tick on a healthy node.
    let (submit_tx, submit_rx) = mpsc::channel::<SubmitRequest>(256);
    // Operator /peers/connect -> action-loop dial requests. Small bound:
    // these are manual, rare, and fire-and-forget.
    let (peer_connect_tx, peer_connect_rx) = mpsc::channel::<std::net::SocketAddr>(16);
    let (peer_control_tx, peer_control_rx) =
        mpsc::channel::<crate::runtime_control::PeerControlRequest>(16);
    // Operator POST /api/v1/voting/operator-votes -> action-loop "rebuild the mining candidate
    // now" signal. Rare, fire-and-forget, coalescing (each rebuild reads the
    // latest targets), so a tiny bound is plenty.
    let (votes_changed_tx, votes_changed_rx) = mpsc::channel::<()>(8);

    // Mining request channel — same shape as submit_rx. Capacity 64 is
    // generous for external-miner polling: typical miners poll the
    // candidate every few seconds and submit solutions only after a
    // successful hash. Drop solutions over capacity rather than queue
    // them since a 5s+ queued solution is almost certainly stale on
    // arrival (block applies at ~2-minute cadence; cached candidates
    // turn over much faster under contention).
    let (mining_submit_tx, mining_submit_rx) =
        mpsc::channel::<crate::mining_bridge::MiningRequest>(64);

    let start_height = sync.chain_meta.best_full_block_height;
    let start_headers = sync.chain_meta.best_header_height;
    let weight_fn = sync_setup::mempool_weight_fn(&config)?;
    let api_weight_function = ergo_api::types::ApiWeightFunction::try_from(weight_fn.name())
        .map_err(|e| {
            NodeError::from(format!(
                "mempool weight function {:?} has no API wire mapping; \
                 add it to ergo_api::types::ApiWeightFunction. {e}",
                weight_fn.name(),
            ))
        })?;
    let mut mempool = Mempool::new(config.mempool_config.clone(), weight_fn);
    let mempool_notifier = crate::notifier::MempoolNotifier::new();
    let throttle = ergo_p2p::throttle::ThroughputLimiter::with_defaults();
    info!(
        enabled = config.mempool_config.enabled,
        sort = %config.mempool_sort_policy,
        size_cap = config.mempool_config.max_pool_size,
        min_relay_fee_nano_erg = config.mempool_config.min_relay_fee_nano_erg,
        "mempool configured",
    );
    info!(
        max_msgs_per_window = throttle.limits().max_msgs_per_window,
        max_mb_per_window = throttle.limits().max_bytes_per_window / 1_000_000,
        window_secs = 10,
        "throttle limits",
    );
    let started_at = Instant::now();

    // Phase 3a: API scaffolding (identity, snapshot publisher, read/submit
    // bridges) — built before mining so mining can share voting_targets_slot.
    let scaffold = api_wiring::build_scaffold(
        &config,
        &db_path,
        boot_sentinel,
        sync.bootstrap_kind,
        &executor,
        started_at,
        api_weight_function,
        &submit_tx,
        &event_tx,
    )?;
    let identity_inputs = crate::node::identity::IdentityInputs::from_config(&config);

    // The node hosts no wallet. It hands a legacy embedded wallet to the
    // daemon once, in the background, from a read snapshot.
    let wallet_handoff_handle = {
        let db = store.db_arc();
        let data_dir = config.data_dir.clone();
        let network = config.network;
        let node_url = config.api_bind.map_or_else(
            || "<this node's API URL>".to_owned(),
            |mut address| {
                // A wildcard bind is reached through the loopback of its family.
                match address.ip() {
                    std::net::IpAddr::V4(ip) if ip.is_unspecified() => {
                        address.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
                    }
                    std::net::IpAddr::V6(ip) if ip.is_unspecified() => {
                        address.set_ip(std::net::Ipv6Addr::LOCALHOST.into());
                    }
                    _ => {}
                }
                format!("http://{address}")
            },
        );
        std::thread::Builder::new()
            .name("wallet-handoff".into())
            .spawn(move || {
                use crate::node::legacy_wallet::{write_handoff, Handoff};
                match write_handoff(&db, &data_dir, network) {
                    Ok(Handoff::Written(path) | Handoff::Waiting(path)) => tracing::warn!(
                        handoff = %path.display(),
                        "a legacy embedded wallet is ready for the wallet daemon: run \
                         `ergo-walletd adopt --handoff {} --data-dir <wallet dir>`, then \
                         `ergo-walletd init --config <dir>/walletd.toml --data-dir <wallet dir> \
                         --node-url {node_url} --tcp 127.0.0.1:3033` and follow the steps it \
                         prints; the wallet keeps its password (docs/wallet-setup.md)",
                        path.display()
                    ),
                    Ok(Handoff::Adopted) => tracing::info!(
                        "the legacy embedded wallet was adopted by the wallet daemon; \
                         `ergo-node wallet-legacy-purge <data_dir>` removes its rows from this \
                         node (stop the node first)"
                    ),
                    Ok(Handoff::NoLegacyWallet) => {}
                    Err(error) => tracing::warn!(
                        %error,
                        "the legacy embedded wallet could not be handed off; it is unchanged"
                    ),
                }
            })
            .map_err(|error| format!("start the wallet handoff: {error}"))?
    };

    // An external-mode miner with no pinned key keeps mining with the reward
    // key of a legacy embedded wallet still held in state.redb, read once.
    let legacy_reward_key =
        if config.mining_config.enabled && config.mining_config.miner_public_key_hex.is_none() {
            crate::node::legacy_wallet::reward_key(&store.db_arc())?
        } else {
            None
        };

    // Phase 3b: mining subsystem (the MiningHandle + API bridge).
    let mining_subsystem = mining::build_subsystem(
        &config,
        &scaffold.voting_targets_slot,
        &mining_submit_tx,
        legacy_reward_key,
    )?;
    // Keep queued private transactions out of every public admission path
    // from the first loop iteration, whether or not mining is enabled.
    if let Some(queue) = mining_subsystem.private_queue.as_deref() {
        super::private_mining::register_queued(&mut mempool, queue);
    }

    // Graceful shutdown channel for the API task. Plumbed through
    // `ergo_api::serve_on` so axum's `with_graceful_shutdown` can
    // drain in-flight HTTP handlers before the task exits — avoiding
    // the TCP-RST mid-request that `JoinHandle::abort()` produces.
    // Held alongside `api_handle` on `RunHandle` so `shutdown()` can
    // signal it before awaiting the loop.
    // Constructed unconditionally; if the bind fails the receiver is
    // simply dropped and never observed.

    // Phase 4: REST API bind.
    let api_bind = api_wiring::bind(
        &config,
        &store,
        &scaffold.api_info,
        &scaffold.snapshot_publisher,
        scaffold.read_state.clone(),
        scaffold.submit_bridge.clone(),
        sync.indexer_handle.clone(),
        sync.indexer_event_observer.clone(),
        &mut mempool,
        mining_subsystem.bridge.clone(),
        mining_subsystem.private_queue.clone(),
        scaffold.voting_targets_slot.clone(),
        &shutdown_notify,
        &peer_connect_tx,
        &peer_control_tx,
        scaffold.runtime_control.clone(),
        &votes_changed_tx,
    )
    .await?;
    let api_addr = api_bind.api_addr;
    // A failed HTTP bind leaves P2P running. Advertise the configured
    // REST origin only once we know this node is serving the API.
    if let (Some(_), Some(url)) = (api_addr, &config.api_public_url) {
        our_handshake
            .peer_spec
            .features
            .push(PeerFeature::RestApiUrl {
                url: url.as_str().to_owned(),
            });
    }
    let api_handle = api_bind.api_handle;
    let api_shutdown_tx = api_bind.api_shutdown_tx;
    let api_services = api_bind.api_services;

    // Inbound P2P listener (opt-in via `[peers] bind_addr`). Without it
    // the node runs outbound-only: peers we dialed feed us blocks/txs
    // fine, but other nodes can't dial us back, so the inbound slots
    // (`max_connections - target_outbound`) sit unused and we don't
    // contribute upload bandwidth to the network.
    let inbound_handle = if let Some(bind) = config.bind_addr {
        Some(tokio::spawn(peer_loop::inbound_listener_task(
            bind,
            event_tx.clone(),
        )))
    } else {
        info!("inbound listener disabled (no [peers] bind_addr); outbound only");
        None
    };

    let snapshot_state = match store.as_utxo() {
        Some(utxo) => super::snapshot_state::SnapshotState::load(&config.data_dir, |id| {
            super::sync_tick::snapshot_is_on_chain(utxo, id)
        }),
        None => super::snapshot_state::SnapshotState::disabled(),
    };

    let mut state = NodeState {
        store,
        coordinator,
        executor,
        shadow: sync.shadow_state,
        last_reorg_enrichment: None,
        peer_manager,
        registry: PeerRegistry::new(),
        event_tx: event_tx.clone(),
        event_byte_budget: event_byte_budget.clone(),
        magic: config.chain_spec.network_params.magic,
        our_handshake,
        mempool,
        mempool_notifier,
        mempool_gate_broken: false,
        throttle,
        chunks_asked: Default::default(),
        serve_throttle: ergo_p2p::throttle::ThroughputLimiter::new(
            ergo_p2p::throttle::SERVE_LIMITS,
        ),
        last_seen_active_params: sync.last_seen_active_params,
        last_seen_validation_settings: sync.last_seen_validation_settings,
        snapshot_publisher: Some(scaffold.snapshot_publisher),
        identity_inputs,
        identity_slot: scaffold.identity_slot,
        last_beat: Instant::now(),
        // Seeded one idle interval in the past so the first tick emits the
        // operator heartbeat immediately — a node that boots already
        // stalled (gap > 0, no progress) stays visible from tick one
        // rather than going dark for HEARTBEAT_IDLE_INTERVAL. `checked_sub`
        // guards the monotonic-clock underflow when the node starts within
        // one interval of OS boot (same idiom as `last_dial_at` below).
        last_beat_emit: Instant::now()
            .checked_sub(crate::node::heartbeat::HEARTBEAT_IDLE_INTERVAL)
            .unwrap_or_else(Instant::now),
        last_beat_progress_emit: Instant::now()
            .checked_sub(crate::node::heartbeat::HEARTBEAT_PROGRESS_MIN_INTERVAL)
            .unwrap_or_else(Instant::now),
        last_beat_height: start_height,
        last_beat_headers: start_headers,
        req_messages_total: 0,
        req_ids_total: 0,
        sections_received_total: 0,
        mempool_tx_requested_total: 0,
        mempool_peer_tx_admitted_total: 0,
        mempool_peer_tx_rejected_total: 0,
        last_beat_req_messages: 0,
        last_beat_req_ids: 0,
        last_beat_sections_received: 0,
        // Set in the past so the very first `try_dial_peers` call from
        // either the initial-dial below or the first tick fires
        // immediately even in slow mode. `checked_sub` rather than `-`
        // because `Instant - Duration` panics on monotonic-clock
        // underflow — a real surface when the node starts within 60s
        // of OS boot. Falling back to "now" just delays the very first
        // dial by one cooldown window, which is harmless.
        last_dial_at: Instant::now()
            .checked_sub(Duration::from_secs(60))
            .unwrap_or_else(Instant::now),
        // Start in the past so the first gossip-tick after startup
        // fires immediately rather than waiting a full GOSSIP_INTERVAL
        // — useful for tests and accelerates topology discovery on
        // fresh boots. `checked_sub` guards against a too-recent boot
        // (clock at < GOSSIP_INTERVAL from monotonic origin).
        last_gossip_at: Instant::now()
            .checked_sub(ergo_p2p::peer_manager::GOSSIP_INTERVAL)
            .unwrap_or_else(Instant::now),
        last_starve_warn_at: None,
        last_recovery_dial_at: None,
        recovery_dial_rotation: 0,
        indexer_handle: sync.indexer_handle.clone(),
        indexer_tip_budget: sync.indexer_tip_budget,
        anchor_map: anchor_map::AnchorMap::new(),
        rest_peer_urls: std::sync::Arc::new(std::sync::RwLock::new(RestPeers::new())),
        rest_url_reject_warned: Default::default(),
        anchor_builder_cancel_tx: tokio::sync::watch::channel(false).0,
        anchor_scheduler: AnchorScheduler::new(),
        enable_anchor_scheduler: config.enable_anchor_scheduler,
        sync_interval: config.sync_interval,
        sync_interval_stable: config.sync_interval_stable,
        // Seed in the past so the first SyncInfo fanout is not delayed
        // by a full IBD interval after boot.
        last_sync_broadcast: Instant::now()
            .checked_sub(config.sync_interval)
            .unwrap_or_else(Instant::now),
        anchor_tip_cursor: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0)),
        snapshot_state,
        snapshot_bootstrap: ergo_sync::snapshot_bootstrap::SnapshotBootstrap::new(),
        // Pre-resolved above to avoid the partial-move conflict
        // with `store` (the condition needs &store; the field-init
        // sequence would move it first). The reducer's lifetime
        // matches the bootstrap window only — `None` outside it.
        popow_bootstrap: sync.popow_bootstrap,
        utxo_bootstrap_enabled: config.utxo_bootstrap,
        chunk_assembly: None,
        reconstructed_tree: None,
        pending_manifest_bytes: None,
        bootstrap_started_unix_ms: None,
        bootstrap_was_active_this_session: false,
        installed_snapshot: None,
        snapshot_anchor_refusal_warned: false,
        // True exactly when the mining engine was spawned (config.mining_config.enabled
        // AND the wiring was built above). `mining_handle.is_some()` is the
        // authoritative gate — it matches the expression that determined whether
        // to enter the `if config.mining_config.enabled` arm.
        mining_enabled: mining_subsystem.handle.is_some(),
        private_mining: Default::default(),
        // Non-loopback bind or a declared loopback reverse proxy means API
        // submissions are not trusted-local and must use the public budget.
        api_publicly_bound: api_publicly_bound(config.api_bind, config.api_local_reverse_proxy),
        api_weight_function,
        recent_blocks_cache: None,
        network: config.chain_spec.network_params.address_prefix,
        first_deliverer_ring: crate::node::first_deliverer::FirstDelivererRing::new(),
        event_feed: crate::node::event_feed::EventFeedRing::new(),
        event_feed_prev: crate::node::event_feed::FeedPrev::default(),
        reorg_history: crate::node::reorg_history::ReorgHistory::new(),
        event_feed_projection: None,
        reorg_history_projection: None,
        pool_overlays: None,
    };

    if config.addr_v2 {
        state
            .registry
            .addresses
            .announced
            .clone_from(&config.addr_v2_announce);
    }

    // Spawn the optional anchor-map builder only when the operator enabled
    // the scheduler that consumes its observations.
    let anchor_cancel_rx = state.anchor_builder_cancel_tx.subscribe();
    let anchor_cancel_tx_for_handle = state.anchor_builder_cancel_tx.clone();
    let anchor_builder_handle = if config.enable_anchor_scheduler {
        let map = state.anchor_map.clone();
        let urls = state.rest_peer_urls.clone();
        let tip_cursor = state.anchor_tip_cursor.clone();
        let allow_local = config.allow_local;
        Some(tokio::spawn(async move {
            run_anchor_map_builder(map, urls, tip_cursor, anchor_cancel_rx, allow_local).await;
        }))
    } else {
        None
    };

    // `node_ready` is the operator-facing "boot complete; serving"
    // signal. Emitted after the store, mempool, optional indexer,
    // optional API server, and optional inbound P2P listener have all
    // been constructed; the next thing the function does is spawn the
    // action loop. The fields are flat-named so dashboards can filter
    // on subsystem-enabled status without parsing nested objects.
    info!(
        event = "node_ready",
        network = ?config.network,
        data_dir = %config.data_dir.display(),
        api_enabled = config.api_bind.is_some(),
        api_addr = ?api_addr,
        p2p_inbound_enabled = inbound_handle.is_some(),
        mempool_enabled = config.mempool_config.enabled,
        indexer_enabled = sync.indexer_handle.is_some(),
        start_height,
        start_header_height = start_headers,
        "node ready",
    );

    info!("starting sync loop");

    // Initial dial — connect immediately, don't wait for first tick.
    // Done here (not inside `action_loop`) so any failure surfaces in
    // the caller's task rather than the spawned loop, matching the
    // pre-refactor behavior.
    try_dial_peers(&mut state);

    // Off-loop mining-candidate engine. Spawned BEFORE the action loop (which
    // consumes `state` + `mining_handle`); it reads committed redb snapshots
    // through its own `ChainStoreReader` and CAS-publishes into the candidate
    // cache shared (via `Arc`) with the action-loop's `MiningHandle` clone.
    let mining_engine_cancel_tx = tokio::sync::watch::channel(false).0;
    let mining_engine = mining::spawn_engine(
        &config,
        mining_subsystem.handle,
        &state,
        &mining_engine_cancel_tx,
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let mempool_tick_ms = config.mempool_config.notifier_poll_ms;

    let loop_lock = data_directory_lock.clone();
    let loop_handle = tokio::spawn(async move {
        let _directory_lock = loop_lock;
        action_loop(
            state,
            event_rx,
            submit_rx,
            mining_submit_rx,
            peer_connect_rx,
            peer_control_rx,
            scaffold.runtime_control.clone(),
            votes_changed_rx,
            mining_engine.wiring,
            shutdown_rx,
            mempool_tick_ms,
        )
        .await
    });

    // Always expose the submit bridge — Scala-parity always-on
    // submission posture. The Option<_> wrapper stays so future
    // read-only modes can null it out without churning embedder
    // callsites.
    let submit = Some(scaffold.submit_bridge);

    Ok(RunHandle {
        data_directory_lock: Some(data_directory_lock),
        api_addr,
        submit,
        read: scaffold.read_state,
        shutdown_tx: Some(shutdown_tx),
        api_shutdown_tx,
        api_services,
        loop_handle,
        api_handle,
        inbound_handle,
        // Successful boot transfers the optional shadow future into its
        // supervised RunHandle. Earlier errors drop an unstarted future.
        shadow_task_handle: sync.shadow_future.map(tokio::spawn),
        block_upgrade,
        indexer_cancel: sync.indexer_cancel,
        indexer_task_handle: sync.indexer_task_handle,
        anchor_builder_handle,
        anchor_builder_cancel_tx: anchor_cancel_tx_for_handle,
        mining_engine_handle: mining_engine.engine_handle,
        mining_worker_handle: mining_engine.worker_handle,
        wallet_handoff_handle: Some(wallet_handoff_handle),
        mining_engine_cancel_tx,
        shutdown_notify,
    })
}

/// Blocks behind the best header at startup past which a node counts as
/// syncing for [`sync_cache_hint_due`].
const SYNC_CACHE_HINT_GAP: u32 = 10_000;

/// At the tip the file index can spill older layers to its private window.
/// Keep the full sync allowance to batch seals and avoid extra merges.
/// Explicit [store] overrides are fixed, even at a legacy default value.
fn file_index_budget(configured: ergo_state::CacheBudget) -> ergo_state::CacheBudget {
    use ergo_state::CacheBudget;
    if configured == CacheBudget::INDEXER {
        CacheBudget {
            syncing: configured.syncing,
            at_tip: 32 << 20,
        }
    } else {
        configured
    }
}

/// A node starts at the tip if its last block is at most a day old.
const AT_TIP_MS: u64 = 24 * 3600 * 1000;

pub(super) fn starts_at_tip(last_block_unix_ms: Option<u64>, now_unix_ms: u64) -> bool {
    last_block_unix_ms.is_some_and(|time| now_unix_ms.saturating_sub(time) <= AT_TIP_MS)
}

/// Whether startup should suggest larger caches: a UTXO node is syncing (an
/// empty store, or one far behind its best header) and neither state cache
/// was raised above its default.
fn sync_cache_hint_due(
    utxo_state: bool,
    height: u32,
    best_header_height: u32,
    avl_cache_bytes: usize,
    state_redb_cache_bytes: usize,
) -> bool {
    let syncing = height == 0 || best_header_height.saturating_sub(height) > SYNC_CACHE_HINT_GAP;
    utxo_state
        && syncing
        && avl_cache_bytes <= StateStore::DEFAULT_CACHE_BYTES
        && state_redb_cache_bytes <= ergo_state::DEFAULT_STATE_REDB_CACHE_BYTES
}

/// API submissions share the public budget whenever a bind or declared
/// reverse proxy exposes the API beyond trusted local tooling.
fn api_publicly_bound(bind: Option<std::net::SocketAddr>, local_reverse_proxy: bool) -> bool {
    local_reverse_proxy || bind.is_some_and(|addr| !addr.ip().is_loopback())
}

#[cfg(test)]
mod tests {
    use super::{
        api_publicly_bound, starts_at_tip, sync_cache_hint_due, AT_TIP_MS, SYNC_CACHE_HINT_GAP,
    };
    use ergo_state::store::StateStore;
    use ergo_state::DEFAULT_STATE_REDB_CACHE_BYTES;

    const AVL: usize = StateStore::DEFAULT_CACHE_BYTES;
    const REDB: usize = DEFAULT_STATE_REDB_CACHE_BYTES;

    #[test]
    fn file_index_budget_preserves_operator_overrides() {
        use ergo_state::CacheBudget;
        let budget = super::file_index_budget(CacheBudget::INDEXER);
        assert_eq!(budget.bytes(false), CacheBudget::INDEXER.syncing);
        assert_eq!(budget.bytes(true), 32 << 20);
        for bytes in [0, 32 << 20, 64 << 20, 256 << 20] {
            let fixed = CacheBudget::fixed(bytes);
            assert_eq!(super::file_index_budget(fixed), fixed);
        }
    }

    // ----- happy path -----

    #[test]
    fn repair_hint_is_bounded_and_warns_once() {
        use ergo_state::test_helpers::{recovery_chain, recovery_header, SharedBuf};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let mut store = StateStore::open(&path).unwrap();
        let [_, _, _, _, mut tip] = recovery_chain(&mut store);
        store.begin_header_batch();
        for h in 6..=4096 {
            tip = recovery_header(&mut store, tip, h, 256 + h as u16, true, true);
        }
        store.flush_header_batch().unwrap();
        store.shutdown_cleanly().unwrap();
        drop(store);
        let start = std::time::Instant::now();
        let mut store = StateStore::open(&path).unwrap();
        let open = start.elapsed();
        let db = store.db_arc();
        let start = std::time::Instant::now();
        assert!(!ergo_state::maintenance::has_nearby_blocked_branch(&db).unwrap());
        let first = start.elapsed();
        let start = std::time::Instant::now();
        for _ in 0..100 {
            assert!(!ergo_state::maintenance::has_nearby_blocked_branch(&db).unwrap());
        }
        eprintln!(
            "4096 headers, store reopen {open:?}, first repair probe {first:?}, mean of 100 {:?}",
            start.elapsed() / 100
        );
        store.invalidate_validation_branch(tip).unwrap();
        let buf = SharedBuf::new();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .without_time()
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || super::repair_hint(&db, dir.path()));
        let log = String::from_utf8(buf.bytes()).unwrap();
        assert_eq!(log.matches("ergo-node repair").count(), 1, "{log}");
        assert!(log.contains(&dir.path().display().to_string()));
    }

    #[test]
    fn api_publicly_bound_loopback_proxy_uses_public_budget() {
        for bind in ["127.0.0.1:9099", "[::1]:9099"] {
            let bind = Some(bind.parse().unwrap());
            assert!(!api_publicly_bound(bind, false));
            assert!(api_publicly_bound(bind, true));
        }
    }

    #[test]
    fn api_publicly_bound_remote_bind_uses_public_budget() {
        let bind = Some("0.0.0.0:9099".parse().unwrap());
        assert!(api_publicly_bound(bind, false));
        assert!(api_publicly_bound(bind, true));
    }

    #[test]
    fn api_publicly_bound_disabled_api_preserves_proxy_posture() {
        assert!(!api_publicly_bound(None, false));
        assert!(api_publicly_bound(None, true));
    }

    #[test]
    fn sync_cache_hint_on_empty_or_far_behind_store_with_default_caches() {
        assert!(sync_cache_hint_due(true, 0, 0, AVL, REDB));
        assert!(sync_cache_hint_due(true, 1_050_000, 1_930_000, AVL, REDB));
        assert!(sync_cache_hint_due(
            true,
            100,
            100 + SYNC_CACHE_HINT_GAP + 1,
            AVL / 2,
            0
        ));
    }

    #[test]
    fn a_node_starts_at_the_tip_with_a_recent_last_block() {
        let now = 1_800_000_000_000;
        assert!(starts_at_tip(Some(now), now));
        assert!(starts_at_tip(Some(now - AT_TIP_MS), now));
        // A block may be a little ahead of this clock.
        assert!(starts_at_tip(Some(now + 60_000), now));
        assert!(!starts_at_tip(Some(now - AT_TIP_MS - 1), now));
        assert!(!starts_at_tip(None, now));
    }

    #[test]
    fn sync_cache_hint_not_at_tip_or_short_gap() {
        assert!(!sync_cache_hint_due(true, 1_930_000, 1_930_000, AVL, REDB));
        assert!(!sync_cache_hint_due(
            true,
            100,
            100 + SYNC_CACHE_HINT_GAP,
            AVL,
            REDB
        ));
        // A best header behind the full-block height (not expected) is no gap.
        assert!(!sync_cache_hint_due(true, 1_930_000, 5, AVL, REDB));
    }

    #[test]
    fn sync_cache_hint_not_for_headers_only_node() {
        assert!(!sync_cache_hint_due(false, 0, 0, AVL, REDB));
        assert!(!sync_cache_hint_due(false, 0, 1_930_000, AVL, REDB));
    }

    #[test]
    fn sync_cache_hint_not_when_either_cache_was_raised() {
        assert!(!sync_cache_hint_due(true, 0, 0, AVL + 1, REDB));
        assert!(!sync_cache_hint_due(true, 0, 0, AVL, REDB + 1));
    }
}
