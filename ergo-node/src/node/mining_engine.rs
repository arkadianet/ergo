//! The off-loop mining-candidate engine.
//!
//! Split into an async **coordinator** and a synchronous build **worker**:
//!
//! - The coordinator runs on its own tokio task, fed `BuildIntent`s by the
//!   action loop over a `watch` channel. It owns all sequencing — mode probe,
//!   minimal→full refresh rule, the commit-visibility retry budget, cancel
//!   handling, and every build-complete/failure log line. It holds only the
//!   `mpsc::Sender<BuildRequest>` end of the build channel, never the worker
//!   thread.
//! - The worker is a dedicated [`std::thread`] that owns the
//!   [`ChainStoreReader`], the [`MiningHandle`] clone, and the indexer handle.
//!   It receives [`BuildRequest`]s over a `std::sync::mpsc` channel, runs the
//!   synchronous [`ergo_mining::engine::build_and_publish_cached`] for each, and
//!   returns the result over the request's `oneshot`.
//!
//! ## Lifecycle: spawner owns the thread, request producers own senders
//!
//! The build worker is spawned by [`boot`](super::boot) (production) or by the
//! engine tests, *not* by [`run_mining_engine`]. The spawner keeps the worker's
//! [`JoinHandle`](std::thread::JoinHandle); the coordinator future owns only the
//! `mpsc::Sender<BuildRequest>`. This split is load-bearing for shutdown.
//!
//! `RunHandle::shutdown` awaits the coordinator task under a bounded timeout and
//! then `abort()`s it. At rest the coordinator is parked at `reply_rx.await` — an
//! abort point — so an abort drops the future. Because the future owns the
//! sender (not the thread), dropping it on *any* exit — cooperative return or
//! abort-drop — releases the background producer. Shutdown also drops the
//! action loop's request sender and client reply receivers. Once both senders
//! are gone, the worker cancels abandoned requests, finishes any active
//! background build, and exits. Shutdown joins the worker thread
//! *after* the coordinator is gone, via the `JoinHandle` it kept, so a worker
//! still finishing a build can never detach and keep reading/publishing past
//! shutdown. Pre-split the worker handle lived inside the future and was dropped
//! (detached) on abort — exactly the regression this ownership inversion closes.
//!
//! The worker is a plain OS thread, not a tokio task, by design: it owns
//! the per-tip dry-run base cache — an `Rc<RefCell<Node>>` AVL graph that is
//! `!Send` and therefore cannot live in a tokio-spawned (`Send`-bound) future.
//! Keeping the build on a single owning thread is what lets that graph be
//! reused across same-tip builds. With the base cache disabled, fresh builds
//! load only the authenticated paths touched by the selected transactions.
//! A separate proof cache can reuse a verified result for an identical list.
//!
//! Each build opens one committed redb snapshot and CAS-publishes the result
//! into the served cache; the action loop owns tip invalidation
//! (`MiningHandle::set_best_tip`) and the API serves the cache only
//! (`MiningHandle::cached_work_if_synced`).
//!
//! The `watch` channel coalesces, so the coordinator always builds the
//! *latest* intent — rapid tip/mempool churn collapses to one build, never a
//! backlog. The coordinator awaits each reply before issuing the next request.
//! Up to two admitted API requests share the same worker and caches; all builds
//! execute serially on its owning thread.
//!
//! Two-phase publish per tip: a full candidate build can take seconds, during
//! which `/mining/candidate` 503s for the new tip. So on a tip's *first* build
//! the engine publishes a minimal, emission-only template
//! ([`BuildMode::Minimal`] — consensus-complete; it forfeits only the fees for
//! the few seconds until the refresh), then immediately rebuilds enriched
//! ([`BuildMode::Full`] — rent self-claim + mempool selection + fee tx) as a
//! same-parent refresh that the serve path's newest-matching-parent scan
//! supersedes the minimal one with. The mode is chosen by probing the served
//! ring for the parent ([`MiningHandle::has_template_for_parent`]), so the
//! decision stays correct across superseded intents and ABA reorgs. `clean_jobs`
//! fires once, on the minimal publish (it derives from `chain_seq`, which the
//! refresh leaves unchanged). A quiet pool with rent disabled makes the full
//! build byte-equivalent to the minimal one (modulo timestamp), so that
//! redundant refresh is skipped — one publish per tip, no template-ring churn.
//!
//! A changed applied parent cooperatively stops obsolete builds between phases
//! and transaction boundaries. An active AVL operation finishes and restores its
//! pristine base before stopping. The coordinator still awaits exactly one reply
//! per request, then takes the latest intent and publishes its minimal template.
//! Same-parent mempool updates leave the current build publishable.

use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ergo_indexer::{IndexerQuery, StorageRentEligibleDto};
use ergo_mining::candidate::BuildMode;
use ergo_mining::engine::{
    build_and_publish_cached, build_requested_and_publish_cached, BuildIntent, BuildOutcome,
};
use ergo_mining::error::MiningError;
use ergo_mining::handle::MiningHandle;
use ergo_mining::rent_state::RentSelfClaimState;
use ergo_mining::state_view::CandidateProofCache;
use ergo_ser::ergo_box::ErgoBox;
use ergo_state::reader::ChainStoreReader;
use ergo_state::store::{BaseDisposition, CommittedSnapshot, DryRunBase};
use ergo_validation::UtxoView;
use tokio::sync::{oneshot, watch, Notify};
use tracing::{debug, error, info, warn};

#[cfg(test)]
type RequestedCancelHook = Box<dyn FnMut([u8; 33])>;

#[cfg(test)]
thread_local! {
    pub(super) static REQUESTED_CANCEL_HOOK: std::cell::RefCell<Option<RequestedCancelHook>> = const { std::cell::RefCell::new(None) };
}

/// Storage-rent period in blocks (≈ 4 years). Non-votable protocol
/// constant; mirrors `ergo-validation`'s `storage_period`. A box is
/// rent-eligible at height `H` when its `creationHeight <= H - this`.
const STORAGE_PERIOD_BLOCKS: u32 = 1_051_200;

/// Hard bound on indexer pages fetched per build. Stale rows (indexer lag or
/// a recent reorg) are filtered against the build snapshot and backfilled
/// from subsequent pages; this caps reads during small apply/reorg lag.
/// Larger height gaps pause the scan entirely.
///
/// Page size is `max_storage_rent_claims`, so the worst-case scan is
/// `MAX_RENT_PAGES * max_claims` rows: a small claim cap also shrinks the
/// stale-row recovery window. That is acceptable — rent is opt-in policy, and
/// a build that under-collects under heavy index lag still produces a valid
/// candidate (the missed boxes stay eligible for the next build once the
/// index catches up). Correctness never depends on collecting every box.
/// Rows the indexed size and value already show to be unclaimable are skipped
/// without using a claim slot, and the scan resumes past a run of them on the
/// next build (see [`RentScanCursor`]).
const MAX_RENT_PAGES: u32 = 16;

/// Indexer key `(creation_height, global_box_index)` of an eligible row.
type RentRowKey = (u32, i64);

/// Where the worker's next rent scan starts. Boxes the claim builder can never
/// take (rent fee wrapped negative, recreation below the dust floor) never
/// move, so a scan that always started at the oldest row could spend its
/// whole page budget on them and starve every claim. After a scan that found
/// claimable boxes, the next one starts just before the first of them (the
/// claim set stays stable across same-parent rebuilds). After a scan that hit
/// the page bound without finding any, the next one continues where it
/// stopped. Reaching the end of the index wraps to the oldest row once.
#[derive(Debug, Default)]
pub(super) struct RentScanCursor {
    resume_after: std::cell::Cell<Option<RentRowKey>>,
}

/// Quick claimability check from the indexed value and serialized length,
/// before the box is materialized. `None` factor (parameter 1 absent) means
/// no box is claimable. A recreated box is about as long as the original, so
/// the dust floor is checked with an 8-byte margin to never drop a claimable
/// box; the claim builder makes the exact decision.
fn rent_row_claimable(
    row: &StorageRentEligibleDto,
    storage_fee_factor: Option<i32>,
    min_value_per_byte: u64,
) -> bool {
    let Some(factor) = storage_fee_factor else {
        return false;
    };
    let fee = ergo_validation::storage_rent::compute_storage_fee(row.box_bytes_len, factor);
    if fee <= 0 {
        return false;
    }
    let fee = fee as u64;
    if row.box_value <= fee {
        return true;
    }
    let size_floor = u64::try_from(row.box_bytes_len.saturating_sub(8)).unwrap_or(0);
    row.box_value - fee >= min_value_per_byte.saturating_mul(size_floor)
}

fn update_rent_self_claim_state(
    handle: &MiningHandle,
    indexed_height: u64,
    parent_height: u32,
) -> RentSelfClaimState {
    let next = RentSelfClaimState::at_height(
        handle.claim_storage_rent() && handle.max_storage_rent_claims() > 0,
        indexed_height,
        parent_height,
    );
    let previous = handle.set_rent_self_claim_state(next);
    match (previous, next) {
        (RentSelfClaimState::PausedIndexerBehind { .. }, RentSelfClaimState::Active) => {
            info!("storage-rent self-claims resumed: indexer at height {indexed_height}, chain at {parent_height}");
        }
        (RentSelfClaimState::PausedIndexerBehind { .. }, _) => {}
        (_, RentSelfClaimState::PausedIndexerBehind { .. }) => {
            warn!("storage-rent self-claims paused: indexer at height {indexed_height}, chain at {parent_height}; claims resume when the index catches up");
        }
        _ => {}
    }
    next
}

/// Enumerate storage-rent-eligible boxes for the miner self-claim:
/// oldest-first, capped at `max_claims`, each materialized to a full
/// `ErgoBox` from the committed snapshot the candidate builds against (the
/// indexer DTO carries no script/tokens/registers).
///
/// The eligible-id *page* comes from the indexer's own eventually-consistent
/// extra-index, which can trail the build snapshot by some apply/reorg lag.
/// Box materialization, though, uses the committed snapshot: rows the
/// snapshot cannot return (spent since the index scan, or rolled back by a
/// reorg) are skipped, and their cap slots backfilled from later pages, so
/// index staleness costs retries rather than claim slots. Boxes are never
/// claimed blind off the index alone.
///
/// Degrades to empty (build without a rent claim) when the indexer store is
/// unavailable, the chain is younger than one storage period, or the index
/// query fails — rent is policy, and a policy failure must never block
/// candidate production.
fn resolve_eligible_rent_boxes(
    indexer: Option<&ergo_indexer::IndexerHandle>,
    snapshot: &CommittedSnapshot,
    candidate_height: u32,
    handle: &MiningHandle,
    scan_cursor: &RentScanCursor,
    should_cancel: &dyn Fn() -> bool,
) -> Vec<ErgoBox> {
    if should_cancel() {
        return Vec::new();
    }
    resolve_rent_boxes_at_height(
        handle,
        indexer.map_or(0, IndexerQuery::indexed_height),
        candidate_height.saturating_sub(1),
        || {
            let Some(indexer) = indexer else {
                return Vec::new();
            };
            if matches!(indexer.status(), ergo_indexer::IndexerStatus::Migrating) {
                return Vec::new();
            }
            let request = indexer.request_view();
            let index: &dyn IndexerQuery = request.as_deref().unwrap_or(indexer);
            // A near-tip height alone is not evidence of ancestry. Pin
            // the same branch and index view for every page of this build.
            let Ok(Some((height, id))) = index.indexed_tip() else {
                return Vec::new();
            };
            let Ok(height) = u32::try_from(height) else {
                return Vec::new();
            };
            if snapshot
                .applied_header_id_at_height(height)
                .ok()
                .flatten()
                .as_ref()
                != Some(id.as_bytes())
            {
                return Vec::new();
            }
            // Young chains have no eligible boxes yet.
            let Some(height_cutoff) = candidate_height.checked_sub(STORAGE_PERIOD_BLOCKS) else {
                return Vec::new();
            };
            // The tip parameters price the pre-filter; at an epoch boundary the
            // target parameters may differ, which only shifts which boxes this
            // one build considers.
            let (storage_fee_factor, min_value_per_byte) = match snapshot.active_params() {
                Ok(params) => (
                    params.parameter(1),
                    u64::try_from(params.min_value_per_byte).unwrap_or(0),
                ),
                Err(error) => {
                    warn!(
                        error = %error,
                        "mining: tip parameters unavailable; building without rent self-claim"
                    );
                    return Vec::new();
                }
            };
            let reemission = handle.reemission_rules_ref();
            page_rent_boxes_cancellable(
                |after, lim| index.rent_candidates(height_cutoff, after, lim),
                |row| rent_row_claimable(row, storage_fee_factor, min_value_per_byte),
                |id| {
                    snapshot
                        .get_box(id)
                        .filter(|b| !carries_reemission_obligation(b, candidate_height, reemission))
                },
                handle.max_storage_rent_claims(),
                scan_cursor,
                should_cancel,
            )
        },
    )
}

fn resolve_rent_boxes_at_height(
    handle: &MiningHandle,
    indexed_height: u64,
    parent_height: u32,
    scan: impl FnOnce() -> Vec<ErgoBox>,
) -> Vec<ErgoBox> {
    if update_rent_self_claim_state(handle, indexed_height, parent_height)
        != RentSelfClaimState::Active
    {
        return Vec::new();
    }
    scan()
}

/// Whether `b` still carries a re-emission obligation, which makes it
/// unclaimable through storage rent. Same predicate as the claim builder.
fn carries_reemission_obligation(
    b: &ErgoBox,
    height: u32,
    rules: Option<&ergo_validation::ReemissionRuleInputs>,
) -> bool {
    let Some(rules) = rules else {
        return false;
    };
    let amount = b
        .candidate
        .tokens
        .iter()
        .filter(|t| t.token_id.as_bytes() == &rules.reemission_token_id)
        .fold(0u64, |acc, t| acc.saturating_add(t.amount));
    amount > 0
        && ergo_validation::reemission_obligation_core(
            [(b.candidate.value, amount)],
            height,
            rules.activation_height,
        )
        .triggered
}

/// Page through eligible-box rows oldest-first by indexer key, materializing
/// each against the build snapshot, until `max_claims` boxes resolve, the page
/// bound is hit, or the index runs dry.
///
/// Rows `claimable_row` rejects from the indexed value and size (rent fee
/// wrapped negative, recreation under the dust floor) and rows the snapshot
/// cannot materialize (spent since the index scan, a reorg, or filtered by
/// `resolve_box`) are skipped without using a claim slot. `cursor` carries the
/// start position across builds (see [`RentScanCursor`]). A fetch error
/// degrades the whole resolution to empty (build without a rent claim) — a
/// partial set is economically fine, but inconsistent-on-error is harder to
/// reason about, so the contract is all-or-nothing. Generic over the page
/// fetcher so the logic is unit-testable without an indexer store.
///
/// Each page is a separate indexer read transaction continuing strictly after
/// the last key read, so rows added or removed between reads never shift live
/// rows past the cursor. The `seen` set still drops a repeated `box_id` (the
/// claim builder does not dedup its inputs, and a repeat would be a within-tx
/// double-spend), which can occur after the scan wraps around.
#[cfg(test)]
fn page_rent_boxes<E: std::fmt::Debug>(
    fetch_page: impl FnMut(Option<RentRowKey>, u32) -> Result<Vec<StorageRentEligibleDto>, E>,
    resolve_box: impl Fn(&ergo_primitives::digest::Digest32) -> Option<ErgoBox>,
    max_claims: u32,
) -> Vec<ErgoBox> {
    page_rent_boxes_cancellable(
        fetch_page,
        |_| true,
        resolve_box,
        max_claims,
        &RentScanCursor::default(),
        &|| false,
    )
}

fn page_rent_boxes_cancellable<E: std::fmt::Debug>(
    mut fetch_page: impl FnMut(Option<RentRowKey>, u32) -> Result<Vec<StorageRentEligibleDto>, E>,
    claimable_row: impl Fn(&StorageRentEligibleDto) -> bool,
    resolve_box: impl Fn(&ergo_primitives::digest::Digest32) -> Option<ErgoBox>,
    max_claims: u32,
    cursor: &RentScanCursor,
    should_cancel: &dyn Fn() -> bool,
) -> Vec<ErgoBox> {
    // A zero claim cap collects nothing — short-circuit before issuing any
    // (zero-limit) indexer reads.
    if max_claims == 0 {
        return Vec::new();
    }
    let start = cursor.resume_after.get();
    let mut after = start;
    let mut wrapped = start.is_none();
    let mut first_claimable: Option<Option<RentRowKey>> = None;
    let mut boxes = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut exhausted = false;
    'pages: for _ in 0..MAX_RENT_PAGES {
        if should_cancel() {
            return Vec::new();
        }
        let rows = match fetch_page(after, max_claims) {
            Ok(rows) => rows,
            Err(e) => {
                warn!(
                    error = ?e,
                    "mining: storage-rent resolution failed; building without rent self-claim",
                );
                return Vec::new();
            }
        };
        let page_len = rows.len() as u32;
        for row in rows {
            if should_cancel() {
                return Vec::new();
            }
            let before = after;
            after = Some((row.creation_height, row.global_box_index));
            if !claimable_row(&row) {
                continue;
            }
            // Skip a `box_id` already taken, never a second claim of a box.
            if !seen.insert(row.box_id) {
                continue;
            }
            if let Some(b) = resolve_box(&row.box_id) {
                first_claimable.get_or_insert(before);
                boxes.push(b);
                if boxes.len() as u32 == max_claims {
                    break 'pages;
                }
            }
        }
        if page_len < max_claims {
            // End of the index: wrap to the oldest row once.
            if wrapped {
                exhausted = true;
                break;
            }
            wrapped = true;
            after = None;
        }
    }
    cursor.resume_after.set(match first_claimable {
        Some(before_first) => before_first,
        None if exhausted => None,
        None => after,
    });
    boxes
}

/// Whether the enriched (Full) refresh after a minimal publish would add
/// nothing: an empty frozen pool and private queue with rent claiming off
/// make the full build byte-equivalent to the minimal one (modulo timestamp),
/// so a second publish is pure template-ring churn. Only Full builds select
/// private transactions.
fn full_refresh_adds_nothing(
    intent: &ergo_mining::engine::BuildIntent,
    handle: &MiningHandle,
) -> bool {
    intent.mempool.is_empty()
        && intent.private_transactions.is_empty()
        && !handle.claim_storage_rent()
}

/// Backoff between commit-visibility retries (the committed redb tip trailing
/// the in-memory tip the loop signalled). Short: persist-pipeline lag clears
/// in well under a tick in the common case.
const VIS_BACKOFF: Duration = Duration::from_millis(25);

/// Cap on commit-visibility retries for a single intent (~1s worst case at
/// [`VIS_BACKOFF`]). On exhaustion the task stops retrying and waits for the
/// next intent rather than spinning on a stalled persist pipeline.
const MAX_VIS_RETRIES: u32 = 40;

/// `build_ms` at or above this logs the build-complete line at `warn!` instead
/// of `info!`: a build this slow leaves the new tip unservable for its whole
/// duration (the 503 window the two-phase publish bounds), so it is
/// operator-actionable, not routine.
const SLOW_BUILD_WARN_MS: u64 = 2_000;

/// One build job handed from the coordinator or mining-request dispatcher to
/// the serial worker. The coordinator sequences background mode selection and
/// refreshes; the dispatcher admits full builds for client packages.
///
/// `pub(super)` because the request channel is created by the spawner (boot or
/// the engine tests) — it owns the worker thread, the coordinator future owns
/// only a `Sender<BuildRequest>`. The dispatcher also owns a sender, which the
/// action loop releases during shutdown.
pub(super) struct BuildRequest {
    intent: BuildIntent,
    mode: BuildMode,
    /// Client-supplied transactions, empty for ordinary background builds.
    requested: Vec<Vec<u8>>,
    forbidden_private_ids: Vec<ergo_primitives::digest::Digest32>,
    /// Background replies carry an outcome and the dry-run base-cache
    /// disposition; client replies carry the published work or an API error.
    ///
    /// The reply carries the build result plus the dry-run base-cache
    /// disposition string for the build-complete log line:
    /// `"off"` (cache disabled), `"primed"` (tip hit), `"advanced"` (base
    /// advanced from its own tip), `"advanced_fork"` (tip forked off below the
    /// base; a retained ancestor was advanced along the new branch), `"cold"`
    /// (full rehydrate), or `"cold_fallback"` (advance attempted, failed, fell
    /// back to rehydrate). The disposition is
    /// computed on the worker — the only place that can observe the cache slot
    /// state after the build — and threaded back here because the log lines live
    /// on the coordinator.
    reply: BuildReply,
}

/// Replies distinguish ordinary producer builds from client-requested jobs.
/// Keeping both on one worker preserves the single-owner AVL cache invariant.
enum BuildReply {
    Background(oneshot::Sender<(Result<BuildOutcome, MiningError>, &'static str)>),
    Requested {
        reply: oneshot::Sender<
            Result<ergo_rest_json::mining::WorkMessageJson, ergo_api::MiningApiError>,
        >,
        _permit: tokio::sync::OwnedSemaphorePermit,
        deadline: Instant,
    },
}

impl BuildRequest {
    pub(super) fn requested(
        intent: BuildIntent,
        requested: Vec<Vec<u8>>,
        forbidden_private_ids: Vec<ergo_primitives::digest::Digest32>,
        reply: oneshot::Sender<
            Result<ergo_rest_json::mining::WorkMessageJson, ergo_api::MiningApiError>,
        >,
        permit: tokio::sync::OwnedSemaphorePermit,
        deadline: Instant,
    ) -> Self {
        Self {
            intent,
            mode: BuildMode::Full,
            requested,
            forbidden_private_ids,
            reply: BuildReply::Requested {
                reply,
                _permit: permit,
                deadline,
            },
        }
    }
}

/// Run the build worker loop until the request channel closes.
///
/// Owns the redb [`ChainStoreReader`], the [`MiningHandle`] clone, and the
/// indexer handle for the engine's lifetime, executing one
/// [`build_and_publish_cached`] per [`BuildRequest`]. The wall-clock `now_ms` closure
/// and the storage-rent resolver both live here (they capture only `Send`
/// things — the indexer and mining handles) so the coordinator stays clock-
/// and indexer-free, exactly as the inline build did.
///
/// `reply` send errors are ignored. A dropped client receiver cancels its build;
/// the worker exits once both producers have released their request senders.
///
/// Spawned by [`boot`](super::boot) (production) or directly by the engine
/// tests, never by [`run_mining_engine`]: the spawner owns the worker
/// [`JoinHandle`](std::thread::JoinHandle) so shutdown can join it *after* the
/// coordinator future is gone, whereas the future owns only the `req_tx`. That
/// ownership split is what lets the worker drain its in-flight build and exit
/// even when `RunHandle::shutdown` aborts the coordinator at an await point.
/// `use_base_cache` enables the per-tip dry-run base cache
/// (`[mining] candidate_base_cache`, threaded from boot). When on, the worker
/// owns a single [`DryRunBase`] slot across requests and passes it into each
/// build, so same-tip rebuilds reuse the memoized pristine AVL tree instead of
/// re-hydrating the whole UTXO graph; on a tip change or any mid-apply failure
/// the slot self-invalidates (the `ergo-state` poison contract). The slot is
/// `!Send`, which is exactly why the worker is a plain OS thread and not a
/// tokio task. Off (the default), the slot stays `None` and a fresh dry-run
/// expands only the authenticated operation paths. The worker also owns a
/// single-entry proof cache for an unchanged ordered transaction list.
pub(super) fn run_build_worker(
    reader: ChainStoreReader,
    handle: MiningHandle,
    indexer: Option<ergo_indexer::IndexerHandle>,
    use_base_cache: bool,
    req_rx: mpsc::Receiver<BuildRequest>,
) {
    // The per-tip pristine dry-run base, owned across requests so a same-tip
    // rebuild reuses it. `!Send` (an `Rc<RefCell<Node>>` graph) — sound here
    // because this worker is the single serial consumer. `None` when the cache
    // is disabled; then builds expand only authenticated operation paths.
    let mut base: Option<DryRunBase> = None;
    let mut proof_cache = CandidateProofCache::default();
    let rent_scan_cursor = RentScanCursor::default();
    while let Ok(BuildRequest {
        intent,
        mode,
        requested,
        forbidden_private_ids,
        reply,
    }) = req_rx.recv()
    {
        let is_requested = matches!(&reply, BuildReply::Requested { .. });
        let caller_left = match &reply {
            BuildReply::Requested { reply, .. } => reply.is_closed(),
            BuildReply::Background(reply) => reply.is_closed(),
        };
        if caller_left {
            continue;
        }
        update_rent_self_claim_state(
            &handle,
            indexer.as_ref().map_or(0, IndexerQuery::indexed_height),
            intent.expected_height,
        );
        // Wall-clock closure, sampled by the engine core at the publish step so
        // the stamped time is when the template is actually published (not when
        // this possibly-retried build started). Lives on the worker, not the
        // engine core, so the core stays clock-free and deterministic under
        // test.
        let now_ms = || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0)
        };
        // Base-cache disposition, set by `build_and_publish` when the build
        // actually ran (i.e. `generate_candidate` was called). When the cache
        // is disabled (no `base` slot), or when the build returns an early
        // outcome (TipNotVisible / IntentSuperseded / NotSynced / NoState),
        // the disposition stays `None` and we fall back to a sensible wire
        // label.
        let mut raw_disposition: Option<BaseDisposition> = None;
        let result = loop {
            let caller_cancelled = || {
                #[cfg(test)]
                if matches!(&reply, BuildReply::Requested { .. }) {
                    REQUESTED_CANCEL_HOOK.with_borrow_mut(|hook| {
                        if let Some(hook) = hook {
                            hook(intent.miner_pk);
                        }
                    });
                }
                matches!(&reply,
                BuildReply::Requested { reply, deadline, .. } if reply.is_closed() || Instant::now() >= *deadline)
            };
            let rent_resolver = |snapshot: &CommittedSnapshot, h: u32| {
                resolve_eligible_rent_boxes(
                    indexer.as_ref(),
                    snapshot,
                    h,
                    &handle,
                    &rent_scan_cursor,
                    &|| {
                        let tip = handle.best_tip();
                        !tip.synced || tip.parent_id != intent.expected_parent || caller_cancelled()
                    },
                )
            };
            let result = if is_requested {
                build_requested_and_publish_cached(
                    &reader,
                    &handle,
                    &intent,
                    &requested,
                    &forbidden_private_ids,
                    &caller_cancelled,
                    use_base_cache.then_some(&mut base),
                    &mut proof_cache,
                    now_ms,
                    rent_resolver,
                    &mut raw_disposition,
                )
            } else {
                build_and_publish_cached(
                    &reader,
                    &handle,
                    &intent,
                    mode,
                    use_base_cache.then_some(&mut base),
                    &mut proof_cache,
                    now_ms,
                    rent_resolver,
                    &mut raw_disposition,
                )
            };
            if is_requested
                && matches!(result, Ok(BuildOutcome::TipNotVisible))
                && !caller_cancelled()
            {
                let remaining = match &reply {
                    BuildReply::Requested { deadline, .. } => {
                        deadline.saturating_duration_since(Instant::now())
                    }
                    BuildReply::Background(_) => VIS_BACKOFF,
                };
                std::thread::sleep(VIS_BACKOFF.min(remaining));
                continue;
            }
            break result;
        };
        // Map the returned disposition to the wire string the coordinator logs.
        // `"off"` when the cache is disabled; `"advanced"` / `"advanced_fork"`
        // / `"primed"` / `"cold"` / `"cold_fallback"` from the actual path taken.
        // Non-building outcomes (TipNotVisible etc.) leave `raw_disposition`
        // `None`; we keep `"off"` when the cache is disabled and `"cold"` as
        // the fallback for the non-building paths (the slot is unaffected, so
        // its pre-call state is the nearest truth).
        let base_cache: &'static str = if !use_base_cache {
            "off"
        } else {
            match raw_disposition {
                Some(BaseDisposition::Hit) => "primed",
                Some(BaseDisposition::Advanced) => "advanced",
                Some(BaseDisposition::AdvancedFromAncestor) => "advanced_fork",
                Some(BaseDisposition::Rehydrated) => "cold",
                Some(BaseDisposition::RehydratedAfterFailedAdvance) => "cold_fallback",
                // Cache enabled but no build ran (early-return outcome): keep
                // the pre-call slot state as an approximation.
                None => {
                    if base.as_ref().map(DryRunBase::tip_id) == Some(intent.expected_parent) {
                        "primed"
                    } else {
                        "cold"
                    }
                }
            }
        };
        // A producer may have dropped its receiver; sending is best-effort.
        match reply {
            BuildReply::Background(reply) => {
                let _ = reply.send((result, base_cache));
            }
            BuildReply::Requested { reply, _permit, .. } => {
                use ergo_api::MiningApiError;
                let result = match result {
                    Ok(BuildOutcome::Published { template_seq, .. }) => handle
                        .cached_requested_template_if_synced(template_seq, now_ms())
                        .map(|(work, identity)| {
                            crate::mining_bridge::work_message_to_json(
                                work,
                                identity.template_seq,
                                identity.clean_jobs,
                            )
                        })
                        .ok_or_else(|| {
                            MiningApiError::Unavailable("candidate tip moved during build".into())
                        }),
                    Ok(outcome) => Err(MiningApiError::Unavailable(format!(
                        "candidate not published: {outcome:?}"
                    ))),
                    Err(MiningError::InvalidRequest(detail)) => {
                        Err(MiningApiError::BadRequest(detail))
                    }
                    Err(error) => Err(MiningApiError::Internal(format!(
                        "candidate build: {error}"
                    ))),
                };
                let _ = reply.send(result);
            }
        }
    }
}

/// Drive the off-loop candidate engine until cancelled.
///
/// The async coordinator: blocks on the intent channel; on each new (coalesced)
/// intent, drives the build to a terminal [`BuildOutcome`] with bounded
/// commit-visibility retry. Each build is dispatched over `req_tx` to the
/// dedicated build worker thread — spawned by the caller
/// ([`boot`](super::boot) or the engine tests), which keeps its `JoinHandle` —
/// and the coordinator awaits the reply. `TipNotVisible` (committed tip behind
/// the intent's expected parent) retries after a short backoff, re-reading the
/// latest intent each attempt so a newer intent supersedes the current one
/// (latest-wins). All other outcomes are terminal for the intent.
///
/// The coordinator keeps `handle` for the mode probe and refresh predicate; the
/// `reader`/`indexer`/worker-`handle` live in the worker thread the caller
/// spawned ([`run_build_worker`]). The future owns *only* `req_tx`: on any exit
/// — clean cancel, producer-drop, OR a `shutdown`-driven `abort()` at the
/// `reply_rx.await` point — `req_tx` drops, the worker's `recv()` errs, and it
/// drains its in-flight build then exits. The caller joins the worker thread
/// after this future is gone; the future never joins a handle it does not own.
///
/// Exits when `cancel_rx` flips to `true` (clean shutdown) or the producer
/// (action loop) drops the intent sender.
///
/// `commits` is notified after each block commit, so that a build waiting for
/// its parent block to be readable goes on at once and not after the backoff.
pub(super) async fn run_mining_engine(
    handle: MiningHandle,
    req_tx: mpsc::Sender<BuildRequest>,
    mut intent_rx: watch::Receiver<Option<BuildIntent>>,
    mut cancel_rx: watch::Receiver<bool>,
    commits: Arc<Notify>,
) {
    // Parent whose Minimal build had nothing to mine (no emission tx): later
    // builds for it go straight to Full, including on later intents.
    let mut minimal_empty_parent: Option<[u8; 32]> = None;
    'outer: loop {
        // Wait for a new intent (or cancellation). `watch` retains the latest
        // value, so an intent published before this await is picked up below.
        tokio::select! {
            biased;
            _ = cancel_rx.changed() => break,
            changed = intent_rx.changed() => {
                if changed.is_err() {
                    break; // producer gone (action loop exited) → shut down
                }
            }
        }
        if *cancel_rx.borrow() {
            break;
        }

        let mut attempts = 0u32;
        // Parent the retry budget is charged against: a re-borrow that lands
        // on a NEW tip gets a fresh budget (its persist lag is its own), while
        // the same-parent Minimal→Full pass deliberately shares one budget —
        // a published minimal proves that parent is already commit-visible.
        // This reset also covers a mid-retry parent switch (new tip arriving
        // during TipNotVisible backoff); the fresh budget is per-parent, so
        // every tip gets its full MAX_VIS_RETRIES regardless of prior history.
        let mut budget_parent: Option<[u8; 32]> = None;
        loop {
            // Re-borrow each attempt: a newer intent that arrived mid-retry
            // supersedes this one (latest-wins).
            let intent = match intent_rx.borrow_and_update().clone() {
                Some(i) => i,
                None => break,
            };
            if budget_parent != Some(intent.expected_parent) {
                attempts = 0;
                budget_parent = Some(intent.expected_parent);
            }
            // First build for a tip publishes a minimal (emission-only)
            // template so the serve gap is the minimal build's cost, not the
            // full build's; once anything serves this parent, build enriched.
            // Probing the ring (not per-intent state) keeps the decision
            // correct across superseded intents and ABA reorgs for free.
            let mode = if handle.has_template_for_parent(&intent.expected_parent)
                || minimal_empty_parent == Some(intent.expected_parent)
            {
                BuildMode::Full
            } else {
                BuildMode::Minimal
            };
            // Build-start marker, paired with the build-complete line below. A
            // start with no timely complete is the signature of a stuck/slow
            // build starving the served cache — visible at the log's default
            // level (the complete line is already WARN when slow), so an
            // operator can spot starvation without correlating against an
            // external clock.
            info!(
                reason = ?intent.reason,
                ?mode,
                attempts,
                expected_height = intent.expected_height,
                "mining engine: build start",
            );
            // Dispatch the build to the worker and await its reply. `build_ms`
            // times the request→reply round-trip — the wall time of the build
            // itself (the worker runs it synchronously and replies immediately),
            // preserving the metric's meaning across the thread hop. It excludes
            // the inter-retry backoff sleeps, so `build_ms` stays the
            // candidate-assembly latency — the headline observability metric and
            // the slow-build warn trigger. `outcome` doubles as the CAS-drop
            // counter (`DroppedStale`) and `attempts` as the commit-visibility
            // retry count.
            //
            // We deliberately do NOT `select!` cancel against the reply: the
            // worker finishes its serial request→reply protocol even when it
            // cooperatively stops stale-parent work. Abandoning the reply
            // would desynchronize the channel. Shutdown cancellation is
            // observed at the next loop boundary.
            // Registered before the build looks at the committed tip, so that a
            // commit right after that look is not missed.
            let committed = commits.notified();
            tokio::pin!(committed);
            committed.as_mut().enable();
            let build_start = Instant::now();
            let (reply_tx, reply_rx) = oneshot::channel();
            if req_tx
                .send(BuildRequest {
                    intent: intent.clone(),
                    mode,
                    requested: Vec::new(),
                    forbidden_private_ids: Vec::new(),
                    reply: BuildReply::Background(reply_tx),
                })
                .is_err()
            {
                // Worker thread gone (panicked or already joined). The engine
                // can no longer build — treat it like the producer-gone path
                // and shut the coordinator down cleanly (no panic).
                error!("mining engine: build worker thread is gone; stopping engine");
                break 'outer;
            }
            let (result, base_cache) = match reply_rx.await {
                Ok(r) => r,
                Err(_) => {
                    // The worker dropped the reply sender without replying ⇒ it
                    // died mid-build. Same handling as a missing worker.
                    error!("mining engine: build worker dropped the reply; stopping engine");
                    break 'outer;
                }
            };
            let build_ms = build_start.elapsed().as_millis() as u64;
            match result {
                Ok(BuildOutcome::TipNotVisible) if attempts < MAX_VIS_RETRIES => {
                    attempts += 1;
                    tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => break 'outer,
                        _ = &mut committed => {}
                        _ = tokio::time::sleep(VIS_BACKOFF) => {}
                    }
                }
                Ok(BuildOutcome::Published { timings: t, .. }) => {
                    let accounted = t.setup
                        + t.rent_resolve
                        + t.assembly
                        + t.publish
                        + t.emission
                        + t.rent
                        + t.select
                        + t.dryrun
                        + t.roots;
                    let worker_overhead_ms = build_ms.saturating_sub(accounted.as_millis() as u64);
                    // One message key for fast and slow builds: the level carries
                    // the slow/fast dimension, so a scraper aggregating build_ms
                    // by message template sees the whole population.
                    // tracing 0.1 requires a const-level callsite, so we branch
                    // on the two concrete macros while keeping the message
                    // template identical.
                    macro_rules! emit_build_complete {
                        ($mac:ident) => {
                            $mac!(
                                attempts,
                                build_ms,
                                mode = ?mode,
                                base_cache,
                                proof_reused = t.proof_reused,
                                setup_ms = t.setup.as_millis() as u64,
                                rent_resolve_ms = t.rent_resolve.as_millis() as u64,
                                assembly_ms = t.assembly.as_millis() as u64,
                                publish_ms = t.publish.as_millis() as u64,
                                worker_overhead_ms,
                                emission_ms = t.emission.as_millis() as u64,
                                rent_ms = t.rent.as_millis() as u64,
                                select_ms = t.select.as_millis() as u64,
                                dryrun_ms = t.dryrun.as_millis() as u64,
                                roots_ms = t.roots.as_millis() as u64,
                                reason = ?intent.reason,
                                "mining engine: build complete",
                            )
                        };
                    }
                    if build_ms >= SLOW_BUILD_WARN_MS {
                        emit_build_complete!(warn);
                    } else {
                        emit_build_complete!(info);
                    }
                    if mode == BuildMode::Minimal {
                        // The enriched same-parent refresh — skipped when it
                        // would add nothing (quiet pool + rent disabled).
                        if full_refresh_adds_nothing(&intent, &handle) {
                            break;
                        }
                        // Re-borrows the latest intent; the ring now holds this
                        // parent's minimal template, so the probe yields Full
                        // (no infinite Minimal loop — this task is the only
                        // publisher and set_best_tip never evicts; only a failed
                        // mined block withdraws a parent's templates, which costs
                        // one more Minimal build per failure).
                        continue;
                    }
                    break;
                }
                Ok(BuildOutcome::TipNotVisible) => {
                    // The guarded arm above exhausted MAX_VIS_RETRIES: the
                    // committed tip never caught up to the intent's parent
                    // (persist pipeline stalled or badly lagging). Surfaced at
                    // warn! — candidates stop refreshing for this tip until the
                    // next intent.
                    warn!(
                        attempts,
                        build_ms,
                        mode = ?mode,
                        base_cache,
                        reason = ?intent.reason,
                        "mining engine: commit-visibility retries exhausted; awaiting next intent",
                    );
                    break;
                }
                Ok(BuildOutcome::NothingToMine) if mode == BuildMode::Minimal => {
                    // No emission tx (emission ended, or it could not be built
                    // or validated): an emission-only template is empty, but a
                    // Full build may still find transactions to mine.
                    debug!(
                        build_ms,
                        reason = ?intent.reason,
                        "mining engine: minimal build has nothing to mine; building full",
                    );
                    minimal_empty_parent = Some(intent.expected_parent);
                    continue;
                }
                Ok(outcome) => {
                    debug!(
                        ?outcome,
                        attempts,
                        build_ms,
                        mode = ?mode,
                        base_cache,
                        reason = ?intent.reason,
                        "mining engine: build not published",
                    );
                    break;
                }
                Err(e) => {
                    warn!(
                        error = ?e,
                        build_ms,
                        mode = ?mode,
                        base_cache,
                        reason = ?intent.reason,
                        "mining engine: build failed",
                    );
                    break;
                }
            }
        }
    }
    // Drop the request sender so the worker's `recv()` errs and it exits. The
    // future owns ONLY `req_tx`, not the worker `JoinHandle`, so this drop runs
    // on every exit path — cooperative return here, OR a `shutdown`-driven
    // `abort()` that drops this future while it is parked at `reply_rx.await`.
    // Either way the worker drains its (≤1) in-flight build and exits; the
    // caller joins the thread afterward. We deliberately do NOT join here: the
    // handle lives with the spawner (see this module's lifecycle doc).
    drop(req_tx);
    debug!("mining engine task exiting");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::HashMap;

    use ergo_primitives::digest::{Digest32, ModifierId};
    use ergo_ser::ergo_box::ErgoBoxCandidate;
    use ergo_ser::ergo_tree::ErgoTree;
    use ergo_ser::opcode::Expr;
    use ergo_ser::register::AdditionalRegisters;
    use ergo_ser::sigma_type::SigmaType;
    use ergo_ser::sigma_value::SigmaValue;

    // ----- helpers -----

    fn id(seed: u8) -> Digest32 {
        Digest32::from_bytes([seed; 32])
    }

    fn trivial_tree() -> ErgoTree {
        ErgoTree {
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
        }
    }

    fn box_with_seed(seed: u8) -> ErgoBox {
        let cand = ErgoBoxCandidate::new(
            1_000_000,
            trivial_tree(),
            1,
            vec![],
            AdditionalRegisters::empty(),
        )
        .unwrap();
        ErgoBox {
            candidate: cand,
            transaction_id: ModifierId::from_bytes([seed; 32]),
            index: 0,
        }
    }

    #[test]
    fn rent_claims_pause_quietly_while_index_migrates() {
        let tmp = tempfile::tempdir().unwrap();
        let mut state =
            ergo_state::store::StateStore::open(&tmp.path().join("state.redb")).unwrap();
        state.initialize_genesis(&[([1; 32], vec![1; 40])]).unwrap();
        let snapshot = state.committed_snapshot().unwrap().unwrap();
        let candidate_height = STORAGE_PERIOD_BLOCKS + 1;
        // Within the lag margin the scan runs, and only the Migrating check
        // keeps it from warning that the store is unavailable on every build.
        // Far behind, the rent state logs its single pause transition.
        for (indexed_height, pause_warnings) in [(u64::from(STORAGE_PERIOD_BLOCKS), 0), (123, 1)] {
            let handle = plain_handle().with_rent_config(true, 4);
            let indexer = ergo_indexer::IndexerHandle::syncing(indexed_height);
            indexer.set_status(ergo_indexer::IndexerStatus::Migrating);
            let log_path = tmp.path().join(format!("rent-{indexed_height}.log"));
            let log = std::fs::File::create(&log_path).unwrap();
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || log.try_clone().unwrap())
                .finish();
            tracing::subscriber::with_default(subscriber, || {
                for _ in 0..3 {
                    assert!(resolve_eligible_rent_boxes(
                        Some(&indexer),
                        &snapshot,
                        candidate_height,
                        &handle,
                        &RentScanCursor::default(),
                        &|| false
                    )
                    .is_empty());
                }
            });
            let logged = std::fs::read_to_string(log_path).unwrap();
            assert!(
                !logged.contains("indexer store unavailable"),
                "migration must not warn on each candidate build: {logged}"
            );
            assert_eq!(
                logged.matches("storage-rent self-claims paused").count(),
                pause_warnings,
                "{logged}"
            );
        }
    }

    /// One eligible-id row naming the box with the given `seed`. The other
    /// DTO fields are immaterial to paging — only `box_id` is read.
    fn row(seed: u8) -> StorageRentEligibleDto {
        StorageRentEligibleDto {
            creation_height: 1,
            global_box_index: seed as i64,
            box_id: id(seed),
            box_value: 1_000_000,
            box_bytes_len: 0,
        }
    }

    /// A snapshot resolver backed by a `seed -> ErgoBox` map. Seeds absent
    /// from the map model rows the build snapshot cannot materialize (spent
    /// since the index scan, or rolled back by a reorg).
    fn resolver(live: &[u8]) -> impl Fn(&Digest32) -> Option<ErgoBox> + '_ {
        let map: HashMap<Digest32, ErgoBox> =
            live.iter().map(|&s| (id(s), box_with_seed(s))).collect();
        move |q: &Digest32| map.get(q).cloned()
    }

    /// Pageable fetcher over a key-ordered row list, mirroring
    /// `read_storage_rent_eligible_after`: rows strictly after the cursor key.
    /// `fetches` counts page reads so tests can assert the scan bound.
    fn pager<'a>(
        rows: &'a [StorageRentEligibleDto],
        fetches: &'a Cell<u32>,
    ) -> impl FnMut(
        Option<RentRowKey>,
        u32,
    ) -> Result<Vec<StorageRentEligibleDto>, std::convert::Infallible>
           + 'a {
        move |after: Option<RentRowKey>, limit: u32| {
            fetches.set(fetches.get() + 1);
            Ok(rows
                .iter()
                .filter(|r| after.is_none_or(|key| (r.creation_height, r.global_box_index) > key))
                .take(limit as usize)
                .cloned()
                .collect())
        }
    }

    #[test]
    fn rent_self_claim_skips_pages_while_behind_and_resumes() {
        let handle = plain_handle().with_rent_config(true, 4);
        let parent = STORAGE_PERIOD_BLOCKS + 100;
        let fetches = Cell::new(0);
        let rows = [row(1)];
        for (indexed_height, expected_boxes, expected_fetches) in [
            (u64::from(parent - 3), 0, 0),
            (u64::from(parent - 20), 0, 0),
            (u64::from(parent), 1, 1),
        ] {
            let boxes = resolve_rent_boxes_at_height(&handle, indexed_height, parent, || {
                page_rent_boxes(pager(&rows, &fetches), resolver(&[1]), 4)
            });
            assert_eq!(boxes.len(), expected_boxes);
            assert_eq!(fetches.get(), expected_fetches);
        }
    }

    #[test]
    fn rent_self_claim_small_apply_lag_stays_active() {
        let handle = plain_handle().with_rent_config(true, 4);
        let parent = STORAGE_PERIOD_BLOCKS + 100;
        let rows = [row(1)];
        for lag in 0..=2 {
            let fetches = Cell::new(0);
            let boxes =
                resolve_rent_boxes_at_height(&handle, u64::from(parent - lag), parent, || {
                    page_rent_boxes(pager(&rows, &fetches), resolver(&[1]), 4)
                });
            assert_eq!(boxes.len(), 1, "lag {lag}");
            assert_eq!(fetches.get(), 1, "lag {lag}");
            assert_eq!(handle.rent_self_claim_state(), RentSelfClaimState::Active);
        }
        assert_eq!(
            RentSelfClaimState::at_height(true, u64::MAX, parent),
            RentSelfClaimState::Active
        );
    }

    #[test]
    fn rent_self_claim_disabled_never_scans() {
        for (enabled, cap) in [(false, 4), (true, 0)] {
            let handle = plain_handle().with_rent_config(enabled, cap);
            let fetches = Cell::new(0);
            let rows = [row(1)];
            let boxes = resolve_rent_boxes_at_height(&handle, 100, 100, || {
                page_rent_boxes(pager(&rows, &fetches), resolver(&[1]), 4)
            });
            assert!(boxes.is_empty());
            assert_eq!(fetches.get(), 0);
            assert_eq!(handle.rent_self_claim_state(), RentSelfClaimState::Disabled);
        }
    }

    #[test]
    fn rent_self_claim_transitions_log_once_in_each_direction() {
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::prelude::*;

        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        struct Events(Arc<Mutex<Vec<(tracing::Level, String)>>>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Events {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                let mut message = Message(String::new());
                event.record(&mut message);
                self.0
                    .lock()
                    .unwrap()
                    .push((*event.metadata().level(), message.0));
            }
        }
        let events = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(Events(events.clone()));
        tracing::subscriber::with_default(subscriber, || {
            let handle = plain_handle().with_rent_config(true, 4);
            update_rent_self_claim_state(&handle, 100, 100);
            update_rent_self_claim_state(&handle, 90, 100);
            update_rent_self_claim_state(&handle, 91, 101);
            assert_eq!(
                handle.rent_self_claim_state(),
                RentSelfClaimState::PausedIndexerBehind {
                    indexed_height: 91,
                    chain_height: 101,
                }
            );
            update_rent_self_claim_state(&handle, 99, 101);
            update_rent_self_claim_state(&handle, 101, 101);
            assert_eq!(
                *events.lock().unwrap(),
                [
                    (tracing::Level::WARN, "storage-rent self-claims paused: indexer at height 90, chain at 100; claims resume when the index catches up".into()),
                    (tracing::Level::INFO, "storage-rent self-claims resumed: indexer at height 99, chain at 101".into()),
                ]
            );
            update_rent_self_claim_state(&handle, 90, 101);
            update_rent_self_claim_state(&handle, 101, 101);
        });
        assert_eq!(
            *events.lock().unwrap(),
            [
                (tracing::Level::WARN, "storage-rent self-claims paused: indexer at height 90, chain at 100; claims resume when the index catches up".into()),
                (tracing::Level::INFO, "storage-rent self-claims resumed: indexer at height 99, chain at 101".into()),
                (tracing::Level::WARN, "storage-rent self-claims paused: indexer at height 90, chain at 101; claims resume when the index catches up".into()),
                (tracing::Level::INFO, "storage-rent self-claims resumed: indexer at height 101, chain at 101".into()),
            ]
        );
    }

    // ----- happy path -----

    #[test]
    fn page_all_rows_resolve_single_page_within_cap() {
        let rows = [row(1), row(2), row(3)];
        let fetches = Cell::new(0);
        let out = page_rent_boxes(pager(&rows, &fetches), resolver(&[1, 2, 3]), 4);
        // Short page (3 < cap 4) exhausts the index in one fetch.
        assert_eq!(out.len(), 3);
        assert_eq!(fetches.get(), 1);
    }

    #[test]
    fn page_parent_change_stops_without_returning_partial_rent_boxes() {
        let cancelled = Cell::new(false);
        let resolved = Cell::new(0);
        let fetches = Cell::new(0);
        let rows = [row(1), row(2), row(3), row(4)];
        let boxes = page_rent_boxes_cancellable(
            pager(&rows, &fetches),
            |_| true,
            |id| {
                resolved.set(resolved.get() + 1);
                cancelled.set(true);
                resolver(&[1, 2, 3, 4])(id)
            },
            4,
            &RentScanCursor::default(),
            &|| cancelled.get(),
        );
        assert!(boxes.is_empty());
        assert_eq!(resolved.get(), 1);
        assert_eq!(fetches.get(), 1);
    }

    #[test]
    fn page_zero_cap_short_circuits_without_fetching() {
        // A zero claim cap collects nothing and must not issue any
        // (zero-limit) indexer reads.
        let rows = [row(1), row(2)];
        let fetches = Cell::new(0);
        let out = page_rent_boxes(pager(&rows, &fetches), resolver(&[1, 2]), 0);
        assert!(out.is_empty());
        assert_eq!(fetches.get(), 0);
    }

    #[test]
    fn page_stale_first_page_backfills_from_second() {
        // Cap 4, page 1 has 4 rows but 3 are stale; only the valid ones must
        // count against the cap, with the rest backfilled from page 2 — so a
        // lagging index costs retries, not claim slots.
        let rows = [
            row(1),
            row(2),
            row(3),
            row(4), // page 1: only seed 4 is live
            row(5),
            row(6),
            row(7),
            row(8), // page 2: all live
        ];
        let fetches = Cell::new(0);
        // Live: one box on page 1 (seed 4), three on page 2 (5,6,7) → 4 total.
        let out = page_rent_boxes(pager(&rows, &fetches), resolver(&[4, 5, 6, 7]), 4);
        assert_eq!(out.len(), 4);
        assert_eq!(fetches.get(), 2, "needed a second page to backfill the cap");
    }

    #[test]
    fn page_cap_reached_mid_page_stops_fetching() {
        // A full first page already satisfies the cap → no second fetch.
        let rows = [row(1), row(2), row(3), row(4), row(5), row(6)];
        let fetches = Cell::new(0);
        let out = page_rent_boxes(pager(&rows, &fetches), resolver(&[1, 2, 3, 4, 5, 6]), 4);
        assert_eq!(out.len(), 4);
        assert_eq!(fetches.get(), 1);
    }

    #[test]
    fn page_index_exhausted_short_page_returns_resolved_no_extra_fetch() {
        // Fewer rows than the cap, all live → return them all, one fetch.
        let rows = [row(1), row(2)];
        let fetches = Cell::new(0);
        let out = page_rent_boxes(pager(&rows, &fetches), resolver(&[1, 2]), 4);
        assert_eq!(out.len(), 2);
        assert_eq!(fetches.get(), 1);
    }

    #[test]
    fn page_all_stale_respects_max_rent_pages_bound() {
        // Every row is stale and every page is full, so backfill never
        // satisfies the cap; the scan must still stop at MAX_RENT_PAGES.
        let rows: Vec<StorageRentEligibleDto> = (0..64u8).map(row).collect();
        let fetches = Cell::new(0);
        let out = page_rent_boxes(pager(&rows, &fetches), resolver(&[]), 4);
        assert!(out.is_empty());
        assert_eq!(fetches.get(), MAX_RENT_PAGES);
    }

    #[test]
    fn page_duplicate_box_id_across_pages_resolved_once() {
        // A box already taken can come back on a later page (a wrapped scan,
        // or a row re-added by a rollback between reads). The seen-set must
        // drop the repeat — the rent-claim builder does not dedup, so a
        // duplicate would otherwise become a within-tx double-spend and abort
        // the build.
        let fetches = Cell::new(0);
        let fetch = |after: Option<RentRowKey>,
                     _limit: u32|
         -> Result<Vec<StorageRentEligibleDto>, std::convert::Infallible> {
            fetches.set(fetches.get() + 1);
            // Page 1: full page of 4 (== cap), but seed 2 is stale, so it
            // resolves only [1,3,4] — cap not reached, so page 2 is fetched.
            // Page 2 re-surfaces seed 1 then a fresh seed 5. Dedup must skip
            // the repeated seed 1 and fill the last slot with seed 5.
            if after.is_none() {
                Ok(vec![row(1), row(2), row(3), row(4)])
            } else {
                Ok(vec![row(1), row(5)])
            }
        };
        let out = page_rent_boxes(fetch, resolver(&[1, 3, 4, 5]), 4);
        let mut ids: Vec<_> = out
            .iter()
            .map(|b| b.transaction_id.as_bytes().to_vec())
            .collect();
        ids.sort();
        ids.dedup();
        // Four distinct boxes (1,3,4,5), no repeat of seed 1.
        assert_eq!(out.len(), 4);
        assert_eq!(ids.len(), 4, "no box_id resolved twice");
        assert_eq!(
            fetches.get(),
            2,
            "needed page 2 to backfill past the stale + duplicate rows"
        );
    }

    #[test]
    fn page_front_deletion_between_reads_keeps_later_rows() {
        // Page 1: a full page [1,2,3,4] (== cap), all stale. Between reads the
        // four front rows are deleted. Page 2 continues after key 4, so the
        // live boxes 5..8 are still read and claimed: the keyset cursor does
        // not step over rows when earlier ones disappear.
        let table_after_deletion = [row(5), row(6), row(7), row(8)];
        let fetches = Cell::new(0);
        let fetch = |after: Option<RentRowKey>,
                     limit: u32|
         -> Result<Vec<StorageRentEligibleDto>, std::convert::Infallible> {
            fetches.set(fetches.get() + 1);
            if after.is_none() {
                Ok(vec![row(1), row(2), row(3), row(4)]) // all stale
            } else {
                Ok(table_after_deletion
                    .iter()
                    .filter(|r| after.is_none_or(|k| (r.creation_height, r.global_box_index) > k))
                    .take(limit as usize)
                    .cloned()
                    .collect())
            }
        };
        let out = page_rent_boxes(fetch, resolver(&[5, 6, 7, 8]), 4);
        assert_eq!(out.len(), 4);
        assert_eq!(fetches.get(), 2);
    }

    /// One row with an explicit indexed value and length.
    fn sized_row(seed: u8, box_value: u64, box_bytes_len: i32) -> StorageRentEligibleDto {
        StorageRentEligibleDto {
            box_value,
            box_bytes_len,
            ..row(seed)
        }
    }

    #[test]
    fn rent_row_prefilter_drops_unclaimable_boxes() {
        let factor = Some(1_250_000);
        // Fee wraps negative at ~1718-3435 bytes.
        assert!(!rent_row_claimable(
            &sized_row(1, 10_000_000_000, 2_000),
            factor,
            360
        ));
        // Recreated value below the dust floor.
        assert!(!rent_row_claimable(
            &sized_row(2, 125_000_100, 100),
            factor,
            360_000
        ));
        // Recreate and full consume are kept.
        assert!(rent_row_claimable(
            &sized_row(3, 10_000_000_000, 100),
            factor,
            360
        ));
        assert!(rent_row_claimable(&sized_row(4, 1_000, 100), factor, 360));
        // Without a voted factor nothing is claimable.
        assert!(!rent_row_claimable(
            &sized_row(5, 10_000_000_000, 100),
            None,
            360
        ));
    }

    #[test]
    fn unclaimable_rows_ahead_of_claimable_ones_do_not_starve_the_scan() {
        // 5000 rows whose fee wraps negative sit ahead of 10 claimable ones,
        // more than the page bound reads in one build. Unclaimable rows use
        // no claim slot, and the cursor carries the scan past them, so the
        // claimable boxes are reached within a few builds and then found
        // first on every later build.
        let mut rows: Vec<StorageRentEligibleDto> = (0..5_000u32)
            .map(|i| StorageRentEligibleDto {
                creation_height: 1,
                global_box_index: i64::from(i),
                box_id: Digest32::from_bytes([0xEE; 32]),
                box_value: 10_000_000_000,
                box_bytes_len: 2_000,
            })
            .collect();
        for seed in 1..=10u8 {
            rows.push(StorageRentEligibleDto {
                creation_height: 2,
                ..sized_row(seed, 10_000_000_000, 100)
            });
        }
        let live: Vec<u8> = (1..=10).collect();
        let cursor = RentScanCursor::default();
        let scan = || {
            let fetches = Cell::new(0);
            page_rent_boxes_cancellable(
                pager(&rows, &fetches),
                |row| rent_row_claimable(row, Some(1_250_000), 360),
                resolver(&live),
                64,
                &cursor,
                &|| false,
            )
        };
        let mut builds = 1;
        let mut out = scan();
        while out.is_empty() {
            builds += 1;
            assert!(builds <= 5, "the scan never reached the claimable rows");
            out = scan();
        }
        assert_eq!(out.len(), 10);
        // Later builds start at the claimable rows and find the same set.
        let again = scan();
        assert_eq!(again.len(), 10);
        assert_eq!(cursor.resume_after.get(), Some((1, 4_999)));
    }

    // ----- full_refresh_adds_nothing predicate -----

    fn minimal_intent(
        mempool: ergo_mempool::MempoolReadSnapshot,
    ) -> ergo_mining::engine::BuildIntent {
        ergo_mining::engine::BuildIntent {
            private_transactions: std::sync::Arc::new(Vec::new()),
            operator_generation: 0,
            operator_owned: true,
            expected_parent: [0u8; 32],
            expected_height: 0,
            mempool: std::sync::Arc::new(mempool),
            miner_pk: [0x02u8; 33],
            reason: ergo_mining::engine::BuildReason::Startup,
        }
    }

    fn plain_handle() -> MiningHandle {
        MiningHandle::new(
            [0x02u8; 33],
            ergo_mining::emission_rules::MonetarySettings::mainnet(),
            None,
            ergo_crypto::difficulty::DifficultyParams::mainnet(),
            ergo_validation::VotingSettings::mainnet(),
        )
    }

    fn synth_entry(seed: u8) -> ergo_mempool::Entry {
        ergo_mempool::Entry::new(
            ergo_primitives::digest::Digest32::from_bytes([seed; 32]),
            std::sync::Arc::from(Vec::<u8>::new().into_boxed_slice()),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            0,
            1,
            0,
            0,
            ergo_mempool::TxSource::Api,
        )
    }

    #[test]
    fn full_refresh_skipped_when_pool_empty_and_rent_off() {
        let intent = minimal_intent(ergo_mempool::MempoolReadSnapshot::empty());
        let handle = plain_handle(); // rent off by default
        assert!(
            full_refresh_adds_nothing(&intent, &handle),
            "empty pool + rent off means the full build would add nothing",
        );
    }

    #[test]
    fn full_refresh_not_skipped_when_pool_non_empty() {
        let snap = ergo_mempool::MempoolReadSnapshot::from_entries(vec![synth_entry(1)]);
        let intent = minimal_intent(snap);
        let handle = plain_handle(); // rent off
        assert!(
            !full_refresh_adds_nothing(&intent, &handle),
            "non-empty pool means the full build would add fee txs",
        );
    }

    #[test]
    fn full_refresh_not_skipped_when_private_work_waits() {
        let mut intent = minimal_intent(ergo_mempool::MempoolReadSnapshot::empty());
        intent.private_transactions = std::sync::Arc::new(vec![synth_entry(1)]);
        let handle = plain_handle(); // rent off
        assert!(
            !full_refresh_adds_nothing(&intent, &handle),
            "queued private work is selected only by the full build",
        );
    }

    #[test]
    fn full_refresh_not_skipped_when_rent_on() {
        let intent = minimal_intent(ergo_mempool::MempoolReadSnapshot::empty());
        let handle = plain_handle().with_rent_config(true, 4);
        assert!(
            !full_refresh_adds_nothing(&intent, &handle),
            "rent on means the full build may add a rent self-claim tx",
        );
    }

    #[tokio::test]
    async fn stale_reply_is_drained_before_latest_parent_minimal_dispatch() {
        let handle = plain_handle();
        let (req_tx, req_rx) = mpsc::channel::<BuildRequest>();
        let (release_tx, release_rx) = mpsc::channel();
        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::unbounded_channel();
        let worker = std::thread::spawn(move || {
            let old = req_rx.recv().expect("old-parent request");
            seen_tx
                .send((old.intent.expected_parent, old.mode))
                .unwrap();
            release_rx.recv().expect("release obsolete build");
            assert!(
                matches!(req_rx.try_recv(), Err(mpsc::TryRecvError::Empty)),
                "coordinator must retain one request/reply in flight"
            );
            let BuildReply::Background(old_reply) = old.reply else {
                panic!("background build expected")
            };
            old_reply
                .send((Ok(BuildOutcome::DroppedStale), "cold"))
                .unwrap();

            let latest = req_rx.recv().expect("latest-parent request");
            seen_tx
                .send((latest.intent.expected_parent, latest.mode))
                .unwrap();
            let BuildReply::Background(latest_reply) = latest.reply else {
                panic!("background build expected")
            };
            latest_reply
                .send((
                    Ok(BuildOutcome::Published {
                        timings: Default::default(),
                        template_seq: 0,
                    }),
                    "advanced",
                ))
                .unwrap();
            assert!(
                req_rx.recv().is_err(),
                "shutdown must close the worker channel"
            );
        });
        let (intent_tx, intent_rx) = watch::channel(None);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let task = tokio::spawn(run_mining_engine(
            handle.clone(),
            req_tx,
            intent_rx,
            cancel_rx,
            Default::default(),
        ));
        let intent_for = |seed: u8| {
            let mut intent = minimal_intent(ergo_mempool::MempoolReadSnapshot::empty());
            intent.expected_parent = [seed; 32];
            intent.expected_height = u32::from(seed);
            intent.reason = ergo_mining::engine::BuildReason::Tip;
            intent
        };
        handle.set_best_tip(ergo_mining::engine::BestTip {
            parent_id: [1; 32],
            chain_seq: 1,
            synced: true,
        });
        intent_tx.send(Some(intent_for(1))).unwrap();
        let seen = tokio::time::timeout(Duration::from_secs(2), seen_rx.recv())
            .await
            .unwrap();
        assert_eq!(seen, Some(([1; 32], BuildMode::Minimal)));

        // While the worker still owes its old reply, two tip intents collapse
        // to the newest parent. No second request may be sent before that reply.
        intent_tx.send(Some(intent_for(2))).unwrap();
        handle.set_best_tip(ergo_mining::engine::BestTip {
            parent_id: [3; 32],
            chain_seq: 3,
            synced: true,
        });
        intent_tx.send(Some(intent_for(3))).unwrap();
        release_tx.send(()).unwrap();
        let seen = tokio::time::timeout(Duration::from_secs(2), seen_rx.recv())
            .await
            .unwrap();
        assert_eq!(seen, Some(([3; 32], BuildMode::Minimal)));
        cancel_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn empty_minimal_build_is_followed_by_a_full_build() {
        let handle = plain_handle();
        let (req_tx, req_rx) = mpsc::channel::<BuildRequest>();
        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::unbounded_channel();
        let worker = std::thread::spawn(move || {
            // Every build finds nothing to mine (no emission tx, empty pool).
            while let Ok(request) = req_rx.recv() {
                seen_tx.send(request.mode).unwrap();
                let BuildReply::Background(reply) = request.reply else {
                    panic!("background build expected")
                };
                reply
                    .send((Ok(BuildOutcome::NothingToMine), "cold"))
                    .unwrap();
            }
        });
        let (intent_tx, intent_rx) = watch::channel(None);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let task = tokio::spawn(run_mining_engine(
            handle.clone(),
            req_tx,
            intent_rx,
            cancel_rx,
            Default::default(),
        ));
        let mut intent = minimal_intent(ergo_mempool::MempoolReadSnapshot::empty());
        intent.expected_parent = [7; 32];
        intent.reason = ergo_mining::engine::BuildReason::Tip;
        intent_tx.send(Some(intent.clone())).unwrap();
        macro_rules! next_mode {
            () => {
                tokio::time::timeout(Duration::from_secs(2), seen_rx.recv())
                    .await
                    .unwrap()
            };
        }
        assert_eq!(next_mode!(), Some(BuildMode::Minimal));
        assert_eq!(next_mode!(), Some(BuildMode::Full));
        // A later intent for the same parent (pool change) builds Full directly.
        intent.reason = ergo_mining::engine::BuildReason::MempoolRefresh;
        intent_tx.send(Some(intent)).unwrap();
        assert_eq!(next_mode!(), Some(BuildMode::Full));
        cancel_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn a_commit_during_a_build_ends_the_wait_for_the_parent_block() {
        let (req_tx, req_rx) = mpsc::channel::<BuildRequest>();
        let commits = Arc::new(Notify::new());
        let committed = commits.clone();
        let rounds = MAX_VIS_RETRIES - 1;
        let worker = std::thread::spawn(move || {
            let mut builds = 0;
            while let Ok(request) = req_rx.recv() {
                let BuildReply::Background(reply) = request.reply else {
                    panic!("background build expected")
                };
                builds += 1;
                let outcome = if builds <= rounds {
                    // The block lands after the build looked for it.
                    committed.notify_waiters();
                    BuildOutcome::TipNotVisible
                } else {
                    BuildOutcome::IntentSuperseded
                };
                reply.send((Ok(outcome), "cold")).unwrap();
            }
            builds
        });
        let mut intent = minimal_intent(ergo_mempool::MempoolReadSnapshot::empty());
        intent.reason = ergo_mining::engine::BuildReason::Tip;
        let (intent_tx, intent_rx) = watch::channel(None);
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let started = Instant::now();
        intent_tx.send(Some(intent)).unwrap();
        // The engine ends with its intents.
        drop(intent_tx);
        run_mining_engine(plain_handle(), req_tx, intent_rx, cancel_rx, commits).await;
        let elapsed = started.elapsed();
        assert_eq!(worker.join().unwrap(), rounds + 1);
        assert!(elapsed < VIS_BACKOFF * rounds, "{elapsed:?}");
    }

    // ----- error paths -----

    #[test]
    fn page_fetch_error_first_page_degrades_to_empty() {
        let fetches = Cell::new(0);
        let fetch = |_after: Option<RentRowKey>,
                     _lim: u32|
         -> Result<Vec<StorageRentEligibleDto>, &'static str> {
            fetches.set(fetches.get() + 1);
            Err("indexer read failed")
        };
        let out = page_rent_boxes(fetch, resolver(&[1, 2, 3]), 4);
        assert!(out.is_empty());
        assert_eq!(fetches.get(), 1);
    }

    #[test]
    fn page_fetch_error_second_page_degrades_whole_to_empty() {
        // Page 1 resolves boxes, then page 2 errors. The contract is
        // all-or-nothing: a mid-scan error discards even the already-resolved
        // page-1 boxes rather than serving an inconsistent partial set.
        let rows = [row(1), row(2), row(3), row(4)]; // full first page (cap 4)
        let fetches = Cell::new(0);
        let map: HashMap<Digest32, ErgoBox> = [1u8, 2, 3]
            .iter()
            .map(|&s| (id(s), box_with_seed(s)))
            .collect();
        let fetch = |after: Option<RentRowKey>,
                     limit: u32|
         -> Result<Vec<StorageRentEligibleDto>, &'static str> {
            fetches.set(fetches.get() + 1);
            if after.is_none() {
                let end = (limit as usize).min(rows.len());
                Ok(rows[..end].to_vec())
            } else {
                Err("indexer read failed on page 2")
            }
        };
        // Only 3 of the 4 page-1 rows are live, so page 1 does not fill the
        // cap → a second fetch is attempted and errors.
        let out = page_rent_boxes(fetch, move |q: &Digest32| map.get(q).cloned(), 4);
        assert!(
            out.is_empty(),
            "mid-scan error degrades the whole resolution"
        );
        assert_eq!(fetches.get(), 2);
    }
}
