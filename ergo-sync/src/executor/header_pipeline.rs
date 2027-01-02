//! Header validation pipeline for [`SyncExecutor`].
//!
//! Single-header and batched (rayon Phase 1 + sequential Phase 2)
//! validation paths, the orphan-header buffer (headers whose parent
//! has not arrived yet) with its drain/cap/parent-walk machinery, and
//! the recent-header window maintenance.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use ergo_p2p::extensions::{MAX_HEADER_BYTES, MAX_HEADER_COUNT};
use ergo_p2p::peer::{PeerId, Penalty};
use ergo_primitives::reader::VlqReader;
use ergo_ser::header::{read_header, serialize_header};
use ergo_ser::modifier_id::ExpectedSections;
use ergo_state::{ChainStateRead, HeaderSectionStore};
use ergo_validation::header::HeaderValidationError;
use rayon::prelude::*;
use tracing::{debug, info, warn};

use crate::coordinator::{Action, SyncCoordinator};
use crate::header_proc::{self, HeaderProcessError, ProcessedHeader};

use super::{SyncExecutor, LAST_HEADERS_WINDOW};

/// Outcome of a solicited range. Only a complete, nonempty page can drive
/// another request directly. The caller resumes from the store's selected
/// tip, which may have advanced further while draining earlier orphans.
#[derive(Default)]
pub struct HeaderRangeResult {
    /// Headers validated and persisted from this page, excluding orphans.
    pub accepted: usize,
    pub complete: bool,
    /// Ordinary section requests, orphan recovery and peer penalties.
    pub actions: Vec<Action>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BatchKind {
    Modifiers,
    Contiguous,
}

type HeaderInput = (PeerId, [u8; 32], Vec<u8>);

/// Check the whole page before spending any proof-of-work budget. Unlike
/// independent code-33 modifiers, a range has a canonical encoding and a
/// required wire order. Its IDs are implicit in the bytes.
fn checked_successors(
    peer: PeerId,
    mut parent: [u8; 32],
    mut height: u32,
    headers: Vec<Vec<u8>>,
) -> Option<Vec<HeaderInput>> {
    if headers.len() > usize::from(MAX_HEADER_COUNT) {
        return None;
    }
    let mut seen = HashSet::with_capacity(headers.len() + 1);
    seen.insert(parent);
    let mut inputs = Vec::with_capacity(headers.len());
    for bytes in headers {
        if !(1..=MAX_HEADER_BYTES).contains(&bytes.len()) {
            return None;
        }
        let header = read_header(&mut VlqReader::new(&bytes)).ok()?;
        height = height.checked_add(1)?;
        if header.parent_id.as_bytes() != &parent || header.height != height {
            return None;
        }
        let (canonical, id) = serialize_header(&header).ok()?;
        if bytes != canonical || !seen.insert(*id.as_bytes()) {
            return None;
        }
        parent = *id.as_bytes();
        inputs.push((peer, parent, bytes));
    }
    Some(inputs)
}

/// Cap on total buffered orphan headers. Sized for Step D's
/// anchor-spacing scheduler: with `ANCHOR_SPACING = 4_000` and
/// `MAX_ANCHOR_AHEAD = 60_000`, up to ~14 peers can hold
/// concurrent disjoint anchor claims — each shipping a 400-ID
/// response. Actual buffered-header span is bounded by the
/// lookahead window (60_000 headers) so 100_000 leaves
/// comfortable headroom for slow-peer arrivals plus
/// request_orphan_root_parents fetches. Memory: 100_000 ×
/// ~1.5 KB (bytes + cached PreValidated) ≈ 150 MB. Acceptable
/// against the spec §4 "~448 MB total" budget — the orphan
/// buffer is the temporary IBD overflow, not steady-state state.
pub(crate) const ORPHAN_HEADER_LIMIT: usize = 100_000;
/// Headers kept per height before further ones that are not a new best header
/// are left out.
pub(crate) const HEADERS_PER_HEIGHT: usize = 32;
/// The same for a header from a peer this node dialed.
pub(crate) const HEADERS_PER_HEIGHT_DIALED: usize = 2 * HEADERS_PER_HEIGHT;
/// During IBD, ignore orphan headers too far ahead of `best_header`.
///
/// Bumped from 30_000 → 60_000 with Step D's anchor-spacing
/// scheduler. Spacing concurrent peer assignments by
/// `ANCHOR_SPACING = 4_000` means a 60_000-deep window holds
/// 60_000 / 4_000 = 15 concurrent disjoint slices — the maximum
/// pipeline width before slow-peer responses get dropped. Slow
/// anchored responses (5s+ RTT variance) need this depth so their
/// 400-ID slice still lands inside the buffer even after faster
/// peers have advanced tip several thousand headers. Live-tip
/// far-ahead announces (hundreds of thousands ahead) still drop.
pub(crate) const ORPHAN_HEADER_IBD_LOOKAHEAD: u32 = 60_000;

/// Minimum spacing between single-header orphan-root parent-walks. The walk is
/// an O(orphan-buffer) scan; the ParentNotFound path fires it per buffered
/// orphan, so under an orphan flood it would be quadratic. Throttling to once
/// per second bounds the scan cost while the batch drain path and reciprocal
/// SyncInfo keep surfacing genuinely missing parents.
pub(crate) const ORPHAN_ROOT_WALK_MIN_INTERVAL: Duration = Duration::from_secs(1);

fn is_local_header_failure(error: &HeaderProcessError) -> bool {
    error.is_local_failure()
}

fn refuse_local_header_failure(error: &HeaderProcessError) {
    if is_local_header_failure(error) {
        // A batch may already have changed its in-memory selection. Match
        // the flush-failure contract: stop, retain the diagnostic, and recover
        // from the atomic persisted state on restart; never charge a peer.
        panic!("local header processing failure is fatal: {error}");
    }
}

fn report_header_failure(
    store: &ergo_state::StateBackendKind,
    peer: PeerId,
    operation: &'static str,
    error: &HeaderProcessError,
) {
    if let HeaderProcessError::Storage(state_error) = error {
        super::report_sync_storage_failure(store, "header_pipeline", operation, state_error);
        return;
    }

    let diagnostics = ergo_state::storage_observability::ErrorDiagnostics::from_error(error);
    warn!(
        event = "sync_header_validation_failed",
        subsystem = "sync",
        component = "header_pipeline",
        operation,
        peer = %peer,
        error = %diagnostics.display,
        error_debug = %diagnostics.debug,
        error_chain = %diagnostics.chain,
        "header validation failed",
    );
}

fn report_header_flush_failure(
    store: &ergo_state::StateBackendKind,
    operation: &'static str,
    error: &ergo_state::store::StateError,
) {
    super::report_sync_storage_failure(store, "header_pipeline", operation, error);
}

/// Whether the header declares another difficulty than its ancestors ask for.
fn is_wrong_difficulty(error: &HeaderProcessError) -> bool {
    matches!(
        error,
        HeaderProcessError::Validation(HeaderValidationError::Difficulty(
            ergo_crypto::pow::DifficultyError::NbitsMismatch { .. }
        ))
    )
}

/// Forget a valid header that was not stored, so that it can be taken later.
fn leave_out_header(
    coordinator: &mut SyncCoordinator,
    peer: PeerId,
    header_id: &[u8; 32],
    height: u32,
    stored: usize,
) {
    coordinator.forget_received_modifier(header_id);
    tracing::debug!(
        height,
        stored,
        header_id = %hex::encode(header_id),
        peer = %peer,
        "header not stored: enough others at its height",
    );
}

/// Whether the best header before a header batch is no longer on the best
/// chain after it, meaning the batch switched branches.
fn previous_best_left_chain(
    store: &ergo_state::StateBackendKind,
    (id, height): ([u8; 32], u32),
) -> bool {
    use ergo_state::HeaderSectionStore;
    store.chain_state_meta().best_header_id != id
        && store.get_header_id_at_height(height).ok().flatten() != Some(id)
}

impl SyncExecutor {
    /// Run the full single-header validation pipeline for an
    /// out-of-band local header (e.g. the §12 `POST /blocks`
    /// sendMinedBlock path) without going through
    /// `Action::ValidateHeader` / `coordinator::on_header_validated`
    /// — those emit per-peer `delivery.request` / `SendToPeer` for
    /// the submitting peer, but a locally-injected header has no peer.
    ///
    /// Equivalent to the success path of `handle_validate_header`:
    /// PoW verify + chain linkage + persist + push into the
    /// recent-header cache + `recently_installed` registration +
    /// orphan-drain pass. The last two matter because orphan headers
    /// previously buffered against this header as parent will only
    /// drain if `recently_installed` knows we just installed it
    /// (`drain_orphans:1589`).
    ///
    /// Returns `(ProcessedHeader, drain_actions)`. The caller MUST
    /// flush `drain_actions` — they are NOT cosmetic; `drain_orphans`
    /// calls `coordinator::on_header_validated` for any orphan that
    /// just unblocked, which registers section downloads
    /// (`delivery.request`) AND emits
    /// `Action::SendToPeer(RequestModifier, …)` for real peers.
    /// Discarding those leaves entries in the delivery tracker for
    /// requests that were never actually sent, leading to false
    /// non-delivery penalties on the affected peers.
    ///
    /// Errors mirror `process_header_cfg` exactly — caller maps to
    /// its own transport-layer error vocabulary.
    pub fn process_local_header(
        &mut self,
        store: &mut ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        header_bytes: &[u8],
        now: Instant,
    ) -> Result<(ProcessedHeader, Vec<Action>), HeaderProcessError> {
        self.process_local(store, coordinator, header_bytes, None, now)
    }

    /// Store the validated local header and all its sections together
    /// before updating the header cache or waking dependent orphans.
    pub fn process_local_block(
        &mut self,
        store: &mut ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        header_bytes: &[u8],
        sections: &[ergo_state::SectionRef<'_>],
        now: Instant,
    ) -> Result<(ProcessedHeader, Vec<Action>), HeaderProcessError> {
        self.process_local(store, coordinator, header_bytes, Some(sections), now)
    }

    fn process_local(
        &mut self,
        store: &mut ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        header_bytes: &[u8],
        sections: Option<&[ergo_state::SectionRef<'_>]>,
        now: Instant,
    ) -> Result<(ProcessedHeader, Vec<Action>), HeaderProcessError> {
        // Header-pipeline telemetry — mirror the single-header path
        // at `handle_validate_header:769-804` so `/metrics`
        // `ergo_node_header_pow_*` / `_headers_total` /
        // `_header_finalize_*` reflect locally-submitted headers too.
        let t_pow = Instant::now();
        let pre_result = header_proc::pre_validate_header(header_bytes);
        let pow_ns = t_pow.elapsed().as_nanos() as u64;
        self.header_perf.add_pow_wall(pow_ns);
        self.header_perf.add_pow_cpu(pow_ns);
        self.header_perf.add_headers(1);
        let pre = pre_result?;

        // A new best whose parent is not the previous best is a branch switch;
        // only then can pending entries fall off the best chain.
        let previous_best = store.chain_state_meta().best_header_id;
        let t_fin = Instant::now();
        let finalize_result = header_proc::prepare_header(
            store,
            pre,
            header_bytes,
            &self.chain_config,
            self.header_checkpoint,
            self.genesis_id,
            None,
        )
        .and_then(|prepared| {
            let id = &prepared.header.header_id;
            let best = prepared.new_best();
            if let Some(sections) = sections {
                store.store_submitted_block(id, &prepared.bytes, &prepared.meta, best, sections)?;
            } else {
                store.store_validated_header(id, &prepared.bytes, &prepared.meta, best)?;
            }
            Ok(prepared.header)
        });
        self.header_perf
            .add_finalize(t_fin.elapsed().as_nanos() as u64);
        let processed = finalize_result?;

        if processed.is_new_best && processed.parent_id != previous_best {
            coordinator.prune_pending_to_best_chain(store);
        }
        self.push_validated_header(&processed, header_bytes, store);
        let drain_actions = self.drain_orphans(store, coordinator, now);
        Ok((processed, drain_actions))
    }

    /// How many headers the height of `header_id` may have for it to be stored
    /// as well, or `None` when it is taken in any case because a header that
    /// builds on it is waiting.
    fn height_limit(
        &self,
        coordinator: &SyncCoordinator,
        peer: &PeerId,
        header_id: &[u8; 32],
    ) -> Option<usize> {
        if self.orphan_headers.contains_key(header_id) {
            None
        } else if coordinator.is_dialed(peer) {
            Some(HEADERS_PER_HEIGHT_DIALED)
        } else {
            Some(HEADERS_PER_HEIGHT)
        }
    }

    pub(super) fn handle_validate_header(
        &mut self,
        peer: PeerId,
        modifier_id: &[u8; 32],
        header_bytes: &[u8],
        store: &mut ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        now: Instant,
    ) -> Vec<Action> {
        // Single-header path: PoW wall == CPU (one thread). Persist is
        // included in finalize_ns here because store_validated_header
        // happens inside finalize_header on the non-batched path.
        let t_pow = Instant::now();
        let pre = match header_proc::pre_validate_header(header_bytes) {
            Ok(pre) => pre,
            Err(e) => {
                let pow_ns = t_pow.elapsed().as_nanos() as u64;
                self.header_perf.add_pow_wall(pow_ns);
                self.header_perf.add_pow_cpu(pow_ns);
                self.header_perf.add_headers(1);
                report_header_failure(store, peer, "pre_validate_header", &e);
                coordinator.forget_received_modifier(modifier_id);
                return vec![Action::Penalize {
                    peer,
                    penalty: Penalty::Misbehavior,
                }];
            }
        };
        let pow_ns = t_pow.elapsed().as_nanos() as u64;
        self.header_perf.add_pow_wall(pow_ns);
        self.header_perf.add_pow_cpu(pow_ns);
        self.header_perf.add_headers(1);

        let header_id = *pre.header_id();
        let header_height = pre.height();
        // Clone before finalize consumes pre — if finalize returns
        // ParentNotFound we use the clone to seed the orphan buffer
        // with a cached PoW proof, so retries skip Phase 1 entirely.
        // Cheap clone (PreValidatedHeader is ~hundreds of bytes).
        let pre_for_buffer = pre.clone();

        // A new best whose parent is not the previous best is a branch switch;
        // only then can pending entries fall off the best chain.
        let previous_best = store.chain_state_meta().best_header_id;
        let height_limit = self.height_limit(coordinator, &peer, &header_id);
        let t_fin = Instant::now();
        let finalize_result = header_proc::finalize_header_within(
            store,
            pre,
            header_bytes,
            &self.chain_config,
            self.header_checkpoint,
            self.genesis_id,
            height_limit,
        );
        self.header_perf
            .add_finalize(t_fin.elapsed().as_nanos() as u64);
        match finalize_result {
            Ok(processed) => {
                let expected = ExpectedSections::from_header(
                    &processed.header_id,
                    &processed.transactions_root,
                    &processed.extension_root,
                    &processed.ad_proofs_root,
                );
                let mut followup = coordinator.on_header_validated(
                    peer,
                    processed.header_id,
                    processed.height,
                    processed.header.timestamp,
                    expected,
                    processed.is_new_best,
                    now,
                );
                if processed.is_new_best && processed.parent_id != previous_best {
                    coordinator.prune_pending_to_best_chain(store);
                }
                self.push_validated_header(&processed, header_bytes, store);

                // Drain orphan buffer — each success may unlock more orphans.
                followup.extend(self.drain_orphans(store, coordinator, now));

                followup
            }
            Err(HeaderProcessError::AlreadyKnown { .. }) => Vec::new(),
            Err(HeaderProcessError::HeightFull { height, stored }) => {
                leave_out_header(coordinator, peer, &header_id, height, stored);
                Vec::new()
            }
            Err(HeaderProcessError::ParentNotFound { .. }) => {
                if !self.buffer_or_defer_orphan_header(
                    peer,
                    pre_for_buffer,
                    header_bytes.to_vec(),
                    header_id,
                    header_height,
                    store,
                    coordinator,
                ) {
                    return Vec::new();
                }
                // Single-header path on ParentNotFound: nothing was
                // installed, so the orphan buffer can't have any new
                // unlocks. Skip the full drain — calling it would
                // re-finalize the entire 100k-cap buffer for nothing
                // (the dominant CPU cost observed at Step C+D
                // fanout — `orphan_n=800k+` per perf-hdr line). Emit the
                // parent-walk requests (throttled — the walk is an
                // O(buffer) scan and must not run per buffered orphan) so
                // peers ship us the missing parent for the fork-stitch case.
                self.request_orphan_root_parents_throttled(store, coordinator, now)
            }
            Err(HeaderProcessError::EpochContextIncomplete {
                height, missing_id, ..
            }) => {
                // An ancestor the difficulty recalculation reads is not
                // stored. Not peer misbehavior: buffer the header, ask for
                // the ancestor, retry once it arrives.
                if self.buffer_context_blocked_header(
                    peer,
                    pre_for_buffer,
                    header_bytes.to_vec(),
                    height,
                    missing_id,
                    store,
                    coordinator,
                ) {
                    self.request_orphan_root_parents_throttled(store, coordinator, now)
                } else {
                    Vec::new()
                }
            }
            Err(e) => {
                report_header_failure(store, peer, "finalize_header", &e);
                refuse_local_header_failure(&e);
                coordinator.forget_received_modifier(modifier_id);
                vec![Action::Penalize {
                    peer,
                    penalty: Penalty::Misbehavior,
                }]
            }
        }
    }

    /// Import one (4,1) reply after the node matched the socket, tag and
    /// request limit. The tag owns the page, so no individual header needs
    /// a fabricated legacy request. A normal sync or reorg that won the
    /// race makes this page stale before any PoW work.
    pub fn import_header_range(
        &mut self,
        peer: PeerId,
        after: [u8; 32],
        headers: Vec<Vec<u8>>,
        store: &mut ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        now: Instant,
    ) -> HeaderRangeResult {
        let chain = store.chain_state_meta();
        if headers.is_empty() || chain.best_header_height == 0 || chain.best_header_id != after {
            return HeaderRangeResult::default();
        }
        let Some(inputs) = checked_successors(peer, after, chain.best_header_height, headers)
        else {
            return HeaderRangeResult {
                actions: vec![Action::Penalize {
                    peer,
                    penalty: Penalty::Misbehavior,
                }],
                ..Default::default()
            };
        };
        self.validate_batch(BatchKind::Contiguous, inputs, store, coordinator, now)
    }

    /// Batch-validate a set of headers using two-phase processing:
    /// Phase 1 (rayon parallel): parse + PoW verify
    /// Phase 2 (sequential): chain linkage + atomic persist
    /// Single orphan drain at the end covers all newly stored headers.
    pub(super) fn batch_validate_headers(
        &mut self,
        headers: Vec<(PeerId, [u8; 32], Vec<u8>)>,
        store: &mut ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        now: Instant,
    ) -> Vec<Action> {
        // Single header: skip rayon overhead, use direct path
        if headers.len() == 1 {
            let (peer, modifier_id, bytes) = headers.into_iter().next().unwrap();
            return self.handle_validate_header(
                peer,
                &modifier_id,
                &bytes,
                store,
                coordinator,
                now,
            );
        }

        self.validate_batch(BatchKind::Modifiers, headers, store, coordinator, now)
            .actions
    }

    fn validate_batch(
        &mut self,
        kind: BatchKind,
        headers: Vec<HeaderInput>,
        store: &mut ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        now: Instant,
    ) -> HeaderRangeResult {
        let contiguous = kind == BatchKind::Contiguous;
        // Phase 1: parallel pre-validation (parse + PoW)
        let config = self.chain_config.clone();
        let checkpoint = self.header_checkpoint;
        let genesis_id = self.genesis_id;
        let batch_len = headers.len() as u64;
        // Per-header CPU time accumulator. Captured by reference inside the
        // rayon closure so each worker thread can fetch_add its own work
        // without contending on `self.header_perf` (which would also fail
        // the Send check on `&mut self`).
        let pow_cpu_acc = std::sync::atomic::AtomicU64::new(0);
        let t_pow_wall = Instant::now();
        let mut pre_validated: Vec<_> = headers
            .into_par_iter()
            .map(|(peer, modifier_id, bytes)| {
                let t = Instant::now();
                let result = header_proc::pre_validate_header(&bytes);
                pow_cpu_acc.fetch_add(
                    t.elapsed().as_nanos() as u64,
                    std::sync::atomic::Ordering::Relaxed,
                );
                (peer, modifier_id, bytes, result)
            })
            .collect();
        self.header_perf
            .add_pow_wall(t_pow_wall.elapsed().as_nanos() as u64);
        self.header_perf
            .add_pow_cpu(pow_cpu_acc.load(std::sync::atomic::Ordering::Relaxed));
        self.header_perf.add_headers(batch_len);

        // Topological order: sort by height ascending so parents precede
        // children during sequential finalize. Scala's `continuationIdsV2`
        // is documented as oldest-first, but `sendExtension`'s `groupBy`
        // does not preserve wire order, and we have seen real peers ship
        // Inv batches newest-first. Without this sort, every ParentNotFound
        // ends up in the orphan buffer whose own drain can't resolve
        // self-contained chains — progress stalls hard. Parse/PoW errors
        // bubble to the end (u32::MAX) so they don't contaminate ordering.
        // Ranges are already ordered. Keep a failed PoW in its original
        // position, so the whole suffix can be dropped on the first error.
        if !contiguous {
            pre_validated.sort_by_key(|(_, _, _, result)| {
                result
                    .as_ref()
                    .map(|pre| pre.header().height)
                    .unwrap_or(u32::MAX)
            });
        }

        // Phase 2: sequential finalization (chain linkage + deferred persist)
        // Batch mode: store writes go to in-memory buffer, flushed to one
        // redb transaction at the end. Parent lookups hit the buffer first.
        let previous = store.chain_state_meta();
        let previous_best = (previous.best_header_id, previous.best_header_height);
        store.begin_header_batch();
        let t_fin = Instant::now();
        let mut actions = Vec::new();
        let mut accepted = 0;
        let mut complete = false;
        // A block that another one in this batch builds on is always kept.
        let batch_parents: HashSet<[u8; 32]> = pre_validated
            .iter()
            .filter_map(|(_, _, _, result)| Some(result.as_ref().ok()?.parent_id()))
            .collect();
        for (peer, modifier_id, bytes, result) in pre_validated {
            match result {
                Ok(pre) => {
                    let header_id = *pre.header_id();
                    let header_height = pre.height();
                    // Only independent modifiers can outlive a missing parent.
                    let pre_for_buffer = (!contiguous).then(|| pre.clone());
                    let height_limit = self
                        .height_limit(coordinator, &peer, &header_id)
                        .filter(|_| !batch_parents.contains(&header_id));
                    match header_proc::finalize_header_within(
                        store,
                        pre,
                        &bytes,
                        &config,
                        checkpoint,
                        genesis_id,
                        height_limit,
                    ) {
                        Ok(processed) => {
                            if contiguous {
                                coordinator.note_validated_range_header(&header_id, now);
                            }
                            accepted += 1;
                            let expected = ExpectedSections::from_header(
                                &processed.header_id,
                                &processed.transactions_root,
                                &processed.extension_root,
                                &processed.ad_proofs_root,
                            );
                            let followup = coordinator.on_header_validated(
                                peer,
                                processed.header_id,
                                processed.height,
                                processed.header.timestamp,
                                expected,
                                processed.is_new_best,
                                now,
                            );
                            actions.extend(followup);
                            self.push_validated_header(&processed, &bytes, store);
                            if contiguous {
                                if !processed.is_new_best {
                                    break;
                                }
                                complete = accepted as u64 == batch_len;
                            }
                        }
                        Err(
                            HeaderProcessError::AlreadyKnown { .. }
                            | HeaderProcessError::HeightFull { .. },
                        ) if contiguous => break,
                        Err(HeaderProcessError::AlreadyKnown { .. }) => {}
                        Err(HeaderProcessError::HeightFull { height, stored }) => {
                            leave_out_header(coordinator, peer, &header_id, height, stored);
                        }
                        Err(HeaderProcessError::ParentNotFound { .. }) => {
                            let Some(pre_for_buffer) = pre_for_buffer else {
                                break;
                            };
                            self.buffer_or_defer_orphan_header(
                                peer,
                                pre_for_buffer,
                                bytes,
                                header_id,
                                header_height,
                                store,
                                coordinator,
                            );
                        }
                        Err(HeaderProcessError::EpochContextIncomplete {
                            height,
                            missing_id,
                            ..
                        }) => {
                            // A sparse local context gap ends a page without
                            // penalty. Legacy sync can recover the ancestor.
                            let Some(pre_for_buffer) = pre_for_buffer else {
                                break;
                            };
                            self.buffer_context_blocked_header(
                                peer,
                                pre_for_buffer,
                                bytes,
                                height,
                                missing_id,
                                store,
                                coordinator,
                            );
                        }
                        Err(e) => {
                            report_header_failure(store, peer, "finalize_header_batch", &e);
                            refuse_local_header_failure(&e);
                            actions.push(Action::Penalize {
                                peer,
                                penalty: Penalty::Misbehavior,
                            });
                            if contiguous {
                                break;
                            }
                            coordinator.forget_received_modifier(&modifier_id);
                        }
                    }
                }
                Err(e) => {
                    report_header_failure(store, peer, "pre_validate_header_batch", &e);
                    actions.push(Action::Penalize {
                        peer,
                        penalty: Penalty::Misbehavior,
                    });
                    if contiguous {
                        break;
                    }
                    coordinator.forget_received_modifier(&modifier_id);
                }
            }
        }
        self.header_perf
            .add_finalize(t_fin.elapsed().as_nanos() as u64);
        // Flush all validated headers to redb in one transaction.
        // Panic on failure: chain_state was already updated in-memory during
        // the batch. Continuing with a desynced in-memory/DB state is worse
        // than crashing. On restart, redb is consistent and we re-sync.
        let t_flush = Instant::now();
        if let Err(error) = store.flush_header_batch() {
            report_header_flush_failure(store, "flush_header_batch", &error);
            panic!("header batch flush failed — redb write error is fatal: {error}");
        }
        self.header_perf
            .add_flush(t_flush.elapsed().as_nanos() as u64);
        // Best-chain index reads reflect the new selection only after flush.
        // Pending entries can only fall off the best chain when the previous
        // best header left it (a branch switch), not on a plain extension.
        if previous_best_left_chain(store, previous_best) {
            coordinator.prune_pending_to_best_chain(store);
        }

        // Single orphan drain covers all newly stored headers
        if !contiguous || accepted > 0 {
            actions.extend(self.drain_orphans(store, coordinator, now));
        }
        HeaderRangeResult {
            accepted,
            complete,
            actions,
        }
    }

    /// Try to process buffered orphan headers — single pass, no PoW.
    ///
    /// PoW is paid once at insertion (the cached `PreValidatedHeader`
    /// rides along in the buffer), so this drain only does the
    /// height-sorted finalize: try `finalize_header` for each in
    /// order, re-buffer the still-orphaned ones with their cached
    /// `PreValidatedHeader` intact. Cascade ("installing parent X
    /// unlocks child Y") happens naturally inside the loop because
    /// `finalize_header` consults the live `store`.
    ///
    /// Cost: `O(N × finalize_cost)`, no PoW. Re-PoW'ing the residual
    /// buffer (10k entries × 1k+ flushes/min) would dominate CPU and
    /// starve mainline throughput.
    fn drain_orphans(
        &mut self,
        store: &mut ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        now: Instant,
    ) -> Vec<Action> {
        let mut all_actions = Vec::new();

        // Immediate-parent arrivals unblock parent orphans. Any new header
        // may also supply an older retarget ancestor for a context-blocked
        // header. Take those retry keys once; rebuffering during this drain
        // defers the next context retry until a later progress event.
        let newly_installed = std::mem::take(&mut self.recently_installed);
        if self.orphan_headers.is_empty() {
            return all_actions;
        }

        // Pull only the orphans whose parent is in the just-installed
        // set. The buffer is keyed by parent_id, so this is O(|newly_installed|)
        // hashmap lookups instead of O(|buffer|) scans. Later cascade
        // steps pull children directly onto the work queue.
        let mut work_queue: Vec<(PeerId, header_proc::PreValidatedHeader, Vec<u8>)> = Vec::new();
        let eligible = if self.context_retry_parents.is_empty() {
            newly_installed
        } else {
            self.orphan_retry_parents(&newly_installed)
        };
        for parent_id in eligible {
            if let Some(children) = self.orphan_headers.remove(&parent_id) {
                self.orphan_headers_len = self.orphan_headers_len.saturating_sub(children.len());
                work_queue.extend(children);
            }
        }
        if work_queue.is_empty() {
            self.cap_orphan_buffer_and_forget(coordinator);
            all_actions.extend(self.request_orphan_root_parents(store, coordinator, now));
            return all_actions;
        }

        // Topological order by height inside the work queue — same
        // reasoning as batch_validate_headers.
        work_queue.sort_by_key(|(_, pre, _)| std::cmp::Reverse(pre.height()));

        let orphan_count = work_queue.len() as u64;
        self.header_perf.add_orphan_headers(orphan_count);

        // Cascade: as we install, more children may become eligible
        // (their parent is in the new install set). Process via a
        // worklist that grows during the loop.
        //
        // Per spec §4 (Crash Safety) and §3 (Concurrency Model
        // "fixed-point drain"): the cascade is logically one chain
        // segment and MUST commit atomically. Wrap the loop in
        // `begin_header_batch()` / `flush_header_batch()` so all
        // cascaded `finalize_header` calls write to the in-memory
        // overlay, then flush as a single redb transaction at the
        // end. Without this, every cascaded header was its own redb
        // commit (~400μs each) — at 24k cascade length that's ~10s
        // of write churn blocking the action loop.
        let previous = store.chain_state_meta();
        let previous_best = (previous.best_header_id, previous.best_header_height);
        store.begin_header_batch();
        let config = self.chain_config.clone();
        let checkpoint = self.header_checkpoint;
        let genesis_id = self.genesis_id;
        let t_fin = Instant::now();
        while let Some((peer, pre, bytes)) = work_queue.pop() {
            let header_id = *pre.header_id();
            let header_height = pre.height();
            let pre_for_buffer = pre.clone();
            let height_limit = self.height_limit(coordinator, &peer, &header_id);
            match header_proc::finalize_header_within(
                store,
                pre,
                &bytes,
                &config,
                checkpoint,
                genesis_id,
                height_limit,
            ) {
                Ok(processed) => {
                    // Children waiting on THIS header are now eligible
                    // — pull them out of the buffer and onto the queue.
                    if let Some(children) = self.orphan_headers.remove(&processed.header_id) {
                        self.orphan_headers_len =
                            self.orphan_headers_len.saturating_sub(children.len());
                        work_queue.extend(children);
                        // Re-sort: pop() is LIFO, so later additions
                        // shouldn't reorder mid-stream — but the
                        // height-sort invariant is cheap to maintain.
                        work_queue.sort_by_key(|(_, pre, _)| std::cmp::Reverse(pre.height()));
                    }
                    let expected = ExpectedSections::from_header(
                        &processed.header_id,
                        &processed.transactions_root,
                        &processed.extension_root,
                        &processed.ad_proofs_root,
                    );
                    let followup = coordinator.on_header_validated(
                        peer,
                        processed.header_id,
                        processed.height,
                        processed.header.timestamp,
                        expected,
                        processed.is_new_best,
                        now,
                    );
                    all_actions.extend(followup);
                    self.push_validated_header(&processed, &bytes, store);
                }
                Err(HeaderProcessError::ParentNotFound { .. }) => {
                    // Defensive — the pre-filter said parent was
                    // installed, but finalize disagreed (e.g. a
                    // fork-choice race). Re-buffer with cached pre.
                    self.buffer_or_defer_orphan_header(
                        peer,
                        pre_for_buffer,
                        bytes,
                        header_id,
                        header_height,
                        store,
                        coordinator,
                    );
                }
                Err(HeaderProcessError::EpochContextIncomplete {
                    height, missing_id, ..
                }) => {
                    // Still blocked on retry: keep it, or the boundary header
                    // would be lost for good.
                    self.buffer_context_blocked_header(
                        peer,
                        pre_for_buffer,
                        bytes,
                        height,
                        missing_id,
                        store,
                        coordinator,
                    );
                }
                Err(
                    e @ (HeaderProcessError::CheckpointMismatch { .. }
                    | HeaderProcessError::GenesisIdMismatch { .. }),
                ) => {
                    // A checkpoint mismatch is peer misbehavior, not a
                    // transient gap — same as the single-header and
                    // batch paths' generic error arm (both fall through
                    // to a `Penalize` on any non-buffered error). Must be
                    // handled explicitly here because the orphan-drain
                    // catch-all below silently drops without penalizing:
                    // an orphan that gets re-finalized on drain and fails
                    // the configured checkpoint would otherwise escape
                    // penalty even though the identical header on the
                    // normal (non-orphan) path is penalized.
                    report_header_failure(store, peer, "finalize_header_orphan_drain", &e);
                    coordinator.forget_received_modifier(&header_id);
                    all_actions.push(Action::Penalize {
                        peer,
                        penalty: Penalty::Misbehavior,
                    });
                }
                Err(HeaderProcessError::AlreadyKnown { .. }) => {}
                Err(HeaderProcessError::HeightFull { height, stored }) => {
                    leave_out_header(coordinator, peer, &header_id, height, stored);
                }
                Err(e) => {
                    report_header_failure(store, peer, "finalize_header_orphan_drain", &e);
                    refuse_local_header_failure(&e);
                    coordinator.forget_received_modifier(&header_id);
                    // The other failures may depend on when the parent
                    // arrived.
                    if is_wrong_difficulty(&e) {
                        all_actions.push(Action::Penalize {
                            peer,
                            penalty: Penalty::Misbehavior,
                        });
                    }
                }
            }
        }
        self.header_perf
            .add_orphan_finalize(t_fin.elapsed().as_nanos() as u64);
        // Flush the cascade as a single redb transaction. Per spec
        // §4, a flush failure here means the in-memory state is
        // ahead of disk — same fatal class as the batch path's
        // flush at line ~1247. Match that behaviour: panic so a
        // fresh restart re-syncs from a consistent on-disk state.
        if let Err(error) = store.flush_header_batch() {
            report_header_flush_failure(store, "flush_orphan_header_batch", &error);
            panic!("orphan drain flush_header_batch failed — redb write error is fatal: {error}");
        }
        // Best-chain index reads reflect the new selection only after flush.
        // Pending entries can only fall off the best chain when the previous
        // best header left it (a branch switch), not on a plain extension.
        if previous_best_left_chain(store, previous_best) {
            coordinator.prune_pending_to_best_chain(store);
        }
        self.cap_orphan_buffer_and_forget(coordinator);

        // Parent-walk: if the buffer is still non-empty after drain, the
        // chain bottoms out at a header we don't have yet. Ask peers for
        // those missing parents so the chain can stitch backward until it
        // meets our store. Once the common ancestor is reached, cumulative-
        // score fork-choice in `finalize_header` + `store.store_validated_header`
        // handles the reorg atomically (best_header_id switch + HEADER_CHAIN_INDEX
        // rewrite). No manual rollback needed because best_full_block_height
        // is gated separately from best_header_height.
        all_actions.extend(self.request_orphan_root_parents(store, coordinator, now));
        all_actions
    }

    pub(super) fn orphan_retry_parents(
        &mut self,
        newly_installed: &HashSet<[u8; 32]>,
    ) -> HashSet<[u8; 32]> {
        let mut eligible = newly_installed.clone();
        if !newly_installed.is_empty() {
            eligible.extend(std::mem::take(&mut self.context_retry_parents).into_keys());
        }
        eligible
    }

    /// Buffer a header whose difficulty context is not stored and remember
    /// the ancestor to ask peers for. Warns once per header, not per retry.
    /// Returns whether the header was kept.
    #[allow(clippy::too_many_arguments)]
    fn buffer_context_blocked_header(
        &mut self,
        peer: PeerId,
        pre: header_proc::PreValidatedHeader,
        bytes: Vec<u8>,
        height: u32,
        missing_id: Option<[u8; 32]>,
        store: &ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
    ) -> bool {
        let header_id = *pre.header_id();
        let parent_id = pre.parent_id();
        if !self.buffer_or_defer_orphan_header(
            peer,
            pre,
            bytes,
            header_id,
            height,
            store,
            coordinator,
        ) {
            return false;
        }
        self.context_retry_parents.insert(parent_id, missing_id);
        if self.last_context_blocked.replace(header_id) != Some(header_id) {
            warn!(
                height,
                header_id = %hex::encode(header_id),
                missing_ancestor = %missing_id.map(hex::encode).unwrap_or_default(),
                peer = %peer,
                "header difficulty needs an ancestor this node has not stored; \
                 requesting it and holding the header (no peer penalty)",
            );
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn buffer_or_defer_orphan_header(
        &mut self,
        peer: PeerId,
        pre: header_proc::PreValidatedHeader,
        bytes: Vec<u8>,
        header_id: [u8; 32],
        height: u32,
        store: &ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
    ) -> bool {
        if self.should_buffer_orphan_header(height, store, coordinator) {
            // A linear chain has one child per missing parent. Avoid
            // reserving several prevalidated headers for each of them.
            let siblings = self
                .orphan_headers
                .entry(pre.parent_id())
                .or_insert_with(|| Vec::with_capacity(1));
            if siblings
                .iter()
                .any(|(_, held, _)| *held.header_id() == header_id)
            {
                return true; // already waiting; a second copy adds nothing
            }
            siblings.push((peer, pre, bytes));
            self.orphan_headers_len = self.orphan_headers_len.saturating_add(1);
            // Enforce the hard cap on the insertion path too. The single-header
            // ParentNotFound / EpochContextIncomplete branches reach here
            // without ever triggering the batch-drain cap, so an orphan flood
            // that never installs a header would otherwise grow the buffer
            // without bound. No-op below ORPHAN_HEADER_LIMIT.
            self.cap_orphan_buffer_and_forget(coordinator);
            return true;
        }

        coordinator.forget_received_modifier(&header_id);
        let best = store.chain_state_meta().best_header_height;
        // Expected during the first sync: peers announce headers of their tip.
        debug!(
            height,
            best_header_height = best,
            peer = %peer,
            "deferring far-ahead orphan header; not parent-walking during IBD",
        );
        false
    }

    fn should_buffer_orphan_header(
        &self,
        height: u32,
        store: &ergo_state::StateBackendKind,
        coordinator: &SyncCoordinator,
    ) -> bool {
        if coordinator.sync_state().headers_chain_synced() {
            return true;
        }
        let best = store.chain_state_meta().best_header_height;
        height <= best.saturating_add(ORPHAN_HEADER_IBD_LOOKAHEAD)
    }

    /// Drop entries to bring the buffer back to `ORPHAN_HEADER_LIMIT`,
    /// returning the header IDs evicted so the caller can
    /// `forget_received_modifier` them (otherwise the coordinator keeps them
    /// marked-received and they can never be re-requested once their parent
    /// chain reconnects). Eviction drops the HIGHEST-height entries — keeping
    /// the root side of orphan chains, whose parents reconnect first — rather
    /// than strict insertion order; the reconnectable-root rationale predates
    /// this change. No-op (empty vec) when already under the cap.
    #[must_use]
    pub(super) fn cap_orphan_buffer(&mut self) -> Vec<[u8; 32]> {
        if self.orphan_headers_len <= ORPHAN_HEADER_LIMIT {
            return Vec::new();
        }
        // Buffer is HashMap<parent_id, Vec<orphan>>. Cap by dropping
        // the highest-height ENTRIES — keep the root side of orphan
        // chains so once their parents reconnect, higher tips can
        // be re-fetched through normal SyncInfo/Inv flow.
        //
        // Collect all (height, parent_id, orphan_index) tuples, sort
        // descending by height, drop until under cap. O(N log N) on
        // overflow; only fires when buffer overflows.
        let overflow = self.orphan_headers_len - ORPHAN_HEADER_LIMIT;
        let mut by_height: Vec<(u32, [u8; 32], usize)> =
            Vec::with_capacity(self.orphan_headers_len);
        for (parent_id, children) in &self.orphan_headers {
            for (idx, (_, pre, _)) in children.iter().enumerate() {
                by_height.push((pre.height(), *parent_id, idx));
            }
        }
        // Highest first.
        by_height.sort_by_key(|(h, _, _)| std::cmp::Reverse(*h));
        // Drop indices in REVERSE order per parent_id so swap_remove
        // doesn't shift earlier indices.
        let to_drop: Vec<([u8; 32], usize)> = by_height
            .into_iter()
            .take(overflow)
            .map(|(_, p, i)| (p, i))
            .collect();
        // Group by parent_id, sort indices desc per group, swap_remove.
        let mut by_parent: HashMap<[u8; 32], Vec<usize>> = HashMap::new();
        for (p, i) in to_drop {
            by_parent.entry(p).or_default().push(i);
        }
        let mut evicted: Vec<[u8; 32]> = Vec::with_capacity(overflow);
        for (parent_id, mut indices) in by_parent {
            indices.sort_unstable_by(|a, b| b.cmp(a));
            if let Some(children) = self.orphan_headers.get_mut(&parent_id) {
                for i in indices {
                    if i < children.len() {
                        evicted.push(*children[i].1.header_id());
                        children.swap_remove(i);
                        self.orphan_headers_len = self.orphan_headers_len.saturating_sub(1);
                    }
                }
                if children.is_empty() {
                    self.orphan_headers.remove(&parent_id);
                    self.context_retry_parents.remove(&parent_id);
                }
            }
        }
        evicted
    }

    /// [`Self::cap_orphan_buffer`] + `forget_received_modifier` for every
    /// evicted header so a re-announcement after the parent chain reconnects
    /// is re-requested rather than deduplicated away.
    pub(super) fn cap_orphan_buffer_and_forget(&mut self, coordinator: &mut SyncCoordinator) {
        for id in self.cap_orphan_buffer() {
            coordinator.forget_received_modifier(&id);
        }
    }

    /// [`Self::request_orphan_root_parents`] gated by
    /// [`ORPHAN_ROOT_WALK_MIN_INTERVAL`]. The single-header ParentNotFound
    /// path reaches this once per buffered orphan; since the underlying walk
    /// is an O(orphan-buffer) scan, running it every time is quadratic under
    /// an orphan flood. Returns no actions when throttled — the batch drain
    /// path (unthrottled, amortized over a bulk install) and the reciprocal
    /// SyncInfo dance still surface any genuinely missing parent promptly.
    fn request_orphan_root_parents_throttled(
        &mut self,
        store: &ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        now: Instant,
    ) -> Vec<Action> {
        if self
            .orphan_root_walk_last
            .is_some_and(|t| now.duration_since(t) < ORPHAN_ROOT_WALK_MIN_INTERVAL)
        {
            return Vec::new();
        }
        self.orphan_root_walk_last = Some(now);
        self.request_orphan_root_parents(store, coordinator, now)
    }

    /// Emit `RequestModifier(Header, [parent_id])` per peer for orphan-buffer
    /// headers whose parent is neither in our store nor the id of another
    /// buffered orphan. "Root" parents — the points where the orphan chain
    /// dangles into nothing. For a header whose parent is stored but whose
    /// difficulty context is not, the request is for the missing ancestor.
    /// Groups by the peer that originally delivered each orphan so we ask the
    /// peer that has the chain; deduplicates per-peer parent sets.
    fn request_orphan_root_parents(
        &self,
        store: &ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        now: Instant,
    ) -> Vec<Action> {
        if self.orphan_headers.is_empty() {
            return Vec::new();
        }

        // Build set of header IDs of every orphan we hold — so we
        // can identify which `parent_id`s are "internal" (parent is
        // another orphan we're already holding) vs "root" (parent
        // is genuinely missing from our world).
        let mut orphan_ids: HashSet<[u8; 32]> = HashSet::with_capacity(self.orphan_headers_len);
        for children in self.orphan_headers.values() {
            for (_, pre, _) in children {
                orphan_ids.insert(*pre.header_id());
            }
        }

        let mut needed_per_peer: HashMap<PeerId, HashSet<[u8; 32]>> = HashMap::new();
        for (parent_id_key, children) in &self.orphan_headers {
            let wanted = match self.context_retry_parents.get(parent_id_key) {
                Some(Some(missing_id)) => *missing_id,
                _ => *parent_id_key,
            };
            if orphan_ids.contains(&wanted) {
                continue; // another orphan we already have buffered
            }
            match store.get_header(&wanted) {
                Ok(Some(_)) => continue, // already in store; drain will retry
                Ok(None) => {}
                Err(e) => {
                    super::report_sync_storage_failure(
                        store,
                        "header_pipeline",
                        "orphan_parent_header_lookup",
                        &e,
                    );
                    continue;
                }
            }
            // Ask the FIRST peer that delivered an orphan for this
            // parent — they had the chain when they shipped the
            // child, so they likely have the parent too. Other peers
            // for the same parent_id needn't be re-asked: per-peer
            // sets dedupe and one parent fetch is enough.
            if let Some((peer, _, _)) = children.first() {
                needed_per_peer.entry(*peer).or_default().insert(wanted);
            }
        }

        if needed_per_peer.is_empty() {
            return Vec::new();
        }

        let mut actions = Vec::new();
        let mut total_req = 0usize;
        for (peer, parents) in needed_per_peer {
            let parent_vec: Vec<[u8; 32]> = parents.into_iter().collect();
            total_req += parent_vec.len();
            actions.extend(coordinator.request_missing_header_parents(peer, &parent_vec, now));
        }
        if total_req > 0 {
            // A reorg signal: logging once per parent-walk request helps
            // operators see when the node traverses a fork boundary.
            info!(
                missing_parents = total_req,
                orphan_buffer = self.orphan_headers_len,
                "parent-walk: requesting missing parents",
            );
        }
        actions
    }

    /// Only coordinator recovery needs the height map. Normal apply and
    /// download-window refills look up the selected chain in the store.
    /// Keep the map until recovery succeeds and a block is applied. With no
    /// applied blocks a snapshot or prune-floor repair can still reset it.
    fn can_release_header_index(&self, applied: u32) -> bool {
        self.recovery_done && applied != 0
    }

    /// Called on sync ticks after headers catch up. Neither the recent
    /// header window nor queued work can be discarded here. If manually
    /// resetting recovery after release, reload the height index first.
    pub fn release_header_memory(&mut self, applied: u32, best_header: u32) {
        if self.can_release_header_index(applied) {
            self.header_index.clear();
        }

        // A late parent can drain a large backlog after the latch opens.
        // Leave small maps and busy buckets alone to avoid repeated rehashes.
        fn trim<V>(map: &mut HashMap<[u8; 32], V>) {
            if map.capacity() > 4 * map.len().max(LAST_HEADERS_WINDOW) {
                map.shrink_to_fit();
            }
        }
        trim(&mut self.orphan_headers);
        trim(&mut self.context_retry_parents);

        // These queues are drained after an apply batch. Release an
        // unusually large batch's backing storage once bulk apply ends.
        if applied == best_header {
            for queue in [&mut self.applied_blocks, &mut self.reorg_blocks] {
                if queue.capacity() > 4 * queue.len().max(LAST_HEADERS_WINDOW) {
                    queue.shrink_to(LAST_HEADERS_WINDOW);
                }
            }
        }
    }

    /// Track every installed header for retries, but cache only best-header
    /// ancestry. A winning reorg rebuilds its window and changed height index.
    pub(super) fn push_validated_header(
        &mut self,
        processed: &ProcessedHeader,
        header_bytes: &[u8],
        store: &ergo_state::StateBackendKind,
    ) {
        self.recently_installed.insert(processed.header_id);
        if !processed.is_new_best {
            return;
        }
        // An empty cache starts at this header. Headers written behind the
        // executor (a NiPoPoW proof's sparse prefix, a seeded tip) need not
        // have stored ancestry; startup hydration rebuilds the window.
        let starts_cache = self.last_headers.is_empty();
        let extends_cached_tip = self
            .last_headers
            .front()
            .is_some_and(|(header, _)| *header.header_id() == processed.parent_id);
        if starts_cache || extends_cached_tip {
            self.last_headers
                .push_front((processed.checked.clone(), header_bytes.to_vec()));
            self.last_headers.truncate(LAST_HEADERS_WINDOW);
            self.header_index
                .insert(processed.height, processed.header_id);
            return;
        }
        if let Err(error) = self.rebuild_header_caches(store, processed.header_id, processed.height)
        {
            panic!("best-header cache hydration failed: {error}");
        }
    }

    /// Reload the recent-header window and repair the height index after the
    /// best header moved to another branch, ending in `id` at `height`.
    pub(super) fn rebuild_header_caches(
        &mut self,
        store: &ergo_state::StateBackendKind,
        id: [u8; 32],
        height: u32,
    ) -> Result<(), super::startup::HydrationError> {
        self.hydrate_from_store(store)?;
        // A fork during block sync must not reconstruct the entire gap
        // just because the height map has been released.
        if self.can_release_header_index(store.chain_state_meta().best_full_block_height) {
            self.header_index.clear();
            return Ok(());
        }
        if let Some(after_tip) = height.checked_add(1) {
            self.header_index.split_off(&after_tip);
        }
        // The selected header fork can diverge below the applied full tip.
        // This cache follows best-header ancestry, so the repair walk replaces
        // entries down to an indexed matching ancestor. Heights below the
        // indexed range hold nothing stale: startup loads only the unapplied
        // gap, which starts above the applied full tip when nothing is indexed.
        let floor = self.header_index.first_key_value().map_or_else(
            || {
                store
                    .chain_state_meta()
                    .best_full_block_height
                    .saturating_add(1)
            },
            |(height, _)| *height,
        );
        let mut current_id = id;
        let mut current_height = height;
        while current_height >= floor && current_height > 0 && current_id != [0; 32] {
            if self.header_index.get(&current_height) == Some(&current_id) {
                break;
            }
            let Some(meta) = store.get_header_meta(&current_id)? else {
                // A NiPoPoW proof's sparse prefix ends the stored ancestry.
                if super::startup::is_sparse_prefix_gap(store, current_height) {
                    break;
                }
                return Err(super::startup::HydrationError::MissingPersistedRow {
                    phase: "rebuild_header_caches",
                    kind: "header_meta",
                    id: hex::encode(current_id),
                });
            };
            self.header_index.insert(current_height, current_id);
            current_id = meta.parent_id;
            current_height -= 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod classification_tests {
    use super::*;
    use ergo_crypto::pow::DifficultyError;
    use ergo_validation::header::HeaderValidationError;

    #[test]
    fn local_context_and_integrity_failures_are_not_peer_verdicts() {
        for error in [
            HeaderProcessError::PrevalidatedBytesMismatch,
            HeaderProcessError::LocalContext("height arithmetic".into()),
            HeaderProcessError::LocalHeaderIntegrity {
                header_id: [1; 32],
                source: HeaderValidationError::MetaHeightMismatch { meta: 2, header: 3 },
            },
            HeaderProcessError::Storage(ergo_state::store::StateError::InvalidPrecondition {
                what: "local store precondition",
            }),
            HeaderProcessError::Validation(HeaderValidationError::Difficulty(
                DifficultyError::InvalidConfiguration {
                    field: "desired_interval",
                },
            )),
            HeaderProcessError::Validation(HeaderValidationError::Difficulty(
                DifficultyError::InvalidEpochWindow {
                    index: 1,
                    reason: "local ancestry",
                },
            )),
            HeaderProcessError::Validation(HeaderValidationError::Difficulty(
                DifficultyError::HeightOverflow {
                    height: u32::MAX,
                    increment: 1,
                },
            )),
        ] {
            assert!(is_local_header_failure(&error), "{error}");
        }
        for error in [
            HeaderProcessError::Deserialize("incoming bytes".into()),
            HeaderProcessError::Validation(HeaderValidationError::TimestampNotMonotonic {
                parent_ts: 2,
                child_ts: 1,
            }),
            HeaderProcessError::Validation(HeaderValidationError::Difficulty(
                DifficultyError::NbitsMismatch {
                    height: 2,
                    expected: 1,
                    actual: 2,
                },
            )),
            HeaderProcessError::Validation(HeaderValidationError::Difficulty(
                DifficultyError::HeightMismatch {
                    expected: 2,
                    actual: 3,
                },
            )),
        ] {
            assert!(!is_local_header_failure(&error), "{error}");
        }
    }
}

#[cfg(test)]
mod memory_tests {
    use super::*;
    use ergo_crypto::difficulty::DifficultyParams;
    use ergo_validation::context::ProtocolParams;

    #[test]
    fn release_waits_for_recovery_and_preserves_pending_work() {
        let mut executor = SyncExecutor::new(
            ProtocolParams::mainnet_default(),
            DifficultyParams::mainnet(),
        );
        executor
            .header_index
            .extend([(1, [1; 32]), (2, [2; 32]), (3, [3; 32])]);
        executor.context_retry_parents.reserve(1024);
        executor
            .context_retry_parents
            .insert([1; 32], Some([2; 32]));
        executor.orphan_headers.reserve(1024);
        executor.applied_blocks.reserve(1024);
        executor.reorg_blocks.reserve(1024);
        executor.reorg_blocks.push_back([3; 32]);

        executor.release_header_memory(2, 3);
        assert_eq!(executor.header_index.len(), 3);
        executor.recovery_done = true;
        executor.release_header_memory(0, 3);
        assert_eq!(executor.header_index.len(), 3);
        executor.release_header_memory(1, 3);
        assert!(executor.header_index.is_empty());
        assert_eq!(executor.context_retry_parents[&[1; 32]], Some([2; 32]));
        assert!(executor.context_retry_parents.capacity() < 1024);
        assert_eq!(executor.orphan_headers.capacity(), 0);
        assert!(executor.applied_blocks.capacity() >= 1024);

        executor.release_header_memory(3, 3);
        executor.release_header_memory(3, 3);
        assert!(executor.header_index.is_empty());
        assert!(executor.applied_blocks.capacity() < 1024);
        assert!(executor.reorg_blocks.capacity() < 1024);
        assert_eq!(executor.reorg_blocks.pop_front(), Some([3; 32]));
    }
}
