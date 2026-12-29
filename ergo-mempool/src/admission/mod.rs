//! Admission pipeline.
//!
//! Implements the 17-step admission sequence with a staging rule: no
//! `OrderedPool` mutation until step 15. Steps 0-14 are decision-only;
//! step 15 commits the decision atomically. This prevents double-spend
//! resolution from silently losing valid old txs when a later check
//! (budget, capacity) rejects the new candidate.
//!
//! Validation is behind the [`Validator`] trait for clean test
//! isolation. Production wires it to
//! `ergo_validation::validate_transaction_parsed`; the
//! [`MockValidator`] below is the unit-test counterpart.

use std::sync::Arc;
use std::time::Instant;

use ergo_primitives::cost::{CostAccumulator, JitCost};
use ergo_primitives::digest::Digest32;
use ergo_validation::{TxValidationCtx, TxValidationRules};
use tracing::warn;

use crate::budget::BudgetVerdict;
use crate::invalidation::InvalidationReason;
use crate::overlay::PoolUtxoOverlay;
use crate::pool::{Entry, FamilyBounds, OrderedPool, PoolError};
use crate::types::{
    EvictionReason, MempoolAction, MempoolConfig, ObservedEvent, PenaltyKind, TxId, TxSource,
};
use crate::weight::WeightInputs;

mod context;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod outcome;
mod revalidate;

pub use context::{
    AdmissionCtx, PeekedStructure, PeekedTx, TipContext, Validated, ValidationErr, Validator,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{MockPlan, MockStructure, MockValidator};
pub(crate) use outcome::HeldCandidate;
pub use outcome::{AdmissionOutcome, CheckOutcome, RejectReason};
pub use revalidate::revalidate_pooled;
pub(crate) use revalidate::{is_recheck_evictable, record_failed_tx, FailureOrigin};

pub(crate) use outcome::classify;
use outcome::ReplacementDecision;

/// Pure-logic admission. No `&mut self` on the mempool here — callers
/// thread the individual pieces in. The top-level `Mempool::process()`
/// wraps this and supplies the components from its own fields.
///
/// Run the full admission pipeline (steps 0-17) and commit on success.
///
/// Thin wrapper over `check` + `commit`. Used by P2P inbound, JSON-RPC
/// `/transactions` (broadcast), and revalidation. For `/check[Bytes]`
/// callers that must not mutate the pool, call `check` directly.
pub fn process<V: Validator>(
    tx_bytes: &[u8],
    source: TxSource,
    now: Instant,
    cx: &mut AdmissionCtx<'_>,
    validator: &V,
) -> (AdmissionOutcome, Vec<MempoolAction>) {
    // Public entry point: discard the held-candidate side channel. Callers
    // that want to retain a valid-but-rejected parent in staging use
    // `process_capturing_held` directly (only `Mempool`, never `/check`).
    let mut held_out = None;
    let mut block_form = None;
    process_capturing_held(
        tx_bytes,
        source,
        now,
        cx,
        validator,
        &mut held_out,
        &mut block_form,
    )
}

/// Like [`process`], but ALSO surfaces a [`HeldCandidate`] when a fully-
/// validated tx lost the `PoolFull` or `DoubleSpendLoser` gate, so the
/// caller (`Mempool::process`) can hold it in the staging pool for later
/// package re-evaluation instead of dropping it. The candidate was already
/// validated with its cost charged to `CostBudgets`, so holding it runs no
/// additional validation and opens no free-oracle hole.
///
/// `block_form` receives the transaction's block form when it differs from
/// `tx_bytes`. Whatever the caller does next (staging, packages, caches) must
/// use those bytes.
pub(crate) fn process_capturing_held<V: Validator>(
    tx_bytes: &[u8],
    source: TxSource,
    now: Instant,
    cx: &mut AdmissionCtx<'_>,
    validator: &V,
    held_out: &mut Option<HeldCandidate>,
    block_form: &mut Option<Vec<u8>>,
) -> (AdmissionOutcome, Vec<MempoolAction>) {
    let (outcome, mut actions) =
        check_capturing_held(tx_bytes, &source, now, cx, validator, held_out, block_form);
    let tx_bytes = block_form.as_deref().unwrap_or(tx_bytes);
    match outcome {
        CheckOutcome::Rejected { reason } => (AdmissionOutcome::Rejected { reason }, actions),
        CheckOutcome::WouldAdmit {
            validated,
            weight,
            replaced_ids,
        } => {
            // The bytes just validated, so the parse cannot fail.
            let data_input_box_ids = validator
                .peek_structure(tx_bytes, cx.tip_ctx.tx_context.activated_script_version)
                .map(|structure| structure.data_input_box_ids)
                .unwrap_or_default();
            let admit = commit(
                cx,
                tx_bytes,
                &source,
                validated,
                &data_input_box_ids,
                weight,
                replaced_ids,
                &mut actions,
                held_out,
            );
            (admit, actions)
        }
    }
}

/// Run admission steps 0-14 against the pool *without committing*.
///
/// Mutates anti-DoS state (`budgets`, `invalidated`, `unresolved`) per
/// mempool invariant #7 — failed validation must charge cost and
/// populate caches even on /check, otherwise the endpoint is a free
/// oracle for unmetered script execution. `check` reads the pool only;
/// pool mutations happen in `commit` per the staging contract on
/// [`AdmissionCtx`].
///
/// Returns `WouldAdmit` carrying the data `commit` needs to insert
/// (validated payload, weight, replacement set), or `Rejected` with the
/// classifying reason. The action list mirrors what `process` would
/// emit through step 14: observability events plus peer penalties.
/// `Inv`/`RevokeBroadcast` are commit-only and never appear here.
pub fn check<V: Validator>(
    tx_bytes: &[u8],
    source: &TxSource,
    now: Instant,
    cx: &mut AdmissionCtx<'_>,
    validator: &V,
) -> (CheckOutcome, Vec<MempoolAction>) {
    // Public entry point: discard the held-candidate side channel. `/check`
    // (`Mempool::check`) uses this and therefore never stages.
    let mut held_out = None;
    let mut block_form = None;
    check_capturing_held(
        tx_bytes,
        source,
        now,
        cx,
        validator,
        &mut held_out,
        &mut block_form,
    )
}

/// Like [`check`], but records a [`HeldCandidate`] into `held_out` when the
/// tx fully validated yet lost the `DoubleSpendLoser` or `PoolFull` gate
/// (the two rejections a booster child could later rescue via a package).
/// Every other return path leaves `held_out` untouched (`None`). See
/// [`HeldCandidate`] for why this is a side channel rather than a new
/// outcome variant.
pub(crate) fn check_capturing_held<V: Validator>(
    tx_bytes: &[u8],
    source: &TxSource,
    now: Instant,
    cx: &mut AdmissionCtx<'_>,
    validator: &V,
    held_out: &mut Option<HeldCandidate>,
    block_form: &mut Option<Vec<u8>>,
) -> (CheckOutcome, Vec<MempoolAction>) {
    let mut actions: Vec<MempoolAction> = Vec::new();
    let peer = source.peer();

    // Demoted txs (our OWN, re-admitted after a rollback / epoch-demote) bypass
    // the anti-DoS cost budget just as they bypass the IBD gate below: they are
    // not adversarial traffic, and the drain is already bounded by
    // `revalidation_per_tick`. `DemotedFromBlock` is a LOCAL budget source, so
    // only the local gate ever applied — disabling it (and its charge) is what
    // keeps a multi-tick drain from tripping `GlobalExhausted` and stranding the
    // popped-but-not-re-admitted tail (those entries are already off the queue,
    // so a budget reject would silently lose a valid tx). Scoped to demoted
    // only: `Wallet` (also local) stays gated — it's new local work a
    // rejection simply bounces back to the caller, not an irreversible drain.
    let budget_exempt = matches!(source, TxSource::DemotedFromBlock);
    // Peer traffic contends for the shared remote budget; `Api`/`Wallet` draw
    // on the local reserve instead, so a peer flood cannot starve them.
    let budget_source = source.budget_source();

    // ── Step 0 — IBD gate (skipped for demoted revalidation) ─────────
    // Demoted txs are re-entering from our own rollback path; we are
    // by definition already at tip for them.
    if !matches!(source, TxSource::DemotedFromBlock)
        && cx.tip_ctx.block_gap() > cx.config.ibd_gate_block_lag
    {
        actions.push(MempoolAction::Observe {
            event: ObservedEvent::DroppedIbdGated,
        });
        return (
            CheckOutcome::Rejected {
                reason: RejectReason::IbdGated,
            },
            actions,
        );
    }

    // ── Step 1 — Pre-validation budget gate (skipped for demoted) ────
    if !budget_exempt {
        match cx.budgets.pre_admission_check(budget_source) {
            BudgetVerdict::Ok => {}
            BudgetVerdict::PeerExhausted => {
                return (
                    CheckOutcome::Rejected {
                        reason: RejectReason::PeerBudgetExhausted,
                    },
                    actions,
                );
            }
            BudgetVerdict::GlobalExhausted => {
                return (
                    CheckOutcome::Rejected {
                        reason: RejectReason::GlobalBudgetExhausted,
                    },
                    actions,
                );
            }
        }
    }

    // ── Step 2 — Size cap ────────────────────────────────────────────
    if tx_bytes.len() > cx.config.max_tx_size_bytes {
        if let Some(p) = peer {
            actions.push(MempoolAction::Penalize {
                peer: p,
                kind: PenaltyKind::Misbehavior,
            });
        }
        return (
            CheckOutcome::Rejected {
                reason: RejectReason::SizeLimit,
            },
            actions,
        );
    }

    // ── Step 3 — Unresolved-input cache ──────────────────────────────
    if cx.unresolved.contains(tx_bytes, now) {
        return (
            CheckOutcome::Rejected {
                reason: RejectReason::RecentlyUnresolved,
            },
            actions,
        );
    }

    // ── Step 3.2 — Block form ────────────────────────────────────────
    // From here on only the form a block carries is used.
    let received = tx_bytes;
    let tx_bytes = match validator.block_form(received, cx.tip_ctx.tx_context) {
        Ok(std::borrow::Cow::Borrowed(same)) => same,
        Ok(std::borrow::Cow::Owned(written)) => {
            let written: &[u8] = block_form.insert(written);
            if cx.unresolved.contains(written, now) {
                return (
                    CheckOutcome::Rejected {
                        reason: RejectReason::RecentlyUnresolved,
                    },
                    actions,
                );
            }
            // Peers apply their size limit to the bytes we would relay.
            if written.len() > cx.config.max_tx_size_bytes {
                return decline_serialized_form(tx_bytes, peer, now, cx, validator, actions);
            }
            written
        }
        Err(ValidationErr::SerializedForm) => {
            return decline_serialized_form(tx_bytes, peer, now, cx, validator, actions);
        }
        Err(_) => {
            if let Some(p) = peer {
                actions.push(MempoolAction::Penalize {
                    peer: p,
                    kind: PenaltyKind::Misbehavior,
                });
            }
            return (
                CheckOutcome::Rejected {
                    reason: RejectReason::Deserialize,
                },
                actions,
            );
        }
    };

    // ── Step 3.5 — Cheap fee peek + min-fee gate ─────────────────────
    // Matches Scala's `ErgoMemPool.process` ordering: reject below-min-
    // fee BEFORE UTXO resolution or script validation so a flood of
    // sub-min-fee txs cannot force us to burn script-eval cycles.
    // `peek_fee` only deserializes + sums canonical fee outputs; no
    // cost counter, no input resolution.
    let peek_fee_value =
        match validator.peek_fee(tx_bytes, cx.tip_ctx.tx_context.activated_script_version) {
            Ok(f) => f,
            Err(ValidationErr::Deserialize) => {
                if let Some(p) = peer {
                    actions.push(MempoolAction::Penalize {
                        peer: p,
                        kind: PenaltyKind::Misbehavior,
                    });
                }
                return (
                    CheckOutcome::Rejected {
                        reason: RejectReason::Deserialize,
                    },
                    actions,
                );
            }
            Err(other) => {
                // `peek_fee` is contractually allowed to return only
                // Deserialize. Anything else is a validator bug — treat
                // as deserialize + note for debugging.
                warn!(error = ?other, "peek_fee returned unexpected error");
                if let Some(p) = peer {
                    actions.push(MempoolAction::Penalize {
                        peer: p,
                        kind: PenaltyKind::Misbehavior,
                    });
                }
                return (
                    CheckOutcome::Rejected {
                        reason: RejectReason::Deserialize,
                    },
                    actions,
                );
            }
        };
    // Now that peek succeeded, the canonical tx_id is known. Record
    // it on the parent span so all subsequent events from this admission
    // (validation, classification, commit) carry the id automatically.
    tracing::Span::current().record(
        "tx_id",
        tracing::field::display(hex::encode(peek_fee_value.tx_id.as_bytes())),
    );

    // Operator-private transactions never enter public admission, whichever
    // path brings the bytes: peer relay, an API submit, revalidation after a
    // rollback, or orphan promotion. Decline before the fee gate so no action
    // or cache entry names the id.
    if cx.pool.is_private_only(&peek_fee_value.tx_id) {
        return (
            CheckOutcome::Rejected {
                reason: RejectReason::ValidationFailed {
                    kind: ValidationErr::Other("transaction is reserved for private mining".into()),
                },
            },
            actions,
        );
    }

    if peek_fee_value.fee < cx.config.min_relay_fee_nano_erg {
        // Observability: carry the real tx_id computed during peek
        // so the event stream keeps per-tx identity across the gate.
        actions.push(MempoolAction::Observe {
            event: ObservedEvent::DroppedBelowMinFee {
                tx_id: peek_fee_value.tx_id,
                fee: peek_fee_value.fee,
            },
        });
        return (
            CheckOutcome::Rejected {
                reason: RejectReason::BelowMinFee,
            },
            actions,
        );
    }

    // ── Step 8 — Duplicate, before any validation ────────────────────
    // Scala `ErgoMemPool.process` declines a pooled id in `pool.canAccept`
    // before `validateWithCost`, so a resubmission runs no scripts and
    // consumes no budget. The id excludes proofs: other proof bytes for a
    // pooled id are neither validated nor recorded against it.
    if cx.pool.contains(&peek_fee_value.tx_id) {
        return (
            CheckOutcome::Rejected {
                reason: RejectReason::Duplicate,
            },
            actions,
        );
    }

    // Scala #2577: reject the entire transaction, including mixed inputs,
    // before UTXO resolution/script evaluation. A policy decline earns no peer penalty.
    if cx.config.reject_storage_rent_txs && peek_fee_value.contains_storage_rent_claim {
        cx.invalidated
            .insert(peek_fee_value.tx_id, InvalidationReason::RelayPolicy, now);
        return (
            CheckOutcome::Rejected {
                reason: RejectReason::StorageRentPolicy,
            },
            actions,
        );
    }

    // Regular and data inputs resolve against the committed UTXO plus outputs
    // created by pooled txs, read straight from the pool (no per-admission
    // copy of every pooled output). Scala's `ErgoMemPool.process` validates
    // against `utxo.withUnconfirmedTransactions(getAll)`, whose `boxById`
    // serves both input kinds.
    let overlay_view = PoolUtxoOverlay::new(cx.tip_ctx.utxo, &*cx.pool);

    // ── Steps 4–6 and 9–12 — validator handles deserialize, tx_id,
    //    canonical check, structural, monetary, script. Cost is charged
    //    into `cost` below regardless of outcome.
    //
    // `from_block_cost` overflow here is a config-level invariant
    // breach (max_tx_cost set above the JitCost SCALA_INT_MAX bound).
    // Unreachable from honest mainnet config (pin test in
    // ergo-primitives `cost.rs`), but route as `CostExceeded` rather
    // than panic so a misconfigured node rejects the tx cleanly.
    let cap = match JitCost::from_block_cost(cx.config.max_tx_cost) {
        Ok(c) => c,
        Err(_) => {
            return (
                CheckOutcome::Rejected {
                    reason: RejectReason::ValidationFailed {
                        kind: ValidationErr::CostExceeded,
                    },
                },
                actions,
            );
        }
    };
    let mut cost = CostAccumulator::new(cap);
    let mut tx_cx = TxValidationCtx {
        ctx: cx.tip_ctx.tx_context,
        params: cx.tip_ctx.params,
        cost: &mut cost,
        last_headers: cx.tip_ctx.last_headers,
        rules: TxValidationRules {
            reemission: cx.tip_ctx.reemission,
        },
    };
    let validated = match validator.validate(tx_bytes, &overlay_view, &overlay_view, &mut tx_cx) {
        Ok(v) => v,
        Err(err) => {
            // Charge whatever cost the validator consumed (skipped for demoted
            // re-admission — see `budget_exempt`).
            if !budget_exempt {
                cx.budgets
                    .charge(budget_source, accounted_cost(cost.consumed()));
            }

            // Classify the error for routing + peer penalty.
            let (reason, penalty) = classify(&err, cx.tip_ctx);
            // The sender answers for the form it sent: that one is judged as
            // well, at its cost.
            let penalty = match (peer, penalty) {
                (Some(_), Some(_)) if tx_bytes != received => {
                    let mut cost = CostAccumulator::new(cap);
                    let mut tx_cx = TxValidationCtx {
                        ctx: cx.tip_ctx.tx_context,
                        params: cx.tip_ctx.params,
                        cost: &mut cost,
                        last_headers: cx.tip_ctx.last_headers,
                        rules: TxValidationRules {
                            reemission: cx.tip_ctx.reemission,
                        },
                    };
                    let failure = validator.received_form_failure(
                        received,
                        &overlay_view,
                        &overlay_view,
                        &mut tx_cx,
                    );
                    cx.budgets
                        .charge(budget_source, accounted_cost(cost.consumed()));
                    failure.and_then(|err| classify(&err, cx.tip_ctx).1)
                }
                (_, penalty) => penalty,
            };
            if let (Some(p), Some(k)) = (peer, penalty) {
                actions.push(MempoolAction::Penalize { peer: p, kind: k });
            }
            // Route the failed tx into the right anti-DoS cache (blacklist
            // vs unresolved vs neither). Shared with the proactive recheck
            // so the two paths never diverge — the canonical tx_id is the
            // step-3.5 peek id, the same key the step-5 record_hit below and
            // the Inv-skip gate in ergo-node messaging look up.
            record_failed_tx(
                cx.invalidated,
                cx.unresolved,
                peek_fee_value.tx_id,
                FailureOrigin::Delivered(peer),
                tx_bytes,
                &err,
                now,
            );
            return (CheckOutcome::Rejected { reason }, actions);
        }
    };

    // Full validation spent this cost regardless of the later pool decision.
    if !budget_exempt {
        cx.budgets
            .charge(budget_source, accounted_cost(validated.consumed_cost));
    }

    // No invalidation-cache check here, deliberately. The cache is a
    // FETCH filter, consumed only by `Mempool::is_invalidated` on the
    // Inv path (ergo-node messaging) — exactly Scala's sole use of
    // `invalidatedTxIds` (`ErgoNodeViewSynchronizer.scala:1119`).
    // Scala's `ErgoMemPool.process` never consults it: bytes that
    // arrive anyway are re-validated and accepted if they pass. That
    // matters for two real flows with the same proof-excluded tx_id:
    // a tx resubmitted with corrected proofs, and reorg-demoted txs
    // re-entering via `TxSource::DemotedFromBlock` — both must land
    // in the pool, not be held out for the cache TTL. It also caps
    // the proof-malleability poisoning surface: a third party
    // mangling a victim tx's proofs can suppress our Inv fetch (as
    // on Scala) but cannot block direct (re)submission.

    // ── Step 10 — Min-fee consistency assert ─────────────────────────
    // Step 3.5 already gated on `peek_fee`; reaching here means we
    // admitted the tx past that gate. If `validated.fee` disagrees
    // with `peek_fee_value`, the validator has a bug (peek extracts
    // differently than validate). Surface this as a hard debug
    // assert: production builds fall through without a panic (the
    // decision is already made by peek_fee); debug builds crash so
    // the divergence is impossible to miss.
    debug_assert_eq!(
        validated.fee, peek_fee_value.fee,
        "validator disagreement: peek_fee returned fee={}, validate returned fee={}",
        peek_fee_value.fee, validated.fee,
    );
    debug_assert_eq!(
        validated.tx_id, peek_fee_value.tx_id,
        "validator disagreement: peek_fee returned tx_id={:?}, validate returned tx_id={:?}",
        peek_fee_value.tx_id, validated.tx_id,
    );

    // ── Step 12 (conflict collection) — read by_input for
    //    conflicting tx_ids the new candidate would replace.
    let conflicts = cx.pool.conflicts_for_inputs(&validated.input_box_ids);

    // ── Step 13 — Compute weight; decide double-spend resolution.
    let weight = cx.weight_fn.compute(WeightInputs {
        tx_id: &validated.tx_id,
        fee: validated.fee,
        size_bytes: validated.size_bytes,
        cost: validated.consumed_cost,
    });
    let replacement = if conflicts.is_empty() {
        ReplacementDecision::NoConflict
    } else {
        // Everything the replacement would remove: the conflicts and their
        // in-pool descendants (the same bounded walk the commit runs).
        let closure = cx
            .pool
            .descendant_closure(&conflicts, cx.config.max_family_depth);
        // A replacement may not spend an output of a tx it removes: that box
        // would exist nowhere once the commit runs, leaving an entry the
        // pool can never mine.
        let removed_outputs: std::collections::HashSet<&Digest32> =
            closure.iter().flat_map(|e| e.outputs.iter()).collect();
        if validated
            .input_box_ids
            .iter()
            .any(|input| removed_outputs.contains(input))
        {
            return (
                CheckOutcome::Rejected {
                    reason: RejectReason::UnresolvedInput,
                },
                actions,
            );
        }
        // Nor read one as a data input. The ids come from the bytes `validate`
        // just accepted, so the parse cannot fail; fail closed if it does.
        let reads_removed = validator
            .peek_structure(tx_bytes, cx.tip_ctx.tx_context.activated_script_version)
            .map_or(true, |structure| {
                structure
                    .data_input_box_ids
                    .iter()
                    .any(|id| removed_outputs.contains(id))
            });
        if reads_removed {
            return (
                CheckOutcome::Rejected {
                    reason: RejectReason::UnresolvedDataInput,
                },
                actions,
            );
        }
        // Replace only when the new tx outranks every conflict (each weight
        // already carries its family credit) and pays more in absolute fee
        // than everything it removes.
        let max_conflict_weight = conflicts
            .iter()
            .filter_map(|id| cx.pool.get(id).map(|e| e.weight))
            .max()
            .unwrap_or(0);
        let removed_fee = closure
            .iter()
            .fold(0u64, |sum, e| sum.saturating_add(e.fee));
        if weight > max_conflict_weight && validated.fee > removed_fee {
            ReplacementDecision::Replace(conflicts.clone())
        } else {
            actions.push(MempoolAction::Observe {
                event: ObservedEvent::DroppedDoubleSpendLoser {
                    tx_id: validated.tx_id,
                },
            });
            // The tx is fully validated (cost already charged) but lost the
            // double-spend contest. Surface it as a held candidate: a
            // higher-fee booster child could later win the SAME conflict as a
            // package (RBF R1∧R2). `Mempool::process` decides whether to hold.
            *held_out = Some(HeldCandidate { validated, weight });
            return (
                CheckOutcome::Rejected {
                    reason: RejectReason::DoubleSpendLoser,
                },
                actions,
            );
        }
    };

    // ── Step 14 — Check capacity plan (validation cost already charged).

    // Capacity plan: check whether the new tx can fit after replacements.
    // Commit step loops evictions until both budgets clear; this phase
    // only decides whether to proceed at all.
    let replaced_ids: Vec<TxId> = match &replacement {
        ReplacementDecision::NoConflict => Vec::new(),
        ReplacementDecision::Replace(ids) => ids.clone(),
    };
    let replaced_bytes: usize = replaced_ids
        .iter()
        .filter_map(|id| cx.pool.get(id).map(|e| e.bytes.len()))
        .sum();
    let capacity_after = cx
        .pool
        .len()
        .saturating_sub(replaced_ids.len())
        .saturating_add(1);
    let bytes_after = cx
        .pool
        .total_bytes()
        .saturating_sub(replaced_bytes)
        .saturating_add(validated.size_bytes as usize);
    let over_count = capacity_after > cx.config.max_pool_size;
    let over_bytes = bytes_after > cx.config.max_pool_bytes;
    if over_count || over_bytes {
        // Guard 1: new tx alone exceeds the byte cap — can never fit even
        // with an empty pool. Reject before the commit loop is entered.
        if validated.size_bytes as usize > cx.config.max_pool_bytes {
            actions.push(MempoolAction::Observe {
                event: ObservedEvent::DroppedPoolFull {
                    tx_id: validated.tx_id,
                },
            });
            return (
                CheckOutcome::Rejected {
                    reason: RejectReason::PoolFull,
                },
                actions,
            );
        }
        // Guard 2: new tx is not heavier than the current minimum and is
        // not a replacement — eviction would not improve the pool.
        if let Some(id) = cx.pool.lowest_tx_id() {
            let lowest_weight = cx.pool.get(&id).map(|e| e.weight).unwrap_or(0);
            if weight <= lowest_weight && replaced_ids.is_empty() {
                actions.push(MempoolAction::Observe {
                    event: ObservedEvent::DroppedPoolFull {
                        tx_id: validated.tx_id,
                    },
                });
                // Underpriced for a full pool, but fully validated (cost
                // charged). A booster child could lift the family over the
                // eviction threshold as a package, so surface it as a held
                // candidate. (Guard 1 above — a tx too big to EVER fit — is
                // deliberately NOT held: a package only grows the size.)
                *held_out = Some(HeldCandidate { validated, weight });
                return (
                    CheckOutcome::Rejected {
                        reason: RejectReason::PoolFull,
                    },
                    actions,
                );
            }
        }
    }

    (
        CheckOutcome::WouldAdmit {
            validated,
            weight,
            replaced_ids,
        },
        actions,
    )
}

/// Decline a transaction whose written form is not one this node can relay or
/// mine. No peer penalty and no mark on the id: only the peer that sent it is
/// not asked for it again.
fn decline_serialized_form<V: Validator>(
    tx_bytes: &[u8],
    peer: Option<crate::types::PeerId>,
    now: Instant,
    cx: &mut AdmissionCtx<'_>,
    validator: &V,
    actions: Vec<MempoolAction>,
) -> (CheckOutcome, Vec<MempoolAction>) {
    let err = ValidationErr::SerializedForm;
    if let Ok(peeked) = validator.peek_fee(tx_bytes, cx.tip_ctx.tx_context.activated_script_version)
    {
        record_failed_tx(
            cx.invalidated,
            cx.unresolved,
            peeked.tx_id,
            FailureOrigin::Delivered(peer),
            tx_bytes,
            &err,
            now,
        );
    }
    (
        CheckOutcome::Rejected {
            reason: RejectReason::ValidationFailed { kind: err },
        },
        actions,
    )
}

/// Minimum cost charged to the admission budgets for one validation attempt.
/// A tx that fails before its scripts run (for example on a missing input)
/// consumes almost no interpreter cost, yet still costs a parse, a lookup
/// and a cache write; the floor keeps such attempts counted.
pub(crate) const MIN_ACCOUNTED_COST: u64 = 5_000;

/// The cost an admission attempt charges: what validation consumed, but at
/// least [`MIN_ACCOUNTED_COST`].
pub(crate) fn accounted_cost(consumed: u64) -> u64 {
    consumed.max(MIN_ACCOUNTED_COST)
}

/// Steps 15 + 17 — apply the validated, capacity-cleared candidate to
/// the pool and emit `Inv`/`RevokeBroadcast`/`Observe` actions.
///
/// `commit` assumes its caller already charged cost via `check`; it
/// performs no anti-DoS bookkeeping. The pre-checks in `check` make
/// the eviction loop terminate (the new tx is heavier than the
/// remaining minimum and fits the byte cap on its own).
#[allow(clippy::too_many_arguments)]
fn commit(
    cx: &mut AdmissionCtx<'_>,
    tx_bytes: &[u8],
    source: &TxSource,
    validated: Validated,
    data_input_box_ids: &[Digest32],
    weight: u64,
    replaced_ids: Vec<TxId>,
    actions: &mut Vec<MempoolAction>,
    held_out: &mut Option<HeldCandidate>,
) -> AdmissionOutcome {
    let peer = source.peer();

    // ── Step 15 — Commit. The new tx is inserted, its ancestors are
    //    family-credited, then the post-boost lowest is evicted if over budget
    //    (Scala `OrderedTxPool.put` evicts `orderedTransactions.last` only after
    //    `updateFamily`, so victim selection sees boosted weights). A commit
    //    that can evict — a replacement or an overflowing insert — runs on a
    //    clone and swaps into the live pool only if the new tx survives, so a
    //    rejected admission never mutates the pool; the common path mutates in
    //    place.
    let bounds = FamilyBounds::new(
        cx.config.max_family_depth,
        cx.config.max_family_ops,
        cx.config.max_family_update_ms,
    );
    let needs_staging = !replaced_ids.is_empty()
        || cx.pool.len().saturating_add(1) > cx.config.max_pool_size
        || cx
            .pool
            .total_bytes()
            .saturating_add(validated.size_bytes as usize)
            > cx.config.max_pool_bytes;

    let CommitOutcome {
        removed_for_actions,
        replaced_losers,
    } = if needs_staging {
        let mut staged = cx.pool.clone_for_staging();
        match apply_commit(
            &mut staged,
            &validated,
            data_input_box_ids,
            weight,
            &replaced_ids,
            bounds,
            cx.config,
            tx_bytes,
            source,
        ) {
            Err(reason) => return AdmissionOutcome::Rejected { reason },
            Ok(outcome) if staged.contains(&validated.tx_id) => {
                *cx.pool = staged;
                outcome
            }
            Ok(_) => {
                // The new tx was its own post-boost eviction victim. Discard
                // the staged pool: a rejected admission must leave the live
                // pool untouched. (Scala would trim-and-report-Accepted; we
                // prefer a clean reject with no side effects.)
                actions.push(MempoolAction::Observe {
                    event: ObservedEvent::DroppedPoolFull {
                        tx_id: validated.tx_id,
                    },
                });
                // Post-boost, the new tx was the pool's own lowest and was
                // evicted. It is fully validated (cost charged): hold it, since
                // a booster child could lift its family above the threshold.
                *held_out = Some(HeldCandidate { validated, weight });
                return AdmissionOutcome::Rejected {
                    reason: RejectReason::PoolFull,
                };
            }
        }
    } else {
        // Fast path: no replacement and the insert cannot overflow, so no
        // eviction runs and the new tx always survives — mutate in place.
        match apply_commit(
            cx.pool,
            &validated,
            data_input_box_ids,
            weight,
            &replaced_ids,
            bounds,
            cx.config,
            tx_bytes,
            source,
        ) {
            Err(reason) => return AdmissionOutcome::Rejected { reason },
            Ok(outcome) => outcome,
        }
    };

    // ── Step 17 — Emit actions.
    if !removed_for_actions.is_empty() {
        actions.push(MempoolAction::RevokeBroadcast {
            tx_ids: removed_for_actions.clone(),
        });
        actions.push(MempoolAction::Observe {
            event: ObservedEvent::Evicted {
                tx_ids: removed_for_actions,
                reason: if !replaced_ids.is_empty() {
                    EvictionReason::DoubleSpendWinner
                } else {
                    EvictionReason::LowWeight
                },
            },
        });
    }
    // Per-loser `Replaced` observation for forensic logging. Fires only
    // for direct double-spend conflicts (CPFP descendants are folded
    // into the `Evicted` event above, not separately attributed).
    for (loser_id, weight_loser) in replaced_losers {
        actions.push(MempoolAction::Observe {
            event: ObservedEvent::Replaced {
                loser_id,
                winner_id: validated.tx_id,
                weight_loser,
                weight_winner: weight,
            },
        });
    }
    actions.push(MempoolAction::BroadcastInv {
        tx_id: validated.tx_id,
        except: peer,
    });
    actions.push(MempoolAction::Observe {
        event: ObservedEvent::Admitted {
            tx_id: validated.tx_id,
            weight,
            fee: validated.fee,
            size: validated.size_bytes,
        },
    });
    AdmissionOutcome::Admitted {
        tx_id: validated.tx_id,
        fee: validated.fee,
        size: validated.size_bytes,
    }
}

/// Result of [`apply_commit`]: ids removed (for `RevokeBroadcast`/`Evicted`)
/// and per-loser weights (for the `Replaced` observation).
struct CommitOutcome {
    removed_for_actions: Vec<TxId>,
    replaced_losers: Vec<(TxId, u64)>,
}

/// Apply the commit mutations to `pool`: remove double-spend losers (debiting
/// their ancestors), insert the new tx, family-credit its ancestors, then evict
/// the post-boost lowest until both budgets fit. Run on the live pool (fast
/// path) or on a clone the caller swaps in only if the new tx survives. Returns
/// `Err` on an (unreachable, fail-safe) insert collision — the caller maps it
/// to a rejection; on the staged path the clone is simply discarded.
#[allow(clippy::too_many_arguments)]
fn apply_commit(
    pool: &mut OrderedPool,
    validated: &Validated,
    data_input_box_ids: &[Digest32],
    weight: u64,
    replaced_ids: &[TxId],
    bounds: FamilyBounds,
    config: &MempoolConfig,
    tx_bytes: &[u8],
    source: &TxSource,
) -> Result<CommitOutcome, RejectReason> {
    let mut removed_for_actions: Vec<TxId> = Vec::new();

    // 15a — remove direct double-spend losers (+ their CPFP descendants),
    //       debiting each removed subtree out of its surviving ancestors.
    //       Capture per-loser weight first for the `Replaced` observation.
    //
    //       Losers are removed before the winner is inserted, whereas Scala
    //       `ErgoMemPool.process` removes them after (`put(new).remove(conflicts)`):
    //       `by_input` holds one spender per box, so the winner and a conflicting
    //       loser cannot coexist in the pool. With a full pool this keeps an
    //       unrelated lowest tx that Scala's pre-removal capacity eviction would
    //       drop — a one-tx mempool-membership difference, never a consensus one;
    //       ordering is unaffected.
    // Capture every loser's weight BEFORE any removal: one conflict can be a
    // descendant of another, and removing the first as a subtree would zero a
    // later loser's recorded weight.
    let replaced_losers: Vec<(TxId, u64)> = replaced_ids
        .iter()
        .map(|id| (*id, pool.get(id).map(|e| e.weight).unwrap_or(0)))
        .collect();
    let mut removed_outputs: std::collections::HashSet<Digest32> = std::collections::HashSet::new();
    for id in replaced_ids {
        for e in pool.remove_with_descendants_debiting(id, config.max_family_depth, bounds) {
            removed_outputs.extend(e.outputs.iter().copied());
            removed_for_actions.push(e.tx_id);
        }
    }
    // Backstop for `check`: never seat a tx whose input was created by a tx
    // this commit just removed (on the staged path the clone is discarded).
    if validated
        .input_box_ids
        .iter()
        .any(|input| removed_outputs.contains(input))
    {
        return Err(RejectReason::UnresolvedInput);
    }

    // 15b — compute parents_in_pool now that loser removals are done.
    let parents_in_pool: Vec<TxId> = {
        let mut seen = std::collections::HashSet::new();
        let mut parents = Vec::new();
        for input in &validated.input_box_ids {
            if let Some(parent) = pool.parent_for_output(input) {
                if seen.insert(parent) {
                    parents.push(parent);
                }
            }
        }
        parents
    };

    let entry = Entry::new(
        validated.tx_id,
        Arc::<[u8]>::from(tx_bytes),
        validated.input_box_ids.clone(),
        validated.output_box_ids.clone(),
        parents_in_pool,
        validated.fee,
        weight,
        validated.size_bytes,
        validated.consumed_cost,
        source.clone(),
    )
    .with_output_boxes(validated.outputs.clone());
    match pool.insert(entry) {
        Ok(()) => {}
        // Unreachable: step 8 checked duplicates. Fail safe.
        Err(PoolError::Duplicate(_)) => return Err(RejectReason::Duplicate),
        // Both unreachable on the single-tx path (losers are removed before the
        // winner is inserted), but map them to a clean reject as a backstop.
        Err(PoolError::OutputCollision(_)) | Err(PoolError::InputCollision(_)) => {
            return Err(RejectReason::InsertCollision)
        }
        // Unreachable: the check above declines private ids. Fail safe.
        Err(PoolError::PrivateOnly(_)) => {
            return Err(RejectReason::ValidationFailed {
                kind: ValidationErr::Other("transaction is reserved for private mining".into()),
            })
        }
    }

    // 15c — CPFP family credit: propagate the new tx's own weight up to its
    //       in-pool ancestors (Scala `put` → `updateFamily(+weight)`).
    pool.update_family(&validated.input_box_ids, i128::from(weight), bounds);

    // 15d — evict the post-boost lowest until both budgets fit. Runs after
    //       insert+credit so a boosted parent is no longer the victim; each
    //       eviction debits its ancestors. The new tx may itself be the lowest
    //       (Scala parity); the caller's staging discards the commit if so.
    while pool.len() > config.max_pool_size || pool.total_bytes() > config.max_pool_bytes {
        let Some(id) = pool.lowest_tx_id() else {
            break; // pool empty; new tx alone fits (pre-checked in `check`)
        };
        for e in pool.remove_with_descendants_debiting(&id, config.max_family_depth, bounds) {
            // A data-input reader is no family child, so its box's creator
            // gets no weight credit and can be the victim. Never seat a reader
            // without the box it reads; only the staged path evicts, and the
            // caller discards that clone.
            if e.outputs
                .iter()
                .any(|output| data_input_box_ids.contains(output))
            {
                return Err(RejectReason::PoolFull);
            }
            removed_for_actions.push(e.tx_id);
        }
    }

    Ok(CommitOutcome {
        removed_for_actions,
        replaced_losers,
    })
}

#[cfg(test)]
mod tests;
