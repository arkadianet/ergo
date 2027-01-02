//! Peer + API transaction admission. Both paths fund through the same
//! `Mempool::process` / `Mempool::check` calls; the routing layer here
//! translates the resulting `MempoolAction`s into outer-loop `Action`s
//! (Inv broadcasts, peer penalties, observe events) and shapes
//! rejection reasons into the wire-level `SubmitError` payload the API
//! returns.

use std::time::Instant;

use ergo_api::types::{SubmitError, SubmitMode};
use ergo_mempool::types::{MempoolAction, TxSource};
use ergo_mempool::{AdmissionOutcome, CheckOutcome, ErgoValidator, RejectReason, ValidationErr};
use ergo_p2p::peer::{PeerId, Penalty};
use ergo_p2p::types::ModifierTypeId;
use ergo_state::ChainStateRead;
use ergo_sync::coordinator::{Action, TxDelivery};
use tracing::{debug, warn};

use super::tip_context::build_tip_context;
use super::{flush_actions, NodeState};

/// Route the actions a mempool admission produced into outer-loop
/// `Action`s. `BroadcastInv` becomes one `SendToPeer(Inv)` per
/// eligible peer except the source; `Penalize` becomes
/// `Action::Penalize` for `peer_manager` consumption; `Observe` is
/// already traced at the source so it's a structural no-op here.
pub(super) fn route_mempool_actions(
    state: &mut NodeState,
    actions: Vec<MempoolAction>,
) -> Vec<Action> {
    let mut out = Vec::new();
    for action in actions {
        match action {
            MempoolAction::BroadcastInv { tx_id, except } => {
                // Single-id Inv per peer. The wire format supports
                // multi-id Invs, but per-tx batching can come later
                // once pool volume grows.
                let inv = ergo_p2p::types::InvData {
                    type_id: ModifierTypeId::Transaction.as_byte(),
                    ids: vec![*tx_id.as_bytes()],
                };
                let payload = match ergo_p2p::message::serialize_inv(&inv) {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(error = %e, "mempool: failed to serialize tx Inv");
                        continue;
                    }
                };
                let now = Instant::now();
                let mut rate = None;
                for (&peer, runtime) in &state.registry.peers {
                    if Some(peer) == except {
                        continue;
                    }
                    // Only unsolicited transaction inventories are filtered.
                    // Look up the actual byte rate at most once per broadcast.
                    if runtime.extensions.agreed.fee_filter {
                        let floor = runtime.extensions.fees.remote_floor(now);
                        if floor > 0
                            && rate
                                .get_or_insert_with(|| state.mempool.relay_rate(&tx_id))
                                .is_some_and(|actual| actual < floor)
                        {
                            continue;
                        }
                    }
                    out.push(Action::SendToPeer {
                        peer,
                        code: ergo_p2p::message::CODE_INV,
                        payload: payload.clone(),
                    });
                }
            }
            MempoolAction::RevokeBroadcast { tx_ids } => {
                // No wire-level revocation exists in the Ergo P2P
                // protocol — peers that already requested a revoked
                // tx will hit `get_bytes(...) == None` and receive
                // no response. Surface as a log for operators.
                if !tx_ids.is_empty() {
                    debug!(
                        removed = tx_ids.len(),
                        "mempool: tx(s) removed from pool; no further relay",
                    );
                }
            }
            MempoolAction::Penalize { peer, kind } => {
                let penalty = match kind {
                    ergo_mempool::types::PenaltyKind::Misbehavior => Penalty::Misbehavior,
                    ergo_mempool::types::PenaltyKind::Spam => Penalty::Spam,
                    ergo_mempool::types::PenaltyKind::NonDelivery => Penalty::NonDelivery,
                };
                out.push(Action::Penalize { peer, penalty });
            }
            MempoolAction::Observe { event: _ } => {
                // Per-event tracing (`mempool_tx_admitted` /
                // `mempool_tx_rejected` / `mempool_tx_evicted` /
                // `mempool_tx_replaced`) is emitted at the source by
                // `Mempool::{process, check, on_tip_change,
                // tick_revalidation}`. No-op here; the action stream
                // stays in place so future consumers (metrics,
                // dashboards) can still observe events structurally.
            }
        }
    }
    out
}

/// What a peer transaction's rejection means for fetching the id again.
///
/// The id does not cover input proofs. A reason the proofs cannot change
/// settles the id; one that comes from this copy or this peer leaves another
/// announcer to try; one that comes from the pool or chain as it is now holds
/// for every copy, but may pass. The first two follow the scopes the
/// invalidation cache records.
fn delivery_after_rejection(reason: &RejectReason) -> TxDelivery {
    match reason {
        RejectReason::Duplicate
        | RejectReason::KnownInvalid
        | RejectReason::Structural
        | RejectReason::BelowMinFee
        | RejectReason::StorageRentPolicy => TxDelivery::Settled,
        RejectReason::SizeLimit
        | RejectReason::Deserialize
        | RejectReason::NonCanonical
        | RejectReason::IbdGated
        | RejectReason::PeerBudgetExhausted
        | RejectReason::GlobalBudgetExhausted => TxDelivery::TryAnotherPeer,
        RejectReason::Disabled
        | RejectReason::TipUnready
        | RejectReason::RecentlyUnresolved
        | RejectReason::UnresolvedInput
        | RejectReason::UnresolvedDataInput
        | RejectReason::DoubleSpendLoser
        | RejectReason::PoolFull
        | RejectReason::InsertCollision => TxDelivery::HoldOff,
        RejectReason::ValidationFailed { kind } => match kind {
            ValidationErr::Structural
            | ValidationErr::MonetaryFailed
            | ValidationErr::ReemissionPolicy => TxDelivery::Settled,
            ValidationErr::Deserialize
            | ValidationErr::NonCanonical
            | ValidationErr::ScriptFailed
            | ValidationErr::ScriptPolicy
            | ValidationErr::OutputPolicy
            | ValidationErr::SerializedForm
            | ValidationErr::CostExceeded
            | ValidationErr::Other(_) => TxDelivery::TryAnotherPeer,
            ValidationErr::UnresolvedInput | ValidationErr::UnresolvedDataInput => {
                TxDelivery::HoldOff
            }
        },
    }
}

/// Whether admission read the bytes before refusing them, so that the same
/// bytes from another peer would fail the same way on this tip.
fn is_verdict_on_the_copy(reason: &RejectReason) -> bool {
    delivery_after_rejection(reason) == TxDelivery::TryAnotherPeer
        && !matches!(
            reason,
            RejectReason::IbdGated
                | RejectReason::PeerBudgetExhausted
                | RejectReason::GlobalBudgetExhausted
        )
}

/// Run a transaction delivered by `peer` through admission and record with the
/// coordinator what that means for fetching `tx_id`.
pub(super) fn admit_delivered_transaction(
    state: &mut NodeState,
    peer: PeerId,
    tx_id: &[u8; 32],
    tx_bytes: &[u8],
    now: Instant,
) -> Vec<Action> {
    let tip = state.store.chain_state_meta().best_full_block_id;
    // Bytes over the size limit were not compared with the id they came under,
    // so a failed copy is known by both.
    let bytes_hash = ergo_primitives::digest::blake2b256(tx_bytes);
    let copy = [&tx_id[..], bytes_hash.as_bytes()].concat();
    let copy = *ergo_primitives::digest::blake2b256(&copy).as_bytes();
    let (reason, actions) = if state.coordinator.is_failed_transaction_copy(&copy, &tip) {
        debug!(
            peer = %peer,
            tx = %hex::encode(tx_id),
            outcome = "already_failed",
            "modifier received",
        );
        (None, Vec::new())
    } else {
        let (outcome, actions) = admit_transaction(state, peer, tx_bytes, now);
        match outcome {
            AdmissionOutcome::Admitted { .. } => {
                state
                    .coordinator
                    .on_transaction_outcome(peer, tx_id, TxDelivery::Settled, now);
                return actions;
            }
            AdmissionOutcome::Rejected { reason } => (Some(reason), actions),
        }
    };
    let delivery = reason
        .as_ref()
        .map_or(TxDelivery::TryAnotherPeer, delivery_after_rejection);
    if reason.as_ref().is_some_and(is_verdict_on_the_copy) {
        state.coordinator.note_failed_transaction_copy(copy, tip);
    }
    state
        .coordinator
        .on_transaction_outcome(peer, tx_id, delivery, now);
    actions
}

pub(super) fn admit_transaction(
    state: &mut NodeState,
    peer: PeerId,
    tx_bytes: &[u8],
    now: Instant,
) -> (AdmissionOutcome, Vec<Action>) {
    let owned = match build_tip_context(state) {
        Some(o) => o,
        // Too early in bootstrap to validate anything — mempool tick
        // will IBD-gate us anyway. Drop silently; peer gets no
        // penalty because this is our problem, not theirs.
        None => {
            return (
                AdmissionOutcome::Rejected {
                    reason: RejectReason::TipUnready,
                },
                Vec::new(),
            )
        }
    };
    let size = tx_bytes.len();
    let (outcome, actions) = {
        let tip_ctx = owned.as_mempool_ctx(
            state
                .store
                .as_utxo()
                .expect("utxo-only: mempool admission is gated off in digest mode"),
        );
        let (outcome, actions) = state.mempool.process(
            tx_bytes,
            TxSource::Peer(peer),
            now,
            &tip_ctx,
            &ErgoValidator,
        );
        // P2 observability: this is the peer-sourced admission path
        // (`TxSource::Peer`), so every outcome here counts toward the
        // peer-tx admit/reject Prometheus counters surfaced via
        // `/metrics`. The per-tx `debug` traces stay at `debug` (no `info`
        // promotion) — the always-on counters give aggregate visibility,
        // the debug lines give per-tx detail when needed. API/Wallet
        // admissions go through `admit_api_transaction` and are not counted
        // here.
        match &outcome {
            AdmissionOutcome::Admitted { tx_id, fee, .. } => {
                state.mempool_peer_tx_admitted_total =
                    state.mempool_peer_tx_admitted_total.saturating_add(1);
                debug!(
                    tx = %hex::encode(tx_id.as_bytes()),
                    peer = %peer,
                    fee = fee,
                    size = size,
                    outcome = "admitted",
                    "modifier received",
                );
            }
            AdmissionOutcome::Rejected { reason } => {
                state.mempool_peer_tx_rejected_total =
                    state.mempool_peer_tx_rejected_total.saturating_add(1);
                debug!(
                    peer = %peer,
                    size = size,
                    outcome = "rejected",
                    reason = ?reason,
                    "modifier received",
                );
            }
        }
        (outcome, actions)
    };
    (outcome, route_mempool_actions(state, actions))
}

/// Classify an incoming `POST /transactions*` / `/api/v1/mempool/*`
/// submission as trusted-local or public-untrusted.
///
/// The `api_key` gate never covers submission routes (unauthenticated by
/// design — see `docs/configuration.md`'s API security notes), so the
/// only trust signal this node has is bind scope: on the default loopback
/// `[api] bind`, only local processes can reach this handler at all, so
/// `TxSource::Api` (local reserve) is correct. Once the operator opts
/// into `[api] public_bind = true` with a non-loopback bind, this path is
/// reachable by arbitrary internet callers indistinguishable from the
/// operator's own tooling — classify as `TxSource::PublicApi` so it
/// contends for the shared global budget like peer traffic and can never
/// exhaust `local_reserved` (the reserve the operator's own wallet
/// submissions depend on staying available).
fn api_tx_source(state: &NodeState) -> TxSource {
    if state.api_publicly_bound {
        TxSource::PublicApi
    } else {
        TxSource::Api
    }
}

/// Drive an API submission through the same admission pipeline peers
/// use. `Broadcast` mode runs `Mempool::process` (steps 0–14 then
/// commit then Inv); `CheckOnly` runs `Mempool::check` (steps 0–14,
/// no commit, no Inv). Both still mutate the anti-DoS bookkeeping.
///
/// Returns the hex-encoded tx_id on success; on rejection, returns
/// the wire-shaped `SubmitError`.
pub(super) fn admit_api_transaction(
    state: &mut NodeState,
    bytes: &[u8],
    mode: SubmitMode,
    now: Instant,
) -> Result<String, SubmitError> {
    // No admission pipeline without a mempool (digest mode, or mempool
    // disabled by config): reject as Disabled rather than failing deeper
    // with a misleading tip/context error. `Mempool::process`/`check`
    // already short-circuit to this reason when disabled; guarding here
    // keeps the digest backend off the `as_utxo()` path below entirely.
    if !state.mempool.config().enabled {
        return Err(reject_to_submit_error(RejectReason::Disabled));
    }
    let owned = match build_tip_context(state) {
        Some(o) => o,
        None => {
            return Err(reject_to_submit_error(RejectReason::TipUnready));
        }
    };
    let (tx_id, actions) =
        match mode {
            SubmitMode::Broadcast => {
                let source = api_tx_source(state);
                let (outcome, actions) =
                    {
                        let tip_ctx =
                            owned.as_mempool_ctx(state.store.as_utxo().expect(
                                "utxo-only: mempool admission is gated off in digest mode",
                            ));
                        state
                            .mempool
                            .process(bytes, source, now, &tip_ctx, &ErgoValidator)
                    };
                let tx_id = match outcome {
                    AdmissionOutcome::Admitted { tx_id, .. } => Ok(hex::encode(tx_id.as_bytes())),
                    AdmissionOutcome::Rejected { reason } => Err(reject_to_submit_error(reason)),
                };
                (tx_id, actions)
            }
            SubmitMode::CheckOnly => {
                let source = api_tx_source(state);
                let (outcome, actions) =
                    {
                        let tip_ctx =
                            owned.as_mempool_ctx(state.store.as_utxo().expect(
                                "utxo-only: mempool admission is gated off in digest mode",
                            ));
                        state
                            .mempool
                            .check(bytes, source, now, &tip_ctx, &ErgoValidator)
                    };
                let tx_id = match outcome {
                    CheckOutcome::WouldAdmit { validated, .. } => {
                        Ok(hex::encode(validated.tx_id.as_bytes()))
                    }
                    CheckOutcome::Rejected { reason } => Err(reject_to_submit_error(reason)),
                };
                (tx_id, actions)
            }
        };
    // Route admission's mempool actions into outer-loop Actions and FLUSH
    // them. A Broadcast submit emits a BroadcastInv, which becomes one
    // SendToPeer(Inv) per connected peer — flushing announces the tx so it
    // propagates across the network. The peer path flushes via its caller;
    // the API path returns a tx_id string, so it must flush here. Without
    // this the tx is admitted to the local pool but never advertised, so
    // peers never learn of it (and on a node not itself mining, it never
    // confirms). CheckOnly emits no commit-only actions, so this is a
    // no-op there.
    let to_broadcast = route_mempool_actions(state, actions);
    let inv_peers = to_broadcast
        .iter()
        .filter(|a| matches!(a, Action::SendToPeer { code, .. } if *code == ergo_p2p::message::CODE_INV))
        .count();
    if inv_peers > 0 {
        if let Ok(id) = &tx_id {
            // Make the announce step visible at INFO so an admitted-but-not-
            // propagated tx is diagnosable from the log (its absence after
            // `mempool_tx_admitted source=api` is the symptom).
            tracing::info!(tx_id = %id, peers = inv_peers, "api tx announced to peers");
        }
    }
    flush_actions(state, to_broadcast);
    tx_id
}

/// Shape a mempool rejection into the wire-level `SubmitError` payload
/// the operator API returns. `ValidationErr::Other(s)` short-circuits
/// because the message body already carries the explanation.
pub(super) fn reject_to_submit_error(reason: RejectReason) -> SubmitError {
    let (reason_str, detail) = match reason {
        RejectReason::Disabled => (
            "disabled",
            Some("mempool admission is disabled by config".to_string()),
        ),
        RejectReason::IbdGated => (
            "ibd_gated",
            Some("node is still syncing — header chain not yet near tip".to_string()),
        ),
        RejectReason::TipUnready => (
            "tip_unready",
            Some("tip context not yet built (cold headers)".to_string()),
        ),
        RejectReason::PeerBudgetExhausted => (
            "budget_exhausted",
            Some("per-peer cost budget exhausted".to_string()),
        ),
        RejectReason::GlobalBudgetExhausted => (
            "budget_exhausted",
            Some("global cost budget exhausted".to_string()),
        ),
        RejectReason::SizeLimit => ("size_limit", None),
        RejectReason::RecentlyUnresolved => ("recently_unresolved", None),
        RejectReason::Deserialize => ("deserialize", None),
        RejectReason::NonCanonical => ("non_canonical", None),
        RejectReason::KnownInvalid => ("known_invalid", None),
        RejectReason::Duplicate => ("duplicate", None),
        RejectReason::Structural => ("structural", None),
        RejectReason::BelowMinFee => ("below_min_fee", None),
        RejectReason::StorageRentPolicy => (
            "storage_rent_policy",
            Some("Mempool policy declines a storage rent collection transaction".into()),
        ),
        RejectReason::UnresolvedInput => ("unresolved_input", None),
        RejectReason::UnresolvedDataInput => ("unresolved_data_input", None),
        RejectReason::ValidationFailed { kind } => match kind {
            ValidationErr::Deserialize => ("deserialize", None),
            ValidationErr::NonCanonical => ("non_canonical", None),
            ValidationErr::Structural => ("structural", None),
            ValidationErr::UnresolvedInput => ("unresolved_input", None),
            ValidationErr::UnresolvedDataInput => ("unresolved_data_input", None),
            ValidationErr::ScriptFailed => ("script_failed", None),
            ValidationErr::MonetaryFailed => ("monetary_failed", None),
            ValidationErr::CostExceeded => ("cost_exceeded", None),
            ValidationErr::ReemissionPolicy => ("reemission_policy", None),
            ValidationErr::ScriptPolicy => (
                "script_policy",
                Some(
                    "Mempool policy declines a script over a local evaluation limit, or a proof longer than its check reads"
                        .into(),
                ),
            ),
            ValidationErr::SerializedForm => (
                "serialized_form",
                Some(
                    "Mempool policy declines a transaction that cannot be put into a block as it is"
                        .into(),
                ),
            ),
            ValidationErr::OutputPolicy => (
                "output_policy",
                Some(
                    "Mempool policy declines an output of the transaction; check its script and registers"
                        .into(),
                ),
            ),
            ValidationErr::Other(s) => {
                return SubmitError {
                    reason: "validation_failed".to_string(),
                    detail: Some(s),
                }
            }
        },
        RejectReason::DoubleSpendLoser => (
            "double_spend_loser",
            Some("replacement weight too low".to_string()),
        ),
        RejectReason::PoolFull => ("pool_full", None),
        RejectReason::InsertCollision => (
            "insert_collision",
            Some("internal: investigate if seen".to_string()),
        ),
    };
    SubmitError {
        reason: reason_str.to_string(),
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::tests::make_state;

    // ----- happy path -----

    /// Every rejection the pool can give reaches `/api/v1` with a reason of
    /// its own, never as a bare `bad_request`.
    #[test]
    fn every_rejection_has_a_native_api_reason() {
        use ergo_api::v1::error::Reason;
        let kinds = [
            ValidationErr::Deserialize,
            ValidationErr::NonCanonical,
            ValidationErr::Structural,
            ValidationErr::UnresolvedInput,
            ValidationErr::UnresolvedDataInput,
            ValidationErr::ScriptFailed,
            ValidationErr::MonetaryFailed,
            ValidationErr::CostExceeded,
            ValidationErr::ReemissionPolicy,
            ValidationErr::ScriptPolicy,
            ValidationErr::SerializedForm,
            ValidationErr::OutputPolicy,
            ValidationErr::Other("why".into()),
        ];
        let reasons = [
            RejectReason::Disabled,
            RejectReason::IbdGated,
            RejectReason::TipUnready,
            RejectReason::PeerBudgetExhausted,
            RejectReason::GlobalBudgetExhausted,
            RejectReason::SizeLimit,
            RejectReason::RecentlyUnresolved,
            RejectReason::Deserialize,
            RejectReason::NonCanonical,
            RejectReason::KnownInvalid,
            RejectReason::Duplicate,
            RejectReason::Structural,
            RejectReason::BelowMinFee,
            RejectReason::StorageRentPolicy,
            RejectReason::UnresolvedInput,
            RejectReason::UnresolvedDataInput,
            RejectReason::DoubleSpendLoser,
            RejectReason::PoolFull,
            RejectReason::InsertCollision,
        ]
        .into_iter()
        .chain(
            kinds
                .into_iter()
                .map(|kind| RejectReason::ValidationFailed { kind }),
        );
        for reason in reasons {
            let verb = reject_to_submit_error(reason).reason;
            assert_ne!(
                ergo_api::v1::submit_reason(&verb),
                Reason::BadRequest,
                "{verb}"
            );
        }
    }

    /// Default fixture state mirrors the default `[api] bind` (loopback):
    /// the operator's own tooling is the only thing that can reach the API
    /// submit path, so it keeps drawing on the trusted local reserve.
    #[test]
    fn api_tx_source_loopback_bind_classifies_local() {
        let tmp = tempfile::tempdir().unwrap();
        let state = make_state(&tmp.path().join("utxo.redb"));
        assert!(
            !state.api_publicly_bound,
            "fixture precondition: loopback by default"
        );
        assert!(matches!(api_tx_source(&state), TxSource::Api));
    }

    /// Once the operator opts into a non-loopback `[api] bind`
    /// (`public_bind = true`), an unauthenticated caller is
    /// indistinguishable from the operator's own tooling — the fix under
    /// test routes that traffic away from the local reserve.
    #[test]
    fn api_tx_source_public_bind_classifies_public_api() {
        let tmp = tempfile::tempdir().unwrap();
        let mut state = make_state(&tmp.path().join("utxo.redb"));
        state.api_publicly_bound = true;
        assert!(matches!(api_tx_source(&state), TxSource::PublicApi));
    }

    // ----- oracle parity -----

    /// The classification feeds straight into `TxSource::budget_source()`
    /// (ergo-mempool's own concern, pinned there too) — cross-checked here
    /// so a future refactor of either side can't silently reintroduce the
    /// reserve-exhaustion hole this fix closes.
    #[test]
    fn public_api_classification_never_maps_to_the_local_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let mut state = make_state(&tmp.path().join("utxo.redb"));
        state.api_publicly_bound = true;
        let source = api_tx_source(&state);
        assert_eq!(
            source.budget_source(),
            ergo_mempool::budget::BudgetSource::PublicApi
        );
        assert_ne!(
            source.budget_source(),
            ergo_mempool::budget::BudgetSource::Local
        );
    }
}
