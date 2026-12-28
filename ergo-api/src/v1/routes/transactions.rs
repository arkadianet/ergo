//! `transactions/*` reads + submit/check. `GET /transactions/{tx_id}` unifies
//! the confirmed (extra-index) and unconfirmed (mempool overlay) views behind
//! one shape; `POST /transactions/{submit,check}` are the canonical submit
//! paths (`mempool/{submit,check}` stays a documented alias, added by the
//! mempool group). The tx-intelligence members (build / simulate /
//! fee-estimate / status) are a separate group and are not here.

use std::collections::HashMap;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::Json;

use ergo_indexer_types::{IndexerQuery, IndexerStatus, TxId};
use ergo_primitives::digest::ModifierId;
use ergo_ser::address::encode_address;
use ergo_ser::address::NetworkPrefix;
use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
use serde_json::json;

use super::dto::{confirmations, unix_ms_to_iso, V1Asset, V1Box, V1Tx};
use super::mempool::read_pool_transaction;
use super::{parse_id32, V1State};
use crate::blockchain::{
    build_indexed_box_response, build_indexed_tx_response, IndexedErgoBoxResponse,
};
use crate::types::{RawTransactionBytes, SubmitError, SubmitMode};
use crate::v1::blocking::ReadLane;
use crate::v1::error::{v1_error, Reason, V1Error};

/// Fee-proposition ErgoTree, canonical wire hex. Oracle-pinned against
/// `test-vectors/mainnet/fee_proposition.hex` (the same fixture the mempool
/// validator derives its constant from) by [`tests::fee_proposition_hex_matches_oracle`];
/// duplicated here as a hex string rather than taking an `ergo-mempool`
/// dependency into the API crate.
pub(super) const FEE_PROPOSITION_ERGO_TREE_HEX: &str = "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304";

const REGISTER_NAMES: [&str; 6] = ["R4", "R5", "R6", "R7", "R8", "R9"];

fn invalid_tx_id() -> Response {
    v1_error(
        Reason::InvalidTxId,
        "tx_id is not a 64-character lowercase hex string",
        "supply an unprefixed lowercase hex transaction id",
    )
}

// ----- GET /transactions/{tx_id} -----------------------------------------

/// `GET /api/v1/transactions/{tx_id}` — one transaction, confirmed (indexer)
/// first then the mempool overlay. The single source of truth for "is this
/// on-chain yet" (`confirmed`).
#[utoipa::path(
    get, path = "/api/v1/transactions/{tx_id}", tag = "transactions",
    params(("tx_id" = String, Path, description = "64-char lowercase hex transaction id")),
    responses(
        (status = 200, description = "Transaction (confirmed or pooled)", body = V1Tx),
        (status = 400, description = "Malformed tx id", body = V1Error),
        (status = 404, description = "Unknown, confirmed or pooled", body = V1Error),
        (status = 409, description = "Extra index disabled", body = V1Error),
        (status = 500, description = "Failed to assemble the transaction response; internal_error on read failure", body = V1Error),
        (status = 503, description = "Extra index syncing/halted; overloaded (Retry-After: 1) or shutting_down", body = V1Error),
        (status = 504, description = "Read timed out (timeout)", body = V1Error),
    ),
)]
pub async fn tx_by_id(State(state): State<V1State>, Path(tx_id_hex): Path<String>) -> Response {
    let Some(raw) = parse_id32(&tx_id_hex) else {
        return invalid_tx_id();
    };
    let tx_id = TxId::from_bytes(raw);

    let Some(indexer) = state.indexer.clone() else {
        return v1_error(
            Reason::IndexerDisabled,
            "transaction reads require the extra index",
            "start the node with [indexer] enabled = true",
        );
    };
    match indexer.status() {
        IndexerStatus::CaughtUp => {}
        IndexerStatus::Syncing if state.indexing_the_tip(indexer.as_ref()) => {}
        IndexerStatus::Migrating => {
            return v1_error(
                Reason::IndexerSyncing,
                "the extra index is migrating",
                "retry once GET /api/v1/indexer/status reports caught up",
            )
        }
        IndexerStatus::Syncing => {
            return v1_error(
                Reason::IndexerSyncing,
                "the extra index is still syncing",
                "retry once GET /api/v1/indexer/status reports caught up",
            )
        }
        IndexerStatus::Halted(reason) => {
            return v1_error(
                Reason::IndexerHalted,
                "the extra index is halted",
                format!("halt reason: {reason:?}"),
            )
        }
    }

    state
        .blocking
        .clone()
        .run(ReadLane::Point, move || {
            // Confirmed path: extra-index wins over a same-id pool entry.
            let indexed_tx = match indexer.tx_by_id(&tx_id) {
                Ok(value) => value,
                Err(error) => return crate::v1::routes::indexer_read_failed(error),
            };
            if let Some(itx) = indexed_tx {
                let bstate = state.blockchain_state(&indexer);
                return match build_indexed_tx_response(&bstate, &itx) {
                    Ok(resp) => {
                        let best = state.read.sync().best_full_block_height;
                        Json(confirmed_tx(resp, best)).into_response()
                    }
                    Err(detail) => v1_error(
                        Reason::InternalError,
                        "failed to assemble the confirmed transaction",
                        detail,
                    ),
                };
            }

            // Unconfirmed path: coherent single-snapshot pool read.
            if let Some((bytes, pool_outputs)) = state.mempool.pool_tx_detail(&tx_id) {
                return match unconfirmed_tx(&state, indexer.as_ref(), &tx_id, &bytes, &pool_outputs)
                {
                    Ok(tx) => Json(tx).into_response(),
                    Err(detail) => v1_error(
                        Reason::InternalError,
                        "failed to assemble the unconfirmed transaction",
                        detail,
                    ),
                };
            }

            if let Some(not_yet) = state.may_be_in_the_newest_block() {
                return not_yet;
            }
            v1_error(
                Reason::TxNotFound,
                "no transaction with that id, confirmed or pooled",
                "the id is well-formed but unknown to this node",
            )
        })
        .await
}

/// Sum output values paying the fee proposition. Output-side only, so it is
/// computable even when some inputs are unresolved.
pub(super) fn fee_from_hex_values<S: AsRef<str>>(outputs: impl Iterator<Item = (S, u64)>) -> u64 {
    outputs
        .filter(|(tree, _)| tree.as_ref() == FEE_PROPOSITION_ERGO_TREE_HEX)
        .map(|(_, v)| v)
        .sum()
}

fn v1box_from_indexed(b: IndexedErgoBoxResponse, best_full_block_height: u32) -> V1Box {
    let inclusion = b.inclusion_height;
    V1Box {
        box_id: b.box_id,
        value: Some(b.value.to_string()),
        ergo_tree: Some(b.ergo_tree),
        address: Some(b.address),
        assets: Some(
            b.assets
                .into_iter()
                .map(|a| V1Asset {
                    token_id: a.token_id,
                    amount: a.amount.to_string(),
                })
                .collect(),
        ),
        registers: Some(b.additional_registers),
        creation_height: Some(b.creation_height),
        tx_id: Some(b.transaction_id),
        output_index: Some(b.index),
        spent_by: b.spent_transaction_id,
        confirmed: true,
        inclusion_height: Some(inclusion),
        confirmations: Some(confirmations(best_full_block_height, inclusion)),
        global_index: Some(b.global_index),
        spending_proof: None,
        decoded: None,
    }
}

fn confirmed_tx(
    resp: crate::blockchain::IndexedErgoTransactionResponse,
    best_full_block_height: u32,
) -> V1Tx {
    let fee = fee_from_hex_values(resp.outputs.iter().map(|o| (o.ergo_tree.as_str(), o.value)));
    let inclusion = resp.inclusion_height;
    let timestamp = resp.timestamp;
    V1Tx {
        tx_id: resp.id,
        confirmed: true,
        inclusion_height: Some(inclusion),
        confirmations: Some(i64::from(resp.num_confirmations)),
        header_id: Some(resp.block_id),
        timestamp_unix_ms: Some(timestamp),
        timestamp_iso: Some(unix_ms_to_iso(timestamp)),
        index_in_block: Some(resp.index),
        global_index: Some(resp.global_index),
        size_bytes: resp.size.max(0) as u32,
        fee: fee.to_string(),
        inputs: resp
            .inputs
            .into_iter()
            .map(|b| v1box_from_indexed(b, best_full_block_height))
            .collect(),
        data_inputs: resp.data_inputs.into_iter().map(|d| d.box_id).collect(),
        outputs: resp
            .outputs
            .into_iter()
            .map(|b| v1box_from_indexed(b, best_full_block_height))
            .collect(),
    }
}

/// Project a resolved `ErgoBox` (a confirmed UTXO, or a pool-parent output)
/// into the v1 box shape. `confirmed` distinguishes the two provenances.
fn v1box_from_ergo_box(
    network: NetworkPrefix,
    b: &ErgoBox,
    confirmed: bool,
) -> Result<V1Box, String> {
    let c = &b.candidate;
    let box_id = b.box_id().map_err(|e| format!("box_id: {e}"))?;
    let registers = c
        .split_registers()
        .map_err(|e| format!("register split: {e}"))?
        .into_iter()
        .enumerate()
        .map(|(i, bytes)| (REGISTER_NAMES[i].to_string(), hex::encode(bytes)))
        .collect();
    Ok(V1Box {
        box_id: hex::encode(box_id.as_bytes()),
        value: Some(c.value.to_string()),
        ergo_tree: Some(hex::encode(c.serialized_ergo_tree_bytes())),
        address: Some(encode_address(
            network,
            c.ergo_tree(),
            c.serialized_ergo_tree_bytes(),
        )),
        assets: Some(
            c.tokens
                .iter()
                .map(|t| V1Asset {
                    token_id: hex::encode(t.token_id.as_bytes()),
                    amount: t.amount.to_string(),
                })
                .collect(),
        ),
        registers: Some(registers),
        creation_height: Some(c.creation_height),
        tx_id: Some(hex::encode(b.transaction_id.as_bytes())),
        output_index: Some(b.index),
        spent_by: None,
        confirmed,
        inclusion_height: None,
        confirmations: None,
        global_index: None,
        spending_proof: None,
        decoded: None,
    })
}

/// An unresolved input of an unconfirmed tx: only its `box_id` is known — the
/// rest is honest `null`, never fabricated (§1.1).
fn v1box_unresolved(box_id_hex: String) -> V1Box {
    V1Box {
        box_id: box_id_hex,
        value: None,
        ergo_tree: None,
        address: None,
        assets: None,
        registers: None,
        creation_height: None,
        tx_id: None,
        output_index: None,
        spent_by: None,
        confirmed: false,
        inclusion_height: None,
        confirmations: None,
        global_index: None,
        spending_proof: None,
        decoded: None,
    }
}

fn unconfirmed_tx(
    state: &V1State,
    indexer: &dyn IndexerQuery,
    tx_id: &TxId,
    bytes: &[u8],
    pool_outputs: &HashMap<ergo_indexer_types::BoxId, ErgoBox>,
) -> Result<V1Tx, String> {
    let tx = read_pool_transaction(tx_id, bytes)?;
    let network = state.network;
    let self_tx_id = ModifierId::from_bytes(*tx_id.as_bytes());

    let fee = fee_from_hex_values(
        tx.output_candidates
            .iter()
            .map(|c| (hex::encode(c.serialized_ergo_tree_bytes()), c.value)),
    );

    let outputs = tx
        .output_candidates
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let eb = ErgoBox {
                candidate: <ErgoBoxCandidate as Clone>::clone(c),
                transaction_id: self_tx_id,
                index: i as u16,
            };
            v1box_from_ergo_box(network, &eb, false)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let inputs = tx
        .inputs
        .iter()
        .map(|input| {
            let box_id_hex = hex::encode(input.box_id.as_bytes());
            if let Some(b) = indexer.try_box_by_id(&input.box_id).map_err(|error| {
                tracing::warn!(%error, "v1 indexer input read failed");
                "the indexer store could not be read".to_string()
            })? {
                let resp = build_indexed_box_response(network, &b)?;
                Ok(v1box_from_indexed(
                    resp,
                    state.read.sync().best_full_block_height,
                ))
            } else if let Some(eb) = pool_outputs.get(&input.box_id) {
                v1box_from_ergo_box(network, eb, false)
            } else {
                Ok(v1box_unresolved(box_id_hex))
            }
        })
        .collect::<Result<Vec<_>, String>>()?;

    let data_inputs = tx
        .data_inputs
        .iter()
        .map(|d| hex::encode(d.box_id.as_bytes()))
        .collect();

    Ok(V1Tx {
        tx_id: hex::encode(tx_id.as_bytes()),
        confirmed: false,
        inclusion_height: None,
        confirmations: None,
        header_id: None,
        timestamp_unix_ms: None,
        timestamp_iso: None,
        index_in_block: None,
        global_index: None,
        size_bytes: bytes.len() as u32,
        fee: fee.to_string(),
        inputs,
        data_inputs,
        outputs,
    })
}

// ----- POST /transactions/{submit,check} ---------------------------------

/// `POST /api/v1/transactions/submit` — broadcast raw tx bytes into the pool.
/// Also mounted at `POST /api/v1/mempool/submit` (Overlap O1 — same handler,
/// documented alias, not a second implementation).
#[utoipa::path(
    post, path = "/api/v1/transactions/submit", tag = "transactions",
    request_body = RawTransactionBytes,
    responses(
        (status = 200, description = "Admitted — `{ tx_id }`", body = serde_json::Value),
        (status = 400, description = "Rejected by admission (deserialize/insufficient_fee/double_spend/unresolved_input/script_error/...)", body = V1Error),
        (status = 409, description = "Already in the pool (duplicate), or the node takes no transactions (submit_disabled)", body = V1Error),
        (status = 503, description = "Node still syncing (node_not_ready) or busy (overloaded), both with Retry-After; or shutting down", body = V1Error),
        (status = 504, description = "Admission timed out", body = V1Error),
    ),
)]
pub async fn submit(State(state): State<V1State>, body: Bytes) -> Response {
    submit_inner(state, body, SubmitMode::Broadcast).await
}

/// `POST /api/v1/transactions/check` — validate raw tx bytes without
/// broadcasting. Also mounted at `POST /api/v1/mempool/check` (Overlap O1).
#[utoipa::path(
    post, path = "/api/v1/transactions/check", tag = "transactions",
    request_body = RawTransactionBytes,
    responses(
        (status = 200, description = "Would be admitted — `{ tx_id }`", body = serde_json::Value),
        (status = 400, description = "Would be rejected by admission", body = V1Error),
        (status = 409, description = "Already in the pool (duplicate), or the node takes no transactions (submit_disabled)", body = V1Error),
        (status = 503, description = "Node still syncing (node_not_ready) or busy (overloaded), both with Retry-After; or shutting down", body = V1Error),
        (status = 504, description = "Admission timed out", body = V1Error),
    ),
)]
pub async fn check(State(state): State<V1State>, body: Bytes) -> Response {
    submit_inner(state, body, SubmitMode::CheckOnly).await
}

async fn submit_inner(state: V1State, body: Bytes, mode: SubmitMode) -> Response {
    let Some(submit) = state.submit.clone() else {
        return v1_error(
            Reason::SubmitDisabled,
            "transaction submission is not wired on this node",
            "the submit channel is unavailable in this configuration",
        );
    };
    match submit.submit_transaction(body.to_vec(), mode).await {
        Ok(tx_id) => (axum::http::StatusCode::OK, Json(json!({ "tx_id": tx_id }))).into_response(),
        Err(error) => submit_refused(error),
    }
}

/// The answer to a refused submission: the reason of the admission pipeline,
/// and what the caller can do about it where the pipeline does not say.
pub(crate) fn submit_refused(SubmitError { reason, detail }: SubmitError) -> Response {
    let mapped = submit_reason(&reason);
    let (message, advice) = match mapped {
        Reason::Duplicate => (
            "the transaction is already in the pool",
            "it was submitted before; sending it again changes nothing",
        ),
        Reason::NodeNotReady => (
            "the node cannot judge transactions yet",
            "retry once GET /api/v1/node/readiness reports ready",
        ),
        Reason::Overloaded => (
            "the node cannot take the transaction now",
            "retry later, or raise the fee if the pool is full",
        ),
        Reason::Timeout => (
            "the node did not answer in time; it may still take the transaction",
            "look the transaction up before you send another",
        ),
        Reason::ShuttingDown => ("the node is shutting down", ""),
        Reason::SubmitDisabled => ("the node takes no transactions", ""),
        other => (
            "transaction rejected by admission",
            match other {
                Reason::InsufficientFee => "the fee is below this node's minimum",
                Reason::DoubleSpend => "a pending transaction spends one of its inputs",
                Reason::UnresolvedInput => {
                    "an input is neither in the UTXO set nor in the pool; it may be spent already"
                }
                Reason::UnresolvedDataInput => {
                    "a data input is neither in the UTXO set nor in the pool"
                }
                Reason::RecentlyUnresolved => {
                    "an input was unknown a moment ago; retry in a minute"
                }
                Reason::KnownInvalid => "the same bytes failed on this tip before",
                Reason::MonetaryFailed => "inputs and outputs do not balance",
                Reason::TooBig => "the transaction is larger than this node takes",
                Reason::CostLimit => "its scripts cost more than a block allows",
                Reason::ScriptError => "a spending proof does not satisfy its script",
                _ => "",
            },
        ),
    };
    let mut response = v1_error(
        mapped,
        message,
        detail
            .filter(|detail| !detail.is_empty())
            .unwrap_or_else(|| advice.to_owned()),
    );
    let retry_after = match mapped {
        Reason::NodeNotReady => Some("30"),
        Reason::Overloaded => Some("5"),
        _ => None,
    };
    if let Some(seconds) = retry_after {
        response.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from_static(seconds),
        );
    }
    response
}

/// Map the admission pipeline's `reason` verbs onto the canonical v1
/// [`Reason`] enum. The HTTP status follows from the reason: 503 where the
/// node cannot take a transaction at the moment, 504 for timeout, 500 for
/// internal, 409 for one it already has, 400 for one it refuses.
#[doc(hidden)] // `ergo-node` tests that every verb it sends has a reason.
pub fn submit_reason(reason: &str) -> Reason {
    match reason {
        "deserialize" => Reason::Deserialize,
        "non_canonical" => Reason::NonCanonical,
        "double_spend" | "double_spend_loser" => Reason::DoubleSpend,
        "insufficient_fee" | "below_min_fee" => Reason::InsufficientFee,
        "too_big" | "size_limit" => Reason::TooBig,
        "invalid" => Reason::Invalid,
        "insufficient_funds" => Reason::InsufficientFunds,
        "no_inputs_found" => Reason::NoInputsFound,
        "dust_change" => Reason::DustChange,
        "stale_candidate" => Reason::StaleCandidate,
        "forced_tx_exceeds_budget" => Reason::ForcedTxExceedsBudget,
        "insufficient_signatures" => Reason::InsufficientSignatures,
        "script_error" | "script_failed" => Reason::ScriptError,
        "unresolved_input" => Reason::UnresolvedInput,
        "unresolved_data_input" => Reason::UnresolvedDataInput,
        "recently_unresolved" => Reason::RecentlyUnresolved,
        "known_invalid" => Reason::KnownInvalid,
        "duplicate" => Reason::Duplicate,
        "structural" => Reason::Structural,
        "monetary_failed" => Reason::MonetaryFailed,
        "validation_failed" => Reason::ValidationFailed,
        "reemission_policy" => Reason::ReemissionPolicy,
        "script_policy" => Reason::ScriptPolicy,
        "output_policy" => Reason::OutputPolicy,
        "serialized_form" => Reason::SerializedForm,
        "storage_rent_policy" => Reason::StorageRentPolicy,
        "cost_limit" | "cost_exceeded" => Reason::CostLimit,
        "too_deep" => Reason::TooDeep,
        "invalid_pow" => Reason::InvalidPow,
        "tip_unready" | "ibd_gated" => Reason::NodeNotReady,
        "overloaded" | "budget_exhausted" | "pool_full" => Reason::Overloaded,
        "shutting_down" => Reason::ShuttingDown,
        "disabled" => Reason::SubmitDisabled,
        "route_disabled" => Reason::RouteUnavailable,
        "timeout" => Reason::Timeout,
        "internal_error" | "insert_collision" => Reason::InternalError,
        // Unknown reason from a future admission verb: fail closed as a 400.
        _ => Reason::BadRequest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ----- oracle parity -----

    #[test]
    fn fee_proposition_hex_matches_oracle() {
        let fixture = std::fs::read_to_string("../test-vectors/mainnet/fee_proposition.hex")
            .expect("test-vectors/mainnet/fee_proposition.hex present");
        assert_eq!(FEE_PROPOSITION_ERGO_TREE_HEX, fixture.trim());
    }

    // ----- happy path -----

    #[test]
    fn submit_reason_maps_transient_trio_and_defaults() {
        assert_eq!(submit_reason("overloaded"), Reason::Overloaded);
        assert_eq!(submit_reason("timeout"), Reason::Timeout);
        assert_eq!(submit_reason("internal_error"), Reason::InternalError);
        assert_eq!(submit_reason("deserialize"), Reason::Deserialize);
        // A future/unknown verb fails closed as a 400.
        assert_eq!(submit_reason("brand_new_verb"), Reason::BadRequest);
    }

    /// What a client sees for a refused submission: a reason it can act on, a
    /// status that says whose turn it is, and always some explanation.
    #[tokio::test]
    async fn a_refused_submission_says_why() {
        for (verb, detail, status, reason, retry) in [
            ("below_min_fee", None, 400, "insufficient_fee", false),
            ("double_spend_loser", None, 400, "double_spend", false),
            ("unresolved_input", None, 400, "unresolved_input", false),
            ("script_failed", None, 400, "script_error", false),
            (
                "script_policy",
                Some("over a limit"),
                400,
                "script_policy",
                false,
            ),
            ("duplicate", None, 409, "duplicate", false),
            (
                "tip_unready",
                Some("cold headers"),
                503,
                "node_not_ready",
                true,
            ),
            ("ibd_gated", None, 503, "node_not_ready", true),
            ("pool_full", None, 503, "overloaded", true),
            ("timeout", None, 504, "timeout", false),
        ] {
            let response = submit_refused(SubmitError {
                reason: verb.into(),
                detail: detail.map(str::to_owned),
            });
            assert_eq!(response.status().as_u16(), status, "{verb}");
            let has_retry = response
                .headers()
                .contains_key(axum::http::header::RETRY_AFTER);
            assert_eq!(has_retry, retry, "{verb}");
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["error"]["reason"], reason, "{verb}");
            let shown = body["error"]["detail"].as_str().unwrap();
            match detail {
                Some(detail) => assert_eq!(shown, detail),
                None => assert!(!shown.is_empty(), "{verb}"),
            }
        }
    }

    #[test]
    fn parse_id32_accepts_lowercase_rejects_uppercase_and_bad_len() {
        let lower = "a".repeat(64);
        assert!(
            parse_id32(&lower).is_some(),
            "canonical lowercase id decodes"
        );
        // Uppercase / mixed case decode to identical bytes but are non-canonical
        // — rejected, aligned with `valid_modifier_id` used by the chain routes.
        assert!(parse_id32(&"A".repeat(64)).is_none(), "uppercase rejected");
        assert!(
            parse_id32(&format!("{}{}", "a".repeat(63), "B")).is_none(),
            "mixed case rejected"
        );
        // Length + non-hex still rejected.
        assert!(parse_id32(&"a".repeat(63)).is_none(), "too short");
        assert!(parse_id32(&"a".repeat(65)).is_none(), "too long");
        assert!(parse_id32(&"g".repeat(64)).is_none(), "non-hex");
    }

    #[test]
    fn fee_sums_only_fee_proposition_outputs() {
        let other = "0008cd02aaaa";
        let sum = fee_from_hex_values(
            [
                (FEE_PROPOSITION_ERGO_TREE_HEX, 1_100_000u64),
                (other, 9_000_000),
                (FEE_PROPOSITION_ERGO_TREE_HEX, 100),
            ]
            .into_iter(),
        );
        assert_eq!(sum, 1_100_100);
    }
}
