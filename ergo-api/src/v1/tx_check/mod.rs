//! `POST /api/v1/transactions/check`: everything that is wrong with a
//! transaction, for the person who wrote it.
//!
//! The route reads the body and says where it is malformed. The node judges
//! the transaction behind [`NodeTxCheck`]. The work runs in the compute pool
//! of the `script/*` routes, under their cost and memory limits
//! ([`ScriptConfig`]) and in their rate-limit class.

mod body;
mod report;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::State;
use axum::http::{header::CONTENT_TYPE, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use ergo_ser::ergo_box::ErgoBox;
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};

pub use report::*;

use super::auth::{require_tier, Tier, V1AuthConfig};
use super::error::{v1_error, Reason, V1Error};
use super::governor::{governor_mw, Governor, RouteClass};
use super::routes::extract::{body_too_large, V1Query};
use super::script::ScriptConfig;
use super::ComputePool;
use crate::v1::query_names::known_names_only;

/// Largest transaction the route looks at.
const MAX_TRANSACTION_BYTES: usize = 512 * 1024;
/// How long the search for the false conditions may go on.
const EXPLANATION_TIME: Duration = Duration::from_secs(5);

/// A transaction to check, and the bounds of the check.
#[derive(Debug)]
pub struct TxCheckRequest {
    pub bytes: Vec<u8>,
    /// Boxes the caller sent along, by id; each has the id it is under.
    pub boxes: HashMap<[u8; 32], ErgoBox>,
    /// Whether to check the proofs. `None`: if any input has one.
    pub signed: Option<bool>,
    /// Whether to look at the pool's transactions.
    pub use_mempool: bool,
    /// Block cost units for all scripts evaluated for the answer together.
    pub max_cost: u64,
    /// Bytes the evaluation may hold.
    pub max_eval_bytes: u64,
    /// When to stop looking for explanations.
    pub deadline: Instant,
}

/// Why there is no report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxCheckError {
    /// The bytes are no transaction; says what and where.
    Unreadable(String),
    /// The node has no state to check against, now or at all.
    Unavailable(String),
    /// Reading the state failed; logged by the node.
    Internal,
}

/// The node's judgement of one transaction.
pub trait NodeTxCheck: Send + Sync {
    /// Check a transaction against the committed state. Blocking, and changes
    /// nothing in the node.
    fn check(&self, request: TxCheckRequest) -> Result<TxCheckReport, TxCheckError>;
}

#[derive(Clone)]
pub(crate) struct TxCheckState {
    pub node: Option<Arc<dyn NodeTxCheck>>,
    pub compute: ComputePool,
    pub limits: ScriptConfig,
}

/// Public like `script/*`, or for operators with `[api.script]
/// require_api_key = true`: the body can bring boxes with scripts of its own.
pub(crate) fn tx_check_router(
    state: TxCheckState,
    governor: Arc<Governor>,
    auth: Arc<V1AuthConfig>,
) -> Router {
    let tier = if state.limits.require_api_key {
        Tier::Operator
    } else {
        Tier::Public
    };
    known_names_only(Router::new().route("/api/v1/transactions/check", post(check)))
        .route_layer(axum::middleware::from_fn_with_state(
            governor.state(RouteClass::Compute),
            governor_mw,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            auth.state(tier),
            require_tier,
        ))
        .with_state(state)
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub struct TxCheckQuery {
    /// `false`: check against the last block only. Outputs of pool
    /// transactions are then unknown, and inputs the pool spends are free.
    mempool: Option<bool>,
    /// `true`: check the proofs even if there are none. `false`: do not check
    /// them. By default they are checked if any input has one.
    signed: Option<bool>,
}

/// The body: a transaction as `GET /blocks/{id}/transactions` returns it, an
/// EIP-12 transaction, or `{"bytes": "<hex>"}`.
#[derive(ToSchema)]
#[allow(dead_code)] // The schema of the documentation; `body` reads it.
pub struct TxCheckBody {
    /// The serialized transaction as hex, instead of all other fields.
    bytes: Option<String>,
    /// `boxId` and `spendingProof`, or `boxId` and `extension` when unsigned.
    /// With the data of the box as well (`value`, `ergoTree`, `assets`,
    /// `additionalRegisters`, `creationHeight`, `transactionId`, `index`) a
    /// box the node does not know can still have its script checked.
    #[schema(value_type = Option<Vec<Object>>)]
    inputs: Option<Vec<serde_json::Value>>,
    #[schema(rename = "dataInputs", value_type = Option<Vec<Object>>)]
    data_inputs: Option<Vec<serde_json::Value>>,
    /// `value`, `ergoTree`, `creationHeight`, `assets`, `additionalRegisters`.
    /// Amounts are numbers or strings.
    #[schema(value_type = Option<Vec<Object>>)]
    outputs: Option<Vec<serde_json::Value>>,
}

/// `POST /api/v1/transactions/check` — what is wrong with a transaction: all
/// broken rules at once, and for a script that is false the conditions that
/// are, with their values. Nothing is sent or kept.
#[utoipa::path(
    post, path = "/api/v1/transactions/check", tag = "transactions",
    params(TxCheckQuery),
    request_body = TxCheckBody,
    responses(
        (status = 200, description = "The report, for valid and invalid transactions alike", body = TxCheckReport),
        (status = 400, description = "The body is no transaction (deserialize); the detail names the place", body = V1Error),
        (status = 401, description = "API key required when [api.script] require_api_key = true", body = V1Error),
        (status = 409, description = "This node holds no UTXO set to check against (submit_disabled)", body = V1Error),
        (status = 413, description = "The body or the transaction is too large", body = V1Error),
        (status = 429, description = "Rate limited", body = V1Error),
        (status = 503, description = "The node has no block yet (node_not_ready), is busy (overloaded) or shutting down", body = V1Error),
        (status = 504, description = "The check timed out", body = V1Error),
    ),
)]
pub(crate) async fn check(
    State(state): State<TxCheckState>,
    V1Query(query): V1Query<TxCheckQuery>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match body {
        Ok(body) => body,
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return body_too_large()
        }
        Err(rejection) => {
            return v1_error(
                Reason::BadRequest,
                "the body could not be taken",
                rejection.body_text(),
            )
        }
    };
    let Some(node) = state.node.clone() else {
        return v1_error(
            Reason::SubmitDisabled,
            "this node cannot check transactions",
            "it holds no UTXO set",
        );
    };
    let limits = state.limits.clone();
    state
        .compute
        .response(move || answer(node.as_ref(), &limits, query, &body))
        .await
}

fn answer(
    node: &dyn NodeTxCheck,
    limits: &ScriptConfig,
    query: TxCheckQuery,
    body: &[u8],
) -> Response {
    let unreadable = |mut detail: String| {
        report::cut_text(&mut detail);
        v1_error(
            Reason::Deserialize,
            "the transaction cannot be read",
            detail,
        )
    };
    let read = match body::read_body(body) {
        Ok(read) => read,
        Err(detail) => return unreadable(detail),
    };
    if read.bytes.len() > MAX_TRANSACTION_BYTES {
        return v1_error(
            Reason::IntentTooLarge,
            "the transaction is too large to check",
            format!(
                "it has {} bytes, the route takes {MAX_TRANSACTION_BYTES}",
                read.bytes.len()
            ),
        );
    }
    let request = TxCheckRequest {
        bytes: read.bytes,
        boxes: read.boxes,
        signed: query.signed,
        use_mempool: query.mempool.unwrap_or(true),
        max_cost: limits.effective_cost_limit(None),
        max_eval_bytes: limits.max_eval_bytes,
        deadline: Instant::now() + EXPLANATION_TIME,
    };
    match node.check(request) {
        Ok(mut report) => {
            if let Some(claimed) = read.claimed_id.filter(|id| *id != report.tx_id) {
                let claimed: String = claimed.chars().take(80).collect();
                report.notes.push(format!(
                    "The body gives the id {claimed}, but this transaction has the id {}.",
                    report.tx_id
                ));
            }
            report.notes.extend(read.notes);
            ([(CONTENT_TYPE, "application/json")], report.into_json()).into_response()
        }
        Err(TxCheckError::Unreadable(detail)) => unreadable(detail),
        Err(TxCheckError::Unavailable(detail)) => v1_error(
            Reason::NodeNotReady,
            "the node cannot check transactions yet",
            detail,
        ),
        Err(TxCheckError::Internal) => v1_error(
            Reason::InternalError,
            "the transaction could not be checked",
            "the node logged the error",
        ),
    }
}

#[cfg(test)]
mod tests;
