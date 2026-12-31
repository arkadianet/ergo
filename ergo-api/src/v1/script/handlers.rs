//! The `script/*` route handlers — each a thin adapter over the ONE
//! reduce / compile / parse facade in [`super`]. No handler owns reduction,
//! cost, or compile logic.

use std::collections::BTreeMap;
use utoipa::ToSchema;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

use ergo_ser::address::{decode_address_to_tree_bytes, encode_p2s};
use ergo_ser::ergo_tree::ErgoTree;
use ergo_ser::opcode::{Body, IrNode, Payload};
use ergo_sigma::evaluator::EvalBox;

use super::{
    bounded_reduce, bounded_reduce_traced, build_env, compile_error_response, decode_tree_hex, err,
    eval_error_response, is_resource_refusal, parse_tree_bytes, parse_tree_hex,
    render_sigma_boolean, render_sigma_value, sigma_type_name, ScriptState, TypedConstant,
    MAX_BLOCK_COST, MAX_SOURCE_LEN,
};
use crate::compat::types::ScalaOutput;
use crate::v1::error::{Reason, V1Error};
use crate::v1::routes::extract::V1Json;

// A trace entry cap: the one place a response array is bounded in lieu of
// pagination.
const MAX_TRACE_ENTRIES: usize = 4096;

// ----- shared helpers -----------------------------------------------------

fn compile_source(
    state: &ScriptState,
    source: &str,
    tree_version: u8,
    env: Option<&BTreeMap<String, TypedConstant>>,
) -> Result<ergo_compiler::CompileResult, Box<Response>> {
    if source.len() > MAX_SOURCE_LEN {
        return Err(err(
            Reason::LimitExceeded,
            "source exceeds the size cap",
            format!("source is capped at {MAX_SOURCE_LEN} characters"),
        ));
    }
    ergo_compiler::compile(&build_env(env)?, source, tree_version, state.network)
        .map_err(|e| compile_error_response(&e))
}

/// An unprefixed 64-char hex id → 32 raw bytes, or `None` (wrong length /
/// non-hex).
fn parse_id32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    hex::decode(s).ok()?.try_into().ok()
}

/// Resolve the [`ErgoTree`] a request names — exactly one of `ergo_tree` (hex,
/// parsed) or `source` (compiled). Two-or-none is a `400 bad_request`.
fn resolve_tree(
    state: &ScriptState,
    ergo_tree: Option<&str>,
    source: Option<&str>,
    tree_version: u8,
    env: Option<&BTreeMap<String, TypedConstant>>,
) -> Result<ErgoTree, Box<Response>> {
    match (ergo_tree, source) {
        (Some(hex_str), None) => parse_tree_hex(hex_str),
        (None, Some(src)) => {
            compile_source(state, src, tree_version, env).map(|compiled| compiled.ergo_tree)
        }
        (Some(_), Some(_)) => Err(err(
            Reason::BadRequest,
            "provide exactly one of `ergo_tree` or `source`",
            "the two inputs are mutually exclusive",
        )),
        (None, None) => Err(err(
            Reason::BadRequest,
            "provide `ergo_tree` (hex) or `source` (ErgoScript)",
            "one script input is required",
        )),
    }
}

/// The effective block-height for an `execute`/`cost` context: the caller's
/// `height`, else the node tip.
fn context_height(state: &ScriptState, ctx: Option<&ContextDto>) -> u32 {
    ctx.and_then(|c| c.height)
        .unwrap_or_else(|| state.read.tip().best_full_block.height)
}

/// Build an optional `SELF` [`EvalBox`] from the context. Registers / tokens
/// are a documented follow-on; a script
/// reading them errors honestly rather than seeing empty defaults drive a wrong
/// verdict.
fn self_box_from_ctx(
    ctx: Option<&ContextDto>,
    height: u32,
) -> Result<Option<EvalBox>, Box<Response>> {
    let Some(sb) = ctx.and_then(|c| c.self_box.as_ref()) else {
        return Ok(None);
    };
    let script_bytes = match sb.ergo_tree.as_deref() {
        Some(h) => hex::decode(h.trim()).map_err(|e| {
            err(
                Reason::InvalidHex,
                "context.self.ergo_tree is not valid hex",
                format!("hex decode: {e}"),
            )
        })?,
        None => Vec::new(),
    };
    // Parsed as u64 first (the documented wire type — no negatives), then
    // bounded to the box-value domain (a Scala Long).
    let value = match sb.value.as_deref() {
        Some(v) => v
            .parse::<u64>()
            .ok()
            .and_then(|v| i64::try_from(v).ok())
            .ok_or_else(|| {
                err(
                    Reason::InvalidParams,
                    "context.self.value must be a decimal nanoERG string",
                    "value is a non-negative u64 (within i64 range) encoded as a base-10 string",
                )
            })?,
        None => 0,
    };
    let creation_height = sb.creation_height.unwrap_or(height);
    let mut b = EvalBox::simple(creation_height, script_bytes);
    b.value = value;
    Ok(Some(b))
}

// ==========================================================================
//  POST /api/v1/script/compile
// ==========================================================================

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CompileBody {
    source: String,
    #[serde(default)]
    tree_version: u8,
    #[serde(default)]
    env: Option<BTreeMap<String, TypedConstant>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct CompileResponse {
    ergo_tree: String,
    tree_bytes: String,
    p2s_address: String,
    /// Absent when a box at the address could never be spent; the reason is then
    /// in `p2sh_unavailable`.
    #[serde(skip_serializing_if = "Option::is_none")]
    p2sh_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    p2sh_unavailable: Option<String>,
    typed_ast: String,
    size: usize,
    warnings: Vec<String>,
}

/// `POST /script/compile` — ErgoScript source → tree / address / typed-AST.
/// A thin adapter over [`ergo_compiler::compile`]; a compile error is the v1
/// envelope with the error position / phase / Scala class in `detail`.
#[utoipa::path(
    post, path = "/api/v1/script/compile", tag = "script",
    request_body = CompileBody,
    responses(
        (status = 200, description = "Compiled tree + addresses + typed AST", body = CompileResponse),
        (status = 400, description = "Compile error (position/phase/Scala class in detail)", body = V1Error),
        (status = 401, description = "API key required when [api.script] require_api_key = true", body = V1Error),
        (status = 429, description = "Rate limited or input exceeds a resource cap (Retry-After on governor refusal)", body = V1Error, headers(("Retry-After" = String, description = "Present on governor refusals; retry delay in seconds"))),
        (status = 500, description = "Internal computation failure (internal_error)", body = V1Error),
        (status = 503, description = "Compute overloaded or shutting_down (Retry-After: 1 on overload)", body = V1Error, headers(("Retry-After" = String, description = "Present on overloaded responses; retry after 1 second"))),
        (status = 504, description = "Computation timed out (timeout)", body = V1Error),
    ),
)]
pub async fn compile(State(state): State<ScriptState>, body: V1Json<CompileBody>) -> Response {
    let V1Json(body) = body;
    let compute = state.compute.clone();
    compute
        .response(move || match compile_inner(&state, body) {
            Ok(resp) => Json(resp).into_response(),
            Err(resp) => *resp,
        })
        .await
}

fn compile_inner(state: &ScriptState, body: CompileBody) -> Result<CompileResponse, Box<Response>> {
    if body.source.len() > MAX_SOURCE_LEN {
        return Err(err(
            Reason::LimitExceeded,
            "source exceeds the size cap",
            format!("source is capped at {MAX_SOURCE_LEN} characters"),
        ));
    }
    let script_env = build_env(body.env.as_ref())?;
    let result =
        ergo_compiler::compile(&script_env, &body.source, body.tree_version, state.network)
            .map_err(|e| compile_error_response(&e))?;

    // `typed_ast` from a typecheck pass (compose, don't re-run the compiler
    // differently — same env/source/version). Best-effort: compile already
    // typechecked, so this succeeds; on the off chance the printer path
    // diverges, fall back to an empty string rather than fail the whole call.
    let typed_ast = ergo_compiler::typecheck_with_network(
        &script_env,
        &body.source,
        body.tree_version,
        state.network,
    )
    .map(|typed| ergo_compiler::print_typed(&typed))
    .unwrap_or_default();

    Ok(CompileResponse {
        ergo_tree: hex::encode(&result.tree_bytes),
        tree_bytes: hex::encode(&result.tree_bytes),
        size: result.tree_bytes.len(),
        p2s_address: result.p2s_address,
        p2sh_address: result
            .p2sh_unspendable
            .is_none()
            .then_some(result.p2sh_address),
        p2sh_unavailable: result.p2sh_unspendable,
        typed_ast,
        // The compiler surfaces no warning channel yet — honest empty, not a
        // fabricated list.
        warnings: Vec::new(),
    })
}

#[derive(Debug, Serialize, ToSchema)]
struct ConstantView {
    index: usize,
    #[serde(rename = "type")]
    ty: String,
    value: String,
}

/// Count the opcode nodes in a body (a coarse complexity signal). Exhaustive
/// over [`Payload`] so a future variant cannot silently under-count.
fn count_nodes(body: &Body) -> usize {
    let node = match body {
        Body::Const { .. } | Body::Unparsed(_) => return 1,
        Body::Op(node) => node,
    };
    1 + count_payload(node)
}

fn count_payload(node: &IrNode) -> usize {
    match &node.payload {
        Payload::Zero
        | Payload::ValUse { .. }
        | Payload::ConstPlaceholder { .. }
        | Payload::TaggedVar { .. }
        | Payload::BoolCollection { .. }
        | Payload::GetVar { .. }
        | Payload::NoneValue { .. }
        | Payload::DeserializeContext { .. } => 0,
        Payload::One(a) => count_nodes(a),
        Payload::Two(a, b) => count_nodes(a) + count_nodes(b),
        Payload::Three(a, b, c) => count_nodes(a) + count_nodes(b) + count_nodes(c),
        Payload::Four(a, b, c, d) => {
            count_nodes(a) + count_nodes(b) + count_nodes(c) + count_nodes(d)
        }
        Payload::ValDef { rhs, .. } | Payload::FunDef { rhs, .. } => count_nodes(rhs),
        Payload::BlockValue { items, result } => {
            items.iter().map(count_nodes).sum::<usize>() + count_nodes(result)
        }
        Payload::FuncValue { body, .. } => count_nodes(body),
        Payload::MethodCall { obj, args, .. } => {
            count_nodes(obj) + args.iter().map(count_nodes).sum::<usize>()
        }
        Payload::ConcreteCollection { items, .. }
        | Payload::Tuple { items }
        | Payload::SigmaCollection { items } => items.iter().map(count_nodes).sum(),
        Payload::SelectField { input, .. }
        | Payload::ExtractRegisterAs { input, .. }
        | Payload::NumericCast { input, .. } => count_nodes(input),
        Payload::DeserializeRegister { default, .. } => {
            default.as_deref().map(count_nodes).unwrap_or(0)
        }
        Payload::ByIndex {
            input,
            index,
            default,
        } => {
            count_nodes(input)
                + count_nodes(index)
                + default.as_deref().map(count_nodes).unwrap_or(0)
        }
        Payload::FuncApply { func, args } => {
            count_nodes(func) + args.iter().map(count_nodes).sum::<usize>()
        }
    }
}

// ==========================================================================
//  POST /api/v1/script/execute   — cost governor MANDATORY
// ==========================================================================

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecuteBody {
    #[serde(default)]
    ergo_tree: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    tree_version: u8,
    #[serde(default)]
    env: Option<BTreeMap<String, TypedConstant>>,
    #[serde(default)]
    context: Option<ContextDto>,
    /// Per-request cost ceiling (block-cost units). May only LOWER the group
    /// ceiling, never raise it.
    #[serde(default)]
    max_cost: Option<u64>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ContextDto {
    #[serde(default)]
    height: Option<u32>,
    #[serde(rename = "self", default)]
    self_box: Option<SelfBoxDto>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SelfBoxDto {
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    ergo_tree: Option<String>,
    #[serde(default)]
    creation_height: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ExecuteResponse {
    reduced_to: String,
    result: Option<bool>,
    cost: u64,
    within_block_limit: bool,
}

/// `POST /script/execute` — reduce a tree/source against a context on the exact
/// block-validation path, **bounded by the cost governor** (D2). A script that
/// would exceed the per-request cost cap answers `400 cost_limit`, never hangs.
#[utoipa::path(
    post, path = "/api/v1/script/execute", tag = "script",
    request_body = ExecuteBody,
    responses(
        (status = 200, description = "Reduction result + cost", body = ExecuteResponse),
        (status = 400, description = "Invalid input, cost_limit exceeded, or too_deep", body = V1Error),
        (status = 401, description = "API key required when [api.script] require_api_key = true", body = V1Error),
        (status = 429, description = "Rate limited or input exceeds a resource cap (Retry-After on governor refusal)", body = V1Error, headers(("Retry-After" = String, description = "Present on governor refusals; retry delay in seconds"))),
        (status = 500, description = "Internal computation failure (internal_error)", body = V1Error),
        (status = 503, description = "Compute overloaded or shutting_down (Retry-After: 1 on overload)", body = V1Error, headers(("Retry-After" = String, description = "Present on overloaded responses; retry after 1 second"))),
        (status = 504, description = "Computation timed out (timeout)", body = V1Error),
    ),
)]
pub async fn execute(State(state): State<ScriptState>, body: V1Json<ExecuteBody>) -> Response {
    let V1Json(body) = body;
    let compute = state.compute.clone();
    compute
        .response(move || match execute_inner(&state, body) {
            Ok(resp) => Json(resp).into_response(),
            Err(resp) => *resp,
        })
        .await
}

fn execute_inner(state: &ScriptState, body: ExecuteBody) -> Result<ExecuteResponse, Box<Response>> {
    let tree = resolve_tree(
        state,
        body.ergo_tree.as_deref(),
        body.source.as_deref(),
        body.tree_version,
        body.env.as_ref(),
    )?;
    let height = context_height(state, body.context.as_ref());
    let self_box = self_box_from_ctx(body.context.as_ref(), height)?;
    let limit = state.config.effective_cost_limit(body.max_cost);

    let out = bounded_reduce(
        &tree,
        height,
        self_box.as_ref(),
        limit,
        state.config.max_eval_bytes,
    )
    .map_err(|e| eval_error_response(&e))?;
    Ok(ExecuteResponse {
        reduced_to: render_sigma_boolean(&out.reduced_to),
        result: out.result,
        cost: out.block_cost,
        within_block_limit: out.block_cost <= MAX_BLOCK_COST,
    })
}

/// Convert a [`ScalaOutput`] (the chain reader's box shape) into an
/// [`EvalBox`]. Registers are a documented follow-on — a script reading its own
/// registers errors honestly (`script_error`) rather than silently seeing
/// `None`.
fn eval_box_from_scala(o: &ScalaOutput) -> Result<EvalBox, Box<Response>> {
    let script_bytes = hex::decode(o.ergo_tree.trim()).map_err(|e| {
        err(
            Reason::InvalidErgoTree,
            "the resolved box has an unparseable ergo_tree",
            format!("hex decode: {e}"),
        )
    })?;
    // A malformed id from the resolved box is a data error the script could
    // observe (SELF.id) — never silently zero-filled.
    let id = parse_id32(&o.box_id).ok_or_else(|| {
        err(
            Reason::InvalidBoxId,
            "the resolved box has a malformed box id",
            "box ids are 64-char hex",
        )
    })?;
    let transaction_id = parse_id32(&o.transaction_id).ok_or_else(|| {
        err(
            Reason::InvalidTxId,
            "the resolved box has a malformed transaction id",
            "transaction ids are 64-char hex",
        )
    })?;
    let mut tokens = Vec::with_capacity(o.assets.len());
    for a in &o.assets {
        let tid = parse_id32(&a.token_id).ok_or_else(|| {
            err(
                Reason::InvalidTokenId,
                "the resolved box has a malformed token id",
                "token ids are 64-char hex",
            )
        })?;
        tokens.push((tid, a.amount));
    }
    let mut b = EvalBox::simple(o.creation_height, script_bytes);
    b.value = o.value as i64;
    b.id = id;
    b.transaction_id = transaction_id;
    b.output_index = o.index;
    b.tokens = tokens;
    Ok(b)
}

// ==========================================================================
//  POST /api/v1/script/explain   — the debugger
// ==========================================================================

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExplainBody {
    /// An unspent box: its script runs with the box as `SELF`.
    #[serde(default)]
    box_id: Option<String>,
    /// A script as ErgoTree hex.
    #[serde(default)]
    ergo_tree: Option<String>,
    /// A script by its address.
    #[serde(default)]
    address: Option<String>,
    /// A script as ErgoScript source, compiled with `tree_version` and `env`.
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    tree_version: u8,
    #[serde(default)]
    env: Option<BTreeMap<String, TypedConstant>>,
    /// Height (default: the tip) and, without `box_id`, a made-up `self` box.
    #[serde(default)]
    context: Option<ContextDto>,
    #[serde(default)]
    max_cost: Option<u64>,
    /// `false` describes the script without running it.
    #[serde(default = "yes")]
    evaluate: bool,
}

fn yes() -> bool {
    true
}

/// What a script is made of.
#[derive(Debug, Serialize, ToSchema)]
struct ScriptView {
    ergo_tree: String,
    ergo_tree_version: u8,
    has_size: bool,
    constant_segregation: bool,
    constants: Vec<ConstantView>,
    opcode_count: usize,
    size_bytes: usize,
    p2s_address: String,
    /// Absent when no box at the pay-to-script-hash address could be spent
    /// with this script; `p2sh_unavailable` says why.
    #[serde(skip_serializing_if = "Option::is_none")]
    p2sh_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    p2sh_unavailable: Option<String>,
}

/// One reduction step of the interpreter.
#[derive(Debug, Serialize, ToSchema)]
struct TraceView {
    label: String,
    value: String,
}

/// What running the script gave. Only the one box is judged: no spending
/// transaction, and no proof.
#[derive(Debug, Serialize, ToSchema)]
struct EvaluationView {
    at_height: u32,
    /// The script did not fail and is not false; a valid proof may still be
    /// needed.
    spendable: bool,
    /// The proposition left to prove; `null` when the script failed.
    reduced_to: Option<String>,
    /// `true` or `false` when nothing is left to prove.
    result: Option<bool>,
    /// Cost in block units; `null` when the script failed.
    cost: Option<u64>,
    within_block_limit: Option<bool>,
    reduction_trace: Vec<TraceView>,
    trace_truncated: bool,
    human_diagnosis: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ExplainResponse {
    script: ScriptView,
    /// `null` with `evaluate: false`.
    evaluation: Option<EvaluationView>,
}

/// `POST /api/v1/script/explain` — what a script is, what it reduces to, step by
/// step, and what that costs.
#[utoipa::path(
    post, path = "/api/v1/script/explain", tag = "script",
    request_body = ExplainBody,
    responses(
        (status = 200, description = "The script's parts and addresses, and its evaluation with trace, cost and diagnosis", body = ExplainResponse),
        (status = 400, description = "Not exactly one of box_id, ergo_tree, address and source, a malformed one, cost_limit exceeded, or too_deep", body = V1Error),
        (status = 401, description = "API key required when [api.script] require_api_key = true", body = V1Error),
        (status = 404, description = "No unspent box with that id", body = V1Error),
        (status = 429, description = "Rate limited or input exceeds a resource cap (Retry-After on governor refusal)", body = V1Error, headers(("Retry-After" = String, description = "Present on governor refusals; retry delay in seconds"))),
        (status = 500, description = "Internal computation failure (internal_error)", body = V1Error),
        (status = 503, description = "Chain reader unavailable, compute overloaded or shutting_down (Retry-After: 1 on overload)", body = V1Error, headers(("Retry-After" = String, description = "Present on overloaded responses; retry after 1 second"))),
        (status = 504, description = "Computation timed out (timeout)", body = V1Error),
    ),
)]
pub async fn explain(State(state): State<ScriptState>, body: V1Json<ExplainBody>) -> Response {
    let V1Json(body) = body;
    let compute = state.compute.clone();
    compute
        .response(move || match explain_inner(&state, body) {
            Ok(resp) => Json(resp).into_response(),
            Err(resp) => *resp,
        })
        .await
}

/// The unspent box `box_id` as `SELF`, and its script's bytes.
fn real_box(state: &ScriptState, box_id: &str) -> Result<(EvalBox, Vec<u8>), Box<Response>> {
    if parse_id32(box_id).is_none() {
        return Err(err(
            Reason::InvalidBoxId,
            "box_id is not a 64-character hex id",
            "supply an unprefixed hex box id",
        ));
    }
    let Some(chain) = state.chain.as_ref() else {
        return Err(err(
            Reason::ChainReaderUnavailable,
            "box lookups require the live-store chain reader",
            "this node was wired without the NodeChainQuery bridge",
        ));
    };
    let Some(output) = chain.utxo_box_by_id(box_id) else {
        return Err(err(
            Reason::BoxNotFound,
            "no unspent box with that id",
            "the box is spent or was never created",
        ));
    };
    Ok((
        eval_box_from_scala(&output)?,
        decode_tree_hex(&output.ergo_tree)?,
    ))
}

/// The script `body` names, and the box it runs with.
fn explained_script(
    state: &ScriptState,
    body: &ExplainBody,
    height: u32,
) -> Result<(Vec<u8>, Option<EvalBox>), Box<Response>> {
    let made_up = || self_box_from_ctx(body.context.as_ref(), height);
    match (&body.box_id, &body.ergo_tree, &body.address, &body.source) {
        (Some(box_id), None, None, None) => {
            if body.context.as_ref().is_some_and(|c| c.self_box.is_some()) {
                return Err(err(
                    Reason::BadRequest,
                    "`context.self` does not go with `box_id`",
                    "the box named by `box_id` is SELF",
                ));
            }
            let (self_box, tree) = real_box(state, box_id)?;
            Ok((tree, Some(self_box)))
        }
        (None, Some(hex), None, None) => Ok((decode_tree_hex(hex)?, made_up()?)),
        (None, None, Some(address), None) => {
            let tree = decode_address_to_tree_bytes(address, state.network).map_err(|e| {
                err(
                    Reason::InvalidAddress,
                    "address is not valid base58 for this network",
                    e.to_string(),
                )
            })?;
            Ok((tree, made_up()?))
        }
        (None, None, None, Some(source)) => {
            let compiled = compile_source(state, source, body.tree_version, body.env.as_ref())?;
            Ok((compiled.tree_bytes, made_up()?))
        }
        _ => Err(err(
            Reason::BadRequest,
            "provide exactly one of `box_id`, `ergo_tree`, `address` or `source`",
            "they name the script to explain",
        )),
    }
}

fn script_view(state: &ScriptState, bytes: &[u8], tree: &ErgoTree) -> ScriptView {
    let constants = tree
        .constants
        .iter()
        .enumerate()
        .map(|(index, (ty, val))| ConstantView {
            index,
            ty: sigma_type_name(ty),
            value: render_sigma_value(val),
        })
        .collect();
    let (p2sh_address, p2sh_unavailable) =
        match ergo_compiler::p2sh_address_of_tree(state.network, tree) {
            Ok(address) => (Some(address), None),
            Err(reason) => (None, Some(reason)),
        };
    ScriptView {
        ergo_tree: hex::encode(bytes),
        ergo_tree_version: tree.version,
        has_size: tree.has_size,
        constant_segregation: tree.constant_segregation,
        constants,
        opcode_count: count_nodes(&tree.body),
        size_bytes: bytes.len(),
        p2s_address: encode_p2s(state.network, bytes),
        p2sh_address,
        p2sh_unavailable,
    }
}

fn explain_inner(state: &ScriptState, body: ExplainBody) -> Result<ExplainResponse, Box<Response>> {
    let height = context_height(state, body.context.as_ref());
    let (tree_bytes, self_box) = explained_script(state, &body, height)?;
    let tree = parse_tree_bytes(&tree_bytes)?;
    let script = script_view(state, &tree_bytes, &tree);
    if !body.evaluate {
        return Ok(ExplainResponse {
            script,
            evaluation: None,
        });
    }

    // The same interpreter path and bounds as `execute`; the trace is the
    // interpreter's own.
    let (outcome, entries) = bounded_reduce_traced(
        &tree,
        height,
        self_box.as_ref(),
        state.config.effective_cost_limit(body.max_cost),
        state.config.max_eval_bytes,
    );
    let outcome = match outcome {
        // This request's cost, memory or depth bound says nothing about the
        // script: the typed refusal, as for `execute`.
        Err(e) if is_resource_refusal(&e) => return Err(eval_error_response(&e)),
        outcome => outcome,
    };
    let trace_truncated = entries.len() > MAX_TRACE_ENTRIES;
    let reduction_trace = entries
        .into_iter()
        .take(MAX_TRACE_ENTRIES)
        .map(|e| TraceView {
            label: e.label,
            value: e.value,
        })
        .collect();
    let human_diagnosis = match &outcome {
        Ok(out) if out.result == Some(false) => {
            "the script reduced to false: nobody can spend with it at this height and context"
                .to_string()
        }
        Ok(out) if out.result == Some(true) => {
            "the script reduced to true: anybody can spend with it at this height and context"
                .to_string()
        }
        Ok(_) => "the script reduced to a proposition: a valid proof of it spends".to_string(),
        Err(e) => format!("the script failed: {e}"),
    };
    let out = outcome.ok();
    Ok(ExplainResponse {
        script,
        evaluation: Some(EvaluationView {
            at_height: height,
            spendable: out.as_ref().is_some_and(|out| out.result != Some(false)),
            reduced_to: out
                .as_ref()
                .map(|out| render_sigma_boolean(&out.reduced_to)),
            result: out.as_ref().and_then(|out| out.result),
            cost: out.as_ref().map(|out| out.block_cost),
            within_block_limit: out.as_ref().map(|out| out.block_cost <= MAX_BLOCK_COST),
            reduction_trace,
            trace_truncated,
            human_diagnosis,
        }),
    })
}
