//! `0xDB PropertyCall` and the shared no-arg method dispatch table.
//!
//! `PropertyCall` is a wire-level specialization of `MethodCall`: same
//! `Payload::MethodCall { type_id, method_id, obj, args }` shape, except
//! `args` is always empty. The Scala compiler emits `PropertyCall` for
//! no-arg method invocations to save a byte; both opcodes route into the
//! same `MethodSpecialization` table at runtime.
//!
//! `eval_no_arg_method` is the single source of truth for that table on
//! the Rust side. Both `eval_property_call` (this module) and
//! `eval_method_call`'s no-arg fallthrough route through it. Sharing the
//! table prevents drift between the two entry points.
//!
//! Cost discipline is preserved: `eval_property_call` charges
//! `add_cost(0xDB)` (Fixed 4) before evaluating `obj`, then
//! `eval_no_arg_method` charges `add_method_cost(n)` per matched arm.
//! `eval_method_call` mirrors this with `add_cost(0xDC)` (Fixed 4) and
//! falls through to `eval_no_arg_method` only after its args-using arms
//! fail to match. The two opcode dispatch costs are equal so the no-arg
//! flow yields identical total cost regardless of which entry fired.

use std::rc::Rc;

use ergo_primitives::cost::{CostAccumulator, CostKind, JitCost};
use ergo_ser::opcode::Expr;
use ergo_ser::sigma_type::SigmaType;

use super::super::cost::{add_cost, add_method_cost, collection_len};
use super::super::eval_ctx::EvalCtx;
use super::super::helpers::{coll_elem_type, collection_to_values, resolve_box};
use super::super::types::{BoxSource, EvalError, ReductionContext, Value, SECP256K1_GENERATOR};
use super::box_context::materialize_registers;
use crate::evaluator::PrimColl;

/// No-argument method prices shared by charging sites and the L1 inventory.
pub fn no_arg_cost_rows() -> Vec<((u8, u8), &'static str, CostKind)> {
    vec![
        (
            (101, 1),
            "dataInputs",
            CostKind::Fixed(JitCost::from_jit(COST_CONTEXT_DATA_INPUTS)),
        ),
        (
            (101, 2),
            "headers",
            CostKind::Fixed(JitCost::from_jit(COST_CONTEXT_HEADERS)),
        ),
        (
            (101, 3),
            "preHeader",
            CostKind::Fixed(JitCost::from_jit(COST_CONTEXT_PRE_HEADER)),
        ),
        (
            (101, 4),
            "INPUTS",
            CostKind::Fixed(JitCost::from_jit(COST_CONTEXT_INPUTS)),
        ),
        (
            (101, 5),
            "OUTPUTS",
            CostKind::Fixed(JitCost::from_jit(COST_CONTEXT_OUTPUTS)),
        ),
        (
            (101, 7),
            "SELF",
            CostKind::Fixed(JitCost::from_jit(COST_CONTEXT_SELF)),
        ),
        (
            (36, 2),
            "isDefined",
            CostKind::Fixed(JitCost::from_jit(COST_OPTION_IS_DEFINED)),
        ),
        (
            (36, 3),
            "get",
            CostKind::Fixed(JitCost::from_jit(COST_OPTION_GET)),
        ),
        (
            (101, 8),
            "selfBoxIndex",
            CostKind::Fixed(JitCost::from_jit(COST_CONTEXT_SELF_BOX_INDEX)),
        ),
        (
            (101, 9),
            "LastBlockUtxoRootHash",
            CostKind::Fixed(JitCost::from_jit(COST_CONTEXT_LAST_BLOCK_UTXO_ROOT_HASH)),
        ),
        (
            (101, 10),
            "minerPubKey",
            CostKind::Fixed(JitCost::from_jit(COST_CONTEXT_MINER_PUB_KEY)),
        ),
        (
            (104, 1),
            "id",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_PROPERTIES)),
        ),
        (
            (104, 2),
            "version",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_PROPERTIES)),
        ),
        (
            (104, 3),
            "parentId",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_PROPERTIES)),
        ),
        (
            (104, 4),
            "ADProofsRoot",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_PROPERTIES)),
        ),
        (
            (104, 5),
            "stateRoot",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_PROPERTIES)),
        ),
        (
            (104, 6),
            "transactionsRoot",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_PROPERTIES)),
        ),
        (
            (104, 7),
            "timestamp",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_PROPERTIES)),
        ),
        (
            (104, 8),
            "nBits",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_PROPERTIES)),
        ),
        (
            (104, 9),
            "height",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_PROPERTIES)),
        ),
        (
            (104, 10),
            "extensionRoot",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_PROPERTIES)),
        ),
        (
            (104, 11),
            "minerPk",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_PROPERTIES)),
        ),
        (
            (104, 12),
            "powOnetimePk",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_PROPERTIES)),
        ),
        (
            (104, 13),
            "powNonce",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_PROPERTIES)),
        ),
        (
            (104, 14),
            "powDistance",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_PROPERTIES)),
        ),
        (
            (104, 15),
            "votes",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_PROPERTIES)),
        ),
        (
            (104, 16),
            "checkPow",
            CostKind::Fixed(JitCost::from_jit(COST_HEADER_CHECK_POW)),
        ),
        (
            (105, 1),
            "version",
            CostKind::Fixed(JitCost::from_jit(COST_PRE_HEADER_VERSION)),
        ),
        (
            (105, 2),
            "parentId",
            CostKind::Fixed(JitCost::from_jit(COST_PRE_HEADER_PARENT_ID)),
        ),
        (
            (105, 3),
            "timestamp",
            CostKind::Fixed(JitCost::from_jit(COST_PRE_HEADER_TIMESTAMP)),
        ),
        (
            (105, 4),
            "nBits",
            CostKind::Fixed(JitCost::from_jit(COST_PRE_HEADER_N_BITS)),
        ),
        (
            (105, 5),
            "height",
            CostKind::Fixed(JitCost::from_jit(COST_PRE_HEADER_HEIGHT)),
        ),
        (
            (105, 6),
            "minerPk",
            CostKind::Fixed(JitCost::from_jit(COST_PRE_HEADER_MINER_PK)),
        ),
        (
            (105, 7),
            "votes",
            CostKind::Fixed(JitCost::from_jit(COST_PRE_HEADER_VOTES)),
        ),
        (
            (106, 1),
            "groupGenerator",
            CostKind::Fixed(JitCost::from_jit(COST_GLOBAL_GROUP_GENERATOR)),
        ),
        (
            (106, 10),
            "none",
            CostKind::Fixed(JitCost::from_jit(COST_GLOBAL_NONE)),
        ),
        (
            (99, 1),
            "value",
            CostKind::Fixed(JitCost::from_jit(COST_BOX_VALUE)),
        ),
        (
            (99, 2),
            "propositionBytes",
            CostKind::Fixed(JitCost::from_jit(COST_BOX_PROPOSITION_BYTES)),
        ),
        (
            (99, 3),
            "bytes",
            CostKind::Fixed(JitCost::from_jit(COST_BOX_BYTES)),
        ),
        (
            (99, 4),
            "bytesWithoutRef",
            CostKind::Fixed(JitCost::from_jit(COST_BOX_BYTES_WITHOUT_REF)),
        ),
        (
            (99, 5),
            "id",
            CostKind::Fixed(JitCost::from_jit(COST_BOX_ID)),
        ),
        (
            (99, 6),
            "creationInfo",
            CostKind::Fixed(JitCost::from_jit(COST_BOX_CREATION_INFO)),
        ),
        (
            (99, 8),
            "tokens",
            CostKind::Fixed(JitCost::from_jit(COST_BOX_TOKENS)),
        ),
        (
            (100, 1),
            "digest",
            CostKind::Fixed(JitCost::from_jit(COST_AVL_DIGEST)),
        ),
        (
            (100, 2),
            "enabledOperations",
            CostKind::Fixed(JitCost::from_jit(COST_AVL_ENABLED_OPERATIONS)),
        ),
        (
            (100, 3),
            "keyLength",
            CostKind::Fixed(JitCost::from_jit(COST_AVL_KEY_LENGTH)),
        ),
        (
            (100, 4),
            "valueLengthOpt",
            CostKind::Fixed(JitCost::from_jit(COST_AVL_VALUE_LENGTH_OPT)),
        ),
        (
            (100, 5),
            "isInsertAllowed",
            CostKind::Fixed(JitCost::from_jit(COST_AVL_IS_INSERT_ALLOWED)),
        ),
        (
            (100, 6),
            "isUpdateAllowed",
            CostKind::Fixed(JitCost::from_jit(COST_AVL_IS_UPDATE_ALLOWED)),
        ),
        (
            (100, 7),
            "isRemoveAllowed",
            CostKind::Fixed(JitCost::from_jit(COST_AVL_IS_REMOVE_ALLOWED)),
        ),
        (
            (7, 2),
            "getEncoded",
            CostKind::Fixed(JitCost::from_jit(COST_GROUP_ELEMENT_GET_ENCODED)),
        ),
        (
            (7, 5),
            "negate",
            CostKind::Fixed(JitCost::from_jit(COST_GROUP_ELEMENT_NEGATE)),
        ),
        (
            (2, 6),
            "toBytes",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_TO_BYTES_TO_BITS)),
        ),
        (
            (2, 7),
            "toBits",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_TO_BYTES_TO_BITS)),
        ),
        (
            (3, 6),
            "toBytes",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_TO_BYTES_TO_BITS)),
        ),
        (
            (3, 7),
            "toBits",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_TO_BYTES_TO_BITS)),
        ),
        (
            (4, 6),
            "toBytes",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_TO_BYTES_TO_BITS)),
        ),
        (
            (4, 7),
            "toBits",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_TO_BYTES_TO_BITS)),
        ),
        (
            (5, 6),
            "toBytes",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_TO_BYTES_TO_BITS)),
        ),
        (
            (5, 7),
            "toBits",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_TO_BYTES_TO_BITS)),
        ),
        (
            (6, 6),
            "toBytes",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_TO_BYTES_TO_BITS)),
        ),
        (
            (6, 7),
            "toBits",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_TO_BYTES_TO_BITS)),
        ),
        (
            (9, 6),
            "toBytes",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_TO_BYTES_TO_BITS)),
        ),
        (
            (9, 7),
            "toBits",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_TO_BYTES_TO_BITS)),
        ),
        (
            (2, 8),
            "bitwiseInverse",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_BITWISE_INVERSE)),
        ),
        (
            (3, 8),
            "bitwiseInverse",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_BITWISE_INVERSE)),
        ),
        (
            (4, 8),
            "bitwiseInverse",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_BITWISE_INVERSE)),
        ),
        (
            (5, 8),
            "bitwiseInverse",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_BITWISE_INVERSE)),
        ),
        (
            (6, 8),
            "bitwiseInverse",
            CostKind::Fixed(JitCost::from_jit(COST_NUMERIC_BITWISE_INVERSE)),
        ),
        (
            (9, 8),
            "bitwiseInverse",
            CostKind::Fixed(JitCost::from_jit(COST_UNSIGNED_BIGINT_BITWISE_INVERSE)),
        ),
        (
            (6, 14),
            "toUnsigned",
            CostKind::Fixed(JitCost::from_jit(COST_BIGINT_TO_UNSIGNED)),
        ),
        (
            (9, 19),
            "toSigned",
            CostKind::Fixed(JitCost::from_jit(COST_UNSIGNED_BIGINT_TO_SIGNED)),
        ),
        ((12, 14), "indices", COST_INDICES),
        ((12, 30), "reverse", COST_REVERSE),
    ]
}

pub const COST_CONTEXT_DATA_INPUTS: u64 = 15;
pub const COST_CONTEXT_HEADERS: u64 = 15;
pub const COST_CONTEXT_PRE_HEADER: u64 = 15;
// These method-table tariffs equal the dedicated opcode tariffs. MethodCall
// additionally charges its own 4-JIT overhead after evaluating the receiver.
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/methods.scala#L1731-L1739
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/methods.scala#L742-L752
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/values.scala#L1361-L1381
pub const COST_CONTEXT_INPUTS: u64 = 10;
pub const COST_CONTEXT_OUTPUTS: u64 = 10;
pub const COST_CONTEXT_SELF: u64 = 10;
pub const COST_OPTION_IS_DEFINED: u64 = 10;
pub const COST_OPTION_GET: u64 = 15;
pub const COST_CONTEXT_SELF_BOX_INDEX: u64 = 20;
pub const COST_CONTEXT_LAST_BLOCK_UTXO_ROOT_HASH: u64 = 15;
pub const COST_CONTEXT_MINER_PUB_KEY: u64 = 20;
pub const COST_HEADER_PROPERTIES: u64 = 10;
/// `PowHitCostKind.Autolykos2CheckPowCost`: `powHit` over a header's lengths,
/// `k` = 32 and a message, nonce and height of 32, 8 and 4 bytes.
pub const COST_HEADER_CHECK_POW: u64 = super::method_call::pow_hit_cost(32, 32 + 8 + 4) as u64;
pub const COST_PRE_HEADER_VERSION: u64 = 10;
pub const COST_PRE_HEADER_PARENT_ID: u64 = 10;
pub const COST_PRE_HEADER_TIMESTAMP: u64 = 10;
pub const COST_PRE_HEADER_N_BITS: u64 = 10;
pub const COST_PRE_HEADER_HEIGHT: u64 = 10;
pub const COST_PRE_HEADER_MINER_PK: u64 = 10;
pub const COST_PRE_HEADER_VOTES: u64 = 10;
pub const COST_GLOBAL_GROUP_GENERATOR: u64 = 10;
pub const COST_GLOBAL_NONE: u64 = 5;
pub const COST_BOX_VALUE: u64 = 8;
pub const COST_BOX_PROPOSITION_BYTES: u64 = 10;
pub const COST_BOX_BYTES: u64 = 12;
pub const COST_BOX_BYTES_WITHOUT_REF: u64 = 12;
pub const COST_BOX_ID: u64 = 12;
pub const COST_BOX_CREATION_INFO: u64 = 16;
pub const COST_BOX_TOKENS: u64 = 15;
pub const COST_AVL_DIGEST: u64 = 15;
pub const COST_AVL_ENABLED_OPERATIONS: u64 = 15;
pub const COST_AVL_KEY_LENGTH: u64 = 15;
pub const COST_AVL_VALUE_LENGTH_OPT: u64 = 15;
pub const COST_AVL_IS_INSERT_ALLOWED: u64 = 15;
pub const COST_AVL_IS_UPDATE_ALLOWED: u64 = 15;
pub const COST_AVL_IS_REMOVE_ALLOWED: u64 = 15;
pub const COST_GROUP_ELEMENT_GET_ENCODED: u64 = 250;
pub const COST_GROUP_ELEMENT_NEGATE: u64 = 45;
pub const COST_NUMERIC_TO_BYTES_TO_BITS: u64 = 5;
pub const COST_NUMERIC_BITWISE_INVERSE: u64 = 5;
pub const COST_UNSIGNED_BIGINT_BITWISE_INVERSE: u64 = 5;
pub const COST_BIGINT_TO_UNSIGNED: u64 = 5;
pub const COST_UNSIGNED_BIGINT_TO_SIGNED: u64 = 10;
pub const COST_INDICES: CostKind = CostKind::PerItem {
    base: JitCost::from_jit(20),
    per_chunk: JitCost::from_jit(2),
    chunk_size: 16,
};
pub const COST_REVERSE: CostKind = CostKind::PerItem {
    base: JitCost::from_jit(20),
    per_chunk: JitCost::from_jit(2),
    chunk_size: 100,
};

/// Entry point for `0xDB PropertyCall`.
pub(in crate::evaluator) fn eval_property_call(
    type_id: u8,
    method_id: u8,
    obj: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    // Soft-fork activation gate for EIP-50 / Sigma 6.0 methods reached
    // via PropertyCall (e.g. `SGlobal.none`, a zero-arg v6 method).
    // Mirrors the gate in `eval_method_call` and shares the single v6
    // method table in `is_v6_method`, so the two entry points cannot
    // drift. Without it a pre-EIP50 tree using a v6 property method
    // would be wrongly accepted instead of soft-fork-rejected.
    if super::method_call::is_v6_method(type_id, method_id) {
        cx.ctx.require_method_version(type_id, method_id, 3)?;
    }
    let obj_val = cx.eval_expr(obj)?;
    add_cost(cx.cost, 0xDB)?;
    match eval_no_arg_method(type_id, method_id, &obj_val, cx.ctx, cx.cost)? {
        // The reference's invocation rejects a receiver of another class
        // after the method's fixed cost (see `eval_method_call`).
        Some(v) => {
            crate::evaluator::helpers::check_receiver(type_id, method_id, &obj_val)?;
            Ok(v)
        }
        None => Err(EvalError::TypeError {
            expected: "supported PropertyCall",
            got: format!("type_id={type_id}, method_id={method_id}"),
        }),
    }
}

/// Shared no-arg method dispatch table for `0xDB PropertyCall` and the
/// no-arg fallthrough of `0xDC MethodCall`.
///
/// Returns `Ok(None)` if `(type_id, method_id)` is not a no-arg method —
/// no cost is charged in that case, leaving the caller free to surface
/// either an unsupported error (PropertyCall) or to route to args-using
/// arms (MethodCall, which calls this helper from its catch-all branch
/// after its args-using arms fail to match). On a match,
/// `add_method_cost(n)` for the per-method cost has been charged before
/// the result is returned.
pub(super) fn eval_no_arg_method(
    type_id: u8,
    method_id: u8,
    obj_val: &Value,
    ctx: &ReductionContext<'_>,
    cost: &mut CostAccumulator,
) -> Result<Option<Value>, EvalError> {
    // A tree holding a non-byte digest: `.digest` returns that collection,
    // and every other property reads the tree's remaining fields.
    let normalized;
    let obj_val = match (type_id, obj_val) {
        (100, Value::AvlTreeAnyDigest(t)) if method_id == 1 => {
            add_method_cost(cost, COST_AVL_DIGEST)?;
            return Ok(Some(t.1.clone()));
        }
        (100, Value::AvlTreeAnyDigest(t)) => {
            normalized = Value::AvlTree(t.0.clone().into());
            &normalized
        }
        (_, v) => v,
    };
    match (type_id, method_id) {
        // Coll.size uses the SizeOf descriptor.
        (12, 1) => {
            add_cost(cost, 0xB1)?;
            Ok(Some(Value::Int(collection_len(obj_val, ctx) as i32)))
        }
        // The reference invokes these no-argument methods by reflection.
        // Both property and method wire forms share this body and tariff.
        (101, 4) => {
            add_method_cost(cost, COST_CONTEXT_INPUTS)?;
            if !matches!(obj_val, Value::Context) {
                return Err(EvalError::TypeError {
                    expected: "Context receiver",
                    got: format!("{obj_val:?}"),
                });
            }
            Ok(Some(Value::BoxCollection(BoxSource::Inputs)))
        }
        (101, 5) => {
            add_method_cost(cost, COST_CONTEXT_OUTPUTS)?;
            if !matches!(obj_val, Value::Context) {
                return Err(EvalError::TypeError {
                    expected: "Context receiver",
                    got: format!("{obj_val:?}"),
                });
            }
            Ok(Some(Value::BoxCollection(BoxSource::Outputs)))
        }
        (101, 7) => {
            add_method_cost(cost, COST_CONTEXT_SELF)?;
            if !matches!(obj_val, Value::Context) {
                return Err(EvalError::TypeError {
                    expected: "Context receiver",
                    got: format!("{obj_val:?}"),
                });
            }
            Ok(Some(Value::SelfBox))
        }
        (36, 2) => {
            add_method_cost(cost, COST_OPTION_IS_DEFINED)?;
            match obj_val {
                Value::Opt(v) => Ok(Some(Value::Bool(v.is_some()))),
                other => Err(EvalError::TypeError {
                    expected: "Option for isDefined",
                    got: format!("{other:?}"),
                }),
            }
        }
        (36, 3) => {
            add_method_cost(cost, COST_OPTION_GET)?;
            match obj_val {
                Value::Opt(Some(v)) => Ok(Some((**v).clone())),
                Value::Opt(None) => Err(EvalError::RuntimeException("Option.get on None")),
                other => Err(EvalError::TypeError {
                    expected: "Option for get",
                    got: format!("{other:?}"),
                }),
            }
        }
        // SContext(101).dataInputs(1) -> Coll[Box]            cost: 15
        (101, 1) => {
            add_method_cost(cost, COST_CONTEXT_DATA_INPUTS)?;
            Ok(Some(Value::BoxCollection(BoxSource::DataInputs)))
        }
        // SContext(101).headers(2) -> Coll[Header]            cost: 15
        (101, 2) => {
            add_method_cost(cost, COST_CONTEXT_HEADERS)?;
            let slot = crate::evaluator::lowered::Slot::Headers;
            crate::evaluator::lowered::once(&ctx.last_headers, slot, || {
                Ok(Value::CollHeader(
                    ctx.last_headers.iter().cloned().map(Rc::new).collect(),
                ))
            })
            .map(Some)
        }
        // SContext(101).preHeader(3) -> PreHeader             cost: 15
        (101, 3) => {
            add_method_cost(cost, COST_CONTEXT_PRE_HEADER)?;
            Ok(Some(Value::PreHeader))
        }
        (101, 6) => super::constants::eval_height(ctx, cost).map(Some),
        // SContext(101).selfBoxIndex(8) -> Int                cost: 20
        // Pre-JIT (activatedVersion < 2) always returns -1
        // (sigmastate-interpreter#603, preserved as consensus).
        (101, 8) => {
            add_method_cost(cost, COST_CONTEXT_SELF_BOX_INDEX)?;
            if (ctx.activated_script_version as i8) < 2 {
                Ok(Some(Value::Int(-1)))
            } else {
                let idx = ctx
                    .inputs
                    .iter()
                    .position(|b| ctx.self_box.is_some_and(|sb| b.id == sb.id))
                    .unwrap_or(0);
                Ok(Some(Value::Int(idx as i32)))
            }
        }
        // SContext(101).LastBlockUtxoRootHash(9) -> AvlTree    cost: 15
        // Scala LastBlockUtxoRootHash.costKind = FixedCost(JitCost(15))
        // (values.scala:1495). Emitted as a 0xDB PropertyCall, so it belongs in
        // the no-arg table; mirrors the inline 0xA6 LastBlockUtxoRootHash arm.
        (101, 9) => {
            add_method_cost(cost, COST_CONTEXT_LAST_BLOCK_UTXO_ROOT_HASH)?;
            let avl = ctx
                .last_block_utxo_root
                .clone()
                .ok_or(EvalError::EmptyHeaderWindow)?;
            Ok(Some(Value::AvlTree(avl.into())))
        }
        // SContext(101).minerPubKey(10) -> Coll[Byte]         cost: 20
        (101, 10) => {
            add_method_cost(cost, COST_CONTEXT_MINER_PUB_KEY)?;
            Ok(Some(Value::CollBytes(ctx.miner_pubkey.to_vec().into())))
        }
        // SHeader(104) property methods 1-15                  cost: 10
        (104, mid @ 1..=15) => {
            add_method_cost(cost, COST_HEADER_PROPERTIES)?;
            let h = match obj_val {
                Value::Header(h) => h,
                other => {
                    return Err(EvalError::TypeError {
                        expected: "Header for SHeader access",
                        got: format!("{other:?}"),
                    });
                }
            };
            Ok(Some(match mid {
                1 => Value::CollBytes(h.id.to_vec().into()),
                2 => Value::Byte(h.version as i8),
                3 => Value::CollBytes(h.parent_id.to_vec().into()),
                4 => Value::CollBytes(h.ad_proofs_root.to_vec().into()),
                5 => {
                    // Scala CHeader.stateRoot =
                    // CAvlTree(AvlTreeData.avlTreeFromDigest(digest)):
                    // ALL operations enabled (insert/update/remove →
                    // serialized treeFlags 0x07), keyLength 32, no
                    // value length.
                    let avl = ergo_ser::sigma_value::AvlTreeData {
                        digest: h.state_root.to_vec(),
                        insert_allowed: true,
                        update_allowed: true,
                        remove_allowed: true,
                        key_length: 32,
                        value_length_opt: None,
                    };
                    Value::AvlTree(avl.into())
                }
                6 => Value::CollBytes(h.transactions_root.to_vec().into()),
                7 => Value::Long(h.timestamp as i64),
                8 => Value::Long(h.n_bits as i64),
                9 => Value::Int(h.height as i32),
                10 => Value::CollBytes(h.extension_root.to_vec().into()),
                // header.minerPk — canonicalize+validate the materialized GE
                // (Scala returns a decoded EcPoint; a 0x00-lead encoding is the
                // identity, an off-curve encoding errors), matching the GE
                // value basis the rest of the evaluator now uses.
                11 => Value::GroupElement(super::sigma::canonicalize_group_element(h.miner_pk)?),
                // header.powOnetimePk — same GE value basis (v2 sets it to the
                // generator, v1 to the solution's `w`; both on-curve for real
                // headers, so canonicalization only affects crafted SHeader
                // values, matching Scala GroupElementSerializer.parse).
                12 => {
                    Value::GroupElement(super::sigma::canonicalize_group_element(h.pow_onetime_pk)?)
                }
                13 => Value::CollBytes(h.pow_nonce.to_vec().into()),
                14 => Value::BigInt(h.pow_distance.clone().into()),
                15 => Value::CollBytes(h.votes.to_vec().into()),
                _ => unreachable!(),
            }))
        }
        // SHeader(104).checkPow(16) -> Boolean. EIP-50 v6 method.
        // Fixed cost ([`COST_HEADER_CHECK_POW`]). Re-verifies Autolykos PoW on
        // the carried header. Emitted as a zero-arg 0xDB PropertyCall, so it
        // belongs in this shared no-arg table (16 is outside the 1..=15 arm
        // above, so no match-order hazard). The v6 soft-fork gate is applied by
        // the dispatcher before this point.
        (104, 16) => {
            add_method_cost(cost, COST_HEADER_CHECK_POW)?;
            let eh = match obj_val {
                Value::Header(h) => h,
                other => {
                    return Err(EvalError::TypeError {
                        expected: "Header for SHeader.checkPow",
                        got: format!("{other:?}"),
                    })
                }
            };
            // CHeader.scala:73 rejects Autolykos v1 after the method charge.
            // MethodCall reflection wraps the thrown exception.
            if eh.version == 1 {
                return Err(EvalError::InvocationTargetException(
                    "Autolykos v1 is not supported",
                ));
            }
            let header = eh.to_header();
            // Deliberately preserve the reference's division-by-zero failure
            // instead of converting it to false. Reflection wraps this exception.
            // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/data/CHeader.scala#L73-L79
            crate::policy::spend(12_000)?;
            match ergo_crypto::pow::verify_pow_solution(&header) {
                Err(ergo_crypto::pow::PowError::ZeroDifficulty) => Err(
                    EvalError::InvocationTargetException("BigInteger divide by zero"),
                ),
                result => Ok(Some(Value::Bool(result.is_ok()))),
            }
        }
        // SPreHeader(105) property methods 1-7                cost: 10
        (105, 1) => {
            add_method_cost(cost, COST_PRE_HEADER_VERSION)?;
            Ok(Some(Value::Byte(ctx.pre_header_version as i8)))
        }
        (105, 2) => {
            add_method_cost(cost, COST_PRE_HEADER_PARENT_ID)?;
            // The node builds the pre-header's `parentId` and `votes` with
            // `toColl`, at an abstract element type.
            Ok(Some(Value::CollBytes(PrimColl::generic(
                ctx.pre_header_parent_id.to_vec(),
            ))))
        }
        (105, 3) => {
            add_method_cost(cost, COST_PRE_HEADER_TIMESTAMP)?;
            Ok(Some(Value::Long(ctx.pre_header_timestamp as i64)))
        }
        (105, 4) => {
            add_method_cost(cost, COST_PRE_HEADER_N_BITS)?;
            Ok(Some(Value::Long(ctx.pre_header_n_bits as i64)))
        }
        (105, 5) => {
            add_method_cost(cost, COST_PRE_HEADER_HEIGHT)?;
            Ok(Some(Value::Int(ctx.height as i32)))
        }
        (105, 6) => {
            add_method_cost(cost, COST_PRE_HEADER_MINER_PK)?;
            Ok(Some(Value::GroupElement(ctx.miner_pubkey)))
        }
        (105, 7) => {
            add_method_cost(cost, COST_PRE_HEADER_VOTES)?;
            Ok(Some(Value::CollBytes(PrimColl::generic(
                ctx.pre_header_votes.as_slice().to_vec(),
            ))))
        }
        // SGlobal(106).groupGenerator(1) -> GroupElement      cost: 10
        (106, 1) => {
            add_method_cost(cost, COST_GLOBAL_GROUP_GENERATOR)?;
            Ok(Some(Value::GroupElement(SECP256K1_GENERATOR)))
        }
        // SGlobal(106).none(10)[T] -> Option[T]               cost: 5
        // EIP-50 v6 empty-Option constructor. Zero value args, so it
        // serializes as a 0xDB PropertyCall (its sibling some(9) has a
        // value arg and lands in method_call.rs). FixedCost(JitCost(5))
        // per v6.0.2 `SGlobalMethods.noneMethod`. The explicit `[T]` is
        // parsed at the wire, but the value layer's Option is
        // type-erased, so it is not needed here. The soft-fork gate is
        // applied in eval_property_call (this is a v6 method).
        (106, 10) => {
            add_method_cost(cost, COST_GLOBAL_NONE)?;
            Ok(Some(Value::Opt(None)))
        }
        // SBox(99) accessor method-forms 1..6 — the PropertyCall twins of the
        // dedicated extract opcodes, dispatched to the same logic. The per-method
        // cost equals the opcode's cost (the 0xDB envelope (4) and the receiver
        // visit are charged by the caller). Extract bodies are inlined here
        // rather than delegating to the box_context opcodes, which would
        // re-evaluate the receiver and double-charge it.
        // SBox(99).value(1) -> Long                            cost: 8 (ExtractAmount)
        (99, 1) => {
            add_method_cost(cost, COST_BOX_VALUE)?;
            let b = resolve_box(obj_val, ctx)?;
            Ok(Some(Value::Long(b.value)))
        }
        // SBox(99).propositionBytes(2) -> Coll[Byte]           cost: 10 (ExtractScriptBytes)
        (99, 2) => {
            add_method_cost(cost, COST_BOX_PROPOSITION_BYTES)?;
            let b = resolve_box(obj_val, ctx)?;
            super::box_context::box_proposition_bytes(obj_val, b).map(Some)
        }
        // SBox(99).bytes(3) -> Coll[Byte] (retained)           cost: 12 (ExtractBytes)
        (99, 3) => {
            add_method_cost(cost, COST_BOX_BYTES)?;
            let b = resolve_box(obj_val, ctx)?;
            super::box_context::box_bytes(obj_val, b).map(Some)
        }
        // SBox(99).bytesWithoutRef(4) -> Coll[Byte] (canonical) cost: 12 (ExtractBytesWithNoRef)
        // Shares its bytes with the opcode form.
        (99, 4) => {
            add_method_cost(cost, COST_BOX_BYTES_WITHOUT_REF)?;
            let b = resolve_box(obj_val, ctx)?;
            super::box_context::box_bytes_without_ref_value(obj_val, b, ctx).map(Some)
        }
        // SBox(99).id(5) -> Coll[Byte]                         cost: 12 (ExtractId)
        (99, 5) => {
            add_method_cost(cost, COST_BOX_ID)?;
            let b = resolve_box(obj_val, ctx)?;
            Ok(Some(Value::CollBytes(b.id.to_vec().into())))
        }
        // SBox(99).creationInfo(6) -> (Int, Coll[Byte])        cost: 16 (ExtractCreationInfo)
        // 34-byte ref = 32-byte txId ++ 2-byte big-endian output index.
        (99, 6) => {
            add_method_cost(cost, COST_BOX_CREATION_INFO)?;
            let b = resolve_box(obj_val, ctx)?;
            // Read as R3.
            materialize_registers(b, ctx)?;
            let mut ref_bytes = Vec::with_capacity(34);
            ref_bytes.extend_from_slice(&b.transaction_id);
            ref_bytes.extend_from_slice(&b.output_index.to_be_bytes());
            // Built through the tuple, at an abstract element type.
            Ok(Some(Value::Tuple(
                vec![
                    Value::Int(b.creation_height as i32),
                    Value::CollBytes(PrimColl::generic(ref_bytes)),
                ]
                .into(),
            )))
        }
        // SBox(99).tokens(8) -> Coll[(Coll[Byte], Long)]      cost: 15
        (99, 8) => {
            add_method_cost(cost, COST_BOX_TOKENS)?;
            let b = resolve_box(obj_val, ctx)?;
            // Read as R2.
            materialize_registers(b, ctx)?;
            super::box_context::box_tokens(obj_val, b).map(Some)
        }
        // SAvlTree(100) no-arg properties                     cost: 15
        (100, 1) => {
            add_method_cost(cost, COST_AVL_DIGEST)?;
            match obj_val {
                Value::AvlTree(avl) => Ok(Some(Value::CollBytes(avl.digest.clone().into()))),
                other => Err(EvalError::TypeError {
                    expected: "AvlTree for digest",
                    got: format!("{other:?}"),
                }),
            }
        }
        (100, 2) => {
            add_method_cost(cost, COST_AVL_ENABLED_OPERATIONS)?;
            match obj_val {
                Value::AvlTree(avl) => {
                    let flags = (if avl.insert_allowed { 1u8 } else { 0 })
                        | (if avl.update_allowed { 2 } else { 0 })
                        | (if avl.remove_allowed { 4 } else { 0 });
                    // Scala SAvlTree.enabledOperations returns Byte.
                    Ok(Some(Value::Byte(flags as i8)))
                }
                other => Err(EvalError::TypeError {
                    expected: "AvlTree for enabledOperations",
                    got: format!("{other:?}"),
                }),
            }
        }
        (100, 3) => {
            add_method_cost(cost, COST_AVL_KEY_LENGTH)?;
            match obj_val {
                // key_length is i32 (Scala keyLength: Int): a wrapped-negative
                // length surfaces as a negative SInt here, matching the
                // reference (e.g. keyLength-negative -> Int(-2147483648)).
                Value::AvlTree(avl) => Ok(Some(Value::Int(avl.key_length))),
                other => Err(EvalError::TypeError {
                    expected: "AvlTree for keyLength",
                    got: format!("{other:?}"),
                }),
            }
        }
        (100, 4) => {
            add_method_cost(cost, COST_AVL_VALUE_LENGTH_OPT)?;
            match obj_val {
                Value::AvlTree(avl) => {
                    Ok(Some(Value::Opt(avl.value_length_opt.map(|v| {
                        crate::evaluator::types::Boxed::from(Value::Int(v))
                    }))))
                }
                other => Err(EvalError::TypeError {
                    expected: "AvlTree for valueLengthOpt",
                    got: format!("{other:?}"),
                }),
            }
        }
        // SAvlTree.isInsertAllowed(5) / isUpdateAllowed(6) / isRemoveAllowed(7)
        // -> Boolean, FixedCost(JitCost(15)). Zero-arg flag accessors over the
        // enabledOperations bits (Scala SAvlTreeMethods, V5+/ungated).
        (100, 5) => {
            add_method_cost(cost, COST_AVL_IS_INSERT_ALLOWED)?;
            match obj_val {
                Value::AvlTree(avl) => Ok(Some(Value::Bool(avl.insert_allowed))),
                other => Err(EvalError::TypeError {
                    expected: "AvlTree for isInsertAllowed",
                    got: format!("{other:?}"),
                }),
            }
        }
        (100, 6) => {
            add_method_cost(cost, COST_AVL_IS_UPDATE_ALLOWED)?;
            match obj_val {
                Value::AvlTree(avl) => Ok(Some(Value::Bool(avl.update_allowed))),
                other => Err(EvalError::TypeError {
                    expected: "AvlTree for isUpdateAllowed",
                    got: format!("{other:?}"),
                }),
            }
        }
        (100, 7) => {
            add_method_cost(cost, COST_AVL_IS_REMOVE_ALLOWED)?;
            match obj_val {
                Value::AvlTree(avl) => Ok(Some(Value::Bool(avl.remove_allowed))),
                other => Err(EvalError::TypeError {
                    expected: "AvlTree for isRemoveAllowed",
                    got: format!("{other:?}"),
                }),
            }
        }
        // SColl(12).indices(14) -> Coll[Int]
        // Scala `SCollection.IndicesMethod_CostKind = PerItemCost(baseCost=20,
        // perChunkCost=2, chunkSize=16)` over the collection length (NOT a
        // flat 20): chunks(n) = (n-1)/16+1, so cost(n<=16)=22, (17..=32)=24, …
        (12, 14) => {
            let len = collection_len(obj_val, ctx);
            let delta = COST_INDICES.compute(len as u32)?;
            cost.add(delta)?;
            #[cfg(feature = "cost-trace")]
            crate::cost_trace::record(
                format!("Method:indices(n={len})"),
                delta.value(),
                cost.total().value(),
            );
            // `indices` builds its result in the specialised class.
            Ok(Some(Value::CollInt(
                crate::evaluator::types::PrimColl::specialised((0..len as i32).collect()),
            )))
        }
        // SGroupElement(7).getEncoded(2) -> Coll[Byte]
        // Scala SGroupElement.GetEncodedMethod.costKind = FixedCost(JitCost(250)).
        (7, 2) => {
            add_method_cost(cost, COST_GROUP_ELEMENT_GET_ENCODED)?;
            match obj_val {
                Value::GroupElement(bytes) => Ok(Some(Value::CollBytes(bytes.to_vec().into()))),
                _ => Err(EvalError::TypeError {
                    expected: "GroupElement",
                    got: format!("{obj_val:?}"),
                }),
            }
        }
        // SGroupElement(7).negate(5) -> GroupElement
        // Scala SGroupElement.NegateMethod.costKind = FixedCost(JitCost(45)).
        // Compressed SEC1 negation flips the prefix byte (02↔03).
        (7, 5) => {
            add_method_cost(cost, COST_GROUP_ELEMENT_NEGATE)?;
            match obj_val {
                Value::GroupElement(bytes) => {
                    let mut negated = *bytes;
                    if negated[0] == 0x02 {
                        negated[0] = 0x03;
                    } else if negated[0] == 0x03 {
                        negated[0] = 0x02;
                    }
                    Ok(Some(Value::GroupElement(negated)))
                }
                _ => Err(EvalError::TypeError {
                    expected: "GroupElement",
                    got: format!("{obj_val:?}"),
                }),
            }
        }
        // SNumericTypeMethods.toBytes(6) / toBits(7) for Byte(2) /
        // Short(3) / Int(4) / Long(5) / BigInt(6) and SUnsignedBigInt(9).
        // Zero value args, so the compiler emits a 0xDB PropertyCall.
        // FixedCost(JitCost(5)) each, per v6.0.2 SNumericTypeMethods
        // (ToBytesMethod id 6, ToBitsMethod id 7).
        //
        // toBytes -> Coll[Byte], big-endian fixed-width two's-complement
        // (see `numeric_big_endian_bytes`). toBits -> Coll[Boolean] of
        // length 8*bytes.len, MSB-first per byte: the base-trait
        // `ExactNumeric.toBits` walks the SAME bytes `toBytes` produces,
        // so one byte computation feeds both (see `bits_msb_first`).
        //
        // For the signed numeric types these are V5+ (they sit in
        // `SNumericTypeMethods.v5Methods`), reachable on every ErgoTree
        // version and intentionally NOT gated in `is_v6_method`.
        // SUnsignedBigInt's `(9, 6)|(9, 7)` are not listed in
        // `is_v6_method` either (it gates only `(9, 8..=19)`): the
        // receiver type is itself v6-only, so these arms are not
        // reachable pre-v6 through any constructible value.
        (2..=6, 6 | 7) | (9, 6 | 7) => {
            add_method_cost(cost, COST_NUMERIC_TO_BYTES_TO_BITS)?;
            let bytes = numeric_big_endian_bytes(obj_val)?;
            Ok(Some(if method_id == 6 {
                // The fixed-width numerics' `toBytes` builds a collection at an
                // abstract element type; the big integers' is specialised.
                let fixed_width = matches!(
                    obj_val,
                    Value::Byte(_) | Value::Short(_) | Value::Int(_) | Value::Long(_)
                );
                Value::CollBytes(if fixed_width {
                    PrimColl::generic(bytes)
                } else {
                    bytes.into()
                })
            } else {
                Value::CollBool(bits_msb_first(&bytes).into())
            }))
        }
        // SNumericTypeMethods.bitwiseInverse(8) for Byte(2)/Short(3)/Int(4)/
        // Long(5)/BigInt(6) -> ~x. Zero-arg, FixedCost(JitCost(5)). The
        // compiler emits this as 0xDB PropertyCall, so it must live in the
        // shared no-arg table (it was previously only in eval_method_call's
        // args-arms and thus unreachable via PropertyCall).
        (2..=6, 8) => {
            add_method_cost(cost, COST_NUMERIC_BITWISE_INVERSE)?;
            match obj_val {
                Value::Byte(n) => Ok(Some(Value::Byte(!n))),
                Value::Short(n) => Ok(Some(Value::Short(!n))),
                Value::Int(n) => Ok(Some(Value::Int(!n))),
                Value::Long(n) => Ok(Some(Value::Long(!n))),
                Value::BigInt(n) => Ok(Some(Value::BigInt((!&**n).into()))),
                other => Err(EvalError::TypeError {
                    expected: "numeric type for bitwiseInverse",
                    got: format!("{other:?}"),
                }),
            }
        }
        // SUnsignedBigInt.bitwiseInverse(8) -> (2^256 - 1) XOR n (masked
        // complement in the unsigned 256-bit domain). Zero-arg, FixedCost(5).
        (9, 8) => {
            add_method_cost(cost, COST_UNSIGNED_BIGINT_BITWISE_INVERSE)?;
            match obj_val {
                Value::UnsignedBigInt(n) => {
                    let mask =
                        (num_bigint::BigInt::from(1) << 256u32) - num_bigint::BigInt::from(1);
                    Ok(Some(Value::UnsignedBigInt((&mask ^ &**n).into())))
                }
                other => Err(EvalError::TypeError {
                    expected: "UnsignedBigInt for bitwiseInverse",
                    got: format!("{other:?}"),
                }),
            }
        }
        // SBigInt.toUnsigned(14) -> UnsignedBigInt. Zero-arg, FixedCost(5).
        // Errors if the receiver is negative (the unsigned type can't represent
        // it). The compiler emits this as 0xDB PropertyCall.
        (6, 14) => {
            add_method_cost(cost, COST_BIGINT_TO_UNSIGNED)?;
            match obj_val {
                Value::BigInt(n) => {
                    if n.sign() == num_bigint::Sign::Minus {
                        return Err(EvalError::TypeError {
                            expected: "non-negative SBigInt for toUnsigned",
                            got: format!("{n:?}"),
                        });
                    }
                    Ok(Some(Value::UnsignedBigInt(n.clone())))
                }
                other => Err(EvalError::TypeError {
                    expected: "SBigInt for toUnsigned",
                    got: format!("{other:?}"),
                }),
            }
        }
        // SUnsignedBigInt.toSigned(19) -> BigInt. Zero-arg, FixedCost(10).
        // Errors if the value would not fit signed 256-bit (>= 2^255).
        (9, 19) => {
            add_method_cost(cost, COST_UNSIGNED_BIGINT_TO_SIGNED)?;
            match obj_val {
                Value::UnsignedBigInt(a) => {
                    let two_pow_255 = num_bigint::BigInt::from(1) << 255;
                    if **a >= two_pow_255 {
                        return Err(EvalError::RuntimeException(
                            "SUnsignedBigInt.toSigned: value exceeds signed 256-bit range",
                        ));
                    }
                    Ok(Some(Value::BigInt(a.clone())))
                }
                other => Err(EvalError::TypeError {
                    expected: "UnsignedBigInt for toSigned",
                    got: format!("{other:?}"),
                }),
            }
        }
        // SColl.reverse(30) -> Coll[T]. Zero-arg; cost PerItemCost(20,2,100)
        // over the collection length. The compiler emits it as 0xDB
        // PropertyCall, so it lives in the shared no-arg table.
        (12, 30) => {
            let n = collection_len(obj_val, ctx) as u32;
            let reverse_cost = COST_REVERSE;
            cost.add(reverse_cost.compute(n)?)?;
            let reversed = match obj_val.clone() {
                Value::CollBytes(v) => Value::CollBytes(v.reversed()),
                Value::CollInt(v) => Value::CollInt(v.reversed()),
                Value::CollLong(v) => Value::CollLong(v.reversed()),
                Value::CollShort(v) => Value::CollShort(v.reversed()),
                Value::CollBool(v) => Value::CollBool(v.reversed()),
                Value::CollSigmaProp(v) => Value::CollSigmaProp(v.reversed()),
                other => {
                    // One-array pairs rebuild at their declared pair type
                    // (CollsOverArrays.scala:59-66).
                    let rebuild = super::method_call::Rebuild::of(&other);
                    let elem_type = coll_elem_type(&other).unwrap_or(SigmaType::SAny);
                    let list = crate::evaluator::helpers::list_of(&other, ctx).and_then(|items| {
                        let rows: Vec<u32> = (0..items.len() as u32).rev().collect();
                        crate::evaluator::helpers::take_pairs(&items, &rows)
                    });
                    crate::policy::spend(u64::from(n) / 8)?;
                    let reversed = match list {
                        Some(items) => Value::CollGeneric(items, elem_type.into()),
                        None => {
                            let (_kind, mut items) = collection_to_values(other, ctx)?;
                            items.reverse();
                            Value::CollGeneric(items.into(), elem_type.into())
                        }
                    };
                    rebuild.finish(reversed, ctx)?
                }
            };
            Ok(Some(reversed))
        }
        _ => Ok(None),
    }
}

/// Big-endian byte representation of a numeric `Value`, matching v6.0.2
/// `SNumericTypeMethods.ToBytesMethod` (the runtime body each receiver
/// type dispatches to):
///
/// * Byte / Short / Int / Long — fixed-width (1 / 2 / 4 / 8) big-endian
///   two's-complement (`ExactIntegral.toBigEndianBytes`).
/// * BigInt — `CBigInt.toBytes` = `BigInteger.toByteArray` = minimal
///   signed two's-complement big-endian = `num_bigint::to_signed_bytes_be`.
/// * UnsignedBigInt — `CUnsignedBigInt.toBytes` =
///   `BigIntegers.asUnsignedByteArray(value)` = minimal *unsigned*
///   magnitude big-endian (no sign byte), with zero encoded as empty.
///   The reference strips the sign byte even when it is the only byte.
///   <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/data/CUnsignedBigInt.scala#L32>
///   <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/crypto/BigIntegers.scala#L110-L117>
fn numeric_big_endian_bytes(v: &Value) -> Result<Vec<u8>, EvalError> {
    Ok(match v {
        Value::Byte(x) => vec![*x as u8],
        Value::Short(x) => x.to_be_bytes().to_vec(),
        Value::Int(x) => x.to_be_bytes().to_vec(),
        Value::Long(x) => x.to_be_bytes().to_vec(),
        Value::BigInt(x) => x.to_signed_bytes_be(),
        // Deliberately preserve the reference's empty zero magnitude for
        // consensus; toBits consumes these same bytes and is empty too.
        Value::UnsignedBigInt(x) if x.sign() == num_bigint::Sign::NoSign => Vec::new(),
        Value::UnsignedBigInt(x) => x.to_bytes_be().1,
        other => {
            return Err(EvalError::TypeError {
                expected: "numeric value for toBytes/toBits",
                got: format!("{other:?}"),
            })
        }
    })
}

/// MSB-first bit expansion of `bytes`, matching the base-trait
/// `ExactNumeric.toBits` in v6.0.2: for byte `i` it writes
/// `res[i*8 + (7 - bit)] = (byte_i >> bit) & 1`, i.e. the most
/// significant bit of each byte comes first. Output length is
/// `8 * bytes.len()`.
fn bits_msb_first(bytes: &[u8]) -> Vec<bool> {
    let mut bits = Vec::with_capacity(bytes.len() * 8);
    for &b in bytes {
        for shift in (0..8).rev() {
            bits.push((b >> shift) & 1 == 1);
        }
    }
    bits
}
