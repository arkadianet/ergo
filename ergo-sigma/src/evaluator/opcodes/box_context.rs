//! Box / context accessor opcodes:
//!
//! - 0xC7 ExtractCreationInfo — `(creationHeight, txId++index)` tuple
//! - 0xC1 ExtractAmount       — box.value as Long
//! - 0xC5 ExtractId           — box.id as Coll[Byte]
//! - 0xC6 ExtractRegisterAs   — register read with R0..R9 dispatch
//! - 0xC2 ExtractScriptBytes  — box.script_bytes as Coll[Byte]
//! - 0xC3 ExtractBytes        — full serialized box bytes
//! - 0xC4 ExtractBytesWithNoRef — CANONICAL candidate bytes (re-serialized from structure)
//! - 0xE3 GetVar              — context-extension Option lookup with exact-type match

use ergo_primitives::cost::CostAccumulator;
use ergo_ser::opcode::Expr;
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::SigmaValue;

use super::super::cost::add_cost;
use super::super::eval_ctx::EvalCtx;
use super::super::helpers::{resolve_box, sigma_to_value_versioned};
use super::super::types::{EvalBox, EvalError, ReductionContext, Value};
use crate::evaluator::PrimColl;

// 0xC7 ExtractCreationInfo — (creationHeight, transactionId ++ Shorts.toByteArray(outputIndex))
// 34 bytes total: 32-byte txId + 2-byte big-endian index.
pub(in crate::evaluator) fn eval_extract_creation_info(
    input: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xC7)?;
    let box_val = cx.eval_expr(input)?;
    match &box_val {
        // The bytes reach the script through the tuple, built at an abstract
        // element type.
        Value::SelfBox if cx.ctx.self_box.is_none() => Ok(Value::Tuple(vec![
            Value::Int(cx.ctx.self_creation_height as i32),
            Value::CollBytes(PrimColl::generic(vec![0u8; 34])),
        ])),
        _ => {
            let b = resolve_box(&box_val, cx.ctx)?;
            let mut ref_bytes = Vec::with_capacity(34);
            ref_bytes.extend_from_slice(&b.transaction_id);
            ref_bytes.extend_from_slice(&b.output_index.to_be_bytes());
            Ok(Value::Tuple(vec![
                Value::Int(b.creation_height as i32),
                Value::CollBytes(PrimColl::generic(ref_bytes)),
            ]))
        }
    }
}

// 0xC1 ExtractAmount(box) -> Long
pub(in crate::evaluator) fn eval_extract_amount(
    input: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xC1)?;
    let box_val = cx.eval_expr(input)?;
    let b = resolve_box(&box_val, cx.ctx)?;
    Ok(Value::Long(b.value))
}

// 0xC5 ExtractId(box) -> Coll[Byte]
pub(in crate::evaluator) fn eval_extract_id(
    input: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xC5)?;
    let box_val = cx.eval_expr(input)?;
    let b = resolve_box(&box_val, cx.ctx)?;
    Ok(Value::CollBytes(b.id.to_vec().into()))
}

// 0xC6 ExtractRegisterAs(box, reg_id, tpe) -> Option[T]
// R0-R3 mandatory (always Some); R4-R9 additional (may be None).
pub(in crate::evaluator) fn eval_extract_register_as(
    input: &Expr,
    reg_id: u8,
    tpe: &SigmaType,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xC6)?;
    let box_val = cx.eval_expr(input)?;
    let b = resolve_box(&box_val, cx.ctx)?;
    // The requested type's runtime type is resolved before the register is
    // read, so an absent register does not skip it.
    crate::evaluator::helpers::check_rtype(tpe)?;
    read_register_option(b, reg_id, 0xC6, Some(tpe), cx.ctx)
}

/// Scala `CBox.getReg[T]`: a PRESENT register whose stored type differs
/// from the requested type `T` throws `InvalidType` — it does NOT
/// degrade to `None`. Absent registers return `None` without any type
/// check. Mandatory registers R0-R3 carry fixed types and are checked
/// the same way (`CBox.regs` stores them as typed `CAnyValue`s).
fn check_requested_type(
    requested: Option<&SigmaType>,
    stored: &SigmaType,
    reg_id: u8,
) -> Result<(), EvalError> {
    match requested {
        Some(req) if req != stored => Err(EvalError::TypeError {
            expected: "register value of the requested type (Scala CBox.getReg InvalidType)",
            got: format!("R{reg_id}: stored {stored:?}, requested {req:?}"),
        }),
        _ => Ok(()),
    }
}

/// Shared register-read helper: resolves register `reg_id` on a
/// box to `Option[T]` per Scala's `CBox.getReg(reg_id)(tT)`
/// (R0-R3 mandatory, R4-R9 additional). Used by both the inline
/// `0xC6 ExtractRegisterAs` opcode and the v6 `SBox.getReg[T]`
/// MethodCall (type_id=99, method_id=7). `requested` is the static
/// type the register is read at (`T`); `None` skips the type check
/// (MethodCall call sites that carry no recoverable type argument).
/// `unsupported_opcode` is the opcode byte to report if `reg_id` is
/// out of the 0..=9 range — kept distinct between callers so the
/// surface error names the right opcode.
pub(in crate::evaluator) fn read_register_option(
    b: &EvalBox,
    reg_id: u8,
    unsupported_opcode: u8,
    requested: Option<&SigmaType>,
    ctx: &ReductionContext<'_>,
) -> Result<Value, EvalError> {
    // Scala 6.0.7 sources:
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/data/CBox.scala#L32-L45
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/data/CBox.scala#L75-L95
    // Materialization adds no JIT charge; ExtractRegisterAs costs 50 JIT,
    // GetVar 10 JIT, and their normal consumers retain their own charges.
    // CBox.registers is lazy as a whole: even R0 or an absent R9 forces
    // `.value` on every additional register before selecting the requested one.
    // Scala materializes once per box; repeat reads must not redo the work.
    let materialized = &b.lazy_vals.registers_materialized[usize::from(ctx.is_v3_ergo_tree())];
    if materialized.get().is_none() {
        for rv in b.registers.iter().flatten() {
            // Each register is wrapped with its type's runtime form, so one
            // whose type has none fails the read of any register.
            crate::evaluator::helpers::check_rtype(&rv.tpe)?;
            sigma_to_value_versioned(&rv.tpe, &rv.value, ctx)?;
        }
        let _ = materialized.set(());
    }
    match reg_id {
        // R0: box.value (Long)
        0 => {
            check_requested_type(requested, &SigmaType::SLong, 0)?;
            Ok(Value::Opt(Some(Box::new(Value::Long(b.value)))))
        }
        // R1: box.propositionBytes (Coll[Byte])
        1 => {
            check_requested_type(requested, &SigmaType::SColl(Box::new(SigmaType::SByte)), 1)?;
            // A register read of R1 is `ByteArrayConstant(propositionBytes)`
            // built with `toColl`, at an abstract element type.
            Ok(Value::Opt(Some(Box::new(Value::CollBytes(
                PrimColl::generic(b.script_bytes.clone()),
            )))))
        }
        // R2: box.tokens (Coll[(Coll[Byte], Long)])
        2 => {
            check_requested_type(
                requested,
                &SigmaType::SColl(Box::new(SigmaType::STuple(vec![
                    SigmaType::SColl(Box::new(SigmaType::SByte)),
                    SigmaType::SLong,
                ]))),
                2,
            )?;
            Ok(Value::Opt(Some(Box::new(Value::Tokens(b.tokens.clone())))))
        }
        // R3: box.creationInfo ((Int, Coll[Byte]))
        // Scala: (creationHeight, transactionId.toBytes ++ Shorts.toByteArray(index))
        // = 34 bytes: 32-byte txId + 2-byte big-endian output index
        3 => {
            check_requested_type(
                requested,
                &SigmaType::STuple(vec![
                    SigmaType::SInt,
                    SigmaType::SColl(Box::new(SigmaType::SByte)),
                ]),
                3,
            )?;
            let mut ref_bytes = Vec::with_capacity(34);
            ref_bytes.extend_from_slice(&b.transaction_id);
            ref_bytes.extend_from_slice(&b.output_index.to_be_bytes());
            // Read as a register, the bytes are built at an abstract
            // element type, like R1.
            Ok(Value::Opt(Some(Box::new(Value::Tuple(vec![
                Value::Int(b.creation_height as i32),
                Value::CollBytes(PrimColl::generic(ref_bytes)),
            ])))))
        }
        // R4-R9: additional registers
        4..=9 => {
            let reg_idx = (reg_id - 4) as usize;
            match &b.registers[reg_idx] {
                Some(rv) => {
                    check_requested_type(requested, &rv.tpe, reg_id)?;
                    // Scala `CBox.regs` (`CBox.scala:85`) stores each
                    // register as its `EvaluatedValue` node's `.value`. The
                    // node identity is preserved by the parsed
                    // `RegisterValue` itself — a `CreateTuple` (0x86)
                    // register decodes to `(STuple, SigmaValue::Coll)` and a
                    // tuple `Constant` to `(STuple, SigmaValue::Tuple)` — so
                    // `sigma_to_value` lowers each to the shape Scala
                    // produces (a `Coll` masquerading behind a pair type for
                    // the node form, a real tuple for the constant). See the
                    // mainnet-1808895 / testnet-431366 0x86-register
                    // incidents.
                    let val = sigma_to_value_versioned(&rv.tpe, &rv.value, ctx)?;
                    Ok(Value::Opt(Some(Box::new(val))))
                }
                None => Ok(Value::Opt(None)),
            }
        }
        _ => Err(EvalError::UnsupportedOpcode(unsupported_opcode)),
    }
}

// 0xC2 ExtractScriptBytes(box)
pub(in crate::evaluator) fn eval_extract_script_bytes(
    input: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xC2)?;
    let box_val = cx.eval_expr(input)?;
    let b = resolve_box(&box_val, cx.ctx)?;
    Ok(Value::CollBytes(b.script_bytes.clone().into()))
}

// 0xC3 ExtractBytes(box) — full serialized box bytes
pub(in crate::evaluator) fn eval_extract_bytes(
    input: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xC3)?;
    let box_val = cx.eval_expr(input)?;
    let b = resolve_box(&box_val, cx.ctx)?;
    Ok(Value::CollBytes(b.raw_bytes.clone().into()))
}

// 0xC4 ExtractBytesWithNoRef(box) — CANONICAL candidate bytes.
//
// Scala `ErgoBox.bytesWithNoRef` re-serializes the candidate from its parsed
// structure (`ErgoBoxCandidate.serializer`), so any non-canonical wire encoding
// is normalized away — notably a register holding the IDENTITY GroupElement
// written as a lead-0x00 byte with trailing garbage (`00 aa..aa`) re-emits as
// the canonical 33 zero bytes (the trailing bytes are discarded at parse).
// This is distinct from `.bytes`/`.id` (0xC3/0xC5), which Scala surfaces from
// the RETAINED original bytes (garbage preserved) — so do NOT touch raw_bytes
// or the box id here.
// This lazy candidate cache is shared across inputs: the first reader's
// VersionContext controls constant Upcast serialization (below v3 it is stripped).
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/org/ergoplatform/ErgoBoxCandidate.scala#L54
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ValueSerializer.scala#L157-L170
pub(in crate::evaluator) fn eval_extract_bytes_with_no_ref(
    input: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xC4)?;
    let box_val = cx.eval_expr(input)?;
    let b = resolve_box(&box_val, cx.ctx)?;
    if let Some(bytes) = b.lazy_vals.bytes_without_ref.get() {
        return Ok(Value::CollBytes(bytes.clone().into()));
    }
    let bytes = box_candidate_bytes_versioned(b, cx.ctx.ergo_tree_version)?;
    let _ = b.lazy_vals.bytes_without_ref.set(bytes.clone());
    Ok(Value::CollBytes(bytes.into()))
}

/// Canonical candidate serialization (`bytesWithNoRef`): value, script, height,
/// tokens, then the register block. Mirrors Scala
/// `ErgoBoxCandidate.serializer.serialize`, which re-serializes each register's
/// parsed `EvaluatedValue` node — so it must preserve the node forms the
/// reference preserves (`Constant`, `CreateTuple` 0x86, `ConcreteCollection`
/// 0x83 / packed 0x85, `GroupGenerator` 0x82) and canonicalize the ones it
/// canonicalizes (`TrueLeaf` 0x7f / `FalseLeaf` 0x80 / a non-canonical Boolean
/// payload -> `0101` / `0100`; a `0x00`-lead `GroupElement` -> 33 zeroes).
///
/// `EvalBox.register_bytes` already holds exactly that encoding:
/// `read_ergo_box_candidate` stores the canonical re-serialization of the
/// parsed registers rather than the wire slice, and the parsed `RegisterValue`
/// keeps each node's identity (a tuple `Constant` is `SigmaValue::Tuple`, a
/// `CreateTuple` node is `SigmaValue::Coll`), while `read_group_element`
/// normalizes identity encodings at parse. Reconstruct the stored nodes from
/// that cache to apply the reader's ambient version before caching the result.
/// Getting it wrong is the divergence class that stalled mainnet block
/// 1808895.
///
/// Test-only boxes carry no `register_bytes`; they fall back to a structural
/// re-encode from the parsed registers, which produces the same bytes for the
/// same reason.
pub(in crate::evaluator) fn box_candidate_bytes_canonical(
    b: &EvalBox,
) -> Result<Vec<u8>, EvalError> {
    box_candidate_bytes_versioned(b, 3)
}

fn box_candidate_bytes_versioned(b: &EvalBox, version: u8) -> Result<Vec<u8>, EvalError> {
    let mut w = ergo_primitives::writer::VlqWriter::new();
    w.put_u64(b.value as u64);
    // CoreDataSerializer serializes the parsed tree, while propositionBytes
    // and ErgoBox.bytes can retain received bytes. Failures must propagate.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/org/ergoplatform/ErgoBoxCandidate.scala#L138-L142
    let script = match &b.lazy_vals.serialized_script {
        Some(result) => result
            .as_ref()
            .map_err(|error| EvalError::TypeError {
                expected: "serializable box script",
                got: error.clone(),
            })?
            .as_slice(),
        None => &b.script_bytes,
    };
    w.put_bytes(script);
    w.put_u32(b.creation_height);
    w.put_u8(b.tokens.len() as u8);
    for (id, amount) in &b.tokens {
        w.put_bytes(id);
        w.put_u64(*amount);
    }
    let registers = if b.register_bytes.is_empty() {
        ergo_ser::register::AdditionalRegisters {
            registers: b.registers.iter().flatten().cloned().collect(),
        }
    } else {
        ergo_ser::register::read_registers(&mut ergo_primitives::reader::VlqReader::new(
            &b.register_bytes,
        ))
        .map_err(|e| EvalError::TypeError {
            expected: "valid cached box registers",
            got: e.to_string(),
        })?
    };
    ergo_ser::register::write_registers_versioned(&mut w, &registers, version).map_err(|e| {
        EvalError::TypeError {
            expected: "serializable box registers",
            got: e.to_string(),
        }
    })?;
    Ok(w.result())
}

/// Canonical FULL box serialization (`ErgoBox.sigmaSerializer.serialize`):
/// the canonical candidate (see [`box_candidate_bytes_canonical`]) followed by
/// the 32-byte transaction id and the VLQ output index.
///
/// This is the bytes Scala's `DataSerializer.serialize(SBox)` emits for a
/// `Global.serialize` call — it always re-serializes from parsed structure
/// (`ErgoBox.scala:204-211`), never from the retained `_bytes`. It is therefore
/// deliberately independent of [`EvalBox::raw_bytes`], which is the *retained*
/// wire slice for data-deserialized boxes (Scala `ErgoBox.bytes`) and may carry
/// a non-canonical register encoding that must not leak into serialization.
///
/// An index of 32768 or more fails, as `putUShort` fails on the negative
/// `Short` sigma-state keeps for it ([`ergo_ser::sigma_value::box_index_writable`]).
/// Such a box can reach a script only as a value read from bytes
/// (`Global.deserializeTo[Box]`, a box constant); its `bytes`, `id` and
/// `creationInfo` come from the retained slice and the raw index and still
/// evaluate.
pub(in crate::evaluator) fn box_canonical_bytes(b: &EvalBox) -> Result<Vec<u8>, EvalError> {
    let index = ergo_ser::sigma_value::box_index_writable(b.output_index).map_err(|e| {
        EvalError::TypeError {
            expected: "box index in unsigned short range",
            got: e.to_string(),
        }
    })?;
    let mut w = ergo_primitives::writer::VlqWriter::new();
    w.put_bytes(&box_candidate_bytes_canonical(b)?);
    w.put_bytes(&b.transaction_id);
    w.put_u16(index);
    Ok(w.result())
}

// 0xE3 GetVar(var_id, type) -> Option[T]
// Scala uses exact type match: extension.tpe == declared.tpe
pub(in crate::evaluator) fn eval_get_var(
    var_id: u8,
    tpe: &SigmaType,
    ctx: &ReductionContext<'_>,
    cost: &mut CostAccumulator,
) -> Result<Value, EvalError> {
    add_cost(cost, 0xE3)?;
    match ctx.extension.get(&var_id) {
        Some((ext_tpe, ext_val)) => {
            // Scala `CContext.getVar` (`sigmastate/eval/CContext.scala:60-74`)
            // distinguishes ABSENT from PRESENT-BUT-WRONG-TYPE. An absent slot
            // returns `None`; a present slot whose stored RType does not match
            // the requested one falls to the `case _` arm and THROWS
            // `InvalidType("Cannot getVar[T](id): invalid type of value ...")`.
            // Returning `None` here instead would ACCEPT an input the
            // reference node rejects — e.g. extension `{1 -> Int(5)}` with
            // `sigmaProp(getVar[Long](1).isDefined == false)`, which the JVM
            // fails and Rust used to satisfy. Oracle: `REJECT InvalidType:
            // Cannot getVar[Long](1): invalid type of value TestValue(5) at
            // id=1`, versus `ACCEPT` for the absent slot.
            //
            // The box-register twin behaves the same way and is already
            // enforced by `check_requested_type` above (Scala:
            // `Cannot getReg[Long](4)`). The v6
            // `SContext.getVarFromInput` does NOT: its Scala implementation
            // (`CContext.scala:76-82`) pattern-matches on the RType and falls
            // through to `case _ => None`, so that path keeps returning
            // `Opt(None)` on a mismatch.
            if ext_tpe != tpe {
                return Err(EvalError::TypeError {
                    expected:
                        "context variable of the requested type (Scala CContext.getVar InvalidType)",
                    got: format!("var {var_id}: stored {ext_tpe:?}, requested {tpe:?}"),
                });
            }
            let val = extension_var_value(ext_tpe, ext_val, ctx)?;
            Ok(Value::Opt(Some(Box::new(val))))
        }
        None => Ok(Value::Opt(None)),
    }
}

/// Lower a ContextExtension entry to the runtime value Scala's `getVar`
/// hands back. Shared by `0xE3 GetVar` and the v6
/// `SContext.getVarFromInput` MethodCall — both read the same
/// `EvaluatedValue` node through the same `toSigmaContext` var map
/// (`ErgoLikeContext.scala:158-160`: `k -> toAnyValue(v.value)(stypeToRType(v.tpe))`).
///
/// The one case that is not a plain conversion is a `Tuple` node
/// (`0x86 CreateTuple`) entry. Scala stores the NODE, and
/// `Tuple.value = Colls.fromArray(items.map(_.value))` is a `Coll`, not a
/// `Tuple2` (`sigma/ast/values.scala:786-791`), while the type it is filed
/// under is `STuple`. `getVar` compares only the RType derived from that
/// type, so the lookup SUCCEEDS and returns the `Coll`; the mismatch surfaces
/// at the first consumer that type-checks against `STuple` —
/// `Value.checkType` → `InterpreterException("Invalid type returned by
/// evaluator")` (`values.scala:232-255`, `SType.isValueOfType` requires a
/// `Tuple2` for a pair type, `SType.scala:200-202`). So `isDefined` on such a
/// var succeeds and `._1` fails.
///
/// `read_extension_value` records that provenance as the
/// `(STuple, SigmaValue::Coll)` pair, and we lower it to a
/// `Value::CollGeneric` — deliberately NOT a `Value::Tuple` — so
/// `SelectField` (0x8C) rejects it exactly where Scala's `verifyInput`
/// fails. A tuple `Constant` entry keeps `SigmaValue::Tuple` and its real
/// `Tuple2` semantics. This mirrors the box-register twin above
/// (`tuple_node_coll_value` + `register_is_tuple_node`).
pub(in crate::evaluator) fn extension_var_value(
    ext_tpe: &SigmaType,
    ext_val: &SigmaValue,
    ctx: &ReductionContext<'_>,
) -> Result<Value, EvalError> {
    sigma_to_value_versioned(ext_tpe, ext_val, ctx)
}
