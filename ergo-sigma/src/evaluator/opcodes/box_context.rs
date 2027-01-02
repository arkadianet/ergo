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
use super::super::types::{
    Boxed, EvalBox, EvalError, Items, ReductionContext, StoredValueRef, Value,
};
use crate::evaluator::lowered::{self, Slot};
use crate::evaluator::PrimColl;

// 0xC7 ExtractCreationInfo — (creationHeight, transactionId ++ Shorts.toByteArray(outputIndex))
// 34 bytes total: 32-byte txId + 2-byte big-endian index.
pub(in crate::evaluator) fn eval_extract_creation_info(
    input: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    creation_info(input, cx, creation_pair)
}

/// The box and its registers must be evaluated even for creationInfo._1.
pub(super) fn creation_info(
    input: &Expr,
    cx: &mut EvalCtx<'_>,
    read: impl FnOnce(u32, &[u8; 32], u16) -> Value,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xC7)?;
    let box_val = cx.eval_expr(input)?;
    if matches!(box_val, Value::SelfBox) && cx.ctx.self_box.is_none() {
        return Ok(read(cx.ctx.self_creation_height, &[0; 32], 0));
    }
    let b = resolve_box(&box_val, cx.ctx)?;
    // `CBox.creationInfo` is `getReg(3).get`.
    materialize_registers(b, cx.ctx)?;
    Ok(read(b.creation_height, &b.transaction_id, b.output_index))
}

fn creation_pair(height: u32, tx_id: &[u8; 32], index: u16) -> Value {
    let mut bytes = Vec::with_capacity(34);
    bytes.extend_from_slice(tx_id);
    bytes.extend_from_slice(&index.to_be_bytes());
    // The bytes reach the script through a tuple at an abstract element type.
    Value::Tuple(
        vec![
            Value::Int(height as i32),
            Value::CollBytes(PrimColl::generic(bytes)),
        ]
        .into(),
    )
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
    eval_register(input, reg_id, tpe, cx).map(register_option)
}

fn register_option(value: Option<Value>) -> Value {
    Value::Opt(value.map(Boxed::from))
}

pub(super) fn eval_register(
    input: &Expr,
    reg_id: u8,
    tpe: &SigmaType,
    cx: &mut EvalCtx<'_>,
) -> Result<Option<Value>, EvalError> {
    add_cost(cx.cost, 0xC6)?;
    let box_val = cx.eval_expr(input)?;
    let b = resolve_box(&box_val, cx.ctx)?;
    // The requested type's runtime type is resolved before the register is
    // read, so an absent register does not skip it.
    crate::evaluator::helpers::check_rtype(tpe)?;
    read_register(&box_val, b, reg_id, 0xC6, Some(tpe), cx.ctx)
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

/// Force every additional register of `b`, as the first read of
/// `CBox.registers` does. All register reads go through it, and so do
/// `box.tokens` and `box.creationInfo`, which are `getReg` of R2 and R3.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/data/CBox.scala#L47-L61>
pub(in crate::evaluator) fn materialize_registers(
    b: &EvalBox,
    ctx: &ReductionContext<'_>,
) -> Result<(), EvalError> {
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
            // whose type cannot be built or has none fails the read of any
            // register.
            crate::evaluator::helpers::check_stored_type(&rv.tpe)?;
            sigma_to_value_versioned(&rv.tpe, &rv.value, ctx)?;
        }
        let _ = materialized.set(());
    }
    Ok(())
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
    box_val: &Value,
    b: &EvalBox,
    reg_id: u8,
    unsupported_opcode: u8,
    requested: Option<&SigmaType>,
    ctx: &ReductionContext<'_>,
) -> Result<Value, EvalError> {
    read_register(box_val, b, reg_id, unsupported_opcode, requested, ctx).map(register_option)
}

fn read_register(
    box_val: &Value,
    b: &EvalBox,
    reg_id: u8,
    unsupported_opcode: u8,
    requested: Option<&SigmaType>,
    ctx: &ReductionContext<'_>,
) -> Result<Option<Value>, EvalError> {
    materialize_registers(b, ctx)?;
    match reg_id {
        // R0: box.value (Long)
        0 => {
            check_requested_type(requested, &SigmaType::SLong, 0)?;
            Ok(Some(Value::Long(b.value)))
        }
        // R1: box.propositionBytes (Coll[Byte])
        1 => {
            check_requested_type(requested, &SigmaType::coll(SigmaType::SByte), 1)?;
            // A register read of R1 is `ByteArrayConstant(propositionBytes)`
            // built with `toColl`, at an abstract element type.
            let slot = Slot::PropositionBytesRegister;
            let bytes = lowered::of_box(box_val, &b.script_bytes, slot, || {
                let bytes = PrimColl::generic(b.script_bytes.clone());
                Ok(Value::CollBytes(bytes))
            })?;
            Ok(Some(bytes))
        }
        // R2: box.tokens (Coll[(Coll[Byte], Long)])
        2 => {
            check_requested_type(
                requested,
                &SigmaType::coll(SigmaType::STuple(
                    vec![SigmaType::coll(SigmaType::SByte), SigmaType::SLong].into(),
                )),
                2,
            )?;
            Ok(Some(box_tokens(box_val, b)?))
        }
        // R3: box.creationInfo ((Int, Coll[Byte]))
        // Scala: (creationHeight, transactionId.toBytes ++ Shorts.toByteArray(index))
        // = 34 bytes: 32-byte txId + 2-byte big-endian output index
        3 => {
            check_requested_type(
                requested,
                &SigmaType::STuple(vec![SigmaType::SInt, SigmaType::coll(SigmaType::SByte)].into()),
                3,
            )?;
            Ok(Some(creation_pair(
                b.creation_height,
                &b.transaction_id,
                b.output_index,
            )))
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
                    let val = lowered::of_box(box_val, &rv.value, Slot::Stored, || {
                        let val = sigma_to_value_versioned(&rv.tpe, &rv.value, ctx)?;
                        let stored_in = StoredValueRef::Register(reg_idx);
                        Ok(share_stored_boxes(val, &rv.tpe, &rv.value, b, stored_in))
                    })?;
                    Ok(Some(val))
                }
                None => Ok(None),
            }
        }
        _ => Err(EvalError::UnsupportedOpcode(unsupported_opcode)),
    }
}

/// `box.propositionBytes`, one value for every read.
pub(in crate::evaluator) fn box_proposition_bytes(
    box_val: &Value,
    b: &EvalBox,
) -> Result<Value, EvalError> {
    lowered::of_box(box_val, &b.script_bytes, Slot::PropositionBytes, || {
        Ok(Value::CollBytes(b.script_bytes.clone().into()))
    })
}

/// `box.bytes`, one value for every read.
pub(in crate::evaluator) fn box_bytes(box_val: &Value, b: &EvalBox) -> Result<Value, EvalError> {
    lowered::of_box(box_val, &b.raw_bytes, Slot::Bytes, || {
        Ok(Value::CollBytes(b.raw_bytes.clone().into()))
    })
}

/// `box.bytesWithoutRef`, one value for every read.
pub(in crate::evaluator) fn box_bytes_without_ref_value(
    box_val: &Value,
    b: &EvalBox,
    ctx: &ReductionContext<'_>,
) -> Result<Value, EvalError> {
    lowered::of_box(box_val, &b.raw_bytes, Slot::BytesWithoutRef, || {
        Ok(Value::CollBytes(box_bytes_without_ref(b, ctx)?.into()))
    })
}

/// `box.tokens`, one value for every read.
pub(in crate::evaluator) fn box_tokens(box_val: &Value, b: &EvalBox) -> Result<Value, EvalError> {
    lowered::of_box(box_val, &b.tokens, Slot::Tokens, || {
        Ok(Value::Tokens(b.tokens.clone().into()))
    })
}

// 0xC2 ExtractScriptBytes(box)
pub(in crate::evaluator) fn eval_extract_script_bytes(
    input: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xC2)?;
    let box_val = cx.eval_expr(input)?;
    let b = resolve_box(&box_val, cx.ctx)?;
    box_proposition_bytes(&box_val, b)
}

// 0xC3 ExtractBytes(box) — full serialized box bytes
pub(in crate::evaluator) fn eval_extract_bytes(
    input: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xC3)?;
    let box_val = cx.eval_expr(input)?;
    let b = resolve_box(&box_val, cx.ctx)?;
    box_bytes(&box_val, b)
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
// The candidate cache is shared by every script that reads the same box object.
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/org/ergoplatform/ErgoBoxCandidate.scala#L54
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ValueSerializer.scala#L157-L170
pub(in crate::evaluator) fn eval_extract_bytes_with_no_ref(
    input: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xC4)?;
    let box_val = cx.eval_expr(input)?;
    let b = resolve_box(&box_val, cx.ctx)?;
    box_bytes_without_ref_value(&box_val, b, cx.ctx)
}

/// `ErgoBoxCandidate.bytesWithNoRef`, one value for every read. The opcode and
/// the method form (`SBox.bytesWithoutRef`) read the same lazy value.
pub(in crate::evaluator) fn box_bytes_without_ref(
    b: &EvalBox,
    ctx: &ReductionContext<'_>,
) -> Result<Vec<u8>, EvalError> {
    if let Some(bytes) = b.lazy_vals.bytes_without_ref.get() {
        return Ok(bytes.clone());
    }
    let bytes = box_candidate_bytes(b, ctx.ergo_tree_version)?;
    let _ = b.lazy_vals.bytes_without_ref.set(bytes.clone());
    Ok(bytes)
}

/// Whether a stored value holds a box value that is written differently for
/// scripts before and from tree version 3.
fn holds_reader_dependent_box(tpe: &SigmaType, value: &SigmaValue) -> bool {
    fn value_holds_box(value: &SigmaValue) -> bool {
        match value {
            SigmaValue::CanonicalBoxBytes { written, .. } => written.legacy_bytes.is_some(),
            SigmaValue::ConcreteCollection { items, .. } => items.iter().any(value_holds_box),
            other => other.children().iter().any(value_holds_box),
        }
    }
    tpe.holds_box() && value_holds_box(value)
}

/// `value`, just lowered from a stored one, with every box value inside it
/// passed through `edit`, in order.
fn edit_inline_boxes(value: Value, edit: &mut impl FnMut(&mut EvalBox)) -> Value {
    match value {
        Value::InlineBox(b) => {
            let mut data = EvalBox::clone(&b);
            edit(&mut data);
            Value::from(data)
        }
        Value::Tuple(items) => {
            let stored = edit_each(items.stored().to_vec(), edit);
            Value::Tuple(match items.compact_types() {
                Some(types) => Items::compact(types, stored),
                None => stored.into(),
            })
        }
        Value::CollBox(items) => Value::CollBox(edit_each(items.into_vec(), edit).into()),
        Value::CollGeneric(items, elem_type) => {
            Value::CollGeneric(edit_each(items.into_vec(), edit).into(), elem_type)
        }
        Value::Opt(Some(inner)) => {
            Value::Opt(Some(edit_inline_boxes(inner.into_value(), edit).into()))
        }
        other => other,
    }
}

fn edit_each(items: Vec<Value>, edit: &mut impl FnMut(&mut EvalBox)) -> Vec<Value> {
    items
        .into_iter()
        .map(|item| edit_inline_boxes(item, edit))
        .collect()
}

/// Give the box values in `value`, just lowered from the value stored with
/// `owner` at `stored_in`, the lazy values of earlier reads of the same stored
/// value. The first read records its own.
fn share_stored_boxes(
    value: Value,
    stored_type: &SigmaType,
    stored: &SigmaValue,
    owner: &EvalBox,
    stored_in: StoredValueRef,
) -> Value {
    if !holds_reader_dependent_box(stored_type, stored) {
        return value;
    }
    let mut stored_boxes = owner
        .lazy_vals
        .stored_boxes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let kept = stored_boxes.entry(stored_in).or_default();
    let first_read = kept.is_empty();
    let mut earlier = kept.clone().into_iter();
    edit_inline_boxes(value, &mut |b| {
        if first_read {
            kept.push(b.lazy_vals.clone());
        } else if let Some(lazy_vals) = earlier.next() {
            b.lazy_vals = lazy_vals;
        }
    })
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
/// `version` is the one of the running tree: below 3 the cast of a constant is
/// left out.
///
/// The parsed `RegisterValue`s keep each node's identity (a tuple `Constant`
/// is `SigmaValue::Tuple`, a `CreateTuple` node is `SigmaValue::Coll`), while
/// `read_group_element` normalizes identity encodings at parse, so writing
/// them under the reader's ambient version gives those bytes before the
/// result is cached. Getting it wrong is the divergence class that stalled
/// mainnet block 1808895.
fn box_candidate_bytes(b: &EvalBox, version: u8) -> Result<Vec<u8>, EvalError> {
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
    // The parsed values, as Scala writes them. Reading the register bytes
    // again would not give them back where a register holds a box kept as
    // parsed or an item typed by a constant store (`BoxReadStore`).
    let registers = ergo_ser::register::AdditionalRegisters {
        registers: b.registers.iter().flatten().cloned().collect(),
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
/// the canonical candidate (see [`box_candidate_bytes`]) followed by
/// the 32-byte transaction id and the VLQ output index.
///
/// This is the bytes Scala's `DataSerializer.serialize(SBox)` emits for a
/// `Global.serialize` call or a constant `substConstants` puts in — it always re-serializes from parsed structure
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
pub(in crate::evaluator) fn box_canonical_bytes(
    b: &EvalBox,
    version: u8,
) -> Result<Vec<u8>, EvalError> {
    let index = ergo_ser::sigma_value::box_index_writable(b.output_index).map_err(|e| {
        EvalError::TypeError {
            expected: "box index in unsigned short range",
            got: e.to_string(),
        }
    })?;
    let mut w = ergo_primitives::writer::VlqWriter::new();
    w.put_bytes(&box_candidate_bytes(b, version)?);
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
    // `GetVar.eval` resolves the runtime type of `T` before anything else, so an
    // absent variable does not skip it.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/transformers.scala#L576-L584
    crate::evaluator::helpers::check_rtype(tpe)?;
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
            let val = extension_var_value(ext_tpe, ext_val, ctx.self_box, var_id, ctx)?;
            Ok(Value::Opt(Some(Boxed::from(val))))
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
///
/// `owner` is the input box whose extension holds the variable: a box value in
/// it is one object for all scripts of the transaction.
pub(in crate::evaluator) fn extension_var_value(
    ext_tpe: &SigmaType,
    ext_val: &SigmaValue,
    owner: Option<&EvalBox>,
    var_id: u8,
    ctx: &ReductionContext<'_>,
) -> Result<Value, EvalError> {
    lowered::stored(ext_val, || {
        let val = sigma_to_value_versioned(ext_tpe, ext_val, ctx)?;
        Ok(match owner {
            Some(owner) => {
                let stored_in = StoredValueRef::Variable(var_id);
                share_stored_boxes(val, ext_tpe, ext_val, owner, stored_in)
            }
            None => val,
        })
    })
}

/// Lower a variable of the evaluated input as the reference does before the
/// script runs, whether or not it reads the variable. The value is kept for
/// the script, unless it holds a box.
pub(in crate::evaluator) fn check_extension_var(
    tpe: &SigmaType,
    val: &SigmaValue,
    ctx: &ReductionContext<'_>,
) -> Result<(), EvalError> {
    // Each value is wrapped with its type's runtime form, so a variable whose
    // type cannot be built or has none fails here too.
    crate::evaluator::helpers::check_stored_type(tpe)?;
    let lower = || sigma_to_value_versioned(tpe, val, ctx);
    if holds_reader_dependent_box(tpe, val) {
        lower()?;
    } else {
        lowered::stored(val, lower)?;
    }
    Ok(())
}
