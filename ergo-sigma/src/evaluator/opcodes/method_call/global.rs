//! `SGlobal` (type_id 106) `0xDC MethodCall` arms: encodeNbits(6),
//! decodeNbits(7), some(9), powHit(8), xor(2), serialize(3), deserializeTo(4),
//! fromBigEndianBytes(5). Also home to the nbits compact-difficulty codec and
//! the `SGlobal.serialize` `DynamicCost` put-cost estimation subsystem
//! (`serialize_put_cost` and its recursive helpers) — both used only by these
//! arms.

/// `SGlobalMethods.DeserializeCostKind`: each chunk costs what
/// `DecodePoint` does.
pub const COST_DESERIALIZE_TO: CostKind = CostKind::PerItem {
    base: JitCost::from_jit(100),
    per_chunk: JitCost::from_jit(300),
    chunk_size: 32,
};
pub const COST_ENCODE_NBITS: u64 = 25;
pub const COST_DECODE_NBITS: u64 = 50;
pub const COST_SOME: u64 = 5;
pub const COST_FROM_BIG_ENDIAN_BYTES: u64 = 10;

use std::borrow::Cow;

use ergo_primitives::cost::{CostKind, JitCost};
use ergo_ser::opcode::Expr;
use ergo_ser::sigma_type::{SigmaType, TypeList, TypeRef};

use super::check_arity;
use crate::evaluator::cost::add_method_cost;
use crate::evaluator::eval_ctx::EvalCtx;
use crate::evaluator::helpers::Listed;
use crate::evaluator::items::ComparedTypes;
use crate::evaluator::types::{Boxed, EvalError, Value};

// SGlobal(106).encodeNbits(6, value: SBigInt) -> SLong
// EIP-50 v6 method. Encodes a BigInt difficulty target into
// Bitcoin-style "compact" nbits (3-byte mantissa + 1-byte
// exponent + sign bit). Cost: `Fixed(25)` per Scala source.
// Algorithm mirrors
// `core/.../sigma/util/NBitsUtils.scala::encodeCompactBits`.
pub(super) fn encode_nbits(args: &[Expr], cx: &mut EvalCtx<'_>) -> Result<Value, EvalError> {
    check_arity(args, 1)?;
    let v_val = cx.eval_expr(&args[0])?;
    add_method_cost(cx.cost, COST_ENCODE_NBITS)?;
    let v = match &v_val {
        Value::BigInt(n) => n,
        other => {
            return Err(EvalError::TypeError {
                expected: "BigInt for SGlobal.encodeNbits",
                got: format!("{other:?}"),
            })
        }
    };
    Ok(Value::Long(encode_compact_bits(v)))
}

// SGlobal(106).decodeNbits(7, value: SLong) -> SBigInt
// EIP-50 v6 method. Inverse of `encodeNbits`. Cost:
// `Fixed(50)` per Scala source. Algorithm mirrors
// `core/.../sigma/util/NBitsUtils.scala::decodeCompactBits`.
pub(super) fn decode_nbits(args: &[Expr], cx: &mut EvalCtx<'_>) -> Result<Value, EvalError> {
    check_arity(args, 1)?;
    let v_val = cx.eval_expr(&args[0])?;
    // Reflection unboxes the argument with Java's widening conversions, so a
    // Byte, Short or Int argument is accepted for the `Long` parameter.
    let compact = match v_val {
        Value::Long(n) => n,
        Value::Int(n) => i64::from(n),
        Value::Short(n) => i64::from(n),
        Value::Byte(n) => i64::from(n),
        other => {
            return Err(EvalError::TypeError {
                expected: "Long for SGlobal.decodeNbits",
                got: format!("{other:?}"),
            })
        }
    };
    add_method_cost(cx.cost, COST_DECODE_NBITS)?;
    let decoded = ergo_ser::difficulty::decode_compact_bits_signed(compact as u32);
    // The evaluator's numeric result is signed and bounded independently of
    // the compact codec, which is also used by difficulty / PoW callers.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/data/CSigmaDslBuilder.scala#L194-L197
    if !super::super::arithmetic::fits_in_256_bits(&decoded) {
        return Err(EvalError::RuntimeException(
            "SGlobal.decodeNbits result out of signed 256-bit range",
        ));
    }
    Ok(Value::BigInt(decoded.into()))
}

// SGlobal(106).some(9, value: T)[T] -> Option[T]
// EIP-50 v6 Option constructor; wraps the value into a
// non-empty Option. Cost FixedCost(JitCost(5)) per v6.0.2
// `SGlobalMethods.someMethod`. It carries an explicit `[T]` on
// the wire (Seq(tT)), but `Value::Opt` is type-erased at the
// value layer so `type_args` is not needed at runtime (the wire
// byte is consumed by the deserializer), mirroring getReg.
// (Its sibling none(10) takes no value args, so it serializes as
// a 0xDB PropertyCall and is dispatched in
// property_call.rs::eval_no_arg_method, not here.)
pub(super) fn some(args: &[Expr], cx: &mut EvalCtx<'_>) -> Result<Value, EvalError> {
    check_arity(args, 1)?;
    let v = cx.eval_expr(&args[0])?;
    add_method_cost(cx.cost, COST_SOME)?;
    Ok(Value::Opt(Some(Boxed::from(v))))
}

// SGlobal(106).powHit(8, k: Int, msg: Coll[Byte], nonce: Coll[Byte],
//   h: Coll[Byte], N: Int) -> UnsignedBigInt
// EIP-50 v6 method. Computes the Autolykos-2 PoW hit, matching
// v6.0.2 `Autolykos2PowValidation.hitForVersion2ForMessageWithChecks`
// (requires 2 <= k <= 32 and N >= 16). Monomorphic: no explicit
// type arg on the wire. Cost is `PowHitCostKind` ([`pow_hit_cost`]),
// charged before the hit work. Charged via `try_from_jit` (not
// `add_method_cost`) because the value is script-controlled and
// `add_method_cost` would panic on the Int.MaxValue overflow edge.
// Delegates to
// `ergo_crypto::autolykos::v2::hit_for_v2_pow`, the same code the
// block validator's PoW check uses via the `hit_for_v2` wrapper.
/// `PowHitCostKind.costForAutolykos2` in `Int` arithmetic: each of the `k + 1`
/// hashes also reads the constant 8 KiB `M`, whatever the length of the
/// message, nonce and height together.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/data/shared/src/main/scala/sigma/ast/CostKind.scala#L75-L103>
pub(in crate::evaluator) const fn pow_hit_cost(k: i32, len: usize) -> i32 {
    const M_LEN: usize = 8192;
    let chunks = ((len + M_LEN) / 128 + 1) as i32;
    500i32.wrapping_add(k.wrapping_add(1).wrapping_mul(chunks).wrapping_mul(7))
}

pub(super) fn pow_hit(args: &[Expr], cx: &mut EvalCtx<'_>) -> Result<Value, EvalError> {
    check_arity(args, 5)?;
    let k_val = cx.eval_expr(&args[0])?;
    let k = match super::widen_to_int(&k_val) {
        Some(v) => v,
        None => {
            let other = k_val;
            return Err(EvalError::TypeError {
                expected: "Int k for SGlobal.powHit",
                got: format!("{other:?}"),
            });
        }
    };
    let msg = match cx.eval_expr(&args[1])? {
        Value::CollBytes(b) => b,
        other => {
            return Err(EvalError::TypeError {
                expected: "Coll[Byte] msg for SGlobal.powHit",
                got: format!("{other:?}"),
            })
        }
    };
    let nonce = match cx.eval_expr(&args[2])? {
        Value::CollBytes(b) => b,
        other => {
            return Err(EvalError::TypeError {
                expected: "Coll[Byte] nonce for SGlobal.powHit",
                got: format!("{other:?}"),
            })
        }
    };
    let h = match cx.eval_expr(&args[3])? {
        Value::CollBytes(b) => b,
        other => {
            return Err(EvalError::TypeError {
                expected: "Coll[Byte] h for SGlobal.powHit",
                got: format!("{other:?}"),
            })
        }
    };
    let n_val = cx.eval_expr(&args[4])?;
    let n_param = match super::widen_to_int(&n_val) {
        Some(v) => v,
        None => {
            let other = n_val;
            return Err(EvalError::TypeError {
                expected: "Int N for SGlobal.powHit",
                got: format!("{other:?}"),
            });
        }
    };
    // PowHitCostKind, charged before the (heavy) hit computation.
    let total_len = msg.len() + nonce.len() + h.len();
    let pow_cost = pow_hit_cost(k, total_len);
    // Scala keeps the wrapped Int in a signed `JitCost`; a negative value only
    // arises for a `k` far outside [2, 32], which the `require` below then
    // rejects. Rust's JitCost is unsigned, so the negative wrap is not charged
    // (the input is rejected either way); it must not surface as a cost
    // overflow, which routes to a different failure class than Scala's.
    if pow_cost >= 0 {
        cx.cost.add(JitCost::try_from_jit(pow_cost as u64)?)?;
    }
    // Scala `hitForVersion2ForMessageWithChecks` bounds: reject
    // (RuntimeException, matching Scala's `require`) rather than
    // compute on out-of-range parameters.
    if pow_cost < 0 || !(2..=32).contains(&k) {
        return Err(EvalError::RuntimeException(
            "SGlobal.powHit: k must be in [2, 32]",
        ));
    }
    if n_param < 16 {
        return Err(EvalError::RuntimeException(
            "SGlobal.powHit: N must be >= 16",
        ));
    }
    // Every one of the `k` elements hashes 8 KB of its own.
    crate::policy::spend(k as u64 * (350 + total_len as u64 / 8))?;
    let hit =
        ergo_crypto::autolykos::v2::hit_for_v2_pow(k as usize, &msg, &nonce, &h, n_param as u32);
    Ok(Value::UnsignedBigInt(num_bigint::BigInt::from(hit).into()))
}

// SGlobal(106).deserializeTo(4, bytes: Coll[Byte])[T] -> T
// EIP-50 v6 method, soft-fork-gated, carrying an explicit type
// argument [T] (hasExplicitTypeArgs = Seq(tT)). Decodes `bytes`
// with the *data* serializer (raw typed value bytes) against [T]
// and returns the decoded value -- see the inline note below.
// Cost per `SGlobalMethods.DeserializeCostKind` ([`COST_DESERIALIZE_TO`]).
pub(super) fn deserialize_to(
    args: &[Expr],
    type_args: &[SigmaType],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    check_arity(args, 1)?;
    let bytes_val = cx.eval_expr(&args[0])?;
    let bytes = match bytes_val {
        Value::CollBytes(b) => b,
        other => {
            return Err(EvalError::TypeError {
                expected: "Coll[Byte] for SGlobal.deserializeTo",
                got: format!("{other:?}"),
            })
        }
    };
    cx.cost
        .add(COST_DESERIALIZE_TO.compute(bytes.len() as u32)?)?;
    // Scala parity: `SGlobalMethods.deserializeTo_eval` calls
    // `DataSerializer.deserialize(typeArg, reader)`. That is the
    // *data* serializer (raw typed value bytes), not the
    // expression-body serializer used by DeserializeContext.
    // The two formats differ — DataSerializer for SBoolean is
    // a single byte (`!= 0` â‡’ true); for collections it's
    // VLQ-encoded length followed by per-element data. The
    // type to decode against comes from the explicit type
    // argument carried on the MethodCall.
    let target_type = type_args.first().ok_or_else(|| EvalError::TypeError {
        expected: "explicit type argument for SGlobal.deserializeTo",
        got: "no type_args provided".into(),
    })?;
    // SHeader uses the full block-header data format (Scala
    // DataSerializer.deserialize(SHeader) -> ErgoHeader.sigmaSerializer
    // .parse), gated on isV3OrLaterErgoTreeVersion. `read_value` /
    // `sigma_to_value_versioned` handle SHeader and enforce that gate
    // (GHSA-hfj8-hjph-7r78); a pre-v3 ErgoTree calling
    // deserializeTo[SHeader] is rejected here, matching the reference.
    // DataSerializer(SBox) -> ErgoBox.parse -> deserializeErgoTree inherits
    // the executing VersionContext. A high-version nested tree throws a hard
    // SerializerException (wrapped by reflective invocation on the JVM).
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/data/CSigmaDslBuilder.scala#L277-L282
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/DataSerializer.scala#L33-L38
    let mut r = ergo_primitives::reader::VlqReader::new(&bytes)
        .with_activated_script_version(cx.ctx.activated_script_version);
    r.set_ergo_tree_version(Some(cx.ctx.ergo_tree_version));
    // A fresh reader: a nested box script's unbound ValUse is decidable.
    r.track_val_bindings();
    let parsed = ergo_ser::sigma_value::read_value(&mut r, target_type).map_err(|e| {
        // DataSerializer preserves ValidationException, including rule 1020.
        // It arises during evaluation and remains a hard spend failure.
        // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/methods.scala
        if let ergo_primitives::reader::ReadError::SigmaValidation { rule_id, args, .. } = e {
            // Not the substitution soft-fork (TrueSigmaProp at the pre-substitution
            // cost). A tree without deserialize nodes evaluates through evalToCrypto,
            // with no soft-fork catch, so the failure is hard. A tree with them
            // evaluates in reduceToCryptoJITC, whose trySoftForkable would yield
            // TrueProp at the post-substitution cost for a soft-forkable rule; under
            // the node's current settings none of the rules raised here qualifies
            // (1020 is absent from them, and replaced 1007/1008/1011 are not
            // tolerated after v6), so it is hard there too.
            // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/interpreter/shared/src/main/scala/sigmastate/interpreter/Interpreter.scala#L171-L186
            return EvalError::EvaluationValidation { rule_id, args };
        }
        EvalError::TypeError {
            expected: "valid data-serialized value for SGlobal.deserializeTo",
            got: format!("deserialization error: {e}"),
        }
    })?;
    // DataSerializer decodes every GroupElement it reads, including those in a
    // Box's script and registers and a Header's PoW solution, so an off-curve
    // point fails deserializeTo for every target type.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/data/CSigmaDslBuilder.scala#L277-L282
    crate::evaluator::dispatch::validate_recorded_group_elements(r.group_elements())?;
    // Deliberately ignore trailing bytes for consensus: the reference returns
    // the parsed value without checking the reader position.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/data/CSigmaDslBuilder.scala#L277-L282
    crate::evaluator::helpers::sigma_to_value_versioned(target_type, &parsed, cx.ctx)
}

// SGlobal(106).fromBigEndianBytes(5, bytes: Coll[Byte])[T] -> T
// EIP-50 v6 method, soft-fork-gated. Decodes big-endian
// signed bytes into the requested numeric type `T`. Cost:
// `Fixed(10)` per source. Rejects lengths that don't match
// the target's byte width (1/2/4/8 for Byte/Short/Int/Long;
// 32 for BigInt, matching Scala's signed-256-bit cap).
pub(super) fn from_big_endian_bytes(
    args: &[Expr],
    type_args: &[SigmaType],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    check_arity(args, 1)?;
    let bytes_val = cx.eval_expr(&args[0])?;
    let bytes = match bytes_val {
        Value::CollBytes(b) => b,
        other => {
            return Err(EvalError::TypeError {
                expected: "Coll[Byte] for SGlobal.fromBigEndianBytes",
                got: format!("{other:?}"),
            })
        }
    };
    let tpe = type_args
        .first()
        .cloned()
        .unwrap_or(ergo_ser::sigma_type::SigmaType::SAny);
    add_method_cost(cx.cost, COST_FROM_BIG_ENDIAN_BYTES)?;
    use ergo_ser::sigma_type::SigmaType as S;
    match tpe {
        S::SByte if bytes.len() == 1 => Ok(Value::Byte(bytes[0] as i8)),
        S::SShort if bytes.len() == 2 => {
            let mut a = [0u8; 2];
            a.copy_from_slice(&bytes);
            Ok(Value::Short(i16::from_be_bytes(a)))
        }
        S::SInt if bytes.len() == 4 => {
            let mut a = [0u8; 4];
            a.copy_from_slice(&bytes);
            Ok(Value::Int(i32::from_be_bytes(a)))
        }
        S::SLong if bytes.len() == 8 => {
            let mut a = [0u8; 8];
            a.copy_from_slice(&bytes);
            Ok(Value::Long(i64::from_be_bytes(a)))
        }
        // Java BigInteger rejects an empty signed representation; the unsigned
        // constructor below accepts it as zero. Preserve that distinction.
        // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/data/CSigmaDslBuilder.scala#L249-L258
        S::SBigInt if !bytes.is_empty() && bytes.len() <= 32 => Ok(Value::BigInt(
            num_bigint::BigInt::from_signed_bytes_be(&bytes).into(),
        )),
        // SUnsignedBigInt: UNSIGNED big-endian parse (Scala
        // BigIntegers.fromUnsignedByteArray == new BigInteger(1, bytes),
        // always non-negative). Same <=32-byte cap as SBigInt
        // (SUnsignedBigInt.MaxSizeInBytes = 32). Must NOT use the
        // two's-complement from_signed_bytes_be path.
        S::SUnsignedBigInt if bytes.len() <= 32 => Ok(Value::UnsignedBigInt(
            num_bigint::BigInt::from_bytes_be(num_bigint::Sign::Plus, &bytes).into(),
        )),
        _ => Err(EvalError::TypeError {
            expected: "Coll[Byte] of the target numeric type's exact width",
            got: format!("type={tpe:?}, bytes.len={}", bytes.len()),
        }),
    }
}

// SGlobal(106).xor(2, left: Coll[Byte], right: Coll[Byte]) -> Coll[Byte]
// V5+ method (predates EIP-50). Element-wise XOR, truncates to
// `min(left.len, right.len)` per Scala
// `CollsOverArrays.scala:261`. Functionally identical to the
// inline `0x9B Xor` opcode — same algorithm, different call
// surface. Cost mirrors the inline op (per-item on the
// shorter collection); we charge through the `0x9B` row to
// keep JIT cost parity tests green.
pub(super) fn xor(args: &[Expr], cx: &mut EvalCtx<'_>) -> Result<Value, EvalError> {
    check_arity(args, 2)?;
    let left = cx.eval_expr(&args[0])?;
    let right = cx.eval_expr(&args[1])?;
    crate::evaluator::opcodes::sigma::xor_collections(left, right, cx)
}

// SGlobal(106).serialize(3, value: T) -> Coll[Byte]
// EIP-50 v6 method. v6.0.2 `serializeMethod` is
// `SMethod(.., SFunc(Array(SGlobal, tT), SByteArray, Array(paramT)),
// 3, DynamicCost)`: the `Array(paramT)` is an SFunc type PARAMETER,
// NOT `hasExplicitTypeArgs`, so serialize carries NO wire type byte
// (`type_args` is always empty on real trees). The serialization
// type is the argument's static type (Scala `mc.args(0).tpe`),
// recovered here from the evaluated value via `value_to_typed_sigma`
// — the runtime carriers preserve their static type (`Value::Str`
// keeps SString distinct from `Coll[Byte]`, so SString's cheaper
// length cost is charged correctly), and the only erasures
// (`Value::Opt(None)` -> `SOption(SAny)`, empty `Coll`) are both
// byte- and cost-harmless. Cost is v6.0.2 `DynamicCost` =
// `StartWriterCost` (JitCost 10) once + the sum of `SigmaByteWriter`
// per-put costs `DataSerializer.serialize` emits (`serialize_put_cost`),
// NOT a flat per-item over the output length.
pub(super) fn serialize(args: &[Expr], cx: &mut EvalCtx<'_>) -> Result<Value, EvalError> {
    // The writer is chosen by the argument's static type; Any has none.
    if args
        .first()
        .is_some_and(|a| crate::evaluator::helpers::has_any_typed_tuple_item(a, cx.constants))
    {
        return Err(crate::evaluator::helpers::any_typed_operand());
    }
    check_arity(args, 1)?;
    let v = cx.eval_expr(&args[0])?;
    add_method_cost(cx.cost, 10)?;
    let mut w = ergo_primitives::writer::VlqWriter::new();
    // `DataSerializer.serialize(value, mc.args(0).tpe, w)`: the writer follows
    // the argument's static type and casts the value where it reads it.
    let static_type = crate::evaluator::static_types::node_type(&args[0]);
    ValueWriter::new(&mut w).write(&v, static_type, cx)?;
    let bytes = w.result();
    // `Colls.fromArray(bytes)` (MaxArrayLength).
    crate::evaluator::helpers::check_array_length(bytes.len())?;
    Ok(Value::CollBytes(bytes.into()))
}

/// `ConstantSerializer.serialize` of an evaluated value of type `tpe`, charging
/// every put as it is made.
pub(in crate::evaluator) fn write_constant_with_cost(
    writer: &mut ergo_primitives::writer::VlqWriter,
    tpe: &SigmaType,
    value: &Value,
    cx: &mut EvalCtx<'_>,
) -> Result<(), EvalError> {
    visit_type_puts(tpe, &mut |delta| add_method_cost(cx.cost, delta))?;
    ergo_ser::sigma_type::write_type(writer, tpe).map_err(|_| {
        EvalError::RuntimeException("TypeSerializer.serialize: type too large for wire format")
    })?;
    check_written_length(writer)?;
    ValueWriter::new(writer).write(value, Some(tpe.clone()), cx)
}

/// The callbacks of `ConstantSerializer.serialize`, in write order.
pub(in crate::evaluator) fn visit_constant_puts(
    tpe: &SigmaType,
    val: &ergo_ser::sigma_value::SigmaValue,
    version: u8,
    charge: &mut impl FnMut(u64) -> Result<(), EvalError>,
) -> Result<(), EvalError> {
    visit_type_puts(tpe, charge)?;
    visit_serialization_puts(tpe, val, version, charge)
}

/// A part of a value still to be written.
enum Part {
    /// The items of a tuple from the given one on, with their static types
    /// where those are known.
    Tuple(Listed, Option<TypeList>, usize),
    /// The items of a collection, and the type each has.
    Collection(crate::evaluator::helpers::Elements, ItemType),
    /// All of a tuple is written once this is reached.
    WholeTuple(TupleKey, Value, Option<TypeList>, Before),
}

/// How the items of a collection are written.
enum ItemType {
    /// By the static type of the argument.
    Static(TypeRef),
    /// By their own types, which must fit the one the collection carries.
    Carried(TypeRef),
}

/// A tuple by its static type's items and its own.
type TupleKey = (usize, (usize, u32, u32));

/// Bytes written and cost charged at some point.
type Before = (usize, ergo_primitives::cost::JitCost);

/// `DataSerializer.serialize`. The parts still to be written are kept in a list.
struct ValueWriter<'w> {
    writer: &'w mut ergo_primitives::writer::VlqWriter,
    parts: Vec<Part>,
    /// Tuples already written without a byte or a charge; they are not walked
    /// again. An entry holds the tuple and the type, so that their addresses
    /// keep naming them.
    empty: std::collections::HashMap<TupleKey, (Value, Option<TypeList>)>,
    lists: ComparedTypes,
}

impl<'w> ValueWriter<'w> {
    fn new(writer: &'w mut ergo_primitives::writer::VlqWriter) -> Self {
        Self {
            writer,
            parts: Vec::new(),
            empty: Default::default(),
            lists: Default::default(),
        }
    }

    /// Write `value` by its static type, or where that is not known by its
    /// own.
    fn write(
        &mut self,
        value: &Value,
        static_type: Option<SigmaType>,
        cx: &mut EvalCtx<'_>,
    ) -> Result<(), EvalError> {
        self.outer(value, static_type.as_ref(), cx)?;
        while let Some(last) = self.parts.last_mut() {
            match last {
                Part::Tuple(items, types, next) => {
                    let i = *next;
                    *next += 1;
                    let Some(item) = items.get(i).map(Cow::into_owned) else {
                        self.parts.pop();
                        continue;
                    };
                    // Items without data are left out of both or of neither.
                    let tpe = types.as_ref().and_then(|types| match items {
                        Listed::Stored(_) if types.has_dataless_items() => types
                            .get(*types.items_with_data().get(i)? as usize)
                            .cloned(),
                        _ => types.get(i).cloned(),
                    });
                    self.outer(&item, tpe.as_ref(), cx)?;
                }
                Part::Collection(items, item_type) => {
                    let Some(item) = items.next() else {
                        self.parts.pop();
                        continue;
                    };
                    let tpe = match item_type {
                        ItemType::Static(tpe) => Some(tpe.clone()),
                        ItemType::Carried(carried) => {
                            check_carried_type(carried, &item)?;
                            None
                        }
                    };
                    self.outer(&item, tpe.as_deref(), cx)?;
                }
                Part::WholeTuple(..) => {
                    if let Some(Part::WholeTuple(key, tuple, types, before)) = self.parts.pop() {
                        if before == self.position(cx) {
                            self.empty.insert(key, (tuple, types));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn position(&self, cx: &EvalCtx<'_>) -> Before {
        (self.writer.len(), cx.cost.total())
    }

    /// Write what comes before the values `value` holds, and note those.
    fn outer(
        &mut self,
        value: &Value,
        static_type: Option<&SigmaType>,
        cx: &mut EvalCtx<'_>,
    ) -> Result<(), EvalError> {
        match static_type {
            Some(tpe) => self.outer_by_static_type(value, tpe, cx),
            None => self.outer_by_own_type(value, cx),
        }
    }

    /// Note the items of a tuple, unless it is known to write nothing.
    fn tuple(
        &mut self,
        value: &Value,
        items: Listed,
        types: Option<TypeList>,
        cx: &EvalCtx<'_>,
    ) -> Result<(), EvalError> {
        let key = (types.as_ref().map_or(0, TypeList::address), items.view());
        if self.empty.contains_key(&key) {
            return Ok(());
        }
        crate::policy::spend(1)?;
        let before = self.position(cx);
        self.parts
            .push(Part::WholeTuple(key, value.clone(), types.clone(), before));
        self.parts.push(Part::Tuple(items, types, 0));
        Ok(())
    }

    fn collection_length(&mut self, len: usize, cx: &mut EvalCtx<'_>) -> Result<(), EvalError> {
        add_method_cost(cx.cost, 3)?;
        let len = u16::try_from(len).map_err(|_| EvalError::TypeError {
            expected: "collection length <= 65535 for SGlobal.serialize",
            got: len.to_string(),
        })?;
        self.writer.put_u16(len);
        check_written_length(self.writer)
    }

    /// Runtime containers in write order. Converting a whole tuple first would
    /// reject a later unsupported element before charging writes for earlier
    /// ones.
    fn outer_by_own_type(&mut self, value: &Value, cx: &mut EvalCtx<'_>) -> Result<(), EvalError> {
        match value {
            // Items without data write nothing and charge nothing.
            Value::Tuple(items) => self.tuple(value, Listed::Stored(items.clone()), None, cx),
            Value::CollGeneric(items, elem_type) | Value::CollLegacyPair(items, elem_type, _) => {
                self.collection_length(items.len(), cx)?;
                let elem_type = ItemType::Carried(elem_type.clone());
                let (_, items) = crate::evaluator::helpers::Elements::of(value.clone(), cx.ctx)?;
                self.parts.push(Part::Collection(items, elem_type));
                Ok(())
            }
            Value::Opt(inner) => {
                require_serialization_version(
                    &SigmaType::option(SigmaType::SAny),
                    cx.ctx.ergo_tree_version,
                )?;
                self.option(inner.as_deref(), None, cx)
            }
            _ => serialize_leaf_value(value, self.writer, cx),
        }
    }

    fn option(
        &mut self,
        inner: Option<&Value>,
        elem: Option<&TypeRef>,
        cx: &mut EvalCtx<'_>,
    ) -> Result<(), EvalError> {
        add_method_cost(cx.cost, 1)?;
        self.writer.put_u8(u8::from(inner.is_some()));
        check_written_length(self.writer)?;
        if let Some(inner) = inner {
            let types = elem.map(|elem| vec![elem.clone().into_type()].into());
            let content = Listed::Items(vec![inner.clone()].into());
            self.parts.push(Part::Tuple(content, types, 0));
        }
        Ok(())
    }

    /// `DataSerializer.serialize(v, tpe, w)`: each arm casts the value to the
    /// class of the static type as it reaches it. `Unit` writes nothing and a
    /// `None` writes its flag alone, so neither casts what it holds; an empty
    /// collection of items casts no item, but a collection of bytes or
    /// booleans casts its whole array.
    fn outer_by_static_type(
        &mut self,
        value: &Value,
        tpe: &SigmaType,
        cx: &mut EvalCtx<'_>,
    ) -> Result<(), EvalError> {
        use crate::evaluator::helpers::{
            coll_elem_type, is_coll_value, value_to_sigma_type, Elements,
        };
        require_serialization_version(tpe, cx.ctx.ergo_tree_version)?;
        match tpe {
            SigmaType::SUnit => Ok(()),
            SigmaType::SColl(elem) => {
                if !is_coll_value(value) {
                    return Err(static_class_mismatch(tpe, value));
                }
                if matches!(**elem, SigmaType::SBoolean | SigmaType::SByte) {
                    // `coll.asInstanceOf[Coll[Byte]].toArray` casts the array.
                    return if coll_elem_type(value).as_ref() == Some(&**elem)
                        && !matches!(value, Value::Tuple(_))
                    {
                        serialize_leaf_value(value, self.writer, cx)
                    } else {
                        Err(static_class_mismatch(tpe, value))
                    };
                }
                if ergo_ser::sigma_value::is_zero_width(elem) {
                    return Err(EvalError::TypeError {
                        expected:
                            "collection of a non-zero-width element type for SGlobal.serialize",
                        got: format!("{tpe:?}"),
                    });
                }
                let (_, items) = Elements::of(value.clone(), cx.ctx)?;
                self.collection_length(items.size_hint().0, cx)?;
                let elem = ItemType::Static(elem.clone());
                self.parts.push(Part::Collection(items, elem));
                Ok(())
            }
            SigmaType::STuple(types) => {
                // `Evaluation.fromDslTuple`: a pair, or a `Coll[Any]`.
                let (store, items) = match value {
                    Value::Tuple(items) => (Some(items), Listed::Items(items.clone())),
                    Value::CollGeneric(items, elem) if **elem == SigmaType::SAny => {
                        (items.whole_store(), Listed::Coll(items.clone()))
                    }
                    _ => return Err(static_class_mismatch(tpe, value)),
                };
                // The items left out have the type's shape and write nothing.
                let items = match store {
                    Some(store)
                        if store
                            .compact_types()
                            .is_some_and(|own| self.lists.equal(own, types)) =>
                    {
                        Listed::Stored(store.clone())
                    }
                    _ => items,
                };
                if !matches!(items, Listed::Stored(_)) && items.len() != types.len() {
                    return Err(static_class_mismatch(tpe, value));
                }
                self.tuple(value, items, Some(types.clone()), cx)
            }
            SigmaType::SOption(elem) => {
                let Value::Opt(opt) = value else {
                    return Err(static_class_mismatch(tpe, value));
                };
                self.option(opt.as_deref(), Some(elem), cx)
            }
            SigmaType::SBoolean
            | SigmaType::SByte
            | SigmaType::SShort
            | SigmaType::SInt
            | SigmaType::SLong
            | SigmaType::SString
            | SigmaType::SBigInt
            | SigmaType::SUnsignedBigInt
            | SigmaType::SGroupElement
            | SigmaType::SSigmaProp
            | SigmaType::SAvlTree
            | SigmaType::SBox
            | SigmaType::SHeader => match value_to_sigma_type(value) {
                Some(own) if own != *tpe => Err(static_class_mismatch(tpe, value)),
                _ => serialize_leaf_value(value, self.writer, cx),
            },
            _ => {
                // No writer arm for this type. A value with no data form of its
                // own reports that first; one that holds others may be too
                // large to look at for that.
                if !matches!(
                    value,
                    Value::Tuple(_)
                        | Value::Opt(_)
                        | Value::CollGeneric(..)
                        | Value::CollLegacyPair(..)
                ) {
                    crate::evaluator::helpers::value_to_typed_sigma(value, Some(cx.ctx))?;
                }
                Err(EvalError::TypeError {
                    expected: "DataSerializer-serializable value for SGlobal.serialize",
                    got: format!("{tpe:?}"),
                })
            }
        }
    }
}

/// An item of a collection must be of the type the collection carries.
fn check_carried_type(carried: &SigmaType, item: &Value) -> Result<(), EvalError> {
    match crate::evaluator::helpers::value_to_sigma_type(item) {
        Some(tpe) if !crate::evaluator::helpers::sigma_type_compatible(carried, &tpe) => {
            Err(EvalError::TypeError {
                expected: "element matches CollGeneric elem_type",
                got: format!("declared {carried:?}, found {tpe:?}"),
            })
        }
        _ => Ok(()),
    }
}

/// A value without items of its own, written by its own type.
fn serialize_leaf_value(
    value: &Value,
    writer: &mut ergo_primitives::writer::VlqWriter,
    cx: &mut EvalCtx<'_>,
) -> Result<(), EvalError> {
    let (tpe, sv) = crate::evaluator::helpers::value_to_typed_sigma(value, Some(cx.ctx))?;
    let ctx = cx.ctx;
    let version = ctx.ergo_tree_version;
    let mut charge = |delta| add_method_cost(cx.cost, delta);
    match value {
        // From the box as evaluated: its bytes, read again, would not give
        // back a register that holds a box kept as parsed or an item typed
        // by a constant store (`BoxReadStore`).
        Value::InlineBox(_) | Value::SelfBox | Value::BoxRef { .. } => {
            let b = crate::evaluator::helpers::resolve_box(value, ctx)?;
            let script_len = match &b.lazy_vals.serialized_script {
                Some(script) => script
                    .as_ref()
                    .map_err(|error| EvalError::TypeError {
                        expected: "serializable box script",
                        got: error.clone(),
                    })?
                    .len(),
                None => b.script_bytes.len(),
            };
            let registers = b.registers.iter().flatten();
            visit_box_puts(script_len, b.tokens.len(), registers, version, &mut charge)?;
        }
        _ => visit_serialization_puts(&tpe, &sv, version, &mut charge)?,
    }
    ergo_ser::sigma_value::write_value(writer, &tpe, &sv).map_err(|e| EvalError::TypeError {
        expected: "serializable value for SGlobal.serialize",
        got: format!("{e:?}"),
    })?;
    check_written_length(writer)
}

/// The written bytes become `Colls.fromArray(w.toBytes)`, and a collection
/// holds at most `MaxArrayLength` items, so once the writer holds more bytes
/// than that the call can only fail: at that array check, or at the cost limit
/// on a later put. The same check as at the end, made at each put, so the
/// writer holds at most about that many bytes instead of as many as the cost
/// limit allows.
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/methods.scala#L1968-L1984
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/data/CollsOverArrays.scala#L11-L14
fn check_written_length(writer: &ergo_primitives::writer::VlqWriter) -> Result<(), EvalError> {
    crate::evaluator::helpers::check_array_length(writer.len())
}

fn static_class_mismatch(tpe: &SigmaType, value: &Value) -> EvalError {
    EvalError::TypeError {
        expected: "value of the argument's static type for SGlobal.serialize",
        got: format!("{tpe:?} over {value:?}"),
    }
}

fn require_serialization_version(tpe: &SigmaType, version: u8) -> Result<(), EvalError> {
    let expected = match tpe {
        SigmaType::SHeader if version < 3 => "ErgoTree version >= 3 for SHeader serialization",
        SigmaType::SOption(_) if version < 3 => "ErgoTree version >= 3 for SOption serialization",
        SigmaType::SUnsignedBigInt if version < 3 => {
            "ErgoTree version >= 3 for SUnsignedBigInt serialization"
        }
        _ => return Ok(()),
    };
    Err(EvalError::TypeError {
        expected,
        got: format!("ergo_tree_version {version}"),
    })
}

/// Sum the JVM writer callbacks for direct cost-model tests.
#[cfg(test)]
pub(in crate::evaluator) fn serialize_put_cost(
    tpe: &SigmaType,
    sv: &ergo_ser::sigma_value::SigmaValue,
) -> Result<u64, EvalError> {
    let mut total = 0;
    visit_serialization_puts(tpe, sv, 3, &mut |delta| {
        total += delta;
        Ok(())
    })?;
    Ok(total)
}

/// The `ValueSerializer.serialize` callbacks of a register expression, in
/// write order, for direct cost-model tests.
#[cfg(test)]
pub(in crate::evaluator) fn expr_put_charges(
    expr: &Expr,
    version: u8,
) -> Result<Vec<u64>, EvalError> {
    let mut charges = Vec::new();
    visit_expr_puts(expr, version, &mut |delta| {
        charges.push(delta);
        Ok(())
    })?;
    Ok(charges)
}

/// Charge the callbacks of a register expression to `cost` as
/// `SGlobal.serialize` does, stopping at the first charge past the limit.
#[cfg(test)]
pub(in crate::evaluator) fn charge_expr_puts(
    expr: &Expr,
    version: u8,
    cost: &mut ergo_primitives::cost::CostAccumulator,
) -> Result<(), EvalError> {
    visit_expr_puts(expr, version, &mut |delta| add_method_cost(cost, delta))
}

/// The `TypeSerializer.serialize` callbacks of a type, in write order.
#[cfg(test)]
pub(in crate::evaluator) fn type_put_charges(tpe: &SigmaType) -> Result<Vec<u64>, EvalError> {
    let mut charges = Vec::new();
    visit_type_puts(tpe, &mut |delta| {
        charges.push(delta);
        Ok(())
    })?;
    Ok(charges)
}

/// Visit each SigmaByteWriter callback in serialization order. Returning at the
/// first failed charge preserves the charged-to-failure cost at a tight limit.
fn visit_serialization_puts(
    tpe: &SigmaType,
    sv: &ergo_ser::sigma_value::SigmaValue,
    version: u8,
    charge: &mut impl FnMut(u64) -> Result<(), EvalError>,
) -> Result<(), EvalError> {
    use ergo_ser::sigma_type::SigmaType as T;
    use ergo_ser::sigma_value::{CollValue, SigmaValue as Sv};
    require_serialization_version(tpe, version)?;
    match (tpe, sv) {
        (T::SUnit, _) => {}
        (T::SBoolean | T::SByte, _) => charge(1)?,
        (T::SShort | T::SInt | T::SLong, _) => charge(3)?,
        (T::SBigInt, Sv::BigInt(v)) => {
            charge(3)?;
            charge(3 + v.to_signed_bytes_be().len() as u64)?;
        }
        (T::SUnsignedBigInt, Sv::BigInt(v)) => {
            let len = if v.sign() == num_bigint::Sign::NoSign {
                0
            } else {
                v.to_bytes_be().1.len()
            };
            charge(3)?;
            charge(3 + len as u64)?;
        }
        (T::SGroupElement, _) => charge(36)?,
        (T::SString, Sv::Str(s)) => charge(3 + s.len() as u64)?,
        (T::SSigmaProp, Sv::SigmaProp(sb)) => visit_sigma_boolean_puts(sb, charge)?,
        (T::SColl(elem), Sv::Coll(coll)) => {
            charge(3)?;
            match coll {
                CollValue::Bytes(b) => charge(3 + b.len() as u64)?,
                CollValue::BoolBits(bits) => charge(3 + bits.len() as u64)?,
                CollValue::Values(vals) => {
                    for value in vals {
                        visit_serialization_puts(elem, value, version, charge)?;
                    }
                }
            }
        }
        (T::SOption(elem), Sv::Opt(opt)) => {
            charge(1)?;
            if let Some(value) = opt {
                visit_serialization_puts(elem, value, version, charge)?;
            }
        }
        (T::STuple(types), Sv::Tuple(vals)) => {
            // An item without data makes no callback.
            if let Some(stored) = vals.stored_at(types) {
                for (tpe, value) in stored {
                    visit_serialization_puts(tpe, value, version, charge)?;
                }
                return Ok(());
            }
            for (tpe, value) in types.iter().zip(vals) {
                visit_serialization_puts(tpe, value, version, charge)?;
            }
        }
        (T::SAvlTree, Sv::AvlTree(avl)) => {
            charge(3 + avl.digest.len() as u64)?;
            charge(1)?; // flags; keyLength uses uncharged putUInt
            charge(1)?; // valueLength option tag; its body uses putUInt
        }
        (T::SHeader, Sv::Header(h, ..)) => {
            charge(1)?;
            for n in [
                h.parent_id.as_bytes().len(),
                h.ad_proofs_root.as_bytes().len(),
                h.transactions_root.as_bytes().len(),
                h.state_root.as_bytes().len(),
            ] {
                charge(3 + n as u64)?;
            }
            charge(3)?; // timestamp
            charge(3 + h.extension_root.as_bytes().len() as u64)?;
            charge(7)?; // nBits; height uses uncharged putUInt
            charge(3 + h.votes.len() as u64)?;
            if (h.version as i8) > ergo_ser::header::INITIAL_VERSION as i8 {
                charge(1)?;
                charge(3 + h.unparsed_bytes.len() as u64)?;
            }
            match &h.solution {
                ergo_ser::autolykos::AutolykosSolution::V2 { pk, nonce } => {
                    charge(3 + pk.as_bytes().len() as u64)?;
                    charge(3 + nonce.len() as u64)?;
                }
                ergo_ser::autolykos::AutolykosSolution::V1 { pk, w, nonce, d } => {
                    charge(3 + pk.as_bytes().len() as u64)?;
                    charge(3 + w.as_bytes().len() as u64)?;
                    charge(3 + nonce.len() as u64)?;
                    charge(1)?;
                    // The writer puts the canonical sigma-state bytes, not
                    // the received ones (zero is an empty field).
                    let d = ergo_ser::autolykos::sigma_pow_distance_bytes(d);
                    charge(3 + d.len() as u64)?;
                }
            }
        }
        (T::SBox, Sv::OpaqueBoxBytes(bytes) | Sv::CanonicalBoxBytes { bytes, .. }) => {
            let read_store = match sv {
                Sv::CanonicalBoxBytes { read_store, .. } => Some(read_store),
                _ => None,
            };
            let read_again;
            let candidate = match read_store.and_then(|read| read.parsed_box()) {
                // Reading the bytes alone could end differently; see
                // `BoxReadStore`.
                Some(parsed) => &parsed.candidate,
                None => {
                    let mut r = ergo_primitives::reader::VlqReader::new(bytes);
                    if let Some(read_store) = read_store {
                        r.replace_constant_store(read_store.store().cloned());
                        r.set_ergo_tree_version(read_store.version());
                    }
                    read_again = ergo_ser::ergo_box::read_accepted_ergo_box_candidate(&mut r)
                        .map_err(|e| EvalError::TypeError {
                            expected: "parseable SBox bytes for SGlobal.serialize cost",
                            got: format!("box parse error: {e}"),
                        })?;
                    &read_again
                }
            };
            // The script as it is written, which can differ from the one read.
            let script = candidate
                .checked_serialized_ergo_tree_bytes()
                .map_err(|e| EvalError::TypeError {
                    expected: "serializable box script",
                    got: e.to_string(),
                })?;
            visit_box_puts(
                script.len(),
                candidate.tokens.len(),
                &candidate.additional_registers().registers,
                version,
                charge,
            )?;
        }
        _ => {
            return Err(EvalError::TypeError {
                expected: "DataSerializer-serializable value for SGlobal.serialize",
                got: format!("{tpe:?}"),
            })
        }
    }
    Ok(())
}

/// `TypeSerializer.serialize` callbacks in write order: a `put` for each type
/// code and each count byte, and for a type variable `put` (code), `putUByte`
/// (name length) and `putBytes` (name: 3 + its length).
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/serialization/TypeSerializer.scala#L28-L128
fn visit_type_puts(
    tpe: &SigmaType,
    charge: &mut impl FnMut(u64) -> Result<(), EvalError>,
) -> Result<(), EvalError> {
    use SigmaType as T;
    enum Put<'t> {
        Type(&'t SigmaType),
        Byte,
    }
    // `SEmbeddable`: written inside the code of the type that holds it.
    let embeddable = |t: &SigmaType| {
        matches!(
            t,
            T::SBoolean
                | T::SByte
                | T::SShort
                | T::SInt
                | T::SLong
                | T::SBigInt
                | T::SGroupElement
                | T::SSigmaProp
                | T::SUnsignedBigInt
        )
    };
    let in_code =
        |elem: &T| embeddable(elem) || matches!(elem, T::SColl(inner) if embeddable(inner));
    // These descriptors always fit in one type code. Avoid a scratch
    // serialization and two traversal stacks just to charge that byte.
    if embeddable(tpe) || matches!(tpe, T::SColl(e) | T::SOption(e) if in_code(e)) {
        return charge(1);
    }
    // The type writer decides what can be written (depth, counts, codes).
    let mut w = ergo_primitives::writer::VlqWriter::new();
    ergo_ser::sigma_type::write_type(&mut w, tpe).map_err(|_| {
        EvalError::RuntimeException("TypeSerializer.serialize: type too large for wire format")
    })?;
    let mut pending = vec![Put::Type(tpe)];
    while let Some(put) = pending.pop() {
        let Put::Type(t) = put else {
            charge(1)?;
            continue;
        };
        // Every form starts with one code byte.
        charge(1)?;
        match t {
            T::STypeVar(name) => {
                charge(1)?;
                charge(3 + name.len() as u64)?;
            }
            T::SColl(elem) | T::SOption(elem) => {
                if !in_code(elem) {
                    pending.push(Put::Type(elem));
                }
            }
            T::STuple(items) if items.len() == 2 => {
                let (first, second) = (&items[0], &items[1]);
                if embeddable(first) {
                    if first != second {
                        pending.push(Put::Type(second));
                    }
                } else if embeddable(second) {
                    pending.push(Put::Type(first));
                } else {
                    pending.push(Put::Type(second));
                    pending.push(Put::Type(first));
                }
            }
            T::STuple(items) => {
                if items.len() > 4 {
                    charge(1)?;
                }
                pending.extend(items.iter().rev().map(Put::Type));
            }
            T::SFunc {
                t_dom,
                t_range,
                tpe_params,
            } => {
                charge(1)?;
                pending.extend(tpe_params.iter().rev().map(Put::Type));
                pending.push(Put::Byte);
                pending.push(Put::Type(t_range));
                pending.extend(t_dom.iter().rev().map(Put::Type));
            }
            _ => {}
        }
    }
    Ok(())
}

/// `ErgoBox.sigmaSerializer`: value, script, creation height, tokens, the
/// register block, then the transaction id and output index.
fn visit_box_puts<'r>(
    script_len: usize,
    token_count: usize,
    registers: impl IntoIterator<Item = &'r ergo_ser::register::RegisterValue>,
    version: u8,
    charge: &mut impl FnMut(u64) -> Result<(), EvalError>,
) -> Result<(), EvalError> {
    charge(3)?;
    charge(3 + script_len as u64)?;
    charge(1)?;
    for _ in 0..token_count {
        charge(35)?;
        charge(3)?;
    }
    charge(1)?;
    // The parsed values, as Scala writes them.
    for register in registers {
        let expr =
            ergo_ser::register::register_expr(register).map_err(|e| EvalError::TypeError {
                expected: "serializable register value for SGlobal.serialize cost",
                got: e.to_string(),
            })?;
        visit_expr_puts(&expr, version, charge)?;
    }
    charge(35)?;
    charge(3)?;
    Ok(())
}

/// `ValueSerializer.serialize` callbacks in write order, for an expression as
/// the node writes it (`write_expr_versioned`). A register is written with
/// `w.putValue(v)`, so a tuple or collection item that is not a constant (a
/// placeholder, `Height`, any stored node) is written back as the node read.
/// Each node puts its opcode (1), then what its serializer puts: `put`,
/// `putUByte` and an option tag 1; `putUShort` and `putUInt` with a
/// `DataInfo` 3; `putUInt` without one (`ValUse` and `ValDef` ids) nothing;
/// `putBits` 3 + the number of bits.
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/org/ergoplatform/ErgoBoxCandidate.scala#L171-L175
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ValueSerializer.scala#L362-L393
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/SigmaByteWriter.scala#L45-L178
fn visit_expr_puts(
    expr: &Expr,
    version: u8,
    charge: &mut impl FnMut(u64) -> Result<(), EvalError>,
) -> Result<(), EvalError> {
    use ergo_ser::opcode::{self as op, Payload};
    let expr = op::serializable_expr(expr, version);
    // `TrueLeaf` and `FalseLeaf` are constants and are written as constants.
    let leaf;
    let expr = match op::boolean_leaf(expr) {
        Some(b) => {
            leaf = Expr::Const {
                tpe: SigmaType::SBoolean,
                val: ergo_ser::sigma_value::SigmaValue::Boolean(b),
            };
            &leaf
        }
        None => expr,
    };
    let node = match expr {
        // `ConstantSerializer`: the type, then the data.
        Expr::Const { tpe, val } => return visit_constant_puts(tpe, val, version, charge),
        Expr::Op(node) => node,
        Expr::Unparsed(_) => {
            return Err(EvalError::TypeError {
                expected: "register value expression for SGlobal.serialize",
                got: "unparsed tree body".into(),
            })
        }
    };
    let missing_type = |what: &str| EvalError::TypeError {
        expected: "register value expression with its types for SGlobal.serialize",
        got: format!("{what} without a type"),
    };
    charge(1)?; // w.put(opCode)
    if let Some(bits) = op::concrete_bool_collection(node) {
        // `ConcreteCollectionBooleanConstantSerializer` (`0x85`): `putUShort`
        // count, `putBits`.
        charge(3)?;
        return charge(3 + bits.len() as u64);
    }
    let opcode = op::written_opcode(node);
    match &node.payload {
        // `CaseObjectSerialization`: the opcode alone.
        Payload::Zero => {}
        Payload::One(a) => visit_expr_puts(a, version, charge)?,
        Payload::Two(a, b) => {
            if op::relation2_bool_pair(opcode, a, b).is_some() {
                // `Relation2Serializer`: `put(0x85)`, `putBits` of the pair.
                charge(1)?;
                charge(3 + 2)?;
            } else {
                for operand in [a, b] {
                    visit_expr_puts(operand, version, charge)?;
                }
            }
        }
        Payload::Three(a, b, c) => {
            for e in [a, b, c] {
                visit_expr_puts(e, version, charge)?;
            }
        }
        Payload::Four(a, b, c, d) => {
            for e in [a, b, c, d] {
                visit_expr_puts(e, version, charge)?;
            }
        }
        // `putUInt(valId)`: no `DataInfo`, no cost.
        Payload::ValUse { .. } => {}
        // `putUInt(id, indexArg)`.
        Payload::ConstPlaceholder { .. } => charge(3)?,
        Payload::TaggedVar { tpe, .. } => {
            charge(1)?;
            visit_type_puts(
                tpe.as_ref().ok_or_else(|| missing_type("TaggedVar"))?,
                charge,
            )?;
        }
        // `putUInt(id)` (no cost), then the right-hand side.
        Payload::ValDef { rhs, .. } => visit_expr_puts(rhs, version, charge)?,
        Payload::FunDef { tpe_args, rhs, .. } => {
            if opcode != 0xD6 {
                // `put(len)`, then each type argument.
                charge(1)?;
                for t in tpe_args {
                    visit_type_puts(t, charge)?;
                }
            }
            visit_expr_puts(rhs, version, charge)?;
        }
        Payload::BlockValue { items, result } => {
            charge(3)?;
            for item in items {
                visit_expr_puts(item, version, charge)?;
            }
            visit_expr_puts(result, version, charge)?;
        }
        Payload::FuncValue { args, body } => {
            charge(3)?;
            for (_, tpe) in args {
                charge(3)?;
                visit_type_puts(
                    tpe.as_ref()
                        .ok_or_else(|| missing_type("FuncValue argument"))?,
                    charge,
                )?;
            }
            visit_expr_puts(body, version, charge)?;
        }
        Payload::MethodCall {
            obj,
            args,
            type_args,
            ..
        } => {
            // Type id and method id.
            charge(1)?;
            charge(1)?;
            visit_expr_puts(obj, version, charge)?;
            if opcode != 0xDB {
                charge(3)?;
                for arg in args {
                    visit_expr_puts(arg, version, charge)?;
                }
            }
            for t in type_args {
                visit_type_puts(t, charge)?;
            }
        }
        Payload::ConcreteCollection { elem_type, items } => {
            charge(3)?;
            visit_type_puts(elem_type, charge)?;
            for item in items {
                visit_expr_puts(item, version, charge)?;
            }
        }
        Payload::BoolCollection { bits } => {
            charge(3)?;
            charge(3 + bits.len() as u64)?;
        }
        Payload::Tuple { items } => {
            charge(1)?;
            for item in items {
                visit_expr_puts(item, version, charge)?;
            }
        }
        Payload::SelectField { input, .. } => {
            visit_expr_puts(input, version, charge)?;
            charge(1)?;
        }
        Payload::ExtractRegisterAs { input, tpe, .. } => {
            visit_expr_puts(input, version, charge)?;
            charge(1)?;
            visit_type_puts(tpe, charge)?;
        }
        Payload::GetVar { tpe, .. } => {
            charge(1)?;
            visit_type_puts(tpe, charge)?;
        }
        Payload::DeserializeContext { tpe, .. } => {
            visit_type_puts(tpe, charge)?;
            charge(1)?;
        }
        Payload::DeserializeRegister { tpe, default, .. } => {
            charge(1)?;
            visit_type_puts(tpe, charge)?;
            charge(1)?;
            if let Some(default) = default {
                visit_expr_puts(default, version, charge)?;
            }
        }
        Payload::SigmaCollection { items } => {
            charge(3)?;
            for item in items {
                visit_expr_puts(item, version, charge)?;
            }
        }
        Payload::NoneValue { tpe } => visit_type_puts(tpe, charge)?,
        Payload::ByIndex {
            input,
            index,
            default,
        } => {
            visit_expr_puts(input, version, charge)?;
            visit_expr_puts(index, version, charge)?;
            charge(1)?;
            if let Some(default) = default {
                visit_expr_puts(default, version, charge)?;
            }
        }
        Payload::NumericCast { input, tpe } => {
            visit_expr_puts(input, version, charge)?;
            visit_type_puts(tpe, charge)?;
        }
        Payload::FuncApply { func, args } => {
            visit_expr_puts(func, version, charge)?;
            charge(3)?;
            for arg in args {
                visit_expr_puts(arg, version, charge)?;
            }
        }
    }
    Ok(())
}

fn visit_sigma_boolean_puts(
    sb: &ergo_ser::sigma_value::SigmaBoolean,
    charge: &mut impl FnMut(u64) -> Result<(), EvalError>,
) -> Result<(), EvalError> {
    use ergo_ser::sigma_value::SigmaBoolean as Sb;
    let mut pending = vec![sb];
    while let Some(sb) = pending.pop() {
        charge(1)?;
        match sb {
            Sb::TrivialProp(_) => {}
            Sb::ProveDlog(_) => charge(36)?,
            Sb::ProveDHTuple { .. } => {
                for _ in 0..4 {
                    charge(36)?;
                }
            }
            Sb::Cand(children) | Sb::Cor(children) => {
                charge(3)?;
                pending.extend(children.iter().rev());
            }
            Sb::Cthreshold { children, .. } => {
                charge(3)?;
                charge(3)?;
                pending.extend(children.iter().rev());
            }
        }
    }
    Ok(())
}

/// Bitcoin-style "compact" difficulty encoding used by Ergo's
/// `SGlobal.encodeNbits`. Mirrors Scala
/// `sigma/util/NBitsUtils.scala::encodeCompactBits`:
///
/// 1. Take the two's-complement big-endian byte representation.
/// 2. Take the top 3 bytes (left-shift if shorter); these become
///    the 24-bit mantissa.
/// 3. If the mantissa's high bit collides with the sign bit
///    (`& 0x00800000`), shift right by 8 and bump the exponent —
///    keeps the sign bit reserved for the negative-difficulty
///    encoding.
/// 4. Combine: `result = (size << 24) | mantissa | sign_bit`.
fn encode_compact_bits(value: &num_bigint::BigInt) -> i64 {
    let signed = value.to_signed_bytes_be();
    let mut size = signed.len() as i64;
    let mut result: i64 = if size <= 3 {
        // value.longValue << 8 * (3 - size)
        bigint_low_i64(value) << (8 * (3 - size))
    } else {
        // value.shiftRight(8 * (size - 3)).longValue
        let shifted = value >> ((8 * (size - 3)) as usize);
        bigint_low_i64(&shifted)
    };
    if (result & 0x00_80_00_00) != 0 {
        result >>= 8;
        size += 1;
    }
    result |= size << 24;
    if value.sign() == num_bigint::Sign::Minus {
        result |= 0x00_80_00_00;
    }
    result
}

/// Inverse of [`encode_compact_bits`]. Mirrors Scala
/// `sigma/util/NBitsUtils.scala::decodeCompactBits`. Reads the
/// 8-bit `size` exponent from the top byte, takes up to 3 bytes of
/// mantissa from the lower 24 bits, sign-extends, and zero-pads
/// out to `size` bytes. The MSB of the first mantissa byte is the
/// MPI-style sign bit: when set, negate the resulting magnitude.
/// Truncate a `BigInt` to the low 64 bits, matching Java's
/// `BigInteger.longValue()` semantics — wraps around modulo 2^64
/// without panicking on out-of-range values.
fn bigint_low_i64(v: &num_bigint::BigInt) -> i64 {
    use num_traits::ToPrimitive;
    if let Some(x) = v.to_i64() {
        return x;
    }
    // Out-of-range — wrap modulo 2^64 like Java BigInteger.longValue.
    let bytes = v.to_signed_bytes_be();
    let mut buf = [0u8; 8];
    let take = bytes.len().min(8);
    buf[8 - take..].copy_from_slice(&bytes[bytes.len() - take..]);
    i64::from_be_bytes(buf)
}
