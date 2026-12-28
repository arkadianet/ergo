//! Numeric type casts: Upcast (0x7E, widening) and Downcast (0x7D,
//! numeric conversion). Downcast follows Scala `SType.scala:370-498`'s
//! `Math.toIntExact / toShortExact / toByteExact` semantics — overflow
//! throws (Rust `TryFrom` → `EvalError::RuntimeException`).

use ergo_ser::opcode::Expr;
use ergo_ser::sigma_type::SigmaType;

use ergo_primitives::cost::CostAccumulator;

use super::super::cost::add_method_cost;
use super::super::eval_ctx::EvalCtx;
use super::super::types::{EvalError, Value};

/// Scala numeric-cast cost is `TypeBasedCost`: a widening/narrowing to a
/// BigInt-family target costs `JitCost(30)`; all other (fixed-width) targets
/// cost `JitCost(10)`. Charging a flat 10 undercharged casts to BigInt.
fn numeric_cast_cost(tpe: &SigmaType) -> u64 {
    match tpe {
        SigmaType::SBigInt | SigmaType::SUnsignedBigInt => 30,
        _ => 10,
    }
}

/// Cast a non-negative integer value into an `UnsignedBigInt`. Scala
/// `SUnsignedBigInt` numeric casts (SType.scala) reject a negative source
/// (an unsigned big int cannot represent it) — a `RuntimeException` here.
fn to_unsigned_bigint(n: num_bigint::BigInt) -> Result<Value, EvalError> {
    if n.sign() == num_bigint::Sign::Minus {
        Err(EvalError::RuntimeException(
            "cannot cast a negative value to UnsignedBigInt",
        ))
    } else {
        Ok(Value::UnsignedBigInt(n.into()))
    }
}

/// Scala `DeserializationSigmaBuilder.applyUpcast` equivalent, applied at
/// EVAL time.
///
/// Pre-v3 ErgoTrees auto-insert an `Upcast` node on the narrower operand
/// of a mixed-kind numeric two-operand op at DESERIALIZATION
/// (SigmaBuilder.scala:741-756, gated on `!isV3OrLaterErgoTreeVersion` —
/// "since v3 trees, Upcast nodes are not inserted automatically").
/// Exactly three builder families route through it
/// (SigmaBuilder.scala:678-705): `arithOp`
/// (Plus/Minus/Multiply/Divide/Modulo/Min/Max), `comparisonOp`
/// (GT/GE/LT/LE) and `equalityOp` (EQ/NEQ); `BitOp` constructs directly
/// and is NOT upcast.
///
/// Our parser stays byte-faithful (no node insertion — reserialization
/// must remain byte-identical), so the inserted node's value/cost effect
/// lands here instead: the narrower operand widens to the other
/// operand's kind, charging the Upcast `NumericCastCostKind` (10; 30 for
/// a BigInt target) exactly once per op — Scala's `upcastTo` is a no-op
/// on the already-max operand (syntax.scala:174 `if (targetType ==
/// tV.tpe) v`), so it likewise inserts exactly one node.
/// `UnsignedBigInt` is a v6-only carrier unreachable in a pre-v3 tree
/// and never participates (rank `None`).
///
/// CHARGE-POINT NOTE: Scala's `Upcast.eval` evaluates its input and then
/// charges (trees.scala:402-407), so when the LEFT operand wears the
/// node the charge lands between the two operand evaluations; here it
/// lands after both. Totals are identical on every success path (and a
/// budget breach therefore fires in both implementations), but the
/// breach point / error class can differ on error paths — invisible to
/// conformance (cost is not compared on errors) and consensus-equivalent
/// (both are script failures). Exact charge-point parity is structurally
/// unavailable at eval time: Scala picks the upcast operand from STATIC
/// types during builder rewriting, while the kinds here are only known
/// after both operands evaluate.
/// A numeric node casts its operand to the class of the operand's static
/// type, so a value of another numeric class (reached through an `If` whose
/// branches differ) fails at every tree version.
pub(in crate::evaluator) fn check_numeric_operand_class(
    operand: &Expr,
    value: &Value,
    v3_tree: bool,
) -> Result<(), EvalError> {
    let declared = match crate::evaluator::static_types::node_type(operand) {
        Some(
            t @ (SigmaType::SByte
            | SigmaType::SShort
            | SigmaType::SInt
            | SigmaType::SLong
            | SigmaType::SBigInt
            | SigmaType::SUnsignedBigInt),
        ) => t,
        _ => return Ok(()),
    };
    let own = match value {
        Value::Byte(_) => SigmaType::SByte,
        Value::Short(_) => SigmaType::SShort,
        Value::Int(_) => SigmaType::SInt,
        Value::Long(_) => SigmaType::SLong,
        Value::BigInt(_) => SigmaType::SBigInt,
        Value::UnsignedBigInt(_) => SigmaType::SUnsignedBigInt,
        _ => return Ok(()),
    };
    // Below v3 the reader widens the narrower operand of an arithmetic node,
    // which the recorded type (the left operand's) does not show, so a value
    // wider than its recorded type is not judged there.
    let rank = |t: &SigmaType| match t {
        SigmaType::SByte => 1,
        SigmaType::SShort => 2,
        SigmaType::SInt => 3,
        SigmaType::SLong => 4,
        _ => 5,
    };
    if own == declared || (!v3_tree && rank(&own) > rank(&declared)) {
        Ok(())
    } else {
        Err(EvalError::TypeError {
            expected: "numeric operand of its static type's class",
            got: format!("{declared:?} over {value:?}"),
        })
    }
}

/// The recorded static type of `expr` when it is numeric.
fn numeric_static_type(expr: &Expr) -> Option<SigmaType> {
    match crate::evaluator::static_types::node_type(expr) {
        Some(
            t @ (SigmaType::SByte
            | SigmaType::SShort
            | SigmaType::SInt
            | SigmaType::SLong
            | SigmaType::SBigInt
            | SigmaType::SUnsignedBigInt),
        ) => Some(t),
        _ => None,
    }
}

/// The numeric class of a value.
fn numeric_class(value: &Value) -> Option<SigmaType> {
    match value {
        Value::Byte(_) => Some(SigmaType::SByte),
        Value::Short(_) => Some(SigmaType::SShort),
        Value::Int(_) => Some(SigmaType::SInt),
        Value::Long(_) => Some(SigmaType::SLong),
        Value::BigInt(_) => Some(SigmaType::SBigInt),
        Value::UnsignedBigInt(_) => Some(SigmaType::SUnsignedBigInt),
        _ => None,
    }
}

fn numeric_rank(t: &SigmaType) -> u8 {
    match t {
        SigmaType::SByte => 1,
        SigmaType::SShort => 2,
        SigmaType::SInt => 3,
        SigmaType::SLong => 4,
        SigmaType::SBigInt => 5,
        _ => 6,
    }
}

fn require_class(value: &Value, tpe: &SigmaType) -> Result<(), EvalError> {
    if numeric_class(value).as_ref() == Some(tpe) {
        Ok(())
    } else {
        Err(EvalError::TypeError {
            expected: "numeric value of the operation's static type",
            got: format!("{tpe:?} over {value:?}"),
        })
    }
}

/// The operand of `Negation`. The reference negates with the implementation
/// of the operand's static type (`ArithOp.impls(input.tpe.typeCode)`,
/// trees.scala:885-889), which casts the value to that class. No reader
/// upcast applies to a unary node, so this holds at every tree version.
pub(in crate::evaluator) fn check_negation_operand(
    operand: &Expr,
    value: &Value,
    v3_tree: bool,
) -> Result<(), EvalError> {
    match crate::evaluator::static_types::node_type(operand) {
        Some(tpe) if tpe.is_numeric() => require_class(value, &tpe),
        // `NoType` passes the node's own check and has no implementation.
        Some(_) => Err(crate::evaluator::helpers::any_typed_operand()),
        None => check_numeric_operand_class(operand, value, v3_tree),
    }
}

/// Operands of an arithmetic operation (`Minus` .. `Max`) or an order
/// comparison (`LT` .. `GE`).
///
/// The reference evaluates both with the implementation of the node's static
/// type, which is the left operand's (`ArithOp.tpe = left.tpe`,
/// `Relation.opImpl = ArithOp.impls(left.tpe.typeCode)`, trees.scala:707,
/// :1077), and that implementation casts both values to its class. Below
/// tree v3 the reader first upcasts the operand of narrower static type to
/// the wider one (SigmaBuilder.scala:674-684, :750-763). Our reader inserts
/// that `Upcast` whenever it knows both types; an operand it could not type
/// then is upcast here, charging the node's cost. An operand of a static type
/// that is not numeric gets no `Upcast`, whatever its value. Without both
/// static types the run-time rule of [`apply_pre_v3_auto_upcast`] applies.
///
/// `charge` adds the operation's own cost, given whether its type is
/// `BigInt`. The reference charges it before the implementation runs
/// (trees.scala:733-737, :1095), so it lands before the class check.
pub(in crate::evaluator) fn numeric_operation_operands(
    left: &Expr,
    right: &Expr,
    l: Value,
    r: Value,
    cx: &mut EvalCtx<'_>,
    charge: impl FnOnce(&mut CostAccumulator, bool) -> Result<(), EvalError>,
) -> Result<(Value, Value), EvalError> {
    let static_types = numeric_static_type(left).and_then(|left| {
        // The value of an operand of another type must be of the left class.
        let right = crate::evaluator::static_types::node_type(right)?;
        let right = if right.is_numeric() {
            right
        } else {
            left.clone()
        };
        Some((left, right))
    });
    let Some((sl, sr)) = static_types else {
        let (l, r) = apply_pre_v3_auto_upcast(left, right, l, r, cx)?;
        charge(cx.cost, matches!(l, Value::BigInt(_)))?;
        return Ok((l, r));
    };
    let v3 = keeps_operand_types(cx);
    let op_type = if !v3 && numeric_rank(&sr) > numeric_rank(&sl) {
        sr.clone()
    } else {
        sl.clone()
    };
    let mut upcast = |value: Value, static_type: &SigmaType| {
        if !v3 && *static_type != op_type {
            add_method_cost(cx.cost, numeric_cast_cost(&op_type))?;
            upcast_value(value, &op_type, v3)
        } else {
            Ok(value)
        }
    };
    let l = upcast(l, &sl)?;
    let r = upcast(r, &sr)?;
    charge(cx.cost, op_type == SigmaType::SBigInt)?;
    require_class(&l, &op_type)?;
    require_class(&r, &op_type)?;
    Ok((l, r))
}

/// Whether operands of different types stay as they are.
fn keeps_operand_types(cx: &EvalCtx<'_>) -> bool {
    cx.ctx.is_v3_ergo_tree() || crate::evaluator::static_types::retyped()
}

pub(in crate::evaluator) fn apply_pre_v3_auto_upcast(
    left: &Expr,
    right: &Expr,
    l: Value,
    r: Value,
    cx: &mut EvalCtx<'_>,
) -> Result<(Value, Value), EvalError> {
    let v3 = keeps_operand_types(cx);
    check_numeric_operand_class(left, &l, v3)?;
    check_numeric_operand_class(right, &r, v3)?;
    if v3 {
        return Ok((l, r));
    }
    // The reference inserts the cast only between two operands of numeric
    // static type; any other operand keeps its runtime value as it is.
    if [left, right].iter().any(|operand| {
        crate::evaluator::helpers::has_no_numeric_implementation(operand, cx.constants)
    }) {
        return Ok((l, r));
    }
    // SNumericType ordering: SByte < SShort < SInt < SLong < SBigInt.
    fn rank(v: &Value) -> Option<u8> {
        match v {
            Value::Byte(_) => Some(1),
            Value::Short(_) => Some(2),
            Value::Int(_) => Some(3),
            Value::Long(_) => Some(4),
            Value::BigInt(_) => Some(5),
            _ => None,
        }
    }
    let (Some(a), Some(b)) = (rank(&l), rank(&r)) else {
        return Ok((l, r));
    };
    if a == b {
        Ok((l, r))
    } else if a < b {
        Ok((widen_to_kind_of(l, &r, cx)?, r))
    } else {
        let widened = widen_to_kind_of(r, &l, cx)?;
        Ok((l, widened))
    }
}

/// Widen `v` to the numeric kind of `target`, charging the same
/// `NumericCastCostKind` an explicit `Upcast` node charges in
/// [`eval_upcast`]. Only called with `rank(v) < rank(target)`.
fn widen_to_kind_of(v: Value, target: &Value, cx: &mut EvalCtx<'_>) -> Result<Value, EvalError> {
    let target_tpe = match target {
        Value::Short(_) => SigmaType::SShort,
        Value::Int(_) => SigmaType::SInt,
        Value::Long(_) => SigmaType::SLong,
        Value::BigInt(_) => SigmaType::SBigInt,
        other => {
            return Err(EvalError::TypeError {
                expected: "numeric upcast target",
                got: format!("{other:?}"),
            })
        }
    };
    add_method_cost(cx.cost, numeric_cast_cost(&target_tpe))?;
    match (v, &target_tpe) {
        (Value::Byte(n), SigmaType::SShort) => Ok(Value::Short(n as i16)),
        (Value::Byte(n), SigmaType::SInt) => Ok(Value::Int(n as i32)),
        (Value::Byte(n), SigmaType::SLong) => Ok(Value::Long(n as i64)),
        (Value::Byte(n), SigmaType::SBigInt) => Ok(Value::BigInt(std::rc::Rc::new(n.into()))),
        (Value::Short(n), SigmaType::SInt) => Ok(Value::Int(n as i32)),
        (Value::Short(n), SigmaType::SLong) => Ok(Value::Long(n as i64)),
        (Value::Short(n), SigmaType::SBigInt) => Ok(Value::BigInt(std::rc::Rc::new(n.into()))),
        (Value::Int(n), SigmaType::SLong) => Ok(Value::Long(n as i64)),
        (Value::Int(n), SigmaType::SBigInt) => Ok(Value::BigInt(std::rc::Rc::new(n.into()))),
        (Value::Long(n), SigmaType::SBigInt) => Ok(Value::BigInt(std::rc::Rc::new(n.into()))),
        (v, _) => Err(EvalError::TypeError {
            expected: "widening numeric upcast",
            got: format!("{v:?} -> {target_tpe:?}"),
        }),
    }
}

// 0x7E Upcast — numeric type widening. Byte/Short preserved as typed carriers.
pub(in crate::evaluator) fn eval_upcast(
    input: &Expr,
    tpe: &SigmaType,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_method_cost(cx.cost, numeric_cast_cost(tpe))?;
    let val = cx.eval_expr(input)?;
    upcast_value(val, tpe, cx.ctx.is_v3_ergo_tree())
}

/// `tpe.upcast(v)` (SType.scala:419-531): a value of the target's class or a
/// narrower one widens; any other value fails.
fn upcast_value(val: Value, tpe: &SigmaType, v3_tree: bool) -> Result<Value, EvalError> {
    match (val, tpe) {
        // Byte → {Byte, Short, Int, Long, BigInt}
        (Value::Byte(n), SigmaType::SByte) => Ok(Value::Byte(n)),
        (Value::Byte(n), SigmaType::SShort) => Ok(Value::Short(n as i16)),
        (Value::Byte(n), SigmaType::SInt) => Ok(Value::Int(n as i32)),
        (Value::Byte(n), SigmaType::SLong) => Ok(Value::Long(n as i64)),
        (Value::Byte(n), SigmaType::SBigInt) => Ok(Value::BigInt(std::rc::Rc::new(n.into()))),
        // Short → {Short, Int, Long, BigInt}
        (Value::Short(n), SigmaType::SShort) => Ok(Value::Short(n)),
        (Value::Short(n), SigmaType::SInt) => Ok(Value::Int(n as i32)),
        (Value::Short(n), SigmaType::SLong) => Ok(Value::Long(n as i64)),
        (Value::Short(n), SigmaType::SBigInt) => Ok(Value::BigInt(std::rc::Rc::new(n.into()))),
        // Int → {Int, Long, BigInt}
        (Value::Int(n), SigmaType::SInt) => Ok(Value::Int(n)),
        (Value::Int(n), SigmaType::SLong) => Ok(Value::Long(n as i64)),
        (Value::Int(n), SigmaType::SBigInt) => Ok(Value::BigInt(std::rc::Rc::new(n.into()))),
        // Long → {Long, BigInt}
        (Value::Long(n), SigmaType::SLong) => Ok(Value::Long(n)),
        (Value::Long(n), SigmaType::SBigInt) => Ok(Value::BigInt(std::rc::Rc::new(n.into()))),
        // SType.scala:512: VersionContext.current.isV3OrLaterErgoTreeVersion.
        (Value::BigInt(n), SigmaType::SBigInt) if v3_tree => Ok(Value::BigInt(n)),
        // {Byte, Short, Int, Long} → UnsignedBigInt (v6): a negative source
        // rejects (unsigned cannot represent it).
        (Value::Byte(n), SigmaType::SUnsignedBigInt) => to_unsigned_bigint(n.into()),
        (Value::Short(n), SigmaType::SUnsignedBigInt) => to_unsigned_bigint(n.into()),
        (Value::Int(n), SigmaType::SUnsignedBigInt) => to_unsigned_bigint(n.into()),
        (Value::Long(n), SigmaType::SUnsignedBigInt) => to_unsigned_bigint(n.into()),
        // UnsignedBigInt → UnsignedBigInt (identity; the value is already
        // non-negative, so no re-check — mirrors the BigInt identity arm).
        (Value::UnsignedBigInt(n), SigmaType::SUnsignedBigInt) => Ok(Value::UnsignedBigInt(n)),
        (v, _) => Err(EvalError::TypeError {
            expected: "numeric value for Upcast",
            got: format!("{v:?}"),
        }),
    }
}

// 0x7D Downcast — target-directed conversion. Scala SType.scala:407-574 uses
// Math.toIntExact/toShortExact/toByteExact semantics — overflow throws.
// Rust equivalent is TryFrom; out-of-range → EvalError::RuntimeException.
pub(in crate::evaluator) fn eval_downcast(
    input: &Expr,
    tpe: &SigmaType,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_method_cost(cx.cost, numeric_cast_cost(tpe))?;
    let val = cx.eval_expr(input)?;
    match (val, tpe) {
        // SShort.downcast deliberately excludes Byte; SInt/SLong accept
        // narrower sources. Signed and unsigned BigInt are not interchangeable.
        (Value::Byte(n), SigmaType::SInt) => Ok(Value::Int(n.into())),
        (Value::Short(n), SigmaType::SInt) => Ok(Value::Int(n.into())),
        (Value::Byte(n), SigmaType::SLong) => Ok(Value::Long(n.into())),
        (Value::Short(n), SigmaType::SLong) => Ok(Value::Long(n.into())),
        (Value::Int(n), SigmaType::SLong) => Ok(Value::Long(n.into())),
        (Value::Byte(n), SigmaType::SBigInt) => Ok(Value::BigInt(std::rc::Rc::new(n.into()))),
        (Value::Short(n), SigmaType::SBigInt) => Ok(Value::BigInt(std::rc::Rc::new(n.into()))),
        (Value::Int(n), SigmaType::SBigInt) => Ok(Value::BigInt(std::rc::Rc::new(n.into()))),
        (Value::Long(n), SigmaType::SBigInt) => Ok(Value::BigInt(std::rc::Rc::new(n.into()))),
        (Value::BigInt(n), SigmaType::SBigInt) if cx.ctx.is_v3_ergo_tree() => Ok(Value::BigInt(n)),
        (Value::Byte(n), SigmaType::SUnsignedBigInt) => to_unsigned_bigint(n.into()),
        (Value::Short(n), SigmaType::SUnsignedBigInt) => to_unsigned_bigint(n.into()),
        (Value::Int(n), SigmaType::SUnsignedBigInt) => to_unsigned_bigint(n.into()),
        (Value::Long(n), SigmaType::SUnsignedBigInt) => to_unsigned_bigint(n.into()),
        (Value::UnsignedBigInt(n), SigmaType::SUnsignedBigInt) => Ok(Value::UnsignedBigInt(n)),
        // Identity
        (Value::Byte(n), SigmaType::SByte) => Ok(Value::Byte(n)),
        (Value::Short(n), SigmaType::SShort) => Ok(Value::Short(n)),
        (Value::Long(n), SigmaType::SLong) => Ok(Value::Long(n)),
        (Value::Int(n), SigmaType::SInt) => Ok(Value::Int(n)),
        // Long → smaller (exact-fit; overflow throws per Scala SLong.downcast)
        (Value::Long(n), SigmaType::SInt) => i32::try_from(n)
            .map(Value::Int)
            .map_err(|_| EvalError::RuntimeException("Long.toIntExact overflow")),
        (Value::Long(n), SigmaType::SShort) => i16::try_from(n)
            .map(Value::Short)
            .map_err(|_| EvalError::RuntimeException("Long.toShortExact overflow")),
        (Value::Long(n), SigmaType::SByte) => i8::try_from(n)
            .map(Value::Byte)
            .map_err(|_| EvalError::RuntimeException("Long.toByteExact overflow")),
        // Int → smaller
        (Value::Int(n), SigmaType::SShort) => i16::try_from(n)
            .map(Value::Short)
            .map_err(|_| EvalError::RuntimeException("Int.toShortExact overflow")),
        (Value::Int(n), SigmaType::SByte) => i8::try_from(n)
            .map(Value::Byte)
            .map_err(|_| EvalError::RuntimeException("Int.toByteExact overflow")),
        // Short → smaller
        (Value::Short(n), SigmaType::SByte) => i8::try_from(n)
            .map(Value::Byte)
            .map_err(|_| EvalError::RuntimeException("Short.toByteExact overflow")),
        // BigInt → smaller (Scala uses BigInt.toInt/toShort/toByte which
        // throw ArithmeticException on overflow; v3+ VersionContext).
        (Value::BigInt(n) | Value::UnsignedBigInt(n), SigmaType::SLong)
            if cx.ctx.is_v3_ergo_tree() =>
        {
            let v: i64 = (&*n)
                .try_into()
                .map_err(|_| EvalError::RuntimeException("BigInt.toLongExact overflow"))?;
            Ok(Value::Long(v))
        }
        (Value::BigInt(n) | Value::UnsignedBigInt(n), SigmaType::SInt)
            if cx.ctx.is_v3_ergo_tree() =>
        {
            let v: i32 = (&*n)
                .try_into()
                .map_err(|_| EvalError::RuntimeException("BigInt.toIntExact overflow"))?;
            Ok(Value::Int(v))
        }
        (Value::BigInt(n) | Value::UnsignedBigInt(n), SigmaType::SShort)
            if cx.ctx.is_v3_ergo_tree() =>
        {
            let v: i16 = (&*n)
                .try_into()
                .map_err(|_| EvalError::RuntimeException("BigInt.toShortExact overflow"))?;
            Ok(Value::Short(v))
        }
        (Value::BigInt(n) | Value::UnsignedBigInt(n), SigmaType::SByte)
            if cx.ctx.is_v3_ergo_tree() =>
        {
            let v: i8 = (&*n)
                .try_into()
                .map_err(|_| EvalError::RuntimeException("BigInt.toByteExact overflow"))?;
            Ok(Value::Byte(v))
        }
        (v, _) => Err(EvalError::TypeError {
            expected: "numeric value for Downcast",
            got: format!("{v:?}"),
        }),
    }
}
