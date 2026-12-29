//! Arithmetic and byte-array-numeric opcodes:
//!
//! - 0x99 Minus, 0x9A Plus, 0x9C Multiply, 0x9D Divide, 0x9E Modulo —
//!   binary arithmetic. Byte/Short/Int/Long use checked_* for Plus/Minus/
//!   Multiply, matching Scala ExactIntegral (add/subtract/multiply Exact
//!   throw ArithmeticException on overflow). Divide/Modulo use wrapping_div/
//!   wrapping_rem for ALL fixed-width integers, matching Java/Scala `/`/`%`
//!   (MinValue / -1 wraps to MinValue, MinValue % -1 == 0 — no exception,
//!   and no Rust divide-overflow panic; Scala's ExactIntegral does not
//!   override quot/divisionRemainder, so Byte/Short behave like Int/Long).
//!   BigInt Plus/Minus/Multiply enforce the signed-256-bit bound
//!   (CBigInt.* -> toSignedBigIntValueExact, unconditional). BigInt Modulo
//!   follows java.math.BigInteger.mod: a non-positive modulus throws
//!   ("modulus not positive"); for a positive modulus the result is the
//!   non-negative remainder in [0, b). BigInt Divide checks the signed range
//!   for tree version >= 3.
//!   UnsignedBigInt (v6 SUnsignedBigInt, in ArithOp.impls) Plus/Minus/
//!   Multiply enforce the UNSIGNED-256-bit bound (CUnsignedBigInt.* ->
//!   toUnsignedBigIntValueExact, result in [0, 2^256-1] or throw — exact,
//!   not modular: overflow and underflow both throw). UnsignedBigInt Divide
//!   is BigInteger.divide (non-negative operands -> floor); Modulo is
//!   BigInteger.mod (zero modulus throws; result in [0, b)). The ArithOp
//!   cost for UnsignedBigInt is the TypeBasedCost `case _` default (15 for
//!   +/-/*//%, 5 for min/max), since SUnsignedBigInt is not SBigInt.
//! - 0xA1 Min, 0xA2 Max — n-ary numeric reducers.
//! - 0xF0 Negation — unary minus. Fixed-width integers wrap (Scala
//!   ExactNumeric.negate is not exact); BigInt negate enforces the 256-bit
//!   bound.
//! - 0xFF XorOf — XOR-reduce of a Coll[Boolean] -> Boolean
//!   (LogicalTransformerSerializer, one input).
//! - 0x7A LongToByteArray, 0x7B ByteArrayToBigInt, 0x7C ByteArrayToLong
//!   — numeric ↔ byte-array conversions. ByteArrayToBigInt rejects an empty
//!   input and a value outside the signed 256-bit range.
//!
//! Cost-charge sequencing relative to the recursive operand evaluations
//! is preserved exactly (eval-both-then-charge for binary ops; etc.).

use ergo_ser::opcode::Expr;
use num_traits::{Signed, Zero};

use super::super::cost::{add_arith_cost, add_cost, add_cost_per_item};
use super::super::eval_ctx::EvalCtx;
use super::super::types::{EvalError, Value};
use super::cast::numeric_operation_operands;

/// Scala `Extensions.fitsIn256Bits` = `bitLength() <= 255`, i.e. the value
/// fits a signed 256-bit two's-complement representation: `x ∈ [-2^255,
/// 2^255-1]`. The boundaries `-2^255` (bitLength 255) and `2^255-1` are
/// accepted; `2^255` and `-2^255-1` are not. `CBigInt.add/subtract/multiply
/// /negate` route their result through `toSignedBigIntValueExact`
/// (UNCONDITIONAL — not ErgoTree-version gated; the only v3-gated 256 check
/// is the separate `CBigInt` constructor guard), and `byteArrayToBigInt`
/// uses the same bound. We check the value range directly rather than a bit
/// count because `num_bigint::BigInt::bits()` returns the magnitude width
/// and would wrongly reject `-2^255`.
pub(super) fn fits_in_256_bits(x: &num_bigint::BigInt) -> bool {
    let two_pow_255 = num_bigint::BigInt::from(1) << 255u32;
    let min = -&two_pow_255;
    x >= &min && x < &two_pow_255
}

/// Scala `Extensions.toUnsignedBigIntValueExact` accepts `x` iff
/// `x.compareTo(ZERO) >= 0 && x.bitLength() <= 256`, i.e. `x ∈ [0, 2^256-1]`.
/// `CUnsignedBigInt.{add,subtract,multiply}` route their BigInteger result
/// through this check (UNCONDITIONAL — it is exact, not modular: an overflow
/// past `2^256-1` or an underflow below `0` throws `ArithmeticException`).
/// `num_bigint::BigInt::bits()` returns the magnitude bit-width, which equals
/// `BigInteger.bitLength()` for non-negative values (and the sign check
/// rejects negatives before it matters), so `x >= 0 && bits() <= 256` is the
/// faithful port.
fn fits_in_unsigned_256_bits(x: &num_bigint::BigInt) -> bool {
    x.sign() != num_bigint::Sign::Minus && x.bits() <= 256
}

// 0x99 Minus
pub(in crate::evaluator) fn eval_minus(
    left: &Expr,
    right: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let l = cx.eval_expr(left)?;
    let r = cx.eval_expr(right)?;
    let (l, r) = numeric_operation_operands(left, right, l, r, cx, |cost, big| {
        add_arith_cost(cost, 0x99, big)
    })?;
    match (l, r) {
        (Value::Byte(a), Value::Byte(b)) => a
            .checked_sub(b)
            .map(Value::Byte)
            .ok_or(EvalError::RuntimeException("Byte.- overflow")),
        (Value::Short(a), Value::Short(b)) => a
            .checked_sub(b)
            .map(Value::Short)
            .ok_or(EvalError::RuntimeException("Short.- overflow")),
        (Value::Int(a), Value::Int(b)) => a
            .checked_sub(b)
            .map(Value::Int)
            .ok_or(EvalError::RuntimeException("Int.- overflow")),
        (Value::Long(a), Value::Long(b)) => a
            .checked_sub(b)
            .map(Value::Long)
            .ok_or(EvalError::RuntimeException("Long.- overflow")),
        (Value::BigInt(a), Value::BigInt(b)) => {
            let r = &*a - &*b;
            if fits_in_256_bits(&r) {
                Ok(Value::BigInt(r.into()))
            } else {
                Err(EvalError::RuntimeException("BigInt.- out of 256-bit range"))
            }
        }
        // CUnsignedBigInt.subtract -> toUnsignedBigIntValueExact: underflow
        // (a < b -> negative) throws, exactly like the signed-BigInt bound.
        (Value::UnsignedBigInt(a), Value::UnsignedBigInt(b)) => {
            let r = &*a - &*b;
            if fits_in_unsigned_256_bits(&r) {
                Ok(Value::UnsignedBigInt(r.into()))
            } else {
                Err(EvalError::RuntimeException(
                    "UnsignedBigInt.- out of [0, 2^256) range",
                ))
            }
        }
        (l, r) => Err(EvalError::TypeError {
            expected: "matching numeric types for Minus",
            got: format!("{l:?}, {r:?}"),
        }),
    }
}

// 0x9A Plus
pub(in crate::evaluator) fn eval_plus(
    left: &Expr,
    right: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let l = cx.eval_expr(left)?;
    let r = cx.eval_expr(right)?;
    let (l, r) = numeric_operation_operands(left, right, l, r, cx, |cost, big| {
        add_arith_cost(cost, 0x9A, big)
    })?;
    match (l, r) {
        (Value::Byte(a), Value::Byte(b)) => a
            .checked_add(b)
            .map(Value::Byte)
            .ok_or(EvalError::RuntimeException("Byte.+ overflow")),
        (Value::Short(a), Value::Short(b)) => a
            .checked_add(b)
            .map(Value::Short)
            .ok_or(EvalError::RuntimeException("Short.+ overflow")),
        (Value::Int(a), Value::Int(b)) => a
            .checked_add(b)
            .map(Value::Int)
            .ok_or(EvalError::RuntimeException("Int.+ overflow")),
        (Value::Long(a), Value::Long(b)) => a
            .checked_add(b)
            .map(Value::Long)
            .ok_or(EvalError::RuntimeException("Long.+ overflow")),
        (Value::BigInt(a), Value::BigInt(b)) => {
            let r = &*a + &*b;
            if fits_in_256_bits(&r) {
                Ok(Value::BigInt(r.into()))
            } else {
                Err(EvalError::RuntimeException("BigInt.+ out of 256-bit range"))
            }
        }
        // CUnsignedBigInt.add -> toUnsignedBigIntValueExact: overflow past
        // 2^256-1 throws (exact, not modular wrapping).
        (Value::UnsignedBigInt(a), Value::UnsignedBigInt(b)) => {
            let r = &*a + &*b;
            if fits_in_unsigned_256_bits(&r) {
                Ok(Value::UnsignedBigInt(r.into()))
            } else {
                Err(EvalError::RuntimeException(
                    "UnsignedBigInt.+ out of [0, 2^256) range",
                ))
            }
        }
        (l, r) => Err(EvalError::TypeError {
            expected: "matching numeric types for Plus",
            got: format!("{l:?}, {r:?}"),
        }),
    }
}

// 0x9C Multiply
pub(in crate::evaluator) fn eval_multiply(
    left: &Expr,
    right: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let l = cx.eval_expr(left)?;
    let r = cx.eval_expr(right)?;
    let (l, r) = numeric_operation_operands(left, right, l, r, cx, |cost, big| {
        add_arith_cost(cost, 0x9C, big)
    })?;
    match (l, r) {
        (Value::Byte(a), Value::Byte(b)) => a
            .checked_mul(b)
            .map(Value::Byte)
            .ok_or(EvalError::RuntimeException("Byte.* overflow")),
        (Value::Short(a), Value::Short(b)) => a
            .checked_mul(b)
            .map(Value::Short)
            .ok_or(EvalError::RuntimeException("Short.* overflow")),
        (Value::Int(a), Value::Int(b)) => a
            .checked_mul(b)
            .map(Value::Int)
            .ok_or(EvalError::RuntimeException("Int.* overflow")),
        (Value::Long(a), Value::Long(b)) => a
            .checked_mul(b)
            .map(Value::Long)
            .ok_or(EvalError::RuntimeException("Long.* overflow")),
        (Value::BigInt(a), Value::BigInt(b)) => {
            let r = &*a * &*b;
            if fits_in_256_bits(&r) {
                Ok(Value::BigInt(r.into()))
            } else {
                Err(EvalError::RuntimeException("BigInt.* out of 256-bit range"))
            }
        }
        // CUnsignedBigInt.multiply -> toUnsignedBigIntValueExact: overflow
        // past 2^256-1 throws (exact, not modular wrapping).
        (Value::UnsignedBigInt(a), Value::UnsignedBigInt(b)) => {
            let r = &*a * &*b;
            if fits_in_unsigned_256_bits(&r) {
                Ok(Value::UnsignedBigInt(r.into()))
            } else {
                Err(EvalError::RuntimeException(
                    "UnsignedBigInt.* out of [0, 2^256) range",
                ))
            }
        }
        (l, r) => Err(EvalError::TypeError {
            expected: "matching numeric types for Multiply",
            got: format!("{l:?}, {r:?}"),
        }),
    }
}

// 0x9D Division
pub(in crate::evaluator) fn eval_division(
    left: &Expr,
    right: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let l = cx.eval_expr(left)?;
    let r = cx.eval_expr(right)?;
    let (l, r) = numeric_operation_operands(left, right, l, r, cx, |cost, big| {
        add_arith_cost(cost, 0x9D, big)
    })?;
    match (l, r) {
        // Zero divisor is a runtime arithmetic error (Scala/Java throw
        // ArithmeticException), not a type error — surfaced as
        // RuntimeException. Handled explicitly so the wrapping divide arms
        // below never see a zero divisor.
        (Value::Byte(_), Value::Byte(0)) => {
            Err(EvalError::RuntimeException("Byte./ divide by zero"))
        }
        (Value::Short(_), Value::Short(0)) => {
            Err(EvalError::RuntimeException("Short./ divide by zero"))
        }
        (Value::Int(_), Value::Int(0)) => Err(EvalError::RuntimeException("Int./ divide by zero")),
        (Value::Long(_), Value::Long(0)) => {
            Err(EvalError::RuntimeException("Long./ divide by zero"))
        }
        (Value::BigInt(_), Value::BigInt(ref b)) if b.is_zero() => {
            Err(EvalError::RuntimeException("BigInt./ divide by zero"))
        }
        (Value::UnsignedBigInt(_), Value::UnsignedBigInt(ref b)) if b.is_zero() => Err(
            EvalError::RuntimeException("UnsignedBigInt./ divide by zero"),
        ),
        // wrapping_div matches Java/Scala integer `/`: MinValue / -1 wraps
        // to MinValue (no exception) for ALL fixed-width types. Scala's
        // ExactIntegral does not override quot, so it delegates to plain
        // Numeric.quot (promote to wider, divide, truncate back) — Byte/Short
        // behave the same as Int/Long here. Divisor is non-zero (zero handled
        // above), so wrapping_div only differs from native `/` on MIN/-1.
        (Value::Byte(a), Value::Byte(b)) => Ok(Value::Byte(a.wrapping_div(b))),
        (Value::Short(a), Value::Short(b)) => Ok(Value::Short(a.wrapping_div(b))),
        (Value::Int(a), Value::Int(b)) => Ok(Value::Int(a.wrapping_div(b))),
        (Value::Long(a), Value::Long(b)) => Ok(Value::Long(a.wrapping_div(b))),
        (Value::BigInt(a), Value::BigInt(b)) => {
            let result = &*a / &*b;
            // CBigInt.scala:18,45: VersionContext.current.isV3OrLaterErgoTreeVersion
            // gates the constructor's signed-range check after divide.
            if cx.ctx.is_v3_ergo_tree() && !fits_in_256_bits(&result) {
                Err(EvalError::RuntimeException("BigInt./ out of 256-bit range"))
            } else {
                Ok(Value::BigInt(result.into()))
            }
        }
        // CUnsignedBigInt.divide = BigInteger.divide (truncating toward zero;
        // both operands non-negative, so this is floor division). Divisor is
        // non-zero (zero handled above). Result <= dividend, so it stays in
        // range — no exact check needed.
        (Value::UnsignedBigInt(a), Value::UnsignedBigInt(b)) => {
            Ok(Value::UnsignedBigInt((&*a / &*b).into()))
        }
        (l, r) => Err(EvalError::TypeError {
            expected: "matching numeric types for Division",
            got: format!("{l:?}, {r:?}"),
        }),
    }
}

// 0x9E Modulo
pub(in crate::evaluator) fn eval_modulo(
    left: &Expr,
    right: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let l = cx.eval_expr(left)?;
    let r = cx.eval_expr(right)?;
    let (l, r) = numeric_operation_operands(left, right, l, r, cx, |cost, big| {
        add_arith_cost(cost, 0x9E, big)
    })?;
    match (l, r) {
        // Zero divisor is a runtime arithmetic error (Scala/Java throw
        // ArithmeticException), not a type error. Handled explicitly so the
        // wrapping remainder arms below never see a zero divisor. (BigInt %
        // 0 is caught by the non-positive-modulus check in its arm instead.)
        (Value::Byte(_), Value::Byte(0)) => {
            Err(EvalError::RuntimeException("Byte.% divide by zero"))
        }
        (Value::Short(_), Value::Short(0)) => {
            Err(EvalError::RuntimeException("Short.% divide by zero"))
        }
        (Value::Int(_), Value::Int(0)) => Err(EvalError::RuntimeException("Int.% divide by zero")),
        (Value::Long(_), Value::Long(0)) => {
            Err(EvalError::RuntimeException("Long.% divide by zero"))
        }
        // wrapping_rem matches Java/Scala `%`: MinValue % -1 == 0 (no
        // exception) for ALL fixed-width types (ExactIntegral does not
        // override divisionRemainder; it delegates to plain Numeric.rem).
        // Divisor is non-zero here (zero handled above).
        (Value::Byte(a), Value::Byte(b)) => Ok(Value::Byte(a.wrapping_rem(b))),
        (Value::Short(a), Value::Short(b)) => Ok(Value::Short(a.wrapping_rem(b))),
        (Value::Int(a), Value::Int(b)) => Ok(Value::Int(a.wrapping_rem(b))),
        (Value::Long(a), Value::Long(b)) => Ok(Value::Long(a.wrapping_rem(b))),
        // Scala's `%` on BigInt uses java.math.BigInteger.mod(): it THROWS
        // ("modulus not positive") for any non-positive modulus (b <= 0,
        // including b == 0), and for b > 0 returns the NON-NEGATIVE remainder
        // in [0, b) regardless of the dividend's sign (floored mod, not the
        // truncated/sign-of-dividend remainder). No 256-bit check applies.
        (Value::BigInt(a), Value::BigInt(ref b)) => {
            if !b.is_positive() {
                return Err(EvalError::RuntimeException("BigInt.% modulus not positive"));
            }
            let r = &*a % &**b;
            if r.sign() == num_bigint::Sign::Minus {
                Ok(Value::BigInt((r + &**b).into()))
            } else {
                Ok(Value::BigInt(r.into()))
            }
        }
        // CUnsignedBigInt.mod = java.math.BigInteger.mod: a non-positive
        // modulus throws ("modulus not positive"). An UnsignedBigInt is
        // always >= 0, so non-positive ⟺ zero. The dividend is also >= 0, so
        // the remainder is already the non-negative value in [0, b).
        (Value::UnsignedBigInt(a), Value::UnsignedBigInt(ref b)) => {
            if !b.is_positive() {
                return Err(EvalError::RuntimeException(
                    "UnsignedBigInt.% modulus not positive",
                ));
            }
            Ok(Value::UnsignedBigInt((&*a % &**b).into()))
        }
        (l, r) => Err(EvalError::TypeError {
            expected: "matching numeric types for Modulo (non-zero divisor)",
            got: format!("{l:?}, {r:?}"),
        }),
    }
}

// 0xA1 Min
pub(in crate::evaluator) fn eval_min(
    left: &Expr,
    right: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let l = cx.eval_expr(left)?;
    let r = cx.eval_expr(right)?;
    let (l, r) = numeric_operation_operands(left, right, l, r, cx, |cost, big| {
        add_arith_cost(cost, 0xA1, big)
    })?;
    match (l, r) {
        (Value::Byte(a), Value::Byte(b)) => Ok(Value::Byte(a.min(b))),
        (Value::Short(a), Value::Short(b)) => Ok(Value::Short(a.min(b))),
        (Value::Int(a), Value::Int(b)) => Ok(Value::Int(a.min(b))),
        (Value::Long(a), Value::Long(b)) => Ok(Value::Long(a.min(b))),
        (Value::BigInt(a), Value::BigInt(b)) => Ok(Value::BigInt(a.min(b))),
        (Value::UnsignedBigInt(a), Value::UnsignedBigInt(b)) => Ok(Value::UnsignedBigInt(a.min(b))),
        (l, r) => Err(EvalError::TypeError {
            expected: "matching numeric types for Min",
            got: format!("{l:?}, {r:?}"),
        }),
    }
}

// 0xA2 Max
pub(in crate::evaluator) fn eval_max(
    left: &Expr,
    right: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let l = cx.eval_expr(left)?;
    let r = cx.eval_expr(right)?;
    let (l, r) = numeric_operation_operands(left, right, l, r, cx, |cost, big| {
        add_arith_cost(cost, 0xA2, big)
    })?;
    match (l, r) {
        (Value::Byte(a), Value::Byte(b)) => Ok(Value::Byte(a.max(b))),
        (Value::Short(a), Value::Short(b)) => Ok(Value::Short(a.max(b))),
        (Value::Int(a), Value::Int(b)) => Ok(Value::Int(a.max(b))),
        (Value::Long(a), Value::Long(b)) => Ok(Value::Long(a.max(b))),
        (Value::BigInt(a), Value::BigInt(b)) => Ok(Value::BigInt(a.max(b))),
        (Value::UnsignedBigInt(a), Value::UnsignedBigInt(b)) => Ok(Value::UnsignedBigInt(a.max(b))),
        (l, r) => Err(EvalError::TypeError {
            expected: "matching numeric types for Max",
            got: format!("{l:?}, {r:?}"),
        }),
    }
}

// 0xF0 Negation — unary minus. All fixed-width integers WRAP: Scala routes
// negate through ExactNumeric.negate = plain scala.math.Numeric.negate,
// which is NOT exact (unlike plus/minus/times). So -Byte.MinValue =
// Byte.MinValue, -Short.MinValue = Short.MinValue, etc. — no throw. BigInt
// negate enforces the signed-256-bit bound (CBigInt.negate =
// wrappedValue.negate().toSignedBigIntValueExact), so -(-2^255) = 2^255
// overflows and throws.
pub(in crate::evaluator) fn eval_negation(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xF0)?;
    let val = cx.eval_expr(inner)?;
    super::cast::check_negation_operand(inner, &val, cx.ctx.is_v3_ergo_tree())?;
    match val {
        Value::Byte(n) => Ok(Value::Byte(n.wrapping_neg())),
        Value::Short(n) => Ok(Value::Short(n.wrapping_neg())),
        Value::Int(n) => Ok(Value::Int(n.wrapping_neg())),
        Value::Long(n) => Ok(Value::Long(n.wrapping_neg())),
        Value::BigInt(n) => {
            let r = -&*n;
            if fits_in_256_bits(&r) {
                Ok(Value::BigInt(r.into()))
            } else {
                Err(EvalError::RuntimeException(
                    "BigInt negate out of 256-bit range",
                ))
            }
        }
        _ => Err(EvalError::TypeError {
            expected: "numeric type for Negation",
            got: format!("{val:?}"),
        }),
    }
}

// 0xFF XorOf(Coll[Boolean]) -> Boolean — XOR-reduce a collection of
// booleans. Scala `sigma.ast.XorOf` is a `LogicalTransformerCompanion`
// (one input, `Value[SCollection[SBoolean]]`). Element-wise byte XOR
// belongs to 0x9B `Xor`, not here. Cost: PerItem(20, 5, 32) over the
// collection length, matching `XorOf$.costKind`.
pub(in crate::evaluator) fn eval_xor_of(
    input: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let v = cx.eval_expr(input)?;
    match v {
        Value::CollBool(bs) => {
            add_cost_per_item(cx.cost, 0xFF, bs.len() as u32)?;
            // CSigmaDslBuilder.scala:117: VersionContext.current.isJitActivated
            // (activation >= 2); the historical rule is distinct.length == 2.
            let result = if (cx.ctx.activated_script_version as i8) >= 2 {
                bs.iter().fold(false, |acc, b| acc ^ b)
            } else {
                bs.contains(&true) && bs.contains(&false)
            };
            Ok(Value::Bool(result))
        }
        // Any other collection, including a non-pair tuple (a `Coll[Any]` at
        // run time). The JIT fold unboxes every item to Boolean; the
        // historical rule (`toArray.distinct.length == 2`) never casts.
        other => {
            let shown = format!("{other:?}");
            let (_, items) = crate::evaluator::helpers::collection_to_values(other, cx.ctx)
                .map_err(|_| EvalError::TypeError {
                    expected: "Coll[Boolean] for XorOf",
                    got: shown,
                })?;
            add_cost_per_item(cx.cost, 0xFF, items.len() as u32)?;
            if (cx.ctx.activated_script_version as i8) >= 2 {
                let mut res = false;
                for item in &items {
                    match item {
                        Value::Bool(b) => res ^= *b,
                        other => {
                            return Err(EvalError::TypeError {
                                expected: "Boolean collection item for XorOf",
                                got: format!("{other:?}"),
                            })
                        }
                    }
                }
                Ok(Value::Bool(res))
            } else {
                let mut distinct: Vec<&Value> = Vec::new();
                for item in &items {
                    if !distinct.contains(&item) {
                        distinct.push(item);
                        // A third distinct value settles the answer.
                        if distinct.len() > 2 {
                            break;
                        }
                    }
                }
                Ok(Value::Bool(distinct.len() == 2))
            }
        }
    }
}

// 0x7A LongToByteArray
pub(in crate::evaluator) fn eval_long_to_byte_array(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0x7A)?;
    match cx.eval_expr(inner)? {
        Value::Long(v) => Ok(Value::CollBytes(v.to_be_bytes().to_vec().into())),
        other => Err(EvalError::TypeError {
            expected: "Long for LongToByteArray",
            got: format!("{other:?}"),
        }),
    }
}

// 0x7B ByteArrayToBigInt
pub(in crate::evaluator) fn eval_byte_array_to_big_int(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0x7B)?;
    match cx.eval_expr(inner)? {
        Value::CollBytes(bytes) => {
            // Scala: `new BigInteger(bytes.toArray).toSignedBigIntValueExact`.
            // An empty array makes the java BigInteger constructor throw
            // (NumberFormatException "Zero length BigInteger"); a value
            // outside the signed 256-bit range makes toSignedBigIntValueExact
            // throw. The decode is SIGNED big-endian (matches from_signed_
            // bytes_be), so 0x80 ++ 0*31 = -2^255 is accepted.
            if bytes.is_empty() {
                return Err(EvalError::RuntimeException(
                    "byteArrayToBigInt: empty input (zero-length BigInteger)",
                ));
            }
            // In a value of that range, all bytes before the last 32 repeat its
            // sign.
            let (head, tail) = bytes.split_at(bytes.len().saturating_sub(32));
            let sign = if tail[0] & 0x80 == 0 { 0 } else { 0xff };
            let repeats = |chunk: &[u8]| chunk.iter().fold(0, |all, b| all | (b ^ sign)) == 0;
            if !head.chunks(1024).all(repeats) {
                return Err(EvalError::RuntimeException(
                    "byteArrayToBigInt: out of 256-bit range",
                ));
            }
            let v = num_bigint::BigInt::from_signed_bytes_be(tail);
            Ok(Value::BigInt(v.into()))
        }
        other => Err(EvalError::TypeError {
            expected: "Coll[Byte] for ByteArrayToBigInt",
            got: format!("{other:?}"),
        }),
    }
}

// 0x7C ByteArrayToLong
pub(in crate::evaluator) fn eval_byte_array_to_long(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0x7C)?;
    match cx.eval_expr(inner)? {
        Value::CollBytes(bytes) if bytes.len() >= 8 => {
            let arr: [u8; 8] = bytes[..8].try_into().unwrap();
            Ok(Value::Long(i64::from_be_bytes(arr)))
        }
        Value::CollBytes(bytes) => Err(EvalError::TypeError {
            expected: "Coll[Byte] with at least 8 bytes",
            got: format!("Coll[Byte] with {} bytes", bytes.len()),
        }),
        other => Err(EvalError::TypeError {
            expected: "Coll[Byte] for ByteArrayToLong",
            got: format!("{other:?}"),
        }),
    }
}
