//! Sigma-protocol and crypto opcodes:
//!
//! - 0xCD ProveDlog          — `GroupElement → SigmaProp(ProveDlog)`
//! - 0xCE ProveDhTuple       — four GroupElements → DHT sigma proposition
//! - 0xEE DecodePoint        — first 33 bytes of a Coll[Byte] → GroupElement
//! - 0xCB CalcBlake2b256     — Coll[Byte] / Coll[Int] → Coll[Byte] hash
//! - 0xCC CalcSha256         — Coll[Byte] / Coll[Int] → Coll[Byte] hash
//! - 0x9F Exponentiate       — `GroupElement ** BigInt` (EC scalar mul)
//! - 0xA0 MultiplyGroup      — `GroupElement * GroupElement` (EC point add)
//! - 0xF4 BinXor             — strict eager Boolean XOR (Fixed(20) cost)
//! - 0x9B Xor                — element-wise Coll[Byte] XOR (PerItem on shorter)
//! - 0xD0 SigmaPropBytes     — `SigmaProp` → ErgoTree-wrapped Coll[Byte]
//!
//! Plus `decode_group_element` — the EC-decode helper used by both
//! Exponentiate (0x9F) and MultiplyGroup (0xA0). The helper stays
//! cost-free (cost is charged in the calling arms) and preserves both
//! the `bytes[0] == 0x00 → IDENTITY` shortcut and the exact
//! `EvalError::TypeError` messages from the original arm bodies.

use std::sync::Arc;

use ergo_primitives::group_element::GroupElement;
use ergo_ser::opcode::Expr;
use ergo_ser::sigma_type::SigmaType;
use ergo_ser::sigma_value::{SigmaBoolean, SigmaChildren, SigmaValue};

use super::super::cost::{add_cost, add_cost_per_item};
use super::super::dispatch::TraceEntry;
use super::super::eval_ctx::EvalCtx;
use super::super::helpers::{
    count_sigma_nodes, fast_element, fast_len, trace_val, unpack_collection,
};
use super::super::types::{check_sigma_limits, EvalError, Value};

// EC point decode used by both Exponentiate (0x9F) and MultiplyGroup
// (0xA0). Cost-free; cost stays in the calling arms. Preserves the
// `bytes[0] == 0x00 → IDENTITY` shortcut and exact `TypeError` messages
// from the original closure. The lead rule is the wire reader's
// (`is_decodable_lead`): `05‖x` is refused like Scala's
// `GroupElementSerializer`, not read as the even-y point (#683).
pub(super) fn decode_group_element(bytes: &[u8; 33]) -> Result<k256::ProjectivePoint, EvalError> {
    if !ergo_primitives::group_element::is_decodable_lead(bytes[0]) {
        return Err(EvalError::TypeError {
            expected: "valid SEC1 point",
            got: "invalid encoding".into(),
        });
    }
    ergo_crypto::group_element::decode_point(bytes).ok_or_else(|| EvalError::TypeError {
        expected: "valid curve point",
        got: "not on curve".into(),
    })
}

// 0xCD ProveDlog(group_element)
pub(in crate::evaluator) fn eval_prove_dlog(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xCD)?;
    let val = cx.eval_expr(inner)?;
    match val {
        Value::GroupElement(pk) => Ok(Value::SigmaProp(
            SigmaBoolean::ProveDlog(GroupElement::from_bytes(pk)).into(),
        )),
        _ => Err(EvalError::TypeError {
            expected: "GroupElement",
            got: format!("{val:?}"),
        }),
    }
}

// 0xCE ProveDhTuple(g, h, u, v)
pub(in crate::evaluator) fn eval_prove_dh_tuple(
    g_expr: &Expr,
    h_expr: &Expr,
    u_expr: &Expr,
    v_expr: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xCE)?;
    let g_val = cx.eval_expr(g_expr)?;
    let h_val = cx.eval_expr(h_expr)?;
    let u_val = cx.eval_expr(u_expr)?;
    let v_val = cx.eval_expr(v_expr)?;
    match (g_val, h_val, u_val, v_val) {
        (
            Value::GroupElement(g),
            Value::GroupElement(h),
            Value::GroupElement(u),
            Value::GroupElement(v),
        ) => Ok(Value::SigmaProp(
            SigmaBoolean::ProveDHTuple {
                g: GroupElement::from_bytes(g),
                h: GroupElement::from_bytes(h),
                u: GroupElement::from_bytes(u),
                v: GroupElement::from_bytes(v),
            }
            .into(),
        )),
        (g, h, u, v) => Err(EvalError::TypeError {
            expected: "4 GroupElements for ProveDHTuple",
            got: format!("{g:?}, {h:?}, {u:?}, {v:?}"),
        }),
    }
}

// 0xEE DecodePoint — first 33 bytes of a Coll[Byte] → GroupElement.
// Scala `GroupElementSerializer.parse` reads exactly 33 bytes from the front
// (trailing data ignored) and then VALIDATES on the curve:
//   - `encoded(0) == 0` → `CryptoContext.default.infinity` (the canonical
//     identity), whose encoding is 33 zero bytes — any trailing X bytes are
//     discarded.
//   - otherwise → `decodePoint(encoded)` (BouncyCastle on the JVM oracle),
//     which REJECTS off-curve points, wrong prefixes, and non-square X.
// Our prior code copied the raw 33 bytes with no validation (accept-invalid
// for off-curve inputs, and raw bytes — not 33 zeros — for zero-lead inputs).
/// Canonicalize + validate a 33-byte SEC1 GroupElement encoding, mirroring
/// Scala `GroupElementSerializer.parse` (the same rule `decodePoint` applies):
///   - leading `0x00` ⇒ the canonical identity (33 zero bytes); any non-zero
///     trailing bytes are discarded (`CryptoContext.default.infinity`);
///   - otherwise ⇒ decode on-curve (k256, == the JVM's BouncyCastle SEC1
///     validation), rejecting off-curve points / bad prefixes / non-square X.
///     Only `0x02`/`0x03` leads decode; `0x05` is refused although k256's
///     SEC1 parser alone would accept it. A valid `0x02`/`0x03` compressed
///     point is already its own canonical form.
///
/// Applied wherever a `GroupElement` VALUE is materialized from wire/register
/// bytes, so a garbage-identity encoding compares/encodes as the canonical
/// identity and an off-curve encoding errors — not just inside `decodePoint`.
pub(in crate::evaluator) fn canonicalize_group_element(
    bytes: [u8; 33],
) -> Result<[u8; 33], EvalError> {
    if bytes[0] == 0x00 {
        Ok([0u8; 33])
    } else {
        decode_group_element(&bytes)?;
        Ok(bytes)
    }
}

pub(in crate::evaluator) fn eval_decode_point(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xEE)?;
    let val = cx.eval_expr(inner)?;
    match val {
        Value::CollBytes(b) if b.len() >= 33 => {
            let mut arr = [0u8; 33];
            arr.copy_from_slice(&b[..33]);
            Ok(Value::GroupElement(canonicalize_group_element(arr)?))
        }
        _ => Err(EvalError::TypeError {
            expected: "Coll[Byte] of length >= 33",
            got: format!("{val:?}"),
        }),
    }
}

// 0xCB CalcBlake2b256 — the reference casts the input array to Array[Byte].
// Preserve the runtime byte carrier check even for wire trees with other types.
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/data/CSigmaDslBuilder.scala#L153-L160
pub(in crate::evaluator) fn eval_calc_blake2b256(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let val = cx.eval_expr(inner)?;
    let bytes = match val {
        Value::CollBytes(b) => b,
        _ => {
            return Err(EvalError::TypeError {
                expected: "Coll[Byte] for CalcBlake2b256",
                got: format!("{val:?}"),
            })
        }
    };
    add_cost_per_item(cx.cost, 0xCB, bytes.len() as u32)?;
    let hash = ergo_primitives::digest::blake2b256(&bytes);
    Ok(Value::CollBytes(hash.as_bytes().to_vec().into()))
}

// 0xCC CalcSha256 — the same runtime Array[Byte] requirement as blake2b256.
pub(in crate::evaluator) fn eval_calc_sha256(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let val = cx.eval_expr(inner)?;
    let bytes = match val {
        Value::CollBytes(b) => b,
        _ => {
            return Err(EvalError::TypeError {
                expected: "Coll[Byte] for CalcSha256",
                got: format!("{val:?}"),
            })
        }
    };
    add_cost_per_item(cx.cost, 0xCC, bytes.len() as u32)?;
    use sha2::Digest;
    let hash = sha2::Sha256::digest(&bytes);
    Ok(Value::CollBytes(hash.to_vec().into()))
}

// 0x9F Exponentiate — `GroupElement ** BigInt` (EC scalar multiplication).
// Scalar reduction follows Scala/BouncyCastle: exp.mod(group_order)
// using Euclidean (always non-negative) remainder.
pub(in crate::evaluator) fn eval_exponentiate(
    left: &Expr,
    right: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0x9F)?;
    let lv = cx.eval_expr(left)?;
    let rv = cx.eval_expr(right)?;
    exponentiate(lv, rv)
}

/// Shared signed exponentiation for the opcode and SGroupElement.exp.
pub(in crate::evaluator) fn exponentiate(lv: Value, rv: Value) -> Result<Value, EvalError> {
    crate::policy::spend(5_000)?;
    match (lv, rv) {
        (Value::GroupElement(ge_bytes), Value::BigInt(exp)) => {
            use k256::elliptic_curve::group::GroupEncoding;
            use k256::elliptic_curve::ops::Reduce;
            use k256::Scalar;

            let point = decode_group_element(&ge_bytes)?;

            // Convert BigInt to scalar (mod group order).
            // Scala/BouncyCastle: bigInteger.mod(groupOrder) then use as scalar.
            // Must handle: negative values, values > group order, values > 256 bits.
            let group_order = num_bigint::BigInt::parse_bytes(
                b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
                16,
            )
            .unwrap();

            // Euclidean mod: always non-negative
            let exp_mod = ((&*exp % &group_order) + &group_order) % &group_order;
            let (_, mod_bytes) = exp_mod.to_bytes_be();

            let mut scalar_bytes = [0u8; 32];
            let len = mod_bytes.len().min(32);
            scalar_bytes[32 - len..]
                .copy_from_slice(&mod_bytes[mod_bytes.len().saturating_sub(32)..]);

            let wide = k256::U256::from_be_slice(&scalar_bytes);
            let scalar = Scalar::reduce(&wide);

            let result = point * scalar;
            let result_bytes = result.to_bytes();
            let mut out = [0u8; 33];
            out.copy_from_slice(&result_bytes);
            Ok(Value::GroupElement(out))
        }
        (l, r) => Err(EvalError::TypeError {
            expected: "(GroupElement, BigInt) for Exponentiate",
            got: format!("{l:?}, {r:?}"),
        }),
    }
}

// 0xA0 MultiplyGroup — `GroupElement * GroupElement` (EC point addition).
pub(in crate::evaluator) fn eval_multiply_group(
    left: &Expr,
    right: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost(cx.cost, 0xA0)?;
    let lv = cx.eval_expr(left)?;
    let rv = cx.eval_expr(right)?;
    multiply_group(lv, rv)
}

// Arithmetic is shared with reflected GroupElement.multiply; each caller
// charges its own opcode or method cost.
pub(in crate::evaluator) fn multiply_group(lv: Value, rv: Value) -> Result<Value, EvalError> {
    crate::policy::spend(500)?;
    match (lv, rv) {
        (Value::GroupElement(a_bytes), Value::GroupElement(b_bytes)) => {
            use k256::elliptic_curve::group::GroupEncoding;
            let a = decode_group_element(&a_bytes)?;
            let b = decode_group_element(&b_bytes)?;
            let result = a + b;
            let result_bytes = result.to_bytes();
            let mut out = [0u8; 33];
            out.copy_from_slice(&result_bytes);
            Ok(Value::GroupElement(out))
        }
        (l, r) => Err(EvalError::TypeError {
            expected: "(GroupElement, GroupElement) for MultiplyGroup",
            got: format!("{l:?}, {r:?}"),
        }),
    }
}

// 0xF4 BinXor — Boolean XOR. trees.scala:1284-1302. Fixed(20) cost,
// strict eager evaluation of both operands (matches Scala `^`).
pub(in crate::evaluator) fn eval_bin_xor_bool(
    left: &Expr,
    right: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let l = cx.eval_expr(left)?;
    let r = cx.eval_expr(right)?;
    add_cost(cx.cost, 0xF4)?;
    match (l, r) {
        (Value::Bool(a), Value::Bool(b)) => Ok(Value::Bool(a ^ b)),
        (l, r) => Err(EvalError::TypeError {
            expected: "(Boolean, Boolean) for BinXor",
            got: format!("{l:?}, {r:?}"),
        }),
    }
}

// 0x9B Xor (byte-array) — trees.scala:1001-1026. Element-wise XOR over
// Coll[Byte]. Scala impl `left.zip(right).map(l ^ r)` truncates to the
// shorter length; mismatched lengths are allowed. Cost is per-item on
// `min(ls.length, rs.length)` via PerItemCost(10, 2, 128).
pub(in crate::evaluator) fn eval_xor(
    left: &Expr,
    right: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let l = cx.eval_expr(left)?;
    let r = cx.eval_expr(right)?;
    xor_collections(l, r, cx)
}

/// `Colls.xor` with its charge, for the operation and `Global.xor`.
pub(in crate::evaluator) fn xor_collections(
    left: Value,
    right: Value,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    match (left, right) {
        (Value::CollBytes(a), Value::CollBytes(b)) => {
            let n = a.len().min(b.len());
            add_cost_per_item(cx.cost, 0x9B, n as u32)?;
            check_pre_jit_xor_lengths(a.len(), b.len(), cx)?;
            let out: Vec<u8> = a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect();
            Ok(Value::CollBytes(out.into()))
        }
        // Any two collections are zipped; each pair of items the zip reaches
        // is unboxed to Byte, and items past the shorter side are not read.
        (l, r)
            if crate::evaluator::helpers::is_coll_value(&l)
                && crate::evaluator::helpers::is_coll_value(&r) =>
        {
            let (len_l, len_r) = (
                super::super::cost::collection_len(&l, cx.ctx),
                super::super::cost::collection_len(&r, cx.ctx),
            );
            let n = len_l.min(len_r);
            add_cost_per_item(cx.cost, 0x9B, n as u32)?;
            check_pre_jit_xor_lengths(len_l, len_r, cx)?;
            // Only the items the zip reaches are unpacked.
            let items = |v: Value| {
                let v = crate::evaluator::helpers::fast_slice(&v, 0, n).unwrap_or(v);
                match v {
                    Value::Tuple(items) => Ok(items.iter().take(n).cloned().collect::<Vec<_>>()),
                    other => {
                        crate::evaluator::helpers::collection_to_values(other, cx.ctx).map(|c| c.1)
                    }
                }
            };
            let (a, b) = (items(l)?, items(r)?);
            let mut out = Vec::with_capacity(n);
            for pair in a.iter().zip(b.iter()) {
                match pair {
                    (Value::Byte(x), Value::Byte(y)) => out.push((x ^ y) as u8),
                    (x, y) => {
                        return Err(EvalError::TypeError {
                            expected: "Byte items for Xor",
                            got: format!("{x:?}, {y:?}"),
                        })
                    }
                }
            }
            Ok(Value::CollBytes(out.into()))
        }
        (l, r) => Err(EvalError::TypeError {
            expected: "(Coll[Byte], Coll[Byte]) for Xor",
            got: format!("{l:?}, {r:?}"),
        }),
    }
}

/// `Colls.xor` is `left.zip(right).map(..)`. Before JIT activation the zip
/// keeps both full columns and `PairOfCols.map` walks the LEFT column, so a
/// left operand longer than the right reads past the right array's end.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/data/CollsOverArrays.scala#L316-L324>
pub(in crate::evaluator) fn check_pre_jit_xor_lengths(
    left: usize,
    right: usize,
    cx: &EvalCtx<'_>,
) -> Result<(), EvalError> {
    if (cx.ctx.activated_script_version as i8) < 2 && left > right {
        return Err(EvalError::RuntimeException(
            "pre-JIT xor: left operand longer than right (ArrayIndexOutOfBoundsException)",
        ));
    }
    Ok(())
}

/// `sigma.data.COR.normalized`: a TrueProp child makes the whole OR true;
/// FalseProp children drop; empty → FalseProp; a lone survivor collapses to
/// itself. Shared by the SigmaOr collapse and the AtLeast reducer so trivial
/// folding is identical everywhere a disjunction is normalized.
///
/// A surviving composite is checked for depth and node count
/// ([`check_sigma_limits`]).
fn cor_normalized(children: Vec<Arc<SigmaBoolean>>) -> Result<Arc<SigmaBoolean>, EvalError> {
    if children
        .iter()
        .any(|sb| matches!(**sb, SigmaBoolean::TrivialProp(true)))
    {
        return Ok(SigmaBoolean::TrivialProp(true).into());
    }
    let real: Vec<Arc<SigmaBoolean>> = children
        .into_iter()
        .filter(|sb| !matches!(**sb, SigmaBoolean::TrivialProp(false)))
        .collect();
    match real.len() {
        0 => Ok(SigmaBoolean::TrivialProp(false).into()),
        1 => Ok(real.into_iter().next().unwrap()),
        _ => {
            let or = SigmaBoolean::Cor(SigmaChildren::shared(real));
            check_sigma_limits(&or)?;
            Ok(or.into())
        }
    }
}

/// `sigma.data.CAND.normalized`: a FalseProp child makes the whole AND false;
/// TrueProp children drop; empty → TrueProp; a lone survivor collapses to
/// itself. Mirror of [`cor_normalized`] for conjunctions.
fn cand_normalized(children: Vec<Arc<SigmaBoolean>>) -> Result<Arc<SigmaBoolean>, EvalError> {
    if children
        .iter()
        .any(|sb| matches!(**sb, SigmaBoolean::TrivialProp(false)))
    {
        return Ok(SigmaBoolean::TrivialProp(false).into());
    }
    let real: Vec<Arc<SigmaBoolean>> = children
        .into_iter()
        .filter(|sb| !matches!(**sb, SigmaBoolean::TrivialProp(true)))
        .collect();
    match real.len() {
        0 => Ok(SigmaBoolean::TrivialProp(true).into()),
        1 => Ok(real.into_iter().next().unwrap()),
        _ => {
            let and = SigmaBoolean::Cand(SigmaChildren::shared(real));
            check_sigma_limits(&and)?;
            Ok(and.into())
        }
    }
}

/// Scala `SigmaConstants.MaxChildrenCountForAtLeastOp` (255): the maximum
/// number of children an `AtLeast` (k-of-n threshold) may carry. The
/// Cthreshold polynomial arithmetic uses single-byte inputs, so more than
/// 255 children cannot be represented.
const AT_LEAST_MAX_CHILDREN: usize = 255;

/// Port of Scala `sigma.ast.AtLeast.reduce` (trees.scala). Folds trivial
/// children out and adjusts the bound so the result NEVER carries a nested
/// TrivialProp — the proof verifier (`verify::parse_and_compute_challenges`)
/// relies on that invariant and rejects any tree that violates it. A TrueProp
/// child satisfies one slot for free (drop it, bound −= 1); a FalseProp child
/// is dead weight (drop it); survivors collapse to COR / CAND / CTHRESHOLD via
/// the same normalization as SigmaOr / SigmaAnd.
///
/// Kept structurally identical to the Scala loop ("HOTSPOT: don't beautify
/// this code") so it stays auditable line-for-line against the reference. The
/// per-item AtLeast cost is charged on the full pre-fold child count by the
/// caller, before this runs.
///
/// The COR / CAND collapses check depth and node count inside their
/// `normalized` ports; the direct `CTHRESHOLD` branch is checked here
/// ([`check_sigma_limits`]).
fn at_least_reduce(
    bound: i32,
    children: Vec<Arc<SigmaBoolean>>,
) -> Result<Arc<SigmaBoolean>, EvalError> {
    let n_children = children.len();
    if bound <= 0 {
        return Ok(SigmaBoolean::TrivialProp(true).into());
    }
    if bound as usize > n_children {
        return Ok(SigmaBoolean::TrivialProp(false).into());
    }
    let mut cur_bound = bound as usize;
    let mut children_left = n_children;
    let mut sigmas: Vec<Arc<SigmaBoolean>> = Vec::with_capacity(n_children);
    let mut iter = children.into_iter();
    loop {
        if cur_bound == 1 {
            sigmas.extend(iter);
            return cor_normalized(sigmas);
        }
        if cur_bound == children_left {
            sigmas.extend(iter);
            return cand_normalized(sigmas);
        }
        let Some(child) = iter.next() else {
            break;
        };
        match *child {
            SigmaBoolean::TrivialProp(true) => {
                children_left -= 1;
                cur_bound -= 1;
            }
            SigmaBoolean::TrivialProp(false) => {
                children_left -= 1;
            }
            _ => sigmas.push(child),
        }
    }
    if cur_bound == 1 {
        return cor_normalized(sigmas);
    }
    if cur_bound == children_left {
        return cand_normalized(sigmas);
    }
    let th = SigmaBoolean::Cthreshold {
        k: cur_bound as u16,
        children: SigmaChildren::shared(sigmas),
    };
    check_sigma_limits(&th)?;
    Ok(th.into())
}

// 0x98 AtLeast(bound, children) -> SigmaProp. k-of-n threshold; folds trivial
// children and collapses to COR / CAND / CTHRESHOLD per Scala AtLeast.reduce
// (see at_least_reduce). Cost is per-item on the pre-fold child count.
pub(in crate::evaluator) fn eval_at_least(
    bound_expr: &Expr,
    children_expr: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let bound_val = cx.eval_expr(bound_expr)?;
    let k = match bound_val {
        Value::Int(n) => n,
        _ => {
            return Err(EvalError::TypeError {
                expected: "Int for AtLeast bound",
                got: format!("{bound_val:?}"),
            })
        }
    };
    let children_val = cx.eval_expr(children_expr)?;
    let sigma_props = match children_val {
        Value::CollSigmaProp(items) => items,
        _ => {
            return Err(EvalError::TypeError {
                expected: "Coll[SigmaProp] for AtLeast",
                got: format!("{children_val:?}"),
            })
        }
    };
    add_cost_per_item(cx.cost, 0x98, sigma_props.len() as u32)?;
    // Scala's eval path runs `CSigmaDslBuilder.atLeast` (CSigmaDslBuilder.scala:103),
    // which throws when `props.length > MaxChildrenCount` (255) BEFORE
    // `AtLeast.reduce`. So the cap fires even for a degenerate bound that
    // reduce would otherwise short-circuit (bound<=0 -> TrueProp,
    // bound>nChildren -> FalseProp). Cthreshold polynomial arithmetic uses
    // single-byte inputs, hence the 255 limit.
    if sigma_props.len() > AT_LEAST_MAX_CHILDREN {
        return Err(EvalError::RuntimeException(
            "AtLeast children count exceeds MaxChildrenCount (255)",
        ));
    }
    Ok(Value::SigmaProp(at_least_reduce(k, sigma_props.to_vec())?))
}

// 0xEA SigmaAnd (collection form) — short-circuit on TrivialFalse.
pub(in crate::evaluator) fn eval_sigma_and_collection(
    items: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost_per_item(cx.cost, 0xEA, items.len() as u32)?;
    // Scala SigmaAnd.eval evaluates EVERY operand (charging each) BEFORE
    // collapsing — a sigma conjunction is not a boolean short-circuit. The
    // collapse (FalseProp is absorbing, TrueProp is the identity) is cost-free
    // and happens only after all children are evaluated. Returning early on a
    // trivial operand (as before) skipped a later operand's eval cost.
    let mut children = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let val = cx.eval_expr(item)?;
        if let Some(t) = cx.trace.as_mut() {
            t.push(TraceEntry {
                label: format!("SigmaAnd child {i}"),
                value: trace_val(&val),
            });
        }
        match val {
            Value::SigmaProp(sb) => children.push(sb),
            _ => {
                return Err(EvalError::TypeError {
                    expected: "SigmaProp",
                    got: format!("{val:?}"),
                })
            }
        }
    }
    // Cost-free collapse via the shared CAND normalization (FalseProp absorbs,
    // TrueProp drops) — the identical fold AtLeast applies to its children.
    // Scala v6.0.2 core/shared/src/main/scala/sigma/data/SigmaBoolean.scala:165
    // CAND.normalized requires nonempty input after the opcode charge.
    if children.is_empty() {
        return Err(EvalError::RuntimeException(
            "SigmaAnd requires nonempty children",
        ));
    }
    Ok(Value::SigmaProp(cand_normalized(children)?))
}

// 0xEB SigmaOr (collection form) — short-circuit on TrivialTrue.
pub(in crate::evaluator) fn eval_sigma_or_collection(
    items: &[Expr],
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    add_cost_per_item(cx.cost, 0xEB, items.len() as u32)?;
    // Scala SigmaOr.eval evaluates EVERY operand (charging each) BEFORE
    // collapsing (TrueProp is absorbing, FalseProp is the identity); the
    // collapse is cost-free. Returning early on a trivial operand skipped a
    // later operand's eval cost.
    let mut children = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let val = cx.eval_expr(item)?;
        if let Some(t) = cx.trace.as_mut() {
            t.push(TraceEntry {
                label: format!("SigmaOr child {i}"),
                value: trace_val(&val),
            });
        }
        match val {
            Value::SigmaProp(sb) => children.push(sb),
            _ => {
                return Err(EvalError::TypeError {
                    expected: "SigmaProp",
                    got: format!("{val:?}"),
                })
            }
        }
    }
    // Cost-free collapse via the shared COR normalization (TrueProp absorbs,
    // FalseProp drops).
    // Scala v6.0.2 core/shared/src/main/scala/sigma/data/SigmaBoolean.scala:201
    // COR.normalized requires nonempty input after the opcode charge.
    if children.is_empty() {
        return Err(EvalError::RuntimeException(
            "SigmaOr requires nonempty children",
        ));
    }
    Ok(Value::SigmaProp(cor_normalized(children)?))
}

// 0x74 SubstConstants(script_bytes, positions, new_values).
// Generic: new_values can be Coll[SigmaProp], Coll[Coll[Byte]],
// Coll[GroupElement], etc. Cost is that of writing the new script, then
// per-item on the number of constants in the template ErgoTree (returned by
// `substitute_constants`).
pub(in crate::evaluator) fn eval_subst_constants(
    script_expr: &Expr,
    positions_expr: &Expr,
    values_expr: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let script = cx.eval_expr(script_expr)?;
    let positions = cx.eval_expr(positions_expr)?;
    let new_values = cx.eval_expr(values_expr)?;

    let script_bytes = match script {
        Value::CollBytes(b) => b,
        _ => {
            return Err(EvalError::TypeError {
                expected: "Coll[Byte]",
                got: format!("{script:?}"),
            })
        }
    };
    let pos_vec = match positions {
        Value::CollInt(v) => v,
        _ => {
            return Err(EvalError::TypeError {
                expected: "Coll[Int]",
                got: format!("{positions:?}"),
            })
        }
    };
    // Unpack the collection of new values into individual elements. Box
    // collections need the context to enumerate their boxes; Scala lifts a box
    // once JIT is active. Substituting one is still unsupported here (no
    // context reaches the constant writer).
    // Avoid a temporary vector for one replacement. Box collections must
    // still pay the unpacking work, and tuples can have implicit items.
    let one = match &new_values {
        Value::CollBox(_) | Value::Tuple(_) => None,
        v if fast_len(v) == Some(1) => fast_element(v, 0),
        _ => None,
    };
    let many;
    let value_items: &[Value] = if let Some(value) = &one {
        drop(new_values);
        std::slice::from_ref(value)
    } else {
        many = match new_values {
            items @ (Value::CollBox(_) | Value::BoxCollection(_) | Value::Tokens(_)) => {
                super::super::helpers::collection_to_values(items, cx.ctx)?.1
            }
            other => unpack_collection(other)?,
        };
        &many
    };

    let (result, n_template_constants) =
        super::super::helpers::substitute_constants(&script_bytes, &pos_vec, value_items, cx)?;
    // Scala's ErgoTreeSerializer.substituteConstants returns nItems =
    // number of constants in the template ErgoTree. The evaluator
    // charges PerItem cost based on this count, once the writing is charged.
    add_cost_per_item(cx.cost, 0x74, n_template_constants as u32)?;
    // `Colls.fromArray(newBytes)` (MaxArrayLength).
    super::super::helpers::check_array_length(result.len())?;
    Ok(Value::CollBytes(result.into()))
}

// Deserialize nodes remaining after substitution cannot be evaluated.
// Both Deserialize classes inherit Value.eval's "Should be overriden" throw.
// An unresolved live macro must fail, without using a register/default at eval.
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/values.scala#L101-L102
pub(in crate::evaluator) fn eval_deserialize_context(
    id: u8,
    _cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    Err(EvalError::TypeError {
        expected: "substituted DeserializeContext",
        got: format!("unresolved extension var {id}"),
    })
}

pub(in crate::evaluator) fn eval_deserialize_register(
    reg_id: u8,
    _default: Option<&Expr>,
    _cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    Err(EvalError::TypeError {
        expected: "substituted DeserializeRegister",
        got: format!("unresolved register R{reg_id}"),
    })
}

// 0xD0 SigmaPropBytes — serialize SigmaProp as ErgoTree proposition bytes.
// In Ergo, `SigmaProp.propBytes` produces a full ErgoTree wrapping
// (header + inline constant), not just the raw SigmaBoolean. Scala
// charges PerItem based on the number of sigma tree nodes.
pub(in crate::evaluator) fn eval_sigma_prop_bytes(
    inner: &Expr,
    cx: &mut EvalCtx<'_>,
) -> Result<Value, EvalError> {
    let val = cx.eval_expr(inner)?;
    // Scala charges PerItem based on number of sigma tree nodes
    let n_nodes = match &val {
        Value::SigmaProp(sb) => u32::try_from(count_sigma_nodes(sb)).unwrap_or(u32::MAX),
        _ => 0,
    };
    add_cost_per_item(cx.cost, 0xD0, n_nodes)?;
    match val {
        Value::SigmaProp(sb) => {
            let mut w = ergo_primitives::writer::VlqWriter::new();
            // ErgoTree header: version 0, no size flag, no constant segregation
            w.put_u8(0x00);
            // Body: inline Const(SSigmaProp, SigmaProp(sb))
            ergo_ser::sigma_value::write_constant(
                &mut w,
                &SigmaType::SSigmaProp,
                &SigmaValue::SigmaProp(Box::new(Arc::unwrap_or_clone(sb))),
            )
            .map_err(|_| EvalError::UnsupportedOpcode(0xD0))?;
            let bytes = w.result();
            // The result is built with `Colls.fromArray`, which refuses more
            // than MaxArrayLength items.
            crate::evaluator::helpers::check_array_length(bytes.len())?;
            Ok(Value::CollBytes(bytes.into()))
        }
        _ => Err(EvalError::TypeError {
            expected: "SigmaProp for SigmaPropBytes",
            got: format!("{val:?}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_ser::sigma_value::MAX_SIGMA_TREE_DEPTH;

    // ----- helpers -----

    /// On-curve public key (the secp256k1 generator): a GE encoding the
    /// evaluator's on-curve checks accept.
    fn test_pk() -> Arc<SigmaBoolean> {
        use k256::elliptic_curve::group::GroupEncoding;
        let point = k256::ProjectivePoint::GENERATOR.to_affine().to_bytes();
        SigmaBoolean::ProveDlog(GroupElement::from_bytes(point.into())).into()
    }

    /// Left-nested CAND chain of the given depth: ((pk && pk) && ...) && pk.
    fn and_chain(pk: &Arc<SigmaBoolean>, depth: usize) -> Result<Arc<SigmaBoolean>, EvalError> {
        let mut res = pk.clone();
        for _ in 1..depth {
            res = cand_normalized(vec![res, pk.clone()])?;
        }
        Ok(res)
    }

    /// Left-nested COR chain of the given depth. Port of `orChain`.
    fn or_chain(pk: &Arc<SigmaBoolean>, depth: usize) -> Result<Arc<SigmaBoolean>, EvalError> {
        let mut res = pk.clone();
        for _ in 1..depth {
            res = cor_normalized(vec![res, pk.clone()])?;
        }
        Ok(res)
    }

    fn expect_depth_policy(err: &EvalError, depth: usize) {
        assert!(
            matches!(
                err,
                EvalError::SigmaTreeDepthPolicy {
                    depth: d,
                    max
                } if *d == depth && *max == MAX_SIGMA_TREE_DEPTH
            ),
            "expected SigmaTreeDepthPolicy {{ depth: {depth}, max: {MAX_SIGMA_TREE_DEPTH} }}, got {err:?}"
        );
    }

    fn standard_policy() -> crate::policy::ScriptPolicyScope {
        crate::policy::ScriptPolicyScope::local(crate::policy::LocalScriptPolicy::STANDARD)
    }

    /// A disjunction of `n` nodes: itself and `n - 1` keys.
    fn or_of(pk: &Arc<SigmaBoolean>, n: usize) -> Arc<SigmaBoolean> {
        cor_normalized(vec![pk.clone(); n - 1]).unwrap()
    }

    // ----- consensus -----

    #[test]
    fn normalized_chains_are_bounded_in_depth() {
        let pk = test_pk();
        for chain in [and_chain, or_chain] {
            let deepest = chain(&pk, MAX_SIGMA_TREE_DEPTH).unwrap();
            assert_eq!(deepest.depth(), MAX_SIGMA_TREE_DEPTH);
            assert!(matches!(
                chain(&pk, MAX_SIGMA_TREE_DEPTH + 1),
                Err(EvalError::RuntimeException(_))
            ));
        }
    }

    #[test]
    fn at_least_reduce_is_bounded_in_depth() {
        let pk = test_pk();
        let threshold = |depth| {
            let child = and_chain(&pk, depth - 1).unwrap();
            at_least_reduce(2, vec![child, pk.clone(), pk.clone()])
        };
        assert_eq!(
            threshold(MAX_SIGMA_TREE_DEPTH).unwrap().depth(),
            MAX_SIGMA_TREE_DEPTH
        );
        assert!(matches!(
            threshold(MAX_SIGMA_TREE_DEPTH + 1),
            Err(EvalError::RuntimeException(_))
        ));
    }

    /// The children of a conjecture hold fewer than 1,024 nodes together.
    #[test]
    fn every_conjecture_is_bounded_in_nodes() {
        use ergo_ser::sigma_value::MAX_SIGMA_PROP_NODES;
        let pk = test_pk();
        let half = or_of(&pk, 511);
        type Build = fn(Vec<Arc<SigmaBoolean>>) -> Result<Arc<SigmaBoolean>, EvalError>;
        let builds: [Build; 3] = [cand_normalized, cor_normalized, |c| at_least_reduce(2, c)];
        for build in builds {
            // 511 + 511 + 1 nodes, and the conjecture itself.
            let largest = build(vec![half.clone(), half.clone(), pk.clone()]).unwrap();
            assert_eq!(largest.size(), MAX_SIGMA_PROP_NODES);
            assert!(matches!(
                build(vec![half.clone(), or_of(&pk, 512), pk.clone()]),
                Err(EvalError::RuntimeException(_))
            ));
            // It can be the result, but no part of another conjecture.
            assert!(cand_normalized(vec![largest, pk.clone()]).is_err());
        }
    }

    #[test]
    fn consensus_scope_lifts_an_outer_local_policy() {
        let pk = test_pk();
        let _local = crate::policy::ScriptPolicyScope::local(crate::policy::LocalScriptPolicy {
            max_sigma_tree_depth: 5,
            ..crate::policy::LocalScriptPolicy::STANDARD
        });
        assert!(matches!(
            and_chain(&pk, 6),
            Err(EvalError::SigmaTreeDepthPolicy { depth: 6, max: 5 })
        ));
        let _consensus = crate::policy::ScriptPolicyScope::consensus();
        assert_eq!(and_chain(&pk, 6).unwrap().depth(), 6);
    }

    // ----- local policy: the reader bound -----

    #[test]
    fn normalized_chains_under_policy_allow_reader_bound_and_decline_deeper() {
        let pk = test_pk();
        let _policy = standard_policy();
        let and = and_chain(&pk, MAX_SIGMA_TREE_DEPTH).unwrap();
        assert_eq!(and.depth(), MAX_SIGMA_TREE_DEPTH);
        let or = or_chain(&pk, MAX_SIGMA_TREE_DEPTH).unwrap();
        assert_eq!(or.depth(), MAX_SIGMA_TREE_DEPTH);
        expect_depth_policy(
            &and_chain(&pk, MAX_SIGMA_TREE_DEPTH + 1).unwrap_err(),
            MAX_SIGMA_TREE_DEPTH + 1,
        );
        expect_depth_policy(
            &or_chain(&pk, MAX_SIGMA_TREE_DEPTH + 1).unwrap_err(),
            MAX_SIGMA_TREE_DEPTH + 1,
        );
    }

    // 1 < bound(2) < children(3), so the direct CTHRESHOLD branch is built
    // and checked.
    #[test]
    fn at_least_reduce_under_policy_declines_deeper_than_reader_bound() {
        let pk = test_pk();
        let deep = and_chain(&pk, MAX_SIGMA_TREE_DEPTH).unwrap();
        let _policy = standard_policy();
        let err = at_least_reduce(2, vec![deep, pk.clone(), pk]).unwrap_err();
        expect_depth_policy(&err, MAX_SIGMA_TREE_DEPTH + 1);
    }

    #[test]
    fn at_least_reduce_under_policy_accepts_threshold_at_reader_bound() {
        let pk = test_pk();
        let _policy = standard_policy();
        let deep = and_chain(&pk, MAX_SIGMA_TREE_DEPTH - 1).unwrap();
        let th = at_least_reduce(2, vec![deep, pk.clone(), pk]).unwrap();
        assert_eq!(th.depth(), MAX_SIGMA_TREE_DEPTH);
        match &*th {
            SigmaBoolean::Cthreshold { k, children } => {
                assert_eq!(*k, 2);
                assert_eq!(children.len(), 3);
            }
            other => panic!("expected Cthreshold, got {other:?}"),
        }
    }
}
