use std::borrow::Cow;

use ergo_primitives::cost::{CostAccumulator, CostKind, JitCost};
use ergo_ser::sigma_value::SigmaBoolean;

use super::helpers::integral;
use super::types::{BoxSource, CollItems, EvalError, Items, ReductionContext, Value};
use crate::avl::MAX_SCRIPT_AVL_PROOF_HEIGHT;
use crate::cost_table;

/// Faithful port of Scala `DataValueComparer.equalSigmaBoolean` (cost AND
/// value/error). `cost` is `Some` on the consensus EQ/NEQ path (charges the
/// Scala costs) and `None` for the uncosted `values_equal` authority — both
/// must agree on the boolean AND on when to error.
///
/// Per Scala (DataValueComparer.scala:252-282):
/// * one `MatchType` (JitCost 1) per node, charged at the top before dispatch;
/// * `EQ_GroupElement` (JitCost 172) per EcPoint comparison, with the
///   ProveDHTuple `&&` short-circuit (no cost past the first unequal point);
/// * LEAF arms (ProveDlog/ProveDHTuple/TrivialProp) have NO guard and return
///   `false` on a constructor mismatch;
/// * CONJECTURE arms (Cand/Cor/Cthreshold) are guarded, and a mismatched-right
///   falls through to `sys.error` — i.e. THROWS (errored). Order-sensitive:
///   `CAND` left vs `ProveDlog` right errors, but `ProveDlog` left vs `CAND`
///   right is `false`.
pub(crate) fn equal_sigma_boolean(
    l: &SigmaBoolean,
    r: &SigmaBoolean,
    mut cost: Option<&mut CostAccumulator>,
) -> Result<bool, EvalError> {
    let mut pending = vec![(l, r)];
    let mut compared = std::collections::HashSet::new();
    while let Some((l, r)) = pending.pop() {
        // Uncosted comparisons can reuse a successful stored-node comparison.
        // Costed comparisons still charge every logical occurrence in order.
        if cost.is_none() && !compared.insert((l as *const _, r as *const _)) {
            continue;
        }
        if let Some(c) = cost.as_deref_mut() {
            c.add(JitCost::from_jit(cost_table::MATCH_TYPE))?;
        }
        let mismatch =
            || EvalError::RuntimeException("Cannot compare SigmaBoolean values: unknown type");
        let children = match (l, r) {
            (SigmaBoolean::ProveDlog(a), SigmaBoolean::ProveDlog(b)) => {
                if let Some(c) = cost.as_deref_mut() {
                    c.add(JitCost::from_jit(cost_table::EQ_GROUP_ELEMENT))?;
                }
                if a != b {
                    return Ok(false);
                }
                None
            }
            (
                SigmaBoolean::ProveDHTuple {
                    g: ag,
                    h: ah,
                    u: au,
                    v: av,
                },
                SigmaBoolean::ProveDHTuple {
                    g: bg,
                    h: bh,
                    u: bu,
                    v: bv,
                },
            ) => {
                for (a, b) in [(ag, bg), (ah, bh), (au, bu), (av, bv)] {
                    if let Some(c) = cost.as_deref_mut() {
                        c.add(JitCost::from_jit(cost_table::EQ_GROUP_ELEMENT))?;
                    }
                    if a != b {
                        return Ok(false);
                    }
                }
                None
            }
            (SigmaBoolean::TrivialProp(a), SigmaBoolean::TrivialProp(b)) => {
                if a != b {
                    return Ok(false);
                }
                None
            }
            (
                SigmaBoolean::ProveDlog(_)
                | SigmaBoolean::ProveDHTuple { .. }
                | SigmaBoolean::TrivialProp(_),
                _,
            ) => return Ok(false),
            (SigmaBoolean::Cand(a), SigmaBoolean::Cand(b))
            | (SigmaBoolean::Cor(a), SigmaBoolean::Cor(b)) => Some((a, b)),
            (
                SigmaBoolean::Cthreshold { k: ak, children: a },
                SigmaBoolean::Cthreshold { k: bk, children: b },
            ) => {
                if ak != bk {
                    return Ok(false);
                }
                Some((a, b))
            }
            _ => return Err(mismatch()),
        };
        if let Some((a, b)) = children {
            if a.len() != b.len() {
                return Ok(false);
            }
            pending.extend(a.iter().zip(b.iter()).rev());
        }
    }
    Ok(true)
}

pub(crate) fn add_cost(cost: &mut CostAccumulator, opcode: u8) -> Result<(), EvalError> {
    // Resolve the zero-item price once from the same rows as opcode_cost.
    // Keep dynamic, unsupported and failing rows on their original error path.
    static PRICES: std::sync::LazyLock<[Option<JitCost>; 256]> = std::sync::LazyLock::new(|| {
        let mut prices = [None; 256];
        for &(op, kind) in cost_table::static_rows() {
            prices[op as usize] = kind.compute(0).ok();
        }
        prices
    });
    let delta = match PRICES[opcode as usize] {
        Some(delta) => delta,
        None => cost_table::opcode_cost(opcode)?.compute(0)?,
    };
    cost.add(delta)?;
    #[cfg(feature = "cost-trace")]
    crate::cost_trace::record(
        format!("OP:0x{:02X}", opcode),
        delta.value(),
        cost.total().value(),
    );
    Ok(())
}

/// Add per-item cost for a collection opcode.
pub(crate) fn add_cost_per_item(
    cost: &mut CostAccumulator,
    opcode: u8,
    n: u32,
) -> Result<(), EvalError> {
    let delta = cost_table::opcode_cost(opcode)?.compute(n)?;
    cost.add(delta)?;
    #[cfg(feature = "cost-trace")]
    crate::cost_trace::record(
        format!("OP:0x{:02X}:n={}", opcode, n),
        delta.value(),
        cost.total().value(),
    );
    Ok(())
}

/// Add method-specific cost for MethodCall/PropertyCall dispatch.
pub(crate) fn add_method_cost(cost: &mut CostAccumulator, jit: u64) -> Result<(), EvalError> {
    cost.add(JitCost::from_jit(jit))?;
    #[cfg(feature = "cost-trace")]
    crate::cost_trace::record(format!("Method:{}", jit), jit, cost.total().value());
    Ok(())
}

/// Add arithmetic cost, accounting for BigInt operands.
pub(crate) fn add_arith_cost(
    cost: &mut CostAccumulator,
    opcode: u8,
    is_bigint: bool,
) -> Result<(), EvalError> {
    let delta = cost_table::arith_cost(opcode, is_bigint)?;
    cost.add(delta)?;
    #[cfg(feature = "cost-trace")]
    crate::cost_trace::record(
        format!("Arith:0x{:02X}", opcode),
        delta.value(),
        cost.total().value(),
    );
    Ok(())
}

/// Runtime length of a collection-carrier `Value` (resolving `BoxCollection`
/// through the context). Returns 0 for non-collection values (callers only
/// ask about collections).
fn coll_len(v: &Value, ctx: &ReductionContext<'_>) -> usize {
    match v {
        Value::CollBytes(c) => c.len(),
        Value::CollBool(c) => c.len(),
        Value::CollInt(c) => c.len(),
        Value::CollLong(c) => c.len(),
        Value::CollShort(c) => c.len(),
        Value::Str(s) => s.encode_utf16().count(),
        Value::CollSigmaProp(c) => c.len(),
        Value::CollBox(c) => c.len(),
        Value::CollHeader(c) => c.len(),
        Value::Tokens(c) => c.len(),
        Value::CollGeneric(c, _) | Value::CollLegacyPair(c, _, _) => c.len(),
        Value::BoxCollection(src) => match src {
            BoxSource::Outputs => ctx.outputs.len(),
            BoxSource::Inputs => ctx.inputs.len(),
            BoxSource::DataInputs => ctx.data_inputs.len(),
        },
        _ => 0,
    }
}

/// `EQ_COA_*` per-item cost descriptor for a `Coll[elem]` whose element type
/// has a dedicated Scala `DataValueComparer` descriptor (the
/// `equalColls_Dispatch` primitive/descriptor branches). Returns `None` for
/// element types with NO descriptor (`Coll`/`Tuple`/`Option`/`Any`/…), which
/// Scala routes to the `equalColls` FALLBACK (per-element recursion + EQ_Coll).
///
/// Chunk sizes mirror `sigma.data.DataValueComparer`: Boolean/Byte 128,
/// Short 96, Int 64, Long 48, BigInt (15,7,5), GroupElement/Box/Header (15,5,1),
/// AvlTree (15,5,2), PreHeader (15,3,1).
fn descriptor_cost_kind(elem: &ergo_ser::sigma_type::SigmaType) -> Option<CostKind> {
    use ergo_ser::sigma_type::SigmaType as T;
    Some(match elem {
        T::SBoolean => crate::cost_table::EQ_COA_BOOLEAN,
        T::SByte => crate::cost_table::EQ_COA_BYTE,
        T::SShort => crate::cost_table::EQ_COA_SHORT,
        T::SInt => crate::cost_table::EQ_COA_INT,
        T::SLong => crate::cost_table::EQ_COA_LONG,
        T::SBigInt => crate::cost_table::EQ_COA_BIG_INT,
        T::SUnsignedBigInt => crate::cost_table::EQ_COA_UNSIGNED_BIG_INT,
        T::SGroupElement => crate::cost_table::EQ_COA_GROUP_ELEMENT,
        T::SAvlTree => crate::cost_table::EQ_COA_AVL_TREE,
        T::SBox => crate::cost_table::EQ_COA_BOX,
        T::SPreHeader => crate::cost_table::EQ_COA_PRE_HEADER,
        T::SHeader => crate::cost_table::EQ_COA_HEADER,
        // Rust has a SigmaProp descriptor; the JVM registry has none.
        // EVAL-eq-coll-sigmaprop-descriptor tracks the formula obligation.
        T::SSigmaProp => crate::cost_table::EQ_COA_SIGMA_PROP,
        _ => return None,
    })
}

/// Cost-aware structural equality for the `EQ`/`NEQ` opcodes and `indexOf`,
/// faithfully mirroring Scala `DataValueComparer.equalDataValues`: it dispatches
/// on the LEFT value, charges the same per-case cost in the same order, and
/// returns the SAME boolean as [`super::helpers::values_equal`] (which stays the
/// uncosted equality authority for callers like `startsWith`/`endsWith` that
/// charge no per-element cost in Scala).
///
/// Charge model (all values are `JitCost`):
/// * primitives `EQ_Prim(3)`, BigInt `EQ_BigInt(5)`, GroupElement(172),
///   Box(6), AvlTree(6), Header(6), PreHeader(4) — fixed, via `add_eq_cost`.
/// * Tuple: `EQ_Tuple(4)` then pairwise recursion with `&&` short-circuit.
/// * Option: `EQ_Option(4)` then inner recursion on `(Some, Some)`.
/// * Collection: `MatchType(1)` UNCONDITIONALLY; on length mismatch returns
///   `false` having charged only the MatchType (Scala's `return false`); else
///   either the descriptor `EQ_COA_*` PerItem over the compared prefix, or the `equalColls` fallback (per-element recursion
///   + `EQ_Coll(10,2,1)` over the number of elements actually compared).
///
/// This thin wrapper records a single cumulative `cost-trace` entry covering
/// the whole comparison (nested values go through the untraced
/// [`compare_outer`]), so the trace's per-entry cumulative invariant
/// holds and the trace total still equals the accumulator total.
pub(crate) fn eq_with_cost(
    left: &Value,
    right: &Value,
    ctx: &ReductionContext<'_>,
    cost: &mut CostAccumulator,
) -> Result<bool, EvalError> {
    #[cfg(feature = "cost-trace")]
    let before = cost.total().value();
    let result = compare(left, right, ctx, cost, 0);
    #[cfg(feature = "cost-trace")]
    {
        let total = cost.total().value();
        if total != before {
            crate::cost_trace::record("EQ", total - before, total);
        }
    }
    result
}

/// What [`compare_outer`] found out about two values.
enum Compared {
    Equal(bool),
    /// They are equal if these are.
    AsEqualAs(Value, Value),
    /// They are equal if all their items are.
    Items(Unfinished),
}

/// Values whose items are being compared.
enum Unfinished {
    /// Two pairs, and the item to compare next.
    Pairs(Items, Items, usize),
    /// Two collections of equal length, and the item to compare next.
    Collections(CollItems, CollItems, usize),
}

/// Nesting up to which values are compared by recursion, which is faster than
/// a list.
const PLAIN_COMPARE_LEVELS: usize = 64;

/// Untraced core of [`eq_with_cost`]; see that function's docs.
fn compare(
    left: &Value,
    right: &Value,
    ctx: &ReductionContext<'_>,
    cost: &mut CostAccumulator,
    level: usize,
) -> Result<bool, EvalError> {
    if level > PLAIN_COMPARE_LEVELS {
        return compare_nested(left, right, ctx, cost);
    }
    // Two pairs held in full, the most common of the values that hold others:
    // what `compare_outer` does with them, without a handle on their items.
    if let (Value::Tuple(a), Value::Tuple(b)) = (left, right) {
        if let ([a1, a2], [b1, b2], None, None) =
            (a.stored(), b.stored(), a.compact_types(), b.compact_types())
        {
            cost.add(JitCost::from_jit(cost_table::EQ_TUPLE))?;
            return Ok(
                compare(a1, b1, ctx, cost, level + 1)? && compare(a2, b2, ctx, cost, level + 1)?
            );
        }
    }
    match compare_outer(left, right, ctx, cost)? {
        Compared::Equal(equal) => Ok(equal),
        Compared::AsEqualAs(l, r) => compare(&l, &r, ctx, cost, level + 1),
        Compared::Items(mut unfinished) => {
            let mut equal = true;
            if let Unfinished::Collections(a, b, next) = &mut unfinished {
                if let (Some(a), Some(b)) = (a.stored_list(), b.stored_list()) {
                    while equal && *next < a.len() {
                        equal = compare(&a[*next], &b[*next], ctx, cost, level + 1)?;
                        *next += 1;
                    }
                }
            }
            while let Some((a, b)) = unfinished.next(equal, cost)? {
                equal = compare(&a, &b, ctx, cost, level + 1)?;
            }
            Ok(equal)
        }
    }
}

/// [`compare`] for values nested deeper: the ones being compared are kept in a
/// list and not on the native stack.
fn compare_nested(
    left: &Value,
    right: &Value,
    ctx: &ReductionContext<'_>,
    cost: &mut CostAccumulator,
) -> Result<bool, EvalError> {
    let mut unfinished: Vec<Unfinished> = Vec::new();
    let mut compared = compare_outer(left, right, ctx, cost)?;
    loop {
        let mut equal = match compared {
            Compared::AsEqualAs(l, r) => {
                compared = compare_outer(&l, &r, ctx, cost)?;
                continue;
            }
            Compared::Items(items) => {
                unfinished.push(items);
                true
            }
            Compared::Equal(equal) => equal,
        };
        compared = loop {
            let Some(last) = unfinished.last_mut() else {
                return Ok(equal);
            };
            match last.next(equal, cost)? {
                Some((a, b)) => match compare_outer(&a, &b, ctx, cost)? {
                    Compared::Equal(result) => equal = result,
                    nested => break nested,
                },
                None => {
                    unfinished.pop();
                }
            }
        };
    }
}

/// Two items to compare, borrowed where they are stored.
type ItemPair<'a> = (Cow<'a, Value>, Cow<'a, Value>);

impl Unfinished {
    /// The next two items to compare, given whether the ones before were
    /// `equal`. `None` once the result is known: it is `equal`.
    fn next(
        &mut self,
        equal: bool,
        cost: &mut CostAccumulator,
    ) -> Result<Option<ItemPair<'_>>, EvalError> {
        match self {
            Unfinished::Pairs(a, b, next) => {
                let i = *next;
                *next += 1;
                Ok(match equal {
                    true => a.peek(i).zip(b.peek(i)),
                    false => None,
                })
            }
            Unfinished::Collections(a, b, next) => {
                let i = *next;
                if equal && i < a.len() {
                    *next += 1;
                    return Ok(a.peek(i).zip(b.peek(i)));
                }
                // Scala `equalColls`: after the loop, or at the first unequal
                // item, `EQ_Coll = PerItemCost(10, 2, 1)` over the items
                // actually compared (`addSeqCost(EQ_Coll, i)`).
                cost.add(crate::cost_table::EQ_COLL.compute(i as u32)?)?;
                Ok(None)
            }
        }
    }
}

/// Compare two values, leaving the values they hold to the caller.
fn compare_outer(
    left: &Value,
    right: &Value,
    ctx: &ReductionContext<'_>,
    cost: &mut CostAccumulator,
) -> Result<Compared, EvalError> {
    // A tuple of other than two items is a `Coll[Any]` and is compared as one.
    // (An operand of such a static type has already failed the node's own
    // type check; this is reached for tuples held inside other values.)
    let as_coll = |v: &Value| match v {
        Value::Tuple(items) if super::helpers::tuple_is_runtime_coll(items) => {
            Some(Value::CollGeneric(
                CollItems::shared(items.clone()),
                ergo_ser::sigma_type::SigmaType::SAny.into(),
            ))
        }
        _ => None,
    };
    match (as_coll(left), as_coll(right)) {
        (None, None) => {}
        (l, r) => {
            return compare_outer(
                l.as_ref().unwrap_or(left),
                r.as_ref().unwrap_or(right),
                ctx,
                cost,
            )
        }
    }
    let equal = |result: Result<bool, EvalError>| result.map(Compared::Equal);
    match left {
        // Deliberately preserve the reference's asymmetric dispatch: Context
        // has no left-value case, but may be unequal to a supported left value.
        // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/data/DataValueComparer.scala#L310-L414
        Value::Context => Err(EvalError::RuntimeException(
            "cannot compare a Context left value",
        )),
        // The comparer has no case for the Global object either.
        Value::Global => Err(EvalError::RuntimeException(
            "cannot compare a Global left value",
        )),
        // Tuple: EQ_Tuple, then pairwise `&&` short-circuit (Scala case 3).
        //
        // `DataValueComparer.equalDataValues` (sigma-state 6.0.2,
        // `data/.../DataValueComparer.scala:331`) dispatches this case with
        // `case tup1: Tuple2[_,_] =>` — it matches ONLY a genuine Scala
        // `Tuple2`. A general `STuple` value of any OTHER arity (1, 3, 4, …
        // — reachable now that the type reader accepts a non-2 `STuple`
        // count, see `ergo-ser/src/sigma_type/read.rs`) never matches this
        // arm, falls through every remaining case, and hits the comparator's
        // final default, which throws a bare `RuntimeException` — BEFORE any
        // cost is charged (the `addFixedCost(EQ_Tuple)` wrapper is inside the
        // matched arm's body, not the dispatch). Oracle
        // (`ErgoSerdeOracle.scala`, `reduce`): a 1-element and a 3-element
        // tuple EQ both come back `REJECT RuntimeException`; only arity 2
        // reduces. Charging `EQ_TUPLE` cost then falling through to a
        // length-matched-but-not-2 comparison (or accepting a length
        // mismatch as `false`, as an earlier version of this arm did) both
        // diverge from that reject — the former under-rejects, the latter
        // wrongly accepts non-2-arity tuple equality as a value comparison
        // Scala never performs.
        Value::Tuple(a) if a.len() == 2 => {
            cost.add(JitCost::from_jit(cost_table::EQ_TUPLE))?;
            match right {
                Value::Tuple(b) if b.len() == 2 => {
                    Ok(Compared::Items(Unfinished::Pairs(a.clone(), b.clone(), 0)))
                }
                _ => equal(Ok(false)),
            }
        }
        Value::Tuple(_) => Err(EvalError::RuntimeException(
            "EQ on a tuple value with arity other than 2 is not supported (Scala \
             DataValueComparer.equalDataValues matches only Tuple2)",
        )),
        // Option: EQ_Option, then recurse the inner value on (Some, Some).
        Value::Opt(a) => {
            cost.add(JitCost::from_jit(cost_table::EQ_OPTION))?;
            match (a.as_deref(), right) {
                (None, Value::Opt(None)) => equal(Ok(true)),
                (Some(ai), Value::Opt(Some(bi))) => {
                    Ok(Compared::AsEqualAs(ai.clone(), (**bi).clone()))
                }
                _ => equal(Ok(false)),
            }
        }
        // Boxed-element collection carrier: dispatch on the element-type tag.
        Value::CollGeneric(a, elem_type) | Value::CollLegacyPair(a, elem_type, _) => {
            cost.add(JitCost::from_jit(cost_table::MATCH_TYPE))?;
            let same_items = match right {
                Value::CollGeneric(_, other) | Value::CollLegacyPair(_, other, _) => {
                    elem_type == other
                }
                _ => Some(&**elem_type) == super::helpers::coll_elem_type(right).as_ref(),
            };
            if a.len() != coll_len(right, ctx) || !same_items {
                return equal(Ok(false)); // Scala `return false` after the lone MatchType.
            }
            if let Some(kind) = descriptor_cost_kind(elem_type) {
                equal(descriptor_coll_eq(left, right, ctx, cost, kind))
            } else {
                eq_coll_fallback(a, right, ctx)
            }
        }
        // Box and Header carriers use the same descriptor loop as CollGeneric.
        Value::BoxCollection(_) | Value::CollBox(_) | Value::CollHeader(_) => {
            cost.add(JitCost::from_jit(cost_table::MATCH_TYPE))?;
            if coll_len(left, ctx) != coll_len(right, ctx)
                || super::helpers::coll_elem_type(left) != super::helpers::coll_elem_type(right)
            {
                return equal(Ok(false));
            }
            let kind = if matches!(left, Value::CollHeader(_)) {
                cost_table::EQ_COA_HEADER
            } else {
                cost_table::EQ_COA_BOX
            };
            equal(descriptor_coll_eq(left, right, ctx, cost, kind))
        }
        // SigmaProp: Scala equalDataValues charges ONE MatchType then dispatches
        // to equalSigmaBoolean (which has its own per-node cost AND the
        // conjecture-mismatch throw). Must be its own arm — the add_eq_cost +
        // values_equal split cannot express the short-circuit nor the error.
        Value::SigmaProp(lsb) => {
            cost.add(JitCost::from_jit(cost_table::MATCH_TYPE))?;
            match right {
                Value::SigmaProp(rsb) => equal(equal_sigma_boolean(lsb, rsb, Some(cost))),
                _ => equal(Ok(false)),
            }
        }
        // Coll[SigmaProp]: Scala has NO primitive descriptor for SigmaProp, so
        // it uses the equalColls fallback — collection MatchType, then per
        // element `equalDataValues` (one MatchType + equalSigmaBoolean), then
        // EQ_Coll = PerItemCost(10,2,1) over the elements actually compared.
        // Routing through equalSigmaBoolean is what lets a Coll[CAND] vs
        // Coll[ProveDlog] element throw (errored), matching the reference.
        Value::CollSigmaProp(a) => {
            cost.add(JitCost::from_jit(cost_table::MATCH_TYPE))?;
            match right {
                Value::CollSigmaProp(b) => {
                    if a.len() != b.len() {
                        return equal(Ok(false));
                    }
                    let mut k_eff = 0u32;
                    let mut all_eq = true;
                    for (li, ri) in a.iter().zip(b.iter()) {
                        k_eff += 1;
                        // per-element equalDataValues SigmaProp-case MatchType
                        cost.add(JitCost::from_jit(cost_table::MATCH_TYPE))?;
                        if !equal_sigma_boolean(li, ri, Some(cost))? {
                            all_eq = false;
                            break;
                        }
                    }
                    let eq_coll = crate::cost_table::EQ_COLL;
                    cost.add(eq_coll.compute(k_eff)?)?;
                    equal(Ok(all_eq))
                }
                _ => equal(Ok(false)),
            }
        }
        // Primitive coll carriers: Scala's `equalCOA_Prim` short-circuits BOTH
        // value and cost at the first unequal element — `PerItemCost` is billed
        // over the COMPARED PREFIX, not the full length. Mirror that. (All-equal
        // and length-mismatch costs are unchanged; only early-mismatch is
        // cheaper, matching the reference.) Per-type chunk sizes from
        // `cost_table::add_eq_cost`: Byte/Bool=128, Short=96, Int=64, Long=48.
        Value::CollBytes(a) => match right {
            Value::CollBytes(b) => equal(prim_coll_eq(cost, a, b, 128)),
            _ => equal(prim_coll_eq_fallback(cost, left, right, ctx)),
        },
        Value::CollBool(a) => match right {
            Value::CollBool(b) => equal(prim_coll_eq(cost, a, b, 128)),
            _ => equal(prim_coll_eq_fallback(cost, left, right, ctx)),
        },
        Value::CollShort(a) => match right {
            Value::CollShort(b) => equal(prim_coll_eq(cost, a, b, 96)),
            _ => equal(prim_coll_eq_fallback(cost, left, right, ctx)),
        },
        Value::CollInt(a) => match right {
            Value::CollInt(b) => equal(prim_coll_eq(cost, a, b, 64)),
            _ => equal(prim_coll_eq_fallback(cost, left, right, ctx)),
        },
        Value::CollLong(a) => match right {
            Value::CollLong(b) => equal(prim_coll_eq(cost, a, b, 48)),
            _ => equal(prim_coll_eq_fallback(cost, left, right, ctx)),
        },
        // String equality charges the Short descriptor over its full UTF-16
        // length before comparison, including on an early character mismatch.
        Value::Str(_) => {
            let match_len = coll_len(left, ctx) == coll_len(right, ctx);
            cost_table::add_eq_cost(cost, left, match_len)?;
            Ok(Compared::Equal(
                match_len && super::helpers::values_equal(left, right, ctx)?,
            ))
        }
        // Tokens = Coll[(Coll[Byte], Long)]. Scala compares this via case 2
        // (Coll) → the `equalColls` fallback (the pair element type is not a
        // `descriptors` entry): outer `MatchType`, then per-token
        // `equalDataValues` short-circuiting at the FIRST unequal token, then
        // `EQ_Coll(10,2,1)` over the number of tokens actually compared.
        // Compare two native arrays directly. A collection on the right
        // can also arrive as boxed pairs, which still use the general walk.
        Value::Tokens(a) => {
            cost.add(JitCost::from_jit(cost_table::MATCH_TYPE))?;
            match right {
                Value::Tokens(b) => equal(tokens_equal(a, b, cost)),
                Value::CollGeneric(b, _) | Value::CollLegacyPair(b, _, _) => {
                    if a.len() != b.len() {
                        return equal(Ok(false));
                    }
                    let a = CollItems::new(token_tuple_values(a));
                    Ok(Compared::Items(Unfinished::Collections(a, b.clone(), 0)))
                }
                _ => equal(super::helpers::values_equal(left, right, ctx)),
            }
        }
        // `equalDataValues` has no case for a function and throws.
        // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/data/DataValueComparer.scala#L409-L410
        Value::Func(_) => Err(super::helpers::not_comparable(left)),
        // Scalars / Box / AvlTree / Header / PreHeader / GroupElement / BigInt /
        // Global: fixed cost, no recursion.
        // Two boxed integers of different widths (reached inside a pair or an
        // option; an operand of the node itself has passed its own type
        // check) compare by value, at the primitive's cost.
        Value::Byte(_) | Value::Short(_) | Value::Int(_) | Value::Long(_)
            if integral(right).is_some()
                && std::mem::discriminant(left) != std::mem::discriminant(right) =>
        {
            cost_table::add_eq_cost(cost, left, true)?;
            equal(Ok(integral(left) == integral(right)))
        }
        _ => {
            cost_table::add_eq_cost(cost, left, true)?;
            equal(super::helpers::values_equal(left, right, ctx))
        }
    }
}

/// Descriptor equality compares uncosted elements, then charges the examined
/// count. An element error skips this deferred charge (Scala equalCOA_Prim).
/// The caller has charged MatchType and checked collection element types and lengths.
fn descriptor_coll_eq(
    left: &Value,
    right: &Value,
    ctx: &ReductionContext<'_>,
    cost: &mut CostAccumulator,
    kind: CostKind,
) -> Result<bool, EvalError> {
    fn item(value: &Value, index: usize) -> Option<Value> {
        match value {
            Value::CollGeneric(items, _) | Value::CollLegacyPair(items, _, _) => items.item(index),
            Value::CollBox(items) => items.item(index),
            Value::CollHeader(items) => items.get(index).cloned().map(Value::Header),
            Value::BoxCollection(source) => Some(Value::BoxRef {
                source: *source,
                index,
            }),
            _ => None,
        }
    }
    let mut compared = 0;
    let mut equal = true;
    for index in 0..coll_len(left, ctx) {
        let (Some(a), Some(b)) = (item(left, index), item(right, index)) else {
            return Err(EvalError::RuntimeException(
                "Unexpected descriptor collection carrier",
            ));
        };
        equal = super::helpers::values_equal(&a, &b, ctx)?;
        compared += 1;
        if !equal {
            break;
        }
    }
    cost.add(kind.compute(compared)?)?;
    Ok(equal)
}

/// Scala `equalColls` FALLBACK for a `Coll[non-descriptor]` (e.g. `Coll[Coll]`,
/// `Coll[Tuple]`, `Coll[Option]`): recurse per element charging each element's
/// `equalDataValues` cost, stopping at the first unequal element, then charge
/// `EQ_Coll = PerItemCost(10, 2, 1)` over the number of elements ACTUALLY
/// compared (`k_eff`) — matching Scala's `addSeqCost(EQ_Coll, i)` after the loop.
/// The caller has already charged the collection `MatchType` and verified equal
/// lengths.
fn eq_coll_fallback(
    a: &CollItems,
    right: &Value,
    ctx: &ReductionContext<'_>,
) -> Result<Compared, EvalError> {
    // A token collection on the right is carried as `Value::Tokens`, not
    // `CollGeneric` — materialize it into the same tuple view so the
    // per-element costs are charged (skipping this is an UNDERCHARGE vs the
    // Scala `equalColls` fallback).
    let b = match right {
        Value::CollGeneric(b, _) | Value::CollLegacyPair(b, _, _) => b.clone(),
        Value::CollBox(b) => b.clone(),
        Value::Tokens(t) => CollItems::new(token_tuple_values(t)),
        // Non-descriptor element collections are carried as CollGeneric on
        // both sides; any other right carrier is a type the comparison cannot
        // reach (the operands have one type). Fall back to the uncosted
        // authority for the boolean; cost already reflects the MatchType.
        _ => {
            return super::helpers::values_equal(
                &Value::CollGeneric(a.clone(), ergo_ser::sigma_type::SigmaType::SAny.into()),
                right,
                ctx,
            )
            .map(Compared::Equal)
        }
    };
    Ok(Compared::Items(Unfinished::Collections(a.clone(), b, 0)))
}

/// `equalColls` for two native token arrays after the outer MatchType.
/// Keep every charge separate and in the order of the boxed-pair walk, even
/// for a budget that runs out partway through an id or before the amount.
fn tokens_equal(
    a: &[([u8; 32], u64)],
    b: &[([u8; 32], u64)],
    cost: &mut CostAccumulator,
) -> Result<bool, EvalError> {
    if a.len() != b.len() {
        return Ok(false);
    }
    let mut compared = 0;
    let mut equal = true;
    for ((id, amount), (other_id, other_amount)) in a.iter().zip(b) {
        compared += 1;
        cost.add(JitCost::from_jit(cost_table::EQ_TUPLE))?;
        if !prim_coll_eq(cost, id, other_id, 128)? {
            equal = false;
            break;
        }
        cost.add(JitCost::from_jit(cost_table::EQ_PRIM))?;
        if amount != other_amount {
            equal = false;
            break;
        }
    }
    cost.add(cost_table::EQ_COLL.compute(compared)?)?;
    Ok(equal)
}

/// Materialize a `Value::Tokens` payload as the `Coll[(Coll[Byte], Long)]`
/// tuple view Scala's `equalColls` walks — one `Tuple(Coll[Byte], Long)` per
/// token. Used when the other side is a boxed collection.
pub(crate) fn token_tuple_values(tokens: &[([u8; 32], u64)]) -> Vec<Value> {
    tokens
        .iter()
        .map(|(id, amount)| {
            Value::Tuple(
                vec![
                    Value::CollBytes(id.to_vec().into()),
                    Value::Long(*amount as i64),
                ]
                .into(),
            )
        })
        .collect()
}

/// Scala `DataValueComparer.equalCOA_Prim`: primitive-array equality that
/// short-circuits BOTH value and cost at the first unequal element. Charges
/// `MatchType`, then `PerItemCost(15, 2, chunk_size)` over the COMPARED PREFIX
/// — the first-mismatch index + 1, or the full length when all elements are
/// equal — mirroring `addSeqCost(EQ_COA_<T>, i)` where `i` is the loop's
/// returned compared count. A length mismatch returns `false` after only the
/// `MatchType` charge (Scala returns before the per-item loop). For all-equal
/// (and empty) collections the compared count equals the length, so the cost is
/// identical to the prior full-length charge. The caller guarantees `a`/`b` are
/// the same primitive carrier.
fn prim_coll_eq<T: PartialEq>(
    cost: &mut CostAccumulator,
    a: &[T],
    b: &[T],
    chunk_size: u32,
) -> Result<bool, EvalError> {
    cost.add(JitCost::from_jit(cost_table::MATCH_TYPE))?;
    if a.len() != b.len() {
        return Ok(false);
    }
    let all_eq = a == b;
    let k_eff = if all_eq {
        a.len()
    } else {
        // Up to and including the first unequal pair.
        a.iter().zip(b).take_while(|(x, y)| x == y).count() + 1
    } as u32;
    let eq_coa = CostKind::PerItem {
        base: JitCost::from_jit(15),
        per_chunk: JitCost::from_jit(2),
        chunk_size,
    };
    cost.add(eq_coa.compute(k_eff)?)?;
    Ok(all_eq)
}

/// Defensive fallback for the unreachable case where two operands reaching
/// equality are not the same primitive carrier (the operands have one type,
/// out). Charges the prior full-length cost and defers the boolean to the
/// uncosted authority.
fn prim_coll_eq_fallback(
    cost: &mut CostAccumulator,
    left: &Value,
    right: &Value,
    ctx: &ReductionContext<'_>,
) -> Result<bool, EvalError> {
    // The comparer returns after its lone `MatchType` when the other side is
    // not a collection or holds another item type, before any item.
    if !super::helpers::is_coll_value(right)
        || super::helpers::coll_elem_type(left) != super::helpers::coll_elem_type(right)
    {
        cost.add(JitCost::from_jit(cost_table::MATCH_TYPE))?;
        return Ok(false);
    }
    let match_len = coll_len(left, ctx) == coll_len(right, ctx);
    cost_table::add_eq_cost(cost, left, match_len)?;
    super::helpers::values_equal(left, right, ctx)
}

/// Tree-height byte stored in the trailing position of an `ADDigest`
/// (32-byte digest || 1-byte height). Mirrors Scala
/// `AvlTreeData.treeHeight` and is the input the lookup-cost
/// per-item model multiplies against.
pub(crate) fn avl_tree_height(avl: &ergo_ser::sigma_value::AvlTreeData) -> u32 {
    // The trailing byte of a 33-byte digest is the tree height. After
    // `SAvlTree.updateDigest` the digest may be any length (incl. empty), so
    // this must NOT panic: an empty digest has no height byte -> 0 (matching
    // scrypto's `rootNodeHeight` initializer).
    avl.digest.last().copied().map(u32::from).unwrap_or(0)
}

/// The tree height to use for AVL per-op/lookup cost (`nItems`). scrypto's
/// `BatchAVLVerifier` sets `rootNodeHeight = startingDigest.last` (= the
/// digest's height byte) only AFTER its metadata `require`s pass — chiefly
/// `require(keyLength > 0)`. If the metadata itself is rejected (a tree with
/// `keyLength == 0`, or a wrapped-negative keyLength), reconstruction fails
/// BEFORE `rootNodeHeight` is set, so `treeHeight` stays 0. A bad PROOF on
/// otherwise-valid metadata fails AFTER `rootNodeHeight` is set, so the
/// height is still the digest byte. This distinction is consensus-visible in
/// the per-op cost (`Math.max(treeHeight, 1)` for mutators), so a tree with
/// invalid metadata must cost `nItems = 1`, not the digest height. On a
/// successful construction `keyLength > 0` holds, so this returns the digest
/// height as before.
///
/// The metadata `require`s are evaluated against the SIGNED `Int` view Scala
/// exposes: `require(keyLength > 0)` and `require(valueLengthOpt.forall(_ >=
/// 0))`. `key_length`/`value_length_opt` are now signed `i32` (a serialized
/// length above `i32::MAX` is read wrapped to a NEGATIVE value), so a wrapped
/// length is directly `< 0` here and correctly counts as invalid metadata.
pub(crate) fn avl_cost_height(avl: &ergo_ser::sigma_value::AvlTreeData) -> u32 {
    // scrypto's `BatchAVLVerifier` `require(startingDigest.length == labelLength
    // + 1)` (= 33) throws BEFORE `rootNodeHeight = startingDigest.last` is set,
    // so a non-33-byte digest (e.g. from `updateDigest`) yields a failed
    // reconstruction with treeHeight 0 — NOT the trailing byte. Without this
    // guard a 3-byte digest would mis-cost the lookup at height = its last byte.
    if avl.key_length > 0 && avl.value_length_opt.is_none_or(|v| v >= 0) && avl.digest.len() == 33 {
        avl_tree_height(avl)
    } else {
        0
    }
}

/// Why a script-level AVL verifier could not be built.
pub(crate) enum AvlConstructFailure {
    /// The proof's tree is taller than [`MAX_SCRIPT_AVL_PROOF_HEIGHT`]: the
    /// method call must fail.
    TooTall,
    /// The tree is within the consensus bound but taller than the active
    /// local script policy allows: the node declines the script.
    AboveLocalPolicy { height: usize, max: usize },
    /// Any other failure (invalid metadata, malformed proof, digest
    /// mismatch): the method's own failed-verifier result applies.
    Rejected,
    /// The key length is one the JVM cannot allocate an array for: the
    /// method call must fail.
    KeyTooLong,
}

/// Largest byte-array length HotSpot allocates. scrypto's verifier builds an
/// infinity key of `keyLength` bytes before it reads the proof; a longer array
/// fails with "Requested array size exceeds VM limit", whatever the heap size,
/// and the script fails instead of yielding the failed-verifier result.
/// <https://github.com/input-output-hk/scrypto/blob/v3.0.0/shared/src/main/scala/scorex/crypto/authds/avltree/batch/AuthenticatedTreeOps.scala#L33>
pub(crate) const JVM_MAX_KEY_LENGTH: i32 = i32::MAX - 2;

thread_local! {
    /// Trees unpacked from proofs during the evaluation in progress; `None`
    /// outside one.
    static PROOF_TREES: std::cell::RefCell<Option<crate::avl::ProofTrees>> =
        const { std::cell::RefCell::new(None) };
}

/// Start or stop keeping the trees of AVL proofs.
pub(super) fn keep_proof_trees(keep: bool) {
    let before = PROOF_TREES.with(|t| t.replace(keep.then(Default::default)));
    drop(before);
}

fn proof_tree_is_kept(avl: &ergo_ser::sigma_value::AvlTreeData, proof: &[u8]) -> bool {
    let key_length = usize::try_from(avl.key_length).unwrap_or(0);
    let value_length = avl.value_length_opt.map(|v| v as usize);
    PROOF_TREES.with(|trees| {
        let trees = trees.borrow();
        trees
            .as_ref()
            .is_some_and(|t| t.knows(proof, key_length, value_length))
    })
}

/// Construct an AVL proof verifier from AvlTreeData and proof bytes.
pub(crate) fn make_avl_verifier(
    avl: &ergo_ser::sigma_value::AvlTreeData,
    proof: &[u8],
) -> Result<crate::avl::AvlVerifier, AvlConstructFailure> {
    // Reject invalid metadata up front (scrypto `require(keyLength > 0)` /
    // `require(valueLengthOpt.forall(_ >= 0))` — these fail BEFORE the tree is
    // reconstructed, yielding reconstructedTree=None). Doing this here mirrors
    // Scala AND avoids passing a wrapped-negative length to the third-party
    // crate as a huge `usize`. `try_make_avl_verifier` maps this Err to None,
    // so the method arms degrade gracefully (contains→false, etc.).
    if avl.key_length > JVM_MAX_KEY_LENGTH {
        return Err(AvlConstructFailure::KeyTooLong);
    }
    if avl.key_length <= 0 || avl.value_length_opt.is_some_and(|v| v < 0) {
        return Err(AvlConstructFailure::Rejected);
    }
    PROOF_TREES
        .with(|trees| {
            let mut own = crate::avl::ProofTrees::default();
            let mut kept = trees.borrow_mut();
            // NO operation bound: Scala's script-level verifier
            // (`CAvlTreeVerifier.apply`, sigma master) constructs
            // `BatchAVLVerifier` from `(digest, proof, keyLength,
            // valueLengthOpt)` only — `maxNumOperations`/`maxDeletes` are
            // never passed on the evaluation path. The bound is a
            // block-level-verification concept (`ADProofs.verify`); adding
            // one here would reject proofs the reference accepts.
            kept.as_mut().unwrap_or(&mut own).verifier(
                &avl.digest,
                proof,
                avl.key_length as usize,
                avl.value_length_opt.map(|v| v as usize),
                crate::policy::avl_proof_height_bound(),
            )
        })
        .map_err(|e| match e {
            crate::avl::AvlVerifierError::TooTall { height, bound }
                if height <= MAX_SCRIPT_AVL_PROOF_HEIGHT =>
            {
                AvlConstructFailure::AboveLocalPolicy { height, max: bound }
            }
            crate::avl::AvlVerifierError::TooTall { .. } => AvlConstructFailure::TooTall,
            crate::avl::AvlVerifierError::Rejected(_) => AvlConstructFailure::Rejected,
        })
}

/// Construct an AVL verifier, degrading gracefully on ANY construction
/// failure — both the typed `Err` (digest mismatch) AND a panic from the
/// third-party `ergo-avltree` crate's eager proof-graph reconstruction
/// (a malformed/empty/truncated/0x00 proof panics inside
/// `BatchAVLVerifier::new`). Returns `None` on failure, mirroring scrypto,
/// where non-fatal reconstruction failures yield `reconstructedTree = None`
/// — so each SAvlTree method arm maps `None` to its Scala
/// per-method outcome (contains → false, get/getMany → error, insert
/// pre-v3 → error / v3+ → None, update/remove/insertOrUpdate → None)
/// instead of aborting the whole evaluation.
/// A key length the JVM cannot allocate ([`JVM_MAX_KEY_LENGTH`]) is NOT
/// degraded either: the reference's infinity-key allocation throws before any
/// proof is read, so every method that builds a verifier fails the script.
///
/// COST NOTE: a failed construction yields `digest = None`, but its
/// `treeHeight` is STILL the digest's height byte — scrypto sets
/// `rootNodeHeight = startingDigest.last` BEFORE the proof parse that fails
/// (BatchAVLVerifier), so `treeHeight` does not drop to 0 on failure.
/// Therefore the failure-path lookup/op per-item cost uses the digest height
/// (`avl_tree_height`), exactly as the success path — NOT zero. (Verified
/// against the JVM-blessed contains-on-bad-proof vector cost.)
///
/// [`crate::avl::AvlVerifier::new`] now self-guards construction panics (returns
/// `Err`), so this `catch_unwind` is belt-and-suspenders; a rejected
/// construction becomes `Ok(None)`, the fail-closed cost path.
///
/// A proof taller than [`MAX_SCRIPT_AVL_PROOF_HEIGHT`] is a failure that is
/// NOT degraded either: it returns `Err`, so the method call fails as a script
/// error whatever the method (never `None`, so never `contains = false`). A
/// proof above the active local script policy likewise returns `Err`, with its
/// own error so that callers can tell a decline from an invalid script.
pub(crate) fn try_make_avl_verifier(
    avl: &ergo_ser::sigma_value::AvlTreeData,
    proof: &[u8],
) -> Result<Option<crate::avl::AvlVerifier>, EvalError> {
    crate::policy::spend(100 + proof.len() as u64 / 32)?;
    if !proof_tree_is_kept(avl, proof) {
        // Every node is built and labelled. A leaf or a bare label takes this
        // many bytes at the least, with the internal node above it.
        let pair = (2 + avl.key_length.max(0) as u64).min(34);
        crate::policy::spend(proof.len() as u64 / pair * 70 + proof.len() as u64 / 8)?;
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        make_avl_verifier(avl, proof)
    })) {
        Ok(Ok(bv)) => Ok(Some(bv)),
        Ok(Err(AvlConstructFailure::TooTall)) => Err(EvalError::RuntimeException(
            "AVL proof tree is taller than the script-level bound",
        )),
        Ok(Err(AvlConstructFailure::AboveLocalPolicy { height, max })) => {
            Err(EvalError::AvlProofHeightPolicy { height, max })
        }
        Ok(Err(AvlConstructFailure::KeyTooLong)) => Err(EvalError::RuntimeException(
            "AVL key length exceeds the JVM array size limit",
        )),
        Ok(Err(AvlConstructFailure::Rejected)) | Err(_) => Ok(None),
    }
}

/// Get the length of a collection value (for per-item costing).
pub(crate) fn collection_len(coll: &Value, ctx: &ReductionContext) -> usize {
    match coll {
        Value::CollBytes(v) => v.len(),
        Value::CollShort(v) => v.len(),
        Value::CollInt(v) => v.len(),
        Value::CollLong(v) => v.len(),
        Value::CollBool(v) => v.len(),
        Value::CollSigmaProp(v) => v.len(),
        Value::CollBox(v) => v.len(),
        Value::CollHeader(v) => v.len(),
        Value::Tokens(v) => v.len(),
        // `CollGeneric` is the boxed-element coll carrier (Coll[Tuple]
        // etc.); a real `Value::Tuple` is not a collection and falls
        // through to the `_ => 0` non-coll branch below.
        Value::CollGeneric(v, _) | Value::CollLegacyPair(v, _, _) => v.len(),
        Value::Tuple(v) if super::helpers::tuple_is_runtime_coll(v) => v.len(),
        Value::BoxCollection(src) => match src {
            BoxSource::Outputs => ctx.outputs.len(),
            BoxSource::Inputs => ctx.inputs.len(),
            BoxSource::DataInputs => ctx.data_inputs.len(),
        },
        _ => 0,
    }
}

#[cfg(test)]
mod prim_coll_eq_tests {
    use super::*;

    // ----- helpers -----

    fn eq_cost(a: &[u8], b: &[u8]) -> (u64, bool) {
        let mut c = CostAccumulator::recording_only();
        let eq = prim_coll_eq(&mut c, a, b, 128).expect("prim_coll_eq");
        (c.total().value(), eq)
    }

    // ----- happy path -----

    /// `equalCOA_Prim`: the per-item cost scales with the COMPARED prefix
    /// (first-mismatch index + 1), so an early mismatch costs strictly less than
    /// a late one — the Scala short-circuit the prior full-length charge missed.
    #[test]
    fn collbytes_eq_cost_short_circuits_at_first_mismatch() {
        let base = vec![0u8; 512];
        let mut early = base.clone();
        early[0] = 1; // mismatch at index 0 -> compared 1
        let mut late = base.clone();
        late[500] = 1; // mismatch at index 500 -> compared 501

        let (c_early, e_early) = eq_cost(&base, &early);
        let (c_late, e_late) = eq_cost(&base, &late);
        assert!(!e_early && !e_late, "both differ -> not equal");
        assert!(
            c_early < c_late,
            "early mismatch must cost less than late: {c_early} vs {c_late}"
        );
    }

    /// All-equal bills over the full length (compared count == length), so the
    /// cost is unchanged from the prior full-length charge.
    #[test]
    fn collbytes_eq_cost_all_equal_bills_full_length() {
        let base = vec![7u8; 512];
        let (c_eq, eq) = eq_cost(&base, &base);
        let mut last = base.clone();
        last[511] = 9; // mismatch at the last index -> compared 512 == length
        let (c_full, _) = eq_cost(&base, &last);
        assert!(eq, "identical colls are equal");
        assert_eq!(
            c_eq, c_full,
            "all-equal must bill the same as a last-element mismatch (both compare all)"
        );
    }

    // ----- error paths -----

    /// A length mismatch returns `false` after only the `MatchType` charge —
    /// Scala returns before the per-item loop, so no per-item cost is billed.
    #[test]
    fn collbytes_eq_cost_length_mismatch_charges_only_match_type() {
        let (c, eq) = eq_cost(&vec![0u8; 512], &[0u8; 10]);
        assert!(!eq, "different lengths -> not equal");
        assert_eq!(
            c,
            cost_table::MATCH_TYPE,
            "length mismatch bills only MatchType, no per-item"
        );
    }

    /// Two empty colls are equal; the compared count is 0, so the cost is
    /// `MatchType` + `PerItemCost.compute(0)` (the base, no chunks).
    #[test]
    fn collbytes_eq_cost_empty_collections() {
        let (c, eq) = eq_cost(&[], &[]);
        assert!(eq, "empty colls are equal");
        let base = CostKind::PerItem {
            base: JitCost::from_jit(15),
            per_chunk: JitCost::from_jit(2),
            chunk_size: 128,
        }
        .compute(0)
        .unwrap()
        .value();
        assert_eq!(
            c,
            cost_table::MATCH_TYPE + base,
            "empty: MatchType + base cost over 0 items"
        );
    }

    /// The short-circuit holds across the non-byte chunk sizes (Short=96,
    /// Int=64, Long=48) — `prim_coll_eq` is generic over the carrier, so an
    /// early mismatch must cost less than a late one at every chunk size.
    #[test]
    fn prim_coll_eq_short_circuits_across_chunk_sizes() {
        fn cost_i32(a: &[i32], b: &[i32], chunk: u32) -> u64 {
            let mut c = CostAccumulator::recording_only();
            prim_coll_eq(&mut c, a, b, chunk).expect("prim_coll_eq");
            c.total().value()
        }
        for chunk in [96u32, 64, 48] {
            let base = vec![0i32; 200];
            let mut early = base.clone();
            early[0] = 1;
            let mut late = base.clone();
            late[199] = 1;
            let c_early = cost_i32(&base, &early, chunk);
            let c_late = cost_i32(&base, &late, chunk);
            assert!(
                c_early < c_late,
                "chunk {chunk}: early {c_early} must cost less than late {c_late}"
            );
        }
    }
}

#[cfg(test)]
mod token_eq_tests {
    use super::*;
    use ergo_ser::sigma_type::SigmaType;

    // ----- helpers -----

    fn tok(id_fill: u8, amount: u64) -> ([u8; 32], u64) {
        ([id_fill; 32], amount)
    }

    /// Top-level EQ cost (and boolean) for two values, via the real
    /// `eq_with_cost` entry the EQ/NEQ opcode uses.
    fn cost_eq(left: &Value, right: &Value) -> (u64, bool) {
        let c = ReductionContext::minimal(500_000, 0);
        let mut acc = CostAccumulator::recording_only();
        let eq = eq_with_cost(left, right, &c, &mut acc).expect("eq_with_cost");
        (acc.total().value(), eq)
    }

    // Oracle (Scala `DataValueComparer`, case 2 Coll -> `equalColls` fallback,
    // token id 32 bytes): outer MatchType(1) + per compared token
    //   [EQ_Tuple(4) + id(MatchType(1) + EQ_COA_Byte over compared bytes = 17)
    //    + amount EQ_Prim(3), the amount skipped by the tuple `&&` if the id
    //    already differs] + EQ_Coll(10,2,1) over the compared token count.
    // 1 equal 32-byte token => 1 + (4+18+3) + 12 = 38.

    // ----- happy path -----

    #[test]
    fn token_eq_single_equal_bills_38() {
        let t = Value::Tokens(vec![tok(0xAA, 100)].into());
        let (c, eq) = cost_eq(&t, &t.clone());
        assert!(eq, "identical single-token colls are equal");
        assert_eq!(c, 38);
    }

    #[test]
    fn token_eq_empty_bills_11() {
        let t = Value::Tokens(vec![].into());
        let (c, eq) = cost_eq(&t, &t.clone());
        assert!(eq, "empty token colls are equal");
        assert_eq!(c, 11); // 1 + EQ_Coll.compute(0)=10
    }

    // ----- error paths -----

    #[test]
    fn token_eq_length_mismatch_bills_only_match_type() {
        let l = Value::Tokens(vec![tok(0xAA, 100)].into());
        let r = Value::Tokens(vec![].into());
        let (c, eq) = cost_eq(&l, &r);
        assert!(!eq, "different lengths -> not equal");
        assert_eq!(c, cost_table::MATCH_TYPE);
    }

    // ----- short-circuit (Scala `equalColls` stops at first unequal token) -----

    /// A mismatch in the FIRST token compares only one token; a mismatch in the
    /// SECOND compares both. The prior full-length charge billed both regardless
    /// (65 for either) — this is the short-circuit overcharge the fix removes.
    #[test]
    fn token_eq_short_circuits_at_first_unequal_token() {
        let base = Value::Tokens(vec![tok(0xAA, 1), tok(0xBB, 2)].into());
        // first token's amount differs -> id equal, amount compared, stop:
        // 1 + 25 + EQ_Coll(1)=12 = 38
        let first_diff = Value::Tokens(vec![tok(0xAA, 9), tok(0xBB, 2)].into());
        // second token differs -> both compared: 1 + 25 + 25 + EQ_Coll(2)=14 = 65
        let second_diff = Value::Tokens(vec![tok(0xAA, 1), tok(0xBB, 9)].into());
        let (c_first, e1) = cost_eq(&base, &first_diff);
        let (c_second, e2) = cost_eq(&base, &second_diff);
        assert!(!e1 && !e2);
        assert_eq!(c_first, 38, "first-token mismatch compares only 1 token");
        assert_eq!(c_second, 65, "second-token mismatch compares both tokens");
    }

    /// When a token id differs, Scala's tuple `&&` skips the amount comparison,
    /// so no `EQ_Prim` is billed for the amount: 1 + (EQ_Tuple 4 + id 18) + 12 = 35.
    #[test]
    fn token_eq_id_mismatch_skips_amount_cost() {
        let base = Value::Tokens(vec![tok(0xAA, 1)].into());
        let id_diff = Value::Tokens(vec![tok(0xBB, 1)].into());
        let (c, eq) = cost_eq(&base, &id_diff);
        assert!(!eq);
        assert_eq!(c, 35);
    }

    #[test]
    fn native_token_comparison_matches_boxed_pairs_at_every_budget() {
        let ctx = ReductionContext::minimal(500_000, 0);
        let boxed = |ts: &[([u8; 32], u64)]| {
            let pair = SigmaType::tuple(vec![SigmaType::coll(SigmaType::SByte), SigmaType::SLong]);
            Value::CollGeneric(token_tuple_values(ts).into(), pair.into())
        };
        let compare = |a: &Value, b: &Value, limit| {
            let mut cost = CostAccumulator::new(JitCost::from_jit(limit));
            let result = eq_with_cost(a, b, &ctx, &mut cost).map_err(|e| format!("{e:?}"));
            (result, cost.total(), cost.checked_peak())
        };
        let left = vec![tok(1, u64::MAX), tok(2, 20), tok(3, 30)];
        for right in [
            left.clone(),
            vec![],
            vec![tok(0, 1), tok(2, 20), tok(3, 30)],
            vec![tok(1, u64::MAX), tok(2, 21), tok(3, 30)],
            vec![tok(1, u64::MAX), tok(2, 20), tok(4, 30)],
        ] {
            let a = Value::Tokens(left.clone().into());
            let b = Value::Tokens(right.clone().into());
            let (pairs_a, pairs_b) = (boxed(&left), boxed(&right));
            for limit in 0..=cost_eq(&pairs_a, &pairs_b).0 {
                let expected = compare(&pairs_a, &pairs_b, limit);
                assert_eq!(compare(&a, &b, limit), expected, "limit {limit}");
                assert_eq!(compare(&a, &pairs_b, limit), expected, "limit {limit}");
                assert_eq!(compare(&pairs_a, &b, limit), expected, "limit {limit}");
            }
        }
    }

    // ----- cross-carrier (CollGeneric tuple carrier vs Tokens) -----

    /// A token collection can reach equality as the `CollGeneric` tuple carrier
    /// on one side and `Tokens` on the other. Previously `eq_coll_fallback` did
    /// not materialize a right-hand `Tokens`, returning after only the outer
    /// MatchType (cost 1) — an UNDERCHARGE. It must now bill the full
    /// per-element cost, identical to the `Tokens == Tokens` path (38).
    #[test]
    fn token_eq_cross_carrier_charges_full_elements() {
        let tokens = Value::Tokens(vec![tok(0xAA, 100)].into());
        let token_elem =
            SigmaType::STuple(vec![SigmaType::coll(SigmaType::SByte), SigmaType::SLong].into());
        let as_generic = Value::CollGeneric(
            vec![Value::Tuple(
                vec![
                    Value::CollBytes([0xAA; 32].to_vec().into()),
                    Value::Long(100),
                ]
                .into(),
            )]
            .into(),
            token_elem.into(),
        );
        // left = CollGeneric (-> eq_coll_fallback), right = Tokens.
        let (c, eq) = cost_eq(&as_generic, &tokens);
        assert!(eq, "same tokens via different carriers are equal");
        assert_eq!(c, 38);
    }
}
