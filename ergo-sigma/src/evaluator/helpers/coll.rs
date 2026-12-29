//! Collection helpers: the `CollKind` element-kind tag and the
//! runtime-collection <-> `Vec<Value>` conversions/inference used across the
//! evaluator. Also hosts `strict_value_sigma_type`/`contains_sany`, which are
//! consumed only by `infer_collection`.

use std::rc::Rc;

use ergo_ser::opcode::Expr;
use ergo_ser::sigma_type::{SigmaType, TypeRef};
use ergo_ser::sigma_value::SigmaValue;

use super::*;
use crate::evaluator::types::*;

#[derive(Clone, Copy)]
pub(crate) enum CollKind {
    Byte,
    Short,
    Int,
    Long,
    Bool,
    SigmaProp,
    Box,
    Header,
    Tuple,
    Token,
}

#[cfg(test)]
thread_local! {
    /// Elements this thread has unpacked into one boxed `Value` each through
    /// [`collection_to_values`]. Tests use it to show that a path copies a
    /// typed carrier instead of boxing every element.
    pub(crate) static UNPACKED_ELEMENTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The error [`collection_to_values`] reports for a value that is not a
/// collection.
/// The reference's `MaxArrayLength`: every array-backed collection
/// (`CollOverArray`) requires at most this many items, and v5+ array
/// concatenation checks it before allocating.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/util/package.scala#L6-L28>
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/data/CollsOverArrays.scala#L13-L14>
pub(crate) const MAX_ARRAY_LENGTH: usize = 100_000;

/// Fail like the reference when a collection result would hold more than
/// [`MAX_ARRAY_LENGTH`] items.
pub(crate) fn check_array_length(len: usize) -> Result<(), EvalError> {
    if len > MAX_ARRAY_LENGTH {
        Err(EvalError::RuntimeException(
            "collection exceeds the 100000-item array limit",
        ))
    } else {
        Ok(())
    }
}

/// Whether the reference represents a tuple as a collection at run time.
/// Every tuple except a pair is a `Coll[Any]` there (`TupleData`), so the
/// collection operations read its items one by one; a pair is a `Tuple2`
/// and is not a collection.
pub(crate) fn tuple_is_runtime_coll(items: &Items) -> bool {
    items.len() != 2
}

/// Whether `expr` has static type `Any`, such as a `ByIndex` over a non-pair
/// tuple. The reference types such an item `SAny` (`STuple` is an `SCollection[SAny]`), and operations
/// that pick their implementation from an operand's static type (`==`, the
/// arithmetic nodes, method calls, `Global.serialize`) fail on it.
pub(crate) fn is_any_typed_tuple_item(
    expr: &ergo_ser::opcode::Expr,
    constants: &[(SigmaType, ergo_ser::sigma_value::SigmaValue)],
) -> bool {
    // The recorded node types mirror the reference's `Value.tpe`, which also
    // carries an item's `Any` through bindings and `If`; the syntactic test
    // below covers evaluation without a recorded table.
    if let Some(tpe) = crate::evaluator::static_types::node_type(expr) {
        return tpe == SigmaType::SAny;
    }
    let ergo_ser::opcode::Expr::Op(node) = expr else {
        return false;
    };
    use ergo_ser::opcode::Payload;
    let input = match (node.opcode, &node.payload) {
        (0xB2, Payload::ByIndex { input, .. }) => input,
        // `Coll.apply`, the method form of `ByIndex`.
        (
            0xDC,
            Payload::MethodCall {
                type_id: 12,
                method_id: 10,
                obj,
                ..
            },
        ) => obj,
        _ => return false,
    };
    matches!(
        super::infer_expr_type(input, &std::collections::HashMap::new(), constants),
        Some(SigmaType::STuple(items)) if items.len() != 2
    )
}

/// Whether an arithmetic node over this left operand has no implementation to
/// pick: the reference looks it up by the operand's static type
/// (`ArithOp.impls`), and only numeric types have one.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/data/shared/src/main/scala/sigma/ast/trees.scala#L731-L748>
pub(crate) fn has_no_numeric_implementation(
    expr: &ergo_ser::opcode::Expr,
    constants: &[(SigmaType, ergo_ser::sigma_value::SigmaValue)],
) -> bool {
    is_any_typed_tuple_item(expr, constants)
        || crate::evaluator::static_types::node_type(expr).is_some_and(|t| !t.is_numeric())
}

/// [`is_any_typed_tuple_item`] for `expr` or any item of a tuple built by
/// `expr` (`Global.serialize` writes a tuple's items by their static types).
pub(crate) fn has_any_typed_tuple_item(
    expr: &ergo_ser::opcode::Expr,
    constants: &[(SigmaType, ergo_ser::sigma_value::SigmaValue)],
) -> bool {
    if is_any_typed_tuple_item(expr, constants) {
        return true;
    }
    match expr {
        ergo_ser::opcode::Expr::Op(node) => match (node.opcode, &node.payload) {
            (0x86, ergo_ser::opcode::Payload::Tuple { items }) => {
                items.iter().any(|i| has_any_typed_tuple_item(i, constants))
            }
            _ => false,
        },
        _ => false,
    }
}

pub(crate) fn any_typed_operand() -> EvalError {
    EvalError::RuntimeException(
        "operation on an operand of a static type without an implementation, such as Any",
    )
}

fn is_runtime_coll_tuple(v: &Value) -> bool {
    matches!(v, Value::Tuple(items) if tuple_is_runtime_coll(items))
}

fn is_primitive_array(v: &Value) -> bool {
    matches!(
        v,
        Value::CollBytes(_)
            | Value::CollShort(_)
            | Value::CollInt(_)
            | Value::CollLong(_)
            | Value::CollBool(_)
    )
}

/// Whether copying `arg`'s backing array into an array of `receiver`'s class
/// fails on the reference, when either side is a non-pair tuple (an object
/// array there). `System.arraycopy` and the array casts in `append` and
/// `patch` refuse to mix a primitive array with an object array, and an
/// object array is only assignable to an object-array receiver. `false`
/// when no tuple is involved: other array classes are checked elsewhere.
pub(crate) fn tuple_array_class_mismatch(receiver: &Value, arg: &Value) -> bool {
    let receiver_tuple = is_runtime_coll_tuple(receiver);
    let arg_tuple = is_runtime_coll_tuple(arg);
    if !receiver_tuple && !arg_tuple {
        return false;
    }
    if is_primitive_array(receiver) || is_primitive_array(arg) {
        return true;
    }
    arg_tuple
        && !(receiver_tuple
            || matches!(receiver, Value::CollGeneric(_, t) if **t == SigmaType::SAny))
}

pub(crate) fn not_a_collection(value: &Value) -> EvalError {
    EvalError::TypeError {
        expected: "collection for lambda operation",
        got: format!("{value:?}"),
    }
}

/// Length of a collection whose elements [`fast_element`] reads in place;
/// `None` for every other carrier (callers then take the unpacking path).
/// Element access must not convert the whole collection: the reference
/// indexes its arrays directly, so a per-call copy turns a cheaply charged
/// loop into quadratic work.
pub(crate) fn fast_len(coll: &Value) -> Option<usize> {
    match coll {
        Value::CollBytes(v) => Some(v.len()),
        Value::CollShort(v) => Some(v.len()),
        Value::CollInt(v) => Some(v.len()),
        Value::CollLong(v) => Some(v.len()),
        Value::CollBool(v) => Some(v.len()),
        Value::CollSigmaProp(v) => Some(v.len()),
        Value::CollBox(v) => Some(v.len()),
        Value::CollGeneric(v, _) | Value::CollLegacyPair(v, _, _) => Some(v.len()),
        Value::Tuple(v) if tuple_is_runtime_coll(v) => Some(v.len()),
        _ => None,
    }
}

/// Element `i` of a [`fast_len`] carrier, in the shape
/// [`collection_to_values`] gives it.
pub(crate) fn fast_element(coll: &Value, i: usize) -> Option<Value> {
    match coll {
        Value::CollBytes(v) => v.get(i).map(|b| Value::Byte(*b as i8)),
        Value::CollShort(v) => v.get(i).copied().map(Value::Short),
        Value::CollInt(v) => v.get(i).copied().map(Value::Int),
        Value::CollLong(v) => v.get(i).copied().map(Value::Long),
        Value::CollBool(v) => v.get(i).copied().map(Value::Bool),
        Value::CollSigmaProp(v) => v.get(i).cloned().map(Value::SigmaProp),
        Value::CollBox(v) => v.item(i),
        Value::CollGeneric(v, _) | Value::CollLegacyPair(v, _, _) => v.item(i),
        Value::Tuple(v) if tuple_is_runtime_coll(v) => v.get(i).cloned(),
        _ => None,
    }
}

/// `coll.slice(from, until)` (clamped, `from <= until`) for the primitive
/// carriers and boxed-element collections, as a view of the same storage;
/// `None` for any other carrier (the caller then takes the unpacking path).
/// A slice keeps its source's backing array class.
pub(crate) fn fast_slice(coll: &Value, from: usize, until: usize) -> Option<Value> {
    match coll {
        Value::CollBytes(v) => Some(Value::CollBytes(v.slice(from, until))),
        Value::CollShort(v) => Some(Value::CollShort(v.slice(from, until))),
        Value::CollInt(v) => Some(Value::CollInt(v.slice(from, until))),
        Value::CollLong(v) => Some(Value::CollLong(v.slice(from, until))),
        Value::CollBool(v) => Some(Value::CollBool(v.slice(from, until))),
        Value::CollSigmaProp(v) => Some(Value::CollSigmaProp(v.slice(from, until))),
        Value::CollBox(v) => Some(Value::CollBox(v.slice(from, until))),
        Value::CollGeneric(v, elem_type) => {
            Some(Value::CollGeneric(v.slice(from, until), elem_type.clone()))
        }
        _ => None,
    }
}

/// One token as the pair the reference holds.
fn token_pair((id, amount): &([u8; 32], u64)) -> Value {
    Value::Tuple(Items::pair(
        Value::CollBytes(id.to_vec().into()),
        Value::Long(*amount as i64),
    ))
}

/// `coll` as a list of items that every reader shares, where it is held in a
/// carrier that would build them each time: tokens, headers, and the boxes of
/// the transaction. Any other value as it is.
pub(crate) fn listed(coll: Value, ctx: &ReductionContext<'_>) -> Value {
    let view = match &coll {
        Value::Tokens(tokens) => tokens.view(),
        Value::CollHeader(headers) => headers.view(),
        // The source stands for its address.
        Value::BoxCollection(source) => (*source as usize, 0, 0),
        _ => return coll,
    };
    crate::evaluator::lowered::listed(&coll, view, || {
        let len = crate::evaluator::cost::collection_len(&coll, ctx);
        let items = CollItems::new((0..len).filter_map(|i| any_element(&coll, i)).collect());
        match &coll {
            Value::BoxCollection(_) => Value::CollBox(items),
            coll => {
                let elem = coll_elem_type(coll).unwrap_or(SigmaType::SAny);
                Value::CollGeneric(items, elem.into())
            }
        }
    })
}

/// The items of a collection held as a list, or whose new form is one
/// ([`listed`]). `None` for a carrier with an array of its own.
pub(crate) fn list_of(coll: &Value, ctx: &ReductionContext<'_>) -> Option<CollItems> {
    match coll {
        Value::CollGeneric(items, _) | Value::CollBox(items) => Some(items.clone()),
        Value::Tokens(_) | Value::BoxCollection(_) => match listed(coll.clone(), ctx) {
            Value::CollGeneric(items, _) | Value::CollBox(items) => Some(items),
            _ => None,
        },
        _ => None,
    }
}

/// A collection an operation built from the items of `source`.
pub(crate) fn new_list(source: &Value, items: CollItems, elem_type: TypeRef) -> Value {
    match source {
        Value::CollBox(_) | Value::BoxCollection(_) => Value::CollBox(items),
        _ => Value::CollGeneric(items, elem_type),
    }
}

/// Item `i`, below the collection's length, of any collection in the shape
/// [`collection_to_values`] gives it.
pub(crate) fn any_element(coll: &Value, i: usize) -> Option<Value> {
    match coll {
        Value::Tokens(tokens) => tokens.get(i).map(token_pair),
        Value::CollHeader(headers) => headers.get(i).cloned().map(Value::Header),
        Value::BoxCollection(source) => Some(Value::BoxRef {
            source: *source,
            index: i,
        }),
        coll => fast_element(coll, i),
    }
}

/// The items of a collection one at a time, in the shapes and with the kind
/// and the error [`collection_to_values`] gives them. An operation that looks
/// at each item once does not hold all of them boxed at the same time.
pub(crate) struct Elements {
    coll: Value,
    next: usize,
    len: usize,
}

impl Elements {
    pub(crate) fn of(
        coll: Value,
        ctx: &ReductionContext<'_>,
    ) -> Result<(CollKind, Self), EvalError> {
        let kind = match &coll {
            Value::CollBytes(_) => CollKind::Byte,
            Value::CollShort(_) => CollKind::Short,
            Value::CollInt(_) => CollKind::Int,
            Value::CollLong(_) => CollKind::Long,
            Value::CollBool(_) => CollKind::Bool,
            Value::CollSigmaProp(_) => CollKind::SigmaProp,
            Value::Tokens(_) => CollKind::Token,
            Value::CollGeneric(..) | Value::CollLegacyPair(..) => CollKind::Tuple,
            Value::CollBox(_) | Value::BoxCollection(_) => CollKind::Box,
            Value::Tuple(items) if tuple_is_runtime_coll(items) => CollKind::Tuple,
            Value::CollHeader(_) => CollKind::Header,
            _ => return Err(not_a_collection(&coll)),
        };
        let len = crate::evaluator::cost::collection_len(&coll, ctx);
        let coll = listed(coll, ctx);
        Ok((kind, Self { coll, next: 0, len }))
    }
}

impl Iterator for Elements {
    type Item = Value;
    fn next(&mut self) -> Option<Value> {
        let i = self.next;
        if i >= self.len {
            return None;
        }
        self.next += 1;
        any_element(&self.coll, i)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.len - self.next;
        (left, Some(left))
    }
}

/// Decompose a collection Value into (element_kind, items).
pub(crate) fn collection_to_values(
    coll: Value,
    ctx: &ReductionContext<'_>,
) -> Result<(CollKind, Vec<Value>), EvalError> {
    let kind = match &coll {
        Value::Tokens(_) => Some(CollKind::Token),
        Value::CollHeader(_) => Some(CollKind::Header),
        Value::BoxCollection(_) => Some(CollKind::Box),
        _ => None,
    };
    let unpacked = match listed(coll, ctx) {
        // Coll[Byte] stays as Vec<u8> in storage; elements surface
        // as Value::Byte at the element boundary (typed carrier).
        Value::CollBytes(bytes) => Ok((
            CollKind::Byte,
            bytes.into_iter().map(|b| Value::Byte(b as i8)).collect(),
        )),
        Value::CollShort(shorts) => Ok((
            CollKind::Short,
            shorts.into_iter().map(Value::Short).collect(),
        )),
        Value::CollInt(ints) => Ok((CollKind::Int, ints.into_iter().map(Value::Int).collect())),
        Value::CollLong(longs) => {
            Ok((CollKind::Long, longs.into_iter().map(Value::Long).collect()))
        }
        Value::CollBool(bools) => {
            Ok((CollKind::Bool, bools.into_iter().map(Value::Bool).collect()))
        }
        Value::CollSigmaProp(props) => Ok((
            CollKind::SigmaProp,
            props.into_iter().map(Value::SigmaProp).collect(),
        )),
        // CollGeneric is the boxed-element collection carrier. A pair
        // is not a collection; other tuples are (arm below). The tagged `elem_type`
        // is discarded here; downstream callers that need it should
        // capture via `coll_elem_type` on the input value.
        Value::CollGeneric(items, _) | Value::CollLegacyPair(items, _, _) => {
            Ok((kind.unwrap_or(CollKind::Tuple), items.into_vec()))
        }
        Value::CollBox(items) => Ok((CollKind::Box, items.into_vec())),
        // A non-pair tuple is a `Coll[Any]` at run time (see
        // `tuple_is_runtime_coll`); its items are read as they are.
        Value::Tuple(items) if tuple_is_runtime_coll(&items) => {
            Ok((CollKind::Tuple, items.into_vec()))
        }
        other => Err(not_a_collection(&other)),
    };
    if let Ok((_, items)) = &unpacked {
        crate::policy::spend(items.len() as u64)?;
    }
    #[cfg(test)]
    if let Ok((_, items)) = &unpacked {
        UNPACKED_ELEMENTS.with(|count| count.set(count.get() + items.len()));
    }
    unpacked
}

/// Recover the static element `SigmaType` of a collection-shaped
/// `Value`. Used by callers of `values_to_collection` and
/// `Value::CollGeneric` constructors that need to preserve or derive
/// the element type from an input collection (Filter / Slice /
/// Append / Reverse / flatMap / zip element-shape).
/// Returns `None` for non-collection values.
pub(crate) fn coll_elem_type(v: &Value) -> Option<SigmaType> {
    match v {
        Value::CollBytes(_) => Some(SigmaType::SByte),
        Value::CollShort(_) => Some(SigmaType::SShort),
        Value::CollInt(_) => Some(SigmaType::SInt),
        Value::CollLong(_) => Some(SigmaType::SLong),
        Value::CollBool(_) => Some(SigmaType::SBoolean),
        Value::CollSigmaProp(_) => Some(SigmaType::SSigmaProp),
        Value::CollBox(_) | Value::BoxCollection(_) => Some(SigmaType::SBox),
        Value::CollHeader(_) => Some(SigmaType::SHeader),
        // Tokens are `Coll[(Coll[Byte], Long)]` in Scala.
        Value::Tokens(_) => Some(SigmaType::STuple(
            vec![SigmaType::coll(SigmaType::SByte), SigmaType::SLong].into(),
        )),
        Value::CollGeneric(_, elem_type) | Value::CollLegacyPair(_, elem_type, _) => {
            Some((**elem_type).clone())
        }
        // A non-pair tuple is a `Coll[Any]` at run time.
        Value::Tuple(items) if tuple_is_runtime_coll(items) => Some(SigmaType::SAny),
        _ => None,
    }
}

/// Reassemble filtered items into the same collection type as the source.
/// Used by Filter (output elements are same type as input).
/// Fails if any element doesn't match the expected kind.
///
/// `elem_type` is required to construct the `CollGeneric` fallback —
/// callers usually derive it from the input collection via
/// `coll_elem_type`. Typed primitive kinds ignore the parameter.
pub(crate) fn values_to_collection(
    kind: CollKind,
    items: Vec<Value>,
    elem_type: SigmaType,
) -> Result<Value, EvalError> {
    match kind {
        CollKind::Int => {
            let mut v = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Int(n) => v.push(n),
                    _ => {
                        return Err(EvalError::TypeError {
                            expected: "Int in collection",
                            got: format!("{item:?}"),
                        })
                    }
                }
            }
            Ok(Value::CollInt(v.into()))
        }
        CollKind::Long => {
            let mut v = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Long(n) => v.push(n),
                    _ => {
                        return Err(EvalError::TypeError {
                            expected: "Long in collection",
                            got: format!("{item:?}"),
                        })
                    }
                }
            }
            Ok(Value::CollLong(v.into()))
        }
        CollKind::Bool => {
            let mut v = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Bool(b) => v.push(b),
                    _ => {
                        return Err(EvalError::TypeError {
                            expected: "Bool in collection",
                            got: format!("{item:?}"),
                        })
                    }
                }
            }
            Ok(Value::CollBool(v.into()))
        }
        CollKind::SigmaProp => {
            let mut v = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::SigmaProp(sb) => v.push(sb),
                    _ => {
                        return Err(EvalError::TypeError {
                            expected: "SigmaProp in collection",
                            got: format!("{item:?}"),
                        })
                    }
                }
            }
            Ok(Value::CollSigmaProp(v.into()))
        }
        CollKind::Byte => {
            let mut v = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Byte(n) => v.push(n as u8),
                    _ => {
                        return Err(EvalError::TypeError {
                            expected: "Byte in collection",
                            got: format!("{item:?}"),
                        })
                    }
                }
            }
            Ok(Value::CollBytes(v.into()))
        }
        CollKind::Short => {
            let mut v = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Short(n) => v.push(n),
                    _ => {
                        return Err(EvalError::TypeError {
                            expected: "Short in collection",
                            got: format!("{item:?}"),
                        })
                    }
                }
            }
            Ok(Value::CollShort(v.into()))
        }
        // Box: typed CollBox (preserves element type even when empty)
        CollKind::Box => Ok(Value::CollBox(items.into())),
        // Header: typed CollHeader
        CollKind::Header => {
            let mut v = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Header(h) => v.push(h),
                    _ => {
                        return Err(EvalError::TypeError {
                            expected: "Header in collection",
                            got: format!("{item:?}"),
                        })
                    }
                }
            }
            Ok(Value::CollHeader(v.into()))
        }
        // Token pairs stay boxed: `Value::Tokens` is the one array of pairs
        // `SBox.tokens` gives, and a collection built from its items is held
        // as two columns in the reference, as every collection of pairs is.
        // Fallback: boxed-element collection. The `elem_type` carried
        // here flows from the caller's static type knowledge (input
        // collection's elem type, IR-inferred type, etc.) so an
        // empty result preserves the original `Coll[T]` shape.
        _ => Ok(Value::CollGeneric(items.into(), elem_type.into())),
    }
}

/// Infer collection type from mapper output elements (used by MapCollection).
/// Unlike values_to_collection, this doesn't have a predetermined kind —
/// it infers from the first element. When empty, derives the output type from
/// the mapper body using structural type inference on the IR.
/// Whether `tpe` is known exactly: no `Any` and no type variable in it.
pub(crate) fn is_exact_type(tpe: &SigmaType) -> bool {
    !tpe.has_any() && !tpe.has_type_var()
}

pub(crate) fn infer_collection(
    items: Vec<Value>,
    mapper_body: &Expr,
    param_bindings: &dyn super::VarTypes,
    constants: &[(SigmaType, SigmaValue)],
) -> Result<Value, EvalError> {
    // The reference builds the result at the mapper's declared result type
    // (`MapCollection.tpe`, transformers.scala:43), recorded for the body when
    // it is exact. Without it the type is derived, from the values the function
    // captured if need be.
    let inferred = crate::evaluator::static_types::node_type(mapper_body)
        .filter(is_exact_type)
        .or_else(|| infer_expr_type(mapper_body, param_bindings, constants));
    if items.is_empty() {
        let kind = inferred.as_ref().and_then(sigma_type_to_coll_kind);
        return match kind {
            Some(CollKind::Byte) => Ok(Value::CollBytes(vec![].into())),
            Some(CollKind::Short) => Ok(Value::CollShort(vec![].into())),
            Some(CollKind::Int) => Ok(Value::CollInt(vec![].into())),
            Some(CollKind::Long) => Ok(Value::CollLong(vec![].into())),
            Some(CollKind::Bool) => Ok(Value::CollBool(vec![].into())),
            Some(CollKind::SigmaProp) => Ok(Value::CollSigmaProp(vec![].into())),
            Some(CollKind::Box) => Ok(Value::CollBox(vec![].into())),
            Some(CollKind::Header) => Ok(Value::CollHeader(vec![].into())),
            // Empty boxed-element coll — tag with the inferred elem
            // type when available; fall back to `SAny` so serialize-
            // back paths still reject loudly rather than emit wrong
            // bytes.
            _ => Ok(Value::CollGeneric(
                Vec::new().into(),
                inferred.unwrap_or(SigmaType::SAny).into(),
            )),
        };
    }
    // Prefer the mapper-body's IR-inferred element type when it's
    // available. Falling back only to `value_to_sigma_type(&items[0])`
    // degrades for `[None, Some(x)]` (first item recovers as
    // `SOption(SAny)`) — IR inference recovers `SOption(T)` from the
    // mapper body and threads `T` through. If IR inference fails,
    // scan items for the first concrete recovery before defaulting
    // to `SAny`.
    let ir_elem_type = inferred;
    let kind = match &items[0] {
        Value::Byte(_) => CollKind::Byte,
        Value::Short(_) => CollKind::Short,
        Value::Int(_) => CollKind::Int,
        Value::Long(_) => CollKind::Long,
        Value::Bool(_) => CollKind::Bool,
        Value::SigmaProp(_) => CollKind::SigmaProp,
        Value::SelfBox | Value::BoxRef { .. } => return Ok(Value::CollBox(items.into())),
        _ => {
            let elem_type = ir_elem_type
                .clone()
                .or_else(|| items.iter().find_map(strict_value_sigma_type))
                .unwrap_or(SigmaType::SAny);
            return Ok(Value::CollGeneric(items.into(), elem_type.into()));
        }
    };
    let elem_type = ir_elem_type
        .or_else(|| items.iter().find_map(strict_value_sigma_type))
        .unwrap_or(SigmaType::SAny);
    values_to_collection(kind, items, elem_type)
}

pub(crate) fn sigma_type_to_coll_kind(tpe: &SigmaType) -> Option<CollKind> {
    match tpe {
        SigmaType::SInt => Some(CollKind::Int),
        SigmaType::SLong => Some(CollKind::Long),
        SigmaType::SShort => Some(CollKind::Short),
        SigmaType::SBoolean => Some(CollKind::Bool),
        SigmaType::SByte => Some(CollKind::Byte),
        SigmaType::SSigmaProp => Some(CollKind::SigmaProp),
        SigmaType::SBox => Some(CollKind::Box),
        SigmaType::SHeader => Some(CollKind::Header),
        _ => None,
    }
}

/// Unpack a collection Value into its individual elements (SubstConstants path).
/// Byte/Short/CollShort surface as typed carriers (no erasure to Int).
pub(crate) fn unpack_collection(val: Value) -> Result<Vec<Value>, EvalError> {
    match val {
        Value::CollSigmaProp(v) => Ok(v.into_iter().map(Value::SigmaProp).collect()),
        Value::CollBytes(v) => Ok(v.into_iter().map(|b| Value::Byte(b as i8)).collect()),
        Value::CollShort(v) => Ok(v.into_iter().map(Value::Short).collect()),
        Value::CollInt(v) => Ok(v.into_iter().map(Value::Int).collect()),
        Value::CollLong(v) => Ok(v.into_iter().map(Value::Long).collect()),
        Value::CollBool(v) => Ok(v.into_iter().map(Value::Bool).collect()),
        // SubstConstants takes a Coll[T] of replacement values; a
        // real STuple is not a collection, so accept only the
        // boxed-element coll carrier here.
        Value::CollGeneric(items, _) | Value::CollLegacyPair(items, _, _) => Ok(items.into_vec()),
        // Native Coll[Header] carrier (e.g. CONTEXT.headers used as
        // substitution values). Yields Header elements so the
        // subst_constants header v3 gate + value_to_typed_sigma run.
        Value::CollHeader(v) => Ok(v.into_iter().map(Value::Header).collect()),
        // A non-pair tuple is a `Coll[Any]` at run time.
        Value::Tuple(items) if tuple_is_runtime_coll(&items) => Ok(items.into_vec()),
        other => Err(EvalError::TypeError {
            expected: "collection for SubstConstants values",
            got: format!("{other:?}"),
        }),
    }
}

/// PairOfCols before JIT retains both columns, including their invisible tails.
pub(crate) fn legacy_pair(a: Value, b: Value, ctx: &ReductionContext) -> Result<Value, EvalError> {
    let elem_a = coll_elem_type(&a).unwrap_or(SigmaType::SAny);
    let elem_b = coll_elem_type(&b).unwrap_or(SigmaType::SAny);
    let (_, items_a) = collection_to_values(a.clone(), ctx)?;
    let (_, items_b) = collection_to_values(b.clone(), ctx)?;
    let items = items_a
        .into_iter()
        .zip(items_b)
        .map(|(a, b)| Value::Tuple(vec![a, b].into()))
        .collect();
    Ok(Value::CollLegacyPair(
        CollItems::new(items),
        SigmaType::STuple(vec![elem_a, elem_b].into()).into(),
        Some(Rc::new((a, b))),
    ))
}
