//! Runtime value-class checks mirroring the reference interpreter's
//! `SType.isValueOfType` and the receiver casts of reflective method calls.
//! <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/ast/SType.scala#L187-L212>

use ergo_ser::sigma_type::SigmaType;

use crate::evaluator::types::{EvalError, Value};

/// `true` for every carrier the reference represents as a `Coll`. A non-pair
/// tuple is materialized as `Coll[Any]` there.
pub(crate) fn is_coll_value(v: &Value) -> bool {
    matches!(
        v,
        Value::CollGeneric(..)
            | Value::CollLegacyPair(..)
            | Value::CollBool(_)
            | Value::CollBytes(_)
            | Value::Tokens(_)
            | Value::CollInt(_)
            | Value::CollLong(_)
            | Value::CollShort(_)
            | Value::CollSigmaProp(_)
            | Value::CollBox(_)
            | Value::CollHeader(_)
            | Value::BoxCollection(_)
    ) || matches!(v, Value::Tuple(items) if items.len() != 2)
}

fn is_box_value(v: &Value) -> bool {
    matches!(
        v,
        Value::SelfBox | Value::BoxRef { .. } | Value::InlineBox(_)
    )
}

/// Scala `Value.checkType(tpe, value)`: a shallow class test of `value`
/// against `tpe`. Types without a case there (`SAny`, type variables,
/// `SString`, non-pair tuples, multi-argument functions, `SUnsignedBigInt`
/// in a pre-v3 tree) throw whatever the value.
pub(crate) fn check_value_type(tpe: &SigmaType, v: &Value, v3_tree: bool) -> Result<(), EvalError> {
    let ok = match tpe {
        SigmaType::SBoolean => matches!(v, Value::Bool(_)),
        SigmaType::SByte => matches!(v, Value::Byte(_)),
        SigmaType::SShort => matches!(v, Value::Short(_)),
        SigmaType::SInt => matches!(v, Value::Int(_)),
        SigmaType::SLong => matches!(v, Value::Long(_)),
        SigmaType::SBigInt => matches!(v, Value::BigInt(_)),
        SigmaType::SUnsignedBigInt if v3_tree => matches!(v, Value::UnsignedBigInt(_)),
        SigmaType::SGroupElement => matches!(v, Value::GroupElement(_)),
        SigmaType::SSigmaProp => matches!(v, Value::SigmaProp(_)),
        SigmaType::SBox => is_box_value(v),
        SigmaType::SColl(_) => is_coll_value(v),
        SigmaType::SOption(_) => matches!(v, Value::Opt(_)),
        SigmaType::STuple(items) if items.len() == 2 => {
            matches!(v, Value::Tuple(items) if items.len() == 2)
        }
        SigmaType::SFunc { t_dom, .. } if t_dom.len() == 1 => matches!(v, Value::Func { .. }),
        SigmaType::SContext => matches!(v, Value::Context),
        SigmaType::SAvlTree => matches!(v, Value::AvlTree(_) | Value::AvlTreeAnyDigest(_)),
        SigmaType::SGlobal => matches!(v, Value::Global),
        SigmaType::SHeader => matches!(v, Value::Header(_)),
        SigmaType::SPreHeader => matches!(v, Value::PreHeader),
        SigmaType::SUnit => matches!(v, Value::Unit),
        SigmaType::SString => return Err(EvalError::RuntimeException("Unknown type SString")),
        _ => {
            return Err(EvalError::RuntimeException(
                "Value.checkType: type without a runtime class",
            ))
        }
    };
    if ok {
        Ok(())
    } else {
        Err(EvalError::TypeError {
            expected: "value of the static type (Value.checkType)",
            got: format!("{tpe:?} vs {}", value_class(v)),
        })
    }
}

/// Scala `Evaluation.stypeToRType`: map and flatMap build their result's
/// runtime type from the node's static result type and throw ("Don't know
/// how to convert SType") for a type variable left by a failed
/// specialization, `NoType`, or a function of more than one argument.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/Evaluation.scala#L18-L56>
pub(crate) fn check_rtype(tpe: &SigmaType) -> Result<(), EvalError> {
    if ergo_ser::sigma_value::has_runtime_type(tpe) {
        Ok(())
    } else {
        Err(EvalError::RuntimeException(
            "Don't know how to convert SType to RType",
        ))
    }
}

/// The read of a stored value's type (`EvaluatedValue.tpe`) and its runtime
/// type, which wrapping a register or a context variable takes. A pair node
/// builds its type when it is asked for it, so one over the limits of rule
/// 1021 is found here and not where the value was read.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/data/shared/src/main/scala/sigma/data/CBox.scala#L76-L95>
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/interpreter/shared/src/main/scala/org/ergoplatform/ErgoLikeContext.scala#L158-L161>
pub(crate) fn check_stored_type(tpe: &SigmaType) -> Result<(), EvalError> {
    check_type_limits(tpe)?;
    check_rtype(tpe)
}

/// Rule 1021 on a type the reference builds during evaluation.
pub(crate) fn check_type_limits(tpe: &SigmaType) -> Result<(), EvalError> {
    if tpe.is_within_limits() {
        Ok(())
    } else {
        Err(EvalError::RuntimeException(
            "type descriptor exceeds the depth or size limit (rule 1021)",
        ))
    }
}

/// [`check_rtype`] on a collection-typed node's element type; any other
/// known type fails the reference's `asInstanceOf[SCollection]`.
pub(crate) fn check_coll_result_rtype(tpe: Option<SigmaType>) -> Result<(), EvalError> {
    match tpe {
        None | Some(SigmaType::SAny) => Ok(()),
        Some(SigmaType::SColl(e)) => check_rtype(&e),
        Some(_) => Err(EvalError::RuntimeException(
            "method result type is not a collection (ClassCastException)",
        )),
    }
}

fn value_class(v: &Value) -> &'static str {
    match v {
        Value::Unit => "Unit",
        Value::Byte(_) => "Byte",
        Value::Short(_) => "Short",
        Value::Int(_) => "Int",
        Value::Long(_) => "Long",
        Value::BigInt(_) => "BigInt",
        Value::UnsignedBigInt(_) => "UnsignedBigInt",
        Value::Bool(_) => "Boolean",
        Value::Str(_) => "String",
        Value::SigmaProp(_) => "SigmaProp",
        Value::Tuple(_) => "Tuple",
        Value::GroupElement(_) => "GroupElement",
        Value::Opt(_) => "Option",
        Value::Global => "Global",
        Value::Context => "Context",
        Value::PreHeader => "PreHeader",
        Value::AvlTree(_) | Value::AvlTreeAnyDigest(_) => "AvlTree",
        Value::Header(_) => "Header",
        Value::Func { .. } => "Function",
        v if is_box_value(v) => "Box",
        _ => "Coll",
    }
}

/// Whether `v` is an instance of the class declaring the methods of
/// `type_id`. Reflective invocation (`RMethod.invoke`) and the numeric
/// methods' `obj.asInstanceOf[T]` both throw on any other receiver.
/// Unknown type ids are not checked here.
pub(crate) fn receiver_matches(type_id: u8, v: &Value) -> bool {
    match type_id {
        2 => matches!(v, Value::Byte(_)),
        3 => matches!(v, Value::Short(_)),
        4 => matches!(v, Value::Int(_)),
        5 => matches!(v, Value::Long(_)),
        6 => matches!(v, Value::BigInt(_)),
        7 => matches!(v, Value::GroupElement(_)),
        8 => matches!(v, Value::SigmaProp(_)),
        9 => matches!(v, Value::UnsignedBigInt(_)),
        12 => is_coll_value(v),
        36 => matches!(v, Value::Opt(_)),
        99 => is_box_value(v),
        100 => matches!(v, Value::AvlTree(_) | Value::AvlTreeAnyDigest(_)),
        101 => matches!(v, Value::Context),
        104 => matches!(v, Value::Header(_)),
        105 => matches!(v, Value::PreHeader),
        106 => matches!(v, Value::Global),
        _ => true,
    }
}

/// Reject a method receiver whose class does not declare the method.
pub(crate) fn check_receiver(type_id: u8, method_id: u8, v: &Value) -> Result<(), EvalError> {
    if receiver_matches(type_id, v) {
        Ok(())
    } else {
        Err(EvalError::TypeError {
            expected: "method receiver of the declaring type",
            got: format!("({type_id}, {method_id}) on {}", value_class(v)),
        })
    }
}

/// A receiver whose array class constrains the collection or item handed to
/// it. The reference's specialised collections of bytes and booleans cast the
/// other array (or unbox the item) to their own element class, and a
/// collection of pairs held as two columns (`PairOfCols`) splits the other
/// side into columns; both throw on a mismatch, even an empty one. Every other
/// collection only stores or compares items one at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StrictClass {
    Byte,
    Boolean,
    Pair,
    /// A specialised collection of ints (`indices` and what keeps its class).
    Int,
}

impl StrictClass {
    /// The item type of a specialised collection; a collection of pairs is held
    /// in two and has none of its own.
    pub(crate) fn item_type(self) -> Option<&'static SigmaType> {
        match self {
            Self::Byte => Some(&SigmaType::SByte),
            Self::Boolean => Some(&SigmaType::SBoolean),
            Self::Int => Some(&SigmaType::SInt),
            Self::Pair => None,
        }
    }
}

/// The class of a primitive receiver, for the operations that build their
/// result in it (`filter`, `append`, `patch`, `updated`, `updateMany`): a
/// generic receiver gives a generic result and a specialised one a
/// specialised result.
pub(crate) struct ReceiverClass(Option<crate::evaluator::types::PrimColl<()>>);

pub(crate) fn receiver_class(v: &Value) -> ReceiverClass {
    use crate::evaluator::types::PrimColl;
    fn marker<T>(c: &PrimColl<T>) -> PrimColl<()> {
        PrimColl::in_class_of(PrimColl::new(Vec::new()), c)
    }
    ReceiverClass(match v {
        Value::CollBytes(c) => Some(marker(c)),
        Value::CollBool(c) => Some(marker(c)),
        Value::CollShort(c) => Some(marker(c)),
        Value::CollInt(c) => Some(marker(c)),
        Value::CollLong(c) => Some(marker(c)),
        _ => None,
    })
}

impl ReceiverClass {
    /// `result` in the receiver's class, when both are primitive collections.
    pub(crate) fn apply(&self, result: Value) -> Value {
        use crate::evaluator::types::PrimColl;
        let Some(class) = &self.0 else {
            return result;
        };
        match result {
            Value::CollBytes(c) => Value::CollBytes(PrimColl::in_class_of(c, class)),
            Value::CollBool(c) => Value::CollBool(PrimColl::in_class_of(c, class)),
            Value::CollShort(c) => Value::CollShort(PrimColl::in_class_of(c, class)),
            Value::CollInt(c) => Value::CollInt(PrimColl::in_class_of(c, class)),
            Value::CollLong(c) => Value::CollLong(PrimColl::in_class_of(c, class)),
            other => other,
        }
    }
}

fn is_pair_type(t: &SigmaType) -> bool {
    matches!(t, SigmaType::STuple(items) if items.len() == 2)
}

/// The strict class of a receiver, if it has one.
pub(crate) fn strict_class(v: &Value) -> Option<StrictClass> {
    match v {
        Value::CollBytes(c) if !c.is_generic() => Some(StrictClass::Byte),
        Value::CollBool(c) if !c.is_generic() => Some(StrictClass::Boolean),
        Value::CollInt(c) if c.is_specialised() => Some(StrictClass::Int),
        Value::CollGeneric(items, t) | Value::CollLegacyPair(items, t, _)
            if is_pair_type(t) && !items.is_one_array() =>
        {
            Some(StrictClass::Pair)
        }
        _ => None,
    }
}

/// Whether a strict receiver of `class` accepts `item` as an element (the
/// default of `getOrElse`).
pub(crate) fn item_fits_strict(class: StrictClass, item: &Value) -> bool {
    match class {
        StrictClass::Byte => matches!(item, Value::Byte(_)),
        StrictClass::Boolean => matches!(item, Value::Bool(_)),
        StrictClass::Int => matches!(item, Value::Int(_)),
        StrictClass::Pair => matches!(item, Value::Tuple(items) if items.len() == 2),
    }
}

pub(crate) fn strict_class_mismatch(class: StrictClass, got: &Value) -> EvalError {
    EvalError::TypeError {
        expected: match class {
            StrictClass::Byte => "a Byte collection or item (byte array receiver)",
            StrictClass::Boolean => "a Boolean collection or item (boolean array receiver)",
            StrictClass::Int => "an Int collection or item (int array receiver)",
            StrictClass::Pair => "a collection or item of pairs (paired-column receiver)",
        },
        got: format!("{got:?}"),
    }
}
