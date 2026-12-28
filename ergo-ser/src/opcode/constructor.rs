//! Cached parse-time type reads and constructor checks for deserialization.
//!
//! A type read can fail even when construction succeeded (for example Filter).
//! Keep that failure as metadata until a constructor or substitution requests it.
//! Source: <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/transformers.scala>.

use crate::ergo_tree::root_type::{infer_node_type, ValDefTypeStore};
use crate::sigma_type::{SigmaType, TypeExtent};
use ergo_primitives::reader::ReadError;

use super::{Expr, IrNode, Payload};

/// Failure of a JVM type read or constructor, retaining its exception class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConstructorError {
    /// Direct ClassCastException, swallowed only inside the rewrite rule.
    ClassCast,
    /// A constructor's require failed (IllegalArgumentException).
    Require,
    /// Tuple field selection is outside its bounds.
    Bounds,
    /// A type is over the limits of rule 1021
    /// ([`SigmaType::is_within_limits`]), a `SerializerException`.
    TypeLimits,
}

impl ConstructorError {
    pub(crate) fn into_read_error(self) -> ReadError {
        match self {
            Self::ClassCast => ReadError::ClassCast("AST constructor/type read".into()),
            Self::Require => ReadError::HardReject("AST constructor require failed".into()),
            Self::Bounds => ReadError::HardReject("AST tuple field out of bounds".into()),
            Self::TypeLimits => ReadError::HardReject(
                "type built for an expression exceeds the depth or size limit (rule 1021)".into(),
            ),
        }
    }
}

/// Cached outcome of reading a node's Scala Value.tpe. None means unknown.
pub type ConstructorType = Result<Option<SigmaType>, ConstructorError>;

/// Computes types from already visited children; never walks a subtree again.
#[derive(Default)]
pub struct ConstructorTypes {
    store: ValDefTypeStore,
}

impl ConstructorTypes {
    /// Whether reading the inline constant typed next recorded no binding
    /// (see `ValDefTypeStore::next_box_inert`).
    pub(crate) fn set_next_box_inert(&mut self, inert: bool) {
        self.store.next_box_inert = Some(inert);
    }

    /// Give `id`, bound before this parse began on the same reader, the
    /// type recorded there, unless this parse bound it.
    pub(crate) fn seed_binding(
        &mut self,
        id: u32,
        tpe: impl FnOnce() -> Option<Option<SigmaType>>,
    ) {
        if let std::collections::hash_map::Entry::Vacant(slot) = self.store.bindings.entry(id) {
            if let Some(tpe) = tpe() {
                slot.insert(tpe);
            }
        }
    }

    /// After a box whose scripts bound variables: each id this parse knows
    /// takes the latest type recorded on the reader.
    pub(crate) fn refresh_bindings(&mut self, latest: impl Fn(u32) -> Option<SigmaType>) {
        for (id, tpe) in self.store.bindings.iter_mut() {
            *tpe = latest(*id);
        }
    }

    /// FuncValue arguments enter the flat parse-order store before its body.
    pub fn bind_args(&mut self, args: &[(u32, Option<SigmaType>)]) {
        for (id, tpe) in args {
            self.store.bindings.insert(*id, tpe.clone());
        }
    }

    /// Derive this node's type, preserving failures of deferred type reads.
    pub fn node_type(&mut self, expr: &Expr, children: &[ConstructorType]) -> ConstructorType {
        self.node_type_with_constants(expr, children, &[])
    }

    pub(crate) fn node_type_with_constants(
        &mut self,
        expr: &Expr,
        children: &[ConstructorType],
        constants: &[(SigmaType, crate::sigma_value::SigmaValue)],
    ) -> ConstructorType {
        let mut iter = children.iter();
        let inferred = infer_node_type(
            expr,
            &mut self.store,
            constants,
            true,
            true,
            &mut |_, _, _| iter.next().and_then(|t| t.as_ref().ok()).cloned().flatten(),
        );
        Self::read_type(expr, inferred, children)
    }

    /// The outcome of reading the type of `expr` from its children's, in wire
    /// order. `inferred` is the type the typer gives it.
    ///
    /// `Tuple.tpe` and `FuncValue.tpe` are lazy: their type is built, and held
    /// to rule 1021, by whoever reads it. Every other node builds its type
    /// when it is constructed ([`check_built_types`]).
    pub(crate) fn read_type(
        expr: &Expr,
        inferred: Option<SigmaType>,
        children: &[ConstructorType],
    ) -> ConstructorType {
        let read = Self::read_child_types(expr, inferred, children)?;
        let lazily_built = matches!(
            expr,
            Expr::Op(IrNode {
                payload: Payload::Tuple { .. } | Payload::FuncValue { .. },
                ..
            })
        );
        match &read {
            Some(tpe) if lazily_built && !tpe.is_within_limits() => {
                Err(ConstructorError::TypeLimits)
            }
            _ => Ok(read),
        }
    }

    fn read_child_types(
        expr: &Expr,
        inferred: Option<SigmaType>,
        children: &[ConstructorType],
    ) -> ConstructorType {
        let Expr::Op(node) = expr else {
            return Ok(inferred);
        };
        let child = |i: usize| children.get(i).cloned().unwrap_or(Ok(None));
        match &node.payload {
            // A property call with explicit type arguments substitutes them
            // into the method and never asks for its receiver's type.
            // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/PropertyCallSerializer.scala
            Payload::MethodCall {
                type_id,
                method_id,
                type_args,
                ..
            } if node.opcode == 0xDB && !type_args.is_empty() && child(0).is_err() => {
                Ok(crate::ergo_tree::type_infer::method_call_node_type(
                    *type_id,
                    *method_id,
                    Some(SigmaType::NoType),
                    &[],
                    type_args,
                )
                .ok()
                .flatten())
            }
            Payload::TaggedVar { tpe, .. } => Ok(tpe.clone()),
            Payload::Tuple { .. } => {
                let types = children.iter().cloned().collect::<Result<Vec<_>, _>>()?;
                Ok(types
                    .into_iter()
                    .collect::<Option<Vec<_>>>()
                    .map(SigmaType::tuple))
            }
            Payload::BlockValue { .. } => child(children.len().saturating_sub(1)),
            Payload::ValDef { .. } | Payload::FunDef { .. } => child(0),
            Payload::FuncValue { .. } => {
                child(0)?;
                Ok(inferred)
            }
            // `Apply.tpe`. A tuple is no `SCollectionType`, so applying one,
            // like applying anything else that is neither a function nor a
            // collection, gives `NoType`.
            // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/values.scala#L1242-L1251
            Payload::FuncApply { .. } => Ok(child(0)?.map(|callee| match callee {
                SigmaType::SFunc { t_range, .. } => t_range.into_type(),
                SigmaType::SColl(elem) => elem.into_type(),
                _ => SigmaType::NoType,
            })),
            Payload::ByIndex { .. } => match child(0)? {
                Some(SigmaType::SColl(elem)) => Ok(Some(elem.into_type())),
                // Deliberately preserve real SAny, rather than the conservative
                // root gate's imprecision sentinel: STuple extends SCollection[SAny].
                Some(SigmaType::STuple(_)) => Ok(Some(SigmaType::SAny)),
                Some(_) => Err(ConstructorError::ClassCast),
                None => Ok(None),
            },
            Payload::SelectField { field_idx, .. } => match child(0)? {
                Some(SigmaType::STuple(items)) => {
                    let index = (*field_idx as i8 as isize) - 1;
                    items
                        .get(index as usize)
                        .cloned()
                        .map(Some)
                        .ok_or(ConstructorError::Bounds)
                }
                Some(_) => Err(ConstructorError::ClassCast),
                None => Ok(None),
            },
            Payload::One(_) | Payload::Two(_, _) if matches!(node.opcode, 0xE4 | 0xE5) => {
                match child(0)? {
                    Some(SigmaType::SOption(elem)) => Ok(Some(elem.into_type())),
                    Some(_) => Err(ConstructorError::ClassCast),
                    None => Ok(None),
                }
            }
            Payload::Two(_, _) if node.opcode == 0xAD => match child(1)? {
                Some(SigmaType::SFunc { t_range, .. }) => Ok(Some(SigmaType::SColl(t_range))),
                Some(_) => Err(ConstructorError::ClassCast),
                None => Ok(None),
            },
            Payload::Two(_, _) | Payload::Three(_, _, _) if matches!(node.opcode, 0xB3..=0xB5) => {
                match child(0)? {
                    t @ Some(SigmaType::SColl(_) | SigmaType::STuple(_)) => Ok(t),
                    Some(_) => Err(ConstructorError::ClassCast),
                    None => Ok(None),
                }
            }
            Payload::Three(_, _, _) if node.opcode == 0x95 => child(1),
            Payload::Three(_, _, _) if node.opcode == 0xB0 => child(1),
            Payload::One(_) | Payload::Two(_, _) if matches!(node.opcode, 0x99..=0x9A | 0x9C..=0x9E | 0xA1..=0xA2 | 0xF0..=0xF3 | 0xF5..=0xF8) => {
                child(0)
            }
            _ => Ok(inferred),
        }
    }
}

/// Rule 1021 on the types a node builds when it is constructed, over the ones
/// its children have or it was read with: its `opType` where that is a field
/// of the node, and the type of a collection node and of a map.
///
/// The other nodes build none: `opType` is a constant for them or computed on
/// demand (`Slice`, `Apply`, `Negation`, ..), and nothing a parse or an
/// evaluation does asks for it. A method call is [`check_method_call`]'s. The
/// types a node was read with passed the rule in the type reader.
///
/// A child whose type is not known counts as the smallest type, so what is
/// refused is over the limits whatever that type is.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/data/shared/src/main/scala/sigma/ast/transformers.scala>
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/data/shared/src/main/scala/sigma/ast/trees.scala>
///
/// [`check_method_call`]: crate::ergo_tree::type_infer::check_method_call
pub(crate) fn check_built_types(
    expr: &Expr,
    children: &[ConstructorType],
) -> Result<(), ConstructorError> {
    use TypeExtent as T;
    let Expr::Op(node) = expr else {
        return Ok(());
    };
    let child = |i: usize| children.get(i).and_then(|t| t.as_ref().ok()?.as_ref());
    let extent = |t: Option<&SigmaType>| t.map_or(T::LEAF, SigmaType::extent);
    let of = |i: usize| extent(child(i));
    let element = |i: usize| match child(i) {
        Some(SigmaType::SOption(e)) => e.extent(),
        _ => T::LEAF,
    };
    let bytes = || T::over(&[T::LEAF]);
    let built = match (&node.payload, node.opcode) {
        (Payload::ConcreteCollection { elem_type, .. }, _) => T::over(&[elem_type.extent()]),
        (Payload::SelectField { field_idx, .. }, _) => {
            let field = match child(0) {
                Some(SigmaType::STuple(items)) => {
                    items.get(usize::from(*field_idx).wrapping_sub(1))
                }
                _ => None,
            };
            T::over(&[of(0), extent(field)])
        }
        (Payload::ExtractRegisterAs { tpe, .. } | Payload::GetVar { tpe, .. }, _) => {
            T::over(&[T::LEAF, T::LEAF, T::over(&[tpe.extent()])])
        }
        (Payload::DeserializeContext { tpe, .. }, _) => T::over(&[T::LEAF, T::LEAF, tpe.extent()]),
        (Payload::DeserializeRegister { tpe, .. }, _) => {
            T::over(&[T::LEAF, T::LEAF, T::over(&[tpe.extent()]), tpe.extent()])
        }
        // SigmaPropIsProven, OptionIsDefined
        (_, 0xCF | 0xE6) => T::over(&[of(0), T::LEAF]),
        // SigmaPropBytes
        (_, 0xD0) => T::over(&[of(0), bytes()]),
        // OptionGet, OptionGetOrElse
        (_, 0xE4) => T::over(&[of(0), element(0)]),
        (_, 0xE5) => T::over(&[of(0), element(0), element(0)]),
        // If, TreeLookup
        (_, 0x95) => T::over(&[of(0), of(1), of(2), of(1)]),
        (_, 0xB7) => T::over(&[of(0), of(1), of(2), T::over(&[bytes()])]),
        // ArithOp
        (_, 0x99..=0x9A | 0x9C..=0x9E | 0xA1..=0xA2) => T::over(&[of(0), of(1), of(0)]),
        // MapCollection
        (_, 0xAD) => match child(1) {
            Some(SigmaType::SFunc { t_range, .. }) => T::over(&[t_range.extent()]),
            _ => return Ok(()),
        },
        _ => return Ok(()),
    };
    if built.is_within_limits() {
        Ok(())
    } else {
        Err(ConstructorError::TypeLimits)
    }
}

/// Re-run only the type reads made by a JVM constructor, not builder checks.
/// Reflection rebuilds case classes directly; comparison/equality builders are
/// not called. In particular Eq and SizeOf do not force their children's types.
/// The types the constructor builds are checked last (`check_built_types`).
/// Sources: <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/kiama/rewriting/Rewriter.scala#L215-L319>
/// and <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/trees.scala>.
pub fn check_rebuilt_constructor(
    expr: &Expr,
    children: &[ConstructorType],
) -> Result<(), ConstructorError> {
    let Expr::Op(node) = expr else {
        return Ok(());
    };
    let read = |i: usize| children.get(i).cloned().unwrap_or(Ok(None));
    let numeric = |i| -> Result<(), ConstructorError> {
        if let Some(t) = read(i)? {
            if !t.is_numeric() && t != SigmaType::NoType {
                return Err(ConstructorError::Require);
            }
        }
        Ok(())
    };
    match node.opcode {
        // Quadruple.opType and ArithOp.opType are eager vals. These read
        // child types but impose no Boolean/numeric/equal-type constraint.
        0x95 | 0xB7 | 0x99..=0x9A | 0x9C..=0x9E | 0xA1..=0xA2 => {
            for t in children {
                t.as_ref().map_err(|e| *e)?;
            }
        }
        0xF0..=0xF3 | 0xF5..=0xF8 => {
            for i in 0..children.len() {
                numeric(i)?;
            }
        }
        0x7D | 0x7E => {
            if let Some(t) = read(0)? {
                if !t.is_numeric() {
                    return Err(ConstructorError::Require);
                }
            }
        }
        0xE4 | 0xE5 => {
            if let Some(t) = read(0)? {
                if !matches!(t, SigmaType::SOption(_)) {
                    return Err(ConstructorError::ClassCast);
                }
            }
        }
        // These opType vals read the input type but do not cast it to a
        // collection/option or enforce the declared input kind.
        0xCF | 0xD0 | 0xE6 => {
            read(0)?;
        }
        0xB2..=0xB4 => {
            if let Some(t) = read(0)? {
                if !matches!(t, SigmaType::SColl(_) | SigmaType::STuple(_)) {
                    return Err(ConstructorError::ClassCast);
                }
            }
        }
        0xAD => {
            if let Some(t) = read(1)? {
                if !matches!(t, SigmaType::SFunc { .. }) {
                    return Err(ConstructorError::ClassCast);
                }
            }
        }
        0x8C => {
            if let Some(t) = read(0)? {
                let SigmaType::STuple(items) = t else {
                    return Err(ConstructorError::ClassCast);
                };
                if let Payload::SelectField { field_idx, .. } = node.payload {
                    let index = (field_idx as i8 as isize) - 1;
                    if items.get(index as usize).is_none() {
                        return Err(ConstructorError::Bounds);
                    }
                }
            }
        }
        _ => {}
    }
    check_built_types(expr, children)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::reader::VlqReader;

    // ----- oracle parity -----

    #[test]
    fn embedded_constructor_and_deferred_type_failures_match_jvm_607() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-vectors/scala/deserialize_constructor_types.json"
        ))
        .unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            let bytes = hex::decode(case["bytes_hex"].as_str().unwrap()).unwrap();
            let version = case["tree_version"].as_u64().unwrap() as u8;
            let result =
                super::super::parse_body_for_substitution(&mut VlqReader::new(&bytes), version);
            match (
                case["phase"].as_str().unwrap(),
                case["result"].as_str().unwrap(),
            ) {
                ("DECODE_FAIL", "ClassCastException") => assert!(
                    matches!(result, Err(ReadError::ClassCast(_))),
                    "{case}: {result:?}"
                ),
                ("DECODE_FAIL", "IllegalArgumentException") => assert!(
                    matches!(result, Err(ReadError::HardReject(_))),
                    "{case}: {result:?}"
                ),
                ("TYPE_FAIL", "ClassCastException") => assert!(
                    matches!(result, Ok((_, Err(ConstructorError::ClassCast), _))),
                    "{case}: {result:?}"
                ),
                ("TYPE", name) => {
                    let (_, tpe, _) = result.unwrap();
                    let expected = match name {
                        "SAny" => SigmaType::SAny,
                        "SInt$" => SigmaType::SInt,
                        "SBoolean" => SigmaType::SBoolean,
                        "Coll[SInt$]" => SigmaType::coll(SigmaType::SInt),
                        "SSigmaProp" => SigmaType::SSigmaProp,
                        _ => panic!("unhandled oracle type: {name}"),
                    };
                    assert_eq!(tpe.unwrap(), Some(expected), "{case}");
                }
                _ => panic!("unhandled oracle result: {case}"),
            }
        }
    }

    /// Arithmetic over operands whose type read fails, at every tree version,
    /// as a bare body (the runtime deserialization path) and as a sized or
    /// sizeless tree. Pre-v3 `applyUpcast` reads both operand types; v3
    /// `ArithOp.opType` does. Controls cover valid upcasts.
    #[test]
    fn arith_operand_type_reads_match_jvm_607() {
        let rows = include_str!("../../../test-vectors/scala/sigma/arith_upcast_type_reads.tsv");
        let mut count = 0;
        for row in rows
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let f: Vec<_> = row.split('\t').collect();
            let [_, surface, version, hex, phase, result] = f[..] else {
                panic!("malformed row: {row}");
            };
            let bytes = hex::decode(hex).unwrap();
            let mut r = VlqReader::new(&bytes);
            match surface {
                "body" => {
                    let got =
                        super::super::parse_body_for_substitution(&mut r, version.parse().unwrap());
                    let ok = match (phase, result) {
                        ("DECODE_FAIL", "ClassCastException") => {
                            matches!(got, Err(ReadError::ClassCast(_)))
                        }
                        ("DECODE_FAIL", _) => matches!(got, Err(ReadError::HardReject(_))),
                        ("TYPE_FAIL", "ClassCastException") => {
                            matches!(got, Ok((_, Err(ConstructorError::ClassCast), _)))
                        }
                        ("TYPE", name) => {
                            let expected = match name {
                                "SByte$" => SigmaType::SByte,
                                "SInt$" => SigmaType::SInt,
                                "SLong$" => SigmaType::SLong,
                                "SBoolean" => SigmaType::SBoolean,
                                _ => panic!("unhandled oracle type: {name}"),
                            };
                            matches!(&got, Ok((_, Ok(Some(t)), _)) if *t == expected)
                                && r.is_empty()
                        }
                        _ => panic!("unhandled oracle result: {row}"),
                    };
                    assert!(ok, "{row}: {got:?}");
                }
                "tree" => {
                    let got = crate::ergo_tree::read_ergo_tree(&mut r);
                    let ok = match (phase, result) {
                        ("ACCEPT", "parsed") => {
                            matches!(&got, Ok(t) if !matches!(t.body, Expr::Unparsed(_)))
                                && r.is_empty()
                        }
                        ("REJECT", "ClassCastException") => {
                            matches!(got, Err(ReadError::ClassCast(_)))
                        }
                        ("REJECT", _) => matches!(got, Err(ReadError::HardReject(_))),
                        _ => panic!("unhandled oracle result: {row}"),
                    };
                    assert!(ok, "{row}: {got:?}");
                }
                _ => panic!("unknown surface: {row}"),
            }
            count += 1;
        }
        assert_eq!(count, 1062);
    }
}
