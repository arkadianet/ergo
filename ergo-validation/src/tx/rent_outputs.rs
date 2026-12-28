//! Scala 6.0.7 `rentOutputIndicesDistinct` (rule 125).
//!
//! This checks every present var-127 VALUE, regardless of proof, age or type.
//! It is not restricted to inputs that take the interpreter's rent shortcut.

use std::collections::{HashMap, HashSet};

use ergo_primitives::reader::VlqReader;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::ergo_box::read_accepted_ergo_box;
use ergo_ser::sigma_type::{write_type, SigmaType, TypeList, TypeRef};
use ergo_ser::sigma_value::{
    collection_node_has_value, write_constant, CollValue, SigmaValue, SECP256K1_GENERATOR,
};
use ergo_ser::transaction::Transaction;

use crate::error::ValidationError;
use crate::storage_rent::DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT;

pub(super) fn validate_rent_output_indices(
    tx: &Transaction,
    height: u32,
) -> Result<(), ValidationError> {
    if height < DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT {
        return Ok(());
    }
    let mut seen = HashSet::new();
    let mut shapes = Shapes::default();
    for (index, input) in tx.inputs.iter().enumerate() {
        if let Some((tpe, value)) = input.spending_proof.extension().values.get(&127) {
            if !seen.insert(runtime_key(tpe, value, &mut shapes)?) {
                return Err(ValidationError::DuplicateStorageRentOutput { index });
            }
        }
    }
    Ok(())
}

/// Scala `Seq[Any].distinct` compares primitive numbers across widths and
/// Tuple2/Option fields with Scala equality. Tuple nodes and tuple constants
/// of other arities are Coll[Any], whose elements use Java equality (boxed
/// numeric widths matter). Typed collections retain their element RType;
/// GroupGenerator/ConcreteCollection node encodings do not affect equality.
/// The numbers beside items stand for a type's written form ([`Shapes`]).
#[derive(PartialEq, Eq, Hash)]
enum RuntimeKey {
    Number(i64),
    BoxedNumber(u8, i64),
    Leaf(Vec<u8>),
    Tuple(u32, Vec<RuntimeKey>),
    AnyCollection(u32, Vec<RuntimeKey>),
    Option(Option<Box<RuntimeKey>>),
    Collection(u32, Vec<RuntimeKey>),
    Header([u8; 32]),
    Box([u8; 32]),
}

/// Numbers for the parts of a key that come from a type alone. Every item of a
/// collection has the same type, so keys hold its number.
#[derive(Default)]
struct Shapes {
    /// Number of each distinct written form.
    known: HashMap<Vec<u8>, u32>,
    /// Number by the address of the shared type part it was written from,
    /// which the transaction keeps alive while the keys are built.
    by_part: HashMap<usize, u32>,
}

impl Shapes {
    fn number(&mut self, written: Vec<u8>) -> u32 {
        let next = self.known.len() as u32;
        *self.known.entry(written).or_insert(next)
    }

    /// The shape of a tuple whose items without data are all left out of its
    /// key: how many items it has, and which of them those are.
    fn of_tuple(&mut self, types: &TypeList) -> u32 {
        if let Some(number) = self.by_part.get(&types.address()) {
            return *number;
        }
        let shape = tuple_shape(types.iter().map(|t| (t, t.carries_no_data())));
        let number = self.number(shape);
        self.by_part.insert(types.address(), number);
        number
    }

    fn of_item_type(&mut self, tpe: &TypeRef) -> Result<u32, ValidationError> {
        if let Some(number) = self.by_part.get(&tpe.address()) {
            return Ok(*number);
        }
        let mut written = VlqWriter::new();
        // Kept apart from tuple shapes, which start with 0.
        written.put_u8(1);
        write_type(&mut written, tpe)
            .map_err(|e| ValidationError::Deserialization(e.to_string()))?;
        let number = self.number(written.result());
        self.by_part.insert(tpe.address(), number);
        Ok(number)
    }
}

fn tuple_shape<'a>(items: impl Iterator<Item = (&'a SigmaType, bool)>) -> Vec<u8> {
    let mut written = VlqWriter::new();
    written.put_u8(0);
    for (tpe, left_out) in items {
        if left_out {
            write_type_shape(&mut written, tpe);
        } else {
            written.put_u8(0);
        }
    }
    written.result()
}

/// The shape of a tuple and the keys of its items, less those that carry no
/// data, which the shape covers. `java` compares the items as objects.
fn tuple_key<'a>(
    types: &'a TypeList,
    items: impl Iterator<Item = &'a SigmaValue>,
    java: bool,
    shapes: &mut Shapes,
) -> Result<(u32, Vec<RuntimeKey>), ValidationError> {
    let mut left_out = Vec::with_capacity(types.len());
    let mut keys = Vec::new();
    for (tpe, value) in types.iter().zip(items) {
        let covered = tpe.carries_no_data() && holds_no_data(tpe, value);
        left_out.push((tpe, covered));
        if !covered {
            keys.push(item_key(tpe, value, java, shapes)?);
        }
    }
    let shape = shapes.number(tuple_shape(left_out.into_iter()));
    Ok((shape, keys))
}

fn item_key(
    tpe: &SigmaType,
    value: &SigmaValue,
    java: bool,
    shapes: &mut Shapes,
) -> Result<RuntimeKey, ValidationError> {
    if java {
        java_runtime_key(tpe, value, shapes)
    } else {
        runtime_key(tpe, value, shapes)
    }
}

/// The written form of a type that carries no data: 1 for `Unit`, 2 with the
/// number of items and the items for a tuple.
fn write_type_shape(w: &mut VlqWriter, tpe: &SigmaType) {
    match tpe {
        SigmaType::STuple(items) => {
            w.put_u8(2);
            w.put_u32(items.len() as u32);
            for item in items {
                write_type_shape(w, item);
            }
        }
        _ => w.put_u8(1),
    }
}

/// Whether `value`, of a type that carries no data, equals the constant of
/// that type. A stored pair node does not: it is a collection there, and the
/// constant is a pair.
fn holds_no_data(tpe: &SigmaType, value: &SigmaValue) -> bool {
    match (tpe, value) {
        (_, SigmaValue::Unit) => true,
        (SigmaType::STuple(types), SigmaValue::Tuple(items)) => types.len() == items.len(),
        (SigmaType::STuple(types), SigmaValue::Coll(CollValue::Values(items))) => {
            types.len() != 2
                && types.len() == items.len()
                && types.iter().zip(items).all(|(t, v)| holds_no_data(t, v))
        }
        _ => false,
    }
}

fn runtime_key(
    tpe: &SigmaType,
    value: &SigmaValue,
    shapes: &mut Shapes,
) -> Result<RuntimeKey, ValidationError> {
    let fail = |e: ergo_ser::error::WriteError| ValidationError::Deserialization(e.to_string());
    Ok(match value {
        SigmaValue::Byte(n) => RuntimeKey::Number(i64::from(*n)),
        SigmaValue::Short(n) => RuntimeKey::Number(i64::from(*n)),
        SigmaValue::Int(n) => RuntimeKey::Number(i64::from(*n)),
        SigmaValue::Long(n) => RuntimeKey::Number(*n),
        SigmaValue::Header(_, id, _) => RuntimeKey::Header(**id),
        SigmaValue::CanonicalBoxBytes { read_store, .. } if read_store.parsed_box().is_some() => {
            // Reading the bytes alone could end differently; see `BoxReadStore`.
            let box_value = read_store
                .parsed_box()
                .ok_or(ValidationError::InternalInvariantViolated("kept box"))?;
            RuntimeKey::Box(*box_value.box_id().map_err(fail)?.as_bytes())
        }
        SigmaValue::OpaqueBoxBytes(bytes) | SigmaValue::CanonicalBoxBytes { bytes, .. } => {
            // CBox equality/hash use the parsed ErgoBox id, not the input
            // encoding. Read an already-accepted nested box without resetting
            // its binding scope; allow all supported script versions here.
            let mut reader = VlqReader::new(bytes).with_activated_script_version(3);
            let box_value = read_accepted_ergo_box(&mut reader)
                .map_err(|e| ValidationError::Deserialization(e.to_string()))?;
            RuntimeKey::Box(*box_value.box_id().map_err(fail)?.as_bytes())
        }
        SigmaValue::GroupGenerator => runtime_key(
            &SigmaType::SGroupElement,
            &SigmaValue::GroupElement(SECP256K1_GENERATOR.into()),
            shapes,
        )?,
        SigmaValue::Tuple(items) => {
            let SigmaType::STuple(types) = tpe else {
                return Err(ValidationError::InternalInvariantViolated(
                    "tuple type mismatch",
                ));
            };
            let java = types.len() != 2;
            let (shape, items) = match items.stored_at(types) {
                Some(stored) => (
                    shapes.of_tuple(types),
                    stored
                        .map(|(t, v)| item_key(t, v, java, shapes))
                        .collect::<Result<Vec<_>, _>>()?,
                ),
                None => tuple_key(types, items.iter(), java, shapes)?,
            };
            if types.len() == 2 {
                RuntimeKey::Tuple(shape, items)
            } else {
                RuntimeKey::AnyCollection(shape, items)
            }
        }
        SigmaValue::Opt(item) => {
            let SigmaType::SOption(inner) = tpe else {
                return Err(ValidationError::InternalInvariantViolated(
                    "option type mismatch",
                ));
            };
            RuntimeKey::Option(
                item.as_ref()
                    .map(|v| runtime_key(inner, v, shapes).map(Box::new))
                    .transpose()?,
            )
        }
        SigmaValue::Coll(CollValue::Values(items)) if matches!(tpe, SigmaType::STuple(_)) => {
            let SigmaType::STuple(types) = tpe else {
                unreachable!()
            };
            let (shape, items) = tuple_key(types, items.iter(), true, shapes)?;
            RuntimeKey::AnyCollection(shape, items)
        }
        SigmaValue::Coll(_) | SigmaValue::ConcreteCollection { .. } => {
            let SigmaType::SColl(inner) = tpe else {
                return Err(ValidationError::InternalInvariantViolated(
                    "collection type mismatch",
                ));
            };
            if let SigmaValue::ConcreteCollection { items, .. } = value {
                if !collection_node_has_value(inner, items) {
                    return Err(ValidationError::Deserialization(format!(
                        "a collection node of {inner:?} has no value"
                    )));
                }
            }
            let item_type = shapes.of_item_type(inner)?;
            let items = match value {
                SigmaValue::Coll(CollValue::BoolBits(vs)) => vs
                    .iter()
                    .map(|v| runtime_key(inner, &SigmaValue::Boolean(*v), shapes))
                    .collect::<Result<_, _>>()?,
                SigmaValue::Coll(CollValue::Bytes(vs)) => vs
                    .iter()
                    .map(|v| RuntimeKey::Number(i64::from(*v as i8)))
                    .collect(),
                SigmaValue::Coll(CollValue::Values(vs))
                | SigmaValue::ConcreteCollection { items: vs, .. } => vs
                    .iter()
                    .map(|v| runtime_key(inner, v, shapes))
                    .collect::<Result<_, _>>()?,
                _ => unreachable!(),
            };
            RuntimeKey::Collection(item_type, items)
        }
        _ => {
            let mut writer = VlqWriter::new();
            write_constant(&mut writer, tpe, value).map_err(fail)?;
            RuntimeKey::Leaf(writer.result())
        }
    })
}

/// Coll[Any]'s object array uses Java equals on each element. Non-numeric
/// objects keep their own equality, including Scala equality in Tuple2/Option.
fn java_runtime_key(
    tpe: &SigmaType,
    value: &SigmaValue,
    shapes: &mut Shapes,
) -> Result<RuntimeKey, ValidationError> {
    Ok(match value {
        SigmaValue::Byte(n) => RuntimeKey::BoxedNumber(2, i64::from(*n)),
        SigmaValue::Short(n) => RuntimeKey::BoxedNumber(3, i64::from(*n)),
        SigmaValue::Int(n) => RuntimeKey::BoxedNumber(4, i64::from(*n)),
        SigmaValue::Long(n) => RuntimeKey::BoxedNumber(5, *n),
        _ => runtime_key(tpe, value, shapes)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::digest::Digest32;
    use ergo_ser::input::{ContextExtension, Input, SpendingProof};

    fn transaction(values: Vec<Option<(SigmaType, SigmaValue)>>, proof: Vec<u8>) -> Transaction {
        Transaction {
            inputs: values
                .into_iter()
                .enumerate()
                .map(|(i, value)| {
                    let mut extension = ContextExtension::empty();
                    if let Some(value) = value {
                        extension.values.insert(127, value);
                    }
                    Input {
                        box_id: Digest32::from_bytes([i as u8; 32]),
                        spending_proof: SpendingProof::new(proof.clone(), extension).unwrap(),
                    }
                })
                .collect(),
            data_inputs: vec![],
            output_candidates: vec![],
        }
    }

    #[test]
    fn rent_distinct_activation_and_all_input_values() {
        let height = DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT;
        for proof in [vec![], vec![1]] {
            let tx = transaction(
                vec![
                    Some((SigmaType::SShort, SigmaValue::Short(0))),
                    None,
                    Some((SigmaType::SShort, SigmaValue::Short(0))),
                ],
                proof,
            );
            assert!(validate_rent_output_indices(&tx, height - 1).is_ok());
            for h in [height, height + 1] {
                assert!(matches!(
                    validate_rent_output_indices(&tx, h),
                    Err(ValidationError::DuplicateStorageRentOutput { index: 2 })
                ));
            }
        }
        let tx = transaction(
            vec![
                Some((SigmaType::SShort, SigmaValue::Short(0))),
                None,
                Some((SigmaType::SShort, SigmaValue::Short(1))),
            ],
            vec![],
        );
        assert!(validate_rent_output_indices(&tx, height).is_ok());
    }

    #[test]
    fn rent_distinct_matches_scala_runtime_equality() {
        let height = DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT;
        for value in [
            (SigmaType::SByte, SigmaValue::Byte(0)),
            (SigmaType::SInt, SigmaValue::Int(0)),
            (SigmaType::SLong, SigmaValue::Long(0)),
        ] {
            let tx = transaction(
                vec![Some((SigmaType::SShort, SigmaValue::Short(0))), Some(value)],
                vec![1],
            );
            assert!(matches!(
                validate_rent_output_indices(&tx, height),
                Err(ValidationError::DuplicateStorageRentOutput { .. })
            ));
        }
        let tpe = SigmaType::coll(SigmaType::SShort);
        let values = vec![SigmaValue::Short(1)];
        let tx = transaction(
            vec![
                Some((
                    tpe.clone(),
                    SigmaValue::Coll(CollValue::Values(values.clone())),
                )),
                Some((
                    tpe,
                    SigmaValue::ConcreteCollection {
                        elem_type: Box::new(SigmaType::SShort),
                        items: values,
                    },
                )),
            ],
            vec![],
        );
        assert!(validate_rent_output_indices(&tx, height).is_err());
        let tx = transaction(
            vec![
                Some((
                    SigmaType::coll(SigmaType::SShort),
                    SigmaValue::Coll(CollValue::Values(vec![])),
                )),
                Some((
                    SigmaType::coll(SigmaType::SInt),
                    SigmaValue::Coll(CollValue::Values(vec![])),
                )),
            ],
            vec![],
        );
        assert!(validate_rent_output_indices(&tx, height).is_ok());
    }

    /// Exact ValueSerializer bytes from RentTupleEqualityProbe.scala; parse the
    /// complete input so ContextExtension retains tuple node/constant identity.
    #[test]
    fn rent_distinct_tuple_values_match_scala_wire_probe() {
        let cases = [
            (
                "a identical tuple nodes",
                "860203020304",
                "860203020304",
                true,
            ),
            (
                "b tuple node boxed widths",
                "860203020304",
                "860204020304",
                false,
            ),
            ("c pair constant vs node", "570204", "860203020304", false),
            (
                "d pair constants numeric widths",
                "3f040204",
                "40030204",
                true,
            ),
            (
                "e triple constants boxed widths",
                "48030303020406",
                "48040404020406",
                false,
            ),
            (
                "f triple constant vs node",
                "48030303020406",
                "8603030203040306",
                true,
            ),
            (
                "g nested pair constants numeric widths",
                "86023f0402040306",
                "8602400302040306",
                true,
            ),
            (
                "h nested tuple nodes boxed widths",
                "86028602030203040306",
                "86028602040203040306",
                false,
            ),
            (
                "i nested typed collections different types",
                "86020f01020306",
                "86021001020306",
                false,
            ),
            (
                "j nested typed collection constant vs node",
                "86020f01020306",
                "860283010303020306",
                true,
            ),
            (
                "k tuple nodes different values",
                "860203020304",
                "860203020306",
                false,
            ),
            ("l primitive numeric widths", "0302", "0402", true),
        ];
        let height = DISTINCT_RENT_OUTPUTS_ACTIVATION_HEIGHT;
        for (name, left, right, duplicate) in cases {
            for values in [[left, right], [right, left]] {
                for proof in [vec![], vec![1]] {
                    let inputs = values
                        .iter()
                        .enumerate()
                        .map(|(index, value)| {
                            let mut wire = vec![index as u8; 32];
                            wire.push(proof.len() as u8);
                            wire.extend(&proof);
                            wire.extend([1, 127]);
                            wire.extend(hex::decode(value).unwrap());
                            let mut reader = VlqReader::new(&wire).with_activated_script_version(3);
                            let input = ergo_ser::input::read_input(&mut reader)
                                .unwrap_or_else(|e| panic!("{name}: {value}: {e:?}"));
                            assert!(reader.is_empty(), "{name}: {value}: trailing bytes");
                            input
                        })
                        .collect();
                    let tx = Transaction {
                        inputs,
                        data_inputs: vec![],
                        output_candidates: vec![],
                    };
                    assert!(validate_rent_output_indices(&tx, height - 1).is_ok());
                    for h in [height, height + 1] {
                        let result = validate_rent_output_indices(&tx, h);
                        if duplicate {
                            assert!(
                                matches!(
                                    result,
                                    Err(ValidationError::DuplicateStorageRentOutput { index: 1 })
                                ),
                                "{name}: {values:?}: {result:?}"
                            );
                        } else {
                            assert!(result.is_ok(), "{name}: {values:?}: {result:?}");
                        }
                    }
                }
            }
        }
    }
}
