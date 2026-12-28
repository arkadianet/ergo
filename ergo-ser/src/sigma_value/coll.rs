//! Collection value codecs — bit-packed `Coll[Boolean]`, raw-byte
//! `Coll[Byte]`, generic collections — and the `Option` value codec.

use ergo_primitives::reader::{ReadError, VlqReader};
use ergo_primitives::writer::VlqWriter;

use crate::error::WriteError;
use crate::sigma_type::SigmaType;

use super::{read_value_at_depth, write_value_versioned, CollValue, SigmaValue};

// The predicate is deliberately identical to CoreDataSerializer, including
// Coll[zero-width] even though a collection length itself consumes bytes.
// Options are not zero-width: their tags consume bytes. Tuple forall also
// treats an empty tuple as zero-width. Check data collections, not AST nodes.
// https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/serialization/CoreDataSerializer.scala#L157-L171
/// Scala `Evaluation.stypeToRType`: whether a type has a runtime descriptor.
/// Type variables, functions of other than one argument or with type
/// parameters, and the reserved codes have none.
pub fn has_runtime_type(tpe: &SigmaType) -> bool {
    tpe.has_runtime_type()
}

/// How deep collections of pairs nest at most (`SigmaConstants.MaxPairDepth`).
/// sigma-state holds a collection of pairs as one collection per side, each
/// built the same way, and builds none that nest deeper.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.10/core/shared/src/main/scala/sigma/data/CollsOverArrays.scala#L291-L311>
pub const MAX_PAIR_DEPTH: usize = 6;

/// Whether pairs nest more than `levels` deep in `tpe`, a pair counting as one
/// level and only its sides being looked into. An array of items of `tpe` is
/// split into sides that far down when a collection is built of it.
pub fn pairs_nest_deeper_than(tpe: &SigmaType, levels: usize) -> bool {
    match tpe {
        SigmaType::STuple(sides) if sides.len() == 2 => {
            levels == 0
                || sides
                    .iter()
                    .any(|side| pairs_nest_deeper_than(side, levels - 1))
        }
        _ => false,
    }
}

/// Whether sigma-state's `ConcreteCollection.value` can build the array of a
/// collection node with evaluated items. Its class is the runtime class of the
/// element type, so the read throws for an element type that has none, with no
/// items too, and for a pair node among the items, whose value is a collection
/// and no `Tuple2`. It throws for pairs nested too deeply as well.
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/ast/values.scala#L884-L899>
pub fn collection_node_has_value(elem_type: &SigmaType, items: &[SigmaValue]) -> bool {
    let of_pairs = matches!(elem_type, SigmaType::STuple(types) if types.len() == 2);
    has_runtime_type(elem_type)
        && !pairs_nest_deeper_than(elem_type, MAX_PAIR_DEPTH)
        && !(of_pairs && items.iter().any(|i| matches!(i, SigmaValue::Coll(_))))
}

pub fn is_zero_width(tpe: &SigmaType) -> bool {
    tpe.is_zero_width()
}

// -- Collection serialization --

pub(super) fn write_coll(
    w: &mut VlqWriter,
    elem_type: &SigmaType,
    coll: &CollValue,
    version: u8,
) -> Result<(), WriteError> {
    // SerializerException is a hard write failure, without validation wrapping.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/serialization/CoreDataSerializer.scala#L51-L57
    if is_zero_width(elem_type) {
        return Err(WriteError::InvalidData(format!(
            "collection with zero-width element type {elem_type:?} cannot be serialized"
        )));
    }
    // Scala writes Coll length as a u16 across all element-type
    // specializations; >65535-element collections silently wrap on
    // `as u16`. Cap once for all three branches.
    let len_for_cap = match coll {
        CollValue::BoolBits(b) => b.len(),
        CollValue::Bytes(b) => b.len(),
        CollValue::Values(v) => v.len(),
    };
    if len_for_cap > u16::MAX as usize {
        return Err(WriteError::InvalidData(format!(
            "Coll length too large for Scala wire format: {len_for_cap} (max 65535)"
        )));
    }
    match (elem_type, coll) {
        (SigmaType::SBoolean, CollValue::BoolBits(bits)) => {
            w.put_u16(bits.len() as u16);
            write_bits(w, bits);
        }
        (SigmaType::SByte, CollValue::Bytes(bytes)) => {
            w.put_u16(bytes.len() as u16);
            w.put_bytes(bytes);
        }
        (_, CollValue::Values(vals)) => {
            w.put_u16(vals.len() as u16);
            for v in vals {
                write_value_versioned(w, elem_type, v, version)?;
            }
        }
        _ => {
            return Err(WriteError::InvalidData(format!(
                "collection type/value mismatch: elem_type={elem_type:?}"
            )));
        }
    }
    Ok(())
}

pub(super) fn read_coll(
    r: &mut VlqReader,
    elem_type: &SigmaType,
    depth: usize,
) -> Result<CollValue, ReadError> {
    let count = r.get_u16()? as usize;
    // Check after reading length and BEFORE materializing any items, including
    // an empty collection. Rule 1020 is unconditional in both V5 and V6.
    // Sized ErgoTrees wrap this ValidationException; other readers propagate it.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/core/shared/src/main/scala/sigma/validation/ValidationRules.scala#L199-L217
    if is_zero_width(elem_type) {
        return Err(ReadError::SigmaValidation {
            rule_id: 1020,
            args: vec![], // SType argument: SoftForkWhenReplaced ignores it.
            message: format!(
                "collection with zero-width element type {elem_type:?} cannot be deserialized"
            ),
        });
    }
    match elem_type {
        SigmaType::SBoolean => {
            let bits = read_bits(r, count)?;
            Ok(CollValue::BoolBits(bits))
        }
        SigmaType::SByte => {
            let bytes = r.get_bytes(count)?;
            Ok(CollValue::Bytes(bytes.to_vec()))
        }
        _ => {
            // The reader resolves the item type's runtime type before it reads
            // any item, so an empty collection fails too. A tuple of other
            // than two items is read as `Any` and resolves nothing.
            let resolves = match elem_type {
                SigmaType::STuple(items) if items.len() != 2 => true,
                other => has_runtime_type(other),
            };
            if !resolves {
                return Err(ReadError::HardReject(format!(
                    "no runtime type for collection item type {elem_type:?} \
                     (Scala RuntimeException)"
                )));
            }
            // Reserve modestly until the untrusted count is backed by values.
            // This changes allocation only; valid large collections still grow.
            let mut vals = Vec::with_capacity(count.min(64));
            for _ in 0..count {
                vals.push(read_value_at_depth(r, elem_type, depth + 1)?);
            }
            // `Colls.fromArray` builds the collection once its items are read.
            if !r.is_trusted() && pairs_nest_deeper_than(elem_type, MAX_PAIR_DEPTH) {
                return Err(ReadError::HardReject(
                    "collection of pairs nested too deeply".into(),
                ));
            }
            Ok(CollValue::Values(vals))
        }
    }
}

// -- Bit-packing for Coll[Boolean] --

fn write_bits(w: &mut VlqWriter, bits: &[bool]) {
    let byte_count = bits.len().div_ceil(8);
    for i in 0..byte_count {
        let mut byte = 0u8;
        for bit_idx in 0..8 {
            let flat_idx = i * 8 + bit_idx;
            if flat_idx < bits.len() && bits[flat_idx] {
                byte |= 1 << bit_idx; // LSB-first (matches Scala)
            }
        }
        w.put_u8(byte);
    }
}

fn read_bits(r: &mut VlqReader, count: usize) -> Result<Vec<bool>, ReadError> {
    let byte_count = count.div_ceil(8);
    let bytes = r.get_bytes(byte_count)?;
    let mut bits = Vec::with_capacity(count);
    for i in 0..count {
        let byte_idx = i / 8;
        let bit_idx = i % 8;
        bits.push((bytes[byte_idx] >> bit_idx) & 1 == 1); // LSB-first (matches Scala)
    }
    Ok(bits)
}

// -- Option serialization --

pub(super) fn write_option(
    w: &mut VlqWriter,
    elem_type: &SigmaType,
    opt: &Option<Box<SigmaValue>>,
    version: u8,
) -> Result<(), WriteError> {
    match opt {
        None => w.put_u8(0x00),
        Some(val) => {
            w.put_u8(0x01);
            write_value_versioned(w, elem_type, val, version)?;
        }
    }
    Ok(())
}

pub(super) fn read_option(
    r: &mut VlqReader,
    elem_type: &SigmaType,
    depth: usize,
) -> Result<Option<Box<SigmaValue>>, ReadError> {
    // scorex VLQReader.getOption: `if (tag != 0) Some(getValue) else None`.
    // ANY nonzero discriminant byte (not just 0x01) is Some; only 0x00 is
    // None. The SOption data path delegates to this reader, so e.g. tag 0x02
    // deserializes as Some(value).
    let tag = r.get_u8()?;
    if tag == 0 {
        Ok(None)
    } else {
        let val = read_value_at_depth(r, elem_type, depth + 1)?;
        Ok(Some(Box::new(val)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sigma_value::{read_value, write_value};

    // ----- helpers -----

    fn roundtrip_value(tpe: &SigmaType, val: &SigmaValue) {
        let mut w = VlqWriter::new();
        write_value(&mut w, tpe, val).unwrap();
        let data = w.result();
        let mut r = VlqReader::new(&data);
        let decoded = read_value(&mut r, tpe).unwrap();
        assert!(r.is_empty(), "leftover bytes for {tpe:?}");
        assert_eq!(&decoded, val);
    }

    /// scorex `VLQReader.getOption` reads one discriminant byte and treats
    /// ANY nonzero value as `Some` (`if (tag != 0) Some(getValue) else None`)
    /// — only `0x00` is `None`. We previously rejected any tag other than
    /// 0x00/0x01.
    #[test]
    fn read_option_treats_any_nonzero_tag_as_some() {
        let tpe = SigmaType::option(SigmaType::SInt);
        // Encode Some(Int 5): write_option emits discriminant 0x01 + payload.
        let mut w = VlqWriter::new();
        write_value(
            &mut w,
            &tpe,
            &SigmaValue::Opt(Some(Box::new(SigmaValue::Int(5)))),
        )
        .unwrap();
        let mut bytes = w.result();
        assert_eq!(bytes[0], 0x01, "Some writes discriminant 0x01");

        // Flip the discriminant to 0x02 — scorex still reads it as Some.
        bytes[0] = 0x02;
        let mut r = VlqReader::new(&bytes);
        let decoded = read_value(&mut r, &tpe).unwrap();
        assert!(r.is_empty(), "option read must consume all bytes");
        assert_eq!(
            decoded,
            SigmaValue::Opt(Some(Box::new(SigmaValue::Int(5)))),
            "any nonzero Option discriminant must decode as Some",
        );

        // 0x00 still decodes as None.
        let mut r0 = VlqReader::new(&[0x00]);
        assert_eq!(
            read_value(&mut r0, &tpe).unwrap(),
            SigmaValue::Opt(None),
            "0x00 discriminant is None",
        );
    }

    // ===== 3. Collection roundtrips =====

    #[test]
    fn roundtrip_coll_byte() {
        let coll = CollValue::Bytes(vec![0x01, 0x02, 0xFF, 0x00]);
        roundtrip_value(&SigmaType::coll(SigmaType::SByte), &SigmaValue::Coll(coll));
    }

    #[test]
    fn roundtrip_coll_byte_empty() {
        let coll = CollValue::Bytes(vec![]);
        roundtrip_value(&SigmaType::coll(SigmaType::SByte), &SigmaValue::Coll(coll));
    }

    #[test]
    fn roundtrip_coll_int() {
        let coll = CollValue::Values(vec![
            SigmaValue::Int(1),
            SigmaValue::Int(-42),
            SigmaValue::Int(i32::MAX),
        ]);
        roundtrip_value(&SigmaType::coll(SigmaType::SInt), &SigmaValue::Coll(coll));
    }

    #[test]
    fn roundtrip_coll_boolean_bitpacked() {
        let bits = vec![true, false, true, true, false, false, true, false, true];
        let coll = CollValue::BoolBits(bits);
        roundtrip_value(
            &SigmaType::coll(SigmaType::SBoolean),
            &SigmaValue::Coll(coll),
        );
    }

    #[test]
    fn roundtrip_coll_boolean_exact_byte_boundary() {
        let bits = vec![true, false, true, false, true, false, true, false]; // exactly 8
        let coll = CollValue::BoolBits(bits);
        roundtrip_value(
            &SigmaType::coll(SigmaType::SBoolean),
            &SigmaValue::Coll(coll),
        );
    }

    #[test]
    fn roundtrip_coll_boolean_empty() {
        let coll = CollValue::BoolBits(vec![]);
        roundtrip_value(
            &SigmaType::coll(SigmaType::SBoolean),
            &SigmaValue::Coll(coll),
        );
    }

    // ===== 4. Nested roundtrips =====

    #[test]
    fn roundtrip_coll_coll_byte() {
        let inner1 = SigmaValue::Coll(CollValue::Bytes(vec![0x01, 0x02]));
        let inner2 = SigmaValue::Coll(CollValue::Bytes(vec![0x03]));
        let coll = CollValue::Values(vec![inner1, inner2]);
        let tpe = SigmaType::coll(SigmaType::coll(SigmaType::SByte));
        roundtrip_value(&tpe, &SigmaValue::Coll(coll));
    }

    #[test]
    fn roundtrip_option_int_some() {
        let tpe = SigmaType::option(SigmaType::SInt);
        let val = SigmaValue::Opt(Some(Box::new(SigmaValue::Int(42))));
        roundtrip_value(&tpe, &val);
    }

    #[test]
    fn roundtrip_option_int_none() {
        let tpe = SigmaType::option(SigmaType::SInt);
        let val = SigmaValue::Opt(None);
        roundtrip_value(&tpe, &val);
    }

    #[test]
    fn golden_bit_packing() {
        // 9 bools: [T,F,T,T,F,F,T,F, T]  — LSB-first packing
        // byte 0: bits 0-7 → 0b_0100_1101 = 0x4D
        // byte 1: bit 8 → 0b_0000_0001 = 0x01
        let mut w = VlqWriter::new();
        let bits = vec![true, false, true, true, false, false, true, false, true];
        write_bits(&mut w, &bits);
        assert_eq!(w.result(), [0x4D, 0x01]);
    }
}

#[cfg(test)]
mod runtime_type_tests {
    use super::*;

    #[test]
    fn a_type_variable_and_a_generic_function_have_no_runtime_type() {
        let var = SigmaType::STypeVar("T".into());
        assert!(!has_runtime_type(&var));
        assert!(!has_runtime_type(&SigmaType::coll(var.clone())));
        assert!(has_runtime_type(&SigmaType::coll(SigmaType::SInt)));
        let two_args = SigmaType::SFunc {
            t_dom: vec![SigmaType::SInt, SigmaType::SInt].into(),
            t_range: SigmaType::SInt.into(),
            tpe_params: Default::default(),
        };
        assert!(!has_runtime_type(&two_args));
    }

    #[test]
    fn an_empty_collection_of_an_unresolvable_item_type_is_not_read() {
        let elem = SigmaType::coll(SigmaType::STypeVar("T".into()));
        let mut r = VlqReader::new(&[0x00, 0x00]);
        assert!(matches!(
            read_coll(&mut r, &elem, 0),
            Err(ReadError::HardReject(_))
        ));
        // A tuple of three is read as `Any` and resolves nothing.
        let triple = SigmaType::tuple(vec![
            SigmaType::SInt,
            SigmaType::STypeVar("T".into()),
            SigmaType::SInt,
        ]);
        let mut r = VlqReader::new(&[0x00, 0x00]);
        assert!(read_coll(&mut r, &triple, 0).is_ok());
    }
}
