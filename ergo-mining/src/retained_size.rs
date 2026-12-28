//! Parsed allocation charges in addition to retained wire bytes and their margin.

use std::collections::HashSet;
use std::mem::size_of;

use ergo_ser::ergo_box::ErgoBoxCandidate;
use ergo_ser::opcode::{preorder, Expr, Payload};
use ergo_ser::sigma_value::{CollValue, SigmaBoolean, SigmaValue};

use crate::candidate::Candidate;

fn vector_size<T>(values: &Vec<T>) -> usize {
    values.capacity().saturating_mul(size_of::<T>())
}

fn sigma_size(value: &SigmaBoolean) -> usize {
    match value {
        SigmaBoolean::Cand(children)
        | SigmaBoolean::Cor(children)
        | SigmaBoolean::Cthreshold { children, .. } => children
            .len()
            .saturating_mul(2 * size_of::<SigmaBoolean>())
            .saturating_add(children.iter().map(sigma_size).sum::<usize>()),
        _ => 0,
    }
}

/// Constant stores already counted for this candidate: boxes share them.
type Seen = HashSet<usize>;

fn values_size(values: &[SigmaValue], seen: &mut Seen) -> usize {
    values.iter().map(|value| value_size(value, seen)).sum()
}

fn value_size(value: &SigmaValue, seen: &mut Seen) -> usize {
    match value {
        SigmaValue::Tuple(items) => items
            .allocated()
            .saturating_add(values_size(items.with_data(), seen)),
        SigmaValue::Coll(CollValue::Values(items))
        | SigmaValue::ConcreteCollection { items, .. } => {
            vector_size(items).saturating_add(values_size(items, seen))
        }
        SigmaValue::Coll(CollValue::BoolBits(bits)) => vector_size(bits),
        SigmaValue::Coll(CollValue::Bytes(bytes)) | SigmaValue::OpaqueBoxBytes(bytes) => {
            bytes.capacity()
        }
        SigmaValue::CanonicalBoxBytes {
            bytes,
            written,
            read_store,
        } => {
            let cached_size = |cached: &Result<Vec<u8>, ergo_ser::error::WriteError>| match cached {
                Ok(bytes) => bytes.capacity(),
                Err(ergo_ser::error::WriteError::InvalidData(message)) => message.capacity(),
            };
            // The store a box read kept for its registers: shared by the boxes
            // of one script, so counted once per candidate.
            let kept = match read_store.kept_constants() {
                Some((id, constants)) if seen.insert(id) => constants
                    .len()
                    .saturating_mul(size_of::<(ergo_ser::sigma_type::SigmaType, SigmaValue)>())
                    .saturating_add(
                        constants
                            .iter()
                            .map(|(_, value)| value_size(value, seen))
                            .sum::<usize>(),
                    ),
                _ => 0,
            };
            // A box kept as parsed: its tree, registers and byte buffers.
            let parsed = read_store.parsed_box().map_or(0, |parsed| {
                let candidate = &parsed.candidate;
                let canonical = match candidate.canonical_tree_bytes() {
                    Ok(Some(bytes)) => bytes.capacity(),
                    _ => 0,
                };
                box_size(candidate, seen)
                    .saturating_add(size_of::<ergo_ser::ergo_tree::ErgoTree>())
                    .saturating_add(candidate.ergo_tree_bytes().len())
                    .saturating_add(candidate.register_bytes().len())
                    .saturating_add(canonical)
            });
            bytes
                .capacity()
                .saturating_add(cached_size(&written.canonical_bytes))
                .saturating_add(written.legacy_bytes.as_ref().map_or(0, cached_size))
                .saturating_add(size_of::<ergo_ser::sigma_value::WrittenBox>())
                .saturating_add(read_store.own_allocation())
                .saturating_add(kept)
                .saturating_add(parsed)
        }
        SigmaValue::Opt(Some(value)) => {
            size_of::<SigmaValue>().saturating_add(value_size(value, seen))
        }
        // A tuple or collection item kept as an expression: its nodes and the
        // constants they hold, which can hold boxes and the stores they keep.
        SigmaValue::Unevaluated(expr) => size_of::<Expr>().saturating_add(expr_size(expr, seen)),
        SigmaValue::Str(value) => value.capacity(),
        SigmaValue::BigInt(value) => (value.bits().div_ceil(8) as usize).saturating_mul(2),
        SigmaValue::SigmaProp(value) => size_of::<SigmaBoolean>().saturating_add(sigma_size(value)),
        SigmaValue::AvlTree(value) => value.digest.capacity(),
        SigmaValue::Header(header, _, received) => size_of::<ergo_ser::header::Header>()
            .saturating_add(32)
            .saturating_add(header.unparsed_bytes.capacity())
            .saturating_add(received.as_ref().map_or(0, |bytes| bytes.len())),
        _ => 0,
    }
}

/// The nodes of an expression and the values its leaves hold.
fn expr_size(expr: &Expr, seen: &mut Seen) -> usize {
    preorder(expr)
        .map(|(_, node)| {
            // Count boxed nodes and spare vector capacity conservatively. The wire
            // margin also covers leaf data, type descriptors and allocator overhead.
            let extra = match node {
                Expr::Const { val, .. } => value_size(val, seen),
                Expr::Op(node) => match &node.payload {
                    Payload::BoolCollection { bits } => vector_size(bits),
                    _ => 0,
                },
                Expr::Unparsed(raw) => raw.bytes.capacity(),
            };
            (2 * size_of::<Expr>()).saturating_add(extra)
        })
        .sum::<usize>()
}

fn box_size(box_: &ErgoBoxCandidate, seen: &mut Seen) -> usize {
    let tree = box_.ergo_tree();
    let nodes = expr_size(&tree.body, seen);
    let registers = box_.additional_registers();
    size_of::<ErgoBoxCandidate>()
        .saturating_add(vector_size(&box_.tokens))
        .saturating_add(vector_size(&tree.constants))
        .saturating_add(
            tree.constants
                .iter()
                .map(|(_, value)| value_size(value, seen))
                .sum::<usize>(),
        )
        .saturating_add(vector_size(&registers.registers))
        .saturating_add(
            registers
                .registers
                .iter()
                .map(|r| value_size(&r.value, seen))
                .sum::<usize>(),
        )
        .saturating_add(nodes)
}

pub(crate) fn candidate_parsed_size(candidate: &Candidate) -> usize {
    let seen = &mut Seen::new();
    let transactions = candidate
        .transactions
        .iter()
        .map(|tx| {
            vector_size(&tx.inputs)
                .saturating_add(vector_size(&tx.data_inputs))
                .saturating_add(vector_size(&tx.output_candidates))
                .saturating_add(
                    tx.output_candidates
                        .iter()
                        .map(|box_| box_size(box_, seen))
                        .sum::<usize>(),
                )
                .saturating_add(
                    tx.inputs
                        .iter()
                        .map(|input| {
                            input
                                .spending_proof
                                .proof
                                .capacity()
                                .saturating_add(
                                    input
                                        .spending_proof
                                        .extension()
                                        .values
                                        .capacity()
                                        .saturating_mul(size_of::<(
                                            u8,
                                            (ergo_ser::sigma_type::SigmaType, SigmaValue),
                                        )>(
                                        )),
                                )
                                .saturating_add(
                                    input
                                        .spending_proof
                                        .extension()
                                        .values
                                        .values()
                                        .map(|(_, value)| value_size(value, seen))
                                        .sum::<usize>(),
                                )
                        })
                        .sum::<usize>(),
                )
        })
        .sum::<usize>();
    let observations = candidate
        .observation
        .transactions
        .iter()
        .map(|tx| {
            vector_size(&tx.resolved_inputs).saturating_add(
                tx.resolved_inputs
                    .iter()
                    .map(|box_| box_size(&box_.candidate, seen))
                    .sum::<usize>(),
            )
        })
        .sum::<usize>();
    vector_size(&candidate.transactions)
        .saturating_add(transactions)
        .saturating_add(vector_size(&candidate.observation.transactions))
        .saturating_add(observations)
        .saturating_add(vector_size(&candidate.observation.requested_ids))
        .saturating_add(vector_size(&candidate.validation_ctx.last_headers))
        .saturating_add(
            candidate
                .validation_ctx
                .last_headers
                .iter()
                .map(|h| h.unparsed_bytes.capacity())
                .sum::<usize>(),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::reader::VlqReader;
    use ergo_primitives::writer::VlqWriter;

    const KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    /// A box candidate whose segregated v0 script holds a public key and a
    /// `Coll[Coll[Byte]]` of `pool` empty items, and binds `boxes` inline box
    /// constants. Each box's R4 is `(placeholder 0, true)` when `kept`, so
    /// the box keeps the script's constants for a later read, else `(true, true)`.
    fn candidate(boxes: u32, pool: u32, kept: bool) -> ErgoBoxCandidate {
        let mut w = VlqWriter::new();
        w.put_u64(1_000_000);
        w.put_bytes(&[0x10, 0x02, 0x08, 0xcd]);
        w.put_bytes(&hex::decode(KEY).unwrap());
        w.put_u8(0x1a);
        w.put_u32(pool);
        w.put_bytes(&vec![0; pool as usize]);
        w.put_u8(0xd8);
        w.put_u32(boxes);
        for id in 1..=boxes {
            w.put_u8(0xd6);
            w.put_u32(id);
            w.put_bytes(&[
                0x63, 0x01, 0x00, 0xd1, 0x01, 0x01, 0x00, 0x00, 0x01, 0x86, 0x02,
            ]);
            w.put_bytes(if kept { &[0x73, 0x00] } else { &[0x01, 0x01] });
            w.put_bytes(&[0x01, 0x01]);
            w.put_bytes(&[0; 33]);
        }
        w.put_bytes(&[0x73, 0x00, 0x00, 0x00, 0x00]);
        let bytes = w.result();
        ergo_ser::ergo_box::read_ergo_box_candidate(&mut VlqReader::new(&bytes)).unwrap()
    }

    #[test]
    fn kept_constant_store_counts_once_per_script() {
        let size = |boxes, kept| box_size(&candidate(boxes, 2000, kept), &mut Seen::new());
        let pool = 2000 * size_of::<SigmaValue>();
        // The boxes keep the script's constants: counted.
        assert!(size(1, true) >= size(1, false) + pool);
        // Forty boxes share one store: counted once, not forty times.
        assert!(size(40, true) >= size(40, false) + pool);
        assert!(size(40, true) < size(40, false) + 2 * pool);
    }

    /// A box candidate whose R4 holds a chain of `depth` boxes, each holding
    /// the next in R4; the innermost box's script is size-delimited and kept
    /// unparsed (rule 1001) when `wrapped`, else `BoolToSigmaProp(true)`.
    fn chain_candidate(depth: usize, wrapped: bool) -> ErgoBoxCandidate {
        let inner_script: &[u8] = if wrapped {
            &[0x18, 0x05, 0x01, 0x04, 0x00, 0x73, 0x00]
        } else {
            &[0x00, 0xd1, 0x01, 0x01]
        };
        let one = |script: &[u8], registers: &[u8]| {
            let mut b = vec![0x01];
            b.extend_from_slice(script);
            b.extend_from_slice(&[0x00, 0x00]);
            b.extend_from_slice(registers);
            b.extend_from_slice(&[0; 33]);
            b
        };
        let mut chain = one(inner_script, &[0x00]);
        for _ in 0..depth {
            let mut registers = vec![0x01, 0x63];
            registers.extend_from_slice(&chain);
            chain = one(&[0x00, 0xd1, 0x01, 0x01], &registers);
        }
        let mut w = VlqWriter::new();
        w.put_u64(1_000_000);
        w.put_bytes(&[0x00, 0x08, 0xcd]);
        w.put_bytes(&hex::decode(KEY).unwrap());
        w.put_bytes(&[0x00, 0x00, 0x01, 0x63]);
        w.put_bytes(&chain);
        let bytes = w.result();
        ergo_ser::ergo_box::read_ergo_box_candidate(&mut VlqReader::new(&bytes)).unwrap()
    }

    #[test]
    fn boxes_kept_as_parsed_count_at_every_level() {
        let size = |wrapped| box_size(&chain_candidate(40, wrapped), &mut Seen::new());
        // Every level keeps its box as parsed, holding the levels below it;
        // the chain's bytes sum to about 40 * 40 / 2 boxes of ~40 bytes.
        let levels: usize = (1..=40).map(|level| level * 40).sum();
        assert!(size(true) >= size(false) + levels);
    }

    /// A box candidate whose R4 is `(box A.value, box B.value)`:
    /// two items kept as expressions, each over a box constant. Box A's
    /// size-delimited script, a `Coll[Coll[Byte]]` of `pool` empty items
    /// returned as the root, is kept unparsed (rule 1001) and leaves its
    /// constants on the reader. Box B's R4 is `(placeholder 0, true)` when
    /// `kept`, so box B keeps that store, else `(true, true)`.
    fn candidate_with_expression_items(pool: u32, kept: bool) -> ErgoBoxCandidate {
        let box_value = |script: &[u8], registers: &[u8]| {
            let mut b = vec![0x01];
            b.extend_from_slice(script);
            b.extend_from_slice(&[0x00, 0x00]);
            b.extend_from_slice(registers);
            b.extend_from_slice(&[0; 33]);
            b
        };
        let mut body = VlqWriter::new();
        body.put_bytes(&[0x01, 0x1a]);
        body.put_u32(pool);
        body.put_bytes(&vec![0; pool as usize]);
        body.put_bytes(&[0x73, 0x00]);
        let body = body.result();
        let mut script = VlqWriter::new();
        script.put_u8(0x18);
        script.put_u32(body.len() as u32);
        script.put_bytes(&body);
        let box_a = box_value(&script.result(), &[0x00]);
        let box_b = box_value(
            &[0x00, 0xd1, 0x01, 0x01],
            if kept {
                &[0x01, 0x86, 0x02, 0x73, 0x00, 0x01, 0x01]
            } else {
                &[0x01, 0x86, 0x02, 0x01, 0x01, 0x01, 0x01]
            },
        );
        let mut w = VlqWriter::new();
        w.put_u64(1_000_000);
        w.put_bytes(&[0x00, 0x08, 0xcd]);
        w.put_bytes(&hex::decode(KEY).unwrap());
        w.put_bytes(&[0x00, 0x00, 0x01, 0x86, 0x02, 0xc1, 0x63]);
        w.put_bytes(&box_a);
        w.put_bytes(&[0xc1, 0x63]);
        w.put_bytes(&box_b);
        let bytes = w.result();
        ergo_ser::ergo_box::read_ergo_box_candidate(&mut VlqReader::new(&bytes)).unwrap()
    }

    #[test]
    fn stores_kept_under_expression_items_are_counted() {
        let pool = 3000;
        let kept = candidate_with_expression_items(pool, true);
        assert!(matches!(
            &kept.additional_registers().registers[0].value,
            SigmaValue::Coll(CollValue::Values(items))
                if items.iter().all(|item| matches!(item, SigmaValue::Unevaluated(_)))
        ));
        let size = |c: &ErgoBoxCandidate| box_size(c, &mut Seen::new());
        let plain = candidate_with_expression_items(pool, false);
        assert!(size(&kept) >= size(&plain) + pool as usize * size_of::<SigmaValue>());
    }
}
