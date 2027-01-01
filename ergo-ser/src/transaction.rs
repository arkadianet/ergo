use ergo_primitives::digest::{blake2b256, ModifierId};
use ergo_primitives::reader::{ReadError, VlqReader};
use ergo_primitives::writer::VlqWriter;

use crate::ergo_box::{
    read_ergo_box_candidate_indexed, write_ergo_box_candidate_indexed, ErgoBoxCandidate,
};
use crate::error::WriteError;
use crate::input::*;
use crate::token::TokenId;

/// Signed Ergo transaction: a complete set of spending inputs
/// (with proofs), read-only data inputs, and the output box candidates
/// the transaction creates. Authenticated by `transaction_id` =
/// `Blake2b256(bytes_to_sign(tx))`.
#[derive(Debug, Clone, PartialEq)]
pub struct Transaction {
    /// Spending inputs, each with its own sigma proof + context extension.
    pub inputs: Vec<Input>,
    /// Read-only references used inside scripts; do not consume the box.
    pub data_inputs: Vec<DataInput>,
    /// Output box candidates this transaction will create on apply.
    pub output_candidates: Vec<ErgoBoxCandidate>,
}

impl Transaction {
    /// Items without data in the context extensions and outputs
    /// ([`crate::sigma_value::SigmaValue::dataless_items`]). Saturates.
    pub fn dataless_items(&self) -> u64 {
        let extensions = self
            .inputs
            .iter()
            .flat_map(|input| input.spending_proof.extension().values.values())
            .map(|(_, value)| value.dataless_items());
        self.output_candidates
            .iter()
            .map(ErgoBoxCandidate::dataless_items)
            .chain(extensions)
            .fold(0, u64::saturating_add)
    }
}

/// Pre-signing form of a [`Transaction`]: every spending input still
/// carries its caller-supplied context extension but the proof has not
/// yet been computed, so [`UnsignedInput`] is used in place of [`Input`].
#[derive(Debug, Clone, PartialEq)]
pub struct UnsignedTransaction {
    /// Spending inputs without proofs (proofs are filled in after signing).
    pub inputs: Vec<UnsignedInput>,
    /// Read-only references used inside scripts.
    pub data_inputs: Vec<DataInput>,
    /// Output box candidates this transaction will create on apply.
    pub output_candidates: Vec<ErgoBoxCandidate>,
}

/// Wire-format collection bounds shared by all three transaction writers
/// (`write_transaction`, `write_unsigned_transaction`, `bytes_to_sign_into`).
///
/// Scala writes input/data-input/output counts as VLQ-`u16` and the
/// distinct-token-table count as `getUIntExact` (`u32` capped at
/// `i32::MAX`). A caller-built collection past either bound would
/// silently wrap on `as u16`/`as u32` while the writer still emitted
/// every element, producing malformed bytes the reader would reject
/// with no traceable cause. Keep the three writers in lockstep so a
/// fix here cannot drift between the signed/unsigned/bytes_to_sign tx
/// id paths.
fn check_transaction_collection_bounds(
    inputs_len: usize,
    data_inputs_len: usize,
    outputs_len: usize,
    token_table_len: usize,
) -> Result<(), WriteError> {
    if inputs_len > u16::MAX as usize {
        return Err(WriteError::InvalidData(format!(
            "transaction inputs count too large for Scala wire format: {inputs_len} (max 65535)",
        )));
    }
    if data_inputs_len > u16::MAX as usize {
        return Err(WriteError::InvalidData(format!(
            "transaction data_inputs count too large for Scala wire format: {data_inputs_len} (max 65535)",
        )));
    }
    if outputs_len > u16::MAX as usize {
        return Err(WriteError::InvalidData(format!(
            "transaction outputs count too large for Scala wire format: {outputs_len} (max 65535)",
        )));
    }
    // Read side uses `get_u32_exact` (rejects > i32::MAX); mirror that
    // bound here so the write side cannot emit a count the read side
    // would refuse. In practice the table is bounded by 65535 outputs
    // × 255 tokens each ≈ 16.7M, so this check is defense in depth.
    if token_table_len > i32::MAX as usize {
        return Err(WriteError::InvalidData(format!(
            "transaction token-table count exceeds Scala getUIntExact bound: {token_table_len} (max {})",
            i32::MAX,
        )));
    }
    Ok(())
}

/// Build the distinct token ID table from output candidates.
/// Token IDs appear in first-occurrence order across all outputs.
fn extract_distinct_token_ids(outputs: &[ErgoBoxCandidate]) -> Vec<TokenId> {
    // First-occurrence order is consensus-relevant (the table indexes
    // token amounts in the transaction wire form), so the output `Vec`
    // is order-preserving. The `BTreeSet<[u8; 32]>` is only a membership
    // gate — `Digest32` itself does not implement `Ord`, so we compare
    // on the underlying byte arrays.
    let mut seen_ids: std::collections::BTreeSet<[u8; 32]> = std::collections::BTreeSet::new();
    let mut order = Vec::new();
    for out in outputs {
        for token in &out.tokens {
            if seen_ids.insert(*token.token_id.as_bytes()) {
                order.push(token.token_id);
            }
        }
    }
    order
}

/// Emit the post-inputs tail shared by all three transaction writers:
/// `data_inputs · token_table · outputs(indexed against token_table)`.
/// Callers MUST run `check_transaction_collection_bounds` beforehand —
/// the casts here rely on that pre-check.
fn write_transaction_tail(
    w: &mut VlqWriter,
    data_inputs: &[DataInput],
    token_table: &[TokenId],
    output_candidates: &[ErgoBoxCandidate],
    received_tree_sizes: bool,
) -> Result<(), WriteError> {
    w.put_u16(data_inputs.len() as u16);
    for di in data_inputs {
        write_data_input(w, di);
    }
    w.put_u32(token_table.len() as u32);
    for tid in token_table {
        w.put_bytes(tid.as_bytes());
    }
    w.put_u16(output_candidates.len() as u16);
    for out in output_candidates {
        if received_tree_sizes {
            crate::ergo_box::write_ergo_box_candidate_indexed_for_wire_check(w, out, token_table)?;
        } else {
            write_ergo_box_candidate_indexed(w, out, token_table)?;
        }
    }
    Ok(())
}

/// Consume the post-inputs tail and return `(data_inputs,
/// output_candidates)`. The per-tx token table is reconstructed from
/// the wire to resolve indexed outputs but is not returned — it has
/// no place in the parsed `Transaction` / `UnsignedTransaction`.
fn read_transaction_tail_after_inputs(
    r: &mut VlqReader,
    trace: &mut impl FnMut(Part, std::ops::Range<usize>),
) -> Result<(Vec<DataInput>, Vec<ErgoBoxCandidate>), ReadError> {
    let data_at = r.position();
    let di_count = r.get_u16()? as usize;
    let mut data_inputs = Vec::with_capacity(di_count);
    for _ in 0..di_count {
        data_inputs.push(read_data_input(r)?);
    }
    // `get_u32_exact` only rejects values above i32::MAX, so `token_count`
    // can be ~2.1e9 — `Vec::with_capacity(token_count)` would then request
    // tens of GiB and abort the process before the first token is read. Each
    // entry is a 32-byte `TokenId`, so the table can hold at most
    // `remaining / 32` entries; cap the reservation there. Acceptance is
    // unchanged: the loop still reads `token_count` entries and returns
    // `UnexpectedEnd` if the payload is short.
    trace(Part::Data, data_at..r.position());
    let token_count = r.get_u32_exact()? as usize;
    let table_at = r.position();
    let mut token_table = Vec::with_capacity(token_count.min(r.remaining() / 32));
    for _ in 0..token_count {
        token_table.push(TokenId::from_bytes(r.get_array::<32>()?));
    }
    trace(Part::Tokens, table_at..r.position());
    let output_count = r.get_u16()? as usize;
    let mut output_candidates = Vec::with_capacity(output_count);
    for _ in 0..output_count {
        let at = r.position();
        output_candidates.push(read_ergo_box_candidate_indexed(r, &token_table)?);
        trace(Part::Output, at..r.position());
    }
    Ok((data_inputs, output_candidates))
}

/// Serialize a signed [`Transaction`] in canonical wire form: inputs
/// (full spending proofs), data inputs, the per-tx distinct token ID
/// table, and outputs serialized in indexed mode against that table.
pub fn write_transaction(w: &mut VlqWriter, tx: &Transaction) -> Result<(), WriteError> {
    write_transaction_inner(w, tx, false)
}

/// Serialize for the wire canonicality check, preserving parser-accepted
/// context-extension encodings and declared output tree sizes. Scala accepts
/// TrueLeaf/FalseLeaf in extensions and mismatched tree sizes, but normalizes
/// both in bytesToSign. Other fields use the normal canonical encoders.
pub fn write_transaction_preserving_extension_encodings(
    w: &mut VlqWriter,
    tx: &Transaction,
) -> Result<(), WriteError> {
    write_transaction_inner(w, tx, true)
}

fn write_transaction_inner(
    w: &mut VlqWriter,
    tx: &Transaction,
    received_extensions: bool,
) -> Result<(), WriteError> {
    let token_table = extract_distinct_token_ids(&tx.output_candidates);
    check_transaction_collection_bounds(
        tx.inputs.len(),
        tx.data_inputs.len(),
        tx.output_candidates.len(),
        token_table.len(),
    )?;
    w.put_u16(tx.inputs.len() as u16);
    for input in &tx.inputs {
        if received_extensions {
            w.put_bytes(input.box_id.as_bytes());
            let proof = &input.spending_proof;
            if proof.proof.len() > u16::MAX as usize {
                return Err(WriteError::InvalidData("spending proof exceeds u16".into()));
            }
            w.put_u16(proof.proof.len() as u16);
            w.put_bytes(&proof.proof);
            w.put_bytes(proof.received_extension_bytes());
        } else {
            write_input(w, input)?;
        }
    }
    write_transaction_tail(
        w,
        &tx.data_inputs,
        &token_table,
        &tx.output_candidates,
        received_extensions,
    )
}

/// Read one transaction where the version of the chain is not at hand, for its
/// id and contents. This decides nothing about validity: a caller that accepts
/// transactions reads them in the context of the block they would enter.
///
/// The newest script version comes first, then the default one. Also returns how
/// many bytes the transaction took.
pub fn read_transaction_of_any_version(bytes: &[u8]) -> Result<(Transaction, usize), ReadError> {
    let mut r = VlqReader::new(bytes).with_activated_script_version(NEWEST_SCRIPT_VERSION);
    match read_transaction(&mut r) {
        Ok(tx) => Ok((tx, r.position())),
        Err(error) => {
            let mut r = VlqReader::new(bytes);
            match read_transaction(&mut r) {
                Ok(tx) => Ok((tx, r.position())),
                Err(_) => Err(error),
            }
        }
    }
}

/// The script version of the newest block version, 4.
pub const NEWEST_SCRIPT_VERSION: u8 = 3;

/// Decode the wire form produced by [`write_transaction`].
pub fn read_transaction(r: &mut VlqReader) -> Result<Transaction, ReadError> {
    read_with_ranges(r, |_, _| {})
}

pub(crate) enum Part {
    Input,
    Data,
    Tokens,
    Output,
}

/// Capture original byte ranges inside the normal reader scope. The empty
/// observer on the network path does not build a parallel representation.
pub(crate) fn read_with_ranges(
    r: &mut VlqReader,
    mut trace: impl FnMut(Part, std::ops::Range<usize>),
) -> Result<Transaction, ReadError> {
    // A transaction is always a top-level parse, so the nesting budget must
    // start unconsumed. The base is scoped state restored by the nested box
    // reader on both its paths; this catches a future path that sets it without
    // restoring, where the symptom would otherwise be a node that rejects valid
    // input with a depth error it can never explain.
    debug_assert_eq!(
        r.nesting_depth_base(),
        0,
        "nesting depth base leaked into a top-level transaction parse"
    );
    // The new reader also starts at level 0: levels a degraded tree leaked
    // in an earlier transaction of the same block do not count here.
    let saved_leaked = r.leaked_levels();
    r.set_leaked_levels(0);
    // Likewise its constant store: a store a script kept unparsed left in an
    // earlier transaction is not on this one's reader.
    let saved_store = r.replace_constant_store(None);
    let result = with_fresh_binding_store(r, |r| read_transaction_parts(r, &mut trace));
    r.replace_constant_store(saved_store);
    r.set_leaked_levels(saved_leaked);
    result
}

/// Read the bytes of a transaction whose id is known, for a caller that does not
/// know the script version they were admitted under. The reading without a
/// version is tried first.
pub fn read_transaction_with_id(bytes: &[u8], id: &[u8; 32]) -> Result<Transaction, ReadError> {
    let mut failed = None;
    for version in [None, Some(3), Some(2), Some(1), Some(0)] {
        let mut r = VlqReader::new(bytes);
        r.set_activated_script_version(version);
        let read = read_transaction(&mut r).and_then(|tx| {
            if r.is_empty() {
                Ok(tx)
            } else {
                Err(ReadError::InvalidData("bytes after the transaction".into()))
            }
        });
        match read {
            Ok(tx) if transaction_id(&tx).is_ok_and(|read| read.as_bytes() == id) => return Ok(tx),
            Ok(_) => {}
            Err(error) => {
                failed.get_or_insert(error);
            }
        }
    }
    Err(failed.unwrap_or_else(|| ReadError::InvalidData("the transaction has another id".into())))
}

/// `ErgoTransactionSerializer.parse` wraps every transaction in a new
/// `SigmaByteReader`, standalone or inside a block section, so each one starts
/// with an empty `valDefTypeStore`: a binding in an earlier tree or context
/// extension of the same transaction resolves a later `ValUse`, one from
/// another transaction does not. The caller's store is restored afterwards.
pub(crate) fn with_fresh_binding_store<T>(
    r: &mut VlqReader,
    read: impl FnOnce(&mut VlqReader) -> Result<T, ReadError>,
) -> Result<T, ReadError> {
    let saved = r.val_bindings().cloned();
    let saved_types = r.binding_types().cloned();
    r.set_val_bindings(Some(Default::default()));
    r.set_binding_types(None);
    let result = read(r);
    r.set_val_bindings(saved);
    r.set_binding_types(saved_types);
    result
}

fn read_transaction_parts(
    r: &mut VlqReader,
    trace: &mut impl FnMut(Part, std::ops::Range<usize>),
) -> Result<Transaction, ReadError> {
    let input_count = r.get_u16()? as usize;
    let mut inputs = Vec::with_capacity(input_count);
    for _ in 0..input_count {
        let at = r.position();
        inputs.push(read_input(r)?);
        trace(Part::Input, at..r.position());
    }
    let (data_inputs, output_candidates) = read_transaction_tail_after_inputs(r, trace)?;
    Ok(Transaction {
        inputs,
        data_inputs,
        output_candidates,
    })
}

/// Serialize an [`UnsignedTransaction`]. Same shape as
/// [`write_transaction`] except inputs use the unsigned wire form
/// (no proof bytes; only `box_id + extension`).
pub fn write_unsigned_transaction(
    w: &mut VlqWriter,
    utx: &UnsignedTransaction,
) -> Result<(), WriteError> {
    let token_table = extract_distinct_token_ids(&utx.output_candidates);
    check_transaction_collection_bounds(
        utx.inputs.len(),
        utx.data_inputs.len(),
        utx.output_candidates.len(),
        token_table.len(),
    )?;
    w.put_u16(utx.inputs.len() as u16);
    for input in &utx.inputs {
        write_unsigned_input(w, input)?;
    }
    write_transaction_tail(
        w,
        &utx.data_inputs,
        &token_table,
        &utx.output_candidates,
        false,
    )
}

/// Decode the wire form produced by [`write_unsigned_transaction`].
pub fn read_unsigned_transaction(r: &mut VlqReader) -> Result<UnsignedTransaction, ReadError> {
    with_fresh_binding_store(r, read_unsigned_transaction_parts)
}

fn read_unsigned_transaction_parts(r: &mut VlqReader) -> Result<UnsignedTransaction, ReadError> {
    let input_count = r.get_u16()? as usize;
    let mut inputs = Vec::with_capacity(input_count);
    for _ in 0..input_count {
        inputs.push(read_unsigned_input(r)?);
    }
    let (data_inputs, output_candidates) = read_transaction_tail_after_inputs(r, &mut |_, _| {})?;
    Ok(UnsignedTransaction {
        inputs,
        data_inputs,
        output_candidates,
    })
}

/// Serialize a signed transaction in bytes_to_sign form into a caller-provided
/// writer. APPENDS to whatever is already in `w`; caller is responsible for
/// passing an empty (or freshly cleared) writer if they want only these bytes.
///
/// Used as a primitive by `bytes_to_sign` (single-shot) and `transaction_id_with`
/// (scratch-reuse path that wants the bytes-then-hash sequence without the
/// intermediate `Vec<u8>` allocation).
///
/// Format invariant: byte-identical to `bytes_to_sign(tx)` for the same `tx`,
/// regardless of writer history before the call (since this function only
/// appends).
pub fn bytes_to_sign_into(w: &mut VlqWriter, tx: &Transaction) -> Result<(), WriteError> {
    let token_table = extract_distinct_token_ids(&tx.output_candidates);
    check_transaction_collection_bounds(
        tx.inputs.len(),
        tx.data_inputs.len(),
        tx.output_candidates.len(),
        token_table.len(),
    )?;
    w.put_u16(tx.inputs.len() as u16);
    // The signed-vs-unsigned-vs-bytes_to_sign distinction lives here:
    // this writer zeroes proofs via write_input_to_sign; the post-inputs
    // tail is identical across all three writers.
    for input in &tx.inputs {
        write_input_to_sign(w, input)?;
    }
    write_transaction_tail(
        w,
        &tx.data_inputs,
        &token_table,
        &tx.output_candidates,
        false,
    )
}

/// Serialize a signed transaction in bytes_to_sign form: each input's proof
/// is replaced with an empty proof (VLQ u16 = 0), preserving ContextExtension.
///
/// NOTE: This is the signed transaction wire format with zeroed proofs, NOT
/// the UnsignedTransaction wire format. The difference: bytes_to_sign writes
/// `boxId + proof_len(0) + extension` per input (signed format), while
/// UnsignedTransaction writes `boxId + extension` (no proof_len field).
pub fn bytes_to_sign(tx: &Transaction) -> Result<Vec<u8>, WriteError> {
    let mut w = VlqWriter::new();
    bytes_to_sign_into(&mut w, tx)?;
    Ok(w.result())
}

/// Compute the transaction ID: Blake2b256(bytes_to_sign).
pub fn transaction_id(tx: &Transaction) -> Result<ModifierId, WriteError> {
    Ok(blake2b256(&bytes_to_sign(tx)?).into())
}

/// Self-cleaning scratch variant of `transaction_id`. Clears `w` first, writes
/// `bytes_to_sign(tx)` into it, hashes the resulting slice, returns the digest.
/// Leaves `w` containing the hashed bytes (caller may inspect them via
/// `as_slice()` before the next emit).
///
/// Use this when you have a long-lived `VlqWriter` you reuse across many txs —
/// avoids the per-call `Vec<u8>` allocation of `bytes_to_sign`. Byte-identical
/// to `transaction_id(tx)` modulo writer state.
pub fn transaction_id_with(w: &mut VlqWriter, tx: &Transaction) -> Result<ModifierId, WriteError> {
    w.clear();
    bytes_to_sign_into(w, tx)?;
    Ok(blake2b256(w.as_slice()).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ergo_box::ErgoBoxCandidate;
    use crate::ergo_tree::ErgoTree;
    use crate::opcode::Expr;
    use crate::register::AdditionalRegisters;
    use crate::sigma_type::SigmaType;
    use crate::sigma_value::SigmaValue;
    use crate::token::Token;
    use ergo_primitives::digest::Digest32;

    // ----- helpers -----

    fn size_delimited_tree() -> ErgoTree {
        ErgoTree {
            version: 0,
            has_size: true,
            constant_segregation: false,
            reserved_header_bits: 0,
            has_deserialize: Default::default(),
            read_types: Default::default(),
            constants: vec![],
            // Root must be SSigmaProp: under `has_size`, a non-SigmaProp root
            // (e.g. `Const(SBoolean, true)`) fails Scala's
            // CheckDeserializedScriptIsSigmaProp and is soft-fork-wrapped into
            // `Expr::Unparsed` on re-parse, so it would not survive a
            // round-trip as a parsed body.
            body: Expr::Const {
                tpe: SigmaType::SSigmaProp,
                val: SigmaValue::SigmaProp(
                    crate::sigma_value::SigmaBoolean::TrivialProp(true).into(),
                ),
            },
        }
    }

    fn make_box_id(fill: u8) -> Digest32 {
        Digest32::from_bytes([fill; 32])
    }

    fn make_token_id(fill: u8) -> TokenId {
        TokenId::from_bytes([fill; 32])
    }

    fn make_candidate(value: u64, height: u32, tokens: Vec<Token>) -> ErgoBoxCandidate {
        ErgoBoxCandidate::new(
            value,
            size_delimited_tree(),
            height,
            tokens,
            AdditionalRegisters::empty(),
        )
        .unwrap()
    }

    /// SANTA's `degraded_tree_depth_leak` tree: size-flagged v3,
    /// `BoolToSigmaProp(LogicalNot^8(<0xfd>))`. The unknown opcode throws a
    /// `ValidationException` with 10 levels open, and the tree degrades.
    const LEAKS_10: &str = "0b0ad1efefefefefefefeffd";

    /// `sigmaProp(true)`, sizeless v0.
    const TRUE_TREE: &str = "0008d3";

    /// A size-flagged tree of `version` over `body` (under 128 bytes).
    fn sized_tree(version: u8, body: &str) -> String {
        format!("{:02x}{:02x}{body}", 0x08 | version, body.len() / 2)
    }

    /// An n-deep register value: a tuple node over n - 1 `LogicalNot` nodes
    /// and a Byte constant. The item's type is Boolean at any depth, so this
    /// tests leaked VALUE levels independently of the limits on types.
    fn nested_value(n: usize) -> String {
        format!("8601{}0200", "ef".repeat(n - 1))
    }

    /// An `SBox` constant: an output (txid 0, index 0) under `tree`.
    fn box_constant(tree: &str) -> String {
        format!("63c0843d{tree}010000{}00", "00".repeat(32))
    }

    fn output(tree: &str, registers: &[String]) -> String {
        format!(
            "c0843d{tree}0100{:02x}{}",
            registers.len(),
            registers.concat()
        )
    }

    /// One input (SANTA's box id, empty proof) whose context extension holds
    /// `extension`, then the outputs.
    fn transaction_hex(extension: &[String], outputs: &[String]) -> Vec<u8> {
        let values: String = (0..)
            .zip(extension)
            .map(|(id, value): (u8, _)| format!("{id:02x}{value}"))
            .collect();
        hex::decode(format!(
            "0155e925cba0a46aaee2ccbf49d5fa861ec5978b4810d3506e996e1d4e70ee0d9800{:02x}{values}0000{:02x}{}",
            extension.len(),
            outputs.len(),
            outputs.concat()
        ))
        .unwrap()
    }

    // ----- happy path -----

    #[test]
    fn token_table_extraction_dedup_and_order() {
        let t1 = make_token_id(0x01);
        let t2 = make_token_id(0x02);
        let t3 = make_token_id(0x03);

        let outputs = vec![
            make_candidate(
                1_000_000,
                100,
                vec![
                    Token {
                        token_id: t2,
                        amount: 10,
                    },
                    Token {
                        token_id: t1,
                        amount: 20,
                    },
                ],
            ),
            make_candidate(
                2_000_000,
                100,
                vec![
                    Token {
                        token_id: t1,
                        amount: 5,
                    }, // duplicate
                    Token {
                        token_id: t3,
                        amount: 30,
                    },
                ],
            ),
        ];

        let table = extract_distinct_token_ids(&outputs);
        // First occurrence order: t2 (output 0, token 0), t1 (output 0, token 1), t3 (output 1, token 1)
        assert_eq!(table, vec![t2, t1, t3]);
    }

    #[test]
    fn token_table_empty_outputs() {
        let table = extract_distinct_token_ids(&[]);
        assert!(table.is_empty());

        let outputs = vec![make_candidate(1_000_000, 100, vec![])];
        let table = extract_distinct_token_ids(&outputs);
        assert!(table.is_empty());
    }

    // ----- round-trips -----

    #[test]
    fn transaction_roundtrip_no_tokens() {
        let tx = Transaction {
            inputs: vec![Input {
                box_id: make_box_id(0xAA),
                spending_proof: SpendingProof::new(vec![0xDE, 0xAD], ContextExtension::empty())
                    .unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![make_candidate(1_000_000, 100, vec![])],
        };
        let mut w = VlqWriter::new();
        write_transaction(&mut w, &tx).unwrap();
        let data = w.result();
        let mut r = VlqReader::new(&data);
        let decoded = read_transaction(&mut r).unwrap();
        assert!(r.is_empty(), "leftover bytes");
        assert_eq!(decoded, tx);
    }

    #[test]
    fn transaction_roundtrip_with_tokens_and_data_inputs() {
        let t1 = make_token_id(0x01);
        let t2 = make_token_id(0x02);

        let tx = Transaction {
            inputs: vec![
                Input {
                    box_id: make_box_id(0xAA),
                    spending_proof: SpendingProof::new(
                        vec![0x01, 0x02, 0x03],
                        ContextExtension::empty(),
                    )
                    .unwrap(),
                },
                Input {
                    box_id: make_box_id(0xBB),
                    spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
                },
            ],
            data_inputs: vec![DataInput {
                box_id: make_box_id(0xCC),
            }],
            output_candidates: vec![
                make_candidate(
                    5_000_000,
                    200,
                    vec![Token {
                        token_id: t1,
                        amount: 100,
                    }],
                ),
                make_candidate(
                    3_000_000,
                    200,
                    vec![
                        Token {
                            token_id: t2,
                            amount: 50,
                        },
                        Token {
                            token_id: t1,
                            amount: 25,
                        },
                    ],
                ),
            ],
        };
        let mut w = VlqWriter::new();
        write_transaction(&mut w, &tx).unwrap();
        let data = w.result();
        let mut r = VlqReader::new(&data);
        let decoded = read_transaction(&mut r).unwrap();
        assert!(r.is_empty(), "leftover bytes");
        assert_eq!(decoded, tx);
    }

    #[test]
    fn unsigned_transaction_roundtrip() {
        let utx = UnsignedTransaction {
            inputs: vec![UnsignedInput {
                box_id: make_box_id(0x11),
                extension: ContextExtension::empty(),
            }],
            data_inputs: vec![],
            output_candidates: vec![make_candidate(1_000_000, 50, vec![])],
        };
        let mut w = VlqWriter::new();
        write_unsigned_transaction(&mut w, &utx).unwrap();
        let data = w.result();
        let mut r = VlqReader::new(&data);
        let decoded = read_unsigned_transaction(&mut r).unwrap();
        assert!(r.is_empty(), "leftover bytes");
        assert_eq!(decoded, utx);
    }

    #[test]
    fn bytes_to_sign_zeroes_proof_preserves_extension() {
        use crate::sigma_type::SigmaType;
        use crate::sigma_value::SigmaValue;

        let mut ext = ContextExtension::empty();
        ext.values.insert(0, (SigmaType::SInt, SigmaValue::Int(42)));

        let tx = Transaction {
            inputs: vec![Input {
                box_id: make_box_id(0xAA),
                spending_proof: SpendingProof::new(vec![0xCA, 0xFE, 0xBA, 0xBE], ext.clone())
                    .unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![make_candidate(1_000_000, 100, vec![])],
        };

        let sign_bytes = bytes_to_sign(&tx).unwrap();

        // bytes_to_sign uses the signed-tx wire format with proof_len=0.
        // Parse it as a Transaction -- all proofs should be empty.
        let mut r = VlqReader::new(&sign_bytes);
        let parsed = read_transaction(&mut r).unwrap();
        assert!(r.is_empty(), "leftover bytes in bytes_to_sign parse");

        assert_eq!(parsed.inputs.len(), 1);
        assert_eq!(parsed.inputs[0].box_id, make_box_id(0xAA));
        assert!(parsed.inputs[0].spending_proof.proof.is_empty());
        assert_eq!(parsed.inputs[0].spending_proof.extension, ext);

        // Re-serialize the parsed (empty-proof) tx in bytes_to_sign form
        // should produce identical bytes
        let bts_of_parsed = bytes_to_sign(&parsed).unwrap();
        assert_eq!(sign_bytes, bts_of_parsed);
    }

    #[test]
    fn transaction_id_is_blake2b256_of_bytes_to_sign() {
        let tx = Transaction {
            inputs: vec![Input {
                box_id: make_box_id(0xFF),
                spending_proof: SpendingProof::new(vec![0x01], ContextExtension::empty()).unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![make_candidate(1_000_000, 100, vec![])],
        };
        let bts = bytes_to_sign(&tx).unwrap();
        let expected: ModifierId = blake2b256(&bts).into();
        assert_eq!(transaction_id(&tx).unwrap(), expected);
    }

    #[test]
    fn bytes_to_sign_into_matches_bytes_to_sign() {
        // bytes_to_sign_into APPENDS — feeding it an empty writer must reproduce
        // bytes_to_sign exactly. This is the contract that lets callers reuse a
        // single VlqWriter as scratch across many signed-bytes emits.
        let tx = Transaction {
            inputs: vec![
                Input {
                    box_id: make_box_id(0x11),
                    spending_proof: SpendingProof::new(vec![0xCA, 0xFE], ContextExtension::empty())
                        .unwrap(),
                },
                Input {
                    box_id: make_box_id(0x22),
                    spending_proof: SpendingProof::new(vec![], ContextExtension::empty()).unwrap(),
                },
            ],
            data_inputs: vec![DataInput {
                box_id: make_box_id(0x33),
            }],
            output_candidates: vec![
                make_candidate(
                    7_500_000,
                    300,
                    vec![Token {
                        token_id: make_token_id(0xAA),
                        amount: 1_000,
                    }],
                ),
                make_candidate(2_500_000, 300, vec![]),
            ],
        };
        let direct = bytes_to_sign(&tx).unwrap();
        let mut w = VlqWriter::new();
        bytes_to_sign_into(&mut w, &tx).unwrap();
        assert_eq!(w.as_slice(), direct.as_slice());
    }

    #[test]
    fn transaction_id_with_clears_then_matches_transaction_id() {
        // transaction_id_with must clear pre-existing writer state and produce
        // the same digest as transaction_id(tx). Pre-fills the writer with junk
        // to prove the clear() path is exercised.
        let tx = Transaction {
            inputs: vec![Input {
                box_id: make_box_id(0x44),
                spending_proof: SpendingProof::new(vec![0x99, 0x88], ContextExtension::empty())
                    .unwrap(),
            }],
            data_inputs: vec![],
            output_candidates: vec![make_candidate(3_141_592, 250, vec![])],
        };

        let mut w = VlqWriter::new();
        // Pre-fill with junk that would corrupt the bytes if not cleared.
        w.put_bytes(&[0xFF; 64]);
        w.put_u32(987_654);

        let id_with = transaction_id_with(&mut w, &tx).unwrap();
        let id_direct = transaction_id(&tx).unwrap();
        assert_eq!(id_with, id_direct);

        // After the call, w.as_slice() must equal bytes_to_sign(tx) exactly
        // (the writer is left holding the hashed bytes).
        let bts = bytes_to_sign(&tx).unwrap();
        assert_eq!(w.as_slice(), bts.as_slice());

        // And re-using the same writer (which now contains stale bytes) must
        // still produce the correct digest, proving clear() is called every time.
        let id_again = transaction_id_with(&mut w, &tx).unwrap();
        assert_eq!(id_again, id_direct);
    }

    // ----- error paths -----

    #[test]
    fn read_transaction_huge_token_count_does_not_oom() {
        // Hostile tx: input_count = 0, di_count = 0, token_count = i32::MAX,
        // and no token bytes. Before the cap, `Vec::with_capacity(token_count)`
        // reserved ~68 GiB and aborted the process; the `min(remaining / 32)`
        // bound reserves only what the payload can hold, so this returns a
        // clean `UnexpectedEnd` instead of crashing. (The test reaching its
        // assertion at all is the regression guard.)
        let mut bytes = vec![0u8, 0u8]; // VLQ input_count = 0, di_count = 0
        bytes.extend_from_slice(&ergo_primitives::vlq::encode_vlq(i32::MAX as u64));
        let mut r = VlqReader::new(&bytes);
        assert!(matches!(
            read_transaction(&mut r),
            Err(ReadError::UnexpectedEnd { .. })
        ));
    }

    #[test]
    fn check_transaction_collection_bounds_inputs_above_u16_rejected() {
        let err = check_transaction_collection_bounds(u16::MAX as usize + 1, 0, 0, 0).unwrap_err();
        let WriteError::InvalidData(msg) = &err;
        assert!(msg.contains("inputs"), "msg should name field, got: {msg}");
        assert!(msg.contains("65536"), "msg should name count, got: {msg}");
    }

    #[test]
    fn check_transaction_collection_bounds_data_inputs_above_u16_rejected() {
        let err = check_transaction_collection_bounds(0, u16::MAX as usize + 1, 0, 0).unwrap_err();
        let WriteError::InvalidData(msg) = &err;
        assert!(
            msg.contains("data_inputs"),
            "msg should name field, got: {msg}"
        );
    }

    #[test]
    fn check_transaction_collection_bounds_outputs_above_u16_rejected() {
        let err = check_transaction_collection_bounds(0, 0, u16::MAX as usize + 1, 0).unwrap_err();
        let WriteError::InvalidData(msg) = &err;
        assert!(msg.contains("outputs"), "msg should name field, got: {msg}");
    }

    #[test]
    fn check_transaction_collection_bounds_token_table_above_i32_rejected() {
        // 64-bit only: skip on 32-bit targets where `i32::MAX as usize +
        // 1` overflows usize.
        if usize::BITS < 64 {
            return;
        }
        let err = check_transaction_collection_bounds(0, 0, 0, i32::MAX as usize + 1).unwrap_err();
        let WriteError::InvalidData(msg) = &err;
        assert!(
            msg.contains("token-table"),
            "msg should name field, got: {msg}"
        );
    }

    #[test]
    fn check_transaction_collection_bounds_at_caps_accepted() {
        // u16::MAX inputs + u16::MAX data inputs + u16::MAX outputs + i32::MAX token table
        // is the boundary that must round-trip through the read side
        // (`get_u16` / `get_u32_exact`).
        if usize::BITS < 64 {
            return;
        }
        check_transaction_collection_bounds(
            u16::MAX as usize,
            u16::MAX as usize,
            u16::MAX as usize,
            i32::MAX as usize,
        )
        .expect("bounds at caps must succeed");
    }

    // ----- oracle parity -----

    /// Scala writes a transaction's outputs back from their parsed trees and
    /// registers, so its id commits to the canonical bytes even when the wire
    /// carries a non-canonical form the reference accepts. Vectors from SANTA
    /// `Transaction.tree_count_wrap` #0-#2 and `Transaction.tree_parse_acceptance`
    /// #2/#3 (https://github.com/mwaddip/santa, MIT), plus a TrueLeaf register;
    /// every expected value is our own sigma-state 6.0.6 JVM run
    /// (`SantaWireOracle.scala`, and `ErgoTransactionSerializer` for the id).
    #[test]
    fn transaction_with_non_canonical_outputs_writes_and_hashes_the_canonical_form() {
        let prefix =
            "0100a19de1b5fa998df5a48630a611180690abad5270c33f23a79baba2f8840d710000000001c0843d";
        for (name, output, canonical) in [
            (
                "constants count 2^32-1",
                "1807ffffffff0f08d3010000",
                "18030008d3010000",
            ),
            (
                "constants count 2^31",
                "1807808080800808d3010000",
                "18030008d3010000",
            ),
            (
                "unsized count 2^32-1",
                "10ffffffff0f08d3010000",
                "100008d3010000",
            ),
            ("TrueLeaf body", "00d17f010000", "00d10101010000"),
            ("FalseLeaf body", "00d180010000", "00d10100010000"),
            (
                "EQ(TrueLeaf, FalseLeaf)",
                "00d1937f80010000",
                "00d1938501010000",
            ),
            ("TrueLeaf R4", "0008d30100017f", "0008d30100010101"),
        ] {
            let bytes = hex::decode(format!("{prefix}{output}")).unwrap();
            let mut r = VlqReader::new(&bytes).with_activated_script_version(3);
            let tx = read_transaction(&mut r).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert!(r.is_empty(), "{name}");
            let mut w = VlqWriter::new();
            write_transaction(&mut w, &tx).unwrap();
            assert_eq!(
                hex::encode(w.result()),
                format!("{prefix}{canonical}"),
                "{name}"
            );
        }
        // The TrueLeaf-register transaction's id, as the JVM computes it.
        let bytes = hex::decode(format!("{prefix}0008d30100017f")).unwrap();
        let tx =
            read_transaction(&mut VlqReader::new(&bytes).with_activated_script_version(3)).unwrap();
        assert_eq!(
            hex::encode(transaction_id(&tx).unwrap().as_bytes()),
            "9aa2fdeccef1976c7b7dd004a38a51d74429fd9f47486121c8b204b0d6f5650c"
        );
    }

    /// The size field of a tree can be written in more bytes than it takes.
    #[test]
    fn wire_check_preserves_the_tree_size_field_but_signing_rewrites_it() {
        let prefix = hex::decode(
            "0100a19de1b5fa998df5a48630a611180690abad5270c33f23a79baba2f8840d710000000001c0843d",
        )
        .unwrap();
        let mut canonical = prefix.clone();
        canonical.extend_from_slice(&[0x08, 2, 0x08, 0xd3, 1, 0, 0]);
        let sized = |field: &[u8]| [&prefix, &[0x08][..], field, &[0x08, 0xd3, 1, 0, 0]].concat();
        for field in [
            &[2][..],
            &[0x82, 0],
            &[0x82, 0x80, 0],
            &[0x82, 0x80, 0x80, 0],
        ] {
            let received = sized(field);
            let mut r = VlqReader::new(&received).with_activated_script_version(3);
            let tx = read_transaction(&mut r).unwrap();
            assert!(r.is_empty());
            let mut w = VlqWriter::new();
            write_transaction_preserving_extension_encodings(&mut w, &tx).unwrap();
            assert_eq!(w.result(), received, "{field:x?}");
            assert_eq!(bytes_to_sign(&tx).unwrap(), canonical, "{field:x?}");
        }
        for declared in [0, 1, 3, 127, 128, i32::MAX as u32, 1 << 31, u32::MAX] {
            let mut w = VlqWriter::new();
            w.put_u32(declared);
            let received = sized(&w.result());
            let mut r = VlqReader::new(&received).with_activated_script_version(3);
            assert!(
                matches!(read_transaction(&mut r), Err(ReadError::HardReject(_))),
                "declared={declared}"
            );
        }
        // The exception is limited to the size slot. A normalized body still
        // differs in the wire check, preserving the existing acceptance gates.
        let mut received = prefix;
        received.extend_from_slice(&[0x08, 2, 0xd1, 0x7f, 1, 0, 0]); // sigmaProp(TrueLeaf)
        let tx = read_transaction(&mut VlqReader::new(&received)).unwrap();
        let mut w = VlqWriter::new();
        write_transaction_preserving_extension_encodings(&mut w, &tx).unwrap();
        assert_ne!(w.result(), received);
    }

    /// Scala oracle vector: a 1-in / 1-out transaction whose input's
    /// ContextExtension carries a `Tuple` node (`0x86`) at var 1 and a
    /// `ConcreteCollection` (`0x83`) at var 2. `ErgoTransactionSerializer`
    /// (sigma-state 6.0.2 / ergo-core 6.0.2) ACCEPTs it and re-serializes it
    /// byte-for-byte, and mines it into a block.
    ///
    /// Before the fix the Rust reader ran `read_constant` on the extension
    /// entry, so this transaction — and every block containing it — was
    /// REJECTED at parse: a reject-valid stall the node could never advance
    /// past. The tx id commits to the extension's canonical encoding (it is
    /// part of `bytes_to_sign`); both node forms are preserved by the
    /// reference, so the id is the oracle's value over these exact bytes.
    ///
    /// Vector: `test-vectors/scala/context_extension_evaluated_values.json`.
    #[test]
    fn tx_with_non_constant_context_extension_values_round_trips_and_matches_scala_id() {
        const TX_HEX: &str = "01010101010101010101010101010101010101010101010101010101010101010100020186020402040402830204040e0410000001c0843d10010101d17300000000";
        let tx_bytes = hex::decode(TX_HEX).unwrap();

        let mut r = VlqReader::new(&tx_bytes);
        let tx = read_transaction(&mut r).expect("Scala accepts this transaction");
        assert!(r.is_empty(), "leftover bytes: {}", r.remaining());

        assert_eq!(
            hex::encode(transaction_id(&tx).unwrap().as_bytes()),
            "c04018851690968c719bf02977dea716850ac92acf2b15e90152109dd39864cb",
            "tx id must match the Scala oracle",
        );

        // Byte-exact re-serialization: `read_spending_proof` captures the
        // verbatim extension bytes and `write_spending_proof` emits them, so
        // both non-constant node forms survive unchanged.
        let mut w = VlqWriter::new();
        write_transaction(&mut w, &tx).unwrap();
        assert_eq!(hex::encode(w.result()), TX_HEX);
    }

    /// The same shape for the remaining `EvaluatedValue` forms, each with the
    /// JVM's transaction id and byte-exact re-serialization. The extension IS
    /// part of `bytes_to_sign`, so each id commits to the canonical encoding;
    /// the canonicalizing pair `7f`/`80` is pinned from the wire side in
    /// `tx_extension_wire_encodings_canonicalize_to_scala_id_and_bytes`.
    ///
    /// Vector: `test-vectors/scala/evaluated_value_forms.json`.
    #[test]
    fn tx_with_every_evaluated_value_extension_form_matches_scala() {
        // (tx hex, Scala re-serialized tx hex, Scala tx id)
        let cases = [
            // GroupGenerator (0x82)
            (
                "01010101010101010101010101010101010101010101010101010101010101010100010182000001c0843d10010101d17300000000",
                "01010101010101010101010101010101010101010101010101010101010101010100010182000001c0843d10010101d17300000000",
                "6a751a0dc3ce23f9b622c25ba55fc37426712d594cafdb25d17f48139f5edaab",
            ),
            // ConcreteCollectionBooleanConstant (0x85)
            (
                "010101010101010101010101010101010101010101010101010101010101010101000101850201000001c0843d10010101d17300000000",
                "010101010101010101010101010101010101010101010101010101010101010101000101850201000001c0843d10010101d17300000000",
                "f305a5d9d1874bc6e16992676a5e8cf142bbb1a7171d91072c460005e4fed6c3",
            ),
            // ConcreteCollection (0x83)
            (
                "010101010101010101010101010101010101010101010101010101010101010101000101830204040e0410000001c0843d10010101d17300000000",
                "010101010101010101010101010101010101010101010101010101010101010101000101830204040e0410000001c0843d10010101d17300000000",
                "a48c2a1ef6eebe4b01ec48fdfd318e6b5a2d96f7572cc592a0f156e1408fac05",
            ),
            // TrueLeaf constant form (`0101`) -- the canonical target
            (
                "0101010101010101010101010101010101010101010101010101010101010101010001010101000001c0843d10010101d17300000000",
                "0101010101010101010101010101010101010101010101010101010101010101010001010101000001c0843d10010101d17300000000",
                "0034c8fded6a1dca7bba16e71419da08eaebf8186d346bc20cd9a15b91b5e0b5",
            ),
            // FalseLeaf constant form (`0100`)
            (
                "0101010101010101010101010101010101010101010101010101010101010101010001010100000001c0843d10010101d17300000000",
                "0101010101010101010101010101010101010101010101010101010101010101010001010100000001c0843d10010101d17300000000",
                "1a61e84e647e0940ea93c79f6e3e8b610b2e46cbeac106311d217d0b70a35726",
            ),
        ];

        for (tx_hex, expected_hex, expected_id) in cases {
            let tx_bytes = hex::decode(tx_hex).unwrap();
            let mut r = VlqReader::new(&tx_bytes);
            let tx = read_transaction(&mut r)
                .unwrap_or_else(|e| panic!("Scala accepts {tx_hex}, got {e:?}"));
            assert!(r.is_empty(), "{tx_hex}: leftover bytes");
            assert_eq!(
                hex::encode(transaction_id(&tx).unwrap().as_bytes()),
                expected_id,
                "{tx_hex}: tx id",
            );
            let mut w = VlqWriter::new();
            write_transaction(&mut w, &tx).unwrap();
            assert_eq!(hex::encode(w.result()), expected_hex, "{tx_hex}: bytes");
        }
    }

    /// The transaction id commits to the CANONICAL ContextExtension encoding.
    ///
    /// Scala's `ErgoLikeTransaction.id` is `Blake2b256(bytesToSign)`, and
    /// `bytesToSign` (`ErgoLikeTransaction.scala:190-197`) rebuilds every
    /// input from the PARSED extension (`Input.serializer` ->
    /// `ProverResult.serializer` -> `ContextExtension.serializer.serialize`),
    /// never from the wire bytes. `ValueSerializer` routes every `Constant` --
    /// including the `TrueLeaf`/`FalseLeaf` opcodes `7f`/`80` and a
    /// non-canonical Boolean payload `0105` -- through `ConstantSerializer`,
    /// so those wire forms hash as `0101`/`0100`, while the node forms `0x82`
    /// / `0x83` / `0x85` / `0x86` hash byte-for-byte. Hashing the verbatim
    /// wire slice gave the `7f`/`80`/`0105` transactions a different id than
    /// the reference -- a different `transactionsRoot`, a rejected block.
    ///
    /// Each case: the same 1-in / 1-out transaction with the input's
    /// extension carried VERBATIM as `wire`, the reference's
    /// `ErgoTransactionSerializer.toBytes(parse(wire))`, and its id.
    ///
    /// Vector: `test-vectors/scala/canonical_extension_and_group_element.json`.
    #[test]
    fn tx_extension_wire_encodings_canonicalize_to_scala_id_and_bytes() {
        const IN: &str = "01010101010101010101010101010101010101010101010101010101010101010100";
        const OUT: &str = "000001c0843d10010101d17300000000";
        // (label, extension wire hex, Scala canonical extension hex, Scala tx id)
        let cases = [
            (
                "true_leaf_opcode",
                "01017f",
                "01010101",
                "0034c8fded6a1dca7bba16e71419da08eaebf8186d346bc20cd9a15b91b5e0b5",
            ),
            (
                "false_leaf_opcode",
                "010180",
                "01010100",
                "1a61e84e647e0940ea93c79f6e3e8b610b2e46cbeac106311d217d0b70a35726",
            ),
            (
                "bool_noncanonical",
                "01010105",
                "01010101",
                "0034c8fded6a1dca7bba16e71419da08eaebf8186d346bc20cd9a15b91b5e0b5",
            ),
            (
                "bool_canonical",
                "01010101",
                "01010101",
                "0034c8fded6a1dca7bba16e71419da08eaebf8186d346bc20cd9a15b91b5e0b5",
            ),
            (
                "bool_false_canonical",
                "01010100",
                "01010100",
                "1a61e84e647e0940ea93c79f6e3e8b610b2e46cbeac106311d217d0b70a35726",
            ),
            (
                "concrete_collection",
                "0101830204040e0410",
                "0101830204040e0410",
                "a48c2a1ef6eebe4b01ec48fdfd318e6b5a2d96f7572cc592a0f156e1408fac05",
            ),
            (
                "bool_collection",
                "0101850201",
                "0101850201",
                "f305a5d9d1874bc6e16992676a5e8cf142bbb1a7171d91072c460005e4fed6c3",
            ),
            (
                "group_generator",
                "010182",
                "010182",
                "6a751a0dc3ce23f9b622c25ba55fc37426712d594cafdb25d17f48139f5edaab",
            ),
            (
                "create_tuple",
                "0101860204020404",
                "0101860204020404",
                "0699dec311aa8a885e6e85649bd17626d386e57b01fba453f445f346f6b13caf",
            ),
        ];
        for (label, wire_ext, canonical_ext, expected_id) in cases {
            let wire_hex = format!("{IN}{wire_ext}{OUT}");
            let canonical_hex = format!("{IN}{canonical_ext}{OUT}");
            let wire = hex::decode(&wire_hex).unwrap();
            let mut r = VlqReader::new(&wire);
            let tx = read_transaction(&mut r)
                .unwrap_or_else(|e| panic!("{label}: Scala accepts {wire_hex}, got {e:?}"));
            assert!(r.is_empty(), "{label}: leftover bytes");

            assert_eq!(
                hex::encode(transaction_id(&tx).unwrap().as_bytes()),
                expected_id,
                "{label}: tx id must match the JVM (canonical extension in bytes_to_sign)",
            );
            assert_eq!(
                hex::encode(tx.inputs[0].spending_proof.extension_bytes()),
                canonical_ext,
                "{label}: the cached extension encoding must be the canonical one",
            );
            let mut w = VlqWriter::new();
            write_transaction(&mut w, &tx).unwrap();
            assert_eq!(
                hex::encode(w.result()),
                canonical_hex,
                "{label}: re-serialization must equal ErgoTransactionSerializer.toBytes",
            );

            // The canonical encoding, parsed on its own, is the fixed point.
            let canonical = hex::decode(&canonical_hex).unwrap();
            let mut r2 = VlqReader::new(&canonical);
            let tx2 = read_transaction(&mut r2).unwrap();
            assert_eq!(
                bytes_to_sign(&tx).unwrap(),
                bytes_to_sign(&tx2).unwrap(),
                "{label}: wire and canonical parses must sign identical bytes",
            );
        }
    }

    /// Parse a real mainnet transaction from raw wire bytes, compute tx_id
    /// and box_id for each output, and compare against explorer-known values.
    /// This tests the EXACT code path used during block sync:
    ///   raw bytes → read_transaction → transaction_id → ErgoBox { candidate, tx_id, idx } → box_id
    #[test]
    fn box_ids_from_parsed_transaction_block_700000() {
        use crate::ergo_box::{serialize_ergo_box, ErgoBox};
        use ergo_primitives::digest::blake2b256;

        // Transaction cba71e32... from block 700000.
        // Has 2 inputs, 1 data input, 3 outputs (one with token+registers).
        let tx_hex = "02ff30511557bab24769274ad8b31be7bfb791608c695b70950957ed655f630def38dcf11cccad217fd3120f2abcc0b706e2916630a1f266bfba18a47f849f1dcce0b4c00ab4a52f5d888d42014ac9b98349f210b2ad827ebcbf0028b111fcc692be6be99cd29bde11fd10435df815163ba8b3227c834af042686238ce430d0d57d5ae3b908655ddc769a1ea95ee76d97adce01a2333c56905af3d13ca2262f3d2fbbd8757cfe40687e1ff59569b1e5d8b55a1b00001c57f8a9938e16575413ae6fa00eb45686e8e4158a6dd2b20904e078f4b675743018c27dd9d8a35aac1e3167d58858c0a8b4059b277da790552e37eba22df9b903503c0843d100504000400050004000e20011d3364de07e5a26f0c4eef0852cddb387039a921b7154ef3cab22c6eda887fd803d601b2a5730000d602e4c6a70407d603b2db6501fe730100ea02d1ededededed93e4c672010407720293e4c67201050ec5720391e4c672010605730293c27201c2a793db63087201db6308a7938cb2db63087203730300017304cd7202dedc2a01000103070331b99a9fcc7bceb0a238446cdab944402dd4b2e79f9dcab898ec3b46aea285c80e20c57f8a9938e16575413ae6fa00eb45686e8e4158a6dd2b20904e078f4b675743058ec7faaa02e091431005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304dedc2a0000a0a489ce210008cd0333920f80ca39477cb57ccdff9847ed6cbd46cf2c7237b6b085979622349910e9dedc2a0000";
        let tx_bytes = hex::decode(tx_hex).unwrap();

        // Parse the transaction
        let mut r = VlqReader::new(&tx_bytes);
        let tx = read_transaction(&mut r).unwrap();
        assert!(
            r.is_empty(),
            "leftover bytes after parsing: {}",
            r.remaining()
        );

        // Compute tx_id
        let tx_id = transaction_id(&tx).unwrap();
        let expected_tx_id = "cba71e328904bfc47b02b4b573fa654ad53db2df19e24a76edbbf3c929336c06";
        assert_eq!(
            hex::encode(tx_id.as_bytes()),
            expected_tx_id,
            "tx_id mismatch"
        );

        // Expected output box IDs from explorer
        let expected_box_ids = [
            "aa61e97c00978fab96e905d76d13c1e8b1f95812837bb56f90adf1ffcbd63d4f",
            "e2fd3036020836e40d1fb22095fd632eb4a9386c3063db7aa51bb64817a11414",
            "e6eca48a4ac4608fc6ac6abd4668561416e2533348b4e2927058e0b8b8141477",
        ];

        assert_eq!(tx.output_candidates.len(), expected_box_ids.len());

        for (idx, (candidate, expected_hex)) in tx
            .output_candidates
            .iter()
            .zip(expected_box_ids.iter())
            .enumerate()
        {
            let ergo_box = ErgoBox {
                candidate: candidate.clone(),
                transaction_id: tx_id,
                index: idx as u16,
            };
            let box_bytes = serialize_ergo_box(&ergo_box).unwrap();
            let computed_id = blake2b256(&box_bytes);
            assert_eq!(
                hex::encode(computed_id.as_bytes()),
                *expected_hex,
                "output {idx}: box_id mismatch\n  serialized box bytes: {}",
                hex::encode(&box_bytes),
            );
        }
    }

    /// Scala's reader level (`MaxTreeDepth` = 110) goes up on entering a
    /// value, a data value or a `SigmaBoolean` and down only when it returns.
    /// A size-delimited tree that degrades keeps every level open at the
    /// throw for the rest of the transaction's reader. Each case puts
    /// n nodes and a Byte constant in a later register, at the boundary.
    /// JVM (ergo 6.0.9, transaction in the context (3, 3)): the accepted twin
    /// parses, the rejected one throws DeserializeCallDepthExceeded.
    ///
    /// - degrades in one of its own outputs' trees: after an unknown opcode
    ///   (10 levels), an unresolvable method (`BoolToSigmaProp`, 8 `LogicalNot`
    ///   and the `MethodCall` itself: 10; its receiver and argument returned),
    ///   or a constant of type `Int => Int`, which has no data serializer
    ///   (`CheckSerializableTypeCode`, rule 1009: `BoolToSigmaProp`, 7
    ///   `LogicalNot`, the constant's value and data frames: 10);
    /// - a pre-v3 tree whose `Option` constant Scala refuses before reading
    ///   it (`CheckSerializableTypeCode`, rule 1009: `BoolToSigmaProp`, 7
    ///   `LogicalNot`, the constant's value and data frames: 10), also when
    ///   the option holds a box whose own tree would leak 10 more;
    /// - a tree wrapped only for its non-`SigmaProp` root has returned every
    ///   level (0: 108 accepts);
    /// - two degraded outputs add up (20: 88 accepts);
    /// - the degraded box's own registers count it too;
    /// - so does a tree degrading inside an `SBox` register constant or
    ///   context-extension value: its box's frames return, the tree's 10 stay.
    #[test]
    fn degraded_tree_leaves_its_open_levels_on_the_transaction_reader() {
        let method = sized_tree(3, &format!("d1{}dc01017f017f", "ef".repeat(8)));
        let func = sized_tree(3, &format!("d1{}7001040400", "ef".repeat(7)));
        let root = sized_tree(3, &format!("{}7f", "ef".repeat(9)));
        let option = sized_tree(2, &format!("d1{}28", "ef".repeat(7)));
        // `Some(<box whose tree leaks 10>)`: its content is never read.
        let option_box = sized_tree(
            2,
            &format!("d1{}246301{}", "ef".repeat(7), &box_constant(LEAKS_10)[2..]),
        );
        let reg = |n| vec![nested_value(n)];
        let mut cases = Vec::new();
        for (n, accept) in [(98, true), (99, false)] {
            let later = output(TRUE_TREE, &reg(n));
            cases.extend([
                (
                    "opcode",
                    transaction_hex(&[], &[output(LEAKS_10, &[]), later.clone()]),
                    accept,
                ),
                (
                    "method",
                    transaction_hex(&[], &[output(&method, &[]), later.clone()]),
                    accept,
                ),
                (
                    "function",
                    transaction_hex(&[], &[output(&func, &[]), later.clone()]),
                    accept,
                ),
                (
                    "same box",
                    transaction_hex(&[], &[output(LEAKS_10, &reg(n))]),
                    accept,
                ),
                (
                    "register box",
                    transaction_hex(
                        &[],
                        &[output(TRUE_TREE, &[box_constant(LEAKS_10)]), later.clone()],
                    ),
                    accept,
                ),
                (
                    "extension box",
                    transaction_hex(&[box_constant(LEAKS_10)], &[later]),
                    accept,
                ),
            ]);
        }
        for (n, accept) in [(98, true), (99, false)] {
            let later = output(TRUE_TREE, &reg(n));
            cases.push((
                "option",
                transaction_hex(&[], &[output(&option, &[]), later.clone()]),
                accept,
            ));
            cases.push((
                "option box",
                transaction_hex(&[], &[output(&option_box, &[]), later]),
                accept,
            ));
        }
        for (n, accept) in [(108, true), (109, false)] {
            let later = output(TRUE_TREE, &reg(n));
            cases.push((
                "root",
                transaction_hex(&[], &[output(&root, &[]), later]),
                accept,
            ));
        }
        for (n, accept) in [(88, true), (89, false)] {
            let outputs = [
                output(LEAKS_10, &[]),
                output(LEAKS_10, &[]),
                output(TRUE_TREE, &reg(n)),
            ];
            cases.push(("two trees", transaction_hex(&[], &outputs), accept));
        }
        for (name, bytes, accept) in cases {
            let mut r = VlqReader::new(&bytes).with_activated_script_version(3);
            let result = read_transaction(&mut r);
            if accept {
                let tx = result.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert!(r.is_empty(), "{name}");
                let mut w = VlqWriter::new();
                write_transaction(&mut w, &tx).unwrap();
                assert_eq!(w.result(), bytes, "{name}: round trip");
            } else {
                assert!(
                    matches!(result, Err(ReadError::DepthLimitExceeded { .. })),
                    "{name}: {result:?}"
                );
            }
        }
    }
}
