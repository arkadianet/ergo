//! Standalone-mode [`ErgoBoxCandidate`] codec (full 32-byte token IDs).

use ergo_primitives::reader::{ReadError, VlqReader};
use ergo_primitives::writer::VlqWriter;

use crate::ergo_tree::read_ergo_tree;
use crate::error::WriteError;
use crate::register::read_registers;
use crate::token::{Token, TokenId};

use super::{check_token_count, ErgoBoxCandidate};

/// Serialize ErgoBoxCandidate in standalone mode (full token IDs).
///
/// Writes the tree's canonical bytes directly (no length prefix), matching
/// the Scala/sigma-rust wire format.
pub fn write_ergo_box_candidate(w: &mut VlqWriter, c: &ErgoBoxCandidate) -> Result<(), WriteError> {
    w.put_u64(c.value);
    w.put_bytes(c.checked_serialized_ergo_tree_bytes()?);
    w.put_u32(c.creation_height);
    check_token_count(c.tokens.len())?;
    w.put_u8(c.tokens.len() as u8);
    for token in &c.tokens {
        w.put_bytes(token.token_id.as_bytes());
        w.put_u64(token.amount);
    }
    w.put_bytes(c.checked_register_bytes()?);
    Ok(())
}

/// Serialize a candidate under the ambient version, including stored node children.
/// The transaction wire cache and a newly sealed box's default-context bytes
/// are distinct (ValueSerializer.serializable strips constant Upcast below v3).
/// <https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/sigma/serialization/ValueSerializer.scala#L157-L170>
/// <https://github.com/ergoplatform/ergo/blob/v6.0.7/ergo-core/src/main/scala/org/ergoplatform/modifiers/mempool/ErgoTransaction.scala#L163-L176>
pub fn write_ergo_box_candidate_versioned(
    w: &mut VlqWriter,
    c: &ErgoBoxCandidate,
    version: u8,
) -> Result<(), WriteError> {
    w.put_u64(c.value);
    w.put_bytes(c.checked_serialized_ergo_tree_bytes()?);
    w.put_u32(c.creation_height);
    check_token_count(c.tokens.len())?;
    w.put_u8(c.tokens.len() as u8);
    for token in &c.tokens {
        w.put_bytes(token.token_id.as_bytes());
        w.put_u64(token.amount);
    }
    crate::register::write_registers_versioned(w, &c.additional_registers, version)?;
    Ok(())
}

/// Read ErgoBoxCandidate in standalone mode (full token IDs).
///
/// The tree reader consumes its parsed expression, leaving the following box
/// fields available for both size-delimited and non-size-delimited trees.
/// Consensus acceptance gates run on untrusted box bytes. Use
/// [`super::parse_ergo_box_bytes`] when also checking externally supplied
/// proposition bytes against the complete box encoding.
pub fn read_ergo_box_candidate(r: &mut VlqReader) -> Result<ErgoBoxCandidate, ReadError> {
    // A candidate read that starts a top-level reader starts Scala's
    // `valDefTypeStore` empty, as `read_ergo_box` does.
    if r.position() == 0 && r.nesting_depth_base() == 0 && !r.tracks_val_bindings() {
        return crate::transaction::with_fresh_binding_store(r, read_ergo_box_candidate_parts);
    }
    read_ergo_box_candidate_parts(r)
}

/// Read the candidate of a box already accepted inside an enclosing parse,
/// such as an `SBox` constant's bytes; see [`super::read_accepted_ergo_box`].
pub fn read_accepted_ergo_box_candidate(r: &mut VlqReader) -> Result<ErgoBoxCandidate, ReadError> {
    read_ergo_box_candidate_parts(r)
}

pub(super) fn read_ergo_box_candidate_parts(
    r: &mut VlqReader,
) -> Result<ErgoBoxCandidate, ReadError> {
    // Top-level entry: the nesting budget must start unconsumed. See the same
    // backstop in `read_transaction` — a leaked base shows up as a node
    // rejecting valid input with a depth error nothing explains.
    debug_assert_eq!(
        r.nesting_depth_base(),
        0,
        "nesting depth base leaked into a top-level box-candidate parse"
    );
    // The box window; a tree sets its own window from its start and
    // restores this one after it.
    let box_limit = r.position_limit();
    r.set_position_limit(Some(r.position() + super::MAX_BOX_SIZE));
    let value = r.get_u64()?;
    let tree_start = r.position();
    let ergo_tree = read_ergo_tree(r)?;
    // Box-script ACCEPTANCE gates. Skipped only when the reader is decoding a
    // TRUSTED, already-validated source (`VlqReader::trusted` — set ONLY by the
    // indexer when re-reading its own stored `INDEXED_BOX` rows). A legacy stored
    // row can carry a high-version size-delimited (opaque) ErgoTree that a reader
    // scoped to activated >= 2 hard-rejects; re-validating consensus while reading the node's own
    // already-accepted data is wrong and makes the row (and the rebuild that
    // scans it, and apply/rollback/API materialization) unreadable. The
    // structural `read_ergo_tree` parse above already ran, so `ergo_tree_bytes` /
    // template-hash derivation are identical either way. For untrusted block /
    // transaction bytes the reader is NOT trusted, so these run exactly as
    // before — the consensus path is byte-for-byte unchanged.
    if !r.is_trusted() {
        crate::ergo_tree::check_tree_version_supported(
            &ergo_tree,
            crate::ergo_tree::reader_activated_script_version(r),
        )?;
        crate::ergo_tree::check_header_size_bit(&ergo_tree)?;
        crate::ergo_tree::check_resolvable_methods(&ergo_tree)?;
        crate::ergo_tree::check_sigma_prop_root(&ergo_tree)?;
    }
    let tree_end = r.position();
    let ergo_tree_bytes: std::sync::Arc<[u8]> = r.data_slice(tree_start, tree_end).into();
    let canonical_tree_bytes = super::canonical_tree_bytes(&ergo_tree, &ergo_tree_bytes);
    let creation_height = r.get_u32_exact()?;
    let token_count = r.get_u8()? as usize;
    let mut tokens = Vec::with_capacity(token_count);
    for _ in 0..token_count {
        let token_id = TokenId::from_bytes(r.get_array::<32>()?);
        let amount = r.get_u64()?;
        tokens.push(Token { token_id, amount });
    }
    let register_start = r.position();
    let additional_registers = read_registers(r)?;
    // On successful writes, the register block is the canonical
    // re-serialization of the parsed values.
    //
    // `write_ergo_box_candidate` emits these bytes, so a newly sealed box's
    // canonical ID commits to this block. Whole-box readers separately retain
    // the received ID when the original encoding differs from serialization.
    // Scala derives a newly constructed ErgoBox.bytes the same way — from the parsed
    // `ErgoBoxCandidate`, through `ValueSerializer.serialize` on each stored
    // `EvaluatedValue` node — which CANONICALIZES the register encodings the
    // reference accepts but does not itself emit. Verified against the JVM: a
    // register whose wire bytes are `7f` (the `TrueLeaf` opcode, reachable via
    // `CaseObjectSerialization`), `80` (`FalseLeaf`) or `0105` (a Boolean
    // constant with a non-`0x01` payload) all re-serialize as `0101` / `0100`,
    // and a newly constructed box's ID is computed over THAT. The cached ID
    // of a parsed whole box instead commits to its original complete encoding.
    //
    // The node FORMS the reference does preserve — `Constant`, `CreateTuple`
    // (`0x86`), `ConcreteCollection` (`0x83` / packed `0x85`) and
    // `GroupGenerator` (`0x82`) — round-trip byte-for-byte through
    // `write_registers`, because the parsed `RegisterValue` keeps each node's
    // identity. So for every canonically-encoded box (i.e. every box any
    // wallet or the reference node itself produces) these bytes are identical
    // to the wire slice they replace.
    let mut rw = VlqWriter::new();
    // ErgoBox.parse retains received bytes; a write failure must not prevent
    // reading the box's value or bytes. Deliberately delay the JVM exception
    // until a structured write, including nested SBox values in registers.
    // https://github.com/ergoplatform/sigmastate-interpreter/blob/v6.0.7/data/shared/src/main/scala/org/ergoplatform/ErgoBox.scala#L214-L227
    let register_serialization_error = crate::register::write_registers_versioned(
        &mut rw,
        &additional_registers,
        r.activated_script_version().unwrap_or(3),
    )
    .err();
    let register_bytes = if register_serialization_error.is_some() {
        r.data_slice(register_start, r.position()).to_vec()
    } else {
        rw.result()
    };

    r.set_position_limit(box_limit);
    Ok(ErgoBoxCandidate {
        value,
        ergo_tree: std::sync::Arc::new(ergo_tree),
        ergo_tree_bytes,
        canonical_tree_bytes,
        creation_height,
        tokens,
        additional_registers: std::sync::Arc::new(additional_registers),
        register_bytes: register_bytes.into(),
        register_serialization_error,
        box_serialization_version: r.activated_script_version().unwrap_or(3),
        received_box_identity: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ergo_tree::{read_ergo_tree, ErgoTree};
    use crate::opcode::Expr;
    use crate::register::{AdditionalRegisters, RegisterValue};
    use crate::sigma_type::SigmaType;
    use crate::sigma_value::SigmaValue;

    use super::super::write_ergo_box_candidate_indexed;

    // ----- helpers -----

    fn size_delimited_tree() -> ErgoTree {
        ErgoTree {
            version: 0,
            has_size: true,
            constant_segregation: false,
            reserved_header_bits: 0,
            constants: vec![],
            // Root must be SSigmaProp: under `has_size`, a non-SigmaProp root
            // (e.g. `Const(SBoolean, true)`) fails Scala's
            // CheckDeserializedScriptIsSigmaProp and is soft-fork-wrapped into
            // `Expr::Unparsed` on re-parse, so it would not survive a
            // round-trip as a parsed body.
            body: Expr::Const {
                tpe: SigmaType::SSigmaProp,
                val: SigmaValue::SigmaProp(crate::sigma_value::SigmaBoolean::TrivialProp(true)),
            },
        }
    }

    fn make_candidate(tree: &ErgoTree) -> ErgoBoxCandidate {
        ErgoBoxCandidate::new(
            1_000_000_000,
            tree.clone(),
            500_000,
            vec![],
            AdditionalRegisters::empty(),
        )
        .unwrap()
    }

    fn make_token_id(fill: u8) -> TokenId {
        TokenId::from_bytes([fill; 32])
    }

    // ----- CheckHeaderSizeBit (rule 1012) on box scripts -----

    /// A box candidate whose script is a version-3 ErgoTree with the size bit
    /// CLEAR must be REJECTED: Scala `CheckHeaderSizeBit` (rule 1012, in
    /// `deserializeErgoTree`) requires the size bit for any non-zero version, so
    /// old nodes can skip an unknown tree by its declared length. `read_ergo_tree`
    /// stays lenient (the conformance hook feeds it size-stripped trees), so the
    /// box-candidate reader enforces it. Bytes: value(VLQ 1000) ++ tree
    /// `03 05 01` (v3, no-size, body Const(SLong,-1)) ++ height(0) ++ 0 tokens ++
    /// 0 regs — which currently parses end-to-end (accept-invalid).
    #[test]
    fn box_candidate_v3_script_without_size_bit_rejected() {
        let bytes = [0xE8u8, 0x07, 0x03, 0x05, 0x01, 0x00, 0x00, 0x00];
        let mut r = VlqReader::new(&bytes);
        let res = read_ergo_box_candidate(&mut r);
        assert!(
            res.is_err(),
            "v3-no-size box script must be rejected (CheckHeaderSizeBit), got {res:?}"
        );
    }

    /// A version-0 script with no size bit is the COMMON, valid case (P2PK etc.) —
    /// CheckHeaderSizeBit only requires the bit for version != 0, so it must parse.
    /// The body must still be a SigmaProp root (`CheckDeserializedScriptIsSigmaProp`,
    /// rule 1001): here `08 d3` is `Const(SSigmaProp, TrueProp)`.
    #[test]
    fn box_candidate_v0_script_without_size_bit_ok() {
        // value(VLQ 1000) ++ tree `00 08 d3` (v0, no-size, body Const(SSigmaProp,true))
        // ++ height(0) ++ 0 tokens ++ 0 regs.
        let bytes = [0xE8u8, 0x07, 0x00, 0x08, 0xD3, 0x00, 0x00, 0x00];
        let mut r = VlqReader::new(&bytes);
        let res = read_ergo_box_candidate(&mut r);
        assert!(res.is_ok(), "v0-no-size box script must parse, got {res:?}");
    }

    /// Size-0 Unparsed trees remain writable: Scala re-emits
    /// `UnparsedErgoTree.propositionBytes` verbatim (incl. `header‖0x00`).
    /// The Bug #19 re-decode hazard after canonical height rewrite is handled
    /// in the difftest harness as `WriteRejected`, not by rejecting here on
    /// consensus id / bytes_to_sign paths.
    #[test]
    fn write_preserves_size_zero_unparsed_tree_bytes() {
        // The body parse reads past the declared size: `eb00` then an unknown
        // opcode `fd` (rule 1002) wraps to a size-0 tree; `eb00` alone runs out
        // of input, which the JVM rejects (ArrayIndexOutOfBoundsException).
        let tree_bytes = hex::decode("eb00").unwrap();
        let wire = hex::decode("eb00fd").unwrap();
        let mut tr = VlqReader::new(&wire);
        let tree = read_ergo_tree(&mut tr).expect("size-0 tree wraps");
        let candidate = ErgoBoxCandidate::from_trusted_raw_parts(
            235,
            tree,
            tree_bytes.clone(),
            11_620,
            vec![],
            AdditionalRegisters::empty(),
            vec![0],
        );
        let mut w = VlqWriter::new();
        write_ergo_box_candidate(&mut w, &candidate).expect("Scala-parity write must succeed");
        let out = w.result();
        // value 235 = 0xeb, then tree eb00, then height 11620 = e45a, tokens 0, regs 0
        assert!(
            out.windows(2).any(|w| w == tree_bytes.as_slice()),
            "preserved tree bytes must appear in the encoding: {}",
            hex::encode(&out)
        );
    }

    /// Indexed writer likewise preserves size-0 Unparsed tree bytes.
    #[test]
    fn indexed_write_preserves_size_zero_unparsed_tree_bytes() {
        // The body parse reads past the declared size: `cb00` then an unknown
        // opcode `fd` (rule 1002) wraps to a size-0 tree; `cb00` alone runs out
        // of input, which the JVM rejects (ArrayIndexOutOfBoundsException).
        let tree_bytes = hex::decode("cb00").unwrap();
        let wire = hex::decode("cb00fd").unwrap();
        let mut tr = VlqReader::new(&wire);
        let tree = read_ergo_tree(&mut tr).expect("size-0 tree wraps");
        let candidate = ErgoBoxCandidate::from_trusted_raw_parts(
            1,
            tree,
            tree_bytes.clone(),
            115,
            vec![],
            AdditionalRegisters::empty(),
            vec![0],
        );
        let mut w = VlqWriter::new();
        write_ergo_box_candidate_indexed(&mut w, &candidate, &[])
            .expect("indexed Scala-parity write must succeed");
        let out = w.result();
        assert!(
            out.windows(2).any(|w| w == tree_bytes.as_slice()),
            "preserved tree bytes must appear in the encoding: {}",
            hex::encode(&out)
        );
    }

    // ----- round-trips -----

    #[test]
    fn candidate_roundtrip_no_tokens_no_registers() {
        let tree = size_delimited_tree();
        let candidate = make_candidate(&tree);
        let mut w = VlqWriter::new();
        write_ergo_box_candidate(&mut w, &candidate).unwrap();
        let data = w.result();
        let mut r = VlqReader::new(&data);
        let decoded = read_ergo_box_candidate(&mut r).unwrap();
        assert!(r.is_empty(), "leftover bytes");
        assert_eq!(decoded, candidate);
    }

    #[test]
    fn candidate_roundtrip_with_tokens_and_registers() {
        let tree = size_delimited_tree();
        let candidate = ErgoBoxCandidate::new(
            67_500_000_000,
            tree,
            800_000,
            vec![
                Token {
                    token_id: make_token_id(0xAA),
                    amount: 1_000,
                },
                Token {
                    token_id: make_token_id(0xBB),
                    amount: 999_999,
                },
            ],
            AdditionalRegisters {
                registers: vec![RegisterValue {
                    tpe: SigmaType::SInt,
                    value: SigmaValue::Int(42),
                }],
            },
        )
        .unwrap();
        let mut w = VlqWriter::new();
        write_ergo_box_candidate(&mut w, &candidate).unwrap();
        let data = w.result();
        let mut r = VlqReader::new(&data);
        let decoded = read_ergo_box_candidate(&mut r).unwrap();
        assert!(r.is_empty(), "leftover bytes");
        assert_eq!(decoded, candidate);
    }

    // ----- error paths -----

    #[test]
    fn write_candidate_above_255_tokens_returns_invalid_data() {
        // Scala's `ErgoBoxCandidate.serializer` writes the token count as
        // a single unsigned byte; a candidate with > 255 tokens is a
        // wire-format violation. Direct callers (REST, mempool synthetic
        // setup, fixture tooling) need a recoverable `WriteError` rather
        // than a panic.
        let tree = size_delimited_tree();
        let token = Token {
            token_id: make_token_id(0xAB),
            amount: 1,
        };
        let candidate = ErgoBoxCandidate::new(
            1_000_000,
            tree,
            100,
            vec![token; 256],
            AdditionalRegisters::empty(),
        )
        .unwrap();

        let mut w = VlqWriter::new();
        let err = write_ergo_box_candidate(&mut w, &candidate).unwrap_err();
        let WriteError::InvalidData(msg) = &err;
        assert!(
            msg.contains("256"),
            "message should name the count, got: {msg}"
        );
        assert!(
            msg.contains("max 255"),
            "message should name the cap, got: {msg}"
        );

        // Indexed-mode writer mirrors the same cap.
        let table = vec![make_token_id(0xAB)];
        let mut w2 = VlqWriter::new();
        let err2 = write_ergo_box_candidate_indexed(&mut w2, &candidate, &table).unwrap_err();
        let WriteError::InvalidData(msg2) = &err2;
        assert!(
            msg2.contains("256"),
            "indexed: message should name count, got: {msg2}"
        );
    }
}
