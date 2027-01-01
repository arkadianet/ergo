//! Box, template and mint fields shared with the table comparison tests.
use ergo_indexer_types::{BoxId, TokenId};
use ergo_primitives::digest::{blake2b256, Digest32};
use ergo_ser::{
    ergo_box::ErgoBoxCandidate,
    ergo_tree::{template_hash_from_bytes, TemplateHashError},
    register::{AdditionalRegisters, RegisterId, RegisterValue},
    sigma_value::{CollValue, SigmaValue},
    WriteError,
};
use std::collections::HashSet;

/// Match Scala's fallback to the script bytes if a template cannot be read.
pub(crate) fn template_hash_for_box_bytes(
    tree_bytes: &[u8],
) -> Result<Option<Digest32>, WriteError> {
    match template_hash_from_bytes(tree_bytes) {
        Ok(arr) => Ok(Some(Digest32::from_bytes(arr))),
        Err(TemplateHashError::Unparseable) => Ok(None),
        Err(TemplateHashError::Write(source)) => Err(source),
        Err(TemplateHashError::Parse(_)) => Ok(Some(blake2b256(tree_bytes))),
    }
}

/// `candidate` with the script bytes its box is written with.
pub(crate) fn as_written(candidate: ErgoBoxCandidate) -> ErgoBoxCandidate {
    let written = candidate.serialized_ergo_tree_bytes();
    if written == candidate.ergo_tree_bytes() {
        return candidate;
    }
    let written = written.to_vec();
    candidate.with_received_script_bytes(&written)
}

/// EIP-4 mint predicate. Mirrors `ExtraIndexer.scala:351-358`:
/// `tokenId == tx.inputs.head.boxId && tokenId ∉ inputTokens`.
///
/// `first_input_box_id` is `tx.inputs[0].box_id`. Genesis (`height == 1`)
/// txs still have inputs (the implicit genesis box id) so this is
/// always defined; the genesis special-case is *only* the skip of
/// step-1 input processing in the apply loop, not the mint check.
pub(crate) fn is_mint(
    token_id: &TokenId,
    first_input_box_id: &BoxId,
    input_tokens: &HashSet<TokenId>,
) -> bool {
    token_id.as_bytes() == first_input_box_id.as_bytes() && !input_tokens.contains(token_id)
}

/// Decode R4 as a UTF-8 name. Default `""` on missing or wrong type.
/// Mirrors `IndexedToken.scala:184` — `new String(bytes, "UTF-8")` with
/// the JVM replacement action. The shared JVM decoder preserves its
/// malformed-sequence replacement count; Rust's lossy decoder can differ.
pub(crate) fn decode_name_r4(regs: &AdditionalRegisters) -> String {
    decode_string_register(regs, RegisterId::R4)
}

/// Decode R5 as a UTF-8 description. Default `""` on missing or wrong
/// type. Mirrors `IndexedToken.scala:195`.
pub(crate) fn decode_description_r5(regs: &AdditionalRegisters) -> String {
    decode_string_register(regs, RegisterId::R5)
}

fn decode_string_register(regs: &AdditionalRegisters, id: RegisterId) -> String {
    match regs.get(id) {
        Some(RegisterValue {
            value: SigmaValue::Coll(CollValue::Bytes(bytes)),
            ..
        }) => ergo_ser::jvm_utf8::decode(bytes),
        _ => String::new(),
    }
}

/// Decode R6 as decimals. Branch order is load-bearing (`IndexedToken.scala:203-217`):
///
/// 1. **Primary**: if R6 is `Coll[Byte]`, decode the bytes as UTF-8
///    JVM decimal digits and parse as a signed `i32`. Fall through on type mismatch
///    or parse failure (NOT to 0).
/// 2. **First fallback**: if R6 is `SInt`, return the int directly.
///    Fall through on type mismatch.
/// 3. **Default**: `0`. Also taken when R6 is absent.
///
/// Short-circuiting to 0 on first failure (e.g. only handling the
/// bytes-decimal branch) loses tokens that mint with `SInt` decimals.
pub(crate) fn decode_decimals_r6(regs: &AdditionalRegisters) -> i32 {
    let Some(reg) = regs.get(RegisterId::R6) else {
        return 0;
    };
    if let SigmaValue::Coll(CollValue::Bytes(bytes)) = &reg.value {
        if let Some(value) = crate::jvm_int::parse_i32(&ergo_ser::jvm_utf8::decode(bytes)) {
            return value;
        }
    }
    if let SigmaValue::Int(i) = reg.value {
        return i;
    }
    0
}
