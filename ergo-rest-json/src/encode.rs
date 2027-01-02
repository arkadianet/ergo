//! Transactions and boxes as the Scala node's JSON shows them.

use std::collections::BTreeMap;
use std::fmt;

use ergo_primitives::digest::ModifierId;
use ergo_primitives::reader::ReadError;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
use ergo_ser::error::WriteError;
use ergo_ser::input::{
    split_context_extension_bytes, write_context_extension, ContextExtension, DataInput, Input,
    SpendingProof,
};
use ergo_ser::transaction::{transaction_id, write_transaction, Transaction, UnsignedTransaction};
use indexmap::IndexMap;

use crate::types::{
    ScalaAsset, ScalaDataInput, ScalaInput, ScalaOutput, ScalaSpendingProof, ScalaTransaction,
    ScalaUnsignedInput, ScalaUnsignedTransaction,
};

/// The names of a box's optional registers, in order.
pub const REGISTER_NAMES: [&str; 6] = ["R4", "R5", "R6", "R7", "R8", "R9"];

/// Lowercase hexadecimal for a 32-byte identifier, without a prefix.
/// Fill the fixed-size output directly before allocating the JSON string.
pub fn hex32(bytes: &[u8; 32]) -> String {
    let mut encoded = [0; 64];
    hex::encode_to_slice(bytes, &mut encoded).expect("two hex digits per byte");
    std::str::from_utf8(&encoded)
        .expect("hex digits are ASCII")
        .to_owned()
}

/// A transaction or box that has no JSON form, because its parts cannot be told
/// apart or written.
#[derive(Debug)]
pub enum EncodeError {
    Parse {
        what: &'static str,
        source: ReadError,
    },
    Write {
        what: &'static str,
        source: WriteError,
    },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse { what, source } => write!(f, "parse {what}: {source}"),
            Self::Write { what, source } => write!(f, "encode {what}: {source}"),
        }
    }
}

impl std::error::Error for EncodeError {}

fn written<T>(what: &'static str, result: Result<T, WriteError>) -> Result<T, EncodeError> {
    result.map_err(|source| EncodeError::Write { what, source })
}

/// `ErgoTransaction.jsonEncoder`: the transaction with its `size`.
pub fn transaction(tx: &Transaction) -> Result<ScalaTransaction, EncodeError> {
    let id = written("tx_id", transaction_id(tx))?;
    let mut bytes = VlqWriter::new();
    written("transaction", write_transaction(&mut bytes, tx))?;
    Ok(ScalaTransaction {
        id: hex32(id.as_bytes()),
        inputs: tx.inputs.iter().map(input).collect::<Result<_, _>>()?,
        data_inputs: data_inputs(&tx.data_inputs),
        outputs: outputs(&tx.output_candidates, id)?,
        size: bytes.result().len() as u32,
    })
}

/// `unsignedErgoLikeTransactionEncoder`. The id is the one of the signed
/// transaction, which does not cover the proofs.
pub fn unsigned_transaction(
    tx: &UnsignedTransaction,
) -> Result<ScalaUnsignedTransaction, EncodeError> {
    let mut proofless = Transaction {
        inputs: Vec::with_capacity(tx.inputs.len()),
        data_inputs: tx.data_inputs.clone(),
        output_candidates: tx.output_candidates.clone(),
    };
    for input in &tx.inputs {
        let proof = SpendingProof::new(Vec::new(), input.extension.clone());
        proofless.inputs.push(Input {
            box_id: input.box_id,
            spending_proof: written("extension", proof)?,
        });
    }
    let id = written("tx_id", transaction_id(&proofless))?;
    Ok(ScalaUnsignedTransaction {
        id: hex32(id.as_bytes()),
        inputs: proofless
            .inputs
            .iter()
            .map(|input| {
                Ok(ScalaUnsignedInput {
                    box_id: hex32(input.box_id.as_bytes()),
                    extension: extension(&input.spending_proof)?,
                })
            })
            .collect::<Result<_, _>>()?,
        data_inputs: data_inputs(&tx.data_inputs),
        outputs: outputs(&tx.output_candidates, id)?,
    })
}

/// `ergoBoxEncoder`.
pub fn ergo_box(ergo_box: &ErgoBox) -> Result<ScalaOutput, EncodeError> {
    let box_id = written("box_id", ergo_box.box_id())?;
    output(
        &ergo_box.candidate,
        hex32(box_id.as_bytes()),
        hex32(ergo_box.transaction_id.as_bytes()),
        ergo_box.index,
    )
}

pub fn input(input: &Input) -> Result<ScalaInput, EncodeError> {
    Ok(ScalaInput {
        box_id: hex32(input.box_id.as_bytes()),
        spending_proof: ScalaSpendingProof {
            proof_bytes: hex::encode(&input.spending_proof.proof),
            extension: extension(&input.spending_proof)?,
        },
    })
}

fn extension(proof: &SpendingProof) -> Result<IndexMap<String, String>, EncodeError> {
    let entries = context_extension_entries(proof).map_err(|source| EncodeError::Parse {
        what: "spending_proof_extension",
        source,
    })?;
    Ok(entries
        .into_iter()
        .map(|(key, value)| (key.to_string(), hex::encode(value)))
        .collect())
}

fn data_inputs(inputs: &[DataInput]) -> Vec<ScalaDataInput> {
    inputs
        .iter()
        .map(|input| ScalaDataInput {
            box_id: hex32(input.box_id.as_bytes()),
        })
        .collect()
}

fn outputs(
    candidates: &[ErgoBoxCandidate],
    transaction_id: ModifierId,
) -> Result<Vec<ScalaOutput>, EncodeError> {
    candidates
        .iter()
        .enumerate()
        .map(|(index, candidate)| {
            ergo_box(&ErgoBox {
                candidate: candidate.clone(),
                transaction_id,
                index: index as u16,
            })
        })
        .collect()
}

pub fn output(
    candidate: &ErgoBoxCandidate,
    box_id: String,
    transaction_id: String,
    index: u16,
) -> Result<ScalaOutput, EncodeError> {
    let assets = candidate
        .tokens
        .iter()
        .map(|token| ScalaAsset {
            token_id: hex32(token.token_id.as_bytes()),
            amount: token.amount,
        })
        .collect();
    // The register bytes as received, not written anew: the parser keeps the
    // encoding (constant or expression form, padding, order).
    let registers = candidate
        .split_registers()
        .map_err(|source| EncodeError::Parse {
            what: "registers",
            source,
        })?;
    let additional_registers: BTreeMap<String, String> = REGISTER_NAMES
        .iter()
        .zip(registers)
        .map(|(name, bytes)| (name.to_string(), hex::encode(bytes)))
        .collect();
    Ok(ScalaOutput {
        box_id,
        value: candidate.value,
        // As the box is written, like the registers.
        ergo_tree: hex::encode(candidate.serialized_ergo_tree_bytes()),
        assets,
        creation_height: candidate.creation_height,
        additional_registers,
        transaction_id,
        index,
    })
}

/// The variables of a context extension, each with its value's own bytes, as
/// the JSON `extension` object shows them.
///
/// The extension is split by parsing it, or else by writing the parsed values
/// one at a time.
pub fn context_extension_entries(proof: &SpendingProof) -> Result<Vec<(u8, Vec<u8>)>, ReadError> {
    let source = match split_context_extension_bytes(proof.extension_bytes()) {
        Ok(entries) => return Ok(entries),
        Err(source) => source,
    };
    proof
        .extension()
        .values
        .iter()
        .map(|(key, value)| {
            let mut w = VlqWriter::new();
            let one = ContextExtension {
                values: [(*key, value.clone())].into_iter().collect(),
            };
            write_context_extension(&mut w, &one).ok()?;
            // Without the count and the key in front.
            Some((*key, w.as_slice()[2..].to_vec()))
        })
        .collect::<Option<_>>()
        .ok_or(source)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::reader::VlqReader;
    use ergo_ser::transaction::read_transaction;

    #[test]
    fn fixed_width_ids_match_lowercase_hex_with_leading_zeroes() {
        for first in 0..=u8::MAX {
            let id = std::array::from_fn(|i| first.wrapping_add(i as u8));
            assert_eq!(hex32(&id), hex::encode(id));
        }
    }

    /// The spending proof of the last input.
    fn proof_of(tx: &[u8]) -> SpendingProof {
        let mut r = VlqReader::new(tx).with_activated_script_version(3);
        let tx = read_transaction(&mut r).unwrap();
        tx.inputs.last().unwrap().spending_proof.clone()
    }

    #[test]
    fn a_plain_extension_is_split_as_before() {
        let mut tx = vec![1];
        tx.extend([1; 32]);
        tx.extend([0, 2, 5]);
        tx.extend(hex::decode("0402077f").unwrap()[..2].to_vec());
        tx.extend([7, 0x7f]);
        tx.extend(hex::decode("000001c0843d0008d30000000000").unwrap());
        let proof = proof_of(&tx[..tx.len() - 2]);
        assert_eq!(
            context_extension_entries(&proof).unwrap(),
            [(5, vec![4, 2]), (7, vec![1, 1])]
        );
    }
}
