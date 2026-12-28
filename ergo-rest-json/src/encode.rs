//! The parts of a transaction's JSON that are not copied field by field.

use ergo_primitives::reader::ReadError;
use ergo_primitives::writer::VlqWriter;
use ergo_ser::input::{
    split_context_extension_bytes, write_context_extension, ContextExtension, SpendingProof,
};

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
