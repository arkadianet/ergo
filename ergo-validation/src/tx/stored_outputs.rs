//! Rule 126 (`txUnreadableOutput`): every output reads from the bytes the UTXO
//! set stores it as.
//! <https://github.com/ergoplatform/ergo/blob/v6.0.9/ergo-core/src/main/scala/org/ergoplatform/modifiers/mempool/ErgoTransaction.scala#L170-L194>

use ergo_ser::transaction::Transaction;

use super::structural::stored_output_bytes;
use crate::context::ProtocolParams;
use crate::error::ValidationError;
use crate::stored_box::read_state_box;

/// First height at which the rule applies: Scala
/// `ValidationRules.UnreadableOutputActivationHeight`, the same on every
/// network. It is compared with the height of the block that contains the
/// transaction (the predicted next height for the mempool).
pub const STORED_OUTPUTS_ACTIVATION_HEIGHT: u32 = 1_948_240;

/// `SigmaConstants.MaxBoxSize`.
pub(super) const MAX_BOX_SIZE: usize = 4096;

/// Refuse an output that cannot be written, or that the state could not read
/// back, from the activation height on and while the rule is active.
pub(super) fn validate_stored_outputs(
    tx: &Transaction,
    height: u32,
    params: &ProtocolParams,
) -> Result<(), ValidationError> {
    if height < STORED_OUTPUTS_ACTIVATION_HEIGHT || !params.is_rule_active(126) {
        return Ok(());
    }
    for (index, out) in tx.output_candidates.iter().enumerate() {
        let readable = stored_output_bytes(out, index as u16)
            .is_ok_and(|bytes| bytes.len() > MAX_BOX_SIZE || read_state_box(&bytes).is_some());
        if !readable {
            return Err(ValidationError::UnreadableOutput { index });
        }
    }
    Ok(())
}
