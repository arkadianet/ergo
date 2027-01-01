//! Records of definitive validation failures. They are never consulted when
//! validating a block or choosing a branch. At startup a mark without a record
//! of the current rules epoch is lifted once, so the block is judged again by
//! the rules of this version.
use crate::store::StateError;
use redb::{ReadTransaction, TableDefinition, WriteTransaction};
use serde::{Deserialize, Serialize};

/// Bump when a change in validation rules or a validation bug fix can change
/// the verdict for a previously rejected block. Independent of release numbers.
/// A node that starts with another epoch than the one a rejection was stored
/// under validates that block again.
///
/// 1: the rules of 0.17.0.
/// 2: not used by a release.
/// 3: with the rules that are new in the Scala node 6.0.9.
/// 4: with the reading of box values of 0.18.1.
pub const VALIDATION_RULES_EPOCH: u32 = 4;

const VALIDATION_REJECTIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("validation_rejections");

/// Stable categories for callers that have already classified a verdict as durable.
#[derive(Clone, Copy, Debug)]
pub enum RejectionReason {
    BlockValidation,
    TransactionValidation,
    EpochExtension,
    AdProofsHashMismatch,
}

impl RejectionReason {
    fn code(self) -> &'static str {
        match self {
            Self::BlockValidation => "block_validation",
            Self::TransactionValidation => "transaction_validation",
            Self::EpochExtension => "epoch_extension",
            Self::AdProofsHashMismatch => "ad_proofs_hash_mismatch",
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ValidationRejection {
    pub rules_epoch: u32,
    pub reason_code: String,
    pub height: u32,
    pub binary_version: String,
}

pub(crate) fn record(
    tx: &WriteTransaction,
    id: &[u8; 32],
    height: u32,
    reason: RejectionReason,
) -> Result<(), StateError> {
    let rejection = ValidationRejection {
        rules_epoch: VALIDATION_RULES_EPOCH,
        reason_code: reason.code().into(),
        height,
        binary_version: env!("CARGO_PKG_VERSION").into(),
    };
    let bytes =
        serde_json::to_vec(&rejection).map_err(|e| StateError::Serialization(e.to_string()))?;
    tx.open_table(VALIDATION_REJECTIONS)?
        .insert(id.as_slice(), bytes.as_slice())?;
    Ok(())
}

/// Whether the block has a rejection of its own under the current rules epoch.
/// A record that cannot be read counts as one of another version.
pub(crate) fn is_current(tx: &ReadTransaction, id: &[u8; 32]) -> Result<bool, StateError> {
    match validation_rejection(tx, id) {
        Ok(record) => Ok(record.is_some_and(|r| r.rules_epoch == VALIDATION_RULES_EPOCH)),
        Err(StateError::DbCorruption { .. }) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Drop the record of a mark that is no longer a validation mark.
pub(crate) fn forget(tx: &WriteTransaction, id: &[u8; 32]) -> Result<(), StateError> {
    tx.open_table(VALIDATION_REJECTIONS)?
        .remove(id.as_slice())?;
    Ok(())
}

/// Old databases can lack the table entirely or contain a mix of old and new marks.
pub fn validation_rejection(
    tx: &ReadTransaction,
    id: &[u8; 32],
) -> Result<Option<ValidationRejection>, StateError> {
    let table = match tx.open_table(VALIDATION_REJECTIONS) {
        Ok(t) => t,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    table
        .get(id.as_slice())?
        .map(|row| {
            serde_json::from_slice(row.value()).map_err(|e| StateError::DbCorruption {
                table: "validation_rejections",
                key: hex::encode(id),
                reason: e.to_string(),
            })
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{StateStore, CHAIN_STATE_META};
    use crate::test_helpers::recovery_chain;
    use redb::ReadableDatabase;

    #[test]
    fn rejection_and_marks_abort_together_on_chain_state_write_failure() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = StateStore::open(&dir.path().join("db")).unwrap();
        let [_, _, root, _, tip] = recovery_chain(&mut store);
        let db = store.db_arc();
        // The final persist reads this row to preserve the applied tip, after
        // staging both the rejection and the descendant flags.
        let write = db.begin_write().unwrap();
        write
            .open_table(CHAIN_STATE_META)
            .unwrap()
            .insert("chain_state", &[0u8][..])
            .unwrap();
        write.commit().unwrap();
        let error = store.invalidate_validation_branch(root).unwrap_err();
        assert!(
            matches!(
                error,
                StateError::DbCorruption {
                    table: "chain_state_meta",
                    ..
                }
            ),
            "{error}"
        );
        assert_eq!(store.chain_state().best_header_id, tip);
        let read = db.begin_read().unwrap();
        assert!(validation_rejection(&read, &root).unwrap().is_none());
        for id in [root, tip] {
            assert!(!store.is_durably_invalid(&id).unwrap());
        }
    }

    #[test]
    fn rejection_is_root_only_preserves_independent_failures_and_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let mut store = StateStore::open(&path).unwrap();
        let [_, _, root, child, tip] = recovery_chain(&mut store);
        for (header, id) in [(child, [123; 32]), (tip, [124; 32])] {
            store
                .receive_block_section(id, header.to_vec(), 102)
                .unwrap();
            assert!(store.get_block_section(&id).unwrap().is_some());
        }
        store
            .invalidate_validation_branch_with_reason(child, RejectionReason::EpochExtension)
            .unwrap();
        for id in [[123; 32], [124; 32]] {
            assert!(store.get_block_section(&id).unwrap().is_none());
        }
        store
            .invalidate_validation_branch_with_reason(root, RejectionReason::TransactionValidation)
            .unwrap();
        store.shutdown_cleanly().unwrap();
        drop(store);
        let store = StateStore::open(&path).unwrap();
        let read = store.db_arc().begin_read().unwrap();
        let record = validation_rejection(&read, &root).unwrap().unwrap();
        assert_eq!(record.rules_epoch, VALIDATION_RULES_EPOCH);
        assert_eq!(record.binary_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(record.height, 3);
        assert_eq!(record.reason_code, "transaction_validation");
        assert_eq!(
            validation_rejection(&read, &child)
                .unwrap()
                .unwrap()
                .reason_code,
            "epoch_extension"
        );
        assert!(validation_rejection(&read, &tip).unwrap().is_none());
        assert!(store.is_durably_invalid(&tip).unwrap());
    }
}
