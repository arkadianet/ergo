//! Fetching a block's transactions again; see
//! [`crate::coordinator::section_copies`].

use std::time::Instant;

use ergo_primitives::{digest::blake2b256, reader::VlqReader, writer::VlqWriter};
use ergo_ser::block_transactions::{
    read_block_transactions, write_block_transactions_with_version, BlockTransactions,
};
use ergo_ser::header::{read_header, Header};
use ergo_ser::modifier_id::{compute_section_id, TYPE_BLOCK_TRANSACTIONS};
use ergo_state::store::StateError;
use ergo_state::{ChainStateRead, HeaderSectionStore, StateBackendKind};
use ergo_validation::block::{box_bytes_depend_on_reader, BlockValidationError};
use ergo_validation::ValidationError;
use tracing::{debug, info, warn};

use crate::block_proc::BlockProcessError;
use crate::coordinator::section_copies::{CopyOutcome, CopyTarget};
use crate::coordinator::SyncCoordinator;

use super::SyncExecutor;

/// Blocks this far below the applied tip are no longer followed.
const OUTDATED_DEPTH: u32 = 720;

/// What [`SyncExecutor::drop_failed_copy`] did with a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FailedCopy {
    /// The caller handles the failure.
    NotTheCopy,
    /// The stored section was dropped and is fetched again.
    Dropped,
    /// Storage failed: nothing is recorded about the block.
    StorageFailed,
}

/// How a block failure relates to the transactions section.
enum TransactionsFailure<'a> {
    /// The failed check does not read it.
    None,
    /// The stored bytes are another section.
    WrongSection,
    /// A stored section does not read.
    Unread,
    /// The state or proof the transactions produce is not the declared one.
    State,
    Block(&'a BlockValidationError),
}

fn transactions_failure(error: &BlockProcessError) -> TransactionsFailure<'_> {
    let error = match error {
        BlockProcessError::Validation(e)
        | BlockProcessError::TransactionValidation { source: e, .. } => e,
        BlockProcessError::AdProofsHashMismatch { .. }
        | BlockProcessError::DigestApply(_)
        | BlockProcessError::State(
            StateError::DigestMismatch { .. } | StateError::AdProofsReplayFailed { .. },
        ) => return TransactionsFailure::State,
        BlockProcessError::Deserialize(_) => return TransactionsFailure::Unread,
        _ => return TransactionsFailure::None,
    };
    match error {
        BlockValidationError::TransactionsRootMismatch { .. }
        | BlockValidationError::SectionIdMismatch {
            section: "BlockTransactions",
            ..
        } => TransactionsFailure::WrongSection,
        BlockValidationError::Transaction { .. }
        | BlockValidationError::BlockCostExceeded { .. }
        | BlockValidationError::BlockTransactionsTooLarge { .. } => {
            TransactionsFailure::Block(error)
        }
        _ => TransactionsFailure::None,
    }
}

/// Whether the section is fetched again first.
fn id_leaves_open(header: &Header, section: &[u8], error: &BlockProcessError) -> bool {
    let block_error = match transactions_failure(error) {
        TransactionsFailure::None => return false,
        TransactionsFailure::WrongSection => return true,
        TransactionsFailure::Unread => {
            return read_block_transactions(&mut VlqReader::new(section)).is_err()
        }
        TransactionsFailure::State => None,
        TransactionsFailure::Block(e) => Some(e),
    };
    let Some(transactions) = canonical_transactions(header, section) else {
        return true;
    };
    let Some(block_error) = block_error else {
        return false;
    };
    let covered_in_full = |index: usize| {
        transactions.transactions.get(index).is_some_and(|tx| {
            tx.inputs.len() < 2 || tx.inputs.iter().all(|i| i.spending_proof.proof.is_empty())
        })
    };
    let all_covered = |count: usize| (0..count).all(covered_in_full);
    let count = transactions.transactions.len();
    let proofs_covered = header.version >= 2;
    let scripts_share_bytes = || {
        transactions
            .transactions
            .iter()
            .flat_map(|tx| &tx.output_candidates)
            .any(box_bytes_depend_on_reader)
    };
    match block_error {
        BlockValidationError::Transaction { index, error } => match error {
            // The cost adds up over the block's transactions so far.
            _ if error.is_cost_limit() => !(proofs_covered && all_covered(index.saturating_add(1))),
            ValidationError::ScriptError { .. } | ValidationError::ProofFailed { .. } => {
                !(proofs_covered
                    && covered_in_full(*index)
                    && (all_covered(*index) || !scripts_share_bytes()))
            }
            _ => false,
        },
        BlockValidationError::BlockCostExceeded { .. }
        | BlockValidationError::BlockTransactionsTooLarge { .. } => {
            !(proofs_covered && all_covered(count))
        }
        _ => false,
    }
}

/// The section's transactions if writing them gives its bytes again.
fn canonical_transactions(header: &Header, section: &[u8]) -> Option<BlockTransactions> {
    let transactions = read_block_transactions(&mut VlqReader::new(section)).ok()?;
    let mut writer = VlqWriter::new();
    write_block_transactions_with_version(&mut writer, &transactions, header.version).ok()?;
    (writer.result() == section).then_some(transactions)
}

fn transactions_section_id(header_id: &[u8; 32], header: &Header) -> [u8; 32] {
    compute_section_id(
        TYPE_BLOCK_TRANSACTIONS,
        header_id,
        header.transactions_root.as_bytes(),
    )
}

fn stored_header(
    store: &StateBackendKind,
    header_id: &[u8; 32],
) -> Result<Option<Header>, StateError> {
    Ok(store
        .get_header(header_id)?
        .and_then(|bytes| read_header(&mut VlqReader::new(&bytes)).ok()))
}

impl SyncExecutor {
    /// Drop the stored transactions, so that the download path fetches them
    /// again. Only [`FailedCopy::NotTheCopy`] lets the caller record a verdict.
    pub(super) fn drop_failed_copy(
        &mut self,
        store: &mut StateBackendKind,
        coordinator: &mut SyncCoordinator,
        header_id: [u8; 32],
        height: u32,
        error: &BlockProcessError,
        now: Instant,
    ) -> FailedCopy {
        // Decided before the store is read: a read reports pending storage
        // failures, which belong to the caller here.
        if matches!(transactions_failure(error), TransactionsFailure::None) {
            return FailedCopy::NotTheCopy;
        }
        let result = (|| {
            let Some(header) = stored_header(store, &header_id)? else {
                return Ok(FailedCopy::NotTheCopy);
            };
            let section_id = transactions_section_id(&header_id, &header);
            let Some(section) = store.get_block_section(&section_id)? else {
                return Ok(FailedCopy::NotTheCopy);
            };
            if coordinator.section_copies().is_local_copy(&section_id)
                || !id_leaves_open(&header, &section, error)
            {
                return Ok(FailedCopy::NotTheCopy);
            }
            let target = CopyTarget {
                section_id,
                header_id,
                height,
                marked: false,
            };
            self.discard_copy(store, coordinator, target, &section, error, now)?;
            Ok(FailedCopy::Dropped)
        })();
        result.unwrap_or_else(|error: StateError| {
            super::report_sync_storage_failure(
                store,
                "block_apply",
                "drop_failed_block_transactions",
                &error,
            );
            FailedCopy::StorageFailed
        })
    }

    /// The same for bytes that were already checked. Returns whether it dropped
    /// them.
    pub(super) fn drop_repeated_copy(
        &mut self,
        store: &mut StateBackendKind,
        coordinator: &mut SyncCoordinator,
        header_id: [u8; 32],
        height: u32,
        now: Instant,
    ) -> Result<bool, StateError> {
        if coordinator.section_copies().is_empty() {
            return Ok(false);
        }
        let Some(header) = stored_header(store, &header_id)? else {
            return Ok(false);
        };
        let section_id = transactions_section_id(&header_id, &header);
        if !coordinator.section_copies().is_tracked(&section_id)
            || coordinator.section_copies().is_local_copy(&section_id)
        {
            return Ok(false);
        }
        let Some(section) = store.get_block_section(&section_id)? else {
            return Ok(false);
        };
        if !coordinator
            .section_copies()
            .failed_before(&section_id, blake2b256(&section).as_bytes())
        {
            return Ok(false);
        }
        let target = CopyTarget {
            section_id,
            header_id,
            height,
            marked: false,
        };
        self.discard_copy(
            store,
            coordinator,
            target,
            &section,
            &"these bytes were seen before",
            now,
        )?;
        Ok(true)
    }

    fn discard_copy(
        &mut self,
        store: &mut StateBackendKind,
        coordinator: &mut SyncCoordinator,
        target: CopyTarget,
        section: &[u8],
        reason: &dyn std::fmt::Display,
        now: Instant,
    ) -> Result<(), StateError> {
        let section_id = target.section_id;
        store.delete_block_section(&section_id)?;
        coordinator
            .delivery_mut()
            .forget_received(TYPE_BLOCK_TRANSACTIONS, &section_id);
        coordinator.assembly_mut().section_dropped(&section_id);
        let digest = *blake2b256(section).as_bytes();
        let outcome = coordinator.section_copies_mut().record_failure(
            section_id,
            target.header_id,
            target.height,
            digest,
            now,
        );
        warn!(
            height = target.height,
            header_id = %hex::encode(target.header_id),
            copy = %hex::encode(digest),
            reason = %reason,
            "the block's transactions did not pass; fetching them again",
        );
        if outcome == CopyOutcome::RoundOver {
            self.end_copy_round(store, coordinator, target);
        }
        Ok(())
    }

    /// End the round. A block that is next to apply gets a session mark until
    /// the next round.
    fn end_copy_round(
        &mut self,
        store: &mut StateBackendKind,
        coordinator: &mut SyncCoordinator,
        target: CopyTarget,
    ) {
        let CopyTarget {
            section_id,
            header_id,
            height,
            ..
        } = target;
        if height != store.chain_state_meta().best_full_block_height + 1 {
            debug!(height, header_id = %hex::encode(header_id), "did not get the block's transactions; asking again later");
            return;
        }
        warn!(
            height,
            header_id = %hex::encode(header_id),
            "did not get the block's transactions; passing over the block for now and asking \
             again later",
        );
        self.record_block_apply_error(
            header_id,
            height,
            "did not get the block's transactions".to_owned(),
        );
        coordinator.section_copies_mut().set_marked(&section_id);
        self.session_mark_and_reselect(store, coordinator, header_id, height);
    }

    /// End rounds that ran out of time and start those whose pause is over.
    pub(super) fn service_section_copies(
        &mut self,
        store: &mut StateBackendKind,
        coordinator: &mut SyncCoordinator,
        now: Instant,
    ) {
        if coordinator.section_copies().is_empty() {
            return;
        }
        let floor = store
            .chain_state_meta()
            .best_full_block_height
            .saturating_sub(OUTDATED_DEPTH);
        for target in coordinator.section_copies_mut().take_outdated(floor) {
            if target.marked {
                store.clear_session_invalid(&target.header_id);
            }
        }
        // An unreadable section counts as stored: the round then goes on.
        let timed_out = coordinator
            .section_copies_mut()
            .take_timed_out(now, |id| !matches!(store.get_block_section(id), Ok(None)));
        for target in timed_out {
            self.end_copy_round(store, coordinator, target);
        }
        let resumed = coordinator.section_copies_mut().take_resumed(now);
        for target in &resumed {
            if target.marked {
                store.clear_session_invalid(&target.header_id);
            }
            info!(
                height = target.height,
                header_id = %hex::encode(target.header_id),
                "asking again for the block's transactions",
            );
        }
        if !resumed.is_empty() {
            self.register_download_window(store, coordinator);
        }
    }
}
