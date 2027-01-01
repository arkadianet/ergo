//! Block processing pipeline: load sections → validate → apply to state.
//!
//! Handles the coordinator's AssembleBlock action by:
//! 1. Loading header bytes + BlockTransactions + Extension from store
//! 2. Deserializing all sections
//! 3. Building BlockValidationContext (parent, UTXO, params, last headers)
//! 4. Running validate_full_block (merkle roots + all tx validation)
//! 5. Applying checked transactions to StateStore

use ergo_validation::block::BlockValidationError;
use ergo_validation::context::ProtocolParams;
use ergo_validation::header::CheckedHeader;
use ergo_validation::voting::ExtensionValidationError;
use thiserror::Error;

use crate::perf::BlockPerfCounters;

mod digest;
mod revalidate;
mod utxo;

pub use revalidate::{revalidate_block, RevalidatedBlock, RevalidationInputs};

use digest::process_block_digest;
use utxo::process_block_utxo;

/// Parameters pricing and gating the target block's transactions. Scala
/// appends the block, validating an epoch-start extension, before executing
/// its transactions, so an epoch-start block uses its voted row and any other
/// block the active row. Rule statuses are the cumulative settings before the
/// block (Scala `ErgoStateContext.validationSettings`); one row's
/// `activated_update` is only that epoch's delta.
fn target_block_params(
    active: &ergo_validation::ActiveProtocolParameters,
    settings: &ergo_validation::ErgoValidationSettings,
    voted_params_row: Option<&ergo_validation::ActiveProtocolParameters>,
) -> ProtocolParams {
    ProtocolParams::for_block(active, voted_params_row, settings)
}

/// Tally the applied block's ancestors. The best-header height index can
/// belong to a different branch while that branch's bodies are unavailable.
///
/// Empty when `active` are still the launch parameters: until the first epoch
/// start is applied, `validate_epoch_extension` takes the parameters from the
/// extension and does not read the tally. That first epoch start is the block
/// right after a UTXO snapshot, whose epoch reaches below the headers a
/// NiPoPoW-bootstrapped store holds.
fn branch_epoch_votes(
    store: &impl ergo_state::HeaderSectionStore,
    active: &ergo_validation::ActiveProtocolParameters,
    parent_id: [u8; 32],
    height: u32,
    voting_length: u32,
) -> Result<Vec<(i8, i32)>, BlockProcessError> {
    if active.epoch_start_height == 0 {
        return Ok(Vec::new());
    }
    epoch_votes_from(&|id| store.get_header(id), parent_id, height, voting_length)
}

/// The tally [`branch_epoch_votes`] skips, for the first epoch start after a
/// snapshot install, as far as `rules_before_epoch_start` needs it.
///
/// After a NiPoPoW bootstrap most headers of that epoch are not stored. Only
/// votes its first header cast are tallied, and that header is one of the
/// difficulty headers a proof carries. If it did not vote for larger blocks,
/// no block size below the announced one was in force, and the tally is
/// returned empty. Otherwise, or without that header, the result is `None`.
fn first_epoch_votes_after_snapshot(
    store: &impl ergo_state::HeaderSectionStore,
    parent_id: [u8; 32],
    height: u32,
    voting_length: u32,
) -> Result<Option<Vec<(i8, i32)>>, BlockProcessError> {
    const LARGER_BLOCKS: u8 = 3;
    match epoch_votes_from(&|id| store.get_header(id), parent_id, height, voting_length) {
        Err(BlockProcessError::ParentNotFound { .. }) => {}
        tally => return tally.map(Some),
    }
    let epoch_start = height.saturating_sub(voting_length);
    let first =
        crate::header_proc::find_header_at_height(store, &parent_id, height - 1, epoch_start);
    Ok(first
        .is_ok_and(|header| !header.votes.contains(&LARGER_BLOCKS))
        .then(Vec::new))
}

/// Reads a stored header's bytes by id.
type HeaderLookup<'a> =
    dyn Fn(&[u8; 32]) -> Result<Option<Vec<u8>>, ergo_state::store::StateError> + 'a;

/// The vote tally of the epoch ending just before `height`, read through
/// `get_header` along the parent links from `parent_id`.
fn epoch_votes_from(
    get_header: &HeaderLookup<'_>,
    parent_id: [u8; 32],
    height: u32,
    voting_length: u32,
) -> Result<Vec<(i8, i32)>, BlockProcessError> {
    struct EpochHeaders(std::collections::HashMap<u32, ergo_validation::HeaderView>);
    impl ergo_validation::ChainHeaderReader for EpochHeaders {
        fn header_at(
            &self,
            height: u32,
        ) -> Result<ergo_validation::HeaderView, ergo_validation::ChainHeaderReaderError> {
            self.0
                .get(&height)
                .cloned()
                .ok_or(ergo_validation::ChainHeaderReaderError::NotFound(height))
        }
    }
    let mut headers = EpochHeaders(std::collections::HashMap::new());
    let mut id = parent_id;
    for ancestor_height in (height.saturating_sub(voting_length).max(1)..height).rev() {
        let bytes = get_header(&id)?.ok_or(BlockProcessError::ParentNotFound { id })?;
        let header =
            ergo_ser::header::read_header(&mut ergo_primitives::reader::VlqReader::new(&bytes))
                .map_err(|e| BlockProcessError::Deserialize(format!("epoch ancestor: {e:?}")))?;
        if header.height != ancestor_height {
            return Err(BlockProcessError::Deserialize(format!(
                "epoch ancestor height {}, expected {ancestor_height}",
                header.height
            )));
        }
        headers.0.insert(
            ancestor_height,
            ergo_validation::HeaderView {
                votes: header.votes,
            },
        );
        id = *header.parent_id.as_bytes();
    }
    ergo_validation::compute_epoch_votes(&headers, height, voting_length).map_err(|e| {
        BlockProcessError::Deserialize(format!("compute_epoch_votes at h={height}: {e}"))
    })
}

#[derive(Debug, Error)]
pub enum BlockProcessError {
    #[error("header not found: {}", hex::encode(id))]
    HeaderNotFound { id: [u8; 32] },
    #[error(
        "section not found: type={type_id}, modifier_id={}",
        hex::encode(modifier_id)
    )]
    SectionNotFound { type_id: u8, modifier_id: [u8; 32] },
    #[error("parent header not found: {}", hex::encode(id))]
    ParentNotFound { id: [u8; 32] },
    #[error(
        "block parent {} does not match best full block {} at height {}",
        hex::encode(parent_id),
        hex::encode(best_full_id),
        best_full_height
    )]
    ParentNotBestFull {
        parent_id: [u8; 32],
        best_full_id: [u8; 32],
        best_full_height: u32,
    },
    #[error("deserialization: {0}")]
    Deserialize(String),
    #[error("block validation: {0}")]
    Validation(#[from] BlockValidationError),
    /// A transaction-level verdict, resolved against the already decoded block.
    #[error("block validation: {source}")]
    TransactionValidation {
        tx_id: [u8; 32],
        #[source]
        source: BlockValidationError,
    },
    #[error("state application: {0}")]
    State(#[from] ergo_state::store::StateError),
    #[error("header metadata inconsistency: {0}")]
    HeaderMeta(#[from] ergo_validation::header::HeaderValidationError),
    #[error("epoch-start extension validation: {0}")]
    EpochExtension(#[from] ExtensionValidationError),
    /// Digest mode: the block's ADProofs section is not yet stored. This
    /// is data unavailability — the proof has not been downloaded — NOT
    /// block invalidity. Mirrors `SectionNotFound`'s "wait for the
    /// section" semantics; the executor must NOT mark the header invalid.
    #[error(
        "ADProofs section not yet available for header {}",
        hex::encode(header_id)
    )]
    AdProofsUnavailable {
        header_id: [u8; 32],
        ad_proofs_id: [u8; 32],
    },
    /// UTXO mode: the ADProofs regenerated from the block's transactions
    /// against the parent UTXO set do not hash to the header's declared
    /// `adProofsRoot` (Scala's "Regenerated proofHash is not equal to the
    /// declared one" family). Unlike
    /// [`BlockProcessError::AdProofsUnavailable`], this IS block
    /// invalidity — a miner declared a root its own transactions don't
    /// produce — so the header must be marked invalid, not retried.
    #[error(
        "ADProofs hash mismatch for header {}: declared {}, computed {}",
        hex::encode(header_id),
        hex::encode(declared_root),
        hex::encode(computed_root)
    )]
    AdProofsHashMismatch {
        header_id: [u8; 32],
        declared_root: [u8; 32],
        computed_root: [u8; 32],
    },
    /// Digest mode: the block's parent is not the committed full-block
    /// tip. The block is on a fork (or arrived out of order) — NOT
    /// invalid. The digest backend applies linearly only; the executor's
    /// reorg path owns switching the full-block tip.
    #[error(
        "digest block parent {} is not the committed tip {} at height {height}",
        hex::encode(parent_id),
        hex::encode(best_full_id)
    )]
    DigestNonLinearParent {
        height: u32,
        parent_id: [u8; 32],
        best_full_id: [u8; 32],
    },
    /// Digest mode: the block's height is not exactly `tip + 1`. Replay /
    /// skip is not supported on the linear digest apply path. Not invalid.
    #[error("digest block height {got} is not tip+1 (expected {expected})")]
    DigestOutOfOrder { expected: u32, got: u32 },
    /// Digest mode: the proof verifier rejected the block. SESSION-scoped
    /// per the Mode 5 invalidity contract — the orchestrator does not
    /// persist invalidity here (a stale local parent root and a
    /// definitively bad proof are observationally identical at this
    /// layer). The executor marks the header session-invalid.
    #[error("digest proof verification rejected the block: {0}")]
    DigestApply(#[from] ergo_state::DigestApplyError),
}

impl BlockProcessError {
    fn with_transactions(
        error: BlockValidationError,
        transactions: &[ergo_ser::transaction::Transaction],
    ) -> Self {
        if let BlockValidationError::Transaction { index, .. } = &error {
            if let Some(tx_id) = transactions
                .get(*index)
                .and_then(|tx| ergo_ser::transaction::transaction_id(tx).ok())
            {
                return Self::TransactionValidation {
                    tx_id: *tx_id.as_bytes(),
                    source: error,
                };
            }
        }
        Self::Validation(error)
    }
}

/// The bytes already read to validate a UTXO block. The follower must
/// wait for the matching applied identity in a committed snapshot before
/// consuming them. A rollback can overtake this notification.
#[derive(Debug)]
pub struct AppliedBlock {
    pub header_id: [u8; 32],
    pub height: u32,
    pub header: Vec<u8>,
    pub transactions: Vec<u8>,
}

/// Result of successfully processing a block.
#[derive(Debug)]
pub struct ProcessedBlock {
    pub header_id: [u8; 32],
    pub height: u32,
    /// The validated header. None for genesis (uses apply_block_unchecked).
    /// Used by the executor to update the rolling block-context cache.
    pub checked_header: Option<CheckedHeader>,
    pub(crate) source: Option<AppliedBlock>,
}

/// Process a full block against the runtime state backend.
///
/// `header_id`: the header whose block sections are complete.
///
/// The header itself must already be stored (via process_header).
/// BlockTransactions and Extension must already be persisted in
/// block_sections.
///
/// `cached_last_headers`: if provided, used for CONTEXT.headers instead
/// of reading from store. Must be aligned to best_full_block (the parent
/// of the block being processed). Pass None to fall back to store reads.
///
/// Dispatch is one match on the backend. The UTXO arm runs the original
/// pipeline byte-for-byte (`process_block_utxo`); the digest arm runs the
/// proof-backed validation pipeline (`process_block_digest`). Both share
/// the same header/section reads through their respective stores.
#[allow(clippy::too_many_arguments)]
pub fn process_block(
    store: &mut ergo_state::StateBackendKind,
    header_id: &[u8; 32],
    params: &ProtocolParams,
    cached_last_headers: Option<&[CheckedHeader]>,
    script_validation_checkpoint: Option<(u32, [u8; 32])>,
    reemission: Option<&ergo_validation::ReemissionRuleInputs>,
    perf: Option<&BlockPerfCounters>,
) -> Result<ProcessedBlock, BlockProcessError> {
    match store {
        ergo_state::StateBackendKind::Utxo(s) => process_block_utxo(
            s,
            header_id,
            params,
            cached_last_headers,
            script_validation_checkpoint,
            reemission,
            perf,
        ),
        ergo_state::StateBackendKind::Digest(d) => process_block_digest(
            d,
            header_id,
            cached_last_headers,
            script_validation_checkpoint,
            reemission,
            perf,
        ),
    }
}

#[cfg(test)]
mod failed_tx_tests;
#[cfg(test)]
mod params_tests;
