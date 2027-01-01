//! UTXO-backend block processing (Modes 1/3): load sections, validate,
//! apply to the AVL+ box arena. Transaction application remains separate
//! from the digest path in [`super::digest`].

use std::time::{Duration, Instant};

use tracing::debug;

use ergo_primitives::digest::{blake2b256, Digest32};
use ergo_primitives::reader::VlqReader;
use ergo_ser::ad_proofs::read_ad_proofs;
use ergo_ser::block_transactions::{
    read_block_transactions_with_group_elements, BlockTransactions,
};
use ergo_ser::extension::{read_extension, Extension};
use ergo_ser::header::{read_header, Header};
use ergo_ser::modifier_id::{compute_section_id, ExpectedSections, TYPE_EXTENSION};
use ergo_state::store::{StateError, StateStore};
use ergo_validation::block::{
    validate_full_block_parallel_with_group_elements, BlockValidationContext, BlockValidationError,
};
use ergo_validation::context::ProtocolParams;
use ergo_validation::header::CheckedHeader;
use ergo_validation::voting::validate_epoch_extension;
use ergo_validation::ValidationError;

use crate::perf::BlockPerfCounters;

use super::{BlockProcessError, ProcessedBlock};

/// Build the last 10 headers preceding a block at `height` by walking
/// backward from `parent_id`. Used for CONTEXT.headers in script evaluation.
///
/// Returns headers in order: [H-1, H-2, ..., H-10] (most recent first).
/// Stops early if the chain is shorter than 10 blocks.
fn load_last_headers(
    store: &StateStore,
    parent_id: &[u8; 32],
) -> Result<Vec<CheckedHeader>, BlockProcessError> {
    let mut result = Vec::with_capacity(10);
    let mut current_id = *parent_id;

    for _ in 0..10 {
        let header_bytes = match store.get_header(&current_id)? {
            Some(b) => b,
            None => break, // chain shorter than 10
        };
        let meta = match store.get_header_meta(&current_id)? {
            Some(m) => m,
            None => break,
        };
        let checked = CheckedHeader::from_persisted_parts(
            &header_bytes,
            current_id,
            meta.pow_validity,
            meta.height,
            meta.parent_id,
            meta.timestamp,
        )?;
        let next_parent = *checked.header().parent_id.as_bytes();
        result.push(checked);

        if next_parent == [0u8; 32] {
            break; // reached genesis
        }
        current_id = next_parent;
    }

    Ok(result)
}

/// UTXO-backend block processing: load sections, validate, apply to the
/// AVL+ box arena. This is the original `process_block` body, unchanged —
/// the UTXO path stays byte-for-byte equivalent to the pre-Mode-5 code.
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(skip_all, fields(block = %hex::encode(header_id), height = tracing::field::Empty))]
pub(super) fn process_block_utxo(
    store: &mut StateStore,
    header_id: &[u8; 32],
    _params: &ProtocolParams, // legacy arg; ignored — params are now sourced from
    // `store.active_params()`. Kept in the signature to avoid
    // an executor.rs callsite churn; will drop in a follow-up.
    cached_last_headers: Option<&[CheckedHeader]>,
    script_validation_checkpoint: Option<(u32, [u8; 32])>,
    reemission: Option<&ergo_validation::ReemissionRuleInputs>,
    perf: Option<&BlockPerfCounters>,
) -> Result<ProcessedBlock, BlockProcessError> {
    let block = StoredBlock::load(store, header_id)?;
    let run = |store: &mut StateStore, unproven: Option<&mut bool>| {
        run_block_utxo(
            store,
            &block,
            cached_last_headers,
            script_validation_checkpoint,
            reemission,
            perf,
            unproven,
        )
    };
    let mut unproven = false;
    let result = run(store, Some(&mut unproven));
    let mut processed = match result {
        // The block's proof was not looked at, and it is checked before all
        // that failed here: a block is refused only after its proof was built
        // from the parent state, and for the first reason that applies.
        Err(error) if unproven && verdict_stands(store, &error) => {
            block.regenerate_proof(store)?;
            Err(error)
        }
        // The changes could not be applied, or something could not be read.
        // Start over in that order.
        Err(error) if unproven => {
            debug!(%error, "checking the block a second time");
            let result = run(store, None);
            if result.is_ok() {
                tracing::error!(
                    header_id = %hex::encode(header_id),
                    %error,
                    "the block passed only at the second check; please report this",
                );
            }
            result
        }
        result => result,
    }?;
    processed.source = Some(super::AppliedBlock {
        header_id: processed.header_id,
        height: processed.height,
        header: block.header_bytes,
        transactions: block.transaction_bytes,
    });
    Ok(processed)
}

/// Whether another validation of the block would end with this error. A failed
/// read of the state looks like a missing box, so such a box is looked up again.
fn verdict_stands(store: &StateStore, error: &BlockProcessError) -> bool {
    let error = match error {
        BlockProcessError::Validation(error)
        | BlockProcessError::TransactionValidation { source: error, .. } => error,
        BlockProcessError::EpochExtension(_) => return true,
        _ => return false,
    };
    let BlockValidationError::Transaction { error, .. } = error else {
        return true;
    };
    match error {
        ValidationError::InputBoxNotFound { box_id }
        | ValidationError::DataInputBoxNotFound { box_id } => hex::decode(box_id)
            .ok()
            .and_then(|id| id.try_into().ok())
            .is_some_and(|id: [u8; 32]| store.get_box(&Digest32::from_bytes(id)).is_none()),
        _ => true,
    }
}

/// A block's header and sections as stored.
struct StoredBlock {
    header_id: [u8; 32],
    header_bytes: Vec<u8>,
    header: Header,
    expected: ExpectedSections,
    transactions: BlockTransactions,
    transaction_bytes: Vec<u8>,
    /// The curve points of each transaction, noted while it was read.
    group_elements: Vec<Vec<[u8; 33]>>,
    extension: Extension,
    started: Instant,
    header_time: Duration,
    sections_time: Duration,
}

impl StoredBlock {
    fn load(store: &StateStore, header_id: &[u8; 32]) -> Result<Self, BlockProcessError> {
        let started = Instant::now();
        let header_bytes = store
            .get_header(header_id)?
            .ok_or(BlockProcessError::HeaderNotFound { id: *header_id })?;
        let header_id_computed = *blake2b256(&header_bytes).as_bytes();
        if header_id_computed != *header_id {
            return Err(BlockProcessError::Deserialize(format!(
                "stored header_id {} does not match blake2b256 of header bytes {}",
                hex::encode(header_id),
                hex::encode(header_id_computed),
            )));
        }
        let mut r = VlqReader::new(&header_bytes);
        let header = read_header(&mut r)
            .map_err(|e| BlockProcessError::Deserialize(format!("header: {e:?}")))?;
        tracing::Span::current().record("height", header.height);
        let header_time = started.elapsed();

        let sections_started = Instant::now();
        let expected = ExpectedSections::from_header(
            header_id,
            header.transactions_root.as_bytes(),
            header.extension_root.as_bytes(),
            header.ad_proofs_root.as_bytes(),
        );
        let bt_bytes = store.get_block_section(&expected.transactions_id)?.ok_or(
            BlockProcessError::SectionNotFound {
                type_id: 102,
                modifier_id: expected.transactions_id,
            },
        )?;
        let mut r = VlqReader::new(&bt_bytes);
        let (transactions, group_elements) = read_block_transactions_with_group_elements(&mut r)
            .map_err(|e| BlockProcessError::Deserialize(format!("block_transactions: {e:?}")))?;
        let ext_bytes = store.get_block_section(&expected.extension_id)?.ok_or(
            BlockProcessError::SectionNotFound {
                type_id: 108,
                modifier_id: expected.extension_id,
            },
        )?;
        let mut r = VlqReader::new(&ext_bytes);
        let extension = read_extension(&mut r)
            .map_err(|e| BlockProcessError::Deserialize(format!("extension: {e:?}")))?;
        let sections_time = sections_started.elapsed();

        Ok(Self {
            header_id: *header_id,
            header_bytes,
            header,
            expected,
            transactions,
            transaction_bytes: bt_bytes,
            group_elements,
            extension,
            started,
            header_time,
            sections_time,
        })
    }

    /// The AD proof of the block's transactions, built from the parent state
    /// and equal to the one the header declares.
    fn regenerate_proof(&self, store: &StateStore) -> Result<Vec<u8>, BlockProcessError> {
        let proof = store
            .regenerate_ad_proofs(&self.transactions.transactions)?
            .1;
        let computed_root = *blake2b256(&proof).as_bytes();
        let declared_root = *self.header.ad_proofs_root.as_bytes();
        if computed_root != declared_root {
            return Err(BlockProcessError::AdProofsHashMismatch {
                header_id: self.header_id,
                declared_root,
                computed_root,
            });
        }
        Ok(proof)
    }
}

/// One pass over a block. With `unproven`, the AD proof is checked while the
/// block's changes are applied, which needs one walk over the tree in place of
/// two. The flag is set while a failure says nothing about the proof.
fn run_block_utxo(
    store: &mut StateStore,
    block: &StoredBlock,
    cached_last_headers: Option<&[CheckedHeader]>,
    script_validation_checkpoint: Option<(u32, [u8; 32])>,
    reemission: Option<&ergo_validation::ReemissionRuleInputs>,
    perf: Option<&BlockPerfCounters>,
    mut unproven: Option<&mut bool>,
) -> Result<ProcessedBlock, BlockProcessError> {
    #[cfg(test)]
    tests::PASSES.with(|passes| passes.set(passes.get() + 1));
    let StoredBlock {
        header_id,
        header_bytes,
        header,
        expected,
        transactions: block_txs,
        group_elements: tx_group_elements,
        extension,
        ..
    } = block;
    let height = header.height;

    // 3. Genesis block (height 1): no parent exists.
    let parent_id = *header.parent_id.as_bytes();
    if height == 1 && parent_id == [0u8; 32] {
        store.apply_genesis(header_id, &header.state_root, &block_txs.transactions)?;
        return Ok(ProcessedBlock {
            header_id: *header_id,
            height,
            checked_header: None,
            source: None,
        });
    }

    // 2c. Full proofHash parity — UTXO-mode counterpart of Scala's
    // "Regenerated proofHash is not equal to the declared one" check.
    //
    let proof_start = Instant::now();
    let retained_proof = match store.ad_proofs_apply_policy() {
        ergo_state::store::AdProofsApplyPolicy::VerifyShipped => {
            let section_bytes = store.get_block_section(&expected.ad_proofs_id)?.ok_or(
                BlockProcessError::AdProofsUnavailable {
                    header_id: *header_id,
                    ad_proofs_id: expected.ad_proofs_id,
                },
            )?;
            // Decode the framed section (header_id ‖ len ‖ proof) — same
            // wire form digest mode consumes. The declared root binds the
            // INNER proof bytes (Scala ADProofs.proofDigest), not the
            // framing.
            let mut reader = VlqReader::new(&section_bytes);
            let ad_proofs = read_ad_proofs(&mut reader)
                .map_err(|e| BlockProcessError::Deserialize(format!("ad_proofs section: {e:?}")))?;
            if !reader.is_empty() {
                return Err(BlockProcessError::Deserialize(format!(
                    "ADProofs section has {} trailing byte(s) after the proof",
                    reader.remaining()
                )));
            }
            if ad_proofs.header_id.as_bytes() != header_id {
                return Err(BlockProcessError::Deserialize(format!(
                    "ADProofs section carries header_id {} but is filed under header {}",
                    hex::encode(ad_proofs.header_id.as_bytes()),
                    hex::encode(header_id),
                )));
            }
            let computed_proof_hash = *blake2b256(&ad_proofs.proof_bytes).as_bytes();
            if computed_proof_hash != *header.ad_proofs_root.as_bytes() {
                return Err(BlockProcessError::AdProofsHashMismatch {
                    header_id: *header_id,
                    declared_root: *header.ad_proofs_root.as_bytes(),
                    computed_root: computed_proof_hash,
                });
            }
            store.verify_shipped_ad_proofs(
                expected.ad_proofs_id,
                &ad_proofs.proof_bytes,
                header,
                &block_txs.transactions,
            )?;
            unproven = None;
            None
        }
        ergo_state::store::AdProofsApplyPolicy::Regenerate if unproven.is_some() => {
            if let Some(unproven) = unproven.as_deref_mut() {
                *unproven = true;
            }
            None
        }
        ergo_state::store::AdProofsApplyPolicy::Regenerate => {
            let proof = block.regenerate_proof(store)?;
            store.keeps_ad_proofs(height, proof.len()).then_some(proof)
        }
    };

    let t_proof = proof_start.elapsed();

    // Voted parameters: at epoch starts, run the full
    // epoch-extension validation before constructing CheckedHeader.
    // The `&header` borrow here is fine — header is still owned at
    // this point. The resulting `voted_params_row` (the recomputed
    // active set; matches parsed for valid blocks) flows into
    // apply_block.
    let voting_length = store.voting_settings().voting_length;
    // Parameters and settings of the epoch this block closes. The store holds
    // them, except at the first epoch start after a snapshot install.
    let mut parent_rules: Option<(
        ergo_validation::ActiveProtocolParameters,
        ergo_validation::ErgoValidationSettings,
    )> = None;
    let (voted_params_row, mode2_trust_consumed): (
        Option<ergo_validation::ActiveProtocolParameters>,
        bool,
    ) = if height > 0 && height.is_multiple_of(voting_length) {
        let epoch_votes = super::branch_epoch_votes(
            store,
            store.active_params(),
            *header.parent_id.as_bytes(),
            height,
            voting_length,
        )?;
        // Mode 2 install trust path: armed by `install_snapshot_state`,
        // peeked here, consumed only AFTER apply commits. Peeking
        // (rather than taking) keeps the flag set across an in-process
        // retry if apply fails for any non-validator reason.
        let trust_extension_settings = store.is_mode2_trust_first_epoch_armed();
        let mut outcome = validate_epoch_extension(
            extension,
            header,
            store.active_params(),
            store.validation_settings(),
            &epoch_votes,
            store.voting_settings(),
            trust_extension_settings,
        )?;
        // When the trust path is armed, encode the trusted cumulative
        // into THIS epoch's `activated_update` so the standard
        // apply_block persistence path writes it to `voted_params` on
        // disk and the cache-fold step updates `cached_validation_settings`
        // in lockstep. Without this, the trusted cumulative would live
        // only in RAM and any restart / cache refresh / reorg would
        // recompute from disk and silently drop it across a restart,
        // cache refresh, or reorg.
        //
        // The genuine `parsed.proposed_update` (the activation that
        // technically belongs to this epoch alone) is folded INTO the
        // trusted cumulative already (parsed_cumulative_from_extension
        // includes everything up to and including this block). So
        // overwriting `activated_update` with the cumulative is a
        // lossless representation for our Mode 2 node, which has no
        // pre-snapshot history to attribute updates to.
        // The store still has the launch values at the first epoch start after
        // a snapshot, which are not what a fully synced node judges the block
        // by. The trust flag is gone once such a block was applied, but the
        // launch values are back after rolling it back, so another block of
        // that height is recognized by its height: a store that began at
        // genesis has its first parameters at `voting_length`.
        if store.active_params().epoch_start_height == 0
            && (trust_extension_settings || height > voting_length)
        {
            let votes = super::first_epoch_votes_after_snapshot(
                store,
                *header.parent_id.as_bytes(),
                height,
                voting_length,
            )?;
            parent_rules = Some(ergo_validation::rules_before_epoch_start(
                &outcome.computed,
                &outcome.next_settings,
                votes.as_deref(),
                height,
                store.voting_settings(),
            ));
        }
        if trust_extension_settings {
            outcome.computed.activated_update = outcome.next_settings.update_from_initial.clone();
        }
        (Some(outcome.computed), trust_extension_settings)
    } else {
        (None, false)
    };

    let chain_state = store.chain_state();
    if height == chain_state.best_full_block_height.saturating_add(1)
        && parent_id != chain_state.best_full_block_id
    {
        return Err(BlockProcessError::ParentNotBestFull {
            parent_id,
            best_full_id: chain_state.best_full_block_id,
            best_full_height: chain_state.best_full_block_height,
        });
    }

    // 4. Build CheckedHeader for parent from persisted metadata
    let t_parent_ctx_start = Instant::now();
    let parent_bytes = store
        .get_header(&parent_id)?
        .ok_or(BlockProcessError::ParentNotFound { id: parent_id })?;
    let parent_meta = store
        .get_header_meta(&parent_id)?
        .ok_or(BlockProcessError::ParentNotFound { id: parent_id })?;
    let parent_checked = CheckedHeader::from_persisted_parts(
        &parent_bytes,
        parent_id,
        parent_meta.pow_validity,
        parent_meta.height,
        parent_meta.parent_id,
        parent_meta.timestamp,
    )?;

    // 5. Build CheckedHeader for this block from persisted metadata.
    // `from_persisted_parts` re-derives the id from `header_bytes` and
    // verifies it matches `*header_id`, which is the same guard the
    // explicit check above already performs — kept as belt-and-braces
    // since it shapes the early-return error type.
    let block_meta = store
        .get_header_meta(header_id)?
        .ok_or(BlockProcessError::HeaderNotFound { id: *header_id })?;
    let checked_header = CheckedHeader::from_persisted_parts(
        header_bytes,
        *header_id,
        block_meta.pow_validity,
        block_meta.height,
        block_meta.parent_id,
        block_meta.timestamp,
    )?;

    // 6. Load last 10 headers for CONTEXT.headers (use cache if provided)
    let loaded_last_headers;
    let last_headers: &[CheckedHeader] = match cached_last_headers {
        Some(cached) if !cached.is_empty() => cached,
        _ => {
            loaded_last_headers = load_last_headers(store, &parent_id)?;
            &loaded_last_headers
        }
    };
    let t_parent_ctx = t_parent_ctx_start.elapsed();

    // 7. Build validation context.
    // Rules 401/402 (NiPoPoW interlinks): load the parent's extension so the
    // validator runs the strict Some/Some branch of Scala's
    // `ExtensionValidator.validateInterlinks`. The parent was applied before
    // this child, so its extension section is in-store on the normal forward
    // path. An absent section (pruned, or a deep-reorg parent) falls through to
    // `None` — Scala's recoverable `exIlUnableToValidate` (rule 413). A PRESENT
    // but undecodable section is store corruption, surfaced as a hard error,
    // never silently coerced to `None` (which would mask a real reject).
    let parent_extension =
        {
            let parent_ext_id = compute_section_id(
                TYPE_EXTENSION,
                &parent_id,
                parent_checked.header().extension_root.as_bytes(),
            );
            match store.get_block_section(&parent_ext_id)? {
                Some(bytes) => Some(read_extension(&mut VlqReader::new(&bytes)).map_err(|e| {
                    BlockProcessError::Deserialize(format!("parent extension: {e:?}"))
                })?),
                None => None,
            }
        };
    let voting_settings = store.voting_settings();
    let voting_length = voting_settings.voting_length;
    let (parent_params, parent_settings) = parent_rules.as_ref().map_or_else(
        || (store.active_params(), store.validation_settings()),
        |(params, settings)| (params, settings),
    );
    // Rule 407 soft-fork-vote state. Sourced from active_params'
    // `extra` slot ids 121 + 122 (Scala
    // `softForkVotesCollected` / `softForkStartingHeight`). Only
    // present when there's an in-progress soft-fork; `None` means
    // the rule trivially passes.
    let sf_starting_height = parent_params.soft_fork_starting_height();
    let sf_votes_collected = parent_params.soft_fork_votes_collected();
    // Rule 407 (`exCheckForkVote`) is soft-fork-DISABLEABLE: Scala enforces it
    // via `validateNoThrow(exCheckForkVote, ...)`, so a disabled rule 407 skips
    // `checkForkVote` entirely — no prohibited-window reject AND no
    // `softForkVotesCollected.get` throw. Gate the whole rule here: a disabled
    // 407 nulls `soft_fork_state` (the window check becomes a no-op) and the
    // hostile-table guard short-circuits to Ok.
    let rule_407_disabled = parent_settings.is_rule_disabled(407);
    let soft_fork_state = if rule_407_disabled {
        None
    } else {
        match (sf_starting_height, sf_votes_collected) {
            (Some(starting_height), Some(votes_collected)) if starting_height >= 0 => {
                let approved = voting_settings.soft_fork_approved(votes_collected);
                Some(ergo_validation::block::SoftForkState {
                    starting_height: starting_height as u32,
                    votes_collected,
                    voting_length: voting_settings.voting_length,
                    soft_fork_epochs: voting_settings.soft_fork_epochs,
                    activation_epochs: voting_settings.activation_epochs,
                    approved,
                })
            }
            _ => None,
        }
    };
    // Rule 407 hostile-table guard (Scala `checkForkVote` reads
    // `softForkVotesCollected.get`): a soft-fork start height with no
    // votes-collected entry (122-without-121) rejects a SoftFork-voting header.
    // The `Option<SoftForkState>` above collapses this to `None`
    // (indistinguishable from "no soft fork"), so enforce it here from the raw
    // params, before the block validator's prohibited-window check.
    ergo_validation::block::check_fork_vote_votes_collected_present(
        checked_header.header(),
        sf_starting_height,
        sf_votes_collected,
        rule_407_disabled,
    )?;
    // Rule 215 (`hdrVotesUnknown`) is soft-fork-deactivatable. Mainnet's
    // v6.0 activation disabled it (`rules_to_disable = [215, 409]`), so an
    // epoch-start header may legitimately propose downward / new-param
    // votes (e.g. block 1802240 votes -4 = MaxBlockCostDecrease). Honor
    // the activated validation settings so we don't reject canonical
    // blocks the rest of the network accepted.
    let votes_unknown_rule_disabled = parent_settings.is_rule_disabled(215);
    // Rule 212 (`hdrVotesNumber`, ≤2 non-soft-fork votes) is also soft-fork-
    // deactivatable; honor the activated settings here at block time (the
    // header pipeline can't see them). 213/214 already ran at header time.
    ergo_validation::header::check_votes_number_active(
        checked_header.header(),
        parent_settings.is_rule_disabled(212),
    )
    .map_err(ergo_validation::block::BlockValidationError::Header)?;
    // The target epoch extension is validated before its parameters price transactions.
    let rule_306_max_block_size = parent_params.parameter(3).map(|value| value as u32);
    let active_for_this_block =
        super::target_block_params(parent_params, parent_settings, voted_params_row.as_ref());
    let params = &active_for_this_block;
    let ctx = BlockValidationContext {
        parent: &parent_checked,
        utxo: store,
        params,
        rule_306_max_block_size: rule_306_max_block_size.unwrap_or(0),
        voting_length,
        votes_unknown_rule_disabled,
        parent_extension: parent_extension.as_ref(),
        soft_fork_state,
        last_headers,
        script_validation_checkpoint,
        reemission,
    };

    // 8. Validate the full block (no PoW/difficulty — already validated by header pipeline)
    let t0 = Instant::now();
    let reads = store.begin_box_reads(
        block_txs
            .transactions
            .iter()
            .flat_map(|tx| {
                let spent = tx.inputs.iter().map(|input| *input.box_id.as_bytes());
                spent.chain(tx.data_inputs.iter().map(|input| *input.box_id.as_bytes()))
            })
            .collect(),
    );
    let checked_block = validate_full_block_parallel_with_group_elements(
        checked_header,
        block_txs,
        extension,
        &ctx,
        tx_group_elements,
    )
    .map_err(|error| BlockProcessError::with_transactions(error, &block_txs.transactions))?;
    drop(reads);
    let t_validate = t0.elapsed();
    let tx_count = checked_block.transactions().len();

    // 9. Apply to UTXO state. apply_block now derives height/header_id/
    // expected_state_root from the embedded CheckedHeader, so we don't
    // pass them separately.
    //
    let t0 = Instant::now();
    match unproven {
        Some(unproven) => store
            .apply_block_checking_proof(&checked_block, voted_params_row)
            .inspect_err(|error| {
                // After a storage failure the state is not known to be the
                // parent's, so nothing is learned from building the proof.
                *unproven = matches!(
                    error,
                    StateError::AdProofsRootMismatch { .. }
                        | StateError::DigestMismatch { .. }
                        | StateError::BoxNotFound(_)
                        | StateError::BoxAlreadyExists(_)
                        | StateError::InternalInvariant { .. }
                );
            })?,
        None if retained_proof.is_some() => {
            store.apply_block_with_proof(&checked_block, voted_params_row, retained_proof)?
        }
        None => store.apply_block(&checked_block, voted_params_row)?,
    }
    if mode2_trust_consumed {
        // apply_block committed the synthetic `voted_params` row (with
        // `activated_update = trusted cumulative`) and folded it into
        // `cached_validation_settings`. Now consume the trust claim
        // — in-memory + persisted — since the trusted state is durable
        // in the standard tables and the validator's
        // `prev_settings == empty()` gate keeps any stale disk byte
        // from firing again at later epoch boundaries.
        store.consume_mode2_trust_first_epoch();
    }
    let t_apply = t0.elapsed();

    let t_total_elapsed = block.started.elapsed();

    if let Some(p) = perf {
        p.proof_ns.fetch_add(
            t_proof.as_nanos() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        p.add_block(
            tx_count as u64,
            block.header_time.as_nanos() as u64,
            block.sections_time.as_nanos() as u64,
            t_parent_ctx.as_nanos() as u64,
            t_validate.as_nanos() as u64,
            t_apply.as_nanos() as u64,
            t_total_elapsed.as_nanos() as u64,
        );
    }

    if height % 1000 == 0 || height <= 5 {
        debug!(
            height,
            tx_count,
            total_ms = t_total_elapsed.as_secs_f64() * 1000.0,
            hdr_ms = block.header_time.as_secs_f64() * 1000.0,
            sec_ms = block.sections_time.as_secs_f64() * 1000.0,
            proof_ms = t_proof.as_secs_f64() * 1000.0,
            pctx_ms = t_parent_ctx.as_secs_f64() * 1000.0,
            validate_ms = t_validate.as_secs_f64() * 1000.0,
            apply_ms = t_apply.as_secs_f64() * 1000.0,
            "block apply timing"
        );
    }

    let (validated_header, _) = checked_block.into_parts();
    Ok(ProcessedBlock {
        header_id: *header_id,
        height,
        checked_header: Some(validated_header),
        source: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_primitives::digest::{Digest32, ModifierId};
    use ergo_primitives::reader::VlqReader;
    use ergo_primitives::writer::VlqWriter;
    use ergo_ser::address::NetworkPrefix;
    use ergo_ser::ergo_box::{serialize_ergo_box, ErgoBoxCandidate};
    use ergo_ser::ergo_tree::read_ergo_tree;
    use ergo_ser::modifier_id::TYPE_AD_PROOFS;
    use ergo_ser::register::{AdditionalRegisters, RegisterValue};
    use ergo_ser::sigma_value::read_constant;
    use ergo_state::store::StateStore;
    use std::collections::BTreeMap;

    // ----- helpers -----

    const VEC_DIR: &str = "../test-vectors/mainnet";

    thread_local! {
        /// Passes over a block since the last [`passes`], on this thread.
        pub(super) static PASSES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    fn passes() -> u32 {
        PASSES.with(|passes| passes.replace(0))
    }

    #[derive(serde::Deserialize)]
    struct GenesisBoxJson {
        #[serde(rename = "boxId")]
        _box_id: String,
        value: u64,
        #[serde(rename = "ergoTree")]
        ergo_tree: String,
        #[serde(rename = "creationHeight")]
        creation_height: u32,
        #[serde(rename = "transactionId")]
        transaction_id: String,
        index: u16,
        #[serde(rename = "additionalRegisters", default)]
        additional_registers: BTreeMap<String, String>,
    }

    fn parse_genesis_box(json: &GenesisBoxJson) -> ergo_ser::ergo_box::ErgoBox {
        let tree_bytes = hex::decode(&json.ergo_tree).unwrap();
        let mut r = VlqReader::new(&tree_bytes);
        let ergo_tree = read_ergo_tree(&mut r).unwrap();
        let mut reg_vec: Vec<(usize, RegisterValue)> = Vec::new();
        for (key, val_hex) in &json.additional_registers {
            let reg_idx = match key.as_str() {
                "R4" => 0,
                "R5" => 1,
                "R6" => 2,
                "R7" => 3,
                "R8" => 4,
                "R9" => 5,
                _ => panic!("unknown register {key}"),
            };
            let val_bytes = hex::decode(val_hex).unwrap();
            let mut vr = VlqReader::new(&val_bytes);
            let (tpe, value) = read_constant(&mut vr).unwrap();
            reg_vec.push((reg_idx, RegisterValue { tpe, value }));
        }
        reg_vec.sort_by_key(|(idx, _)| *idx);
        let registers = AdditionalRegisters {
            registers: reg_vec.into_iter().map(|(_, rv)| rv).collect(),
        };
        let candidate = ErgoBoxCandidate::new(
            json.value,
            ergo_tree,
            json.creation_height,
            Vec::new(),
            registers,
        )
        .unwrap();
        let tx_id_bytes: [u8; 32] = hex::decode(&json.transaction_id)
            .unwrap()
            .try_into()
            .unwrap();
        ergo_ser::ergo_box::ErgoBox {
            candidate,
            transaction_id: ModifierId::from_bytes(tx_id_bytes),
            index: json.index,
        }
    }

    /// Store at mainnet h=1: real genesis boxes + real block-1 tx applied.
    fn store_at_height_1() -> (StateStore, tempfile::TempDir) {
        store_at_height_1_with(ergo_validation::VotingSettings::mainnet())
    }

    fn store_at_height_1_with(
        voting: ergo_validation::VotingSettings,
    ) -> (StateStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let mut store = StateStore::open_with_cache_launch_voting(
            dir.path().join("state.redb").as_path(),
            16 << 20,
            ergo_validation::scala_launch(),
            voting,
        )
        .unwrap();
        let genesis_data =
            std::fs::read_to_string(format!("{VEC_DIR}/genesis_boxes.json")).unwrap();
        let genesis_boxes: Vec<GenesisBoxJson> = serde_json::from_str(&genesis_data).unwrap();
        let boxes: Vec<([u8; 32], Vec<u8>)> = genesis_boxes
            .iter()
            .map(|jb| {
                let b = parse_genesis_box(jb);
                let id = *b.box_id().unwrap().as_bytes();
                (id, serialize_ergo_box(&b).unwrap())
            })
            .collect();
        store.initialize_genesis(&boxes).unwrap();

        // Apply real mainnet block 1 so the tree matches the chain at h=1.
        let tx_data: Vec<serde_json::Value> = serde_json::from_str(
            &std::fs::read_to_string(format!("{VEC_DIR}/transactions_1_10.json")).unwrap(),
        )
        .unwrap();
        let digests_data: Vec<serde_json::Value> = serde_json::from_str(
            &std::fs::read_to_string(format!("{VEC_DIR}/utxo_digests_1_10.json")).unwrap(),
        )
        .unwrap();
        let tx1_hex = tx_data
            .iter()
            .find(|t| t["height"].as_u64().unwrap() == 1)
            .unwrap()["bytes"]
            .as_str()
            .unwrap()
            .to_string();
        let digest1: [u8; 33] = {
            let d = digests_data
                .iter()
                .find(|d| d["height"].as_u64().unwrap() == 1)
                .unwrap();
            hex::decode(d["stateRoot"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap()
        };
        let headers: Vec<serde_json::Value> = serde_json::from_str(
            &std::fs::read_to_string(format!("{VEC_DIR}/headers_1_2000.json")).unwrap(),
        )
        .unwrap();
        let h1_entry = headers
            .iter()
            .find(|x| x["height"].as_u64() == Some(1))
            .unwrap();
        let h1_bytes = hex::decode(h1_entry["bytes"].as_str().unwrap()).unwrap();
        let h1_id = *blake2b256(&h1_bytes).as_bytes();
        let tx1 = read_transaction_from_hex(&tx1_hex);
        store
            .apply_block_unchecked_for_test(
                1,
                &h1_id,
                &ergo_primitives::digest::ADDigest::from_bytes(digest1),
                &[tx1],
            )
            .unwrap();
        // The store creates block files as sections arrive.
        (store, dir)
    }

    fn read_transaction_from_hex(hex_str: &str) -> ergo_ser::transaction::Transaction {
        let bytes = hex::decode(hex_str).unwrap();
        ergo_ser::transaction::read_transaction(&mut VlqReader::new(&bytes)).unwrap()
    }

    fn header_at(height: u64) -> ergo_ser::header::Header {
        let headers: Vec<serde_json::Value> = serde_json::from_str(
            &std::fs::read_to_string(format!("{VEC_DIR}/headers_1_2000.json")).unwrap(),
        )
        .unwrap();
        let entry = headers
            .iter()
            .find(|x| x["height"].as_u64() == Some(height))
            .unwrap();
        let bytes = hex::decode(entry["bytes"].as_str().unwrap()).unwrap();
        read_header(&mut VlqReader::new(&bytes)).unwrap()
    }

    #[test]
    fn epoch_votes_follow_block_ancestors_when_best_headers_are_another_branch() {
        let (mut store, _dir) = store_at_height_1();
        let genesis = header_at(1);
        let (bytes, genesis_id) = ergo_ser::header::serialize_header(&genesis).unwrap();
        store
            .store_validated_header(
                genesis_id.as_bytes(),
                &bytes,
                &ergo_state::chain::HeaderMeta {
                    parent_id: *genesis.parent_id.as_bytes(),
                    height: 1,
                    cumulative_score: vec![1],
                    pow_validity: 1,
                    timestamp: genesis.timestamp,
                },
                Some((1, vec![1])),
            )
            .unwrap();
        let mut tip = [0; 32];
        for vote in [1, 2] {
            let mut parent = *genesis_id.as_bytes();
            for height in 2..=3 {
                let mut header = header_at(u64::from(height));
                header.parent_id = ergo_primitives::digest::ModifierId::from_bytes(parent);
                header.votes = [vote, 0, 0];
                let (bytes, id) = ergo_ser::header::serialize_header(&header).unwrap();
                parent = *id.as_bytes();
                store
                    .store_validated_header(
                        &parent,
                        &bytes,
                        &ergo_state::chain::HeaderMeta {
                            parent_id: *header.parent_id.as_bytes(),
                            height,
                            cumulative_score: vec![vote * 10 + height as u8],
                            pow_validity: 1,
                            timestamp: header.timestamp,
                        },
                        Some((height, vec![vote * 10 + height as u8])),
                    )
                    .unwrap();
            }
            if vote == 1 {
                tip = parent;
            }
        }
        assert_ne!(store.chain_state().best_header_id, tip);
        assert_eq!(
            super::super::branch_epoch_votes(&store, &applied_epoch_params(), tip, 4, 2).unwrap(),
            vec![(1, 2)]
        );
    }

    /// Active parameters once an epoch start has been applied.
    fn applied_epoch_params() -> ergo_validation::ActiveProtocolParameters {
        ergo_validation::ActiveProtocolParameters {
            epoch_start_height: 2,
            ..ergo_validation::scala_launch()
        }
    }

    #[test]
    fn the_first_epoch_start_after_a_snapshot_needs_no_stored_epoch() {
        // The epoch before the snapshot is not stored. Its votes are not read
        // while the active parameters are still the launch ones; from the
        // second epoch start on, a missing ancestor is an error.
        let (store, _dir) = store_at_height_1();
        let launch = ergo_validation::scala_launch();
        assert_eq!(launch.epoch_start_height, 0);
        assert_eq!(store.active_params().epoch_start_height, 0);
        let missing = [9; 32];
        assert_eq!(
            super::super::branch_epoch_votes(&store, &launch, missing, 4, 2).unwrap(),
            vec![]
        );
        assert!(matches!(
            super::super::branch_epoch_votes(&store, &applied_epoch_params(), missing, 4, 2),
            Err(BlockProcessError::ParentNotFound { id }) if id == missing
        ));
    }

    /// The store right after the committed mainnet proof: of the epoch that
    /// ends at 1,822,720 it has the first header (1,821,696), which cast no
    /// vote, and few others.
    #[test]
    fn votes_of_an_epoch_known_only_from_a_proof() {
        let bytes = std::fs::read(format!("{VEC_DIR}/nipopow/proof_m6_k10.scala.bin")).unwrap();
        let mut proof = ergo_ser::popow_proof::deserialize_nipopow_proof(&bytes).unwrap();
        let tip = proof.suffix_tail.last().unwrap().clone();
        let tip_id = *ergo_ser::header::serialize_header(&tip)
            .unwrap()
            .1
            .as_bytes();
        let votes = |proof: &ergo_ser::popow_proof::NipopowProof, epoch_length: u32| {
            let dir = tempfile::tempdir().unwrap();
            let mut store = StateStore::open(&dir.path().join("state.redb")).unwrap();
            store.apply_popow_proof(proof).unwrap();
            let next = tip.height + 1;
            super::super::first_epoch_votes_after_snapshot(&store, tip_id, next, epoch_length)
                .unwrap()
        };
        let epoch_length = tip.height + 1 - 1_821_696;
        assert_eq!(votes(&proof, epoch_length), Some(vec![]));
        // A header the proof does not carry.
        assert_eq!(votes(&proof, epoch_length - 1), None);
        // The suffix itself is complete.
        assert_eq!(votes(&proof, 5), Some(vec![]));

        let first = proof
            .prefix
            .iter_mut()
            .find(|entry| entry.header.height == 1_821_696)
            .unwrap();
        first.header.votes = [3, 0, 0];
        assert_eq!(votes(&proof, epoch_length), None);
    }

    fn tx_at(height: u64) -> ergo_ser::transaction::Transaction {
        let tx_data: Vec<serde_json::Value> = serde_json::from_str(
            &std::fs::read_to_string(format!("{VEC_DIR}/transactions_1_10.json")).unwrap(),
        )
        .unwrap();
        let hex_str = tx_data
            .iter()
            .find(|t| t["height"].as_u64().unwrap() == height)
            .unwrap()["bytes"]
            .as_str()
            .unwrap();
        read_transaction_from_hex(hex_str)
    }

    /// Mainnet block 2 as an epoch start (epochs of two blocks) that casts
    /// `vote` and announces `params` and `disabled` rules in its extension,
    /// processed by a store with the launch values. `after_snapshot` tells
    /// whether that store came from a snapshot install.
    fn process_epoch_start(
        after_snapshot: bool,
        vote: i8,
        params: &ergo_validation::ActiveProtocolParameters,
        disabled: &[u16],
    ) -> Result<(), BlockProcessError> {
        let (mut store, id, _dir) =
            store_with_epoch_start(after_snapshot, 2, vote, params, disabled);
        let fallback = ProtocolParams::mainnet_default();
        process_block_utxo(&mut store, &id, &fallback, None, None, None, None).map(|_| ())
    }

    /// The store and the id of the block for [`process_epoch_start`], not yet
    /// processed, with epochs of `voting_length` blocks.
    fn store_with_epoch_start(
        after_snapshot: bool,
        voting_length: u32,
        vote: i8,
        params: &ergo_validation::ActiveProtocolParameters,
        disabled: &[u16],
    ) -> (StateStore, [u8; 32], tempfile::TempDir) {
        use ergo_primitives::writer::VlqWriter;
        use ergo_ser::block_transactions::{write_block_transactions, BlockTransactions};
        use ergo_ser::extension::{write_extension, Extension, ExtensionField};

        let voting = ergo_validation::VotingSettings {
            voting_length,
            ..ergo_validation::VotingSettings::mainnet()
        };
        let (mut store, dir) = store_at_height_1_with(voting);
        if after_snapshot {
            store.arm_mode2_trust_first_epoch_for_test().unwrap();
        }
        let mut header = header_at(2);
        let mut link = vec![1];
        link.extend_from_slice(header.parent_id.as_bytes());
        let mut fields = vec![([1, 0], link)];
        fields.extend(
            ergo_validation::active_params::active_params_to_extension_fields(params).unwrap(),
        );
        fields.extend(
            ergo_validation::voting::validation_settings::validation_settings_update_to_extension_fields(
                &ergo_validation::ErgoValidationSettingsUpdate {
                    rules_to_disable: disabled.to_vec(),
                    status_updates: Vec::new(),
                },
            ),
        );
        header.votes = [vote as u8, 0, 0];
        header.extension_root = Digest32::from_bytes(ergo_crypto::merkle::extension_root(
            &fields
                .iter()
                .map(|(key, value)| (key.as_slice(), value.as_slice()))
                .collect::<Vec<_>>(),
        ));
        let mut id = [0; 32];
        for h in [header_at(1), header.clone()] {
            let (bytes, header_id) = ergo_ser::header::serialize_header(&h).unwrap();
            id = *header_id.as_bytes();
            let meta = ergo_state::chain::HeaderMeta {
                parent_id: *h.parent_id.as_bytes(),
                height: h.height,
                cumulative_score: vec![h.height as u8],
                pow_validity: 1,
                timestamp: h.timestamp,
            };
            store
                .store_validated_header(&id, &bytes, &meta, Some((h.height, vec![h.height as u8])))
                .unwrap();
        }
        let expected = ExpectedSections::from_header(
            &id,
            header.transactions_root.as_bytes(),
            header.extension_root.as_bytes(),
            header.ad_proofs_root.as_bytes(),
        );
        let header_id = ModifierId::from_bytes(id);
        let mut transactions = VlqWriter::new();
        let block = BlockTransactions {
            header_id,
            transactions: vec![tx_at(2)],
        };
        write_block_transactions(&mut transactions, &block).unwrap();
        let mut extension = VlqWriter::new();
        let fields = fields
            .into_iter()
            .map(|(key, value)| ExtensionField { key, value })
            .collect();
        write_extension(&mut extension, &Extension { header_id, fields }).unwrap();
        for (section, bytes) in [
            (expected.transactions_id, transactions.result()),
            (expected.extension_id, extension.result()),
        ] {
            store.store_block_section(&section, &bytes).unwrap();
        }
        (store, id, dir)
    }

    /// Rolling back the first block after a snapshot brings the launch values
    /// back, and the block applied next at that height is judged the same way.
    #[test]
    fn first_epoch_start_after_a_snapshot_is_judged_alike_after_a_rollback() {
        let launch = ergo_validation::scala_launch();
        let (mut store, id, _dir) = store_with_epoch_start(true, 1, -4, &launch, &[215]);
        let fallback = ProtocolParams::mainnet_default();
        process_block_utxo(&mut store, &id, &fallback, None, None, None, None).unwrap();
        assert!(!store.is_mode2_trust_first_epoch_armed());
        assert_eq!(store.active_params().epoch_start_height, 2);

        store.rollback_to(1).unwrap();
        assert_eq!(store.active_params().epoch_start_height, 0);
        process_block_utxo(&mut store, &id, &fallback, None, None, None, None).unwrap();
        assert!(store.validation_settings().is_rule_disabled(215));
    }

    #[test]
    fn first_epoch_start_after_a_snapshot_is_judged_by_the_rules_before_it() {
        use ergo_validation::block::BlockValidationError;

        const DECREASE_BLOCK_COST: i8 = -4;
        let launch = ergo_validation::scala_launch();
        process_epoch_start(true, 0, &launch, &[]).unwrap();

        // Rule 215 refuses the vote unless the network has disabled it.
        process_epoch_start(true, DECREASE_BLOCK_COST, &launch, &[215]).unwrap();
        for disabled in [&[][..], &[409]] {
            let refused = process_epoch_start(true, DECREASE_BLOCK_COST, &launch, disabled);
            assert!(
                matches!(
                    refused,
                    Err(BlockProcessError::Validation(BlockValidationError::Header(
                        _
                    )))
                ),
                "{refused:?}"
            );
        }

        // Rule 306 uses the announced size, not the launch value of 512 KiB.
        let small = ergo_validation::ActiveProtocolParameters {
            max_block_size: 64,
            ..launch.clone()
        };
        let refused = process_epoch_start(true, 0, &small, &[]);
        assert!(
            matches!(
                refused,
                Err(BlockProcessError::Validation(
                    BlockValidationError::BlockTransactionsTooLarge { max: 64, .. }
                ))
            ),
            "{refused:?}"
        );

        // In the real first epoch the launch values are the right ones.
        process_epoch_start(false, 0, &small, &[]).unwrap();
        assert!(process_epoch_start(false, DECREASE_BLOCK_COST, &launch, &[215]).is_err());
    }

    fn assert_missing_io_invalidates_header(no_inputs: bool) {
        use ergo_primitives::writer::VlqWriter;
        use ergo_ser::block_transactions::{write_block_transactions, BlockTransactions};
        use ergo_ser::extension::{write_extension, Extension, ExtensionField};
        use ergo_ser::transaction::transaction_id;
        use ergo_state::ChainStateRead;
        use ergo_validation::block::BlockValidationError;
        use ergo_validation::ValidationError;

        let (mut store, _dir) = store_at_height_1();
        let mut tx = tx_at(2);
        if no_inputs {
            tx.inputs.clear();
        } else {
            tx.output_candidates.clear();
        }
        let tx_id = transaction_id(&tx).unwrap();
        let mut header = header_at(2);
        header.transactions_root = Digest32::from_bytes(ergo_crypto::merkle::transactions_root(
            &[tx_id.as_bytes().as_slice()],
            None,
        ));
        let (_, proofs) = store
            .regenerate_ad_proofs(std::slice::from_ref(&tx))
            .unwrap();
        header.ad_proofs_root = blake2b256(&proofs);
        let (header_bytes, header_id) = ergo_ser::header::serialize_header(&header).unwrap();
        let header_id = *header_id.as_bytes();
        // Seed the PoW-checked stage: changing the transaction commitment changes
        // the header hash. This test exercises receive/apply after header validation.
        for h in [header_at(1), header.clone()] {
            let (bytes, id) = ergo_ser::header::serialize_header(&h).unwrap();
            store
                .store_validated_header(
                    id.as_bytes(),
                    &bytes,
                    &ergo_state::chain::HeaderMeta {
                        parent_id: *h.parent_id.as_bytes(),
                        height: h.height,
                        cumulative_score: vec![h.height as u8],
                        pow_validity: 1,
                        timestamp: h.timestamp,
                    },
                    Some((h.height, vec![h.height as u8])),
                )
                .unwrap();
        }
        assert_eq!(store.get_header(&header_id).unwrap().unwrap(), header_bytes);
        let expected = ExpectedSections::from_header(
            &header_id,
            header.transactions_root.as_bytes(),
            header.extension_root.as_bytes(),
            header.ad_proofs_root.as_bytes(),
        );
        let mut writer = VlqWriter::new();
        write_block_transactions(
            &mut writer,
            &BlockTransactions {
                header_id: ModifierId::from_bytes(header_id),
                transactions: vec![tx],
            },
        )
        .unwrap();
        let bytes = writer.result();
        crate::coordinator::verify_section_modifier_id(102, &expected.transactions_id, &bytes)
            .expect("committed bytes must pass receive verification without a relay penalty");
        store
            .store_block_section(&expected.transactions_id, &bytes)
            .unwrap();
        let mut value = vec![1];
        value.extend_from_slice(header.parent_id.as_bytes());
        let mut writer = VlqWriter::new();
        write_extension(
            &mut writer,
            &Extension {
                header_id: ModifierId::from_bytes(header_id),
                fields: vec![ExtensionField { key: [1, 0], value }],
            },
        )
        .unwrap();
        store
            .store_block_section(&expected.extension_id, &writer.result())
            .unwrap();
        let params = ProtocolParams::mainnet_default();
        let err = process_block_utxo(&mut store, &header_id, &params, None, None, None, None)
            .unwrap_err();
        // ErgoTransaction.scala:93-94 and ValidationRules.scala:31-35:
        // rules 100/101 are fatal validation verdicts, not parse failures.
        assert!(
            matches!(&err, BlockProcessError::TransactionValidation { source: BlockValidationError::Transaction {
            index: 0, error,
        }, .. } if matches!((no_inputs, error),
            (true, ValidationError::NoInputs) | (false, ValidationError::NoOutputs))),
            "{err:?}"
        );

        let mut backend = ergo_state::StateBackendKind::Utxo(store);
        let mut coordinator = crate::coordinator::SyncCoordinator::new(1);
        let mut executor = crate::executor::SyncExecutor::new(
            params,
            ergo_crypto::difficulty::DifficultyParams::mainnet(),
        );
        executor.load_header_index(&backend).unwrap();
        executor.try_apply_next_blocks(&mut backend, &mut coordinator, Instant::now());
        assert!(backend
            .as_utxo_mut()
            .unwrap()
            .is_durably_invalid(&header_id)
            .unwrap());
        assert_eq!(backend.chain_state_meta().best_full_block_height, 1);
        assert_eq!(backend.chain_state_meta().best_header_height, 1);
        assert_eq!(executor.block_apply_error_count(), 1);
        executor.try_apply_next_blocks(&mut backend, &mut coordinator, Instant::now());
        assert_eq!(
            executor.block_apply_error_count(),
            1,
            "invalid header is not retried"
        );
    }

    // ----- happy path -----

    #[test]
    fn regenerated_proof_hash_matches_mainnet_declared_root() {
        // The full-parity oracle: replaying block 2's txs against the real
        // h=1 tree must emit proof bytes whose blake2b256 equals the root
        // mainnet declared in header 2. This is exactly what
        // process_block_utxo now enforces on every block.
        let (store, _dir) = store_at_height_1();
        let h2 = header_at(2);
        let tx2 = tx_at(2);

        let (_new_root, proof_bytes) = store.regenerate_ad_proofs(&[tx2]).unwrap();
        let computed = *blake2b256(&proof_bytes).as_bytes();
        assert_eq!(
            computed,
            *h2.ad_proofs_root.as_bytes(),
            "regenerated proofHash must equal mainnet's declared adProofsRoot"
        );
    }

    #[test]
    fn tampered_transaction_changes_regenerated_hash() {
        // A mutated tx produces different AVL operations ⇒ a different
        // proofHash ⇒ the declared root no longer binds. This is the exact
        // property that makes forged receipt/seal pairs impossible.
        let (store, _dir) = store_at_height_1();
        let h2 = header_at(2);
        let mut tx2 = tx_at(2);
        tx2.output_candidates[0].value += 1;

        let (_new_root, proof_bytes) = store.regenerate_ad_proofs(&[tx2]).unwrap();
        let computed = *blake2b256(&proof_bytes).as_bytes();
        assert_ne!(computed, *h2.ad_proofs_root.as_bytes());
        let _ = NetworkPrefix::Mainnet; // keep import honest if unused above
        let _ = Digest32::from_bytes([0u8; 32]);
    }

    /// Store block 2 with `tx` in place of its transaction and `proof_root`
    /// (or the root of the proof `tx` has) in its header.
    fn store_block_2_with(
        store: &mut StateStore,
        tx: ergo_ser::transaction::Transaction,
        proof_root: Option<[u8; 32]>,
    ) -> ([u8; 32], ExpectedSections) {
        use ergo_ser::block_transactions::write_block_transactions;
        use ergo_ser::extension::{write_extension, ExtensionField};

        let mut header = header_at(2);
        let tx_id = ergo_ser::transaction::transaction_id(&tx).unwrap();
        header.transactions_root = Digest32::from_bytes(ergo_crypto::merkle::transactions_root(
            &[tx_id.as_bytes().as_slice()],
            None,
        ));
        let proof_root = proof_root.unwrap_or_else(|| {
            let proof = store
                .regenerate_ad_proofs(std::slice::from_ref(&tx))
                .unwrap()
                .1;
            *blake2b256(&proof).as_bytes()
        });
        header.ad_proofs_root = Digest32::from_bytes(proof_root);
        let mut id = [0; 32];
        for h in [header_at(1), header.clone()] {
            let (bytes, header_id) = ergo_ser::header::serialize_header(&h).unwrap();
            id = *header_id.as_bytes();
            if store.get_header(&id).unwrap().is_some() {
                continue;
            }
            let meta = ergo_state::chain::HeaderMeta {
                parent_id: *h.parent_id.as_bytes(),
                height: h.height,
                cumulative_score: vec![h.height as u8],
                pow_validity: 1,
                timestamp: h.timestamp,
            };
            store
                .store_validated_header(&id, &bytes, &meta, Some((h.height, vec![h.height as u8])))
                .unwrap();
        }
        let expected = ExpectedSections::from_header(
            &id,
            header.transactions_root.as_bytes(),
            header.extension_root.as_bytes(),
            header.ad_proofs_root.as_bytes(),
        );
        let header_id = ModifierId::from_bytes(id);
        let mut transactions = VlqWriter::new();
        let block = BlockTransactions {
            header_id,
            transactions: vec![tx],
        };
        write_block_transactions(&mut transactions, &block).unwrap();
        let mut value = vec![1];
        value.extend_from_slice(header.parent_id.as_bytes());
        let mut extension = VlqWriter::new();
        let fields = vec![ExtensionField { key: [1, 0], value }];
        write_extension(&mut extension, &Extension { header_id, fields }).unwrap();
        for (section, bytes) in [
            (expected.transactions_id, transactions.result()),
            (expected.extension_id, extension.result()),
        ] {
            store.store_block_section(&section, &bytes).unwrap();
        }
        (id, expected)
    }

    /// Store the block of [`store_block_2_with`] and process it.
    fn process_block_2_with(
        store: &mut StateStore,
        tx: ergo_ser::transaction::Transaction,
        proof_root: Option<[u8; 32]>,
    ) -> (Result<ProcessedBlock, BlockProcessError>, ExpectedSections) {
        let (id, expected) = store_block_2_with(store, tx, proof_root);
        let params = ProtocolParams::mainnet_default();
        let result = process_block_utxo(store, &id, &params, None, None, None, None);
        (result, expected)
    }

    #[test]
    fn local_proof_validation_rejects_wrong_header_commitment() {
        let (mut store, _dir) = store_at_height_1();
        let parent_root = store.root_digest();
        passes();
        let (result, expected) = process_block_2_with(&mut store, tx_at(2), Some([0xAA; 32]));
        assert!(
            matches!(result, Err(BlockProcessError::AdProofsHashMismatch { .. })),
            "{result:?}"
        );
        // It failed while its changes were applied.
        assert_eq!(passes(), 2);
        assert_eq!(store.height(), 1);
        assert_eq!(store.root_digest(), parent_root);
        assert!(store
            .get_block_section(&expected.ad_proofs_id)
            .unwrap()
            .is_none());
    }

    #[test]
    fn a_wrong_proof_is_reported_before_an_invalid_transaction() {
        let mut invalid = tx_at(2);
        invalid.inputs.clear();
        for (proof_root, wrong_proof) in [(Some([0xAA; 32]), true), (None, false)] {
            let (mut store, _dir) = store_at_height_1();
            let parent_root = store.root_digest();
            let (result, _) = process_block_2_with(&mut store, invalid.clone(), proof_root);
            assert_eq!(
                matches!(result, Err(BlockProcessError::AdProofsHashMismatch { .. })),
                wrong_proof,
                "{result:?}"
            );
            assert!(result.is_err());
            assert_eq!((store.height(), store.root_digest()), (1, parent_root));
        }
    }

    #[test]
    fn a_failed_block_is_validated_once_and_gets_the_error_of_a_pass_that_starts_with_its_proof() {
        use ergo_ser::input::DataInput;
        use ergo_ser::transaction::Transaction;

        fn absent() -> Digest32 {
            Digest32::from_bytes([7; 32])
        }
        let changed = |change: fn(&mut Transaction)| {
            let mut tx = tx_at(2);
            change(&mut tx);
            tx
        };
        let cases = [
            ("no inputs", changed(|tx| tx.inputs.clear())),
            ("no outputs", changed(|tx| tx.output_candidates.clear())),
            ("value", changed(|tx| tx.output_candidates[0].value += 1)),
            (
                "script",
                changed(|tx| {
                    tx.output_candidates[0].value -= 1;
                    tx.output_candidates[1].value += 1;
                }),
            ),
            (
                "data input that is not in the state",
                changed(|tx| tx.data_inputs.push(DataInput { box_id: absent() })),
            ),
            (
                "input that is not in the state",
                changed(|tx| tx.inputs[0].box_id = absent()),
            ),
        ];
        for (name, tx) in cases {
            let own_proof = store_at_height_1()
                .0
                .regenerate_ad_proofs(std::slice::from_ref(&tx))
                .ok()
                .map(|(_, proof)| *blake2b256(&proof).as_bytes());
            for proof_root in [Some([0xAA; 32]), own_proof].into_iter().flatten() {
                let (mut store, _dir) = store_at_height_1();
                let parent_root = store.root_digest();
                let (id, _) = store_block_2_with(&mut store, tx.clone(), Some(proof_root));
                let params = ProtocolParams::mainnet_default();
                passes();
                let error = process_block_utxo(&mut store, &id, &params, None, None, None, None)
                    .expect_err(name);
                assert_eq!(passes(), 1, "{name}: {error}");

                let block = StoredBlock::load(&store, &id).unwrap();
                let proof_first = run_block_utxo(&mut store, &block, None, None, None, None, None)
                    .expect_err(name);
                assert_eq!(format!("{error:?}"), format!("{proof_first:?}"), "{name}");
                assert_eq!((store.height(), store.root_digest()), (1, parent_root));
            }
        }
    }

    #[test]
    fn a_box_that_can_be_read_again_takes_a_second_pass() {
        let (store, _dir) = store_at_height_1();
        let present = tx_at(2).inputs[0].box_id;
        let missing = |id: &Digest32| BlockProcessError::TransactionValidation {
            tx_id: [0; 32],
            source: BlockValidationError::Transaction {
                index: 0,
                error: ValidationError::InputBoxNotFound {
                    box_id: hex::encode(id.as_bytes()),
                },
            },
        };
        assert!(!verdict_stands(&store, &missing(&present)));
        assert!(verdict_stands(
            &store,
            &missing(&Digest32::from_bytes([7; 32]))
        ));
        let storage = BlockProcessError::State(StateError::InternalInvariant { what: "read" });
        assert!(!verdict_stands(&store, &storage));
    }

    #[test]
    fn peer_sections_are_published_by_the_block_that_uses_them() {
        use ergo_state::HeaderSectionStore;
        for pipeline in [false, true] {
            let (mut store, dir) = store_at_height_1();
            store.set_ad_proofs_suffix_length(Some(10), false);
            let (id, expected) = store_block_2_with(&mut store, tx_at(2), None);
            let reader = store.reader_handle();
            let mut backend = ergo_state::StateBackendKind::Utxo(store);
            let mut original = vec![];
            for (section, kind) in [
                (expected.extension_id, 108),
                (expected.transactions_id, 102),
            ] {
                let bytes = backend.get_block_section(&section).unwrap().unwrap();
                assert!(backend.delete_block_section(&section).unwrap());
                original.push((section, bytes.clone()));
                assert!(backend
                    .receive_block_section(section, bytes.clone(), kind)
                    .unwrap()
                    .is_empty());
                assert_eq!(backend.get_block_section(&section).unwrap().unwrap(), bytes);
                assert!(reader.get_block_section(&section).unwrap().is_none());
            }
            let store = backend.as_utxo_mut().unwrap();
            if pipeline {
                store.enable_persist_pipeline(4).unwrap();
            }
            process_block_utxo(
                store,
                &id,
                &ProtocolParams::mainnet_default(),
                None,
                None,
                None,
                None,
            )
            .unwrap();
            store.flush_persist_pipeline().unwrap();
            assert_eq!(store.height(), 2);
            for (section, wire) in &original {
                assert_eq!(&reader.get_block_section(section).unwrap().unwrap(), wire);
            }
            assert!(reader
                .get_block_section(&expected.ad_proofs_id)
                .unwrap()
                .is_some());
            drop(reader);
            drop(backend);
            let mut reopened = StateStore::open(&dir.path().join("state.redb")).unwrap();
            assert_eq!(reopened.root_digest(), header_at(2).state_root);
            for (section, wire) in original {
                assert_eq!(reopened.get_block_section(&section).unwrap().unwrap(), wire);
            }
        }
    }

    #[test]
    fn an_applied_block_keeps_the_regenerated_proof() {
        // Block 2 as mined, with and without the persist worker.
        for pipeline in [false, true] {
            let (mut store, _dir) = store_at_height_1();
            store.set_ad_proofs_suffix_length(Some(10), false);
            for height in 1..=2 {
                let bytes = ergo_ser::header::serialize_header(&header_at(height))
                    .unwrap()
                    .0;
                crate::header_proc::process_header(&mut store, &bytes).unwrap();
            }
            if pipeline {
                store.enable_persist_pipeline(4).unwrap();
            }
            let proof = store.regenerate_ad_proofs(&[tx_at(2)]).unwrap().1;
            let (result, expected) = process_block_2_with(&mut store, tx_at(2), None);
            let applied = result.unwrap();
            store.flush_persist_pipeline().unwrap();
            assert_eq!(store.height(), 2);
            assert_eq!(store.root_digest(), header_at(2).state_root);
            let section = store
                .get_block_section(&expected.ad_proofs_id)
                .unwrap()
                .expect("the proof is stored with the block");
            let stored = read_ad_proofs(&mut VlqReader::new(&section)).unwrap();
            assert_eq!(stored.proof_bytes, proof);
            assert_eq!(stored.header_id.as_bytes(), &applied.header_id);
            assert_eq!(
                store.get_modifier_type(&expected.ad_proofs_id).unwrap(),
                Some(TYPE_AD_PROOFS)
            );
        }
    }

    // ----- error paths -----

    #[test]
    fn block_no_inputs_validation_marks_header_invalid() {
        assert_missing_io_invalidates_header(true);
    }

    #[test]
    fn block_no_outputs_validation_marks_header_invalid() {
        assert_missing_io_invalidates_header(false);
    }
}
