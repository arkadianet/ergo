//! Re-validation of a block a synced node already stores.
//!
//! The block is read from the store, its validation context is rebuilt from
//! the stored headers and voted-parameter rows, and it is run through the same
//! validator the sync path uses. Nothing is applied and nothing is written.

use ergo_primitives::digest::blake2b256;
use ergo_primitives::reader::VlqReader;
use ergo_ser::block_transactions::read_block_transactions_with_group_elements;
use ergo_ser::extension::read_extension;
use ergo_ser::header::read_header;
use ergo_ser::modifier_id::{compute_section_id, ExpectedSections, TYPE_EXTENSION};
use ergo_state::reader::ChainStoreReader;
use ergo_validation::block::{
    validate_full_block_parallel_with_group_elements, BlockValidationContext, SoftForkState,
};
use ergo_validation::context::{ProtocolParams, UtxoView};
use ergo_validation::header::CheckedHeader;
use ergo_validation::{ActiveProtocolParameters, ErgoValidationSettings};

use super::BlockProcessError;

/// What a block's validation needs besides the block itself.
pub struct RevalidationInputs<'a> {
    /// The stopped node's chain store.
    pub reader: &'a ChainStoreReader,
    /// The boxes that were unspent just before the block.
    pub utxo: &'a dyn UtxoView,
    /// Every voted-parameter row, ascending by epoch start
    /// (`ChainStoreReader::voted_params_history`).
    pub param_rows: &'a [ActiveProtocolParameters],
    /// The network's voting settings.
    pub voting: &'a ergo_chain_spec::VotingParams,
    /// The network's re-emission rules, where it has them.
    pub reemission: Option<&'a ergo_validation::ReemissionRuleInputs>,
}

/// A block that passed.
#[derive(Debug, Clone, Copy)]
pub struct RevalidatedBlock {
    pub header_id: [u8; 32],
    pub height: u32,
    pub transactions: usize,
}

fn checked_header(
    reader: &ChainStoreReader,
    id: &[u8; 32],
) -> Result<Option<CheckedHeader>, BlockProcessError> {
    let (Some(bytes), Some(meta)) = (reader.get_header(id)?, reader.get_header_meta(id)?) else {
        return Ok(None);
    };
    Ok(Some(CheckedHeader::from_persisted_parts(
        &bytes,
        *id,
        meta.pow_validity,
        meta.height,
        meta.parent_id,
        meta.timestamp,
    )?))
}

/// The parent and up to nine headers before it, newest first.
fn last_headers(
    reader: &ChainStoreReader,
    parent_id: &[u8; 32],
) -> Result<Vec<CheckedHeader>, BlockProcessError> {
    let mut headers = Vec::with_capacity(10);
    let mut current = *parent_id;
    for _ in 0..10 {
        let Some(header) = checked_header(reader, &current)? else {
            break;
        };
        let next = *header.header().parent_id.as_bytes();
        headers.push(header);
        if next == [0u8; 32] {
            break;
        }
        current = next;
    }
    Ok(headers)
}

/// The validation settings in force after every row up to `height`.
fn settings_at(rows: &[ActiveProtocolParameters], height: u32) -> ErgoValidationSettings {
    let mut settings = ErgoValidationSettings::empty();
    for row in rows
        .iter()
        .take_while(|row| row.epoch_start_height <= height)
    {
        settings = match &row.announced_settings {
            Some(update_from_initial) => ErgoValidationSettings {
                update_from_initial: update_from_initial.clone(),
            },
            None => settings.updated(&row.activated_update),
        };
    }
    settings
}

/// Validate the applied block at `height` as the sync path validated it.
/// The first block is the genesis state and has nothing to validate.
pub fn revalidate_block(
    inputs: &RevalidationInputs<'_>,
    height: u32,
) -> Result<RevalidatedBlock, BlockProcessError> {
    let reader = inputs.reader;
    let header_id = reader
        .applied_header_id_at_height(height)?
        .ok_or(BlockProcessError::HeaderNotFound { id: [0u8; 32] })?;
    let header_bytes = reader
        .get_header(&header_id)?
        .ok_or(BlockProcessError::HeaderNotFound { id: header_id })?;
    let computed_id = *blake2b256(&header_bytes).as_bytes();
    if computed_id != header_id {
        return Err(BlockProcessError::Deserialize(format!(
            "stored header_id {} does not match blake2b256 of header bytes {}",
            hex::encode(header_id),
            hex::encode(computed_id),
        )));
    }
    let header = read_header(&mut VlqReader::new(&header_bytes))
        .map_err(|e| BlockProcessError::Deserialize(format!("header: {e:?}")))?;

    let expected = ExpectedSections::from_header(
        &header_id,
        header.transactions_root.as_bytes(),
        header.extension_root.as_bytes(),
        header.ad_proofs_root.as_bytes(),
    );
    let section = |type_id: u8, id: [u8; 32]| {
        reader
            .get_block_section(&id)?
            .ok_or(BlockProcessError::SectionNotFound {
                type_id,
                modifier_id: id,
            })
    };
    let transactions_bytes = section(102, expected.transactions_id)?;
    let (block_txs, group_elements) =
        read_block_transactions_with_group_elements(&mut VlqReader::new(&transactions_bytes))
            .map_err(|e| {
                BlockProcessError::Deserialize(format!(
                    "this version does not read the stored transactions: {e}"
                ))
            })?;
    let extension_bytes = section(108, expected.extension_id)?;
    let extension = read_extension(&mut VlqReader::new(&extension_bytes))
        .map_err(|e| BlockProcessError::Deserialize(format!("extension: {e:?}")))?;

    let passed = RevalidatedBlock {
        header_id,
        height,
        transactions: block_txs.transactions.len(),
    };
    let parent_id = *header.parent_id.as_bytes();
    if height == 1 && parent_id == [0u8; 32] {
        return Ok(passed);
    }

    let this = checked_header(reader, &header_id)?
        .ok_or(BlockProcessError::HeaderNotFound { id: header_id })?;
    let headers = last_headers(reader, &parent_id)?;
    let parent = headers
        .first()
        .ok_or(BlockProcessError::HeaderNotFound { id: parent_id })?;
    let parent_extension_id = compute_section_id(
        TYPE_EXTENSION,
        &parent_id,
        parent.header().extension_root.as_bytes(),
    );
    let parent_extension = match reader.get_block_section(&parent_extension_id)? {
        Some(bytes) => Some(
            read_extension(&mut VlqReader::new(&bytes))
                .map_err(|e| BlockProcessError::Deserialize(format!("parent extension: {e:?}")))?,
        ),
        None => None,
    };

    // The parameters and settings the node held when it reached this block:
    // those of the rows up to its parent. A block that starts a voting epoch
    // is validated under the row it produced.
    let before = height - 1;
    let rows = inputs.param_rows;
    let active = rows
        .iter()
        .take_while(|row| row.epoch_start_height <= before)
        .last()
        .ok_or_else(|| {
            BlockProcessError::Deserialize("no voted-parameter row before the block".into())
        })?;
    let settings = settings_at(rows, before);
    let voting = inputs.voting;
    // A block that starts a voting epoch carries the next parameters in its
    // extension: tally the epoch's votes and validate the extension against
    // them, as the sync path does, and take the row that produces.
    let voted_row = if height.is_multiple_of(voting.voting_length) {
        let votes = super::epoch_votes_from(
            &|id| reader.get_header(id),
            parent_id,
            height,
            voting.voting_length,
        )?;
        let outcome = ergo_validation::voting::validate_epoch_extension(
            &extension, &header, active, &settings, &votes, voting, false,
        )?;
        Some(outcome.computed)
    } else {
        None
    };

    let starting_height = active.soft_fork_starting_height();
    let votes_collected = active.soft_fork_votes_collected();
    let rule_407_disabled = settings.is_rule_disabled(407);
    let soft_fork_state = match (rule_407_disabled, starting_height, votes_collected) {
        (false, Some(starting), Some(votes)) if starting >= 0 => Some(SoftForkState {
            starting_height: starting as u32,
            votes_collected: votes,
            voting_length: voting.voting_length,
            soft_fork_epochs: voting.soft_fork_epochs,
            activation_epochs: voting.activation_epochs,
            approved: voting.soft_fork_approved(votes),
        }),
        _ => None,
    };
    ergo_validation::block::check_fork_vote_votes_collected_present(
        &header,
        starting_height,
        votes_collected,
        rule_407_disabled,
    )?;
    ergo_validation::header::check_votes_number_active(&header, settings.is_rule_disabled(212))
        .map_err(ergo_validation::block::BlockValidationError::Header)?;

    let params = ProtocolParams::for_block(active, voted_row.as_ref(), &settings);
    let ctx = BlockValidationContext {
        parent,
        utxo: inputs.utxo,
        params: &params,
        rule_306_max_block_size: active.parameter(3).map_or(0, |value| value as u32),
        voting_length: voting.voting_length,
        votes_unknown_rule_disabled: settings.is_rule_disabled(215),
        parent_extension: parent_extension.as_ref(),
        soft_fork_state,
        last_headers: &headers,
        script_validation_checkpoint: None,
        reemission: inputs.reemission,
    };
    validate_full_block_parallel_with_group_elements(
        this,
        &block_txs,
        &extension,
        &ctx,
        &group_elements,
    )
    .map_err(|error| BlockProcessError::with_transactions(error, &block_txs.transactions))?;
    Ok(passed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_validation::{ErgoValidationSettingsUpdate, RuleStatus};

    fn row(epoch_start_height: u32, disabled_rule: Option<u16>) -> ActiveProtocolParameters {
        let mut row = ergo_validation::scala_launch();
        row.epoch_start_height = epoch_start_height;
        if let Some(rule) = disabled_rule {
            row.activated_update = ErgoValidationSettingsUpdate {
                rules_to_disable: vec![rule],
                status_updates: Vec::<(u16, RuleStatus)>::new(),
            };
        }
        row
    }

    #[test]
    fn settings_accumulate_over_the_rows_up_to_the_height() {
        let rows = [row(0, None), row(1024, Some(215)), row(2048, Some(409))];
        assert!(!settings_at(&rows, 1023).is_rule_disabled(215));
        assert!(settings_at(&rows, 1024).is_rule_disabled(215));
        assert!(!settings_at(&rows, 2047).is_rule_disabled(409));
        let late = settings_at(&rows, 5000);
        assert!(late.is_rule_disabled(215) && late.is_rule_disabled(409));
    }
}
