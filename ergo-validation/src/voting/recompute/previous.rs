use crate::active_params::ActiveProtocolParameters;
use crate::voting::validation_settings::{ErgoValidationSettings, ErgoValidationSettingsUpdate};

use super::update_params::{max_value_for, min_value_for, step_for};
use super::VotingSettings;

/// `MaxBlockSizeIncrease = 3`. Vote id; `-3` votes for a decrease.
const MAX_BLOCK_SIZE_ID: i8 = 3;

/// The rules in force just before an epoch-start block, derived from the
/// table and settings that block's own extension announces.
///
/// A block is judged by the parameters and settings of the epoch it closes
/// (Scala `ErgoStateContext.appendFullBlock` runs `validateVotes` and the
/// block size check before `processExtension`). A node that installed a UTXO
/// snapshot has not seen that epoch and holds only the launch values, while
/// the block it starts with announces the ones for the next epoch. The two
/// differ by what the epoch's votes changed, and this undoes the part of the
/// change the checks on a block read:
///
/// - Maximum block size (rule 306): the vote step is reversed. When more than
///   one size leads to the announced one, the smallest is used. Without the
///   tally (`epoch_votes` is `None`: the epoch's headers are not stored) an
///   increase is assumed, so the result can be one vote step too low.
/// - Validation settings: an update activated by this very block does not
///   count yet.
/// - Soft-fork voting state (rule 407): used as announced. The start height
///   changes only when a vote opens or closes, and the tally only up to the
///   first height of the prohibited range, where a fork vote is refused
///   whatever the tally says.
///
/// Other parameters are returned as announced.
pub fn rules_before_epoch_start(
    announced: &ActiveProtocolParameters,
    announced_settings: &ErgoValidationSettings,
    epoch_votes: Option<&[(i8, i32)]>,
    height: u32,
    voting_settings: &VotingSettings,
) -> (ActiveProtocolParameters, ErgoValidationSettings) {
    let mut parameters = announced.clone();
    parameters.epoch_start_height = height.saturating_sub(voting_settings.voting_length);
    parameters.activated_update = ErgoValidationSettingsUpdate::empty();
    parameters.announced_settings = None;
    if announced.parameter(MAX_BLOCK_SIZE_ID as u8).is_some() {
        parameters.max_block_size =
            previous_block_size(announced.max_block_size, epoch_votes, voting_settings);
    }

    let mut settings = announced_settings.clone();
    if activates_soft_fork(announced, height, voting_settings) {
        let activated = &announced.proposed_update;
        let update = &mut settings.update_from_initial;
        update
            .rules_to_disable
            .retain(|rule| !activated.rules_to_disable.contains(rule));
        update
            .status_updates
            .retain(|status| !activated.status_updates.contains(status));
    }
    (parameters, settings)
}

fn previous_block_size(
    announced: i32,
    epoch_votes: Option<&[(i8, i32)]>,
    voting_settings: &VotingSettings,
) -> i32 {
    let direction = match epoch_votes {
        // The last approved vote wins, as in `update_params`.
        Some(votes) => votes
            .iter()
            .rev()
            .find(|(id, count)| {
                id.abs() == MAX_BLOCK_SIZE_ID && voting_settings.change_approved(*count)
            })
            .map_or(0, |(id, _)| id.signum()),
        // An increase is the case with the smallest size before it.
        None => 1,
    };
    let id = MAX_BLOCK_SIZE_ID as u8;
    let next = |size: i32| match direction {
        1 if size < max_value_for(id, size) => size.saturating_add(step_for(id, size)),
        -1 if size > min_value_for(id) => size - step_for(id, size),
        _ => size,
    };
    // One step is a hundredth, at least one.
    let reach = announced.max(0) / 98 + 2;
    let range = announced.saturating_sub(reach)..=announced.saturating_add(reach);
    range
        .into_iter()
        .find(|size| next(*size) == announced)
        .unwrap_or(announced)
}

fn activates_soft_fork(
    announced: &ActiveProtocolParameters,
    height: u32,
    voting_settings: &VotingSettings,
) -> bool {
    let (Some(start), Some(votes)) = (
        announced.soft_fork_starting_height(),
        announced.soft_fork_votes_collected(),
    ) else {
        return false;
    };
    let epochs =
        i64::from(voting_settings.soft_fork_epochs) + i64::from(voting_settings.activation_epochs);
    i64::from(height) == i64::from(start) + i64::from(voting_settings.voting_length) * epochs
        && voting_settings.soft_fork_approved(votes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::active_params::scala_launch;
    use crate::voting::recompute::compute_next_params;

    // ----- helpers -----

    fn vs() -> VotingSettings {
        VotingSettings::mainnet()
    }

    fn update(rules: &[u16]) -> ErgoValidationSettingsUpdate {
        ErgoValidationSettingsUpdate {
            rules_to_disable: rules.to_vec(),
            status_updates: Vec::new(),
        }
    }

    /// Run the epoch forward, then derive the rules before it.
    fn round_trip(
        previous: &ActiveProtocolParameters,
        previous_settings: &ErgoValidationSettings,
        votes: &[(i8, i32)],
        proposed: &ErgoValidationSettingsUpdate,
        known_votes: bool,
    ) -> (ActiveProtocolParameters, ErgoValidationSettings) {
        let height = previous.epoch_start_height + vs().voting_length;
        let (next, activated) =
            compute_next_params(previous, votes, false, proposed, height, &vs()).unwrap();
        rules_before_epoch_start(
            &next,
            &previous_settings.updated(&activated),
            known_votes.then_some(votes),
            height,
            &vs(),
        )
    }

    // ----- round trips -----

    #[test]
    fn block_size_before_the_epoch_is_recovered_from_the_votes() {
        let none = ErgoValidationSettingsUpdate::empty();
        let settings = ErgoValidationSettings::empty();
        for size in [16_384, 20_000, 524_288, 1_271_009, 2_000_099, 100_000_000] {
            let mut previous = scala_launch();
            previous.epoch_start_height = 1_024;
            previous.max_block_size = size;
            for votes in [
                vec![],
                vec![(3, 1_024)],
                vec![(-3, 513)],
                vec![(3, 512), (4, 1_024)],
            ] {
                let (before, _) = round_trip(&previous, &settings, &votes, &none, true);
                // Two sizes a byte apart can decrease to the same one.
                assert!(
                    (size - 1..=size).contains(&before.max_block_size),
                    "{size} {votes:?}: {}",
                    before.max_block_size
                );
                // Without the tally the result is never above the real one.
                let (before, _) = round_trip(&previous, &settings, &votes, &none, false);
                assert!(before.max_block_size <= size);
                assert!(before.max_block_size >= size - size / 40 - 2);
            }
        }
    }

    #[test]
    fn an_update_activated_by_the_block_does_not_count_before_it() {
        let earlier = ErgoValidationSettings {
            update_from_initial: update(&[409]),
        };
        let mut previous = scala_launch();
        previous.epoch_start_height = 1_024 * 64;
        previous.extra = vec![(121, 32_768), (122, 1_024)];
        let proposed = update(&[215]);
        // Height 1,024 * 65 is 32 + 32 epochs after the start of the vote.
        let (_, before) = round_trip(&previous, &earlier, &[], &proposed, true);
        assert_eq!(before, earlier);

        // One epoch earlier nothing is activated, so nothing is taken out.
        previous.epoch_start_height -= 1_024;
        let all = ErgoValidationSettings {
            update_from_initial: update(&[215, 409]),
        };
        let (_, before) = round_trip(&previous, &all, &[], &proposed, true);
        assert_eq!(before, all);
    }
}
