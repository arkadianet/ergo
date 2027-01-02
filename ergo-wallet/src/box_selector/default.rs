//! DefaultBoxSelector port from Scala's `DefaultBoxSelector.scala`.
//!
//! Algorithm: rank candidates by ERG value DESC. First, for each required
//! token, take the boxes holding the most of it until it is covered; then take
//! the largest remaining boxes until the target ERG is covered. Scala takes
//! ERG boxes first and token boxes after; taking token
//! boxes first counts their ERG toward the target, and never sweeps every box
//! larger than a low-value token box to reach it. When the natural change
//! would fall below `min_change_value`, or tokens are left over without it,
//! prefer additional inputs until change reaches zero or the minimum. If all inputs still leave dust, return the
//! funded selection for the transaction builder to handle. A selection never
//! holds more than [`MAX_SELECTED_INPUTS`] boxes.

use super::{BoxSelector, BoxSummary, SelectionResult, SelectionTarget, MAX_SELECTED_INPUTS};
use crate::error::WalletError;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashSet};

pub struct DefaultBoxSelector;

/// The greedy pass can consume at most MAX_SELECTED_INPUTS entries. Keep
/// one extra so the caller can tell a short list from hitting the limit.
/// The original offset breaks ties exactly like the two stable sorts.
fn best_candidates<K: Ord>(mut ranked: impl Iterator<Item = (K, usize)>) -> Vec<(K, usize)> {
    let mut prefix: Vec<_> = ranked.by_ref().take(MAX_SELECTED_INPUTS + 1).collect();
    if let Some(next) = ranked.next() {
        let mut best = BinaryHeap::from(prefix);
        for entry in std::iter::once(next).chain(ranked) {
            if entry < *best.peek().expect("heap is full") {
                *best.peek_mut().unwrap() = entry;
            }
        }
        prefix = best.into_vec();
    }
    prefix.sort_unstable();
    prefix
}

impl BoxSelector for DefaultBoxSelector {
    fn select(
        &self,
        candidates: &[BoxSummary],
        target: &SelectionTarget,
    ) -> Result<SelectionResult, WalletError> {
        // A summary identifies one spendable box. Check the entire input before
        // an early funded return can hide repeated or conflicting summaries.
        let repeated = if candidates.len() <= 32 {
            // Avoid allocating and hashing every 32-byte key for small wallets.
            candidates
                .iter()
                .enumerate()
                .any(|(i, b)| candidates[..i].iter().any(|other| other.box_id == b.box_id))
        } else {
            let mut ids = HashSet::with_capacity(candidates.len());
            candidates.iter().any(|b| !ids.insert(&b.box_id))
        };
        if repeated {
            return Err(WalletError::BoxSelection(
                "duplicate candidate box id".into(),
            ));
        }
        let mut picked = Picked::default();
        let mut used = Vec::new();

        // Prefer the largest token amounts, then the most ERG, then input
        // order. Look up each balance once, outside the ranking comparisons.
        for (token_id, required) in &target.tokens {
            if picked.tokens.get(token_id).copied().unwrap_or(0) >= *required {
                continue;
            }
            used.resize(candidates.len(), false);
            let holders =
                best_candidates(candidates.iter().enumerate().filter_map(|(index, b)| {
                    if used[index] {
                        return None;
                    }
                    let amount = *b.tokens.get(token_id)?;
                    (amount > 0).then_some((Reverse((amount, b.value)), index))
                }));
            for (_, index) in holders {
                if picked.tokens.get(token_id).copied().unwrap_or(0) >= *required {
                    break;
                }
                if picked.ids.len() == MAX_SELECTED_INPUTS {
                    return at_input_limit(picked, candidates, target);
                }
                picked.add(&candidates[index])?;
                used[index] = true;
            }
        }
        if !picked.tokens_covered(target) {
            // Step 1 took every box holding a token that is still short.
            return Err(candidate_shortfall(candidates, target)
                .expect("a required token is short across all candidates"));
        }

        if picked.covered(target) {
            return Ok(picked.into_result(target));
        }
        // The largest remaining boxes cover ERG and top up dust change.
        let largest = best_candidates(candidates.iter().enumerate().filter_map(|(index, b)| {
            (used.is_empty() || !used[index]).then_some((Reverse(b.value), index))
        }));
        for (_, index) in largest {
            if picked.ids.len() == MAX_SELECTED_INPUTS {
                return at_input_limit(picked, candidates, target);
            }
            picked.add(&candidates[index])?;
            if picked.covered(target) {
                return Ok(picked.into_result(target));
            }
        }

        // All candidates consumed. A funded selection is returned even with a
        // sub-minimum (dead-zone) change: 0 < change < min_change_value with no
        // further box to close the gap. Scala's selector has no min-change gate
        // at all (it stops at coverage); the minimum is enforced later by the
        // builder, which folds token-less sub-minimum change into the miner fee
        // (TransactionBuilder.buildUnsignedTx `changeGoesToFee`). So returning
        // the selection here — rather than erroring — is the parity-correct
        // behavior; the builder decides whether the dust becomes a change box
        // or fee. Erroring would fail a genuinely fundable send.
        if picked.funded(target) {
            return Ok(picked.into_result(target));
        }

        // Genuine shortfall: not enough ERG and/or missing required tokens.
        Err(shortfall(picked.erg, &picked.tokens, target)
            .expect("an unfunded selection of every candidate is a shortfall"))
    }
}

/// Boxes taken so far, with their exact ERG and token totals.
#[derive(Default)]
struct Picked {
    ids: Vec<[u8; 32]>,
    erg: u64,
    tokens: BTreeMap<[u8; 32], u64>,
}

impl Picked {
    fn add(&mut self, candidate: &BoxSummary) -> Result<(), WalletError> {
        self.ids.push(candidate.box_id);
        self.erg = self
            .erg
            .checked_add(candidate.value)
            .ok_or_else(|| WalletError::BoxSelection("selected ERG total exceeds u64".into()))?;
        for (token_id, amount) in &candidate.tokens {
            let total = self.tokens.entry(*token_id).or_insert(0);
            *total = total.checked_add(*amount).ok_or_else(|| {
                WalletError::BoxSelection("selected token total exceeds u64".into())
            })?;
        }
        Ok(())
    }

    fn tokens_covered(&self, target: &SelectionTarget) -> bool {
        target
            .tokens
            .iter()
            .all(|(id, required)| self.tokens.get(id).copied().unwrap_or(0) >= *required)
    }

    /// The target ERG and every required token are covered, whatever the change.
    fn funded(&self, target: &SelectionTarget) -> bool {
        self.erg >= target.erg_amount && self.tokens_covered(target)
    }

    /// Funded, and the change is at least `min_change_value`, or there is none.
    /// Tokens left over need a change box, and a box needs that much ERG.
    fn covered(&self, target: &SelectionTarget) -> bool {
        if !self.funded(target) {
            return false;
        }
        let change = self.erg - target.erg_amount;
        change >= target.min_change_value
            || (change == 0
                && self
                    .tokens
                    .iter()
                    .all(|(id, &total)| total <= target.tokens.get(id).copied().unwrap_or(0)))
    }

    fn into_result(mut self, target: &SelectionTarget) -> SelectionResult {
        self.tokens.retain(|id, total| {
            *total -= target.tokens.get(id).copied().unwrap_or(0);
            *total > 0
        });
        SelectionResult {
            change_erg: self.erg - target.erg_amount,
            change_tokens: self.tokens,
            selected_ids: self.ids,
        }
    }
}

/// The selection holds [`MAX_SELECTED_INPUTS`] boxes and needs another. A
/// funded selection lacks only a viable change amount, so it is returned as
/// when every candidate is used. So is one box that funds the target alone,
/// which the greedy order can miss when many tokens are required, each with a
/// larger holder elsewhere. Otherwise this is a shortfall if all the
/// candidates together cannot fund the target, and the input limit if they can.
fn at_input_limit(
    picked: Picked,
    candidates: &[BoxSummary],
    target: &SelectionTarget,
) -> Result<SelectionResult, WalletError> {
    if picked.funded(target) {
        return Ok(picked.into_result(target));
    }
    let funds_alone = |candidate: &&BoxSummary| {
        candidate.value >= target.erg_amount
            && target
                .tokens
                .iter()
                .all(|(id, required)| candidate.tokens.get(id).copied().unwrap_or(0) >= *required)
    };
    if let Some(candidate) = candidates.iter().find(funds_alone) {
        let mut alone = Picked::default();
        alone.add(candidate)?;
        return Ok(alone.into_result(target));
    }
    Err(candidate_shortfall(candidates, target).unwrap_or_else(|| {
        WalletError::InputLimit(format!(
            "the selector could not cover the target within {MAX_SELECTED_INPUTS} inputs; \
             consolidate the wallet's boxes or name the inputs explicitly"
        ))
    }))
}

/// [`shortfall`] over the totals of every candidate. Saturating: a total past
/// u64::MAX covers any target.
fn candidate_shortfall(candidates: &[BoxSummary], target: &SelectionTarget) -> Option<WalletError> {
    let mut erg: u64 = 0;
    let mut tokens: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    for candidate in candidates {
        erg = erg.saturating_add(candidate.value);
        for (token_id, amount) in &candidate.tokens {
            if target.tokens.contains_key(token_id) {
                let total = tokens.entry(*token_id).or_insert(0);
                *total = total.saturating_add(*amount);
            }
        }
    }
    shortfall(erg, &tokens, target)
}

/// The insufficient-funds error when `erg` and `tokens` cannot fund `target`.
fn shortfall(
    erg: u64,
    tokens: &BTreeMap<[u8; 32], u64>,
    target: &SelectionTarget,
) -> Option<WalletError> {
    if erg < target.erg_amount {
        return Some(WalletError::BoxSelection(format!(
            "insufficient funds: needed {} nanoERG, only {erg} available",
            target.erg_amount
        )));
    }
    target.tokens.iter().find_map(|(id, &required)| {
        let available = tokens.get(id).copied().unwrap_or(0);
        (available < required).then(|| {
            WalletError::BoxSelection(format!(
                "insufficient funds: needed {required} of token {}, only {available} available",
                hex::encode(id)
            ))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(id: u8, value: u64, token: u64) -> BoxSummary {
        BoxSummary {
            box_id: [id; 32],
            value,
            tokens: if token == 0 {
                BTreeMap::new()
            } else {
                BTreeMap::from([([7; 32], token)])
            },
        }
    }

    fn target(erg_amount: u64) -> SelectionTarget {
        SelectionTarget {
            erg_amount,
            tokens: BTreeMap::new(),
            min_change_value: 0,
        }
    }

    #[test]
    fn tokens_left_over_get_a_change_box_with_value() {
        // The first box covers the ERG exactly and holds a token to give back.
        let target = SelectionTarget {
            erg_amount: 5_000_000,
            tokens: BTreeMap::new(),
            min_change_value: 1_000_000,
        };
        let boxes = [candidate(1, 5_000_000, 3), candidate(2, 2_000_000, 0)];
        let selected = DefaultBoxSelector.select(&boxes, &target).unwrap();
        assert_eq!(selected.selected_ids, [[1; 32], [2; 32]]);
        assert_eq!(selected.change_erg, 2_000_000);
        // Without a token the exact match needs no change.
        let boxes = [candidate(1, 5_000_000, 0), candidate(2, 2_000_000, 0)];
        let selected = DefaultBoxSelector.select(&boxes, &target).unwrap();
        assert_eq!(selected.selected_ids, [[1; 32]]);
        assert_eq!(selected.change_erg, 0);
    }

    #[test]
    fn duplicate_candidate_ids_reject_even_after_an_early_funded_prefix() {
        for second in [candidate(1, 10, 0), candidate(1, 5, 2)] {
            let error = DefaultBoxSelector
                .select(&[candidate(1, 10, 0), second], &target(1))
                .unwrap_err();
            assert!(matches!(error, WalletError::BoxSelection(_)));
            assert!(error.to_string().contains("duplicate candidate"));
        }
    }

    #[test]
    fn selected_erg_and_token_totals_must_be_exactly_representable() {
        let error = DefaultBoxSelector
            .select(
                &[candidate(1, u64::MAX - 1, 0), candidate(2, 2, 0)],
                &target(u64::MAX),
            )
            .unwrap_err();
        assert!(error.to_string().contains("ERG total exceeds"));

        let error = DefaultBoxSelector
            .select(
                &[candidate(1, 10, u64::MAX - 1), candidate(2, 5, 2)],
                &target(15),
            )
            .unwrap_err();
        assert!(error.to_string().contains("token total exceeds"));
    }

    #[test]
    fn distinct_candidates_retain_greedy_selection_and_exact_change() {
        let mut target = target(12);
        target.tokens.insert([7; 32], 3);
        let result = DefaultBoxSelector
            .select(&[candidate(2, 5, 2), candidate(1, 10, 2)], &target)
            .unwrap();
        assert_eq!(result.selected_ids, vec![[1; 32], [2; 32]]);
        assert_eq!(result.change_erg, 3);
        assert_eq!(result.change_tokens, BTreeMap::from([([7; 32], 1)]));
    }

    /// `count` token-less boxes worth `value` each, ids from 1.
    fn plain_boxes(count: usize, value: u64) -> Vec<BoxSummary> {
        (1..=count)
            .map(|n| {
                let mut box_id = [0; 32];
                box_id[..8].copy_from_slice(&(n as u64).to_be_bytes());
                BoxSummary {
                    box_id,
                    value,
                    tokens: BTreeMap::new(),
                }
            })
            .collect()
    }

    #[test]
    fn bounded_ranking_preserves_stable_order_including_ties_at_the_cutoff() {
        let mut boxes = plain_boxes(513, 10);
        for (i, b) in boxes.iter_mut().enumerate() {
            b.value += (i % 4) as u64;
            b.tokens.insert([7; 32], 1 + (i % 3) as u64);
            b.tokens.insert([8; 32], 1);
        }
        let mut required = target(1);
        required.tokens.insert([7; 32], 210);
        required.tokens.insert([8; 32], 70);
        let mut expected: Vec<_> = boxes.iter().collect();
        expected.sort_by_key(|b| Reverse(b.value));
        expected.sort_by_key(|b| Reverse(b.tokens[&[7; 32]]));
        let chosen = DefaultBoxSelector.select(&boxes, &required).unwrap();
        let first: Vec<_> = expected[..70].iter().map(|b| b.box_id).collect();
        assert_eq!(chosen.selected_ids, first);
        assert_eq!(
            chosen.change_erg,
            expected[..70].iter().map(|b| b.value).sum::<u64>() - 1
        );
        assert!(chosen.change_tokens.is_empty());

        // A duplicate outside the best prefix must still invalidate the request.
        boxes[512].box_id = boxes[0].box_id;
        assert!(DefaultBoxSelector
            .select(&boxes, &required)
            .unwrap_err()
            .to_string()
            .contains("duplicate"));
    }

    #[test]
    fn a_low_value_token_box_is_taken_without_sweeping_larger_boxes() {
        // Thousands of larger ERG boxes and one minimum-value NFT box: the
        // selection is the NFT box plus one ERG box, not every larger box.
        let mut candidates = plain_boxes(5_000, 50_000_000);
        candidates.push(candidate(0xAA, 1_000_000, 1));
        let mut target = target(1_000_000_000 + 1_000_000);
        target.tokens.insert([7; 32], 1);
        target.min_change_value = 1_000_000;

        let result = DefaultBoxSelector.select(&candidates, &target).unwrap();
        assert_eq!(result.selected_ids.first(), Some(&[0xAA; 32]));
        // 1 ERG + fee: the NFT box's 0.001 ERG and 20 boxes of 0.05 ERG.
        assert_eq!(result.selected_ids.len(), 21);
        assert_eq!(result.change_erg, 0);
        assert!(result.change_tokens.is_empty());
    }

    #[test]
    fn token_boxes_count_toward_the_erg_target() {
        let mut target = target(50);
        target.tokens.insert([7; 32], 1);
        let result = DefaultBoxSelector
            .select(&[candidate(1, 100, 0), candidate(2, 60, 1)], &target)
            .unwrap();
        assert_eq!(result.selected_ids, vec![[2; 32]]);
        assert_eq!(result.change_erg, 10);
    }

    #[test]
    fn a_target_needing_more_than_the_input_cap_is_an_input_limit_error() {
        let candidates = plain_boxes(MAX_SELECTED_INPUTS + 50, 10);
        let error = DefaultBoxSelector
            .select(&candidates, &target(10 * (MAX_SELECTED_INPUTS as u64 + 20)))
            .unwrap_err();
        assert!(matches!(error, WalletError::InputLimit(_)), "{error}");

        // Spread tokens hit the same cap in the token step.
        let mut target = target(1);
        target
            .tokens
            .insert([7; 32], MAX_SELECTED_INPUTS as u64 + 20);
        let candidates: Vec<_> = (1..=MAX_SELECTED_INPUTS as u8 + 50)
            .map(|id| candidate(id, 10, 1))
            .collect();
        let error = DefaultBoxSelector.select(&candidates, &target).unwrap_err();
        assert!(matches!(error, WalletError::InputLimit(_)), "{error}");
    }

    #[test]
    fn a_shortfall_at_the_input_cap_is_still_insufficient_funds() {
        let candidates = plain_boxes(MAX_SELECTED_INPUTS + 50, 10);
        let error = DefaultBoxSelector
            .select(&candidates, &target(10 * (MAX_SELECTED_INPUTS as u64 + 51)))
            .unwrap_err();
        assert!(error.to_string().contains("insufficient funds"), "{error}");

        let mut target = target(1);
        target.tokens.insert([7; 32], 5);
        let candidates: Vec<_> = (1..=MAX_SELECTED_INPUTS as u8 + 50)
            .map(|id| candidate(id, 10, 0))
            .collect();
        let error = DefaultBoxSelector.select(&candidates, &target).unwrap_err();
        assert!(error.to_string().contains("needed 5 of token"), "{error}");
    }

    #[test]
    fn a_funded_selection_at_the_input_cap_keeps_its_dust_change() {
        // Funded at the cap with 1 of change, below the minimum of 5: return
        // it for the builder rather than exceed the cap.
        let candidates = plain_boxes(MAX_SELECTED_INPUTS + 1, 10);
        let mut target = target(10 * MAX_SELECTED_INPUTS as u64 - 1);
        target.min_change_value = 5;
        let result = DefaultBoxSelector.select(&candidates, &target).unwrap();
        assert_eq!(result.selected_ids.len(), MAX_SELECTED_INPUTS);
        assert_eq!(result.change_erg, 1);
    }

    #[test]
    fn the_largest_token_holder_is_taken_before_larger_erg_boxes() {
        // 150 high-value boxes with 1 token each, and one low-value box with
        // all 120 required: in ERG order the cap fills with partial holders.
        let mut candidates: Vec<_> = (1..=150).map(|id| candidate(id, 100, 1)).collect();
        candidates.push(candidate(0xFF, 10, 120));
        let mut target = target(50);
        target.tokens.insert([7; 32], 120);
        let result = DefaultBoxSelector.select(&candidates, &target).unwrap();
        assert_eq!(result.selected_ids, vec![[0xFF; 32], [1; 32]]);
        assert_eq!(result.change_erg, 60);
        assert_eq!(result.change_tokens, BTreeMap::from([([7; 32], 1)]));
    }

    #[test]
    fn one_box_funding_the_target_alone_beats_the_input_limit() {
        // 101 required tokens. Each has a larger holder than the one box that
        // holds all of them, so the per-token order fills the cap first.
        let token = |n: u8| {
            let mut id = [0; 32];
            id[0] = n;
            id
        };
        let mut candidates: Vec<BoxSummary> = (1..=101)
            .map(|n| BoxSummary {
                box_id: [n; 32],
                value: 10,
                tokens: BTreeMap::from([(token(n), 2)]),
            })
            .collect();
        candidates.push(BoxSummary {
            box_id: [0xFF; 32],
            value: 50,
            tokens: (1..=101).map(|n| (token(n), 1)).collect(),
        });
        let mut target = target(20);
        target.tokens = (1..=101).map(|n| (token(n), 1)).collect();
        let result = DefaultBoxSelector.select(&candidates, &target).unwrap();
        assert_eq!(result.selected_ids, vec![[0xFF; 32]]);
        assert_eq!(result.change_erg, 30);
    }
}
