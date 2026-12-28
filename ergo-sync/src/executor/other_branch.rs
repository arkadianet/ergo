//! Downloading another branch while the best-header chain does not arrive.
//!
//! When the applied tip has not moved for [`BRANCH_WAIT`], the branch with the
//! most work that does not contain the missing block is made pending too. Fork
//! choice does not change: a complete branch with more work is applied, and the
//! node still moves to the best-header chain once that is available.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use ergo_ser::modifier_id::ExpectedSections;
use ergo_state::{ChainStateRead, HeaderSectionStore};
use tracing::info;

use crate::coordinator::SyncCoordinator;

use super::reorg::ForkPoint;
use super::{StorageResult, SyncExecutor};

/// How long the applied tip stands still before another branch is tried, and
/// then before the next one.
pub(super) const BRANCH_WAIT: Duration = Duration::from_secs(10);
/// How far below the applied tip a branch may start.
const MAX_BRANCH_DEPTH: u32 = 16;
/// How far above the applied tip branches are compared, and the most blocks
/// made pending at once. Applied blocks make room for the rest.
const MAX_BRANCH_LENGTH: u32 = 64;
/// Headers read per search.
const MAX_HEADERS_READ: usize = 20_000;

/// The applied tip that has not moved, and what was tried since.
pub(super) struct BranchWait {
    tip: [u8; 32],
    since: Instant,
    /// Blocks that did not arrive.
    missing: HashSet<[u8; 32]>,
}

impl SyncExecutor {
    /// Make another branch pending if the best-header chain does not arrive.
    pub(super) fn try_other_branch(
        &mut self,
        store: &ergo_state::StateBackendKind,
        coordinator: &mut SyncCoordinator,
        now: Instant,
    ) -> StorageResult<()> {
        let chain = store.chain_state_meta();
        if chain.best_header_id == chain.best_full_block_id
            || !coordinator.sync_state().headers_chain_synced()
        {
            self.branch_wait = None;
            return Ok(());
        }
        let wait = match &mut self.branch_wait {
            Some(wait) if wait.tip == chain.best_full_block_id => wait,
            other => {
                *other = Some(BranchWait {
                    tip: chain.best_full_block_id,
                    since: now,
                    missing: HashSet::new(),
                });
                return Ok(());
            }
        };
        if now.saturating_duration_since(wait.since) < BRANCH_WAIT {
            return Ok(());
        }
        wait.since = now;
        let mut missing = std::mem::take(&mut wait.missing);
        if let Some(id) = self.first_missing_best_block(store)? {
            missing.insert(id);
            let branch = self.heaviest_other_branch(store, &missing)?;
            if branch.is_empty() {
                // Everything was tried; begin again next time.
                missing.clear();
            } else {
                info!(
                    applied_height = chain.best_full_block_height,
                    best_header_height = chain.best_header_height,
                    blocks = branch.len(),
                    branch_tip = %hex::encode(branch[branch.len() - 1].1.header_id),
                    "the best chain's next block does not arrive; downloading another branch",
                );
                missing.insert(branch[0].1.header_id);
                coordinator.register_chosen_branch(branch, store);
            }
        }
        if let Some(wait) = &mut self.branch_wait {
            wait.missing = missing;
        }
        Ok(())
    }

    /// The lowest best-chain block above the applied chain whose sections are
    /// not all stored.
    fn first_missing_best_block(
        &self,
        store: &ergo_state::StateBackendKind,
    ) -> StorageResult<Option<[u8; 32]>> {
        let chain = store.chain_state_meta();
        let base = match self.full_chain_fork_point(store)? {
            ForkPoint::Found(height, _) => height,
            ForkPoint::NotForked => chain.best_full_block_height,
            ForkPoint::TooDeep { .. } => return Ok(None),
        };
        let upper = chain.best_header_height.min(
            chain
                .best_full_block_height
                .saturating_add(MAX_BRANCH_LENGTH),
        );
        for height in base + 1..=upper {
            if let Some(id) = store.get_header_id_at_height(height)? {
                if !self.block_sections_available(store, id)? {
                    return Ok(Some(id));
                }
            }
        }
        Ok(None)
    }

    /// The blocks still to download of the stored branch that has the most
    /// work, starts at the applied chain, has more work than it, and contains
    /// none of `missing`. Lowest first; empty when there is none.
    fn heaviest_other_branch(
        &self,
        store: &ergo_state::StateBackendKind,
        missing: &HashSet<[u8; 32]>,
    ) -> StorageResult<Vec<(u32, ExpectedSections)>> {
        let chain = store.chain_state_meta();
        let tip_height = chain.best_full_block_height;
        // Each branch block seen, with its parent and height.
        let mut parents: HashMap<[u8; 32], ([u8; 32], u32)> = HashMap::new();
        let mut applied = HashSet::from([chain.best_full_block_id]);
        let mut base = tip_height;
        let mut base_id = chain.best_full_block_id;
        let mut best_score = num_bigint::BigUint::default();
        // A branch from below the floor could be downloaded but not applied.
        let depth = tip_height
            .saturating_sub(store.reorg_floor()?)
            .min(MAX_BRANCH_DEPTH);
        for step in 0..=depth {
            let Some(meta) = store.get_header_meta(&base_id)? else {
                break;
            };
            if step == 0 {
                best_score = num_bigint::BigUint::from_bytes_be(&meta.cumulative_score);
            }
            if step == depth {
                break;
            }
            base_id = meta.parent_id;
            base -= 1;
            applied.insert(base_id);
        }
        let mut selected = None;
        let mut read = 0;
        'heights: for height in base + 1..=tip_height.saturating_add(MAX_BRANCH_LENGTH) {
            let mut extended = height <= tip_height;
            for id in store.reader_handle().header_ids_at_height_all(height)? {
                if applied.contains(&id) || missing.contains(&id) {
                    continue;
                }
                read += 1;
                if read > MAX_HEADERS_READ {
                    break 'heights;
                }
                let Some(meta) = store.get_header_meta(&id)? else {
                    continue;
                };
                if meta.pow_validity != 1
                    || !(applied.contains(&meta.parent_id) || parents.contains_key(&meta.parent_id))
                    || store.is_invalid(&id)?
                {
                    continue;
                }
                extended = true;
                parents.insert(id, (meta.parent_id, height));
                let score = num_bigint::BigUint::from_bytes_be(&meta.cumulative_score);
                if score > best_score {
                    best_score = score;
                    selected = Some(id);
                }
            }
            if !extended {
                break;
            }
        }
        let mut blocks = Vec::new();
        let mut cursor = selected;
        while let Some((id, (parent, height))) =
            cursor.and_then(|id| parents.get(&id).map(|entry| (id, *entry)))
        {
            if !self.block_sections_available(store, id)? {
                if let Some(expected) = self.expected_sections(store, id)? {
                    blocks.push((height, expected));
                }
            }
            cursor = Some(parent);
        }
        blocks.reverse();
        Ok(blocks)
    }
}
