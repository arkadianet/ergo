//! Removal of block sections that an earlier version left below the pruning
//! floor.
//!
//! The floor moves by a whole voting epoch at a time. Releases before 0.18.0
//! then removed the sections of one height only; the others stay out of reach
//! below the floor and take up disk space.

use std::time::Instant;

use ergo_ser::modifier_id::{TYPE_AD_PROOFS, TYPE_BLOCK_TRANSACTIONS, TYPE_EXTENSION};
use redb::ReadableDatabase;

use super::section_removal::{self, SectionRemovalLimits, RETRY_AFTER, SAVE_POSITION_EVERY};
use super::{StateError, StateStore};

const ALL_TYPES: [u8; 3] = [TYPE_AD_PROOFS, TYPE_BLOCK_TRANSACTIONS, TYPE_EXTENSION];

/// `STATE_META` row: every height below this `u32` (little-endian) was
/// searched. Absent on a store that never searched.
const PRUNED_BELOW_KEY: &str = "pruned_sections_removed_below_v1";

/// Position of the search, kept in memory between calls.
#[derive(Debug, Default)]
pub(super) struct PrunedRemoval {
    /// Heights below are done; `None` until the saved position was read.
    next: Option<u32>,
    saved: u32,
    /// The store holds the first block: it was a full archive before it was
    /// pruned, and those blocks stay.
    keeps_history: bool,
    retry_at: Option<Instant>,
}

impl StateStore {
    /// Remove stored sections below the pruning floor, a few per call, and
    /// return how many were removed. Does nothing on a store that is not
    /// pruned, or that was a full archive before.
    ///
    /// Works upward from where the last call stopped, like
    /// [`Self::remove_expired_ad_proofs`].
    pub fn remove_pruned_sections(
        &mut self,
        limits: SectionRemovalLimits,
    ) -> Result<usize, StateError> {
        let now = Instant::now();
        if self.blocks_to_keep <= 0
            || self.pruned_removal.keeps_history
            || self.pruned_removal.retry_at.is_some_and(|at| now < at)
        {
            return Ok(0);
        }
        let result = self.remove_pruned_sections_inner(limits, now);
        self.pruned_removal.retry_at = result.is_err().then(|| now + RETRY_AFTER);
        result
    }

    fn remove_pruned_sections_inner(
        &mut self,
        limits: SectionRemovalLimits,
        now: Instant,
    ) -> Result<usize, StateError> {
        let floor = self.read_minimal_full_block_height()?;
        let read_txn = self.db.begin_read()?;
        let start = match self.pruned_removal.next {
            Some(next) => next,
            None => {
                let saved = section_removal::saved_position(&read_txn, PRUNED_BELOW_KEY)?;
                self.pruned_removal.saved = saved;
                if saved == 1 {
                    let first = section_removal::find(
                        &self.block_files,
                        &read_txn,
                        1..2,
                        &ALL_TYPES,
                        limits,
                        now,
                    )?;
                    if first.is_some_and(|first| !first.ids.is_empty()) {
                        self.pruned_removal.keeps_history = floor > 1;
                        return Ok(0);
                    }
                }
                saved
            }
        };
        self.pruned_removal.next = Some(start);
        if start >= floor {
            return Ok(0);
        }
        let Some(found) = section_removal::find(
            &self.block_files,
            &read_txn,
            start..floor,
            &ALL_TYPES,
            limits,
            now,
        )?
        else {
            return Ok(0);
        };
        drop(read_txn);
        if !found.ids.is_empty()
            || found.next.abs_diff(self.pruned_removal.saved) >= SAVE_POSITION_EVERY
        {
            section_removal::remove(
                &self.db,
                &found.ids,
                PRUNED_BELOW_KEY,
                start..found.next,
                false,
            )?;
            self.pruned_removal.saved = found.next;
        }
        self.pruned_removal.next = Some(found.next);
        if !found.ids.is_empty() {
            tracing::debug!(
                removed = found.ids.len(),
                bytes = found.bytes,
                below = found.next,
                "removed stored sections below the pruning floor",
            );
        }
        Ok(found.ids.len())
    }
}

#[cfg(test)]
#[path = "pruned_sections_tests.rs"]
mod tests;
