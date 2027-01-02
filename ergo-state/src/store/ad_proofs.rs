//! Which generated AD proofs a UTXO store keeps, and the removal of those it
//! no longer keeps.
//!
//! A UTXO node validates a block with a proof it generates itself, so a stored
//! proof only serves peers and API clients. The digest store needs downloaded
//! proofs to apply blocks and is not covered here.

use std::time::Instant;

use redb::ReadableDatabase;

use super::section_removal::{self, RETRY_AFTER, SAVE_POSITION_EVERY};
use super::{AdProofsApplyPolicy, SectionRemovalLimits, StateError, StateStore};
use crate::block_files::{AppliedProof, Downloads};
use ergo_ser::modifier_id::TYPE_AD_PROOFS;

/// Scala's default `adProofsSuffixLength`, measured from the best known header.
pub const DEFAULT_AD_PROOFS_SUFFIX_LENGTH: u32 = 114_688;

/// Largest section that fits one P2P `Modifier` message. A larger proof could
/// never be sent to a peer.
pub const MAX_SENDABLE_SECTION_BYTES: usize = 8_194_263;

/// `STATE_META` row: every height below this `u32` (little-endian) was
/// searched for proofs to remove. Absent on a store that never searched.
const AD_PROOFS_REMOVED_BELOW_KEY: &str = "ad_proofs_removed_below_v1";

/// Position of the search, kept in memory between calls.
#[derive(Debug)]
pub(super) struct AdProofRemoval {
    enabled: bool,
    /// Heights below this one have already been searched.
    next: u32,
    saved: u32,
    retry_at: Option<Instant>,
}

impl AdProofRemoval {
    /// Serving needs the persisted boundary even if sweeping is disabled.
    pub(super) fn load(read_txn: &redb::ReadTransaction) -> Result<Self, StateError> {
        let saved = section_removal::saved_position(read_txn, AD_PROOFS_REMOVED_BELOW_KEY)?;
        Ok(Self {
            enabled: false,
            next: saved,
            saved,
            retry_at: None,
        })
    }
}

impl StateStore {
    /// Set how many blocks behind the best known header keep their AD proof
    /// (`[node] ad_proofs_suffix_length`); `None` keeps none.
    ///
    /// `remove_expired` also removes proofs already stored once they leave the
    /// suffix. It is off unless the operator chose a length: removed proofs do
    /// not come back.
    pub fn set_ad_proofs_suffix_length(&mut self, length: Option<u32>, remove_expired: bool) {
        self.ad_proofs_suffix_length = length;
        self.ad_proof_removal.enabled = remove_expired;
    }

    /// First height the background proof-removal pass has not checked yet.
    /// Consumers of stored section sizes must account for the actual sweep,
    /// which can take many ticks to reach the configured retention boundary.
    pub fn ad_proof_scan_position(&self) -> u32 {
        self.ad_proof_removal.next
    }

    /// Lowest height whose AD proof is kept, `None` when none is.
    fn lowest_kept_ad_proof(&self) -> Option<u32> {
        let length = self.ad_proofs_suffix_length?;
        Some(self.chain_state.best_header_height.saturating_sub(length))
    }

    /// First height at which we expect to serve proofs, before applying
    /// the block pruning floor. A wider setting cannot restore swept proofs.
    /// Individual proofs may still be missing or too large to send.
    pub fn ad_proof_serving_floor(&self) -> Option<u32> {
        if self.ad_proofs_apply_policy == AdProofsApplyPolicy::VerifyShipped {
            return Some(self.ad_proof_scan_position());
        }
        self.lowest_kept_ad_proof()
            .map(|low| low.max(self.ad_proof_scan_position()))
    }

    /// Whether this store keeps an AD proof section of `len` bytes for a block
    /// at `height`.
    pub fn keeps_ad_proofs(&self, height: u32, len: usize) -> bool {
        // Blocks are then applied from stored proofs, as on a digest node.
        if self.ad_proofs_apply_policy == AdProofsApplyPolicy::VerifyShipped {
            return true;
        }
        len <= MAX_SENDABLE_SECTION_BYTES
            && self
                .lowest_kept_ad_proof()
                .is_some_and(|lowest| height >= lowest)
    }

    /// Header selection can advance between download and application.
    /// Make the decision once at apply time for both persistence paths.
    pub(super) fn proof_for_publication(
        &self,
        height: u32,
        generated: Option<super::AdProofsRow>,
        downloads: &Downloads,
    ) -> AppliedProof {
        if let Some(row) = generated {
            // finish_checked_proof has already checked the encoded size and suffix.
            return AppliedProof::Generated(row);
        }
        if downloads
            .iter()
            .any(|s| s.kind == TYPE_AD_PROOFS && self.keeps_ad_proofs(height, s.bytes.len()))
        {
            AppliedProof::Downloaded
        } else {
            AppliedProof::Omit
        }
    }

    /// Whether to write a section: everything except an AD proof the store
    /// does not keep. A section of an unknown header is left to the prune
    /// guard.
    pub(super) fn keeps_section(
        &self,
        id: &[u8; 32],
        len: usize,
        section_type: u8,
    ) -> Result<bool, StateError> {
        if section_type != TYPE_AD_PROOFS {
            return Ok(true);
        }
        Ok(match self.headers.get_section_height(id)? {
            Some(height) => self.keeps_ad_proofs(height, len),
            None => true,
        })
    }

    /// Remove stored AD proofs of blocks that left the kept suffix, a few per
    /// call, and return how many were removed. Does nothing unless enabled with
    /// [`Self::set_ad_proofs_suffix_length`].
    ///
    /// Works upward from where the last call stopped, so a large database is
    /// cleaned over many calls and a node at the tip removes about one proof
    /// per block. Nothing waits for it: when it does not run, the proofs stay.
    pub fn remove_expired_ad_proofs(
        &mut self,
        limits: SectionRemovalLimits,
    ) -> Result<usize, StateError> {
        let now = Instant::now();
        if !self.ad_proof_removal.enabled
            || self.ad_proofs_apply_policy == AdProofsApplyPolicy::VerifyShipped
            || self.ad_proof_removal.retry_at.is_some_and(|at| now < at)
        {
            return Ok(0);
        }
        let result = self.remove_expired_ad_proofs_inner(limits, now);
        self.ad_proof_removal.retry_at = result.is_err().then(|| now + RETRY_AFTER);
        result
    }

    fn remove_expired_ad_proofs_inner(
        &mut self,
        limits: SectionRemovalLimits,
        now: Instant,
    ) -> Result<usize, StateError> {
        // The foreground can be ahead of the worker. Only advance the
        // cursor across heights whose sections this snapshot could see.
        let read_txn = self.db.begin_read()?;
        let committed = crate::reader::committed_tip_in(&read_txn)?.map_or(0, |(h, _)| h);
        let applied_end = self
            .chain_state
            .best_full_block_height
            .min(committed)
            .saturating_add(1);
        let end = self
            .lowest_kept_ad_proof()
            .map_or(applied_end, |lowest| lowest.min(applied_end));
        // After a rollback, blocks are applied again at searched heights.
        let start = self.ad_proof_removal.next.min(applied_end);
        if start >= end {
            self.ad_proof_removal.next = start;
            return Ok(0);
        }

        let Some(found) = section_removal::find(
            &self.block_files,
            &read_txn,
            start..end,
            &[TYPE_AD_PROOFS],
            limits,
            now,
        )?
        else {
            return Ok(0);
        };
        drop(read_txn);
        if !found.ids.is_empty()
            || found.next.abs_diff(self.ad_proof_removal.saved) >= SAVE_POSITION_EVERY
        {
            section_removal::remove(
                &self.db,
                &found.ids,
                AD_PROOFS_REMOVED_BELOW_KEY,
                start..found.next,
                true,
            )?;
            self.ad_proof_removal.saved = found.next;
        }
        self.ad_proof_removal.next = found.next;
        if !found.ids.is_empty() {
            tracing::debug!(
                removed = found.ids.len(),
                bytes = found.bytes,
                below = found.next,
                "removed stored AD proofs outside the kept suffix",
            );
        }
        Ok(found.ids.len())
    }
}
