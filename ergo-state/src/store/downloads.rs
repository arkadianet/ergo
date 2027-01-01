//! Network sections are temporary until validation selects a block or
//! assembly identifies a complete losing candidate.
use super::{sections, StateError, StateStore};
use crate::block_files::Download;

impl StateStore {
    /// Last height worth requesting while the download buffer is full.
    pub fn section_download_limit(&self) -> u32 {
        self.block_files.download_through(self.height())
    }

    pub(crate) fn store_submitted_block(
        &mut self,
        id: &[u8; 32],
        bytes: &[u8],
        meta: &crate::chain::HeaderMeta,
        new_best: Option<(u32, Vec<u8>)>,
        sections: &[crate::SectionRef<'_>],
    ) -> Result<(), StateError> {
        let mut kept = Vec::with_capacity(sections.len());
        for &(section_id, data, kind) in sections {
            if kind != ergo_ser::modifier_id::TYPE_AD_PROOFS
                || self.keeps_ad_proofs(meta.height, data.len())
            {
                kept.push((section_id, data, kind));
            }
        }
        let mut chain = self.chain_state.to_persisted();
        self.headers.store_header_and_sections(
            id,
            bytes,
            meta,
            new_best,
            &mut chain,
            Some(&kept),
        )?;
        self.chain_state.best_header_id = chain.best_header_id;
        self.chain_state.best_header_height = chain.best_header_height;
        self.chain_state.best_header_score = chain.best_header_score;
        for (section_id, _, _) in kept {
            self.block_files.discard(section_id);
        }
        self.note_submission(id);
        Ok(())
    }

    pub(crate) fn receive_block_section(
        &self,
        id: [u8; 32],
        bytes: Vec<u8>,
        kind: u8,
    ) -> Result<Vec<(u8, [u8; 32])>, StateError> {
        self.drain_persist_results()?;
        if !self.keeps_section(&id, bytes.len(), kind)? {
            return Ok(vec![]);
        }
        let height = self.headers.get_section_height(&id)?.unwrap_or(0);
        let sentinel = self.read_minimal_full_block_height()?;
        if sentinel > 1 && height < sentinel {
            return Err(StateError::PrunedSection {
                section_id: hex::encode(id),
                section_height: height,
                sentinel,
            });
        }
        // The coordinator has checked the section's full modifier ID.
        // All three wire types begin with the owning header's ID.
        let Some(header) = bytes.first_chunk::<32>().copied() else {
            return Err(StateError::InvalidPrecondition {
                what: "missing section header ID",
            });
        };
        if !matches!(kind, 102 | 104 | 108) {
            return Err(StateError::InvalidPrecondition {
                what: "invalid downloaded section kind",
            });
        }
        let side = height == 0 || self.headers.get_header_id_at_height(height)? != Some(header);
        let delivery = Download {
            id,
            header,
            height,
            kind,
            side,
            bytes: bytes.into_boxed_slice(),
        };
        self.block_files
            .stage(delivery, self.height(), || self.flush_persist_pipeline())
    }

    /// Preserve all the sections together under their IDs. They can
    /// become durable with the next flush and never enter the applied
    /// frame intervals unless validation actually selects this branch.
    pub(crate) fn preserve_side_block(&self, header: &[u8; 32]) -> Result<(), StateError> {
        let downloads = self.block_files.downloads(header);
        if downloads.is_empty() {
            return Ok(());
        }
        let tx = crate::redb_util::begin_write_light(&self.db)?;
        let batch = match sections::publish(
            &tx,
            Some(&self.block_files),
            downloads.iter().map(|d| d.input()),
            false,
            false,
        ) {
            Err(StateError::PrunedSection { .. }) => {
                // Pruning advanced while this assembly was queued.
                // Nothing at this height is eligible for redelivery.
                self.block_files.published(&downloads);
                return Ok(());
            }
            result => result?,
        };
        tx.commit()?;
        if let Some(batch) = batch {
            batch.committed();
        }
        self.block_files.published(&downloads);
        Ok(())
    }
}
