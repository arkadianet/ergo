//! Digest mode has one synchronous writer. Each verified root and its
//! sections commit together. Only configured boundaries wait for disk.
//! The foreground sync tick supplies the idle flush that the persist
//! worker provides for UTXO nodes.
use super::{DigestStateStore, StateError};
use crate::persist::DeferredCommits;
use std::sync::Arc;

#[derive(Debug, Default)]
pub(super) struct Commits {
    age: Arc<DeferredCommits>,
    ibd: bool,
    interval: u32,
    pending: u32,
    durable_to: u32,
}

impl Commits {
    pub(super) fn due(&self, height: u32) -> bool {
        height <= self.durable_to || self.pending.saturating_add(1) >= self.interval
    }

    pub(super) fn applied(&mut self, durable: bool) {
        if durable {
            self.durable();
        } else {
            self.pending += 1;
        }
    }

    pub(super) fn mark(&self) {
        self.age.mark();
    }

    pub(super) fn durable(&mut self) {
        self.pending = 0;
        self.age.reset_age();
    }

    pub(super) fn rolled_back(&mut self, from: u32) {
        self.durable_to = self.durable_to.max(from);
        self.durable();
    }
}

impl DigestStateStore {
    /// Configure the same recovery bounds as for an archive node.
    /// Zero retains immediate durability. The old mode stays in effect
    /// when establishing the new boundary fails.
    pub fn set_ibd_mode(&mut self, enabled: bool, interval: u32) -> Result<(), StateError> {
        if self.commits.interval > 0 {
            self.flush_digest()?;
        }
        self.commits.interval = interval;
        self.commits.ibd = enabled && interval > 0;
        self.commits
            .age
            .set_tip_blocks(if enabled { 0 } else { interval });
        self.headers.deferred = (interval > 0).then(|| self.commits.age.clone());
        Ok(())
    }

    pub fn ibd_mode(&self) -> bool {
        self.commits.ibd
    }

    /// Bound the time since the first deferred header or block even
    /// if no further blocks arrive.
    pub fn flush_if_due(&mut self) -> Result<(), StateError> {
        if self.commits.age.overdue() {
            self.flush_digest()?;
        }
        Ok(())
    }

    pub(super) fn flush_digest(&mut self) -> Result<(), StateError> {
        self.commits.age.make_durable(&self.db)?;
        self.commits.durable();
        Ok(())
    }

    /// Last height worth requesting while the download buffer is full.
    pub fn section_download_limit(&self) -> u32 {
        self.block_files.download_through(self.height())
    }

    pub(crate) fn receive_block_section(
        &self,
        id: [u8; 32],
        bytes: Vec<u8>,
        kind: u8,
    ) -> Result<Vec<(u8, [u8; 32])>, StateError> {
        self.block_files.receive(
            &self.headers,
            (id, bytes, kind),
            1,
            self.height(),
            || Ok(()),
        )
    }

    pub(crate) fn preserve_side_block(&self, header: &[u8; 32]) -> Result<(), StateError> {
        self.block_files.preserve_side(&self.db, header)
    }

    pub(super) fn visible_section(&self, id: &[u8; 32]) -> Result<Option<Vec<u8>>, StateError> {
        if let Some(bytes) = self.block_files.pending(id) {
            return Ok(Some(bytes));
        }
        self.headers.get_block_section(id)
    }
}
