//! The sync executor is the only producer. Each queued persistence job
//! holds the same allocations until its state transaction commits. Until
//! then the foreground can still look up the previous block's extension.
use super::*;
use std::collections::BTreeSet;

pub(crate) const LIMIT: usize = 64 << 20;
/// Charge for the small object and all three tree entries too. In
/// particular a stream of tiny extensions cannot bypass the byte bound.
const OVERHEAD: usize = 512;

#[derive(Debug)]
pub(crate) struct Download {
    pub id: Id,
    pub header: Id,
    pub height: u32,
    pub kind: u8,
    pub bytes: Box<[u8]>,
    pub side: bool,
}

impl Download {
    fn charge(&self) -> usize {
        self.bytes.len() + OVERHEAD
    }

    fn priority(&self) -> (u32, bool, Id) {
        // An unindexed orphan must not displace the next known block.
        (
            if self.height == 0 {
                u32::MAX
            } else {
                self.height
            },
            self.side,
            self.id,
        )
    }

    pub(crate) fn input(&self) -> Input<'_> {
        Input {
            id: self.id,
            height: self.height,
            bytes: &self.bytes,
            kind: self.kind,
        }
    }
}

#[derive(Default)]
pub(crate) struct Waiting {
    by_id: BTreeMap<Id, Arc<Download>>,
    by_header: BTreeMap<(Id, u8), Id>,
    priority: BTreeSet<(u32, bool, Id)>,
    used: usize,
}

impl Waiting {
    fn take(&mut self, id: &Id) -> Option<Arc<Download>> {
        let d = self.by_id.remove(id)?;
        self.used -= d.charge();
        self.by_header.remove(&(d.header, d.kind));
        self.priority.remove(&d.priority());
        Some(d)
    }

    fn add(&mut self, d: Download, limit: usize, tip: u32) -> Vec<(u8, Id)> {
        let mut dropped = Vec::new();
        if self.by_id.contains_key(&d.id) {
            return dropped;
        }
        if d.charge() > limit || self.by_header.contains_key(&(d.header, d.kind)) {
            return vec![(d.kind, d.id)];
        }
        let incoming = d.id;
        let next = (tip.checked_add(1) == Some(d.height) && !d.side).then_some(d.header);
        self.used += d.charge();
        self.by_header.insert((d.header, d.kind), d.id);
        self.priority.insert(d.priority());
        self.by_id.insert(d.id, Arc::new(d));
        while self.used > limit {
            // Never discard a pinned block. The newly inserted item is
            // always eligible, even if every previous block is pinned.
            // Retire obsolete partial branches before future blocks.
            // For equal heights a fork could have changed the best
            // header since admission. Protect the next selected header
            // as a unit, including the section just received.
            let eligible = |id: &Id| {
                let item = &self.by_id[id];
                Arc::strong_count(item) == 1 && Some(item.header) != next
            };
            let id = self
                .priority
                .range(..=(tip, true, [u8::MAX; 32]))
                .chain(self.priority.iter().rev())
                .map(|(_, _, id)| id)
                .find(|&id| eligible(id))
                .copied()
                // Only possible for an oversized block. The caller
                // must still be told to request this delivery again.
                .unwrap_or(incoming);
            let removed = self.take(&id).expect("indexed delivery");
            dropped.push((removed.kind, id));
        }
        dropped
    }
}

pub(crate) type Downloads = Vec<Arc<Download>>;

impl BlockFiles {
    fn waiting(&self) -> std::sync::MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn stage(
        &self,
        d: Download,
        tip: u32,
        drain: impl FnOnce() -> Result<()>,
    ) -> Result<Vec<(u8, Id)>> {
        self.ensure_writable()?;
        let mut w = self.waiting();
        if w.used + d.charge() > LIMIT && w.by_id.values().any(|v| Arc::strong_count(v) > 1) {
            // Back pressure only at the memory limit. Do not hold the
            // queue lock while the writer retires completed jobs.
            drop(w);
            drain()?;
            w = self.waiting();
        }
        Ok(w.add(d, LIMIT, tip))
    }

    pub(crate) fn missing_downloads(&self, ids: &[Id]) -> Vec<Id> {
        let w = self.waiting();
        ids.iter()
            .filter(|id| !w.by_id.contains_key(*id))
            .copied()
            .collect()
    }

    pub(crate) fn pending(&self, id: &Id) -> Option<Vec<u8>> {
        self.waiting().by_id.get(id).map(|d| d.bytes.to_vec())
    }

    pub(crate) fn downloads(&self, header: &Id) -> Downloads {
        let w = self.waiting();
        w.by_header
            .range((*header, 0)..=(*header, u8::MAX))
            .map(|(_, id)| w.by_id[id].clone())
            .collect()
    }

    pub(crate) fn discard(&self, id: &Id) -> bool {
        self.waiting().take(id).is_some()
    }

    pub(crate) fn discard_headers(&self, headers: &[Id]) {
        let mut w = self.waiting();
        for header in headers {
            let ids: Vec<_> = w
                .by_header
                .range((*header, 0)..=(*header, u8::MAX))
                .map(|(_, id)| *id)
                .collect();
            for id in ids {
                w.take(&id);
            }
        }
    }

    pub(crate) fn published(&self, downloads: &Downloads) {
        if downloads.is_empty() {
            return;
        }
        let mut w = self.waiting();
        for d in downloads {
            if w.by_id.get(&d.id).is_some_and(|old| Arc::ptr_eq(old, d)) {
                w.take(&d.id);
            }
        }
    }
}

/// Return the exact delivered bytes, except when application itself
/// generated the proof that the caller elected to keep.
pub(crate) fn applied_inputs<'a>(
    downloads: &'a Downloads,
    proof: Option<&'a crate::store::AdProofsRow>,
    height: u32,
) -> impl Iterator<Item = Input<'a>> {
    use ergo_ser::modifier_id::TYPE_AD_PROOFS;
    downloads
        .iter()
        .filter(move |s| s.kind != TYPE_AD_PROOFS || proof.is_none())
        .map(|s| s.input())
        .chain(proof.map(move |(id, bytes)| Input {
            id: *id,
            bytes,
            kind: TYPE_AD_PROOFS,
            height,
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(height: u8, side: bool) -> Download {
        let id = [height; 32];
        Download {
            id,
            height: height.into(),
            header: id,
            kind: 102,
            bytes: vec![height; 64].into(),
            side,
        }
    }

    #[test]
    fn evicts_distant_blocks_reports_every_id_and_preserves_pinned_jobs() {
        let mut w = Waiting::default();
        let limit = 3 * part(1, false).charge();
        for n in [17, 21, 9] {
            assert!(w.add(part(n, false), limit, 0).is_empty());
        }
        let pinned = w.by_id[&[21; 32]].clone();
        assert_eq!(w.add(part(1, false), limit, 0), [(102, [17; 32])]);
        assert_eq!(w.add(part(40, false), limit, 0), [(102, [40; 32])]);
        assert_eq!(w.used, limit);
        drop(pinned);
        assert_eq!(w.add(part(2, false), limit, 0), [(102, [21; 32])]);
        let mut next = part(3, false);
        next.bytes = vec![0; 800].into();
        assert_eq!(w.add(next, limit, 0), [(102, [9; 32]), (102, [3; 32])]);
        assert_eq!(w.by_id.len(), 2);
        assert_eq!(w.by_header.len(), 2);
        assert_eq!(w.priority.len(), 2);
        assert!(w.used <= limit);
    }

    #[test]
    fn old_heights_cannot_crowd_out_the_next_block() {
        let mut w = Waiting::default();
        let limit = part(1, false).charge() * 8;
        for h in 1..=8 {
            assert!(w.add(part(h, false), limit, 0).is_empty());
        }
        assert_eq!(w.add(part(11, false), limit, 10), [(102, [1; 32])]);
        assert!(w.by_id.contains_key(&[11; 32]));
        // Start a fork at the same height. An older delivery may
        // still have been marked as canonical when it arrived.
        let mut replacement = part(200, false);
        replacement.height = 11;
        for h in 2..=8 {
            w.take(&[h; 32]);
        }
        let one = part(1, false).charge();
        assert_eq!(w.add(replacement, one, 10), [(102, [11; 32])]);
        assert!(w.by_id.contains_key(&[200; 32]));
    }
}
