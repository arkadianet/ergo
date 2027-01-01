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
    pressure: Option<Pressure>,
}

struct Pressure {
    tip: u32,
    through: u32,
    resume_at: usize,
}

impl Waiting {
    fn through(&self, tip: u32) -> u32 {
        self.pressure
            .as_ref()
            .filter(|p| p.tip == tip && self.used > p.resume_at)
            .map_or(u32::MAX, |p| p.through)
    }

    fn take(&mut self, id: &Id) -> Option<Arc<Download>> {
        let d = self.by_id.remove(id)?;
        self.used -= d.charge();
        if self
            .pressure
            .as_ref()
            .is_some_and(|p| self.used <= p.resume_at)
        {
            self.pressure = None;
        }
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
        let selected =
            (!d.side && d.height != 0 && d.height <= tip.saturating_add(1)).then_some(d.header);
        self.used += d.charge();
        self.by_header.insert((d.header, d.kind), d.id);
        self.priority.insert(d.priority());
        self.by_id.insert(d.id, Arc::new(d));
        let mut through = self.through(tip);
        let mut resume_at = limit;
        while self.used > limit {
            // Never discard a pinned block. The newly inserted item is
            // always eligible, even if every previous block is pinned.
            // Only a side delivery below the tip is disposable by age.
            // The selected chain can replace an entire suffix below the
            // applied tip. Retain its earliest blocks ahead of distant
            // downloads and protect the incoming header as one unit.
            let eligible = |id: &Id| {
                let item = &self.by_id[id];
                Arc::strong_count(item) == 1 && Some(item.header) != selected
            };
            let id = self
                .priority
                .range(..=(tip, true, [u8::MAX; 32]))
                .filter(|(_, side, _)| *side)
                .chain(self.priority.iter().rev())
                .map(|(_, _, id)| id)
                .find(|&id| eligible(id))
                .copied()
                // Only possible for an oversized block. The caller
                // must still be told to request this delivery again.
                .unwrap_or(incoming);
            let removed = self.take(&id).expect("indexed delivery");
            if removed.height != 0 {
                // Replacement blocks and the next block can release the
                // pressure. Never put those behind the request boundary.
                through = through.min(removed.height.saturating_sub(1).max(tip.saturating_add(1)));
                resume_at = resume_at.min(limit - removed.charge());
            }
            dropped.push((removed.kind, id));
        }
        if self.used > resume_at {
            self.pressure = Some(Pressure {
                tip,
                through,
                resume_at,
            });
        }
        dropped
    }
}

pub(crate) type Downloads = Vec<Arc<Download>>;

impl BlockFiles {
    pub(crate) fn download_through(&self, tip: u32) -> u32 {
        self.waiting().through(tip)
    }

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

    // Copy only the requested data. A retained Arc would pin a download
    // against eviction while a client is reading from the database.
    pub(crate) fn pending_value<T>(
        &self,
        id: &Id,
        read: impl FnOnce(&Download) -> T,
    ) -> Option<(u32, T)> {
        self.waiting().by_id.get(id).map(|d| (d.height, read(d)))
    }

    pub(crate) fn pending(&self, id: &Id) -> Option<Vec<u8>> {
        self.pending_value(id, |d| d.bytes.to_vec())
            .map(|(_, bytes)| bytes)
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

/// An absent generated proof can mean either that the node needs the
/// downloaded proof (digest mode), or that no proof should be retained.
pub(crate) enum AppliedProof {
    Generated(crate::store::AdProofsRow),
    Downloaded,
    Omit,
}

/// Preserve all downloads until commit, including those left out of
/// publication. The writer releases the entire batch together afterwards.
pub(crate) fn applied_inputs<'a>(
    downloads: &'a Downloads,
    proof: &'a AppliedProof,
    height: u32,
) -> impl Iterator<Item = Input<'a>> {
    use ergo_ser::modifier_id::TYPE_AD_PROOFS;
    let generated = match proof {
        AppliedProof::Generated(row) => Some(row),
        AppliedProof::Downloaded | AppliedProof::Omit => None,
    };
    downloads
        .iter()
        .filter(move |s| s.kind != TYPE_AD_PROOFS || matches!(proof, AppliedProof::Downloaded))
        .map(|s| s.input())
        .chain(generated.map(move |(id, bytes)| Input {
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
    fn a_late_replacement_survives_a_full_window_of_future_sections() {
        let mut w = Waiting::default();
        let limit = part(1, false).charge() * 4;
        for h in 11..=14 {
            assert!(w.add(part(h, false), limit, 10).is_empty());
        }
        assert_eq!(w.add(part(10, false), limit, 10), [(102, [14; 32])]);
        assert_eq!(w.add(part(9, false), limit, 10), [(102, [13; 32])]);
        let mut extension = part(15, false);
        extension.header = [10; 32];
        extension.height = 10;
        extension.kind = 108;
        assert_eq!(w.add(extension, limit, 10), [(102, [12; 32])]);
        for n in [9, 10, 11, 15] {
            assert!(w.by_id.contains_key(&[n; 32]));
        }
        assert_eq!(w.used, limit);
    }

    #[test]
    fn an_eviction_narrows_requests_until_room_or_a_new_tip() {
        let mut w = Waiting::default();
        let limit = 3 * part(1, false).charge();
        for h in 11..=13 {
            w.add(part(h, false), limit, 10);
        }
        assert_eq!(w.through(10), u32::MAX);
        assert_eq!(w.add(part(14, false), limit, 10), [(102, [14; 32])]);
        assert_eq!(w.through(10), 13);
        assert_eq!(w.through(11), u32::MAX);
        w.add(part(10, false), limit, 10);
        assert_eq!(w.through(10), 12);
        w.take(&[10; 32]);
        assert_eq!(w.through(10), u32::MAX);
        w.add(part(9, false), limit, 10);
        w.add(part(8, false), limit, 10);
        w.add(part(7, false), limit, 10);
        assert_eq!(w.through(10), 11);
    }

    #[test]
    fn obsolete_side_branches_cannot_crowd_out_the_next_block() {
        let mut w = Waiting::default();
        let limit = part(1, false).charge() * 8;
        for h in 1..=8 {
            assert!(w.add(part(h, true), limit, 0).is_empty());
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
