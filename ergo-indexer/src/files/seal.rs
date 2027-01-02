//! Single-writer publication over the immutable file store. A merge reads
//! only its own generation and builds one private file. The follower
//! checks both inputs again before installing the result.
use super::{invalid, merge, spill::Spill, Applied, Id, Layer, Live, Tip, Window};
use ergo_storage::{
    fs,
    index::{
        run::{PointReader, Run, RunWriter},
        Anchor, Descriptor, DirectoryWriter, Generation, Manifest, Span, Store, GROUP,
    },
};
use std::{
    io::Result,
    path::{Path, PathBuf},
    sync::Arc,
};

const MERGE_TEMP: u64 = 5;
const RUN_TEMP: u64 = 4;

/// The run handles and their generation remain pinned together. The
/// directory files are opened lazily, one per group of heights.
pub struct Prefix {
    pub(super) runs: Vec<Run>,
    generation: Option<Arc<Generation>>,
}

impl Prefix {
    fn open(generation: Option<Arc<Generation>>) -> Result<Self> {
        let mut runs = Vec::new();
        if let Some(g) = &generation {
            for &d in g.manifest().runs() {
                runs.push(Run::open(g.read(d)?)?);
            }
        }
        Ok(Self { runs, generation })
    }

    pub fn generation(&self) -> Option<&Generation> {
        self.generation.as_deref()
    }

    pub fn tip(&self) -> Tip {
        self.generation().map_or_else(Tip::default, |g| {
            let m = g.manifest();
            Tip {
                anchor: m.anchor,
                next_tx: m.next_tx,
                next_box: m.next_box,
            }
        })
    }

    fn successor(&self, tip: Tip) -> Result<Manifest> {
        let previous = self.generation().map(Generation::manifest);
        Ok(Manifest {
            generation: previous
                .map_or(0, |p| p.generation)
                .checked_add(1)
                .ok_or_else(|| invalid("index generation overflow"))?,
            anchor: tip.anchor,
            next_tx: tip.next_tx,
            next_box: tip.next_box,
            files: previous.map_or_else(Vec::new, |p| p.files.clone()),
        })
    }
}

impl Live for Prefix {
    fn live(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        for run in self.runs.iter().rev() {
            if let Some(row) = run.get(key)? {
                return Ok(row.value);
            }
        }
        Ok(None)
    }
}

// Never retain hints between blocks or across manifest changes.
struct BlockReads<'a> {
    prefix: &'a Prefix,
    readers: std::cell::RefCell<Vec<PointReader<'a>>>,
}

impl Live for BlockReads<'_> {
    fn live(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut readers = self.readers.borrow_mut();
        // A fully merged index has at most one run per height bit.
        // If merges lag, keep scratch space bounded and look up older
        // runs directly. Touch only the runs this block actually needs.
        for (i, run) in self.prefix.runs.iter().rev().enumerate() {
            let row = if i < u32::BITS as usize {
                if i == readers.len() {
                    readers.push(run.point_reader());
                }
                readers[i].get(key)?
            } else {
                run.get(key)?
            };
            if let Some(row) = row {
                return Ok(row.value);
            }
        }
        Ok(None)
    }
}

/// One request holds this exact prefix and layer list throughout.
#[derive(Clone)]
pub struct View {
    pub(super) prefix: Arc<Prefix>,
    pub(super) layers: Vec<Arc<Layer>>,
    pub(super) spill: Option<Arc<Spill>>,
}

impl View {
    /// Reconstruct just the unsealed part needed for offline revalidation.
    /// Never advance a manifest, repair a file or announce an event here.
    pub fn offline(
        dir: &Path,
        chain: &impl super::Snapshot,
        through: u32,
        genesis: &[Id],
        memory: usize,
        mut interrupted: impl FnMut() -> bool,
    ) -> Result<Self> {
        if through > chain.durable().height {
            return Err(invalid("offline range extends beyond durable state"));
        }
        let generation = Store::open_offline(dir, chain.durable(), |h| chain.applied(h))?;
        let prefix = Arc::new(Prefix::open(generation)?);
        let mut window = Window::new(prefix.tip(), memory);
        while window.tip().anchor.height < through {
            if interrupted() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "offline index replay interrupted",
                ));
            }
            let height = window.tip().anchor.height + 1;
            let head = chain
                .applied(height)?
                .ok_or_else(|| invalid("missing offline applied header"))?;
            let expected = Anchor { height, head };
            let block = chain.block(expected)?;
            window.apply(&*prefix, genesis, block.source())?;
            if window.tip().anchor != expected {
                return Err(invalid("offline replay left the applied branch"));
            }
        }
        Ok(Self {
            prefix,
            spill: window.spill.clone(),
            layers: window.layers().iter().cloned().collect(),
        })
    }

    pub fn tip(&self) -> Tip {
        self.layers.last().map_or_else(
            || {
                self.spill
                    .as_ref()
                    .map_or_else(|| self.prefix.tip(), |s| s.tip())
            },
            |b| b.tip,
        )
    }

    pub fn prefix(&self) -> &Prefix {
        &self.prefix
    }

    /// Resident tail, after any private file-backed layers.
    pub fn layers(&self) -> &[Arc<Layer>] {
        &self.layers
    }
}

impl Live for View {
    fn live(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        for layer in self.layers.iter().rev() {
            if let Some(value) = layer.live.get(key) {
                return Ok(value.clone());
            }
        }
        if let Some(spill) = &self.spill {
            if let Some(v) = spill.latest(key)? {
                return Ok(v);
            }
        }
        self.prefix.live(key)
    }
}

/// Pending memory is bounded independently of the state writer. Only
/// the follower needs mutable access to this handle.
pub struct Index {
    files: Store,
    prefix: Arc<Prefix>,
    window: Window,
    merge_slot: Arc<()>,
}

impl Index {
    pub fn open(
        dir: &Path,
        durable: Anchor,
        memory: usize,
        applied: impl FnMut(u32) -> Result<Option<Id>>,
    ) -> Result<Self> {
        let files = Store::open(dir, durable, applied)?;
        let prefix = Arc::new(Prefix::open(files.current())?);
        let window = Window::new(prefix.tip(), memory).in_dir(dir);
        Ok(Self {
            files,
            prefix,
            window,
            merge_slot: Arc::new(()),
        })
    }

    pub fn view(&self) -> View {
        View {
            prefix: self.prefix.clone(),
            spill: self.window.spill.clone(),
            layers: self.window.layers().iter().cloned().collect(),
        }
    }

    pub fn window(&self) -> &Window {
        &self.window
    }

    pub(super) fn lower_memory_limit(&mut self, bytes: usize) -> Result<bool> {
        self.window.lower_memory_limit(bytes)
    }

    pub fn apply(&mut self, genesis: &[Id], source: Applied<'_>) -> Result<()> {
        self.ready()?;
        self.window.apply(
            &BlockReads {
                prefix: &self.prefix,
                readers: Default::default(),
            },
            genesis,
            source,
        )
    }

    pub fn rollback(&mut self, anchor: Anchor) -> Result<()> {
        self.ready()?;
        self.window.rollback(anchor)
    }

    pub fn collect(&mut self) -> Result<()> {
        self.files.collect()
    }

    /// Return whether the current window needs to be republished.
    pub(super) fn recover_spills(
        &mut self,
        snapshot: &impl super::Snapshot,
        genesis: &[Id],
        retract: Option<&mut View>,
    ) -> Result<bool> {
        let dir = self.window.dir.as_deref();
        let replaced = Spill::recover(
            &mut self.window.spill,
            dir,
            &*self.prefix,
            snapshot,
            genesis,
        )?;
        if let Some(view) = retract {
            Spill::recover(&mut view.spill, dir, &*view.prefix, snapshot, genesis)?;
        }
        Ok(replaced)
    }

    fn ready(&self) -> Result<()> {
        if self.files.pending().is_some() || self.needs_refresh() {
            return Err(invalid("index publication needs recovery"));
        }
        Ok(())
    }

    fn needs_refresh(&self) -> bool {
        match (self.files.current(), self.prefix.generation.as_ref()) {
            (None, None) => false,
            (Some(a), Some(b)) => !Arc::ptr_eq(&a, b),
            _ => true,
        }
    }

    fn refresh(&mut self) -> Result<()> {
        let prefix = Arc::new(Prefix::open(self.files.current())?);
        self.window.sealed(prefix.tip())?;
        self.prefix = prefix;
        Ok(())
    }

    /// Retry only the same manifest if one copy may already name it.
    /// Otherwise abandon private files so a disk-full retry can make room.
    pub fn recover(
        &mut self,
        durable: Anchor,
        keep: u32,
        applied: impl FnMut(u32) -> Result<Option<Id>>,
    ) -> Result<()> {
        if let Some(m) = self.files.pending().cloned() {
            // A reader may have released a retired run since the disk
            // filled. Keep everything named by either manifest.
            self.files.collect()?;
            self.files.publish(m, durable, keep, applied)?;
        }
        if self.needs_refresh() {
            self.refresh()?;
        }
        self.files.abandon()
    }

    /// Seal one aligned span, with at most four complete directories. A
    /// catch-up call may batch groups. At the tip a single group suffices.
    /// The writer validates the durable ID again at publication.
    pub fn seal(
        &mut self,
        durable: Anchor,
        keep: u32,
        batch: bool,
        mut applied: impl FnMut(u32) -> Result<Option<Id>>,
    ) -> Result<u32> {
        self.ready()?;
        let base = self.window.base().anchor.height;
        let end = self
            .window
            .tip()
            .anchor
            .height
            .min(durable.height.saturating_sub(keep));
        let eligible = end.saturating_sub(base);
        let Some(count) = [GROUP * 4, GROUP * 2, GROUP]
            .into_iter()
            .find(|&n| (batch || n == GROUP) && eligible >= n && base.is_multiple_of(n))
        else {
            return Ok(0);
        };
        let tip = self
            .window
            .at(base + count)
            .ok_or_else(|| invalid("missing index layer"))?;
        let mut m = self.prefix.successor(tip)?;
        m.check_anchor(durable, keep, &mut applied)?;
        // A seal may end inside the spill or cross into resident layers.
        // Keep both sources intact until the manifest has been published.
        let spill = self.window.spill.as_deref();
        let resident_base = self.window.resident_base().anchor.height;
        let layers = self.window.layers();
        let n = m.directories().len();
        let mut span = None;
        for i in 0..(count / GROUP) as usize {
            let before = base + i as u32 * GROUP;
            let end = before + GROUP;
            let part = combined(&self.window, before, end)?;
            span = Some(match span {
                None => part,
                Some(previous) => Span::join(previous, part)?,
            });
            let slot = i as u64;
            let path = Temporary(self.files.temporary(slot));
            let mut writer = DirectoryWriter::create(&path.0, part)?;
            for height in before + 1..=end {
                if let Some(spill) = spill.filter(|_| height <= resident_base) {
                    writer.push(&spill.located(height)?.block)?;
                } else {
                    writer.push(&layers[(height - resident_base - 1) as usize].block)?;
                }
            }
            let d = writer.finish()?;
            self.files.install(slot, d)?;
            m.files.insert(n + i, d);
        }
        let path = Temporary(self.files.temporary(RUN_TEMP));
        let mut run = RunWriter::create(&path.0, span.ok_or_else(|| invalid("empty seal"))?)?;
        if let Some(spill) = spill {
            let end = base + count;
            let rows = spill.changes(end)?;
            if end <= resident_base {
                merge::spilled(&mut run, rows, std::iter::empty(), base == 0)?;
            } else {
                let tail = layers.iter().take((end - resident_base) as usize);
                merge::spilled(
                    &mut run,
                    rows,
                    merge::ordered(tail.map(Arc::as_ref)),
                    base == 0,
                )?;
            }
        } else {
            let tail = layers.iter().take(count as usize);
            merge::layers(&mut run, tail.map(Arc::as_ref), base == 0)?;
        }
        let descriptor = run.finish()?;
        self.files.install(RUN_TEMP, descriptor)?;
        m.files.push(descriptor);
        self.files.publish(m, durable, keep, applied)?;
        self.refresh()?;
        Ok(count)
    }

    /// Supply a job for the follower's merge worker. Only one can hold
    /// the staging slot. Dropping the job releases both the pin and slot.
    pub fn next_merge(&mut self) -> Result<Option<Merge>> {
        self.ready()?;
        if Arc::strong_count(&self.merge_slot) != 1 {
            return Ok(None);
        }
        let Some(g) = self.prefix.generation() else {
            return Ok(None);
        };
        let runs = g.manifest().runs();
        for (i, pair) in runs.windows(2).enumerate().rev() {
            let [a, b] = [pair[0], pair[1]];
            let width = a.last - a.first + 1;
            if width == b.last - b.first + 1
                && (a.first - 1).is_multiple_of(width.saturating_mul(2))
            {
                return Ok(Some(Merge {
                    tmp: Temporary(self.files.temporary(MERGE_TEMP)),
                    slot: self.merge_slot.clone(),
                    prefix: self.prefix.clone(),
                    index: i,
                    pair: [a, b],
                }));
            }
        }
        Ok(None)
    }

    /// An intervening seal can only append runs. Never replace a
    /// different interval, even if a worker returned a stale result.
    pub fn publish_merge(
        &mut self,
        ready: Merged,
        durable: Anchor,
        keep: u32,
        applied: impl FnMut(u32) -> Result<Option<Id>>,
    ) -> Result<()> {
        self.ready()?;
        let job = &ready.job;
        let mut m = self.prefix.successor(self.prefix.tip())?;
        if !Arc::ptr_eq(&job.slot, &self.merge_slot)
            || m.runs().get(job.index..job.index + 2) != Some(&job.pair)
        {
            return Err(invalid("merge no longer matches the index"));
        }
        self.files.install(MERGE_TEMP, ready.merged)?;
        let i = m.directories().len() + job.index;
        m.files.splice(i..i + 2, [ready.merged]);
        self.files.publish(m, durable, keep, applied)?;
        self.refresh()
    }
}

fn combined(window: &Window, before: u32, end: u32) -> Result<Span> {
    let missing = || invalid("missing directory boundary");
    let a = window.at(before).ok_or_else(missing)?;
    let b = window.at(end).ok_or_else(missing)?;
    Ok(Span {
        first: before + 1,
        last: end,
        head: b.anchor.head,
        first_tx: a.next_tx,
        tx_count: b.next_tx.checked_sub(a.next_tx).ok_or_else(missing)?,
        first_box: a.next_box,
        box_count: b.next_box.checked_sub(a.next_box).ok_or_else(missing)?,
    })
}

/// Only these private staging paths may be removed on failure. Installed
/// files have already been renamed to content-addressed names.
struct Temporary(PathBuf);

impl Drop for Temporary {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_file(&self.0) {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(%e,"failed to discard a private index build");
            }
        }
    }
}

pub struct Merge {
    tmp: Temporary,
    slot: Arc<()>,
    prefix: Arc<Prefix>,
    index: usize,
    pair: [Descriptor; 2],
}

pub struct Merged {
    job: Merge,
    merged: Descriptor,
}

impl Merge {
    // Both inputs remain readable until publication and can stay pinned
    // afterwards. Budget their combined protected length for the output.
    pub(super) fn input_bytes(&self) -> u64 {
        self.pair.iter().map(|r| r.seal.file_len()).sum()
    }

    pub fn build(self) -> Result<Merged> {
        self.build_while(|| false)
    }

    pub(super) fn build_while(self, cancelled: impl Fn() -> bool) -> Result<Merged> {
        let left = &self.prefix.runs[self.index];
        let right = &self.prefix.runs[self.index + 1];
        let span = left.header().span.join(right.header().span)?;
        let mut run = RunWriter::create(&self.tmp.0, span)?;
        merge::runs(&mut run, left, right, cancelled)?;
        let merged = run.finish()?;
        Ok(Merged { job: self, merged })
    }
}

#[test]
fn block_reads_still_search_older_runs_when_merges_are_behind() -> Result<()> {
    use ergo_storage::index::Reader;
    let dir = tempfile::tempdir()?;
    let mut prefix = Prefix::open(None)?;
    for i in 0..=u32::BITS {
        let path = dir.path().join(i.to_string());
        let span = Span {
            first: i + 1,
            last: i + 1,
            head: [i as u8; 32],
            first_tx: i.into(),
            first_box: i.into(),
            tx_count: 1,
            box_count: 1,
        };
        let mut writer = RunWriter::create(&path, span)?;
        if i == 0 {
            writer.push(b"old", Some(b"value"))?;
            writer.push(b"spent", Some(b"hidden"))?;
        } else if i == u32::BITS {
            writer.push(b"spent", None)?;
        }
        let desc = writer.finish()?;
        prefix.runs.push(Run::open(Reader::from_file(
            std::fs::File::open(path)?,
            desc,
        )?)?);
    }
    let reads = BlockReads {
        prefix: &prefix,
        readers: Default::default(),
    };
    assert_eq!(reads.live(b"spent")?, None);
    assert_eq!(reads.readers.borrow().len(), 1);
    assert_eq!(reads.live(b"old")?, Some(b"value".to_vec()));
    assert_eq!(reads.live(b"absent")?, None);
    assert_eq!(reads.readers.borrow().len(), u32::BITS as usize);
    assert_eq!(reads.live(b"spent")?, None);
    Ok(())
}
