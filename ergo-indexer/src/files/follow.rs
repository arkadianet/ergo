//! Follow one pinned applied branch at a time. Only the writer publishes
//! manifests. A single merge worker reads immutable runs in the background.
use super::{invalid, Anchor, Chain, Feed, Id, Index, Merged, Snapshot, View};
use ergo_state::reader::ChainStoreReader;
use ergo_storage::{hash, index::GROUP};
use std::{
    io::{Error, Result},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, RwLock,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[derive(Default)]
struct Published {
    height: u32,
    view: Option<Arc<View>>,
}

/// The only object readers share with the writer. Never hold the lock
/// during a state lookup, file access or response construction.
#[derive(Default, Clone)]
pub struct Publication(Arc<RwLock<Published>>);

impl Publication {
    pub fn height(&self) -> u32 {
        self.0.read().unwrap_or_else(|e| e.into_inner()).height
    }

    /// A small lag is allowed only on this exact applied branch. Mining
    /// and offline users can require zero lag.
    pub fn pin(&self, chain: &impl Snapshot, lag: u32) -> Result<Option<Arc<View>>> {
        let Some(view) = self
            .0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .view
            .clone()
        else {
            return Ok(None);
        };
        let at = view.tip().anchor;
        if chain.tip().height.saturating_sub(at.height) > lag || !chain.contains(at)? {
            return Ok(None);
        }
        Ok(Some(view))
    }

    pub(super) fn available(&self) -> bool {
        self.0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .view
            .is_some()
    }

    pub(super) fn replace(&self, height: u32, view: Option<View>) {
        let next = Published {
            height,
            view: view.map(Arc::new),
        };
        let old = std::mem::replace(
            &mut *self.0.write().unwrap_or_else(|e| e.into_inner()),
            next,
        );
        drop(old);
    }
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct Step {
    pub applied: u32,
    pub rolled_back: u32,
    pub sealed: u32,
    pub merged: bool,
    pub caught_up: bool,
}

// Resolve these before following a new branch or advancing another
// block. A pinned view lets us reverse a deep fork one block at a time.
enum PendingEvent {
    UndoApply(Anchor),
    Retract(View),
}

pub struct Follower {
    index: Index,
    genesis: Vec<Id>,
    keep: u32,
    feed: Feed,
    pub(super) publication: Publication,
    merge: Option<JoinHandle<Result<Option<Merged>>>>,
    check_space: Arc<dyn Fn(u64) -> Result<()> + Send + Sync>,
    merge_paused: bool,
    failed_trim: Option<(Anchor, Instant)>,
    stop: Arc<AtomicBool>,
    retry: bool,
    ready: bool,
    events: Option<super::changes::Observations>,
    pending_event: Option<PendingEvent>,
}

impl Follower {
    pub fn open(
        dir: &Path,
        snapshot: &impl Snapshot,
        genesis: Vec<Id>,
        keep: u32,
        memory: usize,
        feed: Feed,
    ) -> Result<Self> {
        let index = Index::open(dir, snapshot.durable(), memory, |h| snapshot.applied(h))?;
        let publication = Publication::default();
        publication.replace(index.window().base().anchor.height, None);
        Ok(Self {
            index,
            genesis,
            keep,
            feed,
            publication,
            merge: None,
            check_space: Arc::new(|_| Ok(())),
            merge_paused: false,
            failed_trim: None,
            stop: Arc::default(),
            retry: false,
            ready: false,
            events: None,
            pending_event: None,
        })
    }

    pub(super) fn with_space_check(
        mut self,
        check: impl Fn(u64) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.check_space = Arc::new(check);
        self
    }

    fn room_for_writes(&mut self) -> Result<()> {
        if (self.check_space)(0).is_err() {
            // Pins may have been released since the last seal. Reclaim
            // retired inputs before waiting for more external space.
            self.index.collect()?;
            (self.check_space)(0)?;
        }
        Ok(())
    }

    /// Suppress the entire restart backlog, even when it is near the
    /// network tip. The observer additionally decides what is recent.
    pub fn with_observer(
        mut self,
        observer: Arc<dyn crate::IndexerObserver>,
        already_applied: u32,
    ) -> Self {
        self.events = Some(super::changes::Observations::new(observer, already_applied));
        self
    }

    pub fn publication(&self) -> Publication {
        self.publication.clone()
    }

    pub fn sealed(&self) -> Anchor {
        self.index.window().base().anchor
    }

    pub fn tip(&self) -> Anchor {
        self.index.window().tip().anchor
    }

    pub fn memory(&self) -> usize {
        self.index.window().memory()
    }

    /// Refresh matching durable state after a partial publication. All
    /// errors leave the node free to continue and hide an incomplete view.
    pub fn step(&mut self, snapshot: &impl Snapshot, budget: u32) -> Result<Step> {
        match self.advance(snapshot, budget) {
            Ok(report) => Ok(report),
            Err(e) => {
                self.publication.replace(self.tip().height, None);
                self.ready = false;
                self.retry = true;
                Err(e)
            }
        }
    }

    fn finish_event(&mut self, snapshot: &impl Snapshot) -> Result<()> {
        match &self.pending_event {
            None => return Ok(()),
            Some(PendingEvent::UndoApply(parent)) => self.index.rollback(*parent)?,
            Some(PendingEvent::Retract(view)) => {
                let fork = self.tip();
                if let Some(events) = &mut self.events {
                    events.rollback(snapshot, view, fork, &self.genesis)?;
                }
            }
        }
        self.pending_event = None;
        Ok(())
    }

    fn advance(&mut self, snapshot: &impl Snapshot, budget: u32) -> Result<Step> {
        let durable = snapshot.durable();
        if !snapshot.contains(durable)? || !snapshot.contains(snapshot.tip())? {
            return Err(invalid("index snapshot disagrees with applied chain"));
        }
        if self.retry {
            let retract = match &mut self.pending_event {
                Some(PendingEvent::Retract(view)) => Some(view),
                _ => None,
            };
            self.index
                .recover_spills(snapshot, &self.genesis, retract)?;
            self.index
                .recover(durable, self.keep, |h| snapshot.applied(h))?;
            self.finish_event(snapshot)?;
            self.retry = false;
        }
        let mut report = Step::default();
        if !snapshot.contains(self.sealed())? {
            return Err(invalid("rollback exceeds retained index layers"));
        }
        let prior = self.tip();
        if !snapshot.contains(prior)? {
            let mut height = prior.height.min(snapshot.tip().height);
            loop {
                let candidate = self
                    .index
                    .window()
                    .at(height)
                    .ok_or_else(|| invalid("missing rollback layer"))?
                    .anchor;
                if snapshot.contains(candidate)? {
                    let prior_view = self.events.as_ref().map(|_| self.index.view());
                    self.index.rollback(candidate)?;
                    if let Some(view) = prior_view {
                        self.pending_event = Some(PendingEvent::Retract(view));
                        self.finish_event(snapshot)?;
                    }
                    break;
                }
                height = height
                    .checked_sub(1)
                    .ok_or_else(|| invalid("no common applied block"))?;
            }
            report.rolled_back = prior.height - height;
        }
        // A merge keeps the sealed anchor. Only advancing the seal needs
        // the full rollback margin, which a short reorg can temporarily use.
        if self.merge.as_ref().is_some_and(JoinHandle::is_finished) {
            let worker = self.merge.take().expect("finished merge");
            let merged = worker
                .join()
                .map_err(|_| Error::other("index merge worker panicked"))??;
            if let Some(merged) = merged {
                self.index
                    .publish_merge(merged, durable, self.keep, |h| snapshot.applied(h))?;
                report.merged = true;
            }
        }

        let target = snapshot.tip().height;
        let highest = target.max(snapshot.headers());
        let mut pending = std::collections::VecDeque::new();
        let last = target.min(self.tip().height.saturating_add(budget));
        let anchor = |height| -> Result<Anchor> {
            let head = snapshot
                .applied(height)?
                .ok_or_else(|| invalid("missing applied block ID"))?;
            Ok(Anchor { height, head })
        };
        while self.tip().height < last {
            let height = self.tip().height + 1;
            if report.applied.is_multiple_of(32) {
                self.room_for_writes()?;
            }
            if pending.is_empty() {
                let first = anchor(height)?;
                if let Some(bytes) = self.feed.take(first) {
                    pending.push_back((first, bytes));
                } else {
                    // Keep fallback memory bounded independently of the step
                    // budget and never bypass an already queued applied block.
                    let stop = self
                        .feed
                        .next_height()
                        .map_or(last, |n| last.min(n.saturating_sub(1)));
                    let mut group = vec![first];
                    if stop > height {
                        for h in height + 1..=stop.min(height.saturating_add(31)) {
                            group.push(anchor(h)?);
                        }
                    }
                    let blocks = snapshot.blocks(&group)?;
                    if blocks.len() != group.len() {
                        return Err(invalid("incomplete applied block group"));
                    }
                    for _ in &group {
                        self.feed.read_store();
                    }
                    pending.extend(group.into_iter().zip(blocks));
                }
            }
            let (at, block) = pending.pop_front().expect("nonempty group");
            if at.height != height || hash(&block.header) != at.head {
                return Err(invalid("index input disagrees with committed branch"));
            }
            let parent = self.tip();
            self.index.apply(&self.genesis, block.source())?;
            if let Some(events) = &mut self.events {
                if let Err(e) = events.applied(snapshot, &self.index, &block, &self.genesis) {
                    self.pending_event = Some(PendingEvent::UndoApply(parent));
                    self.finish_event(snapshot)?;
                    return Err(e);
                }
            }
            report.applied += 1;
            report.sealed += self.maybe_seal(snapshot, highest)?;
        }
        // A deferred state commit may have become durable while idle.
        if report.sealed == 0 {
            report.sealed = self.maybe_seal(snapshot, highest)?;
        }
        self.start_merge()?;
        let height = self.tip().height;
        report.caught_up = height == target;
        // The node may have signalled while we were still replaying blocks.
        // Replace even an idle publication so it releases the old layers.
        let trimmed =
            report.caught_up && height != 0 && height == highest && self.trim_window(snapshot)?;
        let was_ready = self.ready;
        self.ready = report.caught_up || (was_ready && target.saturating_sub(height) <= 2);
        if self.ready != was_ready
            || trimmed
            || report.applied != 0
            || report.rolled_back != 0
            || report.sealed != 0
            || report.merged
        {
            self.publication
                .replace(height, self.ready.then(|| self.index.view()));
        }
        if report.sealed != 0 || report.merged {
            if let Some(events) = &mut self.events {
                events.sealed(self.index.window().base().anchor.height);
            }
            self.index.collect()?;
        }
        Ok(report)
    }

    fn trim_window(&mut self, snapshot: &impl Snapshot) -> Result<bool> {
        let limit = self.feed.memory_limit();
        // A large private spill is optional. Avoid repeating a failed
        // write on every idle poll while the same tip is still current.
        if self.memory() > limit
            && (self.failed_trim.is_some_and(|(tip, at)| {
                tip == snapshot.tip() && at.elapsed() < Duration::from_secs(60)
            }) || (self.check_space)(self.memory() as u64).is_err())
        {
            return Ok(false);
        }
        match self.index.lower_memory_limit(limit) {
            Ok(changed) => {
                self.failed_trim = None;
                Ok(changed)
            }
            Err(error) => {
                let tip = snapshot.tip();
                self.failed_trim = Some((tip, Instant::now()));
                super::service::report_io("index_files_trim", Some(tip.height), &error);
                tracing::warn!(%error, height = tip.height, "index window trim deferred");
                // Keep the intact view unless redb latched an I/O error.
                // In that case republish the recovered private prefix.
                self.index.recover_spills(snapshot, &self.genesis, None)
            }
        }
    }

    fn start_merge(&mut self) -> Result<()> {
        if self.merge.is_some() {
            return Ok(());
        }
        let Some(job) = self.index.next_merge()? else {
            return Ok(());
        };
        let temporary = job.input_bytes();
        if let Err(error) = (self.check_space)(temporary) {
            if !self.merge_paused {
                tracing::warn!(%error, temporary, "index merge deferred for lack of working space");
                self.merge_paused = true;
            }
            // A merge is optional. A readable view stays available.
            return Ok(());
        }
        self.merge_paused = false;
        let stop = self.stop.clone();
        let space = self.check_space.clone();
        self.merge = Some(
            thread::Builder::new()
                .name("index-merge".into())
                .spawn(move || {
                    // The foreground can consume space after our estimate.
                    // Recheck periodically, without a filesystem call per key.
                    let keys = std::cell::Cell::new(0_usize);
                    let paused = std::cell::Cell::new(false);
                    let result = job.build_while(|| {
                        keys.set(keys.get().wrapping_add(1));
                        if keys.get().is_multiple_of(16_384) && space(0).is_err() {
                            paused.set(true);
                        }
                        stop.load(Ordering::Acquire) || paused.get()
                    });
                    match result {
                        Err(e) if paused.get() && e.kind() == std::io::ErrorKind::Interrupted => {
                            Ok(None)
                        }
                        result => result.map(Some),
                    }
                })?,
        );
        Ok(())
    }

    fn maybe_seal(&mut self, snapshot: &impl Snapshot, highest: u32) -> Result<u32> {
        let base = self.sealed().height;
        let eligible = self
            .tip()
            .height
            .min(snapshot.durable().height.saturating_sub(self.keep))
            .saturating_sub(base);
        let catch_up = highest.saturating_sub(self.tip().height) > self.keep;
        // Seal at the first eligible group under pressure. Otherwise
        // batch aligned groups during catch-up to avoid an extra merge.
        let group = if self.index.window().under_pressure() {
            GROUP
        } else if catch_up && base.is_multiple_of(GROUP * 4) {
            GROUP * 4
        } else if catch_up && base.is_multiple_of(GROUP * 2) {
            GROUP * 2
        } else {
            GROUP
        };
        if eligible < group {
            return Ok(0);
        }
        self.seal(snapshot, catch_up)
    }

    fn seal(&mut self, snapshot: &impl Snapshot, catch_up: bool) -> Result<u32> {
        self.room_for_writes()?;
        self.index
            .seal(snapshot.durable(), self.keep, catch_up, |h| {
                snapshot.applied(h)
            })
    }

    /// Own all state and run handles until cancellation, including any
    /// outstanding background merge. Joining releases the writer lock.
    pub fn spawn(
        self,
        reader: ChainStoreReader,
        cancel: Arc<AtomicBool>,
        idle: Duration,
    ) -> Result<crate::IndexerWorker> {
        crate::IndexerWorker::spawn(cancel, move |stop| self.run(reader, stop, idle))
    }

    pub(super) fn run(mut self, reader: ChainStoreReader, cancel: Arc<AtomicBool>, idle: Duration) {
        self.feed.listen();
        let wait = idle.clamp(Duration::from_millis(50), Duration::from_secs(1));
        let mut last_failure = None;
        while !cancel.load(Ordering::Acquire) {
            match Chain::open(&reader).and_then(|s| self.step(&s, 128)) {
                Ok(s) => {
                    last_failure = None;
                    if !s.caught_up {
                        continue;
                    }
                }
                Err(e) => {
                    self.publication.replace(self.tip().height, None);
                    self.ready = false;
                    super::service::report_io("index_files_follow", Some(self.tip().height), &e);
                    if last_failure != Some(e.kind()) {
                        tracing::warn!(%e, height=self.tip().height, "file index paused");
                        last_failure = Some(e.kind());
                    }
                    // A busy feed must not turn a persistent disk error
                    // into an unbounded retry loop.
                    thread::sleep(wait);
                    continue;
                }
            }
            thread::park_timeout(wait);
        }
    }
}

impl Drop for Follower {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.merge.take() {
            let _ = worker.join();
        }
        self.publication.replace(self.tip().height, None);
    }
}
