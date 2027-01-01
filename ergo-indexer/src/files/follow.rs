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
    time::Duration,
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

    fn replace(&self, height: u32, view: Option<View>) {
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
    pub waiting_for_memory: bool,
    pub caught_up: bool,
}

pub struct Follower {
    index: Index,
    genesis: Vec<Id>,
    keep: u32,
    feed: Feed,
    publication: Publication,
    merge: Option<JoinHandle<Result<Merged>>>,
    stop: Arc<AtomicBool>,
    retry: bool,
    ready: bool,
    events: Option<super::changes::Observations>,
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
            stop: Arc::default(),
            retry: false,
            ready: false,
            events: None,
        })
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

    fn advance(&mut self, snapshot: &impl Snapshot, budget: u32) -> Result<Step> {
        let durable = snapshot.durable();
        if !snapshot.contains(durable)? || !snapshot.contains(snapshot.tip())? {
            return Err(invalid("index snapshot disagrees with applied chain"));
        }
        if self.retry {
            self.index
                .recover(durable, self.keep, |h| snapshot.applied(h))?;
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
                    if let Some(events) = &mut self.events {
                        events.rollback(snapshot, &self.index, candidate, &self.genesis)?;
                    }
                    self.index.rollback(candidate)?;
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
            self.index
                .publish_merge(merged, durable, self.keep, |h| snapshot.applied(h))?;
            report.merged = true;
        }

        let target = snapshot.tip().height;
        let highest = target.max(snapshot.headers());
        while self.tip().height < target && report.applied < budget {
            let height = self.tip().height + 1;
            let head = snapshot
                .applied(height)?
                .ok_or_else(|| invalid("missing applied block ID"))?;
            let at = Anchor { height, head };
            let block = match self.feed.take(at) {
                Some(bytes) => bytes,
                None => {
                    self.feed.read_store();
                    snapshot.block(at)?
                }
            };
            if hash(&block.header) != head {
                return Err(invalid("index input disagrees with committed branch"));
            }
            let parent = self.tip();
            if !self.index.apply(&self.genesis, block.source())? {
                let n = self.seal(snapshot, true)?;
                report.sealed += n;
                if n == 0 || !self.index.apply(&self.genesis, block.source())? {
                    report.waiting_for_memory = true;
                    break;
                }
            }
            if let Some(events) = &mut self.events {
                if let Err(e) = events.applied(snapshot, &self.index, &block, &self.genesis) {
                    self.index.rollback(parent)?;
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
        if self.merge.is_none() {
            if let Some(job) = self.index.next_merge()? {
                let stop = self.stop.clone();
                self.merge = Some(
                    thread::Builder::new()
                        .name("index-merge".into())
                        .spawn(move || job.build_while(|| stop.load(Ordering::Acquire)))?,
                );
            }
        }
        let height = self.tip().height;
        report.caught_up = height == target;
        let was_ready = self.ready;
        self.ready = report.caught_up
            || (was_ready && target.saturating_sub(height) <= 2 && !report.waiting_for_memory);
        if self.ready != was_ready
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

    fn maybe_seal(&mut self, snapshot: &impl Snapshot, highest: u32) -> Result<u32> {
        let base = self.sealed().height;
        let eligible = self
            .tip()
            .height
            .min(snapshot.durable().height.saturating_sub(self.keep))
            .saturating_sub(base);
        let catch_up = highest.saturating_sub(self.tip().height) > self.keep;
        let group = if catch_up && base.is_multiple_of(GROUP * 4) {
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
    ) -> Result<crate::task::IndexerWorker> {
        crate::task::IndexerWorker::spawn(cancel, move |stop| self.run(reader, stop, idle))
    }

    fn run(mut self, reader: ChainStoreReader, cancel: Arc<AtomicBool>, idle: Duration) {
        self.feed.listen();
        let wait = idle.clamp(Duration::from_millis(50), Duration::from_secs(1));
        while !cancel.load(Ordering::Acquire) {
            match Chain::open(&reader).and_then(|s| self.step(&s, 128)) {
                Ok(s) if !s.caught_up && !s.waiting_for_memory => continue,
                Ok(_) => {}
                Err(e) => {
                    self.publication.replace(self.tip().height, None);
                    self.ready = false;
                    tracing::warn!(%e, height=self.tip().height, "file index paused");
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
