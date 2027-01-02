//! Best effort, byte-bounded handoff. The sync thread moves the two
//! validated buffers here without waiting for a reader or a channel slot.
//! The chain remains the log when the worker falls behind.
use super::{Anchor, Applied};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed},
        Arc, Mutex, OnceLock,
    },
    thread::Thread,
};

pub struct Wire {
    pub header: Vec<u8>,
    pub transactions: Vec<u8>,
}

impl Wire {
    pub fn source(&self) -> Applied<'_> {
        Applied {
            header: &self.header,
            transactions: &self.transactions,
        }
    }

    fn charge(&self) -> usize {
        256 + self.header.capacity() + self.transactions.capacity()
    }
}

#[derive(Default)]
struct Queue {
    blocks: BTreeMap<u32, (super::Id, Wire)>,
    used: usize,
}

impl Queue {
    fn remove(&mut self, height: u32) -> Option<(super::Id, Wire)> {
        let pair = self.blocks.remove(&height)?;
        self.used -= pair.1.charge();
        Some(pair)
    }
}

struct Inner {
    queue: Mutex<Queue>,
    budget: usize,
    memory_limit: AtomicUsize,
    wake: OnceLock<Thread>,
    offered: AtomicU64,
    used: AtomicU64,
    from_store: AtomicU64,
}

#[derive(Clone)]
pub struct Feed(Arc<Inner>);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeedCounts {
    pub offered: u64,
    pub used: u64,
    pub from_store: u64,
    pub queued_bytes: usize,
}

impl Feed {
    pub fn new(budget: usize) -> Self {
        Self(Arc::new(Inner {
            budget,
            memory_limit: AtomicUsize::new(usize::MAX),
            queue: Mutex::default(),
            wake: OnceLock::new(),
            offered: AtomicU64::new(0),
            used: AtomicU64::new(0),
            from_store: AtomicU64::new(0),
        }))
    }

    /// Request a smaller resident layer window once the follower reaches
    /// the tip. The handoff queue has its own, independent byte budget.
    pub fn lower_memory_limit(&self, bytes: usize) {
        if self.0.memory_limit.fetch_min(bytes, Relaxed) > bytes {
            if let Some(worker) = self.0.wake.get() {
                worker.unpark();
            }
        }
    }

    pub(super) fn memory_limit(&self) -> usize {
        self.0.memory_limit.load(Relaxed)
    }

    /// The caller is completing a successful apply. It can precede
    /// redb publication, so the worker must check the branch separately.
    pub fn offer(&self, at: Anchor, block: Wire) {
        let inner = &self.0;
        inner.offered.fetch_add(1, Relaxed);
        let charge = block.charge();
        if charge <= inner.budget && at.height > 0 {
            if let Ok(mut q) = inner.queue.try_lock() {
                q.remove(at.height);
                while q.used > inner.budget - charge {
                    let h = *q.blocks.first_key_value().expect("charged queue").0;
                    q.remove(h);
                }
                q.used += charge;
                q.blocks.insert(at.height, (at.head, block));
            }
        }
        if let Some(worker) = inner.wake.get() {
            worker.unpark();
        }
    }

    pub(super) fn listen(&self) {
        let _ = self.0.wake.set(std::thread::current());
    }

    pub(super) fn take(&self, at: Anchor) -> Option<Wire> {
        let mut q = self.0.queue.lock().unwrap_or_else(|e| e.into_inner());
        while let Some((&h, _)) = q.blocks.first_key_value() {
            if h >= at.height {
                break;
            }
            q.remove(h);
        }
        let (head, block) = q.remove(at.height)?;
        if head != at.head {
            return None;
        }
        self.0.used.fetch_add(1, Relaxed);
        Some(block)
    }

    /// Stop a grouped fallback before any already offered height.
    pub(super) fn next_height(&self) -> Option<u32> {
        self.0
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .blocks
            .first_key_value()
            .map(|(&h, _)| h)
    }

    pub(super) fn read_store(&self) {
        self.0.from_store.fetch_add(1, Relaxed);
    }

    pub fn counts(&self) -> FeedCounts {
        FeedCounts {
            offered: self.0.offered.load(Relaxed),
            used: self.0.used.load(Relaxed),
            from_store: self.0.from_store.load(Relaxed),
            queued_bytes: self.0.queue.lock().unwrap_or_else(|e| e.into_inner()).used,
        }
    }
}
