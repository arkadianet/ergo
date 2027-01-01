//! Retain a small working set of read handles, independent of archive
//! length. Each active writer and each in-flight read owns its own Arc.
//! Catalog entries only need to remember how to reopen an evicted file.
use super::*;
use std::collections::{btree_map::Entry, VecDeque};

const LIMIT: usize = 32;

struct Slot {
    stream: Stream,
    open: Mutex<Weak<BlockFile>>,
}

#[derive(Default)]
pub(super) struct Readers {
    known: BTreeMap<u64, Arc<Slot>>,
    recent: VecDeque<Arc<BlockFile>>,
}

impl Readers {
    pub(super) fn remove(&mut self, number: &u64) {
        self.known.remove(number);
        self.recent.retain(|file| file.number() != *number);
    }

    fn remember(&mut self, file: Arc<BlockFile>) {
        if self.recent.len() == LIMIT {
            self.recent.pop_front();
        }
        self.recent.push_back(file);
    }

    pub(super) fn add(&mut self, file: &Arc<BlockFile>) -> Result<()> {
        let Entry::Vacant(entry) = self.known.entry(file.number()) else {
            return Err(bad("reused block file number"));
        };
        entry.insert(Slot::new(file));
        Ok(())
    }

    // A new slot prevents an in-flight reopen on the old inode from
    // putting that descriptor back in the cache after repair.
    pub(super) fn replace(&mut self, file: Arc<BlockFile>) {
        self.remove(&file.number());
        self.known.insert(file.number(), Slot::new(&file));
        self.remember(file);
    }
}

impl Slot {
    fn new(file: &Arc<BlockFile>) -> Arc<Self> {
        Arc::new(Self {
            stream: file.stream(),
            open: Mutex::new(Arc::downgrade(file)),
        })
    }
}

impl BlockFiles {
    pub(super) fn reader(&self, number: u64) -> Result<Arc<BlockFile>> {
        let slot = self
            .readers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .known
            .get(&number)
            .cloned()
            .ok_or_else(|| bad("pinned block file is unavailable"))?;

        // Serialize misses for this file only. Do not hold the map lock
        // during file I/O or the check of the embedded dictionary copy.
        let mut handle = slot.open.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = handle.upgrade() {
            return Ok(f);
        }
        let path = self.dir.join(slot.stream.name(number));
        let file = Arc::new(
            BlockFile::open(&self.dir, self.id, number, slot.stream, &self.dictionary)
                .at(&path, "reopen")?,
        );
        *handle = Arc::downgrade(&file);
        let mut readers = self.readers.write().unwrap_or_else(|e| e.into_inner());
        if readers
            .known
            .get(&number)
            .is_some_and(|entry| Arc::ptr_eq(entry, &slot))
        {
            readers.remember(file.clone());
        }
        Ok(file)
    }
}
