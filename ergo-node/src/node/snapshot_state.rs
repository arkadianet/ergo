//! The state snapshot this node serves to others (Mode 2 snapshot wire
//! protocol).
//!
//! There is at most one: that of the most recent snapshot height, as in the
//! Scala node. It is a file in the data directory, written by a thread of its
//! own while blocks go on, and one small read answers a request. A restart
//! finds it again.
//!
//! Peers ask by the `manifest_id` or `subtree_id` they got before. Without
//! that id here the request is dropped without an answer, as the Scala node
//! does.
//!
//! Nothing here stops the node: with a full disk or a damaged file there is no
//! snapshot, and the log says so.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Instant;

use ergo_state::avl::snapshot_codec::MAINNET_MANIFEST_DEPTH;
use ergo_state::store::{CommittedSnapshot, SnapshotFile, SnapshotFileError};
use tracing::{info, warn};

/// Folder in the data directory. Everything in it belongs to this module.
const FOLDER: &str = "state-snapshot";

/// Free space the disk keeps. The databases need it more than a snapshot.
const KEEP_FREE_BYTES: u64 = 2 << 30;

/// Height of a snapshot and the root label of its state.
type SnapshotId = (u32, [u8; 32]);

struct Build {
    stop: Arc<AtomicBool>,
    started: Instant,
    thread: JoinHandle<Result<SnapshotFile, SnapshotFileError>>,
}

#[derive(Default)]
pub(crate) struct SnapshotState {
    /// `None`: this node keeps no snapshot.
    dir: Option<PathBuf>,
    served: Option<SnapshotFile>,
    /// A read of the served file failed.
    damaged: Cell<bool>,
    build: Option<Build>,
    /// The last snapshot that was started. A failed one is not tried again.
    last: Option<SnapshotId>,
}

impl SnapshotState {
    /// Without a snapshot, now and later.
    pub(crate) fn disabled() -> Self {
        Self::default()
    }

    /// Look for the snapshot of an earlier run. `on_chain` tells whether a
    /// snapshot belongs to the chain of this node. Other files are removed.
    pub(crate) fn load(data_dir: &Path, on_chain: impl Fn(SnapshotId) -> bool) -> Self {
        let dir = data_dir.join(FOLDER);
        let mut served: Option<SnapshotFile> = None;
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            let file = match SnapshotFile::is_complete_name(&path) {
                Some(true) => SnapshotFile::open(&path),
                Some(false) => {
                    remove(&path);
                    continue;
                }
                None => continue,
            };
            match file {
                Ok(file) if on_chain((file.height(), *file.manifest_id())) => {
                    let (newer, older) = match served.take() {
                        Some(other) if other.height() > file.height() => (other, Some(file)),
                        other => (file, other),
                    };
                    served = Some(newer);
                    older.into_iter().for_each(delete);
                }
                Ok(file) => {
                    info!(
                        height = file.height(),
                        "the state snapshot is of another chain; removing it"
                    );
                    delete(file);
                }
                Err(error) => {
                    warn!(path = %path.display(), %error, "no state snapshot from this file");
                    remove(&path);
                }
            }
        }
        if let Some(file) = &served {
            info!(
                height = file.height(),
                "serving the state snapshot to other nodes"
            );
        }
        Self {
            dir: Some(dir),
            served,
            damaged: Cell::default(),
            build: None,
            last: None,
        }
    }

    /// Whether this snapshot is there, in progress, or failed.
    pub(crate) fn knows(&self, id: SnapshotId) -> bool {
        self.dir.is_none()
            || self.last == Some(id)
            || self
                .served
                .as_ref()
                .is_some_and(|file| (file.height(), *file.manifest_id()) == id)
    }

    #[cfg(test)]
    pub(crate) fn is_building(&self) -> bool {
        self.build.is_some()
    }

    /// Write this state into a file, in the background. It replaces a build
    /// still in progress, and the served snapshot once it is complete.
    pub(crate) fn start(&mut self, snapshot: CommittedSnapshot) {
        let Some(dir) = self.dir.clone() else {
            return;
        };
        self.stop_build();
        let id = snapshot.height_and_root();
        self.last = Some(id);
        // Another block at the served height: that one was replaced, and the
        // new file gets its name.
        if let Some(old) = self.served.take_if(|file| file.height() == id.0) {
            delete(old);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let asked = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("state-snapshot".into())
            .spawn(move || {
                snapshot.write_snapshot_file(&dir, MAINNET_MANIFEST_DEPTH, &mut || {
                    if asked.load(Ordering::Relaxed) {
                        return Err("it is not needed any more");
                    }
                    // Without an answer, a full disk ends in a write error.
                    match fs4::available_space(&dir) {
                        Ok(free) if free < KEEP_FREE_BYTES => {
                            Err("less than 2 GiB of the disk is free")
                        }
                        _ => Ok(()),
                    }
                })
            });
        match thread {
            Ok(thread) => {
                info!(height = id.0, "writing the state snapshot for other nodes");
                self.build = Some(Build {
                    stop,
                    started: Instant::now(),
                    thread,
                });
            }
            Err(error) => warn!(height = id.0, %error, "no state snapshot: no thread for it"),
        }
    }

    /// Take over a finished snapshot, and drop a damaged one. `on_chain` as
    /// for [`Self::load`].
    pub(crate) fn poll(&mut self, on_chain: impl Fn(SnapshotId) -> bool) {
        if self.damaged.replace(false) {
            self.served.take().into_iter().for_each(delete);
        }
        if !self
            .build
            .as_ref()
            .is_some_and(|build| build.thread.is_finished())
        {
            return;
        }
        let build = self.build.take().expect("checked above");
        let height = self.last.map(|id| id.0);
        match build.thread.join() {
            Ok(Ok(file)) if on_chain((file.height(), *file.manifest_id())) => {
                info!(
                    height = file.height(),
                    manifest_id = %hex::encode(file.manifest_id()),
                    chunks = file.chunk_count(),
                    seconds = build.started.elapsed().as_secs(),
                    "serving the state snapshot to other nodes",
                );
                if let Some(old) = self.served.replace(file) {
                    delete(old);
                }
            }
            Ok(Ok(file)) => {
                info!(height, "the block of the state snapshot was replaced");
                delete(file);
            }
            Ok(Err(error)) => warn!(height, %error, "no state snapshot for other nodes"),
            Err(_) => warn!(
                height,
                "no state snapshot for other nodes: its thread ended"
            ),
        }
    }

    /// Stop a build in progress and wait for its thread, which ends after the
    /// chunk it is at and removes its file.
    pub(crate) fn stop_build(&mut self) {
        if let Some(build) = self.build.take() {
            build.stop.store(true, Ordering::Relaxed);
            // A file that was just finished is found by the next start.
            let _ = build.thread.join();
        }
    }

    /// `(height, manifest_id)` list for the `SnapshotsInfo` reply.
    /// Empty when nothing is served, which tells the peer "no
    /// snapshots available" so it won't follow up.
    pub(crate) fn available_manifests(&self) -> Vec<(i32, [u8; 32])> {
        self.served
            .iter()
            .filter(|_| !self.damaged.get())
            .map(|file| (file.height() as i32, *file.manifest_id()))
            .collect()
    }

    /// Manifest bytes for the requested id, or `None` when no snapshot
    /// with this id is served.
    pub(crate) fn manifest_bytes(&self, manifest_id: &[u8; 32]) -> Option<Vec<u8>> {
        self.read(|file| {
            (file.manifest_id() == manifest_id)
                .then(|| file.manifest_bytes())
                .transpose()
        })
    }

    /// Chunk bytes for the requested subtree id, or `None` when no
    /// snapshot is served or no chunk has that label.
    pub(crate) fn chunk_bytes(&self, subtree_id: &[u8; 32]) -> Option<Vec<u8>> {
        self.read(|file| file.chunk_bytes(subtree_id))
    }

    fn read(
        &self,
        part: impl FnOnce(&SnapshotFile) -> std::io::Result<Option<Vec<u8>>>,
    ) -> Option<Vec<u8>> {
        let file = self.served.as_ref().filter(|_| !self.damaged.get())?;
        part(file).unwrap_or_else(|error| {
            warn!(height = file.height(), %error, "the state snapshot is not served any more");
            self.damaged.set(true);
            None
        })
    }
}

impl Drop for SnapshotState {
    fn drop(&mut self) {
        self.stop_build();
    }
}

fn delete(file: SnapshotFile) {
    let path = file.path().to_owned();
    // Closed first: some systems keep a file that is open.
    drop(file);
    remove(&path);
}

fn remove(path: &Path) {
    if let Err(error) = std::fs::remove_file(path) {
        warn!(path = %path.display(), %error, "an old state snapshot is still on the disk");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_state::store::StateStore;
    use redb::ReadableTable;

    // ----- helpers -----

    fn store(boxes: u8) -> (tempfile::TempDir, StateStore) {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = StateStore::open(&tmp.path().join("state.redb")).unwrap();
        let boxes: Vec<_> = (1..=boxes).map(|n| ([n; 32], vec![n; 40])).collect();
        store.initialize_genesis(&boxes).unwrap();
        (tmp, store)
    }

    /// As if blocks that change nothing had been applied.
    fn set_height(store: &StateStore, height: u32) {
        const STATE_META: redb::TableDefinition<&str, &[u8]> =
            redb::TableDefinition::new("state_meta");
        let write = store.db_arc().begin_write().unwrap();
        {
            let mut table = write.open_table(STATE_META).unwrap();
            let mut root = table.get("root").unwrap().unwrap().value().to_vec();
            root[..4].copy_from_slice(&height.to_be_bytes());
            table.insert("root", root.as_slice()).unwrap();
        }
        write.commit().unwrap();
    }

    fn snapshot(store: &StateStore) -> CommittedSnapshot {
        store.committed_snapshot().unwrap().unwrap()
    }

    fn finish(state: &mut SnapshotState, on_chain: bool) {
        while !state.build.as_ref().unwrap().thread.is_finished() {
            std::thread::yield_now();
        }
        state.poll(|_| on_chain);
        assert!(state.build.is_none());
    }

    fn files(data_dir: &Path) -> Vec<String> {
        let entries = std::fs::read_dir(data_dir.join(FOLDER)).unwrap();
        entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    // ----- happy path -----

    #[test]
    fn a_finished_snapshot_is_served_and_found_after_a_restart() {
        let (tmp, store) = store(5);
        let dir = tmp.path();
        let mut state = SnapshotState::load(dir, |_| true);
        assert!(state.available_manifests().is_empty());
        let id = snapshot(&store).height_and_root();
        assert!(!state.knows(id));
        state.start(snapshot(&store));
        assert!(state.knows(id));
        finish(&mut state, true);
        let expected = store.build_snapshot_at_tip(MAINNET_MANIFEST_DEPTH).unwrap();
        for state in [state, SnapshotState::load(dir, |found| found == id)] {
            assert!(state.knows(id));
            assert_eq!(state.available_manifests(), [(0, id.1)]);
            assert_eq!(
                state.manifest_bytes(&id.1),
                Some(expected.manifest_bytes.clone())
            );
            assert_eq!(state.manifest_bytes(&[0xFF; 32]), None);
            assert_eq!(state.chunk_bytes(&[0xFF; 32]), None);
        }
        assert_eq!(files(dir), ["0.snapshot"]);
    }

    #[test]
    fn a_new_snapshot_replaces_the_old_one_when_it_is_complete() {
        let (tmp, first) = store(5);
        let (_other, second) = store(9);
        let mut state = SnapshotState::load(tmp.path(), |_| true);
        state.start(snapshot(&second));
        finish(&mut state, true);
        let old = snapshot(&second).height_and_root().1;
        set_height(&first, 1);
        state.start(snapshot(&first));
        assert!(state.manifest_bytes(&old).is_some());
        finish(&mut state, true);
        assert!(state.manifest_bytes(&old).is_none());
        let new = snapshot(&first).height_and_root().1;
        assert_eq!(state.available_manifests(), [(1, new)]);
        assert!(state.manifest_bytes(&new).is_some());
        assert_eq!(files(tmp.path()), ["1.snapshot"]);
        // Another block at the same height.
        set_height(&second, 1);
        state.start(snapshot(&second));
        assert!(state.manifest_bytes(&new).is_none());
        finish(&mut state, true);
        let state = SnapshotState::load(tmp.path(), |_| true);
        assert!(state.manifest_bytes(&old).is_some());
        assert_eq!(files(tmp.path()), ["1.snapshot"]);
    }

    // ----- error paths -----

    #[test]
    fn a_snapshot_of_a_replaced_block_is_removed() {
        let (tmp, store) = store(5);
        let mut state = SnapshotState::load(tmp.path(), |_| true);
        state.start(snapshot(&store));
        finish(&mut state, false);
        assert!(state.available_manifests().is_empty());
        assert!(files(tmp.path()).is_empty());
        state.start(snapshot(&store));
        finish(&mut state, true);
        drop(state);
        let state = SnapshotState::load(tmp.path(), |_| false);
        assert!(state.available_manifests().is_empty());
        assert!(files(tmp.path()).is_empty());
    }

    #[test]
    fn a_file_that_is_damaged_or_not_finished_is_removed() {
        let (tmp, store) = store(5);
        let mut state = SnapshotState::load(tmp.path(), |_| true);
        state.start(snapshot(&store));
        finish(&mut state, true);
        let path = state.served.as_ref().unwrap().path().to_owned();
        drop(state);
        std::fs::write(path.with_extension("partial"), b"x").unwrap();
        let state = SnapshotState::load(tmp.path(), |_| true);
        assert_eq!(files(tmp.path()), ["0.snapshot"]);
        // The manifest is the first part after the 16 bytes of the format.
        let id = state.available_manifests()[0].1;
        drop(state);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[20] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        let mut state = SnapshotState::load(tmp.path(), |_| true);
        assert_eq!(state.manifest_bytes(&id), None);
        assert!(state.available_manifests().is_empty());
        state.poll(|_| true);
        assert!(files(tmp.path()).is_empty());
        std::fs::write(&path, &bytes[..60]).unwrap();
        let state = SnapshotState::load(tmp.path(), |_| true);
        assert!(state.available_manifests().is_empty());
        assert!(files(tmp.path()).is_empty());
    }

    #[test]
    fn a_folder_that_cannot_be_written_means_no_snapshot() {
        let (tmp, store) = store(5);
        std::fs::write(tmp.path().join(FOLDER), b"a file").unwrap();
        let mut state = SnapshotState::load(tmp.path(), |_| true);
        state.start(snapshot(&store));
        finish(&mut state, true);
        assert!(state.available_manifests().is_empty());
        // Not tried again at each tick.
        assert!(state.knows(snapshot(&store).height_and_root()));
    }
}
