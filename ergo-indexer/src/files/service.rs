//! The chain can serve throughout index recovery and catch-up. Only
//! publish a query view once it agrees with a committed chain snapshot.
use super::{Chain, Feed, Follower, Id, Publication, Queries};
use crate::{IndexerObserver, IndexerWorker};
use ergo_state::reader::ChainStoreReader;
use std::{
    io::Result,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

/// Only local file operations count here. Space reservations, incomplete
/// snapshots and lock contention are expected reasons to wait. A real
/// ENOSPC carries an OS error number, unlike a rejected reservation.
pub(super) fn report_io(
    operation: &'static str,
    height: Option<u32>,
    error: &std::io::Error,
) -> bool {
    use ergo_state::storage_observability::{report_storage_failure, StorageFailureContext};
    use std::io::ErrorKind::{Interrupted, UnexpectedEof, WouldBlock, WriteZero};

    match error.kind() {
        Interrupted | WouldBlock => return false,
        UnexpectedEof | WriteZero => {}
        _ if error.raw_os_error().is_none() => return false,
        _ => {}
    }
    report_storage_failure(
        &StorageFailureContext {
            subsystem: "indexer",
            component: "index_files",
            // There is no redb handle to retire on a retryable file error.
            database_path: None,
            operation,
            best_full_block_height: None,
            best_header_height: None,
            attempted_height: height,
        },
        error,
    );
    true
}

pub struct Service {
    pub path: PathBuf,
    pub genesis: Vec<Id>,
    pub keep: u32,
    pub memory: usize,
    pub idle: Duration,
    pub feed: Feed,
    pub observer: Option<Arc<dyn IndexerObserver>>,
    pub replay_through: u32,
}

impl Service {
    /// The caller gates startup until block conversion has retired its
    /// source. Waiting here keeps the node, API and sync loop responsive.
    pub fn start(
        self,
        reader: ChainStoreReader,
        cancel: Arc<AtomicBool>,
        ready: impl Fn() -> Result<bool> + Send + 'static,
        check_space: impl Fn(u64) -> Result<()> + Send + Sync + 'static,
    ) -> Result<(Queries, IndexerWorker)> {
        let publication = Publication::default();
        let queries = Queries::new(publication.clone(), reader.clone());
        let worker = IndexerWorker::spawn(cancel, move |stop| {
            let open = || {
                if !ready()? {
                    return Ok(None);
                }
                // A new directory can make a migration look complete. Leave
                // it absent until we have space to start. Reopen existing
                // indexes even when full so they can retire unused files.
                if !self.path.try_exists()? {
                    check_space(0)?;
                }
                let chain = Chain::open(&reader)?;
                Follower::open(
                    &self.path,
                    &chain,
                    self.genesis.clone(),
                    self.keep,
                    self.memory,
                    self.feed.clone(),
                )
                .map(Some)
            };
            let mut last_failure = None;
            while !stop.load(Ordering::Acquire) {
                match open() {
                    Ok(Some(mut follower)) => {
                        let height = follower.sealed().height;
                        publication.replace(height, None);
                        follower.publication = publication;
                        follower = follower.with_space_check(check_space);
                        if let Some(observer) = self.observer {
                            follower = follower.with_observer(observer, self.replay_through);
                        }
                        tracing::info!(height, applied = self.replay_through, "file index opened");
                        follower.run(reader, stop, self.idle);
                        return;
                    }
                    Ok(None) => {}
                    Err(error) => {
                        report_io("index_files_open", None, &error);
                        let message = error.to_string();
                        if last_failure.as_ref() != Some(&message) {
                            tracing::warn!(%error,path=%self.path.display(),"cannot open file index, retrying in the background");
                            last_failure = Some(message);
                        }
                    }
                }
                std::thread::park_timeout(Duration::from_secs(1));
            }
        })?;
        Ok((queries, worker))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_indexer_types::{IndexerQuery, IndexerStatus};
    use ergo_state::store::StateStore;
    use std::time::Instant;

    #[test]
    fn count_file_io_but_not_a_reserved_margin_or_a_snapshot_retry() -> Result<()> {
        use ergo_state::storage_observability::storage_error_totals;
        use std::io::ErrorKind;

        let report = |error| report_io("index_files_open", None, &error);
        for kind in [
            ErrorKind::StorageFull,
            ErrorKind::WouldBlock,
            ErrorKind::Interrupted,
            ErrorKind::InvalidData,
            ErrorKind::NotFound,
        ] {
            assert!(!report(kind.into()));
        }
        let dir = tempfile::tempdir()?;
        let before = storage_error_totals().1;
        let error = std::fs::File::open(dir.path().join("missing.run")).unwrap_err();
        assert!(report(error));
        assert!(storage_error_totals().1 > before);
        Ok(())
    }

    #[test]
    fn a_pending_conversion_never_opens_or_publishes_an_index() -> Result<()> {
        let root = tempfile::tempdir()?;
        let state = StateStore::open_with_cache(&root.path().join("state.redb"), 8 << 20)
            .map_err(std::io::Error::other)?;
        let path = root.path().join("index.files");
        let ready = Arc::new(AtomicBool::new(false));
        let check = ready.clone();
        let available = Arc::new(AtomicBool::new(false));
        let space = available.clone();
        let (checked, refused) = std::sync::mpsc::channel();
        let (queries, worker) = Service {
            path: path.clone(),
            genesis: vec![],
            keep: 200,
            memory: 8 << 20,
            idle: Duration::from_millis(25),
            feed: Feed::new(1024),
            observer: None,
            replay_through: 0,
        }
        .start(
            state.reader_handle(),
            Arc::default(),
            move || Ok(check.load(Ordering::Acquire)),
            move |temporary| {
                if !space.load(Ordering::Acquire) {
                    let _ = checked.send(temporary);
                    return Err(std::io::ErrorKind::StorageFull.into());
                }
                Ok(())
            },
        )?;
        let waiting = queries.request_view().unwrap();
        assert_eq!(waiting.status(), IndexerStatus::Syncing);
        assert!(waiting.indexed_tip().unwrap_err().is_store_unavailable());
        assert!(!path.try_exists()?);
        ready.store(true, Ordering::Release);
        assert_eq!(refused.recv_timeout(Duration::from_secs(10)).unwrap(), 0);
        assert!(!path.try_exists()?);
        assert_eq!(waiting.status(), IndexerStatus::Syncing);
        available.store(true, Ordering::Release);
        let until = Instant::now() + Duration::from_secs(10);
        while queries.status() != IndexerStatus::CaughtUp {
            assert!(Instant::now() < until, "index did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(path.is_dir());
        // The first lookup failed before a reader existed. A retry in
        // the same request can pin the newly available file index.
        assert_eq!(waiting.status(), IndexerStatus::CaughtUp);
        assert_eq!(waiting.indexed_tip().unwrap(), None);
        assert_eq!(queries.request_view().unwrap().indexed_tip().unwrap(), None);
        worker.join().unwrap();
        assert_eq!(queries.status(), IndexerStatus::Syncing);
        Ok(())
    }
}
