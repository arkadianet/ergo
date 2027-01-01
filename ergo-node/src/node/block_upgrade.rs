//! Selected after the state-mode gate, under the node's data directory
//! lock. Opening the existing backend first performs its normal checks
//! and any required tree migration before we can copy retained tables.
use super::{index_space::RESERVE, index_upgrade::Plan, NodeError};
use crate::data_upgrade::{available_space, DataDirectoryLock};
use ergo_state::{
    maintenance::upgrade::{self, Converter, Inventory, Phase, Stage},
    store::StateError,
};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
use tracing::{info, warn};

// A batch can cross the reserve check by a frame, padding and the
// redb transaction publishing it. Check again before each batch.
const BATCH_MARGIN: u64 = 32 << 20;

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Ready,
    Stop(u64),
    Defer(u64),
    Copy,
    Resume,
}

fn decide(plan: Inventory, free: u64) -> Decision {
    if !plan.upgrading() {
        return Decision::Ready;
    }
    if plan.verified {
        return Decision::Resume;
    }
    let live = RESERVE.saturating_add(plan.tree_bytes);
    if free < live {
        return Decision::Stop(live - free);
    }
    if plan.pending {
        return Decision::Resume;
    }
    if !plan.needs_swap() {
        return Decision::Ready;
    }
    let total = plan.total(RESERVE);
    if free < total {
        Decision::Defer(total - free)
    } else {
        Decision::Copy
    }
}

fn report(phase: &str, path: &Path, plan: Inventory, free: u64) {
    let required = plan.total(RESERVE);
    info!(phase, volume=%path.display(), available_bytes=free,
        estimated_bytes=required, deficit_bytes=required.saturating_sub(free),
        reserve_bytes=RESERVE, tree_bytes=plan.tree_bytes, copy_bytes=plan.copy_bytes,
        block_bytes=plan.block_bytes, sections=plan.sections, height=plan.height,
        converted=plan.converted, "block storage upgrade");
}

fn ensure(path: &Path, free: u64, required: u64) -> Result<(), NodeError> {
    if free < required {
        return Err(format!("not enough space for the state tree and safe live writes on {}. Available {free} bytes, estimated requirement {required} bytes, short by {} bytes. Free space or move the data directory before starting again.",path.display(),required-free).into());
    }
    Ok(())
}

/// Before the state peek, a clean database can be inspected read-only.
/// An interrupted database may first need redb recovery.
pub(super) async fn preflight(
    path: &Path,
    lock: &Arc<DataDirectoryLock>,
    index: &mut Option<Plan>,
) -> Result<Option<Inventory>, NodeError> {
    let plan = upgrade::inventory(path)?;
    let dir = path.parent().ok_or("state path has no directory")?;
    match plan {
        Some(p) if p.upgrading() => {
            let free = available_space(dir)?;
            report("startup", dir, p, free);
            if let Decision::Stop(missing) = decide(p, free) {
                // Only a clean, readable state and an index on the same
                // device can fund the tree migration. Never credit a file's
                // reported size before its removal is durable.
                if index.as_ref().is_some_and(|plan| plan.on_volume(dir)) {
                    if let Some(reclaim) = index.take() {
                        reclaim.run(path, lock).await?;
                    }
                }
                ensure(dir, available_space(dir)?, free + missing)?;
            }
        }
        None => ensure(dir, available_space(dir)?, RESERVE)?,
        _ => {}
    }
    Ok(plan)
}

fn space_error(dir: &Path, error: std::io::Error) -> StateError {
    StateError::BlockFilesIo {
        path: dir.display().to_string(),
        what: "reserve space for",
        error,
    }
}

fn guard(dir: &Path) -> Result<(), StateError> {
    let free = fs4::available_space(dir).map_err(|e| space_error(dir, e))?;
    if free < RESERVE + BATCH_MARGIN {
        return Err(space_error(
            dir,
            std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                format!(
                    "copy would use the live reserve. Available {free} bytes, need {} more bytes",
                    RESERVE + BATCH_MARGIN - free
                ),
            ),
        ));
    }
    Ok(())
}

pub(super) async fn open<T>(
    path: &Path,
    lock: &Arc<DataDirectoryLock>,
    plan: Inventory,
    index: Option<Plan>,
    open: impl Fn() -> Result<T, NodeError>,
) -> Result<T, NodeError> {
    let mut store = open()?;
    if let Some(index) = index {
        // First let the backend validate its identity and complete any
        // required tree migration. The history check opens it offline.
        drop(store);
        index.run(path, lock).await?;
        store = open()?;
    }
    if !plan.needs_swap() {
        return Ok(store);
    }
    let dir = path.parent().ok_or("state path has no directory")?;
    let free = available_space(dir)?;
    let remaining = Inventory {
        tree_bytes: 0,
        ..plan
    };
    report("before state copy", dir, remaining, free);
    match decide(remaining, free) {
        Decision::Defer(missing) => {
            warn!(volume=%dir.display(),available_bytes=free,deficit_bytes=missing,
                "keeping existing sections in place. New blocks use files. Free space and restart to retry the copy");
            return Ok(store);
        }
        Decision::Copy => {}
        Decision::Stop(n) => ensure(dir, free, free + n)?,
        _ => return Ok(store),
    }
    drop(store);
    let state = path.to_path_buf();
    let lock = Arc::clone(lock);
    crate::maintenance::run_cancellable(move |cancelled| {
        let _lock = lock;
        let dir = state.parent().expect("checked directory");
        let mut last = Instant::now();
        upgrade::split(&state, |phase| {
            // The two renames must settle even if the operator stops
            // while the durable marker is in the directory.
            if matches!(phase, Phase::Intent | Phase::Table { .. } | Phase::Checked) {
                if cancelled.load(Ordering::Acquire) {
                    return Err(StateError::OperatorInterrupted);
                }
                guard(dir)?;
            }
            if !matches!(phase, Phase::Table { .. }) || last.elapsed() >= Duration::from_secs(10) {
                info!(?phase, path=%state.display(), "copying retained state tables");
                last = Instant::now();
            }
            Ok(())
        })?;
        Ok(())
    })
    .await?;
    open()
}

/// Own the converter through the current atomic batch, even if an
/// unrelated startup error drops the node while this thread is active.
pub(super) struct Worker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    pub fn start(
        store: &ergo_state::StateBackendKind,
        path: &Path,
        lock: &Arc<DataDirectoryLock>,
    ) -> Result<Option<Self>, NodeError> {
        let Some(task) = Converter::open(store.db_arc(), path)? else {
            return Ok(None);
        };
        let dir = path
            .parent()
            .ok_or("state path has no directory")?
            .to_path_buf();
        let stop = Arc::new(AtomicBool::new(false));
        let cancel = stop.clone();
        let claim = lock.clone();
        let thread = std::thread::Builder::new().name("block-upgrade".into()).spawn(move || {
            let _lock = claim;
            if let Err(error) = convert(task,dir,cancel) {
                tracing::error!(%error,"block conversion stopped. Check storage and restart to resume from the durable checkpoint");
            }
        })?;
        Ok(Some(Self {
            stop,
            thread: Some(thread),
        }))
    }

    pub fn cancel(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = &self.thread {
            t.thread().unpark();
        }
    }

    pub fn join(mut self) -> std::thread::Result<()> {
        self.cancel();
        self.thread.take().expect("owned converter").join()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn convert(mut task: Converter, dir: PathBuf, cancel: Arc<AtomicBool>) -> Result<(), NodeError> {
    let mut phase = None;
    let mut last = Instant::now();
    let mut paused = false;
    while !cancel.load(Ordering::Acquire) {
        let p = task.progress();
        let release = p.stage == Stage::WaitingForReaders;
        let free = available_space(&dir)?;
        let need = if release { 0 } else { RESERVE + BATCH_MARGIN };
        let low = free < need;
        if phase != Some(p.stage) || last.elapsed() >= Duration::from_secs(30) || paused != low {
            let remaining = p
                .total_sections
                .saturating_sub(p.written)
                .saturating_sub(p.skipped);
            let estimated = if release {
                0
            } else {
                RESERVE.saturating_add(remaining.saturating_mul(3_300))
            };
            info!(volume=%dir.display(), stage=?p.stage, converted=p.heights, total=p.total_heights,
                checked=p.scanned, sections=p.total_sections, written=p.written, skipped=p.skipped,
                available_bytes=free,estimated_bytes=estimated,deficit_bytes=estimated.saturating_sub(free),
                paused=low,"converting old block sections");
            if low {
                warn!(volume=%dir.display(),short_bytes=need-free,"block conversion paused at the live write reserve. Free space to resume");
            }
            phase = Some(p.stage);
            last = Instant::now();
            paused = low;
        }
        if low {
            std::thread::park_timeout(Duration::from_secs(10));
            continue;
        }
        let progress = task.step()?;
        if progress.stage == Stage::Finished {
            info!(volume=%dir.display(),checked=progress.scanned,written=progress.written,
                skipped=progress.skipped,available_bytes=available_space(&dir)?,
                "all historical blocks verified and previous database retired");
            break;
        }
        if release {
            std::thread::park_timeout(Duration::from_millis(200));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_required_startup_work_can_consume_the_tree_budget() {
        let old = Inventory {
            tree_bytes: 1_000_000_000,
            copy_bytes: 2_155_876_352,
            block_bytes: 12_042_654_372,
            sections: 4_012_157,
            ..Inventory::default()
        };
        assert_eq!(decide(old, RESERVE), Decision::Stop(1_000_000_000));
        assert_eq!(
            decide(old, 5_000_000_000),
            Decision::Defer(old.total(RESERVE) - 5_000_000_000)
        );
        assert_eq!(decide(old, old.total(RESERVE)), Decision::Copy);
        let tree_installed = Inventory {
            tree_bytes: 0,
            ..old
        };
        assert!(matches!(
            decide(tree_installed, RESERVE),
            Decision::Defer(_)
        ));
        let pending = Inventory {
            copy_bytes: 0,
            pending: true,
            ..tree_installed
        };
        assert_eq!(decide(pending, RESERVE), Decision::Resume);
        assert_eq!(decide(pending, RESERVE - 1), Decision::Stop(1));
        assert_eq!(
            decide(
                Inventory {
                    verified: true,
                    ..pending
                },
                0
            ),
            Decision::Resume
        );
        assert_eq!(decide(Inventory::default(), 0), Decision::Ready);
        let err = ensure(Path::new("/vol"), 50, 128).unwrap_err().to_string();
        assert!(err.contains("/vol") && err.contains("short by 78 bytes"));
    }
}

#[cfg(test)]
mod integration {
    use super::*;
    use ergo_state::store::StateStore;
    use redb::{Database, TableDefinition};

    #[tokio::test]
    async fn a_deferred_database_serves_both_sources_and_resumes_on_restart(
    ) -> Result<(), NodeError> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("state.redb");
        let lock = Arc::new(DataDirectoryLock::acquire(root.path())?);
        let old = [7u8; 32];
        let new = [11u8; 32];
        let table = TableDefinition::<&[u8], &[u8]>::new("block_sections");
        {
            let mut state = StateStore::open(&path)?;
            state.initialize_genesis(&[])?;
            state.shutdown_cleanly()?;
        }
        {
            let db = Database::open(&path)?;
            let tx = db.begin_write()?;
            tx.open_table(table)?
                .insert(old.as_slice(), b"historical".as_slice())?;
            tx.commit()?;
        }
        let start = || StateStore::open(&path).map_err(|e| Box::new(e) as NodeError);
        let plan = preflight(&path, &lock, &mut None).await?.unwrap();
        assert!(plan.needs_swap());
        // Force deferral without consuming the host's free space.
        let deferred = Inventory {
            copy_bytes: u64::MAX,
            ..plan
        };
        {
            let mut store = open(&path, &lock, deferred, None, start).await?;
            assert_eq!(store.get_block_section(&old)?.unwrap(), b"historical");
            store.store_block_sections_durable(&[31; 32], &[(&new, b"current", 102)])?;
            assert_eq!(store.get_block_section(&new)?.unwrap(), b"current");
            assert!(Converter::open(store.db_arc(), &path)?.is_none());
            store.shutdown_cleanly()?;
        }
        let plan = preflight(&path, &lock, &mut None).await?.unwrap();
        assert!(plan.needs_swap());
        assert_eq!(plan.sections, 1);
        let store = open(&path, &lock, plan, None, start).await?;
        assert_eq!(store.get_block_section(&old)?.unwrap(), b"historical");
        assert_eq!(store.get_block_section(&new)?.unwrap(), b"current");
        let backend = ergo_state::StateBackendKind::Utxo(store);
        let mut worker = Worker::start(&backend, &path, &lock)?.unwrap();
        worker.thread.take().unwrap().join().unwrap();
        assert!(Converter::open(backend.db_arc(), &path)?.is_none());
        drop(backend);
        assert!(!preflight(&path, &lock, &mut None)
            .await?
            .unwrap()
            .upgrading());
        let reopened = start()?;
        assert_eq!(reopened.get_block_section(&old)?.unwrap(), b"historical");
        assert_eq!(reopened.get_block_section(&new)?.unwrap(), b"current");
        Ok(())
    }
}
