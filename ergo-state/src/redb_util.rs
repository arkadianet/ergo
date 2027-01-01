//! redb write-transaction helper.
//!
//! Every production write transaction goes through the helpers below
//! rather than calling `db.begin_write()` directly. Each helper sets
//! `quick_repair = true` on the transaction so that, after an unclean
//! shutdown (`kill -9`, OS crash, power loss), the next `Database::open`
//! finds the allocator state already serialized and skips the
//! O(file-size) repair walk.
//!
//! Quick-repair is non-monotonic: a single commit that omits the flag
//! leaves the database needing full repair on the next dirty open,
//! defeating the purpose for every preceding quick-repair commit. The
//! audit rule is therefore mechanical — `grep "db.begin_write()"` over
//! production code should only find the common implementation here.
//!
//! Test code is held to the same rule for uniformity — the quick-repair
//! flag is set on every redb commit, production and test alike. The
//! ~5µs per-commit overhead is negligible against test setup costs.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock, Weak};
use std::time::Instant;

use redb::{Database, DatabaseError, WriteTransaction};
use tracing::info;

use crate::tree_files::TreeFiles;

/// Open a redb write transaction with quick-repair enabled.
///
/// See module docs for the non-monotonicity contract.
#[allow(clippy::result_large_err)] // redb's error shape is fixed upstream
pub fn begin_write_qr(db: &Database) -> Result<WriteTransaction, redb::Error> {
    let txn = begin_write_deferred(db)?;
    // The same transaction can make a previous light block commit durable.
    if let Some(files) = crate::block_files::of(db) {
        files
            .sync()
            .map_err(|error| redb::Error::Io(std::io::Error::other(error)))?;
    }
    if let Some(files) = tree_files_of(db) {
        // No other commit can come in between: there is one writer at a time.
        files
            .sync()
            .map_err(|error| redb::Error::Io(std::io::Error::other(error)))?;
    }
    Ok(txn)
}

/// A header or section that can be downloaded again. Its commit cannot
/// publish a new root on disk. The next durable writer syncs the journal
/// under the same redb writer lock before publishing this and earlier work.
pub(crate) fn begin_write_light(
    db: &Database,
) -> Result<WriteTransaction, crate::store::StateError> {
    let mut txn = begin_write_deferred(db)?;
    txn.set_durability(redb::Durability::None)?;
    if let Some(files) = crate::block_files::of(db) {
        files.ensure_writable()?;
    }
    if let Some(files) = tree_files_of(db) {
        files.ensure_writable()?;
    }
    Ok(txn)
}

/// Acquire the redb writer and set quick repair. The caller must sync the
/// journal before a durable commit, either here in [`begin_write_qr`] or
/// when appending a state change. Use [`begin_write_light`] for downloads.
#[allow(clippy::result_large_err)] // redb's error shape is fixed upstream
pub(crate) fn begin_write_deferred(db: &Database) -> Result<WriteTransaction, redb::Error> {
    let mut txn = db.begin_write()?;
    txn.set_quick_repair(true);
    #[cfg(any(test, feature = "test-utils"))]
    txn.set_durability(test_durability(db, redb::Durability::Immediate))?;
    Ok(txn)
}

/// The state tree files of each open `state.redb`. Everything that has the
/// database finds them here, as long as its store, or a reader, holds them.
static TREE_FILES: RwLock<Vec<(Weak<Database>, Weak<TreeFiles>)>> = RwLock::new(Vec::new());

pub(crate) fn attach_tree_files(db: &Arc<Database>, files: &Arc<TreeFiles>) {
    let mut all = TREE_FILES.write().unwrap_or_else(|e| e.into_inner());
    all.retain(|(db, files)| db.strong_count() > 0 && files.strong_count() > 0);
    all.push((Arc::downgrade(db), Arc::downgrade(files)));
}

/// The state tree files that belong to `db`, if it is a `state.redb` with them.
pub(crate) fn tree_files_of(db: &Database) -> Option<Arc<TreeFiles>> {
    let all = TREE_FILES.read().unwrap_or_else(|e| e.into_inner());
    all.iter()
        .find(|(attached, _)| std::ptr::eq(attached.as_ptr(), db))
        .and_then(|(_, files)| files.upgrade())
}

/// Why `db` refuses every write, if it does. redb keeps refusing them after an
/// I/O error until the database is opened again. Another transaction in
/// progress is no failure and is not waited for. Nothing is written.
pub(crate) fn write_refusal(db: &Database) -> Option<String> {
    match db.try_begin_write() {
        Ok(txn) => {
            // Keep the same writer order as a real commit. Even a light
            // write would be refused after an earlier file sync failed.
            let rejected = crate::block_files::of(db)
                .and_then(|f| f.ensure_writable().err())
                .or_else(|| tree_files_of(db).and_then(|f| f.ensure_writable().err()));
            let _ = txn.abort();
            rejected.map(|e| e.to_string())
        }
        Err(redb::TransactionError::WouldBlock) => None,
        Err(error) => Some(error.to_string()),
    }
}

// Weak references bind the opt-in to a live database instance, including its
// header tables and background worker. They neither keep a database open nor
// carry the opt-in across a reopen, and cannot alias a reused allocation.
#[cfg(any(test, feature = "test-utils"))]
static NON_DURABLE_TEST_DATABASES: std::sync::Mutex<Vec<std::sync::Weak<Database>>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(any(test, feature = "test-utils"))]
pub(crate) fn disable_test_durability(db: &Arc<Database>) {
    let mut databases = NON_DURABLE_TEST_DATABASES.lock().unwrap();
    databases.retain(|entry| entry.strong_count() > 0);
    if !databases
        .iter()
        .any(|entry| std::ptr::eq(entry.as_ptr(), Arc::as_ptr(db)))
    {
        databases.push(Arc::downgrade(db));
    }
    if let Some(files) = tree_files_of(db) {
        files.disable_sync_for_test();
    }
}

#[cfg(any(test, feature = "test-utils"))]
pub(crate) fn test_durability(db: &Database, requested: redb::Durability) -> redb::Durability {
    let databases = NON_DURABLE_TEST_DATABASES.lock().unwrap();
    if databases
        .iter()
        .any(|entry| std::ptr::eq(entry.as_ptr(), db))
    {
        redb::Durability::None
    } else {
        requested
    }
}

/// Page-cache budget of [`open_with_repair_logging`]: redb's own default.
pub const DEFAULT_REDB_CACHE_BYTES: usize = 1024 * 1024 * 1024;

/// Default page-cache budget for `state.redb`: 208 MiB. With the 16 MiB arena
/// default, syncing 22,000 mainnet blocks from height 1,927,190 wrote 12% less
/// than with 128 MiB and 64 MiB, and peaked 6% higher. A larger budget
/// syncs faster on a host with memory to spare. Syncing 50,000 mainnet blocks
/// from height 1,050,605, a 1 GiB budget with a 1 GiB AVL arena took 14% less
/// time and 16% less CPU than 128 MiB with a 64 MiB arena, and
/// peaked at 3.6 GB RSS instead of 0.9 GB.
/// `[store] state_redb_cache_bytes` raises it.
pub const DEFAULT_STATE_REDB_CACHE_BYTES: usize = 208 * 1024 * 1024;

/// Default page-cache budget for the extra index: 256 MiB. Indexing 5,000
/// mainnet blocks from height 1,927,190 took no more time and CPU than with
/// 1 GiB, 1.0 GB less memory, and wrote 10% more bytes; 128 MiB wrote 21% more.
pub const DEFAULT_INDEXER_REDB_CACHE_BYTES: usize = 256 * 1024 * 1024;

/// Page-cache budgets of one database. redb keeps every page it wrote until
/// the budget is used up, and the budget of an open database cannot change.
/// A node that starts at the tip applies one block at a time and needs less
/// than one that syncs: 700 mainnet blocks applied that way took the same
/// time and CPU with 64 MiB for `state.redb` as with 128 MiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheBudget {
    pub syncing: usize,
    pub at_tip: usize,
}

impl CacheBudget {
    /// Default for `state.redb`.
    pub const STATE: Self = Self {
        syncing: DEFAULT_STATE_REDB_CACHE_BYTES,
        at_tip: 64 * 1024 * 1024,
    };

    /// Default for the extra index.
    pub const INDEXER: Self = Self {
        syncing: DEFAULT_INDEXER_REDB_CACHE_BYTES,
        at_tip: 64 * 1024 * 1024,
    };

    pub const fn fixed(bytes: usize) -> Self {
        Self {
            syncing: bytes,
            at_tip: bytes,
        }
    }

    pub const fn bytes(self, at_tip: bool) -> usize {
        if at_tip {
            self.at_tip
        } else {
            self.syncing
        }
    }
}

/// Open (or create) a redb database at `path`, emitting structured
/// `redb_repair_*` events whenever the post-unclean-shutdown repair
/// walk runs.
///
/// `db_name` is the journal-event identifier (`"state"`, `"indexer"`,
/// `"address_book"`, ...). It is emitted verbatim in the `db` field so
/// operators can filter dashboards by subsystem.
///
/// Events:
///
/// - `redb_repair_started` — fires on the first progress callback. Repair
///   was actually needed (i.e. the previous shutdown was unclean and
///   `set_quick_repair` was not on every commit).
/// - `redb_repair_progress` — fires on each subsequent callback. Useful
///   when the repair takes minutes on a large DB.
/// - `redb_repair_complete` — fires after `create(path)` returns, *only*
///   if the start event fired. Includes `elapsed_ms` so an operator can
///   see how long the repair took.
///
/// On a clean reopen redb's `Drop` ensures allocator state and the
/// callback never fires, so no events are emitted. This is the
/// expected path post-`begin_write_qr` adoption (see module docs).
#[allow(clippy::result_large_err)] // redb's DatabaseError shape is fixed upstream
pub fn open_with_repair_logging(
    path: &Path,
    db_name: &'static str,
) -> Result<Database, DatabaseError> {
    open_with_repair_logging_and_cache(path, db_name, DEFAULT_REDB_CACHE_BYTES)
}

/// Open with an explicit redb page-cache budget, independently of AVL caching.
#[allow(clippy::result_large_err)] // redb's DatabaseError shape is fixed upstream
pub fn open_with_repair_logging_and_cache(
    path: &Path,
    db_name: &'static str,
    cache_bytes: usize,
) -> Result<Database, DatabaseError> {
    let repair_started = Arc::new(AtomicBool::new(false));
    let cb_started = repair_started.clone();
    let cb_path = path.display().to_string();

    create_private(path).map_err(redb::StorageError::Io)?;
    let t0 = Instant::now();
    let mut builder = Database::builder();
    builder
        .set_cache_size(cache_bytes)
        .set_repair_callback(move |session| {
            let was_started = cb_started.swap(true, Ordering::SeqCst);
            let pct = session.progress() * 100.0;
            if !was_started {
                info!(
                    event = "redb_repair_started",
                    db = db_name,
                    path = %cb_path,
                    progress_pct = pct,
                    "redb repair started",
                );
            } else {
                info!(
                    event = "redb_repair_progress",
                    db = db_name,
                    path = %cb_path,
                    progress_pct = pct,
                    "redb repair progress",
                );
            }
        });
    #[cfg(test)]
    let db = match crate::tree_files::recording_backend(path) {
        Some(backend) => builder.create_with_backend(backend)?,
        None => builder.create(path)?,
    };
    #[cfg(not(test))]
    let db = builder.create(path)?;
    crate::storage_observability::database_opened(path);

    if repair_started.load(Ordering::SeqCst) {
        info!(
            event = "redb_repair_complete",
            db = db_name,
            path = %path.display(),
            elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0,
            "redb repair complete",
        );
    }

    Ok(db)
}

/// Create an empty database file that only its owner can read or write. redb
/// initializes an empty file like a missing one. Existing files keep their mode.
fn create_private(path: &Path) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => Err(error),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redb::ReadableDatabase;
    use redb::TableDefinition;
    use tempfile::tempdir;

    // Observability note: redb 4.3 does not expose a getter for the
    // quick-repair flag on `WriteTransaction`, and `Database::drop`
    // itself ensures allocator state on graceful close — so this test
    // can only verify that the helper returns a usable txn that
    // commits, not that quick-repair is *effective* on an unclean
    // shutdown. The latter requires a subprocess + kill -9 harness
    // (not built here). This test is a regression catcher for "did
    // someone break the helper signature or wiring", which is what
    // 80+ call sites depend on.

    #[test]
    fn explicit_zero_cache_evicts_pages_and_preserves_reopened_rows() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("cache.redb");
        let table: TableDefinition<u64, &[u8]> = TableDefinition::new("cache_test");
        {
            let db = open_with_repair_logging_and_cache(&path, "test", 0).unwrap();
            let tx = begin_write_qr(&db).unwrap();
            {
                let mut rows = tx.open_table(table).unwrap();
                for key in 0..64u64 {
                    rows.insert(key, vec![key as u8; 8192].as_slice()).unwrap();
                }
            }
            tx.commit().unwrap();
            for _ in 0..2 {
                let read = db.begin_read().unwrap();
                let rows = read.open_table(table).unwrap();
                for key in 0..64u64 {
                    assert_eq!(rows.get(key).unwrap().unwrap().value()[0], key as u8);
                }
            }
            assert!(
                db.cache_stats().evictions() > 0,
                "cache_metrics must be active for standalone state builds"
            );
        }
        let db = open_with_repair_logging_and_cache(&path, "test", 1024 * 1024).unwrap();
        let read = db.begin_read().unwrap();
        let rows = read.open_table(table).unwrap();
        for key in 0..64u64 {
            assert_eq!(rows.get(key).unwrap().unwrap().value().len(), 8192);
        }
    }

    // ----- happy path -----

    #[test]
    fn begin_write_qr_returns_usable_txn_and_commits() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("qr_smoke.redb");
        let db = Arc::new(Database::create(&path).unwrap());
        let control = Database::create(dir.path().join("durable.redb")).unwrap();
        assert!(matches!(
            test_durability(&db, redb::Durability::Immediate),
            redb::Durability::Immediate
        ));
        disable_test_durability(&db);
        for requested in [redb::Durability::Immediate, redb::Durability::None] {
            assert!(matches!(
                test_durability(&db, requested),
                redb::Durability::None
            ));
        }
        assert!(matches!(
            test_durability(&control, redb::Durability::Immediate),
            redb::Durability::Immediate
        ));

        let table: TableDefinition<&str, &[u8]> = TableDefinition::new("t");
        let txn = begin_write_qr(&db).unwrap();
        {
            let mut t = txn.open_table(table).unwrap();
            t.insert("k", b"v".as_slice()).unwrap();
        }
        txn.commit().unwrap();

        let read_txn = db.begin_read().unwrap();
        let t = read_txn.open_table(table).unwrap();
        let got = t.get("k").unwrap().unwrap();
        assert_eq!(got.value(), b"v");
    }

    /// A database in memory whose disk is full while `full` is set.
    #[derive(Debug)]
    struct SmallDisk {
        inner: redb::backends::InMemoryBackend,
        full: Arc<AtomicBool>,
    }

    impl SmallDisk {
        fn room(&self) -> std::io::Result<()> {
            if self.full.load(Ordering::SeqCst) {
                return Err(std::io::ErrorKind::StorageFull.into());
            }
            Ok(())
        }
    }

    impl redb::StorageBackend for SmallDisk {
        fn len(&self) -> std::io::Result<u64> {
            self.inner.len()
        }
        fn read(&self, offset: u64, out: &mut [u8]) -> std::io::Result<()> {
            self.inner.read(offset, out)
        }
        fn set_len(&self, len: u64) -> std::io::Result<()> {
            self.room()?;
            self.inner.set_len(len)
        }
        fn sync_data(&self) -> std::io::Result<()> {
            self.room()?;
            self.inner.sync_data()
        }
        fn write(&self, offset: u64, data: &[u8]) -> std::io::Result<()> {
            self.room()?;
            self.inner.write(offset, data)
        }
    }

    #[test]
    fn a_full_disk_is_seen_by_the_next_probe_and_a_writer_at_work_is_not() {
        let table: TableDefinition<u64, &[u8]> = TableDefinition::new("t");
        let full = Arc::new(AtomicBool::new(false));
        let db = Database::builder()
            .create_with_backend(SmallDisk {
                inner: redb::backends::InMemoryBackend::new(),
                full: full.clone(),
            })
            .unwrap();
        let write = |key| {
            let txn = begin_write_qr(&db)?;
            txn.open_table(table)?.insert(key, [7; 9000].as_slice())?;
            txn.commit().map_err(redb::Error::from)
        };
        write(1).unwrap();
        assert!(write_refusal(&db).is_none());
        {
            let _busy = begin_write_qr(&db).unwrap();
            assert!(write_refusal(&db).is_none());
        }
        write(2).unwrap();
        full.store(true, Ordering::SeqCst);
        assert!(write(3).is_err());
        assert!(write_refusal(&db).is_some());
        // Room again does not help this handle.
        full.store(false, Ordering::SeqCst);
        assert!(write(4).is_err());
        assert!(write_refusal(&db).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn a_new_database_is_private_and_an_existing_one_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        drop(open_with_repair_logging(&path, "test").unwrap());
        assert_eq!(mode(), 0o600);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        drop(open_with_repair_logging(&path, "test").unwrap());
        assert_eq!(mode(), 0o640);
    }

    // ----- round-trips -----

    #[test]
    fn begin_write_qr_round_trips_through_reopen() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("qr_reopen.redb");
        let table: TableDefinition<&str, &[u8]> = TableDefinition::new("t");

        {
            let db = Database::create(&path).unwrap();
            let txn = begin_write_qr(&db).unwrap();
            {
                let mut t = txn.open_table(table).unwrap();
                t.insert("persisted", b"yes".as_slice()).unwrap();
            }
            txn.commit().unwrap();
        }

        // Graceful close above; reopen and verify. Repair callback
        // must not fire — graceful close always leaves a valid
        // allocator state table in redb 4.3, helper or not.
        let callback_fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cb = callback_fired.clone();
        let db = redb::Builder::new()
            .set_repair_callback(move |_| {
                cb.store(true, std::sync::atomic::Ordering::SeqCst);
            })
            .create(&path)
            .unwrap();
        assert!(
            !callback_fired.load(std::sync::atomic::Ordering::SeqCst),
            "repair callback fired on graceful reopen — open path broken"
        );

        let read_txn = db.begin_read().unwrap();
        let t = read_txn.open_table(table).unwrap();
        let got = t.get("persisted").unwrap().unwrap();
        assert_eq!(got.value(), b"yes");
    }
}
