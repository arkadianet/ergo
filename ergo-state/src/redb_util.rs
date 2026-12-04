//! redb write-transaction helper.
//!
//! Every production write transaction MUST go through [`begin_write_qr`]
//! rather than calling `db.begin_write()` directly. The helper sets
//! `quick_repair = true` on the transaction so that, after an unclean
//! shutdown (`kill -9`, OS crash, power loss), the next `Database::open`
//! finds the allocator state already serialized and skips the
//! O(file-size) repair walk.
//!
//! Quick-repair is non-monotonic: a single commit that omits the flag
//! leaves the database needing full repair on the next dirty open,
//! defeating the purpose for every preceding quick-repair commit. The
//! audit rule is therefore mechanical — `grep "db.begin_write()"` over
//! production code should return zero results; every site goes through
//! this helper.
//!
//! Test code is held to the same rule for uniformity — the quick-repair
//! flag is set on every redb commit, production and test alike. The
//! ~5µs per-commit overhead is negligible against test setup costs.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use redb::{Database, DatabaseError, WriteTransaction};
use tracing::info;

/// Open a redb write transaction with quick-repair enabled.
///
/// See module docs for the non-monotonicity contract.
#[allow(clippy::result_large_err)] // redb's error shape is fixed upstream
pub fn begin_write_qr(db: &Database) -> Result<WriteTransaction, redb::Error> {
    let mut txn = db.begin_write()?;
    txn.set_quick_repair(true);
    #[cfg(any(test, feature = "test-utils"))]
    txn.set_durability(test_durability(db, redb::Durability::Immediate))?;
    Ok(txn)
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

/// Default page-cache budget for the indexer and peer databases: redb
/// 2.6.3's own per-database default.
pub const DEFAULT_REDB_CACHE_BYTES: usize = 1024 * 1024 * 1024;

/// Default page-cache budget for `state.redb`: 128 MiB. A larger budget
/// syncs faster on a host with memory to spare. Syncing 50,000 mainnet blocks
/// from height 1,050,605, a 1 GiB budget with a 1 GiB AVL arena took 14% less
/// time and 16% less CPU than this budget with the 64 MiB arena default, and
/// peaked at 3.6 GB RSS instead of 0.9 GB. At the tip, a mainnet node with the
/// indexer on, the small state budgets and a 256 MiB indexer budget kept up
/// and held about 0.95 GB after 21 hours.
/// `[store] state_redb_cache_bytes` raises it.
pub const DEFAULT_STATE_REDB_CACHE_BYTES: usize = 128 * 1024 * 1024;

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

    let t0 = Instant::now();
    let db = Database::builder()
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
        })
        .create(path)?;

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
