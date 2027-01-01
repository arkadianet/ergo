# Shipping an indexer schema change

> This guide covers the table implementation retained for compatibility tests.
> For production nodes from 0.20, see [the storage upgrade](../../docs/storage-upgrade.md)
> and [the file index](../../docs/codemap/ergo-indexer.md).


The ordered registry in `ergo-indexer/src/store/migration_registry.rs` applies to
indexes already using redb 4. Boot reports `MigrationPending` when the persisted
version has a complete path to `INDEXER_SCHEMA_VERSION`; the dedicated indexer
worker runs those steps in order. Older versions without a path rebuild from genesis. A version newer than
`INDEXER_SCHEMA_VERSION` halts the indexer and leaves the file unchanged, so a
newer build can still use it. Synchronous `IndexerStore::open` uses the same registry.

1. Bump `INDEXER_SCHEMA_VERSION` and append one named `MigrationStep` from the
   previous version to the new version. Keep existing steps and their fixed
   destination versions. The registry test requires unique `from` versions,
   adjacent `n → n + 1` steps, a contiguous chain and the current final version.
2. Implement the step with one atomic redb transaction. Check cancellation
   throughout long scans and immediately before commit. Write that step's
   fixed `to` version last, in the same transaction as its rows. A shutdown or
   crash leaves either the old version or the completed step; a subsequent
   boot resumes from the last committed version. A step failure halts the
   indexer with `MigrationFailed` and leaves the file at the last committed
   version; the operator deletes the index file to rebuild from genesis. The
   registry logs each step's name, versions and timing.
3. Add a regression test proving equivalence with a from-scratch index over
   the same blocks: compare rows byte-for-byte in **every table**, including
   metadata and undo, then roll back both indexes and compare again. Include
   relevant historical derivations, boundary cases and an injected failure
   proving atomicity. Show that the regression fails without the fix.
4. Run the real-data harness on a copy of an offline index, updating its
   source-version expectations for the new step. Keep source data untouched.
5. Add an **Upgrading** note to `CHANGELOG.md` describing supported versions,
   preservation, fallback and any space requirements. Run the repository gates.

## 0.11 upgrade policy

A stale 0.11 index (redb 2.6, schema below current) is deleted first through the
upgrade journal by default, freeing space for the state upgrade. With
`--keep-stale-indexer` or `[store] auto_upgrade_keep_stale_indexer = true`, it is
retained as a legacy rollback backup. Either way, after the state upgrade the
index rebuilds from genesis in the background while the node mines. A registered
schema migration path does not cause a stale redb 2.6 index to be converted.

Indexes already using redb 4, including main builds between #491 and #571 and
future schema bumps, migrate in place in the background when the registry has a
complete path. Boot never waits for the schema migration. Older versions
without a path rebuild in the background. A failed step halts the indexer
(`migration-failed`) with the file at its last committed version; a version newer
than the build supports halts it (`schema-newer`) and leaves the file unchanged.

File-format conversion hashes every typed row under both readers and requires
an additional copy of the index. The 0.11 upgrade path rebuilds stale indexes
in the background to avoid a synchronous conversion during startup. The registry
handles indexes already using redb 4 and future schema bumps.

## Real-data copy harness

For the 3 → 4 step, use an offline schema-3 index:

```sh
ERGO_INDEXER_MIGRATION_SOURCE=/path/to/offline/indexer-schema3.redb \
ERGO_INDEXER_MIGRATION_COPY_DIR=/path/with/room \
  cargo test --locked --release -p ergo-indexer --lib schema_three_real_data_copy_benchmark -- --ignored --nocapture
```

The copy is as large as the source and is deleted afterwards unless
`ERGO_INDEXER_MIGRATION_KEEP` is set.

For the 2 → 3 step, use an offline schema-2 index already converted to
redb 4. The ignored benchmark copies the source under the repository's `target/`,
migrates only that copy and reports copy/open, token, parallel box scan/merge,
template, undo and commit timings with final counts. It retains the migrated
copy for inspection. Never point other node commands at the source directory.

```sh
ERGO_INDEXER_MIGRATION_SOURCE=/path/to/offline/indexer-schema2.redb \
  cargo test --locked -p ergo-indexer --lib schema_two_real_data_copy_benchmark -- --ignored --nocapture
```

This benchmark checks checkpoint preservation and measures the existing step;
it does not replace the row-for-row equivalence and rollback tests above. The
non-ignored `schema_two_copy_harness_never_changes_source` test checks
the copy-only contract on a generated fixture.
