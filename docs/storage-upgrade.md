# Upgrading block storage and the optional index

**Before the first start, stop the node and back up the whole data directory.**
Keep the previous binary and configuration. An older binary needs the
pre-upgrade backup. It cannot follow the new state and block references.

The file formats are provisional until the 0.20.0 release candidate and
independent review. Test development builds on disposable copies.

**Plan for two interruptions.** The node is offline while it checks the
old store and prepares the new state database. Once the node starts
serving requests, **`/blockchain/` queries can still return HTTP 503**
until it finishes converting the blocks and rebuilding the index. A node
without the extra index skips the rebuild.

## Before starting

1. Check the backup using the version that made it. Keep it outside the
   data directory. Include any separately configured paths in your backup
   plan. See [offline backup and restore](operator-recovery.md).
2. Check free space on the data volume and on the index volume if different.
   Allow for the old database, a copy of the retained state tables, the
   compressed blocks, and the state tree for UTXO nodes. The old block
   database remains until the conversion has been verified. The optional
   index also needs room to build and merge files.
3. Keep `[indexer] db_filename` unchanged. The default `indexer.redb`
   selects the directory `indexer.redb.files/`. For a custom name such as
   `archive` the new directory is `archive.files/`. Do not add the suffix
   to the setting yourself.
4. Decide whether to keep the old table index. With indexing and automatic
   upgrade enabled, the node can remove this derived database **before**
   the new index is available. To keep it, set
   `[store] auto_upgrade_keep_stale_indexer = true` before starting.
   Keeping it costs space and does not let the node serve old answers.
   The 0.20 migration leaves a disabled 0.19 index alone.

## What to expect

The startup log reports `block storage upgrade` with the volume, available
bytes, estimated requirement and any deficit. The estimate includes a
2,000,000,000 byte reserve for live writes. Block size is estimated from
the actual database and can vary. Leave room for other users of the volume.

After an unclean shutdown, the node may need to recover `state.redb` before
it can inspect the database. This requires at least 2,000,000,000 bytes
free on the data volume even if conversion has already finished. A clean,
fully upgraded store skips this startup reserve check.

* A UTXO node first moves the tree into [state.tree/](state-tree-files.md)
  and verifies the root. Digest mode has no UTXO tree.
* Before reclaiming an eligible old index the node checks its identity
  against the applied chain and checks for the history needed to rebuild
  it. It records a durable `.rebuild` plan before unlinking the database.
  When the tree would otherwise lack space, this check can run first if
  the old index is on the same volume. Never delete a database or marker
  to force this step.
* The node copies and verifies the retained state tables. The log shows
  `copying retained state tables`. During the swap you may see
  `state.redb.block-swap`, `new-state-<id>.redb` or `old-blocks-<id>.redb`.
  Leave these files where they are, including after an unexpected stop.
* Once online, the node can read old sections and write new blocks while
  it converts the history. In `converting old block sections`, watch
  `converted` and `total` during `Applied`, then `checked` and `sections`
  during `ById`. The second pass includes sections outside the applied
  chain. `WaitingForReaders` lets existing readers finish. The log
  `all historical blocks verified and previous database retired` marks
  the release of the old database.
* With indexing enabled, the worker then builds the new index. It also
  takes transactions directly from applied blocks during sync and reads
  committed blocks for any gaps. Neither a rebuild nor a restart sends
  old index activity as new wallet events. Recent blocks stay reversible.
  After a restart the worker replays this suffix from the blocks.

Once the API is listening, check progress on its configured address.
The following example uses loopback and port 9099.

```sh
curl -fsS http://127.0.0.1:9099/info
curl -fsS http://127.0.0.1:9099/blockchain/indexedHeight
```

With indexing enabled, `/blockchain/indexedHeight` stays available during
the rebuild. It reports `indexedHeight`, `fullHeight` and `status`. The
indexed height can stay at zero until the old block database is retired.
Wait for `caughtUp` and matching heights. Other `/blockchain/` routes
can return `503 indexer-syncing` meanwhile. Retry those requests later.
With indexing disabled the routes are absent. A miner can build candidates
while storage-rent claims are unavailable.

## When space runs short

| What the node reports | What to do |
|---|---|
| Too little space for the tree and live writes | Free at least the reported deficit or move the whole stopped directory to a larger volume. Start again. |
| Keeping existing sections in place | The node can keep syncing, even without an index to reclaim. Existing sections stay in the database and new blocks go to files. Free the reported space and **restart** to retry the copy. The index waits for that copy and conversion. |
| Block conversion paused | Free space on the reported volume. The converter rechecks and resumes in the background. |
| Index waiting for space | Free space on the index volume. The worker retries. A deferred merge can leave a readable index available. |

The converter and indexer check for a further 32 MiB margin before new
batches. An index merge also accounts for temporary output. These checks
cannot reserve disk space against other programs. If a write actually
fails, keep all files, fix the underlying error and follow the log. A
restart resumes from the last durable point or repeats unfinished work.

## After the upgrade

Keep `state.redb`, the matching `blocks-<store id>/` and, in UTXO mode,
`state.tree/` together. Files named `b-*.blk` hold transactions and
extensions. Files named `p-*.blk` hold AD proofs. A pruned node can
reclaim a file once none of its sections are needed. Never remove files
by number, age or apparent size.

On Windows keep taking verified backups of the whole stopped directory on
another volume. The [Windows power-loss limitation](operator-recovery.md#windows-power-loss)
also applies when normal syncing creates new block files after conversion.

The optional index uses two manifest copies and immutable directory and
run files. `ergo_index_db_bytes` measures the files named by the newest
readable manifest. A retained database, temporary files, and files still
in use by readers can take additional disk space.

For damage or a failed verification, keep a copy and use the
[offline inspection and repair commands](operator-recovery.md). Restore
a verified backup to a fresh directory if recovery fails. To downgrade,
restore the backup from before the upgrade and use its matching binary.
