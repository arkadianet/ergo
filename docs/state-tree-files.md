# State tree files

Since 0.20.0 the nodes of the UTXO state tree are not in `state.redb` any more
but in files of their own, in `state.tree/` next to it. This page describes the
files, what happens after a crash, and how an older data directory is converted.
The code is `ergo-state/src/tree_files/`.

The tree is small (about 1 GB on mainnet), and a block changes about 1,100 of
its 6.3 million nodes, or 140 KB. In a B-tree those nodes are spread over as many
4 KiB pages, and all of these were written for each commit. Now each commit
appends its changes to a journal, and the whole tree is written once in several
thousand blocks.

`state.redb` keeps headers, the chain index, undo data, voted parameters,
state metadata and references to the block files. Digest mode has no
state tree. The [block and index upgrade](storage-upgrade.md) describes
the other changes to the directory.

## Files

```text
state.redb
state.tree/
  <32 hex digits>/          one tree; the name is its random id
    CURRENT                 number of the checkpoint to start from
    00000007.checkpoint     the whole tree after one commit
    00000007.journal        what the commits after it changed
    00000008.journal        only while checkpoint 8 is being written
```

All numbers are little-endian, all checksums CRC-32. The exact layout is at the
top of `base.rs` (checkpoint) and `journal.rs`.

- **Journal.** One record for each commit of `state.redb` that belongs to blocks:
  its length, a number that grows by one, the height, header id and state root
  of the last block, and the nodes it leaves changed or removed. At the tip a
  commit is one block. During a sync the node waits up to half a second for 16
  blocks (at most 50 go together), and a node that several of them change is
  written once. There is a checksum over the record and one for
  each node, so that a single node can be checked when it is read.
- **Checkpoint.** All nodes by id, in blocks of 4 KiB with a checksum each, and
  an index of the first id of each block. The index is kept in memory (3 MB on
  mainnet), so that reading a node takes one read of 4 KiB.
- **CURRENT** is replaced with a rename, so it is always the old or the new one.
- **`state.redb`** has a row that names the tree and the number of its last
  record.

A node is looked up in the journal first (an index in memory, about 20 bytes for
each changed node) and in the checkpoint otherwise. A reader that needs one
block for longer, such as a mining candidate, an API request or a state
snapshot, stays at its record: what later records replace is kept in the index,
and the files stay open, until it has finished.

## Checkpoints

When the journal holds 1.6 million different nodes (some 6,000 blocks) or 512 MB, the next durable commit of `state.redb` starts a new journal, and a thread
writes the old checkpoint and the old journal into a new checkpoint, at up to
200 MB/s. Blocks go on meanwhile. The order is:

1. The new file is written under a temporary name, synced and renamed.
2. `CURRENT` is replaced and synced.
3. The old checkpoint and the old journal are removed.

For these seconds the disk needs room for the tree twice. If a checkpoint cannot
be written, the node logs a warning, goes on with the journal and tries again
after a minute. The same goes for a new journal that cannot be started. Only when
the last journal has become twice as long as it should be does the node stop, with
the reason. Headers and block sections are written meanwhile.

## After a crash

Three rules hold at every moment:

1. **`state.redb` decides.** A block counts when the commit that has it is on
   disk. That commit names the record with the block's changes.
2. **The record is on disk first.** It is written before the commit. A commit
   that does not wait for the disk can be lost in a crash, so its record need
   not be on disk either; but every write transaction that could reach the disk
   syncs the journal while it holds the only redb writer lock. Downloaded
   sections and headers deferred to the background writer commit with
   `Durability::None`. They check for a failed journal without flushing it.
   A submitted block, a header without that writer, and the next durable
   commit still wait for all preceding journal records.
3. **A checkpoint never passes `state.redb`.** It only covers records whose
   commits are on disk, so nothing has to go back behind it.

So after a crash the tree can be ahead of `state.redb`, never behind. The start
reads the journal up to the named record, checks each on the way, cuts off what
follows, and compares height and state root with those in `state.redb`. Blocks
that were lost are fetched and applied again, as before: up to 8 at the tip.

A record that is damaged or missing before that point cannot come from a crash
but only from a damaged disk, or from files that do not belong together. The
node then stops and names the file and the reason. It never goes on with an
older or a partial tree. A damaged block of a checkpoint is found when it is
read, with the same result. `ergo-node doctor` reads and checks every node.

The undo data of the last `keep_versions` blocks stays in `state.redb`, in rows of
one page each; rows that an older version wrote whole are still read. A rollback
does not cut the journal. It adds a record with the nodes from the
undo data, so it can go behind a checkpoint, up to `keep_versions` blocks as
before.

If the disk reports that a journal could not be synced, nobody can tell what is on
it. The node then writes nothing more. It also does not close `state.redb`, since
closing makes the last commits durable, so the next start goes back to the last
durable block as after a crash.

A record that was written but never committed is cut off again, and that is on
disk before the next durable commit. Should it still be there after a power cut,
the start does not take it for the next one: where a newer journal has records,
that one says where the older one ended. Before it can reuse any record numbers,
the node must list the current tree and remove all later journals. If either
operation fails, startup stops. After the file or directory becomes accessible
again, restart the node.

The tests in `power_cases.rs` record every write, change of length, sync, rename
and removal of the tree files and of `state.redb`, and cut the power after each.
Unsynced writes can be lost, kept, or torn with either half reaching disk first.
The tests check the tree against the state root for each distinct state they
sample. They also restart the node's state store at intervals throughout the log
and from the final durable state, then cut the power again. They cover new blocks,
failed commits, rollbacks, checkpoints, a clean stop, conversion, an installed
snapshot, and faults including failed renames and directory syncs.
`ERGO_POWER_CUTS=all` runs more combinations and restarts.

The lock of `state.redb` covers these files too. A second node, or a command that
needs the node to be stopped, is refused before it touches them.

## Backup

Back up `state.redb`, `state.tree/` and the matching block files together.
Use `ergo-node backup` with the node stopped. Include every file still in
use by an unfinished [block conversion](storage-upgrade.md). Copying
files one after another while the node runs can combine different tips.

## Conversion

At its first start with a data directory of an older version, the node

1. checks the metadata of the state against the header of the last block,
2. copies the nodes from the table `avl_nodes` into a first checkpoint,
3. reads that file back, computes the label of every node from the leaves up,
   and compares the result with the state root in the header,
4. names the new tree in `state.redb`, with one durable commit.

This takes about 10 seconds on an SSD and needs about 1 GB of free space and
400 MB of memory. Until the last step the database still uses the old table.
If the nodes do not lead to the state root, the node stops with an error.
On restart the node cleans up incomplete trees and repeats the conversion if
necessary. It writes `CURRENT` only after verification, just before committing
the new tree. A crash between those operations can leave a complete extra tree.
The node reports such a tree and keeps it because a database moved elsewhere
could still need it.

A node that only follows headers has the state of the genesis, which is converted
in the same way; its recorded state type stays.

**There is no way back.** For all others the same commit changes the recorded
state type from
`utxo` to `utxo (state tree in files: needs ergo-node 0.20 or newer)`. Versions
before 0.20 compare this text with `utxo` before they write anything, refuse to
start and show it. Their `backup`, `doctor` and similar commands refuse the
directory too. To return to an older version, restore a backup that it made.

The block storage upgrade can replace `state.redb` with a smaller file
containing the retained tables. If the node defers that copy, it can
reclaim the old tree table in the existing database at the tip. Pages
freed inside that database can be reused without shrinking the file.
