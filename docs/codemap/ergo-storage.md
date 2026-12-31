# ergo-storage

This crate handles local file bytes. It has no dependency on chain
interpretation, redb or the node. The owner of each file decides which
bytes can become visible and when the last reader has released them.

* [File operations](../../ergo-storage/src/fs.rs) provide positional reads,
  private creation, writes, syncs, renames and directory changes. All changes
  use the same recording hooks during power-cut tests.
* [Sealed files](../../ergo-storage/src/seal.rs) append page checksums and
  parity. `Seal` holds the independent page count and digest. Only a fresh
  destination can receive a repair. A successful return means the synced
  output passed a complete read-back against the expected hash.
* [Power cuts](../../ergo-storage/src/power.rs) reproduce lost, torn,
  reordered or durable changes under a watched test directory. The state
  tests route redb and the tree through these same operations. Normal
  builds omit the recorder.

Start with the [byte layout](../storage-format.md) and the
[seal tests](../../ergo-storage/src/seal/tests.rs). The latter consume
the independently encoded examples directly.
