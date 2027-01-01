# ergo-indexer

The optional index for `/blockchain/*`, native explorer routes, wallet
history, event delivery and storage rent follows the committed chain.
It stores searchable keys and positions into block files. The API takes
an `IndexerQuery` from [ergo-indexer-types](ergo-indexer-types.md).

## Start here

* [Operator guide](../storage-upgrade.md) covers migration and recovery.
* [Index bytes](../storage-format-index.md) defines the directory, runs,
  manifest and key encodings. [Block bytes](../storage-format.md) describes
  the files containing the original transactions.
* [Node boot](../../ergo-node/src/node/boot/sync_setup.rs) wires the feed,
  reader, observer, volume checks and cancellation into the service.
* [Service](../../ergo-indexer/src/files/service.rs) waits for block
  conversion and opens the index on a dedicated thread.

## From an applied block to a published view

The following modules live in [src/files/](../../ergo-indexer/src/files/).

| Modules | Responsibility |
|---|---|
| `source`, `feed` | Pin the committed chain, resolve applied IDs and read groups of sections or byte ranges. The bounded feed offers recently applied blocks. A missed offer can be read from the chain. |
| `block`, `apply`, `rows` | Check the incoming block and its predecessor, assign transaction and output numbers, and produce one reversible layer of changes. |
| `window`, `spill` | Retain recent layers. Store excess layers privately so memory pressure cannot block the next seal. |
| `follow`, `changes` | Reconcile the branch, advance the window, publish a matching view and notify observers of recent changes. |
| `seal`, `merge` | Seal complete groups behind the durable rollback window and combine adjacent runs. Readers retain the generations they pinned. |
| `query`, `lookup` | Pin the first successful read for the request. Resolve IDs through candidates and check full identity. |
| `history`, `lists`, `live` | Serve ordered histories, live memberships, balances, token data and rent eligibility. |
| `records`, `transactions` | Fetch the ranges for a page together and decode the selected outputs, inputs and transaction records. |
| `upgrade` | Check the old table's identity and record restartable reclamation after the caller verifies the chain. |

[ergo-storage](../../ergo-storage/src/index/) owns the physical files,
page checks, manifest publication and generation lifetimes. The index
worker owns branch selection and decides which heights can be sealed.

## Invariants and tests

* A view pairs one chain snapshot with the index at a matching applied
  header. A failed first attempt to pin can be retried. A successful
  request keeps its original view across rollbacks and publications.
* Durable files cover a contiguous prefix. A rollback removes recent
  layers. A restart reconstructs them from applied blocks. Offline
  revalidation uses `View::offline` without publishing its private suffix.
* Numbered transactions and boxes retain global indices. A repeated
  token contributes repeated entries to offset history and its count.
  Cursor pages and live membership use each global box number once.
* The first block has no indexed inputs. Later spends of genesis boxes
  keep the protocol's zero placeholder.
* An unfinished file or an older manifest copy cannot grant permission
  to remove files still needed by another reader.

Run `cargo test --locked -p ergo-indexer -p ergo-storage` for focused
coverage. [The route comparison tool](../../scripts/index_answers.py)
checks captured HTTP responses against a node at the same tip.

## Table reference

The `table-index-tests` feature keeps the former `IndexerStore`,
`IndexerHandle`, segmented lists, row codecs and original apply and
rollback logic for compatibility tests. The node build uses the file
index. The [table migration guide](../../ergo-indexer/docs/indexer-schema-migrations.md)
describes the historical implementation.
