# UTXO proof validation during historical sync

UTXO nodes download transactions and extensions, generate ADProofs from their
local parent state, and compare the generated proof hash with the header's
`adProofsRoot`. They also validate transactions and the resulting `stateRoot`.
Downloaded ADProofs are not a prerequisite for UTXO block application.
Digest nodes have no complete UTXO set and still require downloaded proofs.

This follows Scala's [StateType](https://github.com/ergoplatform/ergo/blob/23aabead88774d27f2c9190ace3c9abbc8f1d5cb/ergo-core/src/main/scala/org/ergoplatform/nodeView/state/StateType.scala),
[download selection](https://github.com/ergoplatform/ergo/blob/23aabead88774d27f2c9190ace3c9abbc8f1d5cb/src/main/scala/org/ergoplatform/nodeView/history/storage/modifierprocessors/ToDownloadProcessor.scala),
and [UtxoState proof generation](https://github.com/ergoplatform/ergo/blob/23aabead88774d27f2c9190ace3c9abbc8f1d5cb/src/main/scala/org/ergoplatform/nodeView/state/UtxoState.scala).
Scala's default `adProofsSuffixLength` is 114,688: bootstrapping nodes need not
retain generated proofs for older blocks, even when they retain transactions
and extensions. Requiring those proofs can stall an archival sync at block 2.

Rust retains locally generated proofs when the block height is at least the
best known header height minus `[node] ad_proofs_suffix_length` (default
114,688, saturating at zero; `-1` retains none). After validation,
before state application, it stores a type-104 section framed with the header
ID and proof length, so near-tip full-block API responses include ADProofs.
Older historical blocks still validate without downloading or retaining proofs.
A proof section larger than one P2P `Modifier` message can carry (8,194,263
bytes) is not stored. The same rule covers mined
blocks and blocks submitted through the API.

Without the key, stored proofs stay when they leave the window.
When it is set, to any value, they are removed by the one-second sync tick while
the node is within ten blocks of its best header: `StateStore::remove_expired_ad_proofs`
searches upward from a saved height and stops after 2,000 heights, 8 MiB of found
sections or 20 ms. An older database is thus cleaned over many
ticks, and neither startup nor block application waits for it. Freed pages are
reused; the file does not shrink. A block without its proof is served without
it: the API answers `adProofs: null`, and the section is neither announced nor
sent. Digest nodes keep every proof they download.

`StateStore::regenerate_ad_proofs` uses the existing upstream AVL prover with
on-demand expansion. The arena owner serves node reads to a scoped worker;
the worker owns the upstream `Rc` graph and its function-pointer resolver.
Expanded nodes are checked against their expected labels. Unvisited subtrees
remain hash stubs. The generated proof is independently replayed before its
hash is compared to the header. The authoritative tree is never mutated by
generation, and no prover cache survives a call, restart, or reorg.

Current-format nodes require reads proportional to the touched operation
paths, rather than a whole-tree hydration per block. Legacy v1 nodes missing
child labels may require recursive label reconstruction. Thread creation and
node-request messaging add overhead; full-chain throughput still needs live
measurement. Tests compare exact proof bytes with full hydration, mainnet
commitments, cold disk reads, pending arena writes, and a bounded-read fixture.

The script-validation checkpoint is independent. Keep
`script_validation_checkpoint_height = 0` to execute scripts from genesis.
This change requires no database migration, resync, or checkpoint change.
