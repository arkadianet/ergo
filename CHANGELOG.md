# Changelog

All notable changes to this project will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/)
once it reaches 1.0. This is pre-1.0 alpha software: configuration keys,
REST shapes, and persisted-state layouts may break between minor versions.

This is an independent Rust reimplementation of an Ergo full node, not the
Scala reference node. It targets strict consensus compatibility (accept
every block Scala accepts, reject every block it rejects), verified against
Scala-produced fixtures and mainnet bytes — but verify its verdicts against
the reference node before relying on it for funds or production
infrastructure.

## [Unreleased]

## [0.20.0] - 2027-01-02

**Plan for downtime on `/blockchain/...`.** The node first checks the data directory and copies the state tables before it starts serving requests. It then converts the blocks and rebuilds the optional index. While the rest of the node can be online, indexed queries can return HTTP 503. Check `/blockchain/indexedHeight` for `caughtUp` and matching heights.

**Stop the node and back up the entire data directory before upgrading.** Older versions cannot open the upgraded directory. With indexing enabled, the automatic upgrade can delete the old derived index after checking the chain it will rebuild from. To keep the old index, set `[store] auto_upgrade_keep_stale_indexer = true` before upgrading. See [space requirements, progress and recovery](docs/storage-upgrade.md).

### Added

- `[api] public_url` lets wallets discover the public REST address through the peer handshake. `GET /info` now reports this address as `restApiUrl` and omits the field when unset. The default is unset.
- `GET /api/v1/node/credentials/self` checks a key of any scope. The dashboard now checks a key in one request.

### Changed

- **The state tree is in files of its own.** The nodes of the UTXO state move from `state.redb` to `state.tree/`: a journal with the changes of each block, and a file with the whole tree that is written again every few thousand blocks. In a test with 20,500 mainnet blocks the state wrote 0.8 MB per block instead of 2.4 MB and used a third less CPU time; the tree was the same byte for byte. In two catch-up runs per version, the node wrote an average of 58 GB instead of 94 GB and read 18 GB from disk instead of 14 GB by the time the extra index had processed 20,000 blocks. See [state tree files](docs/state-tree-files.md).
- **Block sections move to compressed files.** The node checks its copy and keeps the original database until the conversion is verified. AD proofs have their own files. Pruned nodes can release files once all their sections expire. With space for safe writes but too little for the copy, the node keeps the old sections in place and writes new blocks to files. Free space and restart to retry the copy.
- **The extra index uses the same blocks as the node.** It takes transactions from applied blocks during sync, stores their locations and reads the requested boxes and spending proofs from the block files. Its default directory is `indexer.redb.files/`. The setting `[store] indexer_redb_cache_bytes` now controls memory for recent index layers. Layers that do not fit use temporary storage.
- **Keep `state.redb`, the matching `blocks-<store id>/` and, in UTXO mode, `state.tree/` together.** Use `ergo-node backup` on a stopped node. For damaged blocks see [offline inspection and repair](docs/operator-recovery.md).
- **Historical sync no longer announces old activity.** Recent catch-up blocks can still produce events. Reorg notifications only retract blocks that were announced.

### Fixed

- A request that races the index catching up can retry an unavailable reader. A missing record in an older view no longer produces a definitive 404 for a newer applied height.
- The node checks embedded IPv4 addresses in translated IPv6 forms when advertising a public REST address and selecting peer destinations.
- The dashboard discards configured votes received after the key changes. Recent block sizes follow the removal of expired AD proofs.
- Transaction checks keep the result of a failed input. When the remaining budget cannot cover a detailed explanation, the report can show the whole script and its result. An invalid function call no longer points to an argument the interpreter never evaluated.
- Box proof requests that exceed the state read limit return HTTP 422 with a specific reason. Retrying the same request immediately will not help.
- Wallet history listings stop waiting for another listing's block fetch at their own deadline.

## [0.19.0] - 2026-12-31

**Read this before you upgrade if you use `ergo-walletd` or `/api/v1`.**

- **Upgrade the node and `ergo-walletd` together.** A daemon and a node of different versions do not work with each other, because the addresses between them moved. The coins are safe: the wallet only stops following the chain, and goes on once both are on 0.19.0.
  - A daemon of 0.19.0 with an older node says "the node does not serve /api/v1/wallet-sync/: update ergo-walletd and the node together".
  - An older daemon with a node of 0.19.0 cannot say it as clearly. Its first request, for the chain tip, fails with `chain protocol failure: node returned HTTP 404`, and it stops syncing and reads no box as missing. Upgrade the daemon and start it again.
- **Many addresses under `/api/v1` moved.** The old addresses are gone and answer `404` like any unknown address. [docs/native-api.md](docs/native-api.md) has the whole table and the answers that changed. Monitors that used `/api/v1/health` need a change: its successor `node/readiness` is `503` while the node syncs.
- **Update your nginx file if it comes from `deploy/nginx/ergo-node.conf` of an older version.** The file of 0.19.0 has new rules, for two reasons. The addresses for the wallet daemon moved to `/api/v1/wallet-sync`, and the old file lets the public reach them. `/api/v1/transactions/check` runs scripts and costs the node ten times an ordinary request; the old file gives it the looser limit of block and transaction reads. See [the proxy guide](docs/reverse-proxy.md#after-an-upgrade-to-0190).
- **`/wallet/*` and `/scan/*` of `ergo-walletd` have other request and answer shapes.** Check a program of yours that uses them; the list is below.

The node's own routes outside `/api/v1` did not change.

### Added

- **One address for applications written for the Scala node.** With `[api] serve_node_api = true`, `ergo-walletd` also answers the node's public Scala-compatible routes by passing them on to `node_url`: public reads, and sending and checking transactions. It is off by default, because these routes need no `api_key`. See [wallet extraction](docs/wallet-extraction.md#one-address-for-applications-written-for-the-scala-node).
- **`POST /utxo/getBoxesBinaryProof`** proves to a light wallet that boxes are, or are not, in the UTXO set, as the Scala node does; the response header `X-Ergo-Header-Id` names the block whose state root the proof belongs to. `POST /api/v1/boxes/proofs` answers the same with the block in the body. Both take at most 200 ids.
- **`GET /api/v1/boxes/storage-rent`** lists boxes whose storage rent matures in a range of heights. The three `/blockchain/storageRent` addresses still work.

### Changed

- **The native API has one address per question.** 148 addresses became 83, 8 of them only for the wallet daemon. Answers that overlapped are now one: `node/sync` for status, tips and progress, `node/info` for version and identity, `node/readiness` for health, `boxes/by-*?state=unspent`, `mempool/transactions` with filters, `network/peers?state=`, `tokens/{token_id}/holders` with all token figures, `script/explain` with cost and structure.
- **All native answers have one style.** Field names in `snake_case`, amounts as strings, lists as `items` and `page`, one error envelope, and the query names `limit`, `cursor`, `state` and `order`. Every address but the two probes refuses a query name it does not take with `400`; some ignored it.
- **A block height works wherever a block's header id does**, as in `chain/blocks/1800000`.
- **The operator's own votes need the API key.** `/api/v1/votes` showed them to everybody.
- **There is one document for the native API**, `/api-docs/openapi-native.yaml`. The former addresses of its parts lead there.
- **`POST /api/v1/transactions/check` says everything that is wrong with a transaction.** It takes the usual transaction JSON or `{"bytes": "<hex>"}`, signed or not, and answers all broken rules at once with their place and numbers, by whom a missing input was spent, and for a contract the conditions that are false with their values, such as `OUTPUTS(0).value >= 5000000: 4000000`. What only this node's pool declines is listed apart. A malformed body is refused with the exact place. It replaces `POST /api/v1/transactions/simulate`; before, it took raw bytes and gave one reason. It needs the key when `[api.script] require_api_key = true`, as `script/*` does. See [checking a transaction](docs/transaction-check.md).
- **`ergo-walletd` takes a box for missing only when the node says so.** Any other `404`, such as that of a proxy, is an error, and the daemon asks again. A proxy in front of the node has to pass on `/api/v1/wallet-sync`.
- **A fault that passes no longer ends the sync of `ergo-walletd`.** After an HTTP 500, the page of a proxy, an answer that was cut off or a refused key it asks again, with waits that grow to two minutes, and `/status` and `/wallet/status` say what is wrong. It still stops when the node's answer contradicts the chain. When the node has never seen the wallet's last block, the wallet goes on from an earlier one that both have; without one it stops and says that it needs a rescan.
- **The status of `ergo-walletd` answers at once while the node does not.** `/wallet/status` and `/api/v1/wallet/lifecycle/status` could wait until the requests of a sync pass to the node had failed.
- **The wallet and scan routes of `ergo-walletd` follow the JSON of the Scala node 6.0.9.** Many had shapes of their own. The native routes under `/api/v1/` and the wallet page are unchanged. What is different:
  - `/wallet/transaction/generate`, `generateUnsigned` and `sign` answer the transaction as JSON, not `{"transaction": {"bytes": …}}`. `sign` takes `tx`, `secrets`, `hints`, `inputsRaw` and `dataInputsRaw`; `generateCommitments` and `extractHints` take and give Scala's `tx` and hints.
  - `/wallet/payment/send` and `/wallet/transaction/send` answer the id as a JSON string, not `{"txId": …}`. The `requests` of `/wallet/transaction/*` can also issue and burn tokens.
  - `/wallet/boxes`, `/wallet/boxes/unspent`, `/scan/unspentBoxes`, `/scan/spentBoxes` and the three transaction reads answer lists of whole boxes and transactions, not `{"total", "items"}` with ids. They take Scala's filters. Without `limit` the transaction lists are whole.
  - `assets` of `/wallet/balances` and `targetAssets` of `/wallet/boxes/collect` are objects from token id to amount. `boxes/collect` answers whole boxes and the change with its tokens.
  - `/wallet/unlock`, `restore` and `rescan` answer `"OK"`, `lock` and `updateChangeAddress` `{}`; they had no body.
  - Errors are `{"error": 400, "reason": "bad.request", "detail": …, "code": …}`. The former `reason`, such as `wallet_locked`, is now `code`. A wrong password, too little funds and other causes on the caller's side are `400`, not `401` or `422`; a missing or wrong `api_key` is `403`, not `401`.
  - `/wallet/status` of a daemon that has just started answers a locked wallet, not `503`.

  Where the daemon differs from the Scala node on purpose is listed in [wallet extraction](docs/wallet-extraction.md#differences-from-the-scala-nodes-wallet-api).

- **Index events in `/api/v1/events` say `caught_up`, as the REST routes do;** it was `caughtUp`. WebSocket channels and webhooks never carried this event.
- **Lists of `/api/v1` go on after the last row, not at a count of rows.** A block between two pages repeated or hid boxes, transactions and holders.
- **`stats/difficulty`, `stats/fees` and `stats/supply` with `resolution=hour` or `day` end at the tip** when no start is given. The first two answered blocks of years ago. A page has at most 1,024 points then.
- **Large requests cost more of the budget per client.** See [the native API](docs/native-api.md#access).

### Removed

- **Native routes nobody used, or that are not the job of a node:** `batch`, `light/*`, `prices`, `protocols/*`, `script/diff`, `boxes/range` and `chain/modifiers`; also `tokens` without an id, which answered `503` in every version.

## [0.18.3] - 2026-12-31

### Added

- **`POST /transactions/unconfirmed/outputs/byErgoTree`, `GET /transactions/unconfirmed/outputs/byTokenId/{tokenId}` and `POST /transactions/unconfirmed/outputs/byRegisters`.** They answer the boxes that pooled transactions create, as a list in pool order. The two POST routes take `offset` (default 0) and `limit` (default 50); the token route is not paged. A body of the wrong type, a token id that is not 64 hex characters, and an empty or unreadable register map are `400`.

### Changed

- **A node at the tip writes much less to the disk.** The node and its extra index now wait for the disk once in 8 blocks, not at every block. With mainnet blocks both together wrote about 8 MB per block instead of about 20. After a crash or a power cut the node goes back up to 8 blocks, fetches them again and sends their events and webhooks again. It starts as fast as before. After a clean shutdown nothing is repeated, and a block that this node mined is still on disk at once. With `--ibd-flush-interval 0` every block of the state is on disk at once, as before.
- **The state snapshot for other nodes is a file.** Every 52,224 blocks (the next time at 1,984,511) a node wrote the whole state into memory: no block was applied for about 40 seconds, and about 900 MB stayed in use until a restart. It now writes the file `state-snapshot/<height>.snapshot` in the data directory while blocks go on, and serves it also after a restart. **This needs about 1 GB of disk, twice that for about a minute when a new one replaces the old one.** With less than 2 GiB free there is no snapshot; the node itself goes on. A node that is still syncing no longer makes snapshots.

## [0.18.2] - 2026-12-31

### Changed

- **A node that synced gives back most of the extra index's page cache by itself.** After 10 minutes at the tip it opens the index database again with 64 MiB instead of 256 MiB; until now that took a restart. Queries wait meanwhile. A configured `[store] indexer_redb_cache_bytes` still applies. If the database does not open again, the node stops.
- **The extra index catches up a little faster.** During a sync it writes up to 2 s of blocks at once, not 1 s: 6% faster over 22,000 mainnet blocks, with 3% fewer bytes written by the node and the same memory.
- **A sync writes about 12% less to the disk.** `[store] state_redb_cache_bytes` is 208 MiB by default (was 128 MiB) and `cache_bytes` 16 MiB (was 64 MiB). In the same test the node peaked at 1,008 MB instead of 951 MB. A node that starts at the tip uses 64 MiB for `state.redb` as before.

## [0.18.1] - 2026-12-30

**This version contains fixes and needs much less memory. Everyone who runs a node should upgrade.**

Upgrade notes:

- Configurations and data directories of 0.18.0 keep working. No new sync and no new index is needed. Blocks an earlier version rejected are validated again once at the first start.
- A node on 0.17.0 or older should go straight to this version. The upgrade notes of 0.18.0 below apply as well.
- A client that sends more than 256 KiB in a request body gets `413` on routes that do not take transactions, blocks, scripts or lists of header ids. The [configuration reference](docs/configuration.md#request-bodies) lists the routes that still take 2 MiB.
- `/wallet/check` answers `400` with the reason `wallet_locked` while the wallet is locked; it was `200` with `matched: false`, also for the right phrase.

### Changed

- **The page caches are smaller by default.** `[store] indexer_redb_cache_bytes` is 256 MiB (was 1 GiB). A node that starts with a last block at most a day old uses 64 MiB each for `state.redb` and the extra index. `peers_redb_cache_bytes` is 16 MiB (was 1 GiB). A size you set applies as before. Indexing blocks during a sync writes about a tenth more bytes to the index than with 1 GiB.
- **The AVL node cache shrinks to 16 MiB once the node is synced**, also when `[store] cache_bytes` is larger. That setting now applies while the node syncs.
- **The peer location databases are read from the file for each lookup.** A database that is replaced while the node runs is used from the next lookup on.
- **The mempool and block assembly check two more limits of their own.** The reasons are `script_policy` and `output_policy`, and the sending peer is not penalized. No mainnet transaction up to block 1,948,374 would have been declined for them. This is local policy; blocks are judged as before.
- **Request bodies are limited to 256 KiB on most API routes.** It was 2 MiB. A larger body answers `413`, on native JSON routes with the reason `body_too_large`. Routes that take mining candidates answered `400`.
- **`/wallet/check` says when the wallet is locked**, as `/api/v1/wallet/mnemonic/verify` does since 0.18.0. A phrase can be compared only while the wallet is unlocked.
- **A node that starts from a UTXO snapshot takes offers only for the heights at which snapshots are made**, on mainnet and testnet. When no part of the chosen snapshot arrives for 15 minutes although a peer that has it is connected, it asks all peers again and takes another one if there is one.
- **A peer that answers a request for a transaction with other bytes is not listened to again for that transaction.** The next peer that announced it is asked at once, and not after a timeout.
- **A handshake of full size that cannot be read costs the peer a penalty.** One that is only incomplete still does not.

### Performance

- **A node with the extra index takes less memory.** In our test it peaked near half of what 0.18.0 needs while it syncs, and stayed at about 280 MB for two hours at the tip with one peer, where 0.18.0 went on rising above 300 MB.
- `[api.peer_details]` with the city database no longer takes 135 MB of memory.
- `ergo-node revalidate` of 10,000 recent blocks takes 0.3 GB of memory instead of 2.6 GB, in the same time.
- A connected peer that sends nothing no longer holds a read buffer of up to 128 KiB.
- **A block that fails validation is validated once.** Its AD proof is still compared first, so the recorded reason is the same.
- **A block template from a full mempool is built faster.** The cost of the transaction that collects the fees is set aside while transactions are selected, so none has to be taken out again afterwards. The block holds as many as before.
- **The curve points of a box with several of them are checked once**, when the output is created, and not again when the box is first read.

### Fixed

- **Scripts are judged as by the Scala node in more cases.** Results and costs were compared with the Scala node 6.0.9 on millions of generated inputs.
- **The NiPoPoW proof a node stores for new nodes always ends ten blocks before the snapshot.** On a node that was still catching up it could end later.
- **Lists of unspent boxes by token name a box once**, also when it holds the token in more than one entry.
- **`ergo-wallet`: a condition with a constant inside is refused with an error when it is signed without the data of the next block.**

## [0.18.0] - 2026-12-29

**This version contains security fixes and the rules that are new in the Scala node 6.0.9. Everyone who runs a node or the wallet daemon should upgrade.**

Syncing is more reliable with few peers and with large blocks. A node started from a NiPoPoW proof and a UTXO snapshot syncs through to the tip and can be restarted on the way.

Recent blocks are applied in about half the time, and a node at the tip uses less CPU time and writes less to the disk.

The dashboard shows what the node is doing while it syncs, follows the system's light or dark setting and uses far less data. The REST API gets connection deadlines, a request budget on its Scala-compatible routes and size limits on `/blockchain` pages.

Releases are signed with build provenance and come with `.deb` packages. Alert rules, a Grafana dashboard and an nginx example are new.

Upgrade notes:

- **Upgrade now.** Block rule 126 of the Scala node 6.0.9 applies since height 1,948,240, which mainnet passed on 28 December 2026. Apart from the next point, the other rules of 6.0.9 have no start height and hold from the first start. A node on an older version can end up on another chain.
- **`startsWith` and `endsWith` on collections end at height 1,951,593**, about 2 January 2027. From that block on a script that evaluates one of them fails, and the box it guards can be spent only on a path that does not. The compiler no longer accepts them.
- Configurations and data directories of 0.17.0 keep working. Look for `unknown key in the config file` in the log: such a key never had an effect.
- Clients on another host, on the host of the Docker Compose setup, or behind one NAT address share 200 request tokens per second (burst 1000) on the Scala-compatible routes and 128 connections. For more requests, let a client send an `api_key` or raise `compat_refill_per_sec` and `compat_burst` in `[api.limits]`. For more connections, raise `max_connections_per_ip` in `[api.http]`, and `max_connections` (512) with it when it would be the smaller one; an `api_key` does not lift these caps. Loopback clients, a reverse proxy on the same host included, have no request budget there, unless both `local_reverse_proxy` and `local_reverse_proxy_compat_budget` are set in `[api]`.
- Installing the `.deb` over a manual installation changes nothing about the running node until you remove the old unit and binary. The [deployment guide](docs/deployment.md#debian-and-ubuntu-package) lists the commands. Configuration and data stay where they are.
- An API client that keeps a connection idle for more than 75 seconds has to reconnect, or `[api.http] idle_timeout_secs` has to be raised.
- A client of the native compile route has to accept an answer without `p2sh_address`, and a client of `/blocks` an `adProofs` that is `null`.
- A client of `/api/v1/transactions/submit` or `check` has to accept `409` for a transaction the pool already holds, and `503` from a node that is not ready, is busy or has a full pool. These were `400`.
- `/wallet/payment/send` and `/wallet/transaction/send` answer `400` with the reason when the node refuses the transaction; it was `500`. `/blocks/chainSlice` answers `400` for a range above 16,384 headers, and `/api/v1/wallet/mnemonic/verify` answers `409` while the wallet is locked; both were `200`.
- A wallet scan that compares a `Long` value now matches `Long` registers and no longer `Int` ones. Change a scan that is meant for an `Int` register to an `Int` value, and start a rescan to find earlier boxes.
- With the new systemd unit, a listen port below 1024 needs the drop-in shown in the deployment guide.
- Peers now see this node's release in its agent name, such as `ergo-rust/0.18.0`. To keep it to yourself, set `[node] agent_name` to any name other than `ergo-rust`.
- A pruned node (`blocks_to_keep` above 0) frees the space of old blocks that earlier versions kept, in small steps while it is at the tip. The database file does not shrink; the space is used again. A node that was a full archive before keeps its old blocks.
- Blocks an earlier version rejected are validated again at the first start. A node that stood on another branch because of such a rejection returns to the chain with the most work by itself, within the rollback window. For the rest, `ergo-node repair` lists what it finds; see `docs/operator-recovery.md`.
- A node whose state database fails, for example on a full disk, now exits with status 1. Let the service manager restart it, as the systemd unit does.

### Added

- **Signed build provenance for every release file.** `gh attestation verify` checks that this repository's release workflow built the file from a given tag. The [binary quickstart](docs/release-quickstart.md) has the command. Nothing is published when signing fails.
- **Debian packages for amd64 and arm64**, for Debian 12, Ubuntu 22.04 and later. They install the three programs of the Linux archive with both systemd units, start nothing by themselves, keep an existing configuration, and never delete data.
- **A container setup in the Linux release archives.** `docker compose -f deploy/compose.yml up -d --build` packages the archive's own programs. In 0.17.0 it could not build its image, neither in an archive nor in a source checkout. Both images now contain `ergo-walletd`, and their base images are pinned by digest.
- **Prometheus alert rules and a Grafana dashboard** in `deploy/`, and a [description of every metric](docs/metrics.md).
- **An nginx example for a public API** with limits for each client, and [a guide](docs/reverse-proxy.md) to what it covers and what it does not.
- **A startup warning when `nipopow_bootstrap = true`.** It states where the header chain below the proof comes from, what the node checks about it and what it does not, and what to compare with a trusted node.
- **`[api.http]`: deadlines and caps for API connections.** The listener closes a connection that does not finish its headers in 15 s or its body in 60 s, does not start its next request in 75 s, or reads nothing of a response for 300 s. It holds at most 512 connections, 128 per client address other than loopback. Connections used to stay open as long as the client kept them, in any number. Requests being answered, WebSockets and downloads that make progress have no deadline.
- **A request budget per client address on the Scala-compatible routes.** `/info`, `/blocks*`, `/blockchain/*`, `/transactions*`, `/utxo/*`, `/peers/*`, `/nipopow/*`, `/script/*`, `/utils/*`, `/emission/*`, `/api/v1/indexer/status` and `/api/v1/transactions/{txId}/detail` answer `429` with `Retry-After` above it, and a read that asks for many rows costs more. `[api.limits] compat_refill_per_sec` (200) and `compat_burst` (1000) set the size. Loopback clients, requests with a configured `api_key`, and the key-gated routes, `/mining/*` included, are not charged. With `[api] local_reverse_proxy = true`, `local_reverse_proxy_compat_budget = true` charges the clients behind that proxy, as one.
- **Work and size budgets for `/blockchain` pages.** `[api] max_index_scan_rows` (5,000,000) limits the index entries an unspent page examines, `max_storage_rent_rows` (1,000,000) the boxes in a storage-rent height range, and `max_index_response_bytes` (64 MiB) the size of a page. A request above one answers `400` naming the setting. On mainnet this refuses the unspent page of the miner fee contract and storage-rent ranges reaching more than about a year ahead.
- **`[node] ad_proofs_suffix_length`** sets how many blocks behind the best header keep their AD proof on a UTXO node. The default is 114,688 as before; `-1` stores none. A UTXO node does not need stored proofs to validate blocks. When the key is set, to any value, proofs already stored are removed once they leave the suffix: in small steps while the node is at the tip, without delaying startup or block application. The database file does not shrink, but the space is used again. `/blocks/{id}` answers `adProofs: null` for such a block. Without the key nothing is removed. Digest nodes keep their proofs.
- **The dashboard's Overview names the running sync step**: headers, state snapshot, blocks or search index, with its count, speed and time left. The header target is the median height peers report, or an estimate from block times. Genesis sync used to show "applying historical blocks" at 0% while headers arrived, and a snapshot download showed no progress and then a sync stall.
- **A "Follow system" theme, now the default** for a browser without a saved choice. The wallet daemon's page follows the system too.

### Changed

- **The script rules and costs that are new in the Scala node 6.0.9 are in this version.** Several checks are stricter, and some operations cost more. If you wrote a contract that came close to a limit, test it again. All mainnet blocks up to height 1,948,243 pass.
- **Block rule 126 (`txUnreadableOutput`) applies from height 1,948,240**, on every network, and miners can vote it off. The mempool and block assembly decline such a transaction at every height (`output_policy`), without a penalty for the sending peer.
- **The mempool, block assembly, signing and the script API have limits of their own for scripts and transactions.** Recorded mainnet transactions stay far below them. The reason is `script_policy`, `output_policy` or `serialized_form` (`too_deep` or `cost_limit` in the script API), and the sending peer is not penalized. This is local policy; blocks are judged by the consensus rules alone.
- **The mempool and block assembly leave spends of scripts whose version this node does not know to updated nodes.** This has no effect until the network activates a newer script version. The reason is `script_policy`, and the sending peer is not penalized. Block validation is unchanged.
- **The miner checks the finished block before it publishes work on it.** A transaction that fails there is left out and the block is built again.
- **A mined block is announced after this node has applied it**, not before.
- **Bootstrap from a NiPoPoW proof checks more, and falls back to ordinary header sync.** Nodes without `nipopow_bootstrap = true` are not affected. Still compare the node with one you trust.
  - If 10 minutes after the first request the proofs received cannot be used, the node syncs all headers from genesis. A data directory with headers from ordinary sync and no full block no longer makes the node refuse to start; header sync continues.
  - The node uses a proof once `p2p_nipopows` proofs from different addresses confirm it, itself included.
  - On a UTXO node the setting needs `utxo_bootstrap = true` as well. Without it the node applies every block from genesis and needs all headers, so it syncs them the ordinary way and logs a warning.
- **A UTXO node no longer stores an AD proof that is too large for one P2P message** (8,194,263 bytes). `/blocks/{id}` answers `adProofs: null` for such a block.
- **The node follows a limited number of branches beside the best one.** The others are taken once the chain needs them.
- **`[mempool] per_peer_cost_budget` counts per address and lasts until the next block.** An IPv6 /48 network counts as one address.
- **The handshake announces protocol version 6.0.9 and the node's release.** The agent name is `ergo-rust/` and the version of the binary while `[node] agent_name` is not set or is `ergo-rust`. A name the operator chose is announced as it is.
- **A pooled transaction is announced again together with the pooled transactions it builds on**, parents first, up to 100 in all. The transactions announced least recently are chosen, so every one has its turn.
- **`/utils/seed/{length}` takes 0 to 1,024 bytes** (it was 1 to 8,192) **and `/utils/ergoTreeToAddress` at most 8,192 characters**, as the Scala node 6.0.9 does.
- **A node whose state database can no longer be written stops.** It logs the cause and the free disk space and exits with status 1, so that a service manager can restart it. The next start continues from the last stored block.
- **New data directories and databases are readable and writable by their owner alone** (modes `0700` and `0600` on Unix). Existing ones keep their mode. The node warns when every user of the host can write to them.
- **Wrong API keys are limited per client address.** After ten, a client gets one try every six seconds and `429` with `Retry-After` in between. A valid key the client has sent before is still accepted then. Loopback clients, and clients that have sent the main `api_key`, are not limited.
- **`[api.script] max_eval_bytes` limits what one script of the playground holds at a time**, not all it builds. A collection that several values share counts once. The key, its default (64 MiB) and its range are the same.
- **The ErgoScript compiler has the limits and checks that are new in sigma 6.0.10.** It refuses a script the node would not read, a `val` or `def` whose declared type is not the type of its value or does not exist, and `startsWith` and `endsWith` on collections. Scripts it accepts compile to the same bytes as before.
- **Wallet scans compare `Long` and `Short` values with registers of the same type**, and a `Long` value with `R0`, the value of the box, as the Scala node 6.0.9 does.
- **`/api/v1/wallet/mnemonic/verify` answers `409 wallet_locked` while the wallet is locked.**
- **The wallet daemon warns about a password of fewer than 10 characters** when a wallet is created or restored: in the log, in a `warning` field of the answer, and on the wallet page. It is still accepted.
- **Unknown keys in `ergo-node.toml` are named in a startup warning.** A misspelled top-level key or section, or an unknown key in `[peers]`, `[sync]`, `[store]`, `[chain]` or `[mining]`, was ignored without a word, so `netwrk = "testnet"` started a mainnet node with nothing in the log. The other sections still refuse unknown keys.
- **An API or P2P address that cannot be bound is logged as an error** that says what the node runs without. It was a warning.
- **Unconfirmed balances and boxes of `/blockchain` and the native routes come from an index of the pool's outputs**, built once when the pool changes and not once per request.
- **Large reads run in bounded read lanes.** Header ranges, block batches, NiPoPoW proofs and `/blockchain/*` reads ran on the async workers or without a common bound. They now answer `503` when the lanes are full and `504` when a read takes over 30 seconds.
- **`/info` reports `isExplorer: true` when the extra index is enabled and has not halted**, also while it is syncing. It was always `false`.
- **The systemd unit for `ergo-node` is hardened.** It drops all capabilities, filters system calls, restricts namespaces and raises the open-file limit to 65,536. A listen port below 1024 now needs a drop-in, shown in the deployment guide.
- **`ergo-node init` enables the daily rotating log** in `<data_dir>/logs`, 14 files kept. Existing configs are not affected.
- **The dashboard loads and polls far less.** An untouched Overview of a synced node downloads far less than before. `/api/v1/*`, the storage-rent pages and the dashboard's files are compressed with gzip for clients that offer it, scripts and stylesheets are sent again only when they changed, and a hidden tab asks nothing. The other Scala-compatible routes answer as before.
- **The Peers and Mining pages list the first 15 peers and 10 miners** with buttons for more. Pool addresses with the same name count as one miner. A peer's height is marked only when it is five or more blocks behind.
- **The Wallet page starts with setting up a wallet**, with commands that hold this node's address and network. Moving a wallet from an earlier release is a collapsed section. The Mining page shows the settings to change while mining is off.
- **The dashboard's content security policy no longer allows inline styles, plugins or `<base>`.**
- **"Deferring far-ahead orphan header" is logged at debug.** It is expected during a first sync and filled the log with warnings.

### Performance

- **Blocks are applied with less work, and faster when the state has to be read from the disk.** The AD proof a header declares is built in the same walk over the state tree that applies the block, instead of in one of its own before it. When reads wait for the disk, the tree nodes a block needs are read in parallel. On our test machine (Ryzen 9 5950X, NVMe disk) 1,000 recent blocks took about 7.5 seconds without a network, against 14.7 with 0.17.0.
- **Mining work for a new block no longer waits for the disk.** The block can be read, and built on, as soon as it is written, and its durable commit follows. On the same machine that was after about 15 ms, against 36 to 43. The mining engine is told at once instead of asking again and again. The index still takes a block only once it is on disk.
- **A node at the tip does less.** In two runs of one hour with the extra index it used about half the CPU time of 0.17.0 beside it, and a new block takes one durable commit instead of two or more. Header sync commits less often; a crash during it repeats the last 10 to 15 seconds. Block sync writes a little more per block near the end of the chain than before.
- **The second start of a new node no longer waits for two migrations** before the API comes up. A data directory that version 0.17 synced and never restarted still runs them once.

### Fixed

- **Fixes in the validation of scripts, transactions and blocks.** Verdicts and costs were compared with the Scala node 6.0.9 on millions of generated inputs.
- **Reading and running scripts takes less time and memory.** Results and costs are unchanged by this.
- **Blocks are fetched more persistently.** The node asks several peers for a block's transactions where it needs to, and asks again after a pause of 1 to 16 minutes when none of them helped.
- **Blocks an earlier version rejected are validated again after an update**, once per version of the validation rules.
- **Choosing between branches is more reliable**, also after a restart. The blocks of the best header chain are downloaded before all others.
- **A sync from few peers keeps its speed when blocks are large.** Each peer is asked for as much as it delivers quickly, at most 7 MiB of transactions at a time. A section counts as late when its peer stops sending or after 30 seconds, not while it is on the way or waits for this node. Answers to the node's own requests do not count against a peer's traffic limit; the 20 MB in 10 seconds hold for everything else it sends. A node that lost its last peer dials again within 5 seconds, not 30.
- **Peers can sync from this node alone.** A peer that has no headers yet is offered them from genesis on, and a request for many blocks is answered in messages of about 2 MB, as the Scala node does, as many as the connection has room for.
- **A section that several peers did not deliver is asked of peers that were not asked yet**, starting with those that announced the block. An answer without any section counts as not delivered, without a penalty.
- **`/blocks/at/{height}` names the block of the best header chain first at every height of a chain switch**, as the Scala node does. After most switches it named the replaced block first, and the explorer page opened that one. Databases of earlier versions are read in the right order; nothing is rewritten at the start.
- **`/blocks/{id}` answers `404` for a stored block whose transactions this version does not read**, as the Scala node does, and lists leave it out. The extra index and the wallet daemon wait below it and go on when the chain has another block at that height. `ergo-node revalidate` names it.
- **A new header its announcer does not send yet is asked for again** after half a second, and of the same peer when there is no other. A peer can announce the block it mined a moment before it serves it.
- **Connections to Scala nodes before 6.0.9 come up more reliably.** This node's first message waits until the other side has sent one, for at most a second.
- **The extra index reports `syncing` while it still holds a replaced branch.** After a reorg to a branch with more work but fewer blocks, it reported `caughtUp` until the new branch reached the old height. In that time, a transaction of a replaced block was shown as `confirmed`, and its boxes counted in address balances.
- **The systemd unit for `ergo-walletd` starts on systemd versions that show credential files with mode 0440**, such as the one in Ubuntu 24.04. The daemon refused its own key files there with "must not be accessible by group or other users". Files outside systemd's credential directory still have to be private to their owner.
- **`docker build` from a source checkout works again.** It failed because `ergo-wallet` was built without the feature it needs.
- **A node started from a NiPoPoW proof syncs past the first 128-block difficulty boundary above it.** The difficulty calculation needs headers from up to 1,024 blocks back. The node looked for them only through parent links, which end where the proof skips a height, and headers stopped there. It now keeps the proof's own chain and reads the older headers from it. A header missing from both is requested from peers.
- **The first block after a UTXO snapshot is accepted, and judged by the parameters and rules in force on the network.** That block starts a voting epoch, and a node that starts there has not seen the epoch before it. Later epoch starts are counted as before.
- **A fast sync can be stopped after the proof is applied and before the snapshot is installed.** The data directory then refused to open with a `HEADER_CHAIN_INDEX` coverage gap. An affected directory is corrected the next time it is opened. An unfinished snapshot download starts over.
- **The status of the API stays current while the node catches up.** Blocks are applied in turns of about half a second, with other work in between. The status names the step before a snapshot is put together and installed.
- **`/api/v1/chain/spending-context` and `/api/v1/chain/snapshot` answer `503 node_not_ready` before the first block is applied**, not `500`.
- **A snapshot download is no longer reported as a stalled sync, and a header chain stuck below the height peers report is.** The dashboard shows the download percentage and the install step.
- **A fast-synced node no longer logs an error and up to 22 warnings every second** for data it is not expected to have, and `/info` reports the genesis id instead of zeros.
- **Block candidates can be built right after a snapshot install**, instead of only after ten more blocks. On a node started from a NiPoPoW proof, candidates also failed at each 128-block difficulty boundary in the first 1,024 blocks or so after the proof, because the builder did not find the older headers the difficulty calculation needs. It now reads them from the proof's chain.
- **The check of a NiPoPoW interlinks proof runs in a loop instead of recursively**, so the stack it uses no longer grows with the length of the proof.
- **A requested section too large for one message is left out, and the sections after it are sent.** Snapshot parts and NiPoPoW proofs are served within the same limits as blocks.
- **Snapshot chunks of up to 18 MiB are accepted while a snapshot is downloaded.** Chunks this node serves stay within 4 MB, because nodes in use refuse larger ones.
- **A transaction one peer fails to deliver is fetched from another peer that announced it.** When a request timed out, the peer left, or its copy failed for a reason the transaction id does not cover, the transaction was forgotten or marked received. Up to eight other announcers are now remembered. A transaction that cannot be taken yet (unknown input, full pool, lost double-spend) can be fetched again after 60 seconds.
- **Transaction bytes that failed admission on the current tip are not validated again** when another peer sends them, and that peer is not penalized. A repeated answer from a peer that was asked is ignored.
- **The record of peers that may still answer a timed-out request is limited** to 12,000 entries per peer and 96,000 in total. It had no limit within its 60-second lifetime.
- **A SyncInfo V2 message whose newest header fails its own proof of work no longer marks the peer as ahead.** It is treated like a message with an unreadable header, without a penalty.
- **The unconfirmed transaction routes and the wallet show the transaction ids of the mempool.**
- **The miner still builds a block when it cannot build the emission transaction**: it leaves that one out with a warning.
- **Blocks that are not needed any more are removed**, on a pruned node all below its retention, which moves by a voting epoch of 1,024 blocks at a time.
- **A damaged `peers.redb` no longer keeps the node from starting.** The file is renamed to `peers.redb.corrupt-<unix time>`, and the node learns its peers again.
- **The error for a damaged database names the file and the next step**, at startup and in `ergo-node doctor`.
- **The node says when disk space runs low**: a warning below 5 GiB free for the data directory, an error below 1 GiB.
- **The peer address book waits for the disk at most once a minute**, and not at all when nothing changed. It did so for every update, on the node's main loop.
- **The resident memory figure in `/metrics` comes from `/proc/self/status`**, which takes much less CPU time than `smaps_rollup`.
- **`ergo-node doctor`, `ergo-node utxo-stats` and backups report `unreadable_boxes`** apart from corruption.
- **The extra index, the wallet daemon and the REST API read and show boxes more reliably.** No index is rebuilt.
- **`/blockchain` and the native index routes answer while a new block is being indexed.** They serve what the index holds as long as it is within two blocks of the tip; only a lookup that finds nothing answers `503`. All `503` answers of `/blockchain` carry `Retry-After`. `/api/v1/transactions/{txId}/status` no longer calls a transaction of the newest block `unknown`.
- **`/api/v1/transactions/submit` and `check` name the reason of a refusal**, such as `insufficient_fee`, `double_spend`, `script_error`, `known_invalid` or `script_policy`, each with an explanation.
- **`/peers/all` and `/peers/connected` give the `restApiUrl` a peer advertises.** It was always `null`.
- **`/blocks/chainSlice` refuses a range above 16,384 headers** with `400`, as the Scala node does. A range that is only written wider than the chain still works.
- **Repeated requests to `/api/v1/stats/fees` and the token holder routes reuse their results.** Fee statistics are kept per block, holder rankings until the next block. A holder ranking also respects `max_index_scan_rows` and is marked `scan_capped` when it stops there.
- **`/api/v1/indexer/status` no longer answers `500` until restart** after a read while the index was migrating. `/api/v1/transactions/{txId}/detail` answers from the mempool while the index store is not open.
- **`/api/v1/prices` counts only well-formed pools of the requested token toward its limit**, not every box with the pool template.
- **`/api/v1/protocols/sigmausd/state` finds the bank.** The decoder looked for a bank NFT id that does not exist.
- **A panic in an API handler answers `500` and is logged.** The connection used to close without an answer.
- **The Scala-compatible routes accept one trailing slash**, and the `/blockchain` routes that take an address or ErgoTree in the body accept bare text as well as a JSON string, whatever the content type.
- **Addresses are limited to what a box can hold.** Address text longer than 6,400 characters is refused. An address is made from the script alone, not from bytes after it, and a script longer than 4,096 bytes has none: `POST /api/v1/boxes/decode` answers `address: null` for it.
- **A compilation of ErgoScript ends when its request times out**, and long scripts compile faster. The compiled bytes are the same.
- **P2SH addresses that can never be spent are no longer given out.** A P2SH script is read under tree version 0 when it is spent. For a script that needs tree version 3, `POST /script/p2shAddress` now answers 400, and the native compile route leaves `p2sh_address` out and says why in `p2sh_unavailable`. Scripts without such features work as before, and P2S addresses are unchanged.
- **`POST /api/v1/script/inspect` computes the P2SH address from the script, like the compile route.**
- **With several key files in the wallet directory, the daemon uses the one that belongs to the wallet database**, in whatever order the file system lists them, and names the others in the log. It took the first one listed. Without a database it takes the first by name that the password opens. No file is changed or removed, and unlocking is refused only when none fits.
- **The wallet refuses to build a transaction that would burn tokens nobody asked to burn**, in sends, reward sweeps and maintenance jobs. A send request that names one token twice now pays the sum; it paid the last amount.
- **A payment through the node-compatible wallet routes no longer spends boxes that a pending transaction already spends.** This covers `/wallet/payment/send`, `/wallet/transaction/send`, `generate`, `generateUnsigned` and `/wallet/boxes/collect`; the native routes left such boxes out already. Both also know a transaction sent a moment ago. If only such boxes are left, the answer is `insufficient_funds` and names the amount that waits.
- **The node-compatible wallet routes use `registers`, `inputsRaw` and `dataInputsRaw`**, as the served API document says. A raw box is named by its bytes and has to exist on the chain or in the pool. A register that is not valid answers `400`.
- **A refused or unanswered send says so.** The node-compatible send routes answer `400` with the reason when the node refuses a transaction, and treat a transaction the pool already holds as sent. When the node does not answer in time, the `503` names the transaction id, because the node may have taken the transaction; look it up before sending again. A new block arriving during a submission no longer hides that the transaction was accepted.
- **The wallet daemon does less work per block, per chain switch and during a restore** in a wallet that has held many boxes. Mining rewards mature without a pass over every box, a switch rewrites only what the removed blocks changed, and rewards found by a UTXO discovery stay mature after one. A restore keeps using the node's address index when an address has large transactions.
- **Automatic selection adds a box when the chosen ones cover the amount exactly but leave tokens over**, so that the change box for the tokens has a value.
- **`GET /wallet/transactions` and `/wallet/transactionsByScanId/{scanId}` filter by `minConfirmations`, `maxConfirmations`, `minInclusionHeight` and `maxInclusionHeight`.** As on the Scala node, heights and confirmations cannot be combined (`400`).
- **A second process that opens a wallet database in use is refused before it reads the file.** `ergo-node wallet-scan-utxo` or `ergo-walletd` started beside a running daemon could cut off the end of an encrypted `wallet.redb` that was growing at that moment, and the message called the database corrupt. It now says that the database is open in another process.
- **`ergo-walletd init` defaults `--node-url` to `http://127.0.0.1:9099`**, the address `ergo-node` listens on by default. It was port 9053. Existing daemon configs are not affected.
- **`ergo-node` and `ergo-walletd` no longer write color codes into redirected output or the journal**, and they honor `NO_COLOR`.
- **A peer that advertises an `https` REST URL is logged at debug** instead of raising a warning. Malformed URLs still warn once.
- **The release archive contains the wallet setup, Lithos, events and miner operator control guides** that messages from the binaries refer to.
- **The dashboard reports a stopped sync only after watching the step stand still**, names error answers and the request limit instead of a lost connection, and shows one state for the search index everywhere.
- **"Save votes" no longer clears the saved targets when the Voting page had not read them yet.** A save replaces the whole set. After a failed first read the page had no rows, so it saved an empty set and reported "Cleared all votes".
- **The dashboard reads the node's settings again after a restart.** An open page kept showing the search index and mining as off, and the earlier reward address, until it was reloaded.
- **Dashboard text is readable in every theme**: contrast meets WCAG AA, nothing is smaller than 11 px, and peer details are no longer cut off. Characters that reorder or hide text are removed from peer names.
- **The wallet daemon's page explains refusals** instead of showing codes such as `node_unavailable`, shows the locked wallet at once, and lists the receiving addresses again after the next unlock. A new wallet no longer starts with the steps for recovering one. Links to an explorer page that the daemon does not have are gone.
- **Documentation:** README memory and disk figures, mode status (Modes 3, 4 and 5 are Partial) and the wallet description are updated. The release quickstart no longer shows `--reward wallet`, which `ergo-node init` rejects. `/api/v1/health` is described as `200` during the initial sync too; use `/api/v1/node/readiness` to decide whether to send traffic.

## [0.17.0] - 2026-12-17

This release removes a depth limit on sigma propositions that scripts build while they run, which made the node reject valid blocks; adds `ergo-node repair` and `ergo-node clear-invalid` for a node that an earlier version left stopped below a block it wrongly rejected; and fixes script reader differences the nightly fuzz run found. Upgrade note: a node that an earlier version stopped below a valid block stays there after the upgrade, because the rejection is stored. Stop the node and run `ergo-node repair <data_dir>`, then follow its report: resolve any refusal it lists, run it again with `--apply` (adding `--header <id>` when the report asks you to choose between branches), and start the node.

### Added

- **`ergo-node repair <data_dir>`** reports heavier branches blocked by earlier validation marks. Inspect them with `repair` or `doctor`, then use `repair --apply` to clear one eligible root for normal validation. Startup warns about nearby blocked branches.

- **`ergo-node clear-invalid <data_dir> --header <hex id> [--dry-run]`.** Offline maintenance command that clears durable full-block-validation marks (`pow_validity = 3` -> `1`) left by an older binary on a named header and its marked descendants, and recomputes the best-header pointer and header-chain indexes in the same write transaction without touching the full-block tip, UTXO state, or applied blocks. Refuses unknown headers, invalid parents, and PoW-invalid headers (`pow_validity = 2`), leaves PoW-invalid descendants and their subtrees marked, prints a JSON report, and is idempotent on repeated runs.

### Fixed

- **A script may build a proposition of any depth while it runs; relay, block assembly and signing decline one deeper than 110.** A `Fold` over a long collection can build a `CAND` or `COR` chain as deep as the collection, whether the script returns the chain or drops it. The depth bound of 110 applies to propositions the reader parses; one built during evaluation is limited only by the script's cost. Since 0.14.0 (#718) the node failed the input once such a chain grew deeper than 110, so a block containing such a transaction failed validation here. Block validation now accepts it. The node still declines such a transaction as local policy: the mempool rejects it with reason `script_policy` without penalising the peer that sent it, block assembly leaves it out, and signing fails with the depth error, since a reduced transaction carries each proposition in the reader's format. No such transaction is in the mainnet chain to date.
- **A constant placeholder takes its type and index bound from the constant store current where it is read, including one a nested script left behind.** sigma-state installs a script's constants on the reader after reading them and gives the previous ones back only when the script parses. A size-delimited box script that fails a validation rule is kept unparsed and leaves its constants installed, or, when it fails before installing them (an `Option` constant in a version 0 script, a method that does not resolve in a box register among its constants, or the 4096-byte script limit), leaves the constants that were installed before it. A script that parses gives back the constants that were installed once its own constants were read, so a store left by a box script among its constants stays installed after it. A placeholder read later in the enclosing script, in a later register or context extension value of the same transaction, or in the segregated constants of a later output script then takes its type from those constants and fails past their end. Outside any script (a context extension or register value, a box candidate, a standalone constant) no constants are installed, so every placeholder there fails, also one under a cast, `sigmaProp` or `size` inside a tuple or collection. The node typed such placeholders against the enclosing script's own constants and accepted placeholders outside any script under a typed node. In a script below version 3 the store changed the written script (an inserted cast to `Long` of an `Int` placeholder), and so the transaction id; elsewhere it changed which placeholders were accepted and which scripts passed the type checks of the operations reading them. A box constant whose register holds such a placeholder is now also evaluated with the types it was read with. A placeholder in a tuple or collection of a register or context-extension value likewise keeps the type it was read with when a box script later in the same value leaves other constants installed; the node took that item's type from the constants left at the end of the value, so it refused such a value when those held no constant at that index, and rule 1019 (`CheckV6Type`) judged the value by the later type. Every other item of such a value that is an expression now also has the type the parser built it with, type variables included, as sigma-state keeps each node's type: rule 1019 now refuses an item whose type is or holds an `Option`, `Header` or `UnsignedBigInt`, such as `Option.map` or `CONTEXT.headers`, and `Option.map` on a receiver of another type (whose type stays `Option[R]`), which the node accepted; and the node now accepts an item that is a function application or that uses a binding from an earlier item of the same value, which it refused. Checked against sigma-state 6.0.6 and 6.0.7. Found by the fuzz run.
- **A size-delimited script whose root fails rule 1001 (`CheckDeserializedScriptIsSigmaProp`) is rejected, not kept unparsed, when the root holds a box value whose registers hold an item that is not an evaluated value: a cast or a placeholder inside a tuple or collection, also in a box nested in a register.** sigma-state prints the refused root into the validation exception. Printing such a box evaluates its registers and throws an `AssertionError`, which no script reader catches, so the transaction holding the script fails to parse. The node kept such a script unparsed and accepted it. A root that refers to such a box through a placeholder is still kept unparsed, as are boxes whose registers hold only constants. Checked against sigma-state 6.0.6 and 6.0.7.
- **A script that compares a variable with a value of another type after a box value whose script binds no variable is rejected.** sigma-state keeps the type of each variable binding in one map on the reader, which the scripts of box values in the script also write. A box whose scripts bind nothing leaves the map as it was, so a later use of a variable keeps the type it was bound with, and building a comparison of two different types fails. The node forgot every binding's type at any box value while reading a script, so it accepted such a comparison. It now keeps the types when reading the box recorded no binding.
- **Verification now decides whether a script uses deserialization from the flag its read left, as sigma-state does.** Whether a spend charges two units per script byte and substitutes `DeserializeContext` and `DeserializeRegister` nodes depends on the script tree's `hasDeserialize`. For a tree read from bytes, sigma-state takes the reader's flag once the body is read, and a box script in the body that is kept unparsed while its body is read does not put that flag back. The node looked at the nodes the body holds instead. So a script whose body holds a deserialize node and then such a box reduced through substitution where sigma-state evaluates the node and fails, and a script without one skipped the charge where sigma-state applies it. The tree reader now keeps the flag as sigma-state does, including where an unknown method stops the read, and verification uses it.
- **A box value whose script was kept unparsed after its body was read past the end of the box now evaluates.** A size-delimited box script that fails a validation rule is kept unparsed, and before that its body can be read up to the script's 4096-byte window, beyond the box. sigma-state keeps the box it parsed. The node read such a box again from its own bytes when a script used it, ran out of bytes inside that window, and failed the script; it now keeps the box as parsed, also when the script is in a box in a register or among the box script's constants. `bytesWithoutRef` and the cost of `Global.serialize` of a box now come from the parsed register values rather than from reading the register bytes again, so a box holding such a box in a register evaluates too. The storage-rent output check compares such a box by the id of the box as parsed, instead of failing the transaction.
- **A box value whose index is 32768 or more now fails wherever it is written: a transaction holding one in a context extension value, an output register, or a constant of an output script that is not kept unparsed fails to parse, and `Global.serialize` (alone or in a collection) of such a box fails the script.** sigma-state keeps the index as a signed 16-bit number and fails to write a negative one; `ErgoTransaction` writes the transaction while parsing it. Inside an output script kept unparsed such a box is accepted, as before, and a box read with `Global.deserializeTo[Box]` keeps its `id`, `bytes`, `bytesWithoutRef`, `creationInfo` and `R3`. Checked against sigma-state 6.0.6 and 6.0.7. Found by the fuzz run.
- **An Autolykos v1 PoW distance `d` is written as ergo-core and sigma-state write it, each in its own codec, and a header value in a script refuses a `d` of `2^255` or more.** Block headers (peer messages, NiPoPoW proofs, header ids) keep accepting any `d` of up to 255 bytes, as ergo-core does, and are now written with `d` stripped of leading zero bytes and zero as one `0x00` byte; a header's id is the hash of those bytes. The node wrote the received `d` back unchanged, so a v1 header that arrived with `d` as an empty field or with a leading zero byte got another id here than in ergo-core. Every v1 header in the mainnet chain already carries the stripped form, so no stored header id changes. Header values in scripts (SHeader constants, `Global.deserializeTo[Header]`, `Global.serialize`) now refuse a `d` of `2^255` or more, as sigma-state does, where the node accepted it; they are written with `d` stripped and zero as an empty field, and keep the bytes they were read from, whose hash is the header's id. Transaction ids are computed from the written form of each output's script, so a transaction whose output script held a header constant with a v1 `d` in another form (zero as one `0x00` byte, or with a leading zero byte) got a different id on this node than on sigma-state, and a block containing it would have failed validation here; no such transaction is in the mainnet chain to date. `SHeader.powDistance` is the unsigned value of `d`: for the 898 of the first 2,000 mainnet headers whose `d` starts with a byte of `0x80` or above it was negative here.
- **`Global.some[T](x)` resolves a type variable in `[T]` from the static types of the receiver and argument.** sigma-state specializes the method against those types when it reads the script, and refuses the call when the specialized result type has no runtime type: a type variable left unbound, or a function of more than one argument. So `some[Q](1)` returns `Some(1)`. The node refused every call whose `[T]` held a type variable, so a transaction using such a call failed validation here. The evaluator now also keeps the types of earlier bindings past a box constant whose script, registers and nested boxes bind no value, as sigma-state does (it parses that script on the same reader), so `some[Q](x)` resolves there and the evaluator's runtime type checks apply there too. Where the node's typer does not determine the argument's type, as after a box constant whose script binds a value, the node still refuses a type variable in `[T]`, where sigma-state may accept the call.
- **`Global.serialize` of a box whose register holds a node other than a constant evaluates, at the cost sigma-state charges.** A box register is read as an expression of which only the outer node must be a value, so a tuple or collection register can hold any node as an item (a constant placeholder, `HEIGHT`, a cast, a comparison, a function, a method call, ...), and a register can be the group generator or a packed `Coll[Boolean]`. Such boxes are valid outputs. sigma-state writes each register back as the nodes it read and charges each write of its serializer: 1 for an opcode, a type code, a tuple's item count, another single byte or an option tag, 3 for a numeric field (a collection or argument count, a function argument's id, a placeholder index), nothing for the id of a `ValUse` or `ValDef`, and 3 plus the length for packed bits and for a type variable's name. The node costed only constants and tuples or collections of them, and failed the script on any other node, so a spend whose script serializes such a box (`SELF` or any other) failed validation here, and so did a block containing it. It now charges every node its expression writer emits, in write order, so a script that runs out of cost inside the call stops at the same total. Checked against sigma-state 6.0.6 and 6.0.7.
- **A comparison whose operand is an all-constant `Coll[Boolean]` collection is written as sigma-state writes it, as a packed collection (`0x85`).** sigma-state writes each operand of a comparison as it writes any value, so such a collection is packed there as everywhere else. The node wrote it one byte per item (`0x83`), so a box script, box register or context-extension value holding such a comparison was written with other bytes, and the box and transaction ids differed from sigma-state's; a block containing such a transaction would have failed validation here. `Global.serialize` of a box whose register holds such a comparison now evaluates at the cost sigma-state charges, where the node failed the script. When the collection is the first operand, the written bytes read back as two Boolean constants, in sigma-state as in the node, so the compiler now refuses a literal `Coll[Boolean]` as a comparison's first operand rather than emit a script that reads back as another comparison. Checked against sigma-state 6.0.6 and 6.0.7.
- **A method that does not resolve fails the read wherever no size-delimited script keeps it unparsed.** sigma-state throws a validation exception at such a method (rule 1010 for an unknown type, 1011 for an unknown method). A script with the size bit catches it and is kept unparsed; a script without the size bit turns it into a serializer error that no enclosing script catches; outside any script nothing catches it. The node noted the method and read on, and only a size-delimited script acted on the note, so it accepted such a method in a register or context-extension value of a transaction, in a register of a box held in a script without the size bit (also when that script is a box script nested in a size-delimited one), and in a standalone constant, and a script that read a box holding one with `Global.deserializeTo[Box]` went on where sigma-state fails. Such transactions now fail to parse and such spends fail where the node reads them at the activated version (block and mempool validation); a read without one (the check of a relayed transaction's id, a fee peek, an API view) still reads such a method and leaves the decision to that read. The indexer's template hash of a script kept unparsed whose constants hold such a box is now the hash of the whole script, as in the Scala indexer. Checked against sigma-state 6.0.6 and 6.0.7. Found by the fuzz run.
- **A variable is typed by the latest binding of its id on the transaction or box being read, wherever that binding was made.** sigma-state keeps one store of binding types per reader, written by every script, register and context-extension value read on it and never reset within a transaction, so a variable used in an output register, a context-extension value or a script takes the type it was bound with in the box's own script, an earlier output's script, a context-extension value, a function's arguments, or a box value read in between that rebinds it. The node typed only the bindings made in the same script or value, and forgot every type at a box value whose script bound a variable. It therefore refused a register or context-extension value that uses such a variable, as in a tuple holding the variable an output's own script bound, and accepted what sigma-state refuses by those types: a script whose root (without the size bit) is such a variable of a type other than `SigmaProp` (rule 1001), a comparison of such a variable with a value of an incompatible type, and a collection item of another type than the collection's. Checked against sigma-state 6.0.6 and 6.0.7, with boxes and transactions read at tree version 3 as the Scala node reads them.
- **Evaluation checks a variable or placeholder against the type its read gave it.** sigma-state keeps in each `ValUse` and `ConstantPlaceholder` node the type it was read with and checks evaluated values against it, as in a block's definitions, comparison operands, collection items and `if` branches. A placeholder read after a size-delimited box script that was kept unparsed takes its type from that script's constants, which stay installed, and a variable read after a box value whose script rebinds it takes the new binding's type, in a script and in an expression deserialized from a context variable or register. The node typed those nodes from the tree's own constants and bindings or not at all, so it skipped the checks and accepted such spends; it now keeps the types the read gave them (`ErgoTree::read_types`) and checks against them. Checked against sigma-state 6.0.6 and 6.0.7, and against the 6.0.6 verifier for the deserialized expressions.

## [0.16.0] - 2026-12-11

This release lowers the memory a syncing node holds, makes wallet spending work against a pool that is large or holds a transaction in another encoding, teaches mining to remember pooled transactions that fail its candidates, and fixes two script re-encoding differences the nightly fuzz run found. The two state caches now default to 64 MiB and 128 MiB, from 1 GiB each: syncing 50,000 mainnet blocks from height 1,050,605 on a 32-core machine peaks at 0.9 GB of memory, where the old defaults peaked at 3.6 GB, and syncs about three times faster on a host limited to 4 GB, at 17% more wall time on a host with memory to spare. A node that sets the cache keys keeps its values. The indexer moves its template and token lists to their own tables (index schema 4), migrating in place in one cancellable background transaction on first start. Mining remembers a pooled transaction that fails in this node's candidates instead of revalidating it for every candidate build, and evicts one that fails at three heights. The two re-encoding fixes change transaction ids: a transaction whose output script held a FunDef without type arguments, or an arithmetic operand typed through a tuple with an `Any` element below tree version 3, got a different id on this node than on sigma-state, and a block containing it would have failed validation here; no such transaction is in the mainnet chain to date. Every stored mainnet block from 1 to 1,927,190 validates under this binary (`ergo-node revalidate --check-reemission-rules`). Upgrading changes no UTXO state and no wallet data: stop the node and `ergo-walletd`, replace the binaries and start them again; the first start migrates the indexer in the background, and an index migrated or created by this release does not open in an earlier release, which deletes it and re-indexes from genesis.

### Changed

- **The state caches are small by default: a 64 MiB AVL arena (`[store] cache_bytes`, was 1 GiB) and a 128 MiB `state.redb` page cache (`[store] state_redb_cache_bytes`, was 1 GiB).** To sync faster on a host with memory to spare, raise both, for example back to 1 GiB each, and lower them at the tip; a UTXO node logs this suggestion at startup when its store is empty or more than 10,000 blocks behind its best header and neither cache is above its default. Syncing 50,000 mainnet blocks from height 1,050,605 on a 32-core machine, the old defaults took 14% less time and 16% less CPU and peaked at 3.6 GB RSS, where the new ones peaked at 0.9 GB. On a host limited to 4 GB of memory the old defaults synced about three times slower than the new ones. A mainnet node with the indexer and mining on, the new state defaults and a 256 MiB indexer budget held about 0.95 GB at the tip after 21 hours, where on 1 to 2 GiB caches it passed 1.4 GB within 3 hours and was still climbing. A node that sets these keys keeps its values. The indexer and peer budgets are unchanged.
- **The indexer stores template and token box lists in their own tables (index schema 4).** Each indexer table now holds one kind of record. Address box and transaction lists stay in `segments`, unchanged. Template and token lists move to `template_segments` and `token_segments`, keyed by the template hash or token id and the page number. Rebuilding the template and token lists clears those two tables in one step instead of deleting rows one by one, and a template or token lookup no longer formats and hashes a key for each page it reads. An existing index is migrated in place in the background on first start, in one transaction that checks every row it moves. An address box list with missing or inconsistent rows is rebuilt from that address's own transactions, and the template and token lists are rebuilt from the box table if any of their rows fail the check. Migrating a copy of a 45 GB mainnet index took 67 seconds; it moved 194,481 rows and found nothing to repair. An index migrated or created by this release does not open in an earlier release, which deletes it and re-indexes from genesis.
- **The indexer no longer deletes its database when a schema migration fails, or when the database was written by a newer build.** It halts (`haltReason` `schema-newer` or `migration-failed` in the indexer status) with a log message naming the problem. A newer build's database is left unchanged, so that build can still use it; after a failed migration the database stays at its last committed schema version, and the operator can retry after a storage problem is cleared or delete the database to re-index from genesis. An older schema with no migration path is still deleted and rebuilt, as before.

### Fixed

- **`ergo-walletd` spending commands work when the node's pool holds a transaction in another encoding, and when the pool is larger than fits the 8 MiB spending context.** The node listed each pool transaction as the bytes it received, and the daemon refused the whole context when an entry differed from its own encoding of the same transaction, although the transaction id, signed bytes and box ids were the same. Every signing, sending and sweep command then failed with `invalid node spending context`. The node now lists pool transactions in its own encoding, reusing the encoding while the next listing includes the same transaction, and the daemon takes inputs, outputs and ids from the parsed transaction whatever its encoding. Separately, a pool over about 3.9 MiB of transactions made the context unavailable (`node signing context unavailable`), while the pool may hold 64 MiB. The node now refuses an over-budget `GET /api/v1/chain/spending-context` with the reason `spending_context_over_budget`, still with HTTP 503. Only on that reason does the daemon read its hints and send a `POST` to the same path, naming its unspent box ids and the trees of its tracked keys, and, in separate fields, the unspent boxes of its scans and watch-only accounts and the trees of exact-tree scan rules. Scan boxes and trees are named while they fit the 4 MiB request, so scan matches beyond that are not requested. A node with a larger pool then lists the relevant pool transactions and marks the response `mempoolComplete: false`. Pool spends of the wallet's own boxes (confirmed, immature, and its unconfirmed outputs) are always listed, with their relevant parents in the pool, or the context stays unavailable as before. Other pool outputs to its keys and scan matches follow in pool priority order, in connected groups that are listed whole or left out together when they do not fit; a transaction that spends an always-listed one competes on its own. A wallet balance with `includeUnconfirmed=true` then marks its unconfirmed delta `mempoolComplete: false`, and the compat `GET /wallet/balances/withUnconfirmed`, which has no such field, answers HTTP 503 `node_unavailable` as it did for an over-budget context. Unrelated pool outputs are not listed, and a named input or signing input that is not found then says the pool listing is incomplete. A complete context omits the new field, so an older daemon reads it unchanged, and `GET` keeps its behaviour. The `POST` body is limited to 4 MiB, and the node answers HTTP 408 `idle_timeout` when it does not arrive within 10 seconds. When the `POST` fails the daemon keeps the `GET` answer; it does not send it again for an hour after a `404` or `405`, or for five minutes after a failed connection or a `413`.
- **Mining: a pooled transaction that fails validation in this node's candidates is validated once per parent, while the per-parent memory has room, and evicted after failing at three heights.** Mempool admission predicts the next block with a placeholder miner key, timestamp and votes, so a script that reads those values could pass admission, fail every candidate, be validated again by every candidate build up to the full block cost, and stay in the pool. Candidate selection now remembers such a failure: later builds on the same parent skip the transaction while the memory of 4,096 transactions per parent has room, the next height tries it after the other public transactions, and after three failing heights it is evicted with its descendants (eviction reason `CandidateInvalid`) and not fetched from peers again while the invalidation cache holds it. Each transaction is validated with a cost limit of what the candidate can still accept; a stop at that limit is a `cost_budget` exclusion, not a suspect, and it counts towards eviction only when the transaction already needed more than the mempool's `max_tx_cost`. Failed validations and cost stops are bounded per build; past the bound, the remaining transactions wait for another build on the same parent (`failed_work_budget`, or `cost_budget` when the admission cost exceeds what remains), which the node schedules while the remembered results have room. Details are in [miner operator controls](docs/miner-operator-controls.md).
- **A script's function definition without type arguments (opcode `0xD7` with a type-argument count of 0) is written back as a value definition (`0xD6`), as sigma-state writes it.** The node wrote it back as `0xD7` with the zero count. Transaction ids are computed from the written form of each output's script, so a transaction with such an output script got a different id on this node, and a block containing it would have failed validation here. No such transaction is in the mainnet chain to date. Found by the nightly fuzz run.
- **In scripts below version 3, an arithmetic operation (`+`, `-`, `*`, `/`, `%`, `min`, `max`) casts its narrower operand to the wider type also when an operand's type comes from a tuple with an `Any` element, as sigma-state does.** In `{(x: (Long, Any)) => x._1 + SELF.R0[Int].get}`, the node did not insert the cast of the `Int` to `Long`, and wrote the script back without it. Transaction ids are computed from the written form of each output's script, so a transaction with such an output script got a different id on this node, and a block containing it would have failed validation here. No such transaction is in the mainnet chain to date. Found by the nightly fuzz run.

## [0.15.0] - 2026-12-02

Block validation takes well under half the processor time and memory it did, two mempool lookup routes are added, and script evaluation, block-section checks, peer sync and the mempool's per-peer budget are fixed. Checking mainnet blocks 1,800,000 to 1,927,190 with `ergo-node revalidate --check-reemission-rules` on a 32-core machine takes 528 CPU-seconds with this release's binary, where 0.14.0's takes 1,347, and peaks at 3.2 GB of memory, where 0.14.0's peaks at 8.8 GB. `ergo-node` now allocates with jemalloc on Linux and macOS, so building it from source needs a C compiler and `make`. Every stored mainnet block from 1 to 1,927,190 validates under this binary (`ergo-node revalidate --check-reemission-rules`). Upgrading changes no data: stop the node and `ergo-walletd`, replace the binaries and start them again.

### Added

- **`GET /transactions/unconfirmed/inputs/byBoxId/{boxId}` and `GET /transactions/unconfirmed/outputs/byBoxId/{boxId}`.** The first answers the pool input that spends a box, followed by the spent box's fields; the second answers the pool output with that id. A box the pool does not touch is `404` with the `not-found` error body, and an id that is not 64 hex characters is `400`. The input route resolves the spent box from the committed UTXO set, so a pool transaction that spends another pool transaction's output answers `404` there.

### Changed

- **A box's script is parsed once and shared by the boxes that carry it.** A few hundred scripts guard nearly every box, so the box readers keep the scripts they parsed and give the next box with the same script bytes the same parsed tree, skipping the parse, the acceptance checks and the canonical re-serialization. A script is kept only when its parse depended on nothing but its own bytes and the reader's settings: it was read at the top level of its reader, against no earlier variable bindings, and no tree, the script or one nested in a box it holds, was kept unparsed on the way. What the parse leaves on the reader (recorded group elements, bound variables) is restored on each use. At most about a thousand scripts are kept; pay-to-public-key scripts are not. `ergo-node revalidate --script-sharing verify` parses every script as before and compares it with the shared one, failing on any difference; over the stored mainnet chain to height 1,927,190 it compared 24,779,383 parses and found none. `--script-sharing off` parses every script. Checking mainnet blocks 1,800,000 to 1,927,190 with `ergo-node revalidate` on a 32-core machine takes 32% less time (34.0 s, from 49.9 s) and 40% less peak memory (2.8 GB, from 4.6 GB).
- **A box's parsed script and registers are held once.** Copies of a box share its parsed script, the script bytes it was received as, and its parsed and serialized registers, where each copy used to carry its own, so validating a block no longer duplicates and frees them for every input, output and intermediate copy. The canonical re-encoding kept for a script received in a non-canonical form is still copied. Checking mainnet blocks 1,800,000 to 1,927,190 with `ergo-node revalidate` on a 32-core machine takes 18% less time (49.9 s, from 60.9 s) and 48% less peak memory (4.6 GB, from 8.7 GB).
- **A path no route serves answers `404` with a JSON error body** (`{"error":404,"reason":"not-found","detail":"The requested resource/endpoint could not be found."}`) instead of an empty body, so a client can tell an endpoint the node does not have from one that found nothing.
- **The P2S address of a script is computed once.** Base58 takes time quadratic in the length of its input, and the realtime event feed builds the address of every box of every block as it is indexed. The addresses of the 512 scripts encoded most recently are kept by network and script bytes; scripts under 48 bytes or over 4 KiB, the most a box holds, are encoded each time. On a node syncing mainnet with the extra index on, Base58 encoding falls from 27% of the node's CPU time to about 1%.
- **Blake2b-256 uses SIMD, and the proof-of-work check hashes its elements side by side.** `blake2b_simd` replaces `blake2` for every Blake2b-256 digest in `ergo-primitives` and `ergo-crypto`, choosing its back end at run time. An Autolykos v2 check hashes the same 8 KiB constant 33 times; the hash states now take it together, four at a time with AVX2, and without copying it, so one header's check takes about 120 µs where it took about 270 µs. On the same check of blocks 1,800,000 to 1,927,190, with box scripts shared, decoded keys kept and variable-time verification, it takes 7% less time (25.3 s, from 27.1 s).
- **Proof verification uses variable-time curve arithmetic.** A verifier recomputes each commitment `g^z * h^(-e)` from the public key, challenge and response of a proof. All three are public, so the Schnorr and Diffie-Hellman-tuple verifiers now use the curve library's variable-time multiplication, which gives the same point in about a quarter less time. Proving is unchanged. On the same check of blocks 1,800,000 to 1,927,190, with box scripts shared and decoded keys kept, it takes 14% less time (27.1 s, from 31.5 s).
- **Decoded public keys are kept.** Decompressing a curve point costs a square root in the field, and a key is decoded where a box naming it is validated, again where it is spent, and for every other box of the address. The 8,192 points decoded most recently are kept by their 33-byte encoding, in about a megabyte; an encoding that names no point is decompressed, and refused, every time. With box scripts shared between boxes, checking mainnet blocks 1,800,000 to 1,927,190 with `ergo-node revalidate` on a 32-core machine takes 8% less time (31.5 s, from 34.0 s).
- **`ergo-walletd` signing: an input or data input found in no source is `400 bad_request`** naming the input and box, instead of `500 internal`. A chain tip that moves while the boxes are read is `409 stale_chain_tip`, which a client can retry.
- **Release archives and the container image are built with link-time optimization.** The new `dist` profile is `release` with fat LTO and one codegen unit; `cargo build --release` is unchanged. With the other changes of this release, checking mainnet blocks 1,800,000 to 1,927,190 with `ergo-node revalidate` on a 32-core machine takes 4% less time (21.6 s, from 22.5 s) with the same peak memory, and `ergo-node` is 40 MB where it was 53 MB. The build takes several times longer.
- **`ergo-node` allocates with jemalloc on Linux and macOS.** Block validation allocates and frees small objects on every core at once, which the system allocators serve slowly and with more retained memory. Windows keeps the system allocator. The settings are compiled in from `.cargo/config.toml`: 8 arenas; a dirty-page decay time of one second instead of ten, so freed pages go back to the system sooner (jemalloc purges them gradually and sets no deadline); and a background thread that does the purging on glibc Linux, where elsewhere it happens as the node allocates; `_RJEM_MALLOC_CONF` overrides them at run time. On aarch64 Linux jemalloc is built for pages up to 64 KiB, so one binary runs on 4 KiB, 16 KiB and 64 KiB kernels. Building `ergo-node` now needs a C compiler and `make`. With the other changes of this release, checking mainnet blocks 1,800,000 to 1,927,190 with `ergo-node revalidate` on a 32-core machine takes 11% less time (22.5 s, from 25.3 s), though its peak memory, with every core validating at once, rises from 2.8 GB to 3.1 GB. A node with the box-sharing, script-cache and decoded-key changes that synced 1,790 blocks from peers and then followed the tip held 2.9 GB, where it held 3.3 GB with glibc.
- **A block's regenerated state proof is checked by its hash alone.** A UTXO node rebuilds each block's AD proof and compares its hash with the header's `adProofsRoot`, as Scala's `UtxoState` does. It also replayed the proof through the verifier first, which a proof whose hash matches the header's always passes, and which could only refuse such a block. Mining candidates, which have no header to compare with, are still replayed. Replaying mainnet blocks 1,927,041 to 1,927,190 through the apply path (`ibd_replay`) spends 14% less time on proofs (963 ms, from 1,119 ms).

### Fixed

- **Signing for a key the prover does not hold reports a missing secret.** A proposition that comes down to one key, or to an AND that names one, had that key's leaf simulated, and the finished proof then failed the prover's self-check: `internal: produced proof failed self-verification (proof bug)`. `prove_sigma` now refuses it with `MissingSecret` naming the first key it lacks, before computing the proof, and `POST /wallet/transaction/sign` answers `409 missing_secret` instead of `500`. OR and threshold propositions were already refused this way; first-round proofs for distributed signing (`prove_sigma_partial`) are unchanged.
- **Block sync: a transactions section must carry its header's block version.** The section id does not cover the section's version marker, so a peer could answer a request with the right id and another block version, and the node stored and served that copy as received. Such a copy is now dropped, its sender penalized, and the section fetched from another peer; `POST /blocks` refuses a `blockVersion` other than the header's, and a mined block is checked the same way before it is announced. The Scala node admits only the header's version from v6.0.8.
- **Mempool: declined transactions count against the sending peer's budget.** A transaction the pool declines without finding it invalid (fee below the minimum, already pooled, inputs not in place, a relay policy, a lost double-spend or the full pool's fee gate) now costs the peer at least 200,000 of its 10,000,000 per-block budget, so one peer can have at most 50 declined per block; the shared budget keeps measured costs. Before, these declines were charged nothing. Announced transactions are no longer requested from a peer whose budget is spent, or while the node is more than `ibd_gate_block_lag` blocks behind its headers, since admission would refuse them unread. The Scala node uses the same 200,000 minimum from v6.0.8. A staged transaction whose inputs arrive while its sender's budget, or the shared one, is spent now stays staged and is admitted once the budget has room again, instead of being dropped.
- **Sync: SyncInfo V2 lets a peer find a deeper fork.** The message carried only the 50 newest headers, and a peer answers from the first header it shares, so a node on a fork deeper than 49 blocks got no continuation from it. It now carries the 46 newest headers and the best-chain headers 64, 128, 256 and 512 below the tip, both periodically and after headers arrive, reaching the same depth as the Scala node's full form (depths 0, 16, 128 and 512).
- **Script evaluation: operand and collection types.**
  - Arithmetic, order comparisons and negation run at the node's static type, which is the left operand's (widened below tree version 3), and each value must be of that class. When both operands' static types are known, the cost is charged before the class check.
  - `Append` reads both operands as collections before it charges, so a pair or any other value that is not a collection at run time fails instead of returning the second operand.
  - Collections are built at their declared item type: an empty `map` result has the mapper's item type, a `map` result keeps the mapper's declared item type, and a collection literal of pairs splits into one column per side. Collections of `Global` values can be appended to and updated.
  - Pairs that `map` leaves in one array keep the pair type its mapper declares, and `filter`, `slice`, `append`, `reverse`, `patch`, `updated`, `updateMany` and `map` rebuild them at that type.
- **Script evaluation: `Global.serialize` holds at most about 100,000 written bytes.** Its result becomes a collection, which holds at most 100,000 items, so the writer now stops at the put that takes its output past that length instead of writing on until the cost limit stops it. The outcome is the same failure; only the memory held on the way to it changes.
- **Script reading: numeric operands typed by a type variable.** `Negation`, `BitInversion`, the bitwise operations and the numeric casts over an operand whose type is an unresolved type variable (a register read without a type argument, for example) are refused when the tree is read.
- **Block sections below version 4 are read in the default version context** (activated 1, ErgoTree version 1), as the reference reads them, so their registers and context extensions get the type and data checks of that version. SANTA's `BlockTransactions.function_type_versions` vectors.
- **Script cost: deserialize nodes inside box constants.** A tree whose box constants hold deserialize nodes in their registers is charged the per-byte substitution cost.
- **`ergo-node revalidate` checks the block that spends a genesis box.** The extra index holds only boxes a transaction created, so the first spend of the foundation box (mainnet height 3,850) was reported as not checked. Genesis boxes are now read from the network's genesis set.

## [0.14.0] - 2026-11-30

Two additions (`ergo-node revalidate`, wallet quote signing), script-evaluation and wire-format fixes, wallet daemon sync and signing fixes, and dependency updates. It also carries everything listed under 0.13.1, which was prepared but never tagged. Every stored mainnet block from 1 to 1,927,190 validates under this binary (`ergo-node revalidate --check-reemission-rules`). Upgrading changes no data: stop the node and `ergo-walletd`, replace the binaries and start them again.

### Added

- **Wallet message signing:** `ergo-walletd` serves `POST /api/v1/wallet/messages/sign` behind `[security] message_signing = true` (off by default). It signs a Kadia DEX maker-vault quote (`kadia-maker-quote-v1`) or a Rosen Intents quote (`rosen-intents-quote-v1`) with a key the wallet tracks, and nothing else: no raw bytes, no bare hashes. The wallet's first and change keys sign only with `allowSpendKey`. See [wallet message signing](docs/wallet-message-signing.md).
- **`ergo-node revalidate`.** Validates a stopped node's stored blocks again with the running binary, reading spent boxes from the extra index, without applying or writing blocks. See `docs/operator-recovery.md`.

### Security

- **k256 0.14** (elliptic-curve 0.14, crypto-bigint 0.7.10) clears RUSTSEC-2026-0387, timing variability in crypto-bigint operations meant to be constant-time. k256 0.13's scalar add, sub and neg used those operations on secret scalars when the wallet signs. The temporary ignore added in #686 is removed. k256 is now built without its ECDSA, Schnorr and pkcs8 features, which the node never used. 33-byte point decoding, `Reduce`, scalar arithmetic and point arithmetic were compared between k256 0.13.4 and 0.14.0 with no differences: 1,282,048 decode inputs (every lead byte), 20,005 `Reduce` inputs and 3,000 random arithmetic pairs. crypto-bigint 0.7.8 was later yanked; 0.7.10 changes Montgomery multiplication carries and replaces ctutils primitives, and gave the same results as 0.7.8 on 200,000 decode inputs, 200,000 `Reduce` and `from_repr` inputs, 200,000 scalar arithmetic sets (including inversion) and 20,000 point arithmetic sets.
- **tokio 1.54.1** (RUSTSEC-2026-0386) and **ctutils 0.4.5** (RUSTSEC-2026-0385) (#686). ctutils is now 0.4.7.

### Changed

- **Wallet 0-conf chaining:** a caller-named input (`inputs` on `/wallet/transaction/send`, `/wallet/transaction/generate` and `generateUnsigned`, or a native `boxIds` input source) may now be an unconfirmed output of a pending transaction, so a wallet can spend its own just-sent change before it confirms. The box must pay a tree the wallet tracks and must not be spent by another pending transaction (both refused with 400). Auto-selection is unchanged: it reaches pool outputs only with `minConfirmations = -1`.

- **Wallet daemon sync (#665):** `ergo-walletd` no longer reads the whole chain to learn what it should already know.
  - A wallet created with `init` starts at the node's tip instead of block 1: a fresh mnemonic has no history. `restore` is unchanged in what it must find.
  - A daemon with nothing to match (no tracked key and no registered scan) idles instead of downloading blocks.
  - `blocks_page` is now the ceiling of an adaptive page (default 128, was a fixed 1). The daemon starts at 16 blocks per request, grows while blocks are small, shrinks as their size nears the 16 MiB response cap, and halves and retries a page that still goes over it. `blocks_page = 1` keeps the old fixed page. A single block over the cap is still a terminal, named error.
  - When the node runs its extra index (`[indexer]`), `restore` finds the used addresses (20-address gap limit, plain and mining-reward scripts) and reads only the blocks the index names, then follows blocks from near the tip, instead of scanning from block 0. Every named block is checked against the chain; a node without the index, a lagging or disagreeing index, or registered scans fall back to the full scan.
  - Adding a key to a wallet with history no longer invalidates the whole scan and rescans from block 0 when the key needs no replay. `deriveKey` and `deriveNextKey` ask the node's index: a key it has never seen is added with no rescan, and a key with history is backfilled from the named blocks in the same transaction. Other balances and history stay usable throughout. With no usable index the old safe behaviour stands, unless the caller states the key was never used with `"fresh": true` on `deriveKey` (or `?fresh=true` on `deriveNextKey` and `fresh` on `POST /api/v1/wallet/addresses`), which tracks it from the current tip with no rescan. Freshness is never assumed, and the flag only applies when there is no usable index: an index that is caught up, healthy (no pending repair, no skipped boxes) and has the key's history wins, and the key is backfilled. An index that is behind the wallet's position cannot vouch that a key was never used and counts as no index. A wallet whose cursor is ahead of a briefly lagging node gets `node_unavailable` rather than a rescan. `init` does not start at the tip when `/scan` rules are registered (their history is kept; the first unlock rebuilds as before), and `restore` clears any leftover fresh-wallet marker.
  - `POST /wallet/rescan` and `POST /api/v1/wallet/rescan` accept `"noActivityBefore": true` with `fromHeight > 0` on an invalidated scan: the caller states the wallet had no activity before that height, the stored history is cleared, block following restarts there and wallet status records the incomplete-history anchor. Without it an invalidated scan still refuses a partial rescan.
  - The wallet reads `/api/v1/indexer/status` to check the index is complete; health it cannot read (a node key without access to that route, 404/503, an unparseable answer) counts as unusable and the wallet scans blocks instead. Give the wallet's node key read access to `/api/v1/indexer/status` to get the fast restore and key-add paths.
  - Known limitations: `deriveKey` backfill and first-unlock key discovery run under the wallet's command gate with no cancellation and bounded only by the node's HTTP timeouts (up to about 1024 block reads, or 50 address windows); a transient failure of first-unlock discovery is logged and not retried, so keys beyond the first two stay untracked until derived by hand; discovery covers account `m/44'/429'/0'/0/i` only and stops after 50 windows.
  - Internal: new `ChainClientError::PageTooLarge`, `ChainClient::address_history` / `addresses_used` (default: no index), and wallet store methods for fresh-wallet anchoring, keep-history key inserts, block backfill and declared starts.

### Fixed

- **Script evaluation: collection and tuple run-time types (#729).** Collections now keep the element type and storage class their producing operation gives them (specialised or generic, pair columns or one array), and `map`, `flatMap`, `filter`, `append`, `patch`, `updated`, `updateMany`, `zip`, `indices`, equality and `Global.serialize` act on that. Method-call result types are substituted the way the reference interpreter substitutes them, register types are resolved when a register is first read, and a collection whose element type has no run-time form is refused when it is read. This changes the result or cost only of scripts that mix element types in these operations; no stored mainnet block contains one.
- **Script evaluation: lower memory use on nested collections (#729).** Cloned collections share their storage, and error messages print a bounded part of a value.
- **Script evaluation: `MaxTreeDepth` applies to sigma propositions built at run time (#718)**, not only to those read from bytes.
- **API and P2P resource budgets (#730).** The batch, mempool and box routes have node-local budgets for request, response and scan size, and answer with an error when a request exceeds one. Candidate long-polls share one permit pool. The WebSocket endpoint follows the listener's origin rules. P2P serving has an aggregate budget next to the per-peer one, and optional peer queries run only when the feature that reads them is enabled. No change to which blocks or transactions are valid.

- **Wallet `transaction/sign` with an unconfirmed input:** the compat route answered 500 ("input 0 box … not found in UTXO set") for a transaction spending an output still in the mempool: it ignored the request's `inputs` / `dataInputs` box bytes and resolved inputs from the committed UTXO set only. It now resolves from the pool, as the native `transactions/sign` does, and from supplied serialized boxes (Scala's `inputsRaw`), each of which must hash to an input of the transaction.

- **Consensus: `DecodePoint` and the Schnorr and DH-tuple verifiers accepted a group element with SEC1 lead byte `0x05` (#683).** `k256`'s SEC1 parser reads `05‖x` as the even-y point, and the evaluator-side decoders used it without the lead check the wire reader already applies. A script applying `decodePoint` to such bytes produced a `GroupElement` (or a `ProveDlog` key) that the reference node cannot build: it throws `Invalid point encoding 0x5`. So a spend the reference node rejects could pass here. Every 33-byte decoder now accepts only `0x00` (identity), `0x02` and `0x03`, through one shared check (`ergo_primitives::group_element::is_decodable_lead`) and one decoder (`ergo_crypto::group_element::decode_point`). The wallet prover's decoders apply the same check. GroupElement constants, registers and extensions were already refused at parse.
- **Diagnostics: a refused storage-rent input reported cost 0 (#668).** When `checkExpiredBox` fails, the reference node's per-input result is `(false, 50)`. Neither node adds the 50 to the block cost. The cost trace now records the input's 50 as `RentRefused:<index>` without charging it, and the difftest `verify` surface reports it. That surface now matches all ten JVM storage-rent branch cases. Block cost accounting is unchanged.
- **Wallet daemon: inputs locked by a contract can be signed (#684).** `ergo-walletd` signed only bare `ProveDlog`/`ProveDHTuple` inputs and matured miner rewards. Anything else, for example the owner cancelling their own DEX order, failed with `422 unsupported_script`.
  - Every input is now reduced against the block after the tip, using the same prediction the node's mempool admits against (`TransactionContext::mempool_upcoming`). The wallet signs whatever the reduced proposition needs from the keys it holds, then self-verifies against that context. So a signed transaction is one the node admits.
  - A contract that reduces to `false`, or to keys the wallet lacks, returns `missing_secret`. One that fails to evaluate returns `unsupported_script`.
  - `/wallet/transaction/sign`, the native sign and send routes, and multi-sig commitment and hint generation all use it.
  - A script that reads pre-header fields can still evaluate differently in the block that finally includes the transaction. The same holds for the reference node's wallet.
- **Mempool and mining: transactions are checked against the next block as the reference node predicts it.** Mempool admission, its recheck, and `/transactions/check` evaluate scripts in a context for the block after the tip. Ours took most pre-header fields from the tip itself. The reference node's mempool (`ErgoStateContext.simplifiedUpcoming()`) predicts them instead. They now match:
  - `CONTEXT.preHeader.parentId` is the tip's id;
  - `timestamp` is the tip's timestamp + 1;
  - `minerPk` is the group generator;
  - `votes` is empty;
  - `CONTEXT.headers` holds the newest 9 headers rather than 10.

  Mining candidates also give their transactions the newest 9 headers, as the reference node's `upcoming(...)` does. With 10, a transaction whose script reads `CONTEXT.headers(9)` could pass candidate selection and then fail the block this node mined, which block validation checks against 9 headers. The reference node has used 9 for both since commit `681a1842d` (in 6.0.7). This was checked by running ergo-core 6.0.7 (`scripts/reference_evaluator_oracle/UpcomingContextOracle.scala`).

  This changes admission and candidate selection only for scripts that read those fields. Blocks are validated against their own headers as before. `PreHeaderVotes` (`ergo_sigma::evaluator`) now carries a pre-header's votes, which can be empty, in `ReductionContext` and `TransactionContext`.
- **Testnet and devnet nodes recorded their emission identity as mainnet (#666).** Mainnet, testnet and devnet share the genesis emission box, and the state store took the network from that box's id, checking mainnet first. So a testnet or devnet node labelled its tracked emission box `Mainnet`. `ergo-node wallet-scan-utxo` then refused the store (`committed emission and genesis network identities disagree`). Past height 777,217 the node also tracked testnet's emission box under mainnet's re-emission (EIP-27) rule, lost it, and from then on had no emission box for mining candidates. The store now takes the configured network (`StateStore::set_network`, called at boot). On the first start after upgrading, a testnet or devnet store whose rows say mainnet clears them and re-derives the tip's emission box from the latest block, using the rule Scala applies when it tracks none (the first emission-contract output worth more than 100,000 ERG). Mainnet stores are unchanged.
- **Contract templates with five or more parameters bound values to the wrong constants.** `compile_contract` numbered the body's placeholders in Scala's hash-map order (to match Scala byte for byte) while each parameter's `constantIndex` follows declaration order, so `ContractTemplate::apply` put values where the body reads other parameters: the wrong keys or amounts when the swapped parameters share a type, a tree the deserializer rejects when they do not. Scala's `SigmaTemplateCompiler` has the same bug (reported as ergoplatform/sigmastate-interpreter#1205). Placeholders now follow declaration order at every parameter count, so templates of up to four parameters are unchanged and larger ones now differ from Scala's (wrong) bytes; `compile_contract_with_order(…, PlaceholderOrder::Scala212)` still reproduces Scala's bytes for comparison. Consensus is unaffected: no validation path compiles templates.
- **Compiler: a value used in two sibling lazy branches was repeated at each use (#681).** Sigma-state builds every env value (each contract-template parameter, and each constant in a `compile` env) at the root before the body. So a value equal to one of them, used in two `&&`/`||` right arms or in both `if` branches, is one shared node and is bound once in a `ValDef`. We inlined it at every use. The trees mean the same thing, but their bytes differed. `compile_contract`, and `compile()` or `/api/v1/script/*` with an env, now bind it once.
  - Affected: scripts that use, in two sibling lazy branches, a template parameter or a non-primitive constant (`Coll[Byte]`, `Coll[Long]`, `GroupElement`, `BigInt`) equal to an env entry.
  - The script does not have to read the entry by name. An inline constant equal to an unused entry is bound the same way.
  - For these scripts the template bytes, the ErgoTree, and the P2S and P2SH addresses change. Other scripts compile as before.
  - Consensus is unaffected.
- **Compiler header (ISSUE-669):** `compile()` and the `/script/p2sAddress` and `/api/v1/script/*` routes now write the ErgoTree header for the requested tree version, as the reference node does (`defaultHeaderWithVersion(treeVersion)`): `0x19` at version 1, `0x1b` at version 3 (`0x0b` for a bare constant). Scripts using v6 types such as `UnsignedBigInt` now compile at tree version 3. Tree version 0 output is unchanged. P2S addresses for tree versions 1–7 change; P2SH addresses do not. Tree version 8 or above is refused.
- **Wallet: automatic box selection could spend thousands of boxes, then sending failed with a bare 500 (#693).** The selector sorted every box by ERG value and added boxes until the ERG and the tokens were both covered. A token held in a low-value box was reached only after every larger box, so a payment of 1 ERG and one NFT selected 5,983 inputs on a testnet wallet. Each input adds 2,000 to a transaction's cost before any script runs, so that transaction starts near 12 million, above the block cost limit (about 8 million on mainnet). Sending it failed with `500 internal` and nothing in walletd's log.
  - The selector now takes, for each required token, the boxes holding the most of it first, then the largest remaining boxes for ERG. The same payment now takes the NFT box and as many large boxes as the ERG needs.
  - A selection never holds more than 100 boxes. A payment the selector cannot cover within 100 boxes returns `400 bad_request` saying so; consolidate boxes or pass explicit `inputs`. A real shortfall is still `insufficient_funds`, now naming the missing token when a token is short.
  - `POST /wallet/boxes/collect` returns `insufficient_funds` or `bad_request` for a failed selection instead of `500 internal`.
  - walletd logs every 5xx it returns, with the error the response leaves out.
- **P2P: the `SessionId` handshake feature (feature id 3) was written and read as a fixed 8-byte big-endian id; the reference node writes 4 magic bytes plus a 1–10-byte zigzag-VLQ id (`putLong`, variable-length).** Every Rust node therefore mis-decoded every peer's session id in both directions (and downgraded bodies shorter than 12 bytes to an unknown feature), silently breaking self-connection detection. The codec now writes and parses the variable-length form and preserves a non-canonical body verbatim as an unknown feature instead of mis-decoding it (handshake accepted, no ban). Pinned by golden wire vectors, the cross-generation test `ergo-p2p/tests/it/sid_cross_compat.rs` (evidence: `docs/evidence/old-vs-new-sid/`), and a 2,508-handshake mainnet capture replayed offline: 100 % parse-OK, 0 rejections.
  - Interop with nodes running the pre-fix codec: they mis-decode this release's session id (or drop it to an unknown feature for short ids), so self-connection detection against this release is unreliable *on their side*; handshakes are still accepted in both directions and no peer is banned.

## [0.13.1] - 2026-10-19

A fix release for 0.13.0: the move to the wallet daemon, chained transactions in the mempool, and a TLS dependency update. Not a consensus change. Upgrading changes no data: stop the node and `ergo-walletd`, replace the binaries and start them again.

- **Wallet daemon page after a restart:** 0.13.0's page looped on "Wallet status unavailable. Reconnecting…" while the daemon was sealed and offered no way to unlock it. It now shows the unlock form (#663).
- **Moving a wallet to the daemon** is guided end to end: the page names the key it wants, `ergo-walletd init` prints every remaining step, and the node dashboard has a Wallet section linking to the daemon. [Wallet setup](https://github.com/arkadianet/ergo/blob/v0.13.1/docs/wallet-setup.md) explains the three secrets involved (#663).
- **Mempool:** a transaction whose data input reads an output of another unconfirmed transaction is now accepted, relayed and mined, as the reference node's mempool does. 0.13.0 and earlier rejected it until the parent confirmed (#663).
- **Security:** rustls 0.23.46 fixes RUSTSEC-2026-0346 to 0349 (#663).
- **Dependencies:** rayon 1.12, rustix 1.1.5, futures-util 0.3.34, dns-lookup 4.0.2 (reverse DNS for peer details; no behaviour change) and proptest 1.12 (tests only) (#657–#661).

### Security

- Update rustls to 0.23.46 for RUSTSEC-2026-0346, -0347, -0348 and -0349 (#663).

### Fixed

- **Wallet daemon page after a restart:** a sealed `ergo-walletd` showed "Wallet status unavailable. Reconnecting…" indefinitely and offered no way to unlock. The page now shows the wallet as locked with the unlock form; the wallet password unseals and unlocks it (#663).
- **Wallet daemon authorization:** the daemon page's Authorize dialog now says which key it wants (the `wallet-api-key` file `ergo-walletd init` writes) and that the node's `api_key` and the wallet password are different secrets (#663).
- **The dashboard's search offered a Wallet page that did not exist.** The node dashboard has a Wallet section again: it links to the daemon at `[wallet] daemon_address` and lists the steps that move an earlier release's wallet (#663).
- **Mempool: data inputs may read unconfirmed outputs.** The mempool rejected a transaction whose data input is an output of another pooled transaction (`UnresolvedDataInput`), so such chains were neither relayed nor mined until the parent confirmed. The reference node's mempool accepts them, and blocks containing them already validated. Data inputs now resolve against the same pooled view as regular inputs. A data-input reader adds no family weight to the box's creator, a replacement (single or package) may not read an output of a transaction it removes, capacity eviction never removes the creator of a box the incoming transaction reads, and a reader whose box disappears is evicted on recheck and reported by the candidate builder (#663).

- **Test:** the websocket event-bridge test waited fixed 30/40 ms windows and failed on slow CI runners; it now waits for the bridge's seed read and for the event itself.
- **Build:** `Cargo.lock` on `main` referenced a `windows-sys` entry that the combined dependency updates had removed, so `--locked` builds failed; it now resolves to `windows-sys` 0.61.2.

### Changed

- **Dependencies:** rayon 1.11 → 1.12 (#657), dns-lookup 3.0.1 → 4.0.2 (#659; only its error type changed, which the node discards), rustix 1.1.4 → 1.1.5 (#658), futures-util 0.3.32 → 0.3.34 (#661), proptest 1.11 → 1.12 (#660, tests only), and CI actions (#662).
- **`ergo-walletd init`** prints every remaining step: the node credential, the `[wallet] daemon_address` line when `--tcp` differs from the node's default, the page address, the file that authorizes it, and whether to unlock an adopted wallet with its old password or create one. It creates a missing config directory (owner-only) (#663).
- **`ergo-walletd adopt`** and the node's handoff log line now give the `init` command for the next step, with the node's API address filled in (#663).

## [0.13.0] - 2026-10-13

A consensus release for mainnet, and the release that moves the wallet out of the node. Upgrade every 0.12.x node, mining nodes first. 0.12.3 was never published; its changes are included here.

- **Consensus:** the script evaluator, transaction rules and AVL proof handling now reject a number of transactions the reference node rejects and that earlier releases accepted (see Fixed). Older nodes can accept a block that this release and the reference node reject.
- **The wallet runs in its own daemon.** The node no longer hosts a wallet: its wallet and scan routes answer `410 wallet_moved`. Follow [Upgrading a node that hosted its wallet](https://github.com/arkadianet/ergo/blob/v0.13.0/docs/wallet-setup.md#upgrading-a-node-that-hosted-its-wallet) to move an existing wallet to `ergo-walletd`. A node with no wallet needs no wallet step.
- **Mining:** a node without `[mining] miner_public_key_hex` or `miner_reward_address` keeps paying the old wallet's first-address key and logs the `miner_reward_address` line to pin it with; with neither and no old wallet, boot fails.
- **Limits clients may notice:** block batch routes take at most 1,000 distinct ids and 64 MiB per response, token and box batch routes 1,000 ids, the v1 script playground defaults to a 1,000,000 cost limit, and P2S/P2SH sources are capped at 64 KiB (all configurable where noted below).
- **Downgrading is not supported** once `ergo-walletd` has upgraded a keystore or the old wallet rows are purged. Back up `data_dir` before upgrading.

### Security

- **Wallet keystore version 2.** New wallets use Argon2id (256 MiB, 3 passes) with AES-256-GCM that authenticates every parameter. A version-1 (Scala/Appkit PBKDF2) keystore is rewritten as version 2 in place by its first successful unlock; `ergo-wallet export-keystore` still writes version 1 for JVM tools. Version-2 files cannot be read by earlier releases. Keystore cost parameters are bounded on read.
- **`ergo-walletd`:** watch-only mode now requires `local_api_key_file`, like seed mode. The loopback TCP listener refuses unknown `Host` headers. A plain-`http` `node_url` must be loopback, and `node_ca_file` pins the CAs for an `https` node. Unlocked seed wallets lock after 15 minutes without a wallet operation and after 12 hours (`[security]`). The unlock attempt budget survives restarts and escalates up to 24-hour lockouts. The daemon disables core dumps and ptrace at startup and can lock its memory into RAM (`[security] lock_memory`). The systemd unit adds swap, syscall, capability and network restrictions.
- Passwords, mnemonics and derived secret bytes are wiped after use, and secret key types are no longer `Clone`.
- **`ergo-walletd` encrypts `wallet.redb` at rest** (AES-256-GCM per 4 KiB sector). The database key is sealed in the keystore under the wallet password (seed) or in `data-key.json` under an operator passphrase (watch-only). A restarted daemon starts sealed: no key, no open database, no sync, until `unlock` or `unseal`. Auto-lock wipes only the spending key, so sync continues while locked. An existing cleartext database is encrypted on its first unseal. `[security] unseal_key_file` and `export-unseal-key` support a TPM-bound systemd credential for unattended starts.
- **`ergo-walletd` verifies the chain it is served:** each header's proof of work, and each block's transactions against its header's transactions root, recomputed from the serialized transactions the node now sends. The daemon's response cap is 16 MiB.
- **Wallet handoff and setup:** a node that does not host its wallet publishes a verified copy of a legacy embedded wallet at `data_dir/wallet-handoff/`; `ergo-walletd adopt` takes it over and `ergo-node wallet-legacy-purge` removes the old rows afterwards. An external-mode miner without a reward key keeps the legacy wallet's key. `[mining] miner_reward_address` accepts a P2PK address; `ergo-node init --reward address`, `ergo-walletd init` and `ergo-walletd reward-key` cover new installations. See `docs/wallet-setup.md`.
- **Multisig nonces stay in the daemon** by default: `generateCommitments` returns single-use handles instead of secret nonces. A handle is bound to its input and public commitment and is consumed by the first `transaction/sign` that presents it, whether or not signing succeeds. `transaction/sign` refuses a caller-supplied nonce unless its key is in the same request's `externalSecrets`; public hints from other signers work as before. `[security] multisig_nonces = "caller"` restores the Scala form and logs a warning at start.

### Removed

- **The node no longer hosts a wallet.** It never opens wallet secrets, runs no wallet writer, scheduler or chain-apply hook, and its wallet and scan routes answer `410 wallet_moved` with `[wallet] daemon_address`. The dashboard's wallet page moved to `ergo-walletd`. `[wallet] mode = "embedded"` and `expose_private_keys` still load, with a warning, and do nothing. `ergo-node init` no longer offers `--reward wallet`. The readiness option `require_wallet` is ignored.

- The chain store and sync code no longer take a wallet hook: `StateStore::apply_block`, `rollback_to`, `BlockApply` and the `ergo-sync` executor lost their wallet arguments, and `ergo-wallet-service` drops `WalletStateHook`, `WalletApplyHook` and `WalletWiring`. The embedded-vs-daemon shadow comparison (`scripts/shadow-compare.sh`) is retired with them.

- `ergo-api` no longer contains wallet handlers: the `WalletAdmin` trait, `NoopWalletAdmin`, the Scala-compatible and native wallet and scan modules and the v1 accounts module are gone. Every path under the retired wallet, scan, account and PSBT prefixes answers `410 wallet_moved` after the API-key check, with the same credential scopes. The node's OpenAPI documents none of those operations (the Scala document drops `/wallet/*` and `/scan/*`). Server builders lose their wallet argument and the `_and_wallet` part of their names (`serve_on_with_mempool_and_security[_and_hosts[_and_wallet_moved]]`, `router_with_mempool_and_security[_and_inventory]`, `router_with_mempool_and_wallet_moved`); `router_with_wallet` is removed.

### Changed

- **Mining templates:** superseded templates stay solvable by age as well as count: the newest 16, plus older ones younger than `[mining] template_retention_ms` (default 120 s), within 1,024 templates and about 256 MiB. A mempool-refresh rebuild whose block content is unchanged keeps serving the existing template. A solution for a template the node no longer holds is answered `400 stale_candidate` on `/mining/solution` and `400 expired_candidate` on `/api/v1/mining/solution` (a new v1 reason), instead of `invalid_pow`.
- **Mining votes:** mid-epoch candidates vote only for parameters the epoch-start block cast.
- **Header timestamps:** headers more than 10 block intervals ahead of the local clock are deferred, derived from the chain's block interval: unchanged on mainnet (20 minutes), 7.5 minutes on testnet instead of a fixed 20.
- **P2P scoring and gossip:** misbehaviour scores are kept per IP across reconnects. `Peers` is taken only as a reply to our `GetPeers` within 60 s, capped at 64 entries, with duplicates and our own address dropped. Block-section `Inv`s are requested only for blocks whose header we hold, and repeated ids count once. The delivery tracker keys requests by modifier type and id.
- **P2P serving:** each id in a `RequestModifier` is served once, within a per-peer budget of 200 MB per 10 s. UTXO snapshot votes count only from peers we asked in the current round and must match our header at their height.
- **API batch limits:** `/blocks/headerIds` and `/blockchain/block/byHeaderIds` take at most `[api] max_blocks_per_request` distinct ids (default 1,000) and answer `400` when the response would exceed `[api] max_blocks_response_bytes` (default 64 MiB); `/blockchain/tokens` and `/utxo/withPool/byIds` take 1,000 ids. Repeated ids in one request are answered once.
- **Script playground and compile limits:** `[api.script] max_cost` defaults to 1,000,000 (was 8,001,091), and the new `max_eval_bytes` (default 64 MiB) bounds the collection data one playground run builds; block, mempool and mining validation are unaffected. `/script/p2sAddress` and `/script/p2shAddress` refuse sources over 64 KiB.
- **Mempool replacement:** a replacement must outweigh the heaviest transaction it conflicts with and pay more fee than everything it removes (before: beat the average conflict weight).
- **Mempool accounting:** each validation attempt is charged at least 5,000 cost units, and admission resolves pooled inputs without copying the pool's outputs. A transaction that fails on its spending proofs (script, cost) is now only filtered from the peer that delivered it, since its id does not cover the proofs; other failures still filter it from every peer.
- `[wallet] daemon_address` defaults to `http://127.0.0.1:3033`, the daemon templates' loopback listener (was `:9090`, which no daemon default used).
- `/script/p2sAddress` and `/script/p2shAddress` compile with an empty environment: the node holds no wallet keys, so a script naming `myPubKey_N` is a `400` compile error.
- `ergo-node wallet-scan-utxo` requires `--wallet-data-dir`. With `--wallet-key-stdin` it reads the key that `ergo-walletd export-unseal-key` prints and opens the daemon's encrypted database without the wallet password.
- The authenticated AVL+ tree (UTXO set prover, script-level and ADProofs verifier) is now the workspace crate `ergo-avltree`, copied from ergoplatform/ergo_avltree_rust master (`9231458`), in place of crates.io `ergo_avltree_rust` 0.1.1. UTXO set digests and proofs are byte-identical. Verifier operations on proofs whose shape no valid tree has now fail with an error instead of a contained panic, with the same results.

### Fixed

- Reject `substConstants` and `Global.deserializeTo` calls whose parsed bytes contain an off-curve group element, including points inside SigmaProp, Box and Header values. These calls were previously accepted (#616).
- Size the storage-rent fee on the box bytes as received, as the reference does, instead of a re-serialization. These differ only for non-canonical stored bytes, which can arise for boxes taken from AD proofs in digest mode.
- The candidate builder no longer fails: a fee-collection box is built within the box token and size limits; a fee transaction that still fails validation trims at most three lowest-priority user transactions and then builds without fee collection; an emission transaction that cannot be built (end of emission, zero reward, an emission box under the rule-123 threshold) leaves it out; and a rent claim that cannot be built, or a missing `storageFeeFactor`, builds without the claim. Previously each of these failed the build or left an emission-only template.
- At the EIP-27 activation height the builder spends the injection box as the second input, as the reference generator does.
- The rent-claim scan no longer stalls behind unclaimable boxes, skips boxes holding a re-emission obligation, and leaves boxes that a pooled transaction spends to that transaction.
- The solution pre-check requires hit < target, as header validation does; a solution with hit equal to the target was accepted by the API and then failed block validation.
- A version-1 block whose transactions fail a spending-proof check is fetched again (at most three times) before it is marked invalid, since a version-1 transactions root does not commit to spending proofs. A storage error while doing so no longer invalidates the block.
- Reject a replacement transaction that spends an output of a transaction it would remove; it previously sat in the pool unminable.
- UTXO apply rejects a block whose insert would replace an existing box instead of overwriting it.
- Reject AVL proofs with a leaf value longer than 4 MiB, as the reference verifier (scrypto 3.1.1) does; these were previously accepted. Script proofs and block ADProofs cannot carry a value this long under current transaction, collection and box size limits.
- Build and announce UTXO set snapshots on the last block of each 52,224-block epoch (heights 52223, 104447, ...) as the reference does, and only while within one epoch of the best header. They were previously built at heights that are multiples of 52,224, which no other node matched against its headers.
- A pooled transaction whose regular input is in neither the UTXO set nor an output of a pooled transaction is now removed by the tip recheck, once no demoted transaction is waiting for revalidation. It previously stayed in the pool until it was squeezed out by weight. Candidate building reports such a transaction for an immediate recheck instead of skipping it silently.
- The wallet engine now keeps multisig signing nonces itself unless the host opts out: `generateCommitments` returns single-use handles and signing refuses a caller-supplied nonce for a wallet key. An engine built without configuration previously returned the secret nonces to the caller. `ergo-walletd` opts into the caller form only with `[security] multisig_nonces = "caller"`.
- Reject transactions with an output value above 9,223,372,036,854,775,807 nanoERG (`i64::MAX`), or whose output values or input values sum above it (rules 105, 106 and 115), as the reference does, since it reads and sums box values as signed 64-bit amounts. These were previously accepted up to 2^64 − 1. A real chain's total supply is far below this bound, so only fabricated or test states are affected.
- Reject ErgoTrees with header version 0, 1 or 2 whose arithmetic operation (`+`, `-`, `*`, `/`, `%`, `min`, `max`) has an operand whose type cannot be read, such as a `filter` over a number, with sized or sizeless headers, as the reference does at parse time. The same code in `DeserializeContext` or `DeserializeRegister` payloads, nested box scripts and `Global.deserializeTo` is now handled the same way. These trees were previously accepted when the other operand had a different numeric type.
- Reject ErgoTrees without a size field whose root is a nested function application that does not return SigmaProp, as the reference node does. These trees were previously accepted.
- Reject inputs whose `DeserializeContext` or `DeserializeRegister` code contains an off-curve group element, including one in a branch that is never evaluated or before a parse error the evaluator ignores. These inputs were previously accepted.
- Reject `||` and `&&` whose evaluated right operand is not a Boolean; these were previously accepted. Accept `allOf`, `anyOf` and `xorOf` over an empty collection of any element type, as the reference does; these were previously rejected.
- Reject `substConstants` calls whose new values include a tuple, an Option or Unit, or a Header in a script before version 3, whatever the positions; these were previously accepted. Accept a collection of boxes as new values when no box is substituted; this was previously rejected.
- Reject `substConstants` calls whose template has a non-zero ErgoTree version without the size bit (rule 1012). These were previously accepted.
- Reject AVL tree `contains`, `get`, `insert`, `update`, `remove` and `insertOrUpdate` calls on a tree whose key length is 2,147,483,646 or more; the reference cannot allocate the key and fails the script. `contains` previously returned false and the others None.
- Reject `DeserializeContext` and `DeserializeRegister` code, and boxes parsed by `Global.deserializeTo`, that use a value binding with no definition or a constant placeholder; these were previously accepted.
- Reject method calls whose receiver is not of the method's type, for example `HEIGHT` read from an Int or `Global.xor` called on a box; these were previously accepted. Accept surplus arguments to the numeric `toBytes`, `toBits`, `bitwiseInverse`, `bitwise*` and `shift*` methods, and Byte or Short values for Int (and Short) method parameters, as the reference does; these were previously rejected.
- Reject scripts in which an evaluated value does not have its expression's static type at the points the reference checks it: lambda arguments and results, fold zero values, `getOrElse` and indexed-access defaults, `if` branches, `==`/`!=` operands, block values and bindings, tuple and collection items. These were previously accepted.
- Reject spending a box whose script root is not a SigmaProp when the root type is only visible through a collection projection or function application (for example `Coll(1).map(_ => true)(0)`), and reject a Boolean script result. These were previously accepted.
- Reject collection results with more than 100,000 items (append, flatMap, patch, `Global.serialize`, `substConstants`), as the reference does. These were previously accepted.
- Reject `xor` of a longer left operand before JIT activation (block version 2 and earlier), as the reference does.
- Reject `map` and `flatMap` calls whose result element type is not a concrete type (a failed method specialization, or a mapper whose body has no type), even on an empty collection; these were previously accepted.
- Collection element access (`getOrElse`, `apply`, `get`, `indexOf`, `slice`), `append` of primitive collections, lambda calls inside collection operations and blocks no longer copy whole collections or environments per call. A transaction indexing a 60 KB context variable 60,000 times took 20 s to validate and now takes 0.2 s; verdicts and costs are unchanged.
- `zip` keeps its two collections and builds pairs only when they are read, so sizing, indexing or slicing a zip no longer builds every pair. A transaction that sized a zip of a 60 KB context variable once per index took 26 s to reject and now takes 0.01 s; verdicts and costs are unchanged.
- AVL tree operations in scripts no longer allocate memory proportional to the tree's declared key length when the key has a different length. With a large declared key length, each such operation allocated up to 4 GB and took about a second; it now fails immediately with the same result and cost as before.

### Added

- `ErgoBoxCandidate::canonical_tree_bytes` in `ergo-ser`: a read-only accessor returning the stored canonical tree cache exactly (`&Result<Option<Vec<u8>>, WriteError>`). No behaviour change (#615).

## [0.12.2] - 2026-10-07

A consensus release for mainnet. Upgrade every 0.12.1 node, mining nodes first. Upgrading changes no data: stop the node, replace the binaries and start it again. A 0.12.2 data directory still opens with 0.12.1.

- **Consensus fixes** from a differential review against the Scala node 6.0.7, covering sigma proof verification, header parsing and identifiers, script evaluation, serialization of scripts, boxes and AVL trees, block cost accounting and the voting rules. Each fix has regression vectors with the reference verdict, cost and identifiers recorded beside them.
- **Re-emission checks follow the node's role.** The re-emission rule (123) is checked by mining nodes and skipped by non-mining nodes, the Scala node's default. A new setting, `[node] check_reemission_rules`, turns the checks on for a non-mining node; mining always turns them on.
- **Header and transaction identifiers** are derived from the parsed, re-serialized form. A header or transaction whose received encoding is accepted but not canonical is stored and identified canonically, and the peer that relayed it is not penalised.

### Added

- `ErgoBoxCandidate::box_serialization_version` and `ErgoBoxCandidate::received_box_identity` read-only accessors in `ergo-ser`, and a public `ReceivedBoxIdentity` with read-only accessors for its fields. No behaviour change.

### Changed

- Non-mining nodes no longer check re-emission token allocation (rule 123) unless `[node] check_reemission_rules = true`. Mining nodes always check it, including the emission-box branch that was not checked before.
- Received transactions are no longer rejected for a non-canonical encoding. Transaction IDs are computed from the serialized message, and the mempool relays the received bytes.
- Headers whose received bytes carry trailing data or an unread new-fields size are identified by their serialized fields and stored canonically.

### Fixed

- Sigma proofs: interpret DLog and DH-tuple response scalars modulo the group order.
- Header proof of work and difficulty: honor the compact difficulty sign, fail `Header.checkPow` when the decoded difficulty is zero, and compare decoded difficulty values when validating the required difficulty.
- Header parsing: read the new-fields payload only for header versions above 4.
- Script parsing: insert numeric upcasts for relation operands in trees below version 3; check collection and option receivers; derive the root type of declared variables and tuple indexes; and parse size-delimited trees with versions above 3 when the activated script version is below 2.
- Serialization: reject AVL tree values whose decoded key or value length is negative when they are written, and keep nested box script serialization errors instead of falling back to received bytes.
- Script evaluation:
  - `Global.deserializeTo` accepts trailing bytes;
  - `Slice` costs use the original signed bounds;
  - `Global.decodeNbits` and `BigInt` shifts enforce the signed 256-bit range;
  - `Global.fromBigEndianBytes[BigInt]` rejects empty input;
  - `UnsignedBigInt(0).toBytes` is empty;
  - hashing requires a byte collection;
  - `filter` and `exists` require Boolean predicate results;
  - `flatMap` requires a mapper whose static result type is a collection, also on empty collections;
  - option `map` and `filter` require a function argument;
  - context `INPUTS`, `OUTPUTS` and `SELF`, option `isDefined` and `get`, and group element `multiply` evaluate in their method-call wire forms;
  - Boolean and option-defined operations charge their cost after their input is evaluated and checked.
- Block validation: each input's cost limit includes the cost of the block's earlier transactions, in both the sequential and parallel validators, and mining candidates stay strictly below the block cost limit.
- Voting and parameters:
  - epoch extensions may omit core parameters; a missing parameter fails where it is used;
  - validation-settings extension values are split into chunks of at most 64 bytes;
  - rules disabled by vote are no longer enforced, and an adopted settings table survives restarts and rollbacks;
  - Sigma rule status updates for unregistered rule identifiers are rejected;
  - an output box may hold up to 255 tokens when the box size rule is disabled.

## [0.12.1] - 2026-10-06

A consensus release for mainnet. Upgrade every 0.12.0 node, mining nodes first. Upgrading changes no data: stop the node, replace the binaries and start it again.

- **Scala node 6.0.7 rules:** the node now enforces the three consensus rules the Scala node added in 6.0.7 that 0.12.0 lacked. Rule 110 applies from height 1,885,000, which mainnet reached on 2026-10-01 (#603). The other two are deserialization limits: a type nesting depth of 8, and no zero-width collections (#606).
- **Script and serialization fixes** found with the SANTA conformance vectors, covering register and context values, embedded-script substitution, sigma proofs, block-version arithmetic, sized trees and wire encodings (#600, #601, #602, #605, #606). Each fix has regression tests built from those vectors.
- **Operator feedback** from a testnet soak: clearer startup migration logs, testnet disk recommendations, and a log line without duplicates (#608).
- **Mining after a reorg:** with `[mining] candidate_base_cache = true`, the first candidate for the new tip replays from a retained ancestor tree instead of rebuilding the UTXO tree, which took 9–30 s (#610).

### Fixed

- Enforce validation rule 110 (`txDataInputsUnique`), added in the Scala node 6.0.7, from height 1,885,000. A transaction may repeat at most one data input; a transaction with a second repeat is now rejected in blocks, in the mempool and in mining candidates. Mainnet reached this height on 2026-10-01; 0.12.0 and earlier do not check the rule and accept such transactions (#603).
- Reject type descriptors whose deserialization recursion depth exceeds 8 (#606).
- Reject collection data whose element type is Unit, a collection of zero-width elements, or a tuple made entirely of zero-width items, including empty collections (#606).
- Preserve the active script version when decoding nested boxes through `deserializeTo` (#606).
- Serialize argument-free method calls as property calls, and reject collection expressions whose arithmetic item type differs from the declared element type (#606).
- Reject nested Box constants whose tree version exceeds the activated version when decoding embedded scripts, substituting template constants, or deserializing global values (#605).
- Accept size-delimited output trees whose declared size differs from their parsed body, preserving received proposition bytes while re-encoding box bytes and transaction messages; verify threshold proofs with truncated polynomial coefficients (#605).
- Reject script spends whose tree version exceeds a negative activated version derived from block versions 0 or 129–255 (#601).
- Verify Fiat–Shamir proofs for empty AND and zero-of-zero threshold propositions, including empty children nested in large conjectures (#601).
- Correct embedded-script substitution in box registers and context variables: preserve unresolved nodes after swallowed decode casts, reject failed ancestor reconstruction, read SELF proposition bytes from R1, and charge Boolean-root conversion (#602).
- Accept tuple and collection nodes with expression children in box registers and context extensions; preserve their wire forms, reject invalid runtime reads, and account for version-dependent output bytes and sizes (#600).
- Log the one-time index migrations that run before the API starts at info level, with progress. They run on the first restart after a fresh sync and on the first run after an upgrade (#608).
- `ergo-node init` recommends free space per network. On testnet it recommends 20, 30 and 50 GiB where mainnet needs 100, 150 and 250 GiB (#608).
- The `api listening` log line lists each host-guard allowlist entry once (#608).
- With `[mining] candidate_base_cache = true`, after a reorg of up to three blocks, or when the tip advances up to six blocks between candidate builds, the mining engine replays the stored blocks from the cached tree or a retained ancestor. It checks each block's state root against its header and the final root against the committed state. Outside that window, or on any failed check, it still rebuilds the whole UTXO tree, which after a reorg left `/mining/candidate` answering 503 for 9–30 s while miners worked on a stale template. The default `false` reads authenticated paths on demand and is unchanged (#610).

## [0.12.0] - 2026-10-05

- **Storage:** moves to redb 4, and the node upgrades a 0.11 data directory automatically.
- **Setup:** `ergo-node init` writes a validated config and a protected API key for new installs, and each platform ships as one archive holding both programs, with `SHA256SUMS` and `release.json`.
- **Mining:** exact candidate inspection, a persisted block policy, private zero-fee transactions, wallet maintenance jobs and Lithos transaction packages.
- **Operators:** health probes, runtime controls, scoped API credentials, a durable event replay journal with webhooks, and offline backup, restore and recovery commands.
- **Correctness:** a crate-by-crate audit brings a broad set of Scala-parity and robustness fixes (#571).

Upgrading from 0.12.0-rc.1 or rc.2 changes no data: stop the node, replace the binaries and start it again. Nothing changed since rc.2 except the version.

### Upgrading from 0.11

1. **Stop 0.11 cleanly and back up.** Back up the stopped data directory, including `wallet/` and your config. Then install 0.12 and start it with the same configuration. Configs from 0.11 work unchanged.
2. **The database upgrade is automatic.** Before opening storage, the node converts each redb 2.6 database (`state.redb` with its wallet tables, `peers.redb`, `webhooks.redb` and the indexer database) to redb 4.
   - Every converted file is verified before use: its schemas and every typed row are checked under both readers.
   - The verified copy is swapped in through a crash-safe journal, and the original is kept as `<file>.redb2-backup`.
   - On a mainnet archival node, a 41.7 GiB `state.redb` was converted and verified (29 tables, 29.3 million rows) in 11 minutes. Total downtime was about 15 minutes.
3. **Free disk space.** Each conversion needs free space equal to the file's size plus 10% (at least 256 MiB) on the same filesystem. If you don't have it, either:
   - free space;
   - take an external backup and run `ergo-node upgrade-data DATA_DIR --discard-backups`;
   - or convert to another disk with `ergo-node migrate-redb`.
4. **The extra index rebuilds from genesis in the background.** Indexer schema 3 corrects token metadata and wrapped-script templates in already-indexed history.
   - The stale index is deleted first to make room. To keep it, set `[store] auto_upgrade_keep_stale_indexer = true`, or pass `--keep-stale-indexer` to `upgrade-data`.
   - The node syncs and mines meanwhile. Until the index catches up, `/blockchain/*` answers `503 indexer-syncing` and mining pauses storage-rent self-claims (#584).
   - In a benchmark that ran the indexer alone over a copy of mainnet chain data, a full rebuild to height 1,887,066 took about 2 h 40 min. Expect longer while the node also syncs and mines.
5. **Delete the backups once you're satisfied.** The node warns at every start while `*.redb2-backup` files exist. They are plain files the node never opens, so you can delete them while it runs. Rolling back to 0.11 needs them (or your external backup), because 0.11 cannot read redb 4 files.
6. **Reapply operator bans.** Legacy ban rows are discarded on first start. Reapply operator bans through the new peer-control API.
7. **Storage-rent claims are declined on mainnet by default,** as Scala now does. Set `[mempool] reject_storage_rent_txs = false` to relay them.
8. **Building from source requires Rust 1.99.**

See [`docs/operating.md`](docs/operating.md#migrating-legacy-redb-databases) for space planning, interruption recovery and rollback.

### Added

**Mining**
- **Candidate inspection and block policy (#494).** An authenticated inspector shows each candidate's exact transactions, fee/cost/size accounting and rent branches. A persisted block policy covers:
  - rent budgets;
  - reserved private capacity;
  - required transactions and ordered dependency bundles;
  - exclusions and token handling.
- **Private zero-fee transactions (#495).** Wallet transactions can be kept private to this miner:
  - import, list and cancel routes;
  - kept out of the public mempool and P2P;
  - durable across restarts, with reserved inputs;
  - reconciled with the chain on every tip change.
- **Wallet maintenance jobs (#496).** Bounded, approved private jobs for consolidation, box renewal, reward spending and fixed payments, with preview, approval and cancellation.
- **Lithos transaction packages and keystores (#573).**
  - New routes: `POST /mining/candidateWithTxs`, `POST /mining/candidateWithTxsAndPk` and `POST /api/v1/mining/candidate-with-txs`.
  - Lender jobs for other miner keys, isolated from the operator's private work and earnings.
  - Scala-style reuse of identical requests.
  - An explicit `allow_unauthenticated_legacy_mining` switch for Lithos clients.
- **Full templates and fee estimates (#576).** Full mining templates in candidate inspection, and observed fee estimates (`GET /api/v1/mempool/fee-estimate`) with Scala-matched pool histograms.

**Operators**
- **Probes, runtime controls and scoped credentials (#577).**
  - Startup, liveness and readiness probes.
  - Revision-checked runtime configuration of API limits and readiness.
  - Durable peer bans, unbans, disconnects and removals.
  - Scoped API credentials (`mining`, `wallet`, `operator`, `admin`) with immediate revocation.
- **Packaging (#577).** Docker, Compose and systemd deployment examples, plus Linux ARM64 and Apple Silicon release builds.
- **Offline commands (#578, #581).** `backup`, `verify-backup`, `restore`, `doctor`, `utxo-stats` and `wallet-scan-utxo`. The last discovers wallet holdings from the current UTXO set, for pruned and snapshot nodes.
- **Data upgrade (#582).** `upgrade-data` and the automatic startup upgrade of 0.11 databases.
- **Setup commands (#592, #595).** `ergo-node init` creates a validated config and a protected API key for new installs, with wallet, fast or full mining, explorer and archival presets. It asks for explicit consent to snapshot trust before fast sync, checks free disk space, validates mining reward keys and offers a JSON dry run. `ergo-node api-key generate` and `api-key hash` create and hash API keys without starting the node.
- **Cache budgets (#469).** Separate cache budgets for the state, indexer and address-book databases, with memory gauges.

**Events and API**
- **Indexed change events (#477).** Indexed address, box and token changes on the WebSocket and webhook bus.
- **Durable webhooks (#478).** Webhook registrations, signing secrets and pending deliveries persist in a private `webhooks.redb`.
- **Replay journal (#575).** A persisted realtime replay journal: `GET /api/v1/events/replay`, WebSocket backfill after restarts, and webhook catch-up that survives restarts and bursts.

**Wallet**
- **Native transaction building:**
  - payment registers R4–R9 (#466);
  - EIP-4 mint and explicit burn intents (#472);
  - input constraints and unconfirmed parents (#475).

### Changed

- **Storage engine.** Storage moves to redb 4.3 (#491), with automatic, verified conversion of 0.11 databases (#582); see Upgrading. Indexer apply and repair commits use `Immediate` durability.
- **Indexer schema 3.** Index rebuilds apply two Scala-parity corrections to already-indexed history (#571):
  - EIP-4 token names, descriptions and decimals use the JVM text and digit projections;
  - outputs with soft-fork-wrapped scripts are listed under the template hash Scala records for them (for example, the mainnet block 1,702,686 output).

  Indexes already in redb 4 format at schema 2, as written by development builds, migrate in place in the background instead of rebuilding (#585). Schema upgrades run as an ordered list of atomic steps that resume after shutdown.
- **Index catch-up (#586).** While far behind, the indexer commits up to 256 blocks per transaction and reuses template hashes; per-block undo and `Immediate` durability are unchanged. On mainnet data, early history indexes about three times faster and dense history about 1.5 times faster.
- **Rent self-claims during indexing (#584).** Mining pauses storage-rent self-claim scans while the indexer trails the candidate parent by more than two blocks, and resumes automatically. `rent_self_claim` on `/api/v1/mining/status` reports the pause.
- **Storage-rent relay policy (#458).** Matches Scala via `[mempool] reject_storage_rent_txs`, which defaults to true on mainnet and false on testnet and devnet.
- **Candidate refresh (#464).** Mining candidates refresh on an explicit deadline (default interval 250 ms, down from 1,000 ms), and transaction inclusion continues past oversized transactions.
- **Peer store.** Startup discards legacy ban rows as automatic bans. Operator bans now survive restarts.
- **Probes and the Host allowlist.** Startup, liveness and readiness GET/HEAD probes bypass the API Host allowlist, so Kubernetes and load-balancer checks work. Other routes still require an allowed Host.
- **Legacy snapshot stores.** UTXO-snapshot bootstraps (Modes 2 and 4) from earlier releases stored the snapshot root at AVL node ID 0, which is also the null child ID. Such stores now fail to open with `LegacySnapshotNodeIds` instead of serving misread lookups. Bootstrap a fresh data directory from a verified snapshot.
- **Wallet unlock.** Unlock checks every persisted tracked key against the unlocked secret. Wallets that an earlier release restored from a master beginning with a zero byte keep their earlier derivation and log a warning. Any other mismatch refuses the unlock with `TrackedKeyMismatch`.
- **Scala response shapes.**
  - `/wallet/addresses` follows Scala's key storage order.
  - `POST /transactions/unconfirmed/byTransactionIds` returns Scala's shape.
- **Wallet crate split (#416).** Wallet orchestration moved into the `ergo-wallet-service` crate.
- **Toolchain (#493).** The stable toolchain and minimum Rust version are now 1.99.0.
- **Release downloads (#593).** One archive per platform holds both `ergo-node` and `ergo-wallet`, with release-wide `SHA256SUMS` and `release.json`. Bare binaries and per-file checksum files are no longer published.
- **P2P handshake version (#587).** The handshake reports version 6.0.7, the current Scala stable release, instead of 6.0.2. Only the reported version changes: Scala gates no peer behavior on versions above 5.0.13, and the agent name stays `ergo-rust`.
- **Documentation (#590, #594).** The README is rewritten for operators and developers. The docs now cover only the current product and code, and CI checks that their links resolve.

### Fixed

**Consensus and serialization**
- **Storage-rent uniqueness (#460).** Storage-rent outputs are unique from height 1,885,000 (rule 125).
- **Script writes (#461).** Box script write refusals propagate as in Scala.
- **Type writer (#462).** The type writer's recursion is bounded like the reader's.
- **Collection ops (#498).** `flatMap` and `reverse` preserve collection types.
- **Sigma settings (#553).** Cumulative Sigma settings are retained across epochs.
- **Emission and voting (#510).** Emission contracts bind to their parameter sets, and Scala's voting overflow is matched.
- **Transaction validation (#511).** Resolved input IDs are verified, and parameter writers are validated.
- **Testnet launch (#517).** The public testnet launch context is seeded correctly.

**Storage, indexer and runtime**
- **Integrity and lifecycle.**
  - Persistence integrity and wallet lifecycle supervision (#481).
  - Bounded admission and node worker ownership (#482).
  - Indexer read failures propagate instead of reading as zero balances (#483).
- **Bounds.** Compiler depth is bounded, and Sigma proof structure is shared instead of duplicated (#484).
- **Indexer checkpoints (#526).** Durable indexer checkpoints are compared inside every mutation.
- **Snapshot allocator (#501).** The snapshot allocator and persistence lifecycle are preserved.
- **Pruned stores (#550).** Genesis is replayed before pruning unapplied UTXO history.
- **Rollback parity (#596).** Index rollback deletes address and template records it leaves empty, as Scala does. Before, an address seen only in an orphaned block kept an empty record; API answers were unaffected.
- **Audit remediation (#571).** The combined crate-audit fixes, among them:
  - atomic state and indexer checkpoints;
  - coherent rollback to height zero;
  - winning-fork header indexing;
  - checked wire, REST, Sigma and compiler boundaries;
  - bounded mempool accounting.

**P2P**
- **Recovery after outages (#589).** When no peers or normal dial candidates remain, the node dials up to four known addresses every 30 seconds, starting immediately at boot. Recovery respects bans and connection limits, and failed recovery dials do not lengthen the persisted backoff.
- **IPv6 limits (#468).** IPv6 /48 subnet limits and IPv4-mapped address normalization.
- **Handshakes and deliveries (#528).** Bounded handshake prefixes and retired delivery bookkeeping.

**API**
- **Web dashboard (#588).** In 0.12.0-rc.1 the dashboard stayed at "connecting" because two of its modules were not served. Every module is now served, and a test requests each one through the router.
- **Paging and numbers.** Global ranges page from the latest indexed snapshot (#499), and REST decodes exact integers within Scala's numeric domains (#522).
- **OpenAPI.**
  - Operation IDs are unique document-wide (#548).
  - Numeric schema defaults serialize as numbers (#577).
  - Swagger UI no longer fails on a duplicate schema (#580).
- **Explorer (#549).** The explorer distinguishes absent entities from failed reads.
- **Configuration (#532).** An explicitly selected config file must be readable.

### Removed

- **Mode 3 header-flip seed.** The unused seed is removed:
  - `ergo_state::store::activation_minimal_full_block_height`;
  - `SyncState::flip_seed_height`;
  - the height argument of `SyncState::check_headers_synced`.

  Fresh pruned UTXO stores replay full blocks from genesis and prune after apply.

## [0.11.0] - 2026-09-30

Scala consensus and compiler parity fixes, more reliable full-chain selection,
and faster authenticated UTXO proof generation.

### Added

- Add authenticated POST aliases for wallet lock and next-key derivation while
  retaining the existing authenticated GET routes (#453).
- Pin block-section storage and serving behavior against Scala-produced
  fixtures, and document the archived IBD/RSS baseline and cache guidance
  (#455).

### Changed

- Generate authenticated UTXO proofs on the arena owner's thread and prefetch
  missing nodes in bounded batches to reduce proof-generation overhead (#454).
- Use operating-system randomness for peer selection and gossip while keeping
  the documented peer quality and recency policies (#453).
- Refresh JVM oracle fixtures and compiler expectations against sigma-state
  6.0.6 (#438, #441).

### Fixed

- Select full chains by cumulative work over contiguous available blocks.
  Preserve the applied tip during header-only forks, adopt shorter heavier
  chains when their bodies are available, and allow complete competing branches
  to advance while another branch withholds bodies. Use the applied branch's
  ancestors for epoch votes and preserve independent header and full tips across
  digest-store restarts (#453).
- Enforce Scala's header-age retention rule, retry silent NiPoPoW peers, and
  remove losing sibling assembly records after their height is applied (#453).
- Match Scala's unsigned-short and VLQ reads, context-extension ID validation,
  transaction and standalone-box binding stores, canonical box serialization,
  and `substConstants` size/count handling (#435, #437, #439, #440, #442, #447).
- Match Scala's constructor-cast and numeric-operand checks, Boolean leaf
  decoding, box and ErgoTree read windows, and validation-only soft-fork
  degradation. Preserve the reader levels left open by a degraded tree
  (#435, #443, #444, #445, #446, #448).
- Read deeply nested type descriptors iteratively and grow compound-type
  buffers only as their children arrive, avoiding excessive allocation from
  untrusted declared counts (#439, #448).
- Match sigma-state 6.0.6 ErgoScript typing and source-position behavior (#441).
- Reject AVL-tree expressions used as sizeless box-script roots. Recognize the
  reference serializer's compact-type expansion beyond the ErgoTree size window
  in the nightly fuzz invariant, with both crash inputs retained as regressions
  (#456).
- Display transaction sources correctly in the mempool dashboard (#434).

## [0.10.0] - 2026-09-28

Decoder depth and type-validation fixes for Scala parity, protection against
stack exhaustion from peer transactions, and expanded peer diagnostics with
optional local IP metadata and reverse DNS.

### Security

- Bound recursive decoding through nested box scripts and registers to address
  peer-supplied transactions that could exhaust the stack and abort the node.
  Startup and store recovery, Tokio workers and blocking tasks, Rayon, mining
  and indexing threads now request 8 MiB stacks as additional protection
  (#429, #432).

### Added

- Add optional `details` and `network` objects to peer responses from
  `GET /api/v1/peers`, `GET /api/v1/network/peers` and
  `GET /api/v1/network/connected`. Details include peer-reported handshake
  mode, delivery health, sync observation age and height source, and connection
  setup time in `connection_setup_ms`. Setup time measures TCP and handshake
  completion, not ping latency; `session_id` is a decimal string. Height source
  distinguishes `reported_header` from `inferred_from_overlap`, which can
  understate the remote tip (#430).
- Expand the Peers dashboard with searchable client and network details, a
  connection detail drawer, and traffic rates calculated from snapshot
  timestamps alongside cumulative byte counts (#430).
- Add `[api.peer_details]` with `auto_download = false` and
  `reverse_dns = false` as separate opt-ins. Optional `geoip_db` and `asn_db`
  paths default to absent, resolve relative to the data directory, and override
  automatic downloads. Local MMDB files provide approximate location and ASN
  data; existing cached databases remain usable with downloads disabled.
  Enrichment is for display and does not affect peer selection or scoring.
  Reverse DNS uses the OS resolver, disclosing public peer IPs to it; local and
  special addresses are excluded from DNS and database lookups (#430).
- With `auto_download` enabled and the API running, download monthly DB-IP Lite
  City and ASN datasets over HTTPS, checking at startup and every 24 hours.
  Validated updates take effect without restarting; failed updates retain the
  previous database (#430).

### Changed

- Tighten the differential test harness to check Scala's serialization steps
  and verify header IDs against consumed wire bytes before excluding them from
  structural comparisons (#428).

### Fixed

- Reject nested box scripts and registers that exceed the shared decoding
  depth budget of 110, matching the Scala reference node. Keep the budget
  active across the entire inline box and count expression and data-value
  levels separately, including constants in registers and context extensions
  (#429, #432).
- Reject numeric casts with nonnumeric targets or reliably inferred nonnumeric
  inputs, `SelectField` on a known non-tuple, and `BlockValue` items other than
  `ValDef` or `FunDef`, matching the Scala reference node. Type inference after
  inline boxes no longer relies on outer bindings or constant-pool types that
  nested parsing may have changed (#431).

## [0.9.1] - 2026-09-28

Block relay and mining reliability release: Scala-parity block announcements,
mined-block storage and recovery fixes, a storage-rent validation parity fix,
indexer and candidate-construction performance work, and an operator activity
log in the dashboard.

### Added

- Operator-key-protected `GET /api/v1/diagnostics/activity` serves recent
  structured logs with session cursors and `Cache-Control: no-store`. Retention
  is bounded to 2,048 INFO-or-higher records and 4 MiB per process session;
  responses report resets, evictions, truncation and capture losses. The new
  Activity & logs workspace adds filtering, paused inspection and NDJSON
  downloads. File logs remain the durable history (#405).
- Mining candidate responses include optional `metrics` from the assembled
  template: total and selected transaction counts, fees, transaction-section
  size, validation cost and active size/cost limits. Fees are decimal strings
  in nanoERG; existing mining fields retain their encodings (#405).
- Dashboard storage-rent estimates show boxes newly eligible in the next block
  and next 720 blocks, with distinct token counts. Estimates require a healthy,
  caught-up index and exclude already-overdue boxes; they are not guaranteed
  miner revenue (#405).

### Changed

- Redesign the dashboard with separate header, block and index sync rings,
  a stage table, recent-block chart and table, and workspace search. Reorganize
  the wallet into Assets, Build transaction, Receive, Activity and Manage.
  Multi-recipient ERG/token payments use the existing wallet APIs, with unsigned
  transaction review and explicit confirmation before signing and broadcasting;
  uncertain submission outcomes retain the signed bytes for retry (#405).
- Mining with the default `candidate_base_cache = false` loads authenticated
  UTXO paths on demand instead of loading the entire tree for each candidate.
  Full builds also avoid copying the frozen mempool snapshot, reducing candidate
  construction work without requiring a configuration change (#414).
- Run indexer catch-up on a dedicated worker so database work does not occupy
  async runtime workers. Commit up to 16 blocks per atomic batch, checking
  50 ms and 8 MiB budgets between blocks; shutdown waits for the worker to
  finish its in-flight work (#414).
- Reduce indexer history reads and writes by locating historical spends in
  ordered segments and writing only changed rows. Address, template and token
  pages read the needed segments in one consistent read transaction, avoiding
  full-history materialization; unspent queries filter before pagination (#414).
- Report sampled resident memory on Windows and macOS when available, instead
  of always reporting zero on those platforms (#414).
- Announce applied remote blocks less than two hours old and within 16 heights
  of the header tip, advertising their headers and servable sections. Mined
  blocks now announce on mainnet and testnet as well as devnet. A mined block
  that becomes the best header announces before apply, after header validation,
  section storage and checks that section bytes match the header roots. If apply
  fails, the node logs an error; the announcement stands, and later mined blocks
  on that parent announce only after they apply. `POST /blocks` announces after
  successful apply with the remote freshness and tip gates (#413).

### Fixed

- Reject storage-rent claims whose readable `Short` output index selects an
  output that fails the rent checks, even if the box's script would pass.
  Rejection occurs before charging rent-check cost. An `Int` or other non-Short
  index, or a negative or out-of-range Short index, uses ordinary script
  verification instead of granting a rent spend. This aligns block validation
  and mempool admission with Scala (#402).
- Refresh SyncInfo to a peer after accepting a requested header, including an
  already-known header or one that does not advance the best header. This keeps
  peers' view of the node current for relay decisions; unsolicited or rejected
  deliveries do not trigger the refresh (#399).
- Store mined headers through the header pipeline before their sections,
  allowing mining on pruned UTXO nodes. Snapshot- or NiPoPoW-bootstrapped UTXO
  nodes can mine once a peer block above the bootstrap height has applied;
  candidate construction still needs the parent's extension (#419).
- Durably store all sections of a mined block or `POST /blocks` submission in
  one transaction before announcement or apply, preventing a crash during
  apply from losing the body. A refused mined header leaves no sections behind.
  A failed section write is reported to storage health and leaves the stored
  header without its body; resubmitting the same solution retries storage and
  apply. Fork submissions are reported as stored forks rather than validation
  failures. Header and section commits remain separate (#419).
- Withdraw every template on a locally mined block's parent when that block
  becomes the best header but fails to apply, and rebuild immediately. Solutions
  to withdrawn templates return 400 `stale_candidate` before storage, counted
  as stale rather than invalid PoW, unless they also solve an offered template.
  `GET /mining/candidate` returns 503 until replacement work is published;
  withdrawal wakes longpoll waiters and rebuilt work carries `clean_jobs`.
  A section-write failure keeps the template available for resubmission (#421).
- Prefer recovering a stored mined header with missing sections when a
  resubmitted solution also solves a newer template on the same parent. This
  restores the original block instead of storing a competing fork; withdrawn
  templates remain ineligible and storage-read errors propagate (#422).
- Evict a transaction specifically named by block-validation failure from the
  mempool, along with dependent transactions, so rebuilt mining templates do
  not repeatedly include it. This covers local and remote blocks in UTXO and
  digest modes; failures that identify no transaction leave the pool alone
  (#423).
- Allow an eligible equal-work branch to replace a best-header chain blocked
  by a session-marked first unapplied block. Search stored alternatives within
  16 heights of the applied tip after rejection, update branch downloads, and
  retain session marks across in-process UTXO rebuilds. Alternative branches
  must descend from the applied tip without crossing marked or invalid headers;
  ordinary greater-work selection is unchanged (#425).
- Preserve the selected best header during digest-state rollback, allowing
  reorg application to continue instead of stalling on the old header tip
  (#425).
- Retain block-rejection details as history once applied blocks advance beyond
  the rejected height, rather than keeping an active dashboard and health alarm.
  `/health` also clears its rejection state when a different block applies at
  the same height (#405, #425).

## [0.9.0] - 2026-09-25

Consensus, P2P, NiPoPoW and snapshot hardening release, continuing conformance
work against the Scala reference. Shipped configurations no longer contain a
default API key, and v1 reads now report storage failures honestly with bounded
concurrency and timeouts. Wallet rescans fail closed, with committed scan and
signing state laying the groundwork for wallet extraction. The redesigned
dashboard leads with sync health and adds an interactive Voting workspace.

**Upgrade notes.**

- Neither shipped template contains an API key hash; upgrading the bundled
  file removes the old `hello` credential. Privileged compat/native routes
  return `403 api-key-not-configured` until `[api.security] api_key_hash` is
  set; v1 Operator/Admin routes return `401 unauthorized` with setup guidance.
  Generate and hash a random secret using the documented commands:

  ```bash
  secret=$(openssl rand -hex 32)
  printf '%s' "$secret" | b2sum -l 256 | cut -d' ' -f1
  ```

  Save the secret, put the printed 64-character lowercase hash in
  `api_key_hash = "<hash>"` under `[api.security]`, and restart. Clients send
  the secret in the `api_key` header. Explicitly configured hashes keep their
  behavior. `POST /blocks` now also requires the key, matching Scala; its
  existing devnet opt-in restriction still applies. Public reads and
  transaction submission remain available without a key (#380).
- For a reverse proxy connecting to a loopback API bind, set
  `[api] local_reverse_proxy = true`. This removes loopback rate-limit and
  Admin trust exemptions and charges API transaction submissions to the public
  mempool budget. Clients sharing the proxy's peer IP share its rate limits;
  `X-Forwarded-For` is not trusted. Configure authentication and per-client
  limits at the proxy (#380).
- Failed, cancelled or interrupted wallet rescans durably invalidate scan
  state; scan-dependent reads and spending remain unavailable until a full
  rescan with `fromHeight=0` succeeds. Preflight failures reject the request
  before changing wallet tables. On restart, a persisted running rescan is
  marked failed; the node refuses to start if it cannot durably record that
  recovery, including when the API is disabled (#377, #378, #381).
- Wallet schema 1 is automatically migrated to schema 2 on opening the store.
  The saved scan height gains a header ID from the applied-chain index; a
  missing or corrupt anchor, or a mismatching saved ID, invalidates the scan
  and requires a full rescan. Rescan lifecycle state is also persisted. Wallet
  tables still live in `state.redb`; this release does not split the wallet
  into a separate process (#381).
- `[chain] genesis_id` now applies to ordinary sync and mining. An existing
  dense header store with a missing, corrupt or mismatching canonical genesis
  refuses startup; correct the chain configuration or use the matching data
  directory. Incoming and mined height-1 headers with a different ID are
  rejected. Explicitly disabled development checks remain supported (#369).
- Restart pagination for `/api/v1/network/{peers,connected,blacklisted,sync-info}`:
  old offset cursors now return `invalid_cursor`. New cursors resume after the
  last address and are specific to each list (#387).
- Store-backed v1 reads can return `503 overloaded` with `Retry-After: 1`
  after waiting 2 seconds for capacity, or `504 timeout` after 30 seconds of
  work. Point reads and scans have separate concurrency limits; timed-out
  work retains its permit until it finishes (#390, #391).
- v1 chain-store failures now return `503 chain_reader_unavailable`, while
  corrupt chain data and indexer failures return `500`, instead of false
  `404`s, empty results or partial pages. Stats series include the first
  requested height, including its supply timestamp. Scala-compat and legacy
  read behavior is preserved (#388, #392).
- `/api/v1/status` and host storage fields use a background sample taken every
  10 seconds. They are absent before the first sample and when a sample is
  over 60 seconds old; `/metrics` renders absent storage values as zero (#389).
- Change-address updates now require an unlocked wallet and a signing-owned
  address. Slow or overloaded peers can be disconnected by the new outbound
  queue and write limits (#359).
- Wallet signing and submission reject a changed committed tip with a
  conflict response; retry against the current tip (#381).

### Security

- Retain the parse-time byte basis for `SBox` and `SHeader` values, and reject
  non-pair tuples in `SelectField`, matching the JVM evaluator. A box or header
  materialized from the data serializer now derives `bytes`/`id`/equality from
  the retained input slice (Scala `ErgoBox._bytes` / `ErgoHeader.serializedId`)
  instead of a canonical re-serialization, so two adversarially-encoded values
  no longer collapse to one identity, and `Global.serialize(SBox)` still emits
  the canonical bytes. `SelectField` now accepts only arity-2 tuples, as
  Scala's `SelectField.eval` matches `Tuple2` alone (#357).
- Reject trailing bytes after an SBox materialized from the data serializer,
  matching the reference reader's end-of-input contract (#357).
- Bound each peer's outbound queue to 16 MiB of retained payload allocations
  and framing, with a separate 2,048-message limit. Interrupt writes on
  overflow or disconnect, and close connections after a 30-second write timeout (#359).
- Apply IP bans to every registered connection from that IP, including other
  ports and pending handshakes; clean up all corresponding live runtimes (#359).
- Require an unlocked wallet and verify change-address signing ownership from
  the active master key before persisting a change address (#359).
- Reject unknown P2P modifier types before changing delivery state and batches
  over 400 entries before allocating entries. Coalesced traffic now uses the
  same throttle, with batching restricted to header modifiers (#365).
- Verify header bytes against the claimed modifier ID before acknowledging
  delivery. Definitive validation failures reset delivery state so the header
  can be requested again; valid orphans and known headers stay received (#366).
- Enforce `0 <= k <= n <= 255` when decoding untrusted `Cthreshold` values or
  writing them normally. Invalid shapes produce typed verifier errors before
  polynomial arithmetic; byte offsets and crypto-cost accumulation are
  checked for overflow. Trusted historical decoding is preserved (#367).
- Apply the previous epoch's maximum block size to rule 306 at epoch
  transitions, fixing incorrect acceptance or rejection when the cap changes.
  Transaction and script validation still use the new epoch's parameters,
  matching Scala, in both UTXO and digest processing (#368).
- Enforce configured genesis identity during ordinary header validation,
  mining and startup checks of existing dense header stores (#369).
- Reject generic empty batch Merkle proofs for every root. NiPoPoW permits
  empty interlinks only with the canonical empty proof at height 1; genesis
  scoring, PoW skipping, proving and mining now use Scala's height-1 predicate
  instead of treating any zero-parent header as genesis (#370).
- Require P2P NiPoPoW bootstrap responses to use `m=6`, `k=10` and continuous
  proofs with an exact-length, height-contiguous suffix. Validate suffix parent
  IDs, timestamps and difficulty before counting a provider; missing required
  epoch context rejects the proof. Sparse-prefix difficulty validation remains
  limited by the historical context carried in the proof (#371, #373).
- Apply NiPoPoW proofs only to fresh dense state. A header tip arriving before
  installation now rejects the apply before a state write begins (#372).
- Reject zero-transaction block sections at parse, including stored sections,
  matching Scala. Transactions without inputs or outputs still parse and fail
  block validation, marking their header invalid instead of causing endless
  section retries (#374).
- Authenticate snapshot AVL height against the full 33-byte header state root,
  the reconstructed graph and the final reconstructed digest. Snapshots with
  the same root label but a different height are rejected (#375).
- Fully parse snapshot manifests and enumerate chunk IDs before accepting
  verified bytes; reject duplicate expected chunk IDs (#376).
- Remove the shipped `hello` API credential and fail closed on privileged
  routes when no key is configured. Authenticate `POST /blocks`, matching
  Scala's block-submission gate (#380).

### Added

- `[chain] devnet_magic = [..]`: override the private devnet's P2P wire
  magic (default `[7, 7, 7, 7]`) so several devnets can coexist or one can
  join another private network; rejected for mainnet and testnet (#362).
- Include measured `cost` in Scala-compatible unconfirmed transaction JSON,
  with `null` when unknown. Confirmed transaction JSON is unchanged (#359).
- Dashboard Voting workspace with saved and desired parameter values,
  one-step vote previews, unreachable-target guidance and an interactive
  block-height history chart with keyboard inspection and a change ledger (#361).
- Native wallet status reports scan invalidation and rescan failures with the
  height and reason, including interruption by restart (#377, #381).
- `[api] local_reverse_proxy` declares a proxy on loopback so rate limits,
  Admin policy and transaction budgets use the public-client posture (#380).
- Dashboard authentication distinguishes an unconfigured API key from an
  invalid key and shows setup guidance (#380).

### Changed

- Redesign the dashboard around sync state, measured throughput, API freshness
  and diagnostic alerts, distinguishing applied blocks from known headers.
  Add peer filtering, global chain search, clearer mempool states and responsive
  tables and navigation; public dashboard reads have a timeout (#361).
- Paginate v1 network lists by stable address keys, preventing duplicates and
  skipped peers when snapshots reorder or peers join before the cursor (#387).
- Move v1 chain and indexer reads onto blocking workers with separate point
  and scan limits (16 and 4 concurrent reads), bounded waits and timeouts so
  bulk reads cannot pin the node's async runtime workers (#390, #391).
- Sample disk space and database sizes on a dedicated background thread,
  keeping filesystem probes off API requests and the node runtime (#389).
- **Development:** reduce measured CI wall time from 59 to about 8 minutes
  through test-store tuning, binary consolidation and crate-group sharding (#353).

### Fixed

- UTXO sync no longer waits for historical ADProofs that peers may not retain.
  Generate and verify proofs locally using on-demand AVL reads instead of
  rebuilding the entire prover tree per block. Script validation and header
  commitments remain enforced; digest mode still downloads proofs (#358).
- Retain locally regenerated ADProofs sections for blocks inside the
  114,688-block suffix window (Scala `adProofsSuffixLength`), so near-tip
  full-block API responses include proofs for UTXO nodes. Historical blocks
  still validate without downloading or retaining them; digest nodes still
  download and verify shipped proofs (#358).
- Floor `/transactions/getFee` recommendations at the configured minimum relay
  fee instead of using the minimum box-value parameter (#359).
- Decline mempool transactions carrying the configured re-emission token in
  outputs before script execution. Reward distributions that burn the token
  remain eligible; block validation rules are unchanged (#359).
- Return no mining candidate when emission has ended and there are no
  transactions, rather than constructing an empty block section (#374).
- Recover snapshot bootstrap from bad suppliers and unusable epochs by clearing
  assembly state and retrying discovery; reopen discovery after quorum loss.
  Recheck the canonical anchor before installation. Local storage and invariant
  failures report a `halted` phase requiring operator intervention (#376).
- Stop wallet rescans on missing or unreadable blocks, tip-read failures and
  malformed output-box matches instead of silently skipping history. Persist
  invalidation on failure or cancellation, recover interrupted rescans at boot,
  and allow rescans on a genesis-only chain (#377, #378, #381).
- Commit wallet writes and the `(height, header_id)` scan cursor atomically
  with chain apply and rollback, including the persist pipeline, through the
  new wallet-store interface (#381).
- Build wallet signing inputs and context from one committed full-block
  snapshot and reject signing or submission when the committed tip changes (#381).
- Report the chain-spec voting epoch length in v1 and legacy voting history
  on every network, fixing devnet's zero epoch length (#385).
- Release cache pins registered after their persist job was already
  acknowledged, preventing durable nodes from remaining over the cache budget
  and inflating `arena_unpersisted_pinned_bytes` (#386).
- Propagate v1 chain and indexer read failures instead of reporting absent
  records, empty results or truncated pages. Distinguish unavailable chain
  storage (`503`) from corrupt records (`500`); indexer failures return
  `500 internal_error`, without exposing store error text (#388, #392).
- Include the first requested height in v1 difficulty and fee series and
  restore the first supply point's timestamp (#392).
- Remove the duplicate `[api]` table that prevented the example configuration
  from parsing (#380).

## [0.8.0] - 2026-09-21

JIT-cost conformance release. The node's script costing was proven row by row
against the Scala reference (sigma-state 6.0.2, ergo 6.0.5): a 299-obligation
ledger, every row closed by independent JVM or mainnet evidence, and 50
divergences found and fixed along the way. Every fix commit is cited in
`test-vectors/ergo-sigma/cost-ledger/REPORT.md`.

**Upgrade notes.**

- v0.7.0 and earlier price the transactions of an epoch-transition block with
  the *previous* epoch's parameters; Scala uses the block's own newly voted
  parameters. Upgrade before the next voted cost-parameter change activates on
  mainnet, or the node can disagree with the network at that boundary.
- On the first start after upgrading, mining nodes run a bounded synchronous
  recovery of the emission-box identity (at most 4096 blocks / 32 MiB). On a
  post-EIP-27 mainnet tip this resolves from one block; with insufficient
  retained history, mining stays unavailable until an emission-NFT-bearing
  block is applied. Validation is unaffected.
- The CI ledger-evidence job fetches the L4 mainnet replay inputs from the
  hash-pinned data release `l4-inputs-2026-09-20` (`scripts/fetch-l4-inputs.sh`).

### Security

- Enforce end-of-input when receiving a header over P2P, matching the reload
  path and the other receive sinks: a header with trailing bytes was accepted
  and stored under a non-canonical id (#347).

- Apply newly voted parameters before validating epoch-transition transactions
  in both UTXO and digest processing, preventing acceptance under stale costs.
- Use parse-time binding types for nonliteral SelectField bounds and pre-v3
  ByIndex upcasts, matching JVM rejection and charging behavior.
- Charge SelectField after receiver evaluation, preserving failure costs and
  cost-limit precedence.
- Recognize activated validation-rule statuses for interpreter fallback and
  wrapped trees, retaining JVM version gates and cost-limit rejection.
- Serialize direct constant Upcast without the cast before tree version 3,
  matching JVM bytes and embedded-script behavior.
- Fix Downcast widening and identity conversions (reject-valid).
- Support signed GroupElement.exp method id 3 (reject-valid).
- Reject checkPow on Autolykos v1 headers after charging (accept-invalid).
- Reject empty-argument MethodCall in tree v3 (accept-invalid).
- Enforce the tree-v3 BigInt division result range (accept-invalid).
- Reject failed AVL inserts on pre-v3 trees at activation 3 (accept-invalid).
- Reject out-of-range ConstantPlaceholder indices at parse (accept-invalid).
- Restore charged pre-v3 ByIndex Byte-index Upcast (reject-valid).
- Reject pre-v3 SFunc type descriptors (accept-invalid).
- Restrict `POST /blocks` full-block submission to explicitly opted-in devnets.
  Every release up to and including v0.7.0 exposed this unauthenticated
  submission surface on mainnet and testnet. Submitted blocks still required
  valid PoW and full validation: this granted submission access only, with no
  consensus bypass.

### Added

- Cumulative validation-settings input from active protocol parameters through
  script verification, including retained wrapped-tree rule provenance.
- JVM oracle probes for JitCost overflow, accumulator initialization, versioned
  expression serialization, raw collection equality and AVL construction.
- Synthesized tuple-method inventory and accessor fixtures, production launch
  parameter replay, and transaction verifier-failure sentinel observations.
- Instrumented JVM block fixtures for short-circuiting, digest cost accounting,
  voted parameter thresholds and updated-context ordering at epoch transitions.
- JIT-cost ledger closure: 299 obligations, 274 CLOSED, 25 N-A, zero OPEN and
  zero DIVERGENT, backed by independent JVM or mainnet evidence.

### Fixed

- Compiler: reject un-lowered predef applications with the same error class
  as Scala's GraphBuilding (#334).
- Incident-snapshot oracle test ordered by the name key instead of mtime,
  which coarse-clock kernels tie (#335, #336).
- Parse all four CreateAvlTree operands before evaluation rejects the node.
- Reject non-Boolean BoolToSigmaProp after JIT activation and its charge.
- Preserve pre-JIT xorOf distinct-value semantics.
- Preserve pre-JIT pair append failures and unequal zip-column alignment.
- Reject BigInt identity Upcast before tree v3 after its charge.
- Check pre-A6 substitution cost limits before discarding successful charges.
- Preserve pre-JIT SubstConstants count and size bytes.
- Charge HOF overhead after function construction, before closure invocation.
- Mining emission-box discovery tracks lineage instead of assuming
  `transactions[0].outputs[0]`. On first start after upgrade, synchronous
  recovery scans at most 4096 blocks / 32 MiB. Mainnet post-EIP-27 tips resolve
  from one block. If history is insufficient, mining stays unavailable until
  an emission-NFT-bearing block is applied.
- Mining candidates use Scala's tiered cost safety gap: 150,000 block-cost
  units are reserved at the current mainnet maximum. The user-transaction
  budget is `max(0, voted maximum block cost - safety reserve - emission cost
  - rent cost)`, using saturating subtraction.

## [0.7.0] - 2026-09-07

### Added

- **`[mempool]` cost budgets are TOML-tunable.** `global_cost_budget`,
  `per_peer_cost_budget`, `local_reserved_cost_budget`,
  `invalidation_cache_size`, `invalidation_ttl_seconds` and
  `cleanup_cost_mult` are now operator knobs, validated at load (each must be
  at least 1; the local reserve may be 0). Every default equals the constant it
  replaced, so an unchanged config behaves exactly as before. The CPFP family
  bounds, revalidation rates, notifier cadence, unresolved-cache sizing and the
  staging capacity caps stay internal — the family bounds mirror Scala
  `OrderedTxPool` and changing them would change pool ordering and eviction
  cascades.

- **Header-level checkpoint (`[chain] checkpoint`, Scala `ergo.node.checkpoint`
  parity).** The header at exactly `checkpoint.height` must carry
  `checkpoint.block_id`, enforced during HEADER validation
  (`header_proc::finalize_header`), matching Scala's `hdrCheckpoint` rule
  (`HeadersProcessor.scala:428` / `checkpointCondition` at `:437-443`). A
  mismatching header is invalid and its sender is penalised like any other
  invalid header; headers at every other height are unaffected — the anchor
  skips no validation. Absent by default (Scala `checkpoint = null`), with no
  network default: an anchored node is an operator decision. Distinct from the
  pre-existing `script_validation_checkpoint_*`, whose semantics are unchanged.
  The anchor is also enforced on the two paths that write headers without
  going through the header pipeline: locally mined headers and the headers
  carried by a NiPoPoW proof. **Incompatible with `[node.nipopow]
  nipopow_bootstrap = true`:** a NiPoPoW-bootstrapped node's header chain is
  sparse, so a checkpoint below the proof's dense suffix window would never
  be observed and the Mode 2 install anchor check would refuse forever.
  Configuring both together fails configuration loading at startup (rule R6)
  rather than booting into a silently-stuck node — set `nipopow_bootstrap =
  false` (full header sync materialises every height) or drop `[chain]
  checkpoint` before upgrading a node that runs both today.
- **Mode 2 snapshot installs are checkpoint-anchored.** A UTXO snapshot at or
  above a configured checkpoint height is refused unless this node's own
  header chain materialises that height with the pinned id — i.e. unless the
  anchor was passed and verified on the way up. Previously the only checkpoint
  in this node lived in full-block validation, which never fires on a Mode 2
  bootstrap (no full block below the snapshot height is ever applied), leaving
  the install anchored to PoW alone. See `docs/operating.md` for the trust
  argument.
- `scripts/capture-utxo-manifest.sh` captures a Scala node's snapshot manifest
  plus the header `state_root` at the same height, as the oracle vector for
  the `manifest_id == state_root[..32]` consume-side trust rule. The fixture
  `test-vectors/testnet/utxo_snapshot_manifest_522239.json` (Scala 6.0.3
  testnet) is captured and `manifest_prefix32_rule_matches_scala_manifest`
  pins the rule against it.

- **Standing differential consensus guard (`ergo-difftest`).** Evaluated-value
  seeding over registers and the context extension (all five Scala
  `EvaluatedValue` classes at both wire positions), a `reduce_ctx` oracle
  surface that reduces a script with its SELF registers and extension on the
  wire, and a nightly JVM-oracle job with a fail-loud guard
  (`scripts/difftest-guard.sh`). Findings are catalogued in
  `ergo-difftest/known_bugs/` so the guard re-arms on every fixed class. (#309)
- **`CONTEXT.headers.size` evaluates** (`SizeOf` over `Coll[Header]`); a script
  reading it was previously a type error here and a normal value on the
  reference. `ergo-wallet` gained the distributed-signing rounds of Scala's
  `ProverUtils` (commitments → partial proof → completion) so a multi-party
  transaction can be signed without sharing secrets. (#303)
- Mode 4 composed-lifecycle acceptance tests: a real UTXO snapshot install
  through boot, and NiPoPoW + UTXO composition in both orders; the install
  fixture is exported from `ergo_state::test_helpers`. (#319)
- `ergo-compiler`: the source map survives constant collections collapsed by
  segregation (#321). `ergo-sigma`: a `value-trace` feature records every
  evaluated node's value by preorder id, for tooling (#322).

### Security
- **A peer cannot steer the anchor-map builder into an internal host (SSRF).**
  See the Fixed entry below; listed here because it is reachable by any peer
  that advertises a REST URL. (#325)
- **A flooding peer cannot starve the operator's own transactions, and an
  unauthenticated caller on a public bind cannot drain the local reserve.**
  See the two mempool budget entries below. (#300)

### Changed
- **AVL arena read path (measured, #288/#289).** One redb read session per
  bulk walk (hydration and the pre-persist mutation walk) instead of a fresh
  transaction and table per cold node read, and the clean cache's LRU grows
  into its byte budget instead of reserving an item table up front. Hydration
  is 5.8x faster at 10k boxes, 2.8x at 100k, 1.4x at 1M; arena construction
  drops from ~5 ms to ~0. A session pins its redb snapshot: while one is open
  the arena releases no pin for a persist job above the watermark it observed
  at open, and a session miss is retried on a fresh snapshot, so a session
  can never serve a stale or missing node while the persist worker commits
  behind it. (#310)
- `GET /mining/candidate` serves the target `b` as a bare JSON number, as the
  reference does; the decoder accepts both forms. (#308)

### Fixed

- **ErgoScript compiler: un-lowered predef applications now reject the way the
  Scala compiler does, not as an internal "invalid shape" error (#332).**
  The global-function forms `getVarFromInput[T](sib.toShort, 0.toByte)`,
  `getVar[T](expr)`, `executeFromVar[T](expr)`, `executeFromSelfReg[T](expr)`
  and `bigInt`/`fromBase16`/`fromBase58`/`fromBase64`/`deserialize` over a
  non-literal string used to fail with `emit error: invalid shape reached
  emit: Ident not bound to any enclosing ValDef or lambda arg` — a message
  that frames a real reference-compiler verdict as a node bug. The Scala
  compiler (sigma-state 6.0.2) typechecks these into a residual
  `Apply(Ident)` (each predef's irBuilder only matches literal ids/strings,
  `SigmaPredef.scala:147,394,405,426,512` and the string decoders) and then
  rejects them in GraphBuilding: `GraphBuildingException` for a multi-argument
  residual (no `Apply` rule matches, `GraphBuilding.scala:457-458`),
  `StagingException` for a one-argument one (the callee is evaluated first,
  `:729-732` → `:511-512`). Emit now mirrors both doors with the same classes
  and an actionable message (for computed ids use the method form
  `CONTEXT.getVarFromInput[T](inputId, varId)`, the only expression-id door
  Scala offers — byte-exact on this node). The `outerJoin` residual is also
  re-classed `GraphBuildingException` (it is five-argument). Compile-time
  only: no ErgoTree bytes change and no consensus impact. The issue's other
  report — `byteArrayToLong(nh.slice(0, 8)) % $shards.toLong + …` failing
  with `Don't know how to assignType(ByteArrayToLong)` — is confirmed a
  faithful mirror of the reference typer (it rejects at the same position and
  class: `+`/`*` re-type their already-typed left operand through `bimap`,
  `SigmaTyper.scala:349-355,573`, and `ByteArrayToLong` has no pass-through
  arm at `:526-540`; the nested `&& { … }` block is irrelevant), so it is
  pinned as an oracle vector rather than changed; hoisting the conversion
  into a `val` is the accepted form on both compilers.

- **JIT cost parity for `AND`/`OR`/`XorOf` over boolean-collection literals.**
  The packed `ConcreteCollectionBooleanConstant` (0x85) form is a wire
  optimisation only: the reference deserializes it into a plain
  `ConcreteCollection` of `BooleanConstant` items, so evaluation charges the
  collection's `Fixed(20)` plus `Constant` `Fixed(5)` per item, exactly like
  the unpacked 0x83 form. The node charged the flat 20 and skipped the items,
  under-costing every `allOf`/`anyOf`/`xorOf` over a literal boolean
  collection by 5 per element (`sigmaProp(AND(Coll(false, true, true)))`:
  node 50 vs reference 65). `AND`/`OR` also charged their per-item cost over
  the full collection length where the reference charges only the prefix its
  short-circuiting loop visited; that diverged once the prefix and the length
  fell in different 32-/64-item chunks. A cost divergence is consensus: a
  script whose cost sits between the two values is accepted by one
  implementation and rejected by the other at the block cost limit. Every
  form is pinned to the live JVM oracle (sigmastate 6.0.2) and the known-bug
  catalog re-arms the differential guard on both. (#311)

- **A stored block is served, never 404'd, when an output carries a
  future-version ErgoTree (#326).** Re-reading a block section the node has
  already validated and persisted no longer re-runs the box-script ACCEPTANCE
  gates (`check_tree_version_supported` and siblings): those gates decide what
  may ENTER the chain, and applying them to the node's own history only makes
  that history unreadable. Mainnet block 545,684 (tx[1], output[0]) holds
  `cd07021a8e6f59fd4a`, a size-delimited ErgoTree whose header byte claims tree
  version 5 — accepted by Scala at a height whose activated script version was
  below `VersionContext.JitActivationVersion`, where
  `require(ergoTreeVersion <= activatedVersion)` does not apply, and kept as an
  `UnparsedErgoTree` with its bytes verbatim. Every stored-section re-read now
  goes through `read_stored_block_transactions`, whose reader is marked trusted
  — the scala-compat `/blocks/{id}` and `/blocks/{id}/transactions` routes and
  their `/api/v1/chain/*` twins, the extra-index and snapshot block walks, the
  wallet rollback bridge, and the tx-diff and snapshot-base state paths. Such a
  box is emitted with its raw on-chain `ergoTree` hex, matching the reference
  node field for field. Bytes arriving from a peer or a client stay untrusted,
  so the consensus acceptance path is byte-for-byte unchanged.

- **A block the node holds but cannot serialise answers 500, not 404
  (#326).** A 404 asserts the node does not have the block, which sends a
  chain-walking client hunting for a hole that is not there; the block routes
  now separate "absent" from "present and unserialisable" and carry the parse
  failure in the 500 body.
- **Consensus (reject-valid): the ErgoTree version gate is keyed to the
  activated script version the parse runs under, not a static maximum
  (#327).** Scala's rule is `VersionContext.scala:20`:
  `require(activatedVersion < JitActivationVersion(2) || ergoTreeVersion <=
  activatedVersion)`, re-thrown by `deserializeErgoTree` as a hard
  `SerializerException` — so a future-version box script is refused only from
  activated 2 on, and below that its body is parsed and, failing, kept as an
  `UnparsedErgoTree` (size bit set) exactly like our opaque wrap. The reference
  scopes that context per parse: the block-transactions reader from the wire
  block version for header version >= 4 only (`BlockTransactions.scala:184-202`),
  the mempool / P2P transaction parse to the tip's activated version, and
  everything else (stored boxes, every pre-6.0 section) under the default
  context (activated 1). `check_tree_version_supported` rejected
  `version > 3` unconditionally instead. Live counterexample: mainnet block
  545,684 (header version 2), tx[1] output[0] `cd07021a8e6f59fd4a` — header 0xcd
  = version 5 + size bit — which the reference accepts and which is later spent
  by storage rent at 1,596,890; a from-genesis sync on the previous gate wedged
  there. The gate now takes the activated version, `VlqReader` carries the
  parse's `VersionContext` scope (`with_activated_script_version`), the block
  reader sets it from the wire block version like Scala, and the mempool /
  validation transaction parse sets it from the tip. JVM verdicts for the
  545,684 box/transaction and synthetic v0–v7 trees at activated 0/1/2/3 are
  pinned verbatim in `test-vectors/scala/tree_version_activated_oracle.json`
  (`ErgoSerdeOracle.scala` gained a `<surface>@<activated>` spec for this).

- **A peer can no longer steer the anchor-map builder into GET-ing an
  internal host (SSRF).** `http_get` now resolves the advertised REST host
  first and connects only to an address that passes the dial book's
  routability predicate — loopback, RFC 1918, link-local, CGNAT,
  multicast and unspecified destinations are refused unless
  `[peers] allow_local` re-admits the local classes, and the never-dialable
  special-purpose ranges are refused regardless.

- **An unauthenticated caller on a publicly-bound API can no longer drain
  the local cost reserve.** `POST /transactions*` /
  `/api/v1/mempool/{submit,check}` are unauthenticated by design (the
  `api_key` gate never covers submission routes), so once an operator sets
  `[api] public_bind = true` on a non-loopback bind, any internet caller
  could reach the same `TxSource::Api` classification the operator's own
  loopback tooling used, and flood `local_reserved_cost_budget` — the
  reserve that budget exists to protect the operator's own wallet
  submissions from peer floods. Such submissions are now classified
  `TxSource::PublicApi`, which is charged against the shared
  `global_cost_budget` exactly like peer traffic and can never reach the
  reserve. A loopback-bound API (the default) is unaffected: submissions
  there still classify as trusted `TxSource::Api` and keep the reserve.
- **A flooding peer can no longer starve the operator's own transactions.**
  `global_cost_budget` is now a shared pool, with `local_reserved_cost_budget`
  (default one `max_tx_cost`) an extra slice only `TxSource::Api` /
  `TxSource::Wallet` can reach, and which they spend first. Previously a single
  peer that spent the shared global budget also blocked `POST /transactions`
  until the next block. Local work that spills past its reserve still competes
  with peers for the shared pool, so the per-block validation total stays
  bounded at `global_cost_budget + local_reserved_cost_budget`. Scala gates
  locally-generated transactions not at all — they go straight to `txModify` —
  so this moves toward the reference node.
- **Transactions whose data inputs were spent are evicted on tip change.** A
  data input resolves against the committed view alone, so no pooled
  transaction can supply it and the input-conflict cascade (which indexes spend
  inputs) never covered it; such a transaction used to sit in the pool until
  squeezed out by weight. The proactive recheck now evicts it, matching Scala
  `CleanupWorker`. It goes to the unresolved-bytes cache rather than the
  blacklist, so if a reorg restores the box it can be re-submitted once the
  `unresolved_cache_ttl_seconds` suppression window (60s) has passed — nothing
  re-admits it automatically. An unresolved regular spend input is still kept
  in the pool: it can be a demoted parent awaiting re-admission.

- **Mode 3 (pruned): the prune sentinel is now seeded at the
  headers-synced flip**, matching Scala's
  `ToDownloadProcessor.toDownload` →
  `FullBlockPruningProcessor.updateBestFullBlock`. Previously the
  sentinel only advanced inside a full-block apply, so a from-scratch
  pruned node performed a full genesis-onward initial block download and
  only began evicting afterwards — burning the bandwidth and disk a
  pruned node is configured to avoid. It now fixes
  `minimalFullBlockHeight` when the header chain is declared synced and
  starts block-section download there. The seed is one-shot (no full
  block applied, no sentinel recorded), so restarts, UTXO-snapshot
  bootstrap, and NiPoPoW bootstrap are unaffected, and archive /
  headers-only nodes never arm it.
- **Mode 3 (pruned): the download window no longer collapses to
  `[0, download_window]` on a from-scratch pruned node.** The pending
  block window is now anchored at `max(best_full_block_height,
  prune_sentinel - 1)` and excludes sub-sentinel heights, mirroring
  Scala's `nextModifiersToDownload` walk from `minimalFullBlockHeight`.
  Without it, every pending block sat above the stale window and each
  tick emitted an empty request batch. Same split-brain class as the
  Mode 2 post-install `set_best_full_block` fix.
- **Mode 3 (pruned): the pending download range is rebuilt after a
  boot-time sentinel activation.** Boot recovers the coordinator's
  pending blocks *before* it seeds the sentinel, so a from-scratch
  pruned node walked the window above `best_full_block_height = 0` and
  then seeded the sentinel far above that range — which the download
  window filters away wholesale. With recovery already latched done and
  the seed helper one-shot, nothing repopulated the queue and section
  requests stopped before the first one went out. Recovery now anchors
  its walk on the same floor the download window uses
  (`max(best_full_block_height, prune_sentinel - 1)`), and boot re-runs
  it whenever the activation seed fires.
- Corrected the documented Mode 3 rollback-window floor in
  `docs/compatibility.md` (`keep_versions + SAFETY_MARGIN` = 250 at the
  defaults, not 232).
- **Consensus: every Scala `EvaluatedValue` form is accepted in a
  ContextExtension and in registers** — `Constant`, `ConcreteCollection`
  (0x83 and the bool-packed 0x85), `Tuple` (0x86) and `GroupGenerator`
  (0x82) — and `getVar` with a mismatched declared type answers as the
  reference does. Only constants were accepted before, which made a live
  mainnet block containing a collection-valued extension entry a
  reject-valid stall. Transaction and box ids are computed over the
  canonical re-serialisation of the extension and of GroupElement constants
  (Scala's `bytesToSign`), so a non-canonical wire form (a bare `TrueLeaf`
  opcode, a `0x00`-prefixed non-zero point) hashes to the same id on both
  implementations; ids are pinned to the JVM oracle. (#301) The REST
  `Preserve` decode mode canonicalises a caller-supplied extension the same
  way (#323).
- **Consensus (accept-invalid, found by the first cargo-fuzz run): a zero
  sigma type prefix and an inline pre-v3 `SHeader` constant are hard
  rejects**, matching `TypeSerializer.deserialize`'s `InvalidTypePrefix`
  and `DataSerializer`'s `SerializerException` — both escape the soft-fork
  wrap on the reference; the node used to wrap them as unparsed trees and
  accept the box. (#315)
- **P0: an AVL node whose persist job has not committed is never evicted from
  the clean cache.** With the persist pipeline on, `arena.commit()` ran before
  redb held the block's bytes, so budget pressure could evict a node whose
  only copy was still in the worker's queue; the next cold read then returned
  stale bytes or nothing. Commits now carry a `CommitDurability`, pinning
  pipeline-committed nodes until the worker's durable watermark passes their
  job. (#316)
- **Mining no longer halts permanently after a transient header/full-block
  gap.** Candidate building is gated on the applied tip like Scala's
  `CandidateGenerator`, not on `headers == full`; `[mining]
  offline_generation` bypasses the start gate. (#302)
- **Mode 5 (headers-only digest) no longer panics on the first inbound
  header.** The header pipeline assumed a UTXO store; it is now generic over
  the store's header traits. (#306)
- **Autolykos v1 `powSolution.d` is decoded and encoded as an unsigned
  BigInt** (Scala's `asUnsignedByteArray`), so a block decoded from the
  reference's REST JSON reconstructs to the right header id; pinned to ten
  live-captured v1 headers. (#308)
- **P2P: the dial book holds only declared, routable addresses.** An inbound
  peer's ephemeral socket is no longer persisted as if it were dialable,
  learned loopback / RFC 1918 / link-local / CGNAT / special-purpose
  addresses are never offered as dial candidates, existing books are
  sanitised on boot, and a dropped duplicate inbound connection is logged.
  `[peers] allow_local` (default off, Scala `allowLocal`) re-admits the local
  classes for LAN devnets. (#299)

## [0.6.0] - 2026-09-03

The consensus-parity and hardening release. Two live mainnet accept-invalid
divergences were root-caused from captured incident vectors and fixed — the
`CONTEXT.headers` window that let this node apply 15 blocks the reference node
rejected, and the `adProofsRoot` binding that was never checked in UTXO mode —
alongside a SANTA conformance sweep that closes the remaining wire/v6, AVL, and
NiPoPoW coals. An external audit pass landed across the P2P read path (a byte
budget charged as frames are read, an admission-slot pool, first-body and
per-progress deadlines) and the wallet/API surfaces (no recovery phrase via
argv, an `api_key` gate on `/mining/*`, a failed-attempt budget on wallet
unlock). Observability was rebuilt in four phases — a written logging grammar,
pipeline spans, `/metrics` subsystem gauges, automatic incident snapshots — plus
starvation-free telemetry that stays truthful while a long apply owns the action
loop, and storage-error counters so a poisoned database is no longer invisible.
New surface: package-aware mempool admission (**default off**), `GET
/api/v1/prices`, file-backed mining extension fields, and compiler source
positions with an emit-time source map. **Operators fronting a loopback-bound
API with a reverse proxy must set `[api] allowed_hosts` before upgrading** — see
Security below. The consensus fixes change verdicts; re-verify this node's
verdicts against the Scala reference before relying on it for funds.

### Added

- **Package-aware mempool admission — the staging pool (#228). Default off.**
  A bounded staging tier in front of `OrderedPool` lets the mempool reason about
  transaction *families*: a child arriving before its parent is held instead of
  dropped and admitted the moment the parent lands, and a low-fee parent that
  lost its own admission gate is held until a high-fee child lets the **package**
  clear on aggregate feerate. Package RBF replaces a conflicting incumbent and
  its descendant closure only when the package wins on **both** aggregate feerate
  and absolute fee (anti-pinning). Opt in with `[mempool] staging_enabled = true`
  plus the `staging_*` bounds; the disabled path is a verified no-op and
  single-tx admission is byte-identical to 0.5.3. Nothing new goes on the wire —
  only fully-resolved, individually-valid transactions are ever inserted or
  advertised, so a node in a Scala-majority network gossips exactly as before.
- **`GET /api/v1/prices` — reference spot prices (#234).**
  `?token_id=…&quote=ERG` returns a deterministic Spectrum N2T v1 reference
  price (exact tree identity, GCD-reduced rational plus a truncated display
  value) with the `indexed_height` it was read at. Unknown mint-box R6 decimals
  answer `200` with `priced: false` / `decimals_unknown`; no pool answers
  `no_liquidity`; an overflowing or unstable index answers `503
  pricing_unavailable`.
- **File-backed mining extension fields (#231).** A `[mining]
  extension_fields` entry now takes `value_file` instead of `value`, re-read on
  **every candidate build** — so a merge-mining commitment that tracks a moving
  auxiliary tip no longer needs a node restart. Deliberate failure modes: a
  missing or blank file commits nothing for that field (the steady state before
  the writer starts, which must not stall block production), malformed content
  fails the build, and an oversized value is rejected at resolve so a file cannot
  smuggle a value past rule 404's cap. Pre-existing `{ key, value }` entries
  deserialize and resolve unchanged.
- **First-class logging, phase 1 (#260)** (design:
  `dev-docs/logging-overhaul-DESIGN.md`). `[logging.modules]` — per-module level
  overrides validated at load (e.g. `"ergo_sync::executor" = "debug"`), honored
  by both the console and file layers; `RUST_LOG` still wins when set.
  `docs/logging.md` is the written contract: canonical fields, the level table,
  jq forensics recipes, and a chatter ledger recording triage decisions.
- **Pipeline spans and coverage fills, phase 2 (#261).** `pre_validate_header`,
  `process_block_utxo`, `handle_assemble_block`, and `SyncCoordinator::on_sync_info`
  open spans carrying `block` / `height` / `peer`, and the JSON file layer embeds
  span context — so `jq 'select(.fields.block == "7c7587…")'` yields one block's
  full story. Mining gains a per-solution verdict line
  (`accepted | invalid_pow | stale_parent`), wallet lifecycle gains unlock/lock
  INFO and wrong-password WARN (never secret material), and p2p logs handshake
  completion at DEBUG.
- **`/metrics` subsystem-gauge series, phase 3 (#259, #262).** The Prometheus
  endpoint now exports the #257 attribution family — delivery-tracker depths
  (`ergo_dl_*`, including the late-allowance leak indicator), orphan-buffer sizes
  (`ergo_orphan_*`), `ergo_bans` / `ergo_known_addrs`, mining solution verdict
  counters (`ergo_solutions_*_total`), and resident set size (`ergo_rss_kb`) —
  alongside the existing chain/mempool series, computed live at snapshot publish
  time. A minute-cadence `node_gauges` log line carries the same values for
  operators without a scrape. **Breaking for external builders of
  `ergo_node::snapshot::{NodeSnapshot, SnapshotParts}` struct literals**: both
  gain required `gauges` / `sync_gauges` fields — pre-1.0 policy applies
  (breaking changes between minors); populate `ApiSyncGauges::default()` when
  hand-assembling.
- **Automatic incident snapshots, phase 4 (#263).** The first ERROR per stable
  code within a 5-minute dedupe window writes one self-contained
  `data/incidents/incident-<ts>.json` — the incident code and node version, the
  last gauge sample, and the last ~500 structured events — instead of leaving
  evidence scattered across rotated logs. Dedupe is decided on the emitting
  thread and the file is written from a detached writer thread, so the action
  loop never blocks on disk; the newest 10 snapshots are retained.
- **Starvation-free telemetry and a wall-clock wedge alarm (#267).** A plain
  `std::thread` sampler nothing on the runtime can starve reads
  `/proc/self/statm`, the wall clock, and the running apply's age every 5 s.
  `/info` and `/metrics` now overlay live `rss_kb_live` / `uptime_seconds_live`
  over the snapshot's stale values, and two new series —
  `ergo_node_apply_age_ms` (−1 when idle) and `ergo_node_apply_wedged` — expose a
  single apply exceeding 600 s, which also raises one ERROR per episode with smaps
  attribution guidance. Previously, during the failure shape #264 reported,
  `ergo_rss_kb` reported ~165 MB against 5.35 GB actual and `uptime_seconds` froze
  at 2 on an hour-plus process.
- **Storage-error counters and diagnostics (#232, #290).** `ergo_node_storage_errors_state_total`,
  `_indexer_total`, and `_peers_total` on `/metrics`, plus
  `last_storage_error` on `GET /api/v1/node/status`, alongside structured
  storage-failure events that carry a stable `code` / `store` and preserve the
  initiating redb errno, source chain, database, operation, and chain height.
  The state and indexer counters are read **live** from process-global atomics on
  every request rather than from the published snapshot — a poisoned redb handle
  is the failure most likely to wedge the loop that publishes it, so a
  snapshot-sourced counter would freeze precisely when it matters. The peers
  counter stays snapshot-fed (its `PeerManager` is action-loop-owned and not
  `Sync`), which is documented in the field docs and `docs/operating.md`. The
  stable `code` also makes a poisoned store produce exactly one incident snapshot
  (#263) per incident. On prod mainnet (2026-07-20) a redb `Previous I/O error`
  latch froze the node at one height for hours while
  `ergo_node_block_apply_errors_total` stayed 0; a non-zero storage counter after
  an I/O event means graceful stop + start, which clears the latch.
- **Storage and disk gauges (#273).** `ergo_state_db_bytes`,
  `ergo_index_db_bytes`, `ergo_disk_free_bytes`, and `ergo_disk_total_bytes`,
  overlaid live per request the same way `rss_kb_live` is — so data-dir growth
  per height is measurable rather than argued about (a testnet soak flagged ~43 GB
  over ~434k blocks with no budget to judge it against).
- **Compiler: source positions through the typed layer (#287).** Every
  `TypedExpr` node carries a byte offset, and `TyperError` cites the node the
  error is about, so typer rejections no longer all report `pos() == 0`.
  Positions are excluded from `TypedExpr` equality and `typed_print`, so byte
  parity and tree identity are unchanged. Of the seed's 22 positioned reject
  records, 21 match Scala's line:col exactly; the single deviation is allowlisted
  with its reason.
- **Compiler: emit-time source map (#292).** `compile_with_source_map` returns a
  `SourceMap` mapping each compiled node to its source offset, keyed by the
  shared preorder walk now exported as `ergo_ser::opcode::{preorder, children,
  node_opcode}`. Origins are pinned on the untouched emit-time tree and aligned
  top-down against the final tree, so the six post-emit rewrite passes (folds,
  fusion, pruning, lowering, CSE) uncite only the nodes they rewrite rather than
  their ancestors. `compile` is untouched and its bytes are identical, pinned by
  test.
- **Compiler: `ContractTemplate::apply` (#291).** Instantiates a template into an
  `ErgoTree` — the Rust twin of `sdk.ContractTemplate.applyTemplate`, rebuilding
  constants slot by slot from supplied values or declared defaults with
  `ApplyError` per Scala `require`. Byte-exact against a new JVM oracle verb over
  16 vectors (13 accepting, both rejects agreeing). One deliberate deviation:
  unknown parameter names are refused where Scala ignores extras.
- **ADProofs regeneration micro-benchmark (#286).** An `#[ignore]`d
  crate-internal benchmark over a real `CachedDiskArena` and redb table, plus its
  measured baseline in `docs/perf/adproofs-regen-bench-2026-09-02.md`. Measured
  conclusion: regeneration is **flat in block size and linear in tree size**
  (~3.03 s for a 500-tx block vs 3.04 s for an empty one at a 1M-box tree; ~11x
  per 10x boxes), ~83% hydration / ~17% proving, so no block-size tuning helps —
  and #265's `verify_shipped_ad_proofs` is ~90x cheaper (33.8 ms vs 3034.8 ms)
  and O(block) with no resident tree. Issue #257's cached-pristine-base idea is
  therefore right for mining and wrong for validation, and is not being built.
- **Adversarial P2P peer harness (#294).** `ergo-node/examples/p2p_adversary.rs`
  handshakes with a live node and drives eight misbehaving-peer scenarios
  (header stall, body stall, trickle, concurrent 8 MB frames, same-IP admission,
  idle slot, SyncInfo cadence, keepalive-only), printing PASS/FAIL with measured
  timings. It produced the evidence behind #283 and #285. A test tool only —
  point it at nodes you operate.

### Changed

- **Two first-class API families (#233).** Router ownership is split into a
  Scala-compatible facade (125 operations) and the unified RUST API (179
  operations), each serving a complete canonical OpenAPI document from a
  production-linked, bidirectionally tested route inventory. Paths, methods,
  middleware, auth, responses, and public exports are preserved: `/swagger`
  remains the Scala documentation, `/swagger/native` and `/swagger/v1` both serve
  the RUST documentation without redirects, and legacy OpenAPI URLs still work.
  `docs/api` and the Scala-compat WebUI banner were realigned with the real route
  gaps (#229).
- **Logging file sink defaults to JSON.** The on-disk archive is now the
  machine-queryable primary (jq / Loki / Splunk); console stays text by default.
  Set `[logging.file] format = "text"` to restore the old shape. The file sink
  also honors `RUST_LOG` and module overrides instead of a hardcoded `info`.
- **Heartbeat flood tamed.** During active sync the operator heartbeat respects a
  5 s minimum spacing between progress lines (idle nodes keep the once-per-minute
  pulse) — previously ~1 line/second, ~3,600 near-duplicate lines/hour during IBD.
- **`peer REST url rejected` warns once per (peer, URL)**; repeats demote to
  debug, so one misconfigured peer re-announcing a bad URL no longer floods the
  log every gossip cycle.
- **`lru` upgraded 0.16.4 → 0.18.2 (#240, #252).** RUSTSEC-2026-0253 (a
  non-panic-safe `LruCache::pop`) was first carried as a justified `deny.toml`
  ignore — the only consumer is the AVL clean-node read cache, whose keys and
  values have no `Drop` impls, so the use-after-free was unreachable — and then
  cleared outright by taking the patched release. Both mirrored ignore lists are
  back to bincode-only.
- **Faster CI (#235, #258).** The push trigger now names `main` rather than a
  nonexistent `master`, so merges to the default branch are verified at all
  (#232 and #233 had each landed with a red Windows job). The pipeline drops the
  duplicate `cargo check` pass (clippy is a superset), builds with
  `line-tables-only` debuginfo and no incremental compilation, and runs
  `cargo nextest` with doctests moved to an explicit ubuntu-only step.
- **Mempool duplicate-id invariant pinned across family-weight rekeys (#272)** —
  a regression test for the bug class fixed upstream in ergo#2439 (v6.0.4), which
  `OrderedPool` is structurally immune to but had no end-to-end coverage for.
  Three further v6.0.4 fixes were audited and found already covered.

### Fixed

- **Consensus: `CONTEXT.headers` exposed 10 headers during block validation; Scala
  exposes 9 (#238).** Scala's `ErgoStateContext` splits its stored window
  (`sigmaPreHeader = lastHeaders.head`, `sigmaLastHeaders = lastHeaders.drop(1)`),
  so scripts validating block `H` see only `[H-1 … H-9]` and `CONTEXT.headers(9)`
  throws — while this node fed all 10 (`[H-1 … H-10]`) into script eval. Because
  `CONTEXT.headers.size` is script-observable, the divergence cut both ways; on
  live mainnet (2026-08-17/18, heights 1,853,462–1,853,480) it let this node
  accept-and-apply 15 blocks the reference node rejected as malformed (~10.6 h
  cumulatively on an invalid tip; recovery was by cumulative work, never by
  validation). Block validation now truncates the evaluator window to the first
  9 headers at a single choke point covering the sequential, parallel, and
  reorg-replay paths; candidate construction and mempool admission keep their
  correct 10-entry `UpcomingStateContext` window. Pinned by an oracle test
  driven by the captured incident vectors
  (`test-vectors/mainnet/context_headers_1853478/`): the poison transaction
  verifies under the legacy 10-entry window and is rejected under the
  Scala-parity 9-entry window.
- **Consensus: group elements were not curve-checked on the header and NiPoPoW
  paths (#239, #278) — accept-invalid chain-split vector.** Scala rejects a
  header whose Autolykos solution `pk` is an off-curve point or an invalid SEC1
  prefix at deserialize time (`GroupElementSerializer.parse`); the v2+ PoW hit
  never touches `pk` bytes (`powHit` depends only on `(msg, nonce, height)`), so
  this node parsed such a header cleanly and accepted it on PoW strength alone,
  while every JVM node rejected it — and any miner can mint such headers at will.
  Header ingestion (`pre_validate_header`) now drains the parse-time
  group-element sideband and runs the JVM-matching accept rule *before* PoW,
  giving a poisoned pk its own specific rejection verdict. NiPoPoW bootstrap
  headers bypass that gate entirely — `apply_popow_proof` writes them straight
  into the header store — so `NipopowVerifier::process` now runs the same check
  on every embedded header's solution points (`pk`, plus `w` on v1 solutions) and
  classifies a proof carrying an off-curve point as a `ValidationError`, which
  the messaging layer already penalizes. The transaction path already enforced
  the rule; v1 solutions were independently covered by their EC decode.
- **Consensus: `adProofsRoot` was never bound in UTXO mode; ADProofs are now
  verified at O(block) during apply (#254, #256, #265).** The UTXO-mode block
  path validated `transactions_root`, `extension_root`, and section linkage but
  never touched `header.ad_proofs_root` — no requirement that the section exists,
  no decode, no hash binding. Live mainnet proof: block `437601cd…` at
  h1,853,301, rejected by Scala as *"Regenerated proofHash is not equal to the
  declared one"*, was accepted and applied here for 697 s before a
  cumulative-work reorg. #254 bound the declared root to the stored section;
  #256 went further and regenerated proofs through the canonical prover path, so
  a forged self-consistent `(root, proofs)` pair no longer validates. That
  regeneration then proved unaffordable at archival scale — it is O(tree size)
  per block where Scala's permanently-resident `persistentProver` makes the same
  semantics cheap — and wedged post-restore catch-up with anonymous RSS climbing
  114 MB → 8.5 GB (issue #264, reproduced under ptrace on a cloned 74 GB state:
  100 blocks in 69 min). #265 replaces it with `verify_shipped_ad_proofs`: the
  shipped section is bound to the header's section id, its inner payload hashed
  against `adProofsRoot`, and the block's net box changes replayed through it
  from the parent root to `stateRoot` — O(block size), same rejection power, no
  resident tree. A missing section is `AdProofsUnavailable` (retryable data
  availability), never a regeneration. The sync coordinator now requests ADProofs
  sections in UTXO mode (Scala `stateType.requireProofs`) and gates assembly
  completion on them. Measured after: the same clone closed a ~660-block gap in
  2 minutes with RSS settled at ~3.4 GB.
- **Consensus: AVL verifier operation bounds were never enforced (#274).** Scala's
  `ADProofs.verify` passes `maxNumOperations = Some(changes.operations.size)`, but
  every `AvlVerifier` call site here hardcoded `None`, so the underlying crate's
  scrypto node-count cap never fired — and the SANTA `adverse-malicious-extra-nodes`
  vector (blessed `proof_accepted = false`) was accepted, with the lookup returning
  attacker-chosen bytes. Block-level ADProofs verification, digest apply, and the
  mining candidate self-check now pass the netted operation count; script-level AVL
  ops keep `None`, matching sigma's `CAvlTreeVerifier`, with the evidence pinned in
  a comment.
- **Consensus: SANTA wire/v6 SHeader rejects and NiPoPoW `log2` parity (#275).**
  Two accept-invalid coals: `read_group_element` now enforces the SEC1 lead byte
  (`0x00` identity, `0x02`/`0x03` compressed) at parse, since JVM
  `GroupElementSerializer.parse` can decode nothing else, and SHeader-constant
  decode failures are now **hard rejects** that escape the soft-fork
  `UnparsedErgoTree` wrap — Scala's SHeader `DataSerializer` arm raises a
  `SerializerException`, which `deserializeErgoTree`'s catch does not cover
  (the distinction is by exception type, not phase; rule-1012-class
  `ValidationException`s still wrap). Separately, Scala's
  `log2 = math.log(x)/math.log(2)` carries a 1-ULP error at exact powers of two
  (ln(2^251)/ln(2) = 251.00000000000003) where Rust's `f64::log2` returns exactly
  251, rewriting every interlinks vector after height 22 of the synthetic chain;
  `max_level_of` now uses the ln/ln form. Real PoW hits are hash outputs and
  cannot be exact powers of two, so this could never fire on a live chain — but
  JVM parity is the contract. All 14 wire/v6 entries and a new 32-height JVM
  NiPoPoW corpus now match their blessings byte-for-byte.
- **Consensus surface: `AvlVerifier` reports old values and the remaining scrypto
  operations (#276).** `update` / `insert` / `insert_or_update` return the old
  value they replaced instead of `()`, and `RemoveIfExists`, `UpdateLongBy`, and
  `UnknownModification` gained methods they never had — completing the seven
  previously not-implemented SANTA authds entries. Pure API completeness with zero
  consensus impact (no ErgoTree surface exists for the new operations, and existing
  consumers use `.is_ok()`), verified by grading the entire 37-entry
  `AvlVerify.ergots_corpus` — all 37 match their scrypto 3.0.0 blessing, including
  the four adverse rejects.
- **Consensus-adjacent: shared-peer count clamped below Scala's 64-parse limit
  (#269).** `peers_for_sharing` was called with limit 100, but the reference node
  parses inbound `Peers` with `require(length <= 64)` and escalates any parse
  failure to a permanent penalty with a ~10-year blacklist — so a well-behaved
  Rust node could get itself permanently banned by the network it was helping.
  `MAX_SHARED_PEER_SPECS = 48` is now enforced inside `peers_for_sharing`
  regardless of caller limit (the reference client itself sends 8). `PeerSpec`
  encoders also bound their one-byte length prefixes for `agent_name`,
  `node_name`, and the RestApiUrl feature body, which previously wrapped and
  desynced the receiving parser above 255 bytes.
- **Sync scheduling and non-delivery parity, tier 1 (#237, #251).** The misread
  100 ms send cadence is replaced by Scala's proactive `ErgoSyncTracker` model —
  `MinSyncInterval` 20 s, `SyncThreshold` 1 min, `ClearThreshold` 3 min, with
  configurable `[sync] sync_interval_secs` / `sync_interval_stable_secs`
  defaulting to 5 s while older peers are present and 15 s once stable — and
  `peers_to_sync_with` mirrors `peersToSyncWith`. Delivery hard timeouts now
  apply `NonDelivery` only when the request was issued at or after the peer's
  last `Got`; soft timeouts re-request without a penalty. `SyncInfo` comparison
  follows Scala's height/ID-based `compare`/`compareV2` (unparseable V2 tips are
  `Unknown`, equal cumulative score at differing heights is `Fork`), inbound
  `SyncInfo` is rate-limited at the 100 ms `PerPeerSyncLockTime`, transaction
  deliveries now advance `last_modifier_got_time` (they previously routed around
  it and could trip the NonDelivery gate while actively delivering), a
  well-formed empty `SyncInfoV2` classifies `Younger` rather than `Unknown`, and
  the sync-sent stamp is written only on a successful send so a serialization
  failure no longer starves that peer of chain updates.
- **Late-delivery allowances leaked for the node's lifetime (#268).**
  `DeliveryTracker::late_acceptable` entries — granted on timeout, HOL reassign,
  or hedge registration so a peer's late-but-valid answer is not spam-penalized —
  were removed only on receipt or peer cancel, so an id that timed out and was
  then abandoned kept its allowance forever. Measured on mainnet tip:
  `dl_late_acceptable` grew 395 → 1,149 in ~5 hours with nothing unusual
  happening. Entries now carry a first-seen instant and are swept at a 60 s TTL in
  the same pass as the sibling `recently_released` shadow, after which a delivery
  from the previously-allowed peer is correctly `RejectSpam`. Watch
  `dl_late_acceptable` after upgrading: it should plateau near the steady-state
  in-flight count instead of ratcheting.
- **Dead testnet seeds caused a `peers = 0` livelock (#273).** All three bundled
  seeds in `BootstrapParams::testnet()` refuse TCP (verified live 2026-08 against
  a synced Scala 6.0.3 node), and the failure mode is a discovery dead end: dead
  seeds are never evicted, they back off to a 2 h cap, `getpeers_fanout` returns 0
  at `connected == 0` so `GetPeers` has nobody to ask, and every dial trace is
  debug-only — the operator sees `peer_manager_count 3 → 0` and then silence.
  Three verified-live seeds replace them (pinned by a chain-spec test), and the
  dial cycle now WARNs in the dead-end state (positive deficit, every known
  address backoff-skipped, zero connected peers) at a 5-minute interval with
  `deficit` and `known_addresses` attached.
- **`/info` ignored the configured `node_name` (#273).** Scala's `/info` `name` is
  the configured `nodeName`; this node synthesized `ergo-rust-{network}-{version}`
  regardless — the only one of three surfaces (handshake `PeerSpec`, native
  `/api/v1/info`, Scala-compat `/info`) that did, so a configured name could not
  survive an upgrade. Now wired to `config.node_name`, with unset configs keeping
  the established `ergo-rust-node` default.
- **The inactivity timer is refreshed by progress, not by any frame (#285).**
  `INACTIVE_TIMEOUT` (600 s) ran against `PeerInfo::last_seen`, which every valid
  frame refreshed — so a peer trickling a bare `GetPeers` once a minute, an empty
  `Peers` reply, or an unknown opcode held its inbound slot forever. Eviction now
  keys on whether a peer is *useful*. Read this as an **operational fix, not a DoS
  control**: it reclaims slots from peers that are stuck, misconfigured, or too
  dumb to sync, but roughly 40 bytes every nine minutes still holds a slot,
  because the cheapest qualifying frames (a one-header `SyncInfo`, a
  `RequestModifier` for something we have, a one-entry `Peers`) are by
  construction indistinguishable from an honest idle neighbour's. Bounding a
  determined attacker remains `max_inbound` plus the per-IP and subnet limits' job.
- **Nightly fuzz round-trip classification, Bug #19 (#236).** Non-self-delimiting
  `UnparsedErgoTree` propositionBytes (empty / mid-VLQ truncations) refuse
  `write_ergo_tree` (`WriteError` → difftest `WriteRejected`). Soft-fork-opaque
  box/tx re-decode failures after canonical VLQ rewrite are classified as
  `WriteRejected` in the hermetic harness — Scala shares that reshape hazard,
  and consensus box writers still emit preserved tree bytes for id-parity.
  `IrNode` `PartialEq` treats `0x83` boolean-constant `ConcreteCollection` as
  equal to packed `0x85` `BoolCollection` after Scala-style compaction.
- **Test determinism (#297).** The slot-pool deadlock negative control now
  gates the senders on the readers settling instead of a fixed sleep (it
  passed vacuously on Windows), and the two incident-snapshot tests no longer
  race on a process-global incident directory (#296).

### Security

- **P2P read path: the event byte budget is now charged as frames are read, with
  an admission-slot pool and progress deadlines (#279, #283).** The shared
  `PeerEvent` channel is bounded at 4096 events but `Message` payloads reach the
  8 MB `MAX_PAYLOAD_SIZE`, so the composition — every component individually
  bounded — was worth ~32 GiB of queued payloads at 256 inbound peers streaming
  maximal frames. #279 added a shared 256 MiB `Semaphore` budget acquired before
  enqueueing, with the permit riding on the payload and released on drop, turning
  memory pressure into TCP backpressure rather than drops. #283 closed the
  residual: the permit was taken *after* the whole frame was already buffered, so
  ~384 connections × 8 MB of transient read buffers were never seen by any budget
  (and a grown buffer kept its capacity for the connection's life). `read_message`
  now splits into a header phase (the 9-byte framing header is peeked, not
  consumed, so an abandoned read cannot lose framing position) and a body phase
  that acquires budget for **each socket read before it happens**, topping the
  hold up to delivered-bytes-plus-one-chunk — so a peer that declares 8 MB and
  sends nothing holds 64 KiB, not 8 MB, and the buffer is released back to
  `READ_BUF_SIZE` on completion. Because charging per read means holding permits
  while waiting for more, an **admission-slot pool** orders the waits: a frame too
  large to finish in one read takes one of 32 slots (and, before that, a
  per-address claim) *while holding nothing*, then waits for bytes; single-read
  frames take no slot, so header and transaction gossip never queues behind block
  bodies. The invariant, stated once: a reader never awaits the byte budget while
  holding byte permits unless it holds an admission slot, and the three waits run
  strictly address claim → slot → bytes. Two deadlines bound *how long* rather
  than how much: **5 s to the first body byte** (header-stalling is the cheapest
  attack on the slot pool) and **30 s per read of progress** thereafter, both held
  as absolute instants on the connection so an outbound message cancelling the
  read cannot re-arm them, with time spent waiting on our own admission control
  credited back so backpressure is never blamed on the peer. A tripped deadline
  disconnects and scores `Penalty::NonDelivery` (2), not `Misbehavior` — a NAT
  reset mid-frame is indistinguishable from deliberate withholding, and repetition
  still bans. **Residual, deliberate:** an attacker who can muster 32 distinct
  addresses across at least 11 /16s (the per-subnet connection limit is 3) can
  still occupy every slot and delay large-frame ingest in ≤5 s bursts; small-frame
  gossip is untouched throughout. Making `NonDelivery` stack within `SAFE_INTERVAL`
  (audit L-1, open) and weighting slot admission by delivery history would shrink
  it further and are deliberately not in this release. Deadlock freedom is pinned
  by an in-tree negative control that asserts the same workload deadlocks with the
  slot pool removed.
- **`[api] allowed_hosts` — Host-header allowlist / DNS-rebinding guard (#284).**
  The operator API now rejects requests whose `Host` header (or, for HTTP/2, the
  `:authority` pseudo-header) doesn't match `localhost` / `127.0.0.1` / `::1` /
  the literal bind address / an `allowed_hosts` entry, with `421 Misdirected
  Request` in the usual JSON error envelope. The guard wraps the whole assembled
  router including the 404 fallback, so a rebound request never learns the route
  table shape. Without it, attacker JavaScript on a rebound domain could
  same-origin `fetch()` this node's public-by-design routes (`/info`, `/blocks/*`,
  `/peers/*`, `/emission/*`, `/metrics`) out of a victim's browser; key-gated
  routes were never at risk, since the `api_key` header cannot be forged
  cross-origin. Enforced by default on the loopback bind (`127.0.0.1:9099`), the
  exact rebinding target; a non-loopback bind only enforces when `allowed_hosts`
  is non-empty, since operators exposing the API publicly usually front it with a
  proxy that already validates `Host`/SNI. A request with no `Host` and no
  `:authority` passes through, matching what the Scala reference tolerates for
  HTTP/1.0 clients. **Breaking — operator action required if you front the API
  with a reverse proxy on a loopback bind that forwards its own public hostname**
  (e.g. nginx `proxy_set_header Host $host`): add that hostname to
  `[api] allowed_hosts`, or the proxied requests get `421` instead of reaching the
  API. The resolved allowlist and enforcement flag are logged at `INFO` next to
  the "api listening" boot line so a `421` is diagnosable without guessing. See
  `docs/configuration.md#api` for the key reference and security note.
- **The wallet CLI no longer takes the recovery phrase via argv by default
  (#277).** `import`, `derive`, and `pubkey` took `--mnemonic <String>` — argv is
  world-readable through `/proc/<pid>/cmdline` for the process lifetime, persists
  in shell history, and is routinely captured by CI logs and crash reporters, for
  the highest-value secret in the system. The default is now an interactive
  no-echo prompt; `--mnemonic-file <path>` (`-` = stdin) is the scripted path; and
  `--mnemonic` is accepted only behind an explicit
  `--dangerously-pass-mnemonic-via-argv` gate, with a refusal message naming the
  safe alternatives. The phrase and derived seed are wrapped in `Zeroizing`. All
  sources yield byte-identical pubkeys, pinned by test. `--passphrase` remains an
  argv flag by deliberate choice — it is not spend-capable without the phrase —
  with its residual exposure now noted in the help text.
- **Wallet `unlock` and `check` enforce a failed-attempt budget (#242).**
  `WalletAdminError::RateLimited` had existed all along, mapped to HTTP 429 in
  three places, but was never constructed — so password guessing against
  `/wallet/unlock`, `/api/v1/wallet/unlock`, and `/api/v1/wallet/check` was
  unlimited and parallelizable across connections. Five failures within 60 s now
  lock the operation for 300 s. Enforcement lives in the wallet writer task, the
  single choke point every surface funnels through, so all surfaces share one
  budget per operation; a success resets it, unrelated errors don't count as guess
  feedback, and each operation has its own budget so a lockout on `check` cannot
  deny an `unlock`. Budgets are per-process and unpersisted, matching the threat
  model (online guessing; offline attacks against the encrypted wallet file are
  inherent to the Scala-compatible at-rest format).
- **The Scala-compat `/mining/*` routes are api_key-gated (#241, #253).**
  `GET /mining/candidate` (including its longpoll hold), `POST /mining/solution`,
  `GET /mining/rewardAddress`, and `GET /mining/rewardPublicKey` previously
  mounted with no authentication — solution submission drives the block pipeline,
  the longpoll holds an API task, and the reward routes expose the miner payout
  identity. All four now sit behind the same `api_key` gate as `/node/shutdown`,
  matching the already-gated native `/api/v1/mining/*`. This is a **deliberate
  hardening over the Scala reference node**, which leaves `/mining/*` open:
  external miner integrations must now send the `api_key` header they already
  need for any other operator route. SECURITY.md's gate table names all three
  route families.
- **Audit hygiene bundle (#250, #282).** `/utils/seed` entropy is drawn from
  `OsRng` (policy consistency with every other security-relevant RNG site);
  batch-Merkle proof count arithmetic is overflow-checked with a typed decoder
  error (a 32-bit-target wrapping landmine); wallet secret files are created
  atomically with mode `0600` on Unix via `create_new(true).mode(0o600)`, closing
  the write-then-chmod window where ciphertext, salt, and IV were briefly readable
  under a permissive umask (Windows keeps plain writes, with restricted ACLs a
  documented skip), pinned by a mode assertion test; and the decrypted BIP39 seed
  stays inside the zeroize discipline instead of being copied to a plain stack
  array in `unlock()`, with the accepted residual (the raw HMAC-SHA512 output,
  which `hmac`/`sha2` do not wipe) documented at the derivation site. The
  `api_key_hash` setup hints across `config/load.rs`, `toml_sections.rs`,
  `docs/configuration.md`, and the shipped `ergo-node.toml` no longer suggest
  hashing the literal `"hello"` — they generate a random secret — and the weak-key
  boot warning now fires on loopback binds too, so the single most common
  misconfiguration (never rotating the template key on the shipped loopback
  default) finally warns. The digest-mode mempool invariant in `handle_mempool_tick`
  degrades with a once-latched ERROR instead of panicking the single-writer action
  loop.
- **The ban list is bounded (#249).** Every handshake-reject recorded a one-year
  ban keyed by IP, written through to the persistent redb `BANS` table, with
  neither representation bounded and expired rows purged only at load — so an
  adversary holding an IPv6 /64 could mint unlimited source addresses for a
  slow-burn memory and disk exhaustion that survived restarts, plus permanent
  pollution of `/peers/blacklisted`. `MAX_BANS = 10_000` now caps the in-memory
  map, evicting soonest-expiring first (which naturally deprioritizes permanent
  bans) and deleting the evicted IP's persisted row in the same flow, and an
  hourly `sweep_expired_bans` removes expired entries from memory and redb
  together. Expired bans were already unenforced; this is hygiene against
  unbounded residency. IPv6 /64-prefix scoping remains out of scope (#244).

## [0.5.3] - 2026-07-19

The refactor-and-harden release: a workspace-wide split of oversized source
files into navigable module directories (behavior-preserving, content-
preservation-verified), a review-findings hardening pass over the split
surfaces (storage data-integrity, snapshot-sync authentication, download-path
DoS bounds), and a batch of consensus/correctness fixes — most visibly the
mining candidate that could no longer be built once a storage-rent-eligible
box carried the re-emission token. The refactors change no consensus-relevant
behavior; re-verify this node's verdicts against the Scala reference before
relying on it for funds.

### Added

- **Operator-configurable custom extension fields (#199).** `[mining]
  extension_fields` — a general merge-mining / commitment hook (e.g. an
  Aegis block-commitment field) injected into every candidate's extension
  alongside interlinks, validated at config time so a misconfig refuses to
  boot.
- **ADProofs section scheduling in digest-verifier mode (#224).** Mode-5
  (digest) nodes request ADProofs sections so they can verify state
  transitions without downloading full block bodies.

### Fixed

- **Mining candidate build vs storage-rent + EIP-27 (#225).** A
  storage-rent-eligible box carrying the re-emission token made every
  candidate build fail (`validate_rent_tx` → `ReemissionRulesViolated`);
  re-emission-token boxes are now excluded from the zero-fee self-claim set,
  so the candidate builds again.
- **Typer parse-order fidelity (Finding E, #226).** rule-1001 valDef type
  inference now replicates Scala's serialization-order `valDefTypeStore`
  (duplicate id → reject, guardrail → accept), oracle-validated against
  sigmastate 6.0.2.
- **Sigma evaluator fidelity (#223).** Carrier / type / serialize parity
  fixes (three #215 review findings), JVM-oracle-checked.
- **Mempool orphan-cascade eviction (#222).** Descendants orphaned past the
  cascade depth cap are evicted instead of stranded.
- **Sync download-path correctness + DoS hardening (#220, #221).** Six
  review findings on the download path, plus snapshot-bootstrap manifest
  liveness and a latched chunk target.
- **NiPoPoW deserialize bounds (#210).** `NipopowProof` with `m = 0` or
  `k = 0` is rejected at the deserialize boundary.
- **Storage-layer data-integrity guards (#218).** Index back-fills no longer
  stamp a completion sentinel after detecting malformed source state
  (retriable on the next boot rather than permanently locked out);
  height-index promotion validates `HEADER_META.height` before writing; the
  wallet block-section read uses a single consistent snapshot.
- **Snapshot-sync authentication (#219).** The AVL snapshot codec now
  authenticates digest-uncommitted structural metadata — a peer can no
  longer tamper with internal separator keys or cached child labels without
  detection, the whole chunk is authenticated (not just its root node), and
  `manifest_depth` is range-checked at every boundary.

### Changed

- **Workspace-wide oversized-file split (#200, #202, #205–#219).** The
  largest source files across ergo-compiler, ergo-node, ergo-validation,
  ergo-p2p, ergo-ser, ergo-sync, ergo-mempool, ergo-sigma, ergo-api, and
  ergo-state were split into sibling module directories along call-graph /
  concern boundaries. Mechanical and behavior-preserving — verified by
  whole-file content-preservation checks and unchanged test suites.
- Reference-implementation documentation review, crate by crate (#203).

## [0.5.2] - 2026-07-13

The v1 product API release: the complete Rust-native `/api/v1/*` surface (16
route groups, ~170 endpoints, one OpenAPI spec), shadow validation as a
production mode, the operator observability wave (typed events, reorg
introspection, apply-phase metrics), two live accept-invalid consensus fixes,
and byte-parity completion of the ErgoScript compiler. As always for this
node: re-verify its verdicts against the Scala reference node before relying
on it for funds.

### Added

- **The v1 API surface (#168–#185, #188).** Shared primitives — error
  envelope, opaque cursors, per-IP cost governor, T0/T1/T2 auth tiers
  (#168); `chain/*` + `transactions/*` reads (#169); `boxes/*` +
  `tokens/*` + `addresses/*` canonical box shape (#170); `mempool/*` +
  the O4 depth ring (#171); **real-time WebSocket** `/api/v1/ws` —
  subscribe/resume/backfill over a fan-out bus (#172); **webhooks** —
  durable, HMAC-signed, retried delivery (#174) with a production
  rustls sink + worker (#177); **tx-intelligence** —
  build/simulate/fee-estimate/status without broadcasting (#178);
  **script playground** — compile/inspect/execute/cost/simulate/
  explain/diff with typed cost/depth refusals (#180); **semantic
  decode** — protocol registry (SigmaUSD + extensible) with
  `?decode=true` and `POST /boxes/decode` (#181); `light/*` +
  `stats/*` + `diagnostics` with honest degradation (#182);
  `POST /batch` bounded read-only multiplexer (#183); operator group —
  node/network/mining/voting across tiers (#184); `scan/*` +
  watch-only accounts + tiered secret export (#185); the whole surface
  registered in OpenAPI (#188).
- **Shadow validation as a production mode (#193).** `[shadow]` opt-in:
  live cross-check against a Scala reference node — header-mismatch
  (accept-invalid class) + tip-stall (reject-valid class) signals with
  arm/confirm/latch false-positive discipline, `shadowDivergence`
  operator event, four `ergo_node_shadow_*` metrics, and an operator
  triage guide (#194, docs).
- **Operator observability wave.** Typed reorg/mempool events + the
  dashboard's migration off polling (#190); live apply-phase Prometheus
  gauges — no more "height 0" false stalls (#192); **reorg
  introspection completed** — orphaned ids, returned-to-mempool tx ids,
  winning-tip peer attribution, and a `diagnostics/reorgs` postmortem
  ring (#187, #190, #194); deep-fork wedge surfaced to operators with
  recovery UX + configurable `keep_versions` (#187); event vocabulary
  freeze, symptom→metrics runbook, one recommended dry-run path (#195).
- **ErgoScript compiler completion.** M6 REST compile endpoints (#165),
  M7 `@contract` including the 5+-param HashMap-order port — full byte
  parity vs Scala 6.0.2 (#166, #175).
- Operator recovery escape hatches `ERGO_BAN_HEADERS` /
  `ERGO_ASSUME_HEADERS_SYNCED` (#163); library surfaces —
  `tx_leaf_digest` for external merkle-inclusion checks (#196),
  JSON→`Header`/`NipopowProof` decoders with live-Scala oracle tests
  (#198).

### Fixed

- **Consensus (live accept-invalid, both closed):** context-extension
  values gated with `CheckV6Type` (#176) and the high-bit
  context-extension entry count rejected (#179) — each verified against
  the Scala reference.
- Compiler version-gate parity: the embeddable-type axis (F1) and
  `fromBigEndianBytes` (F2) adversarial findings (#167).
- Sync: Scala-parity branch invalidation on full-block apply failure
  (#162); per-peer message-rate cap raised 100/s → 1000/s — the
  testnet 431,366 stall's starvation half (#160, #161).
- v1 cost-governor IP table hard-bounded under active-peer floods
  (#186); wallet UI token names + balance-aware send picker (#189).

### Changed

- The operator dashboard consumes the push surfaces (WS + events)
  instead of 2-second `/info` polling (#190).
- `best_arg_from_levels` refactor in validation scoring
  (score-identical, #197); internal doc/tracking cleanup (#191).

## [0.5.1] - 2026-07-05

A release centered on making the operator web UI first-class and on landing the NiPoPoW REST serve surface, plus a continuous fuzz-differential harness and higher peer-connectivity ceilings. As always for this node: re-verify its verdicts against the Scala reference node before relying on it for funds.

### Added

- NiPoPoW REST serve surface: `GET /nipopow/popowHeaderById/{id}`,
  `/nipopow/popowHeaderByHeight/{h}`, `/nipopow/proof/{m}/{k}` and
  `/nipopow/proof/{m}/{k}/{headerId}`, JSON- and error-parity-pinned
  against the Scala reference node (live captures + probes).

- **Operator web UI — first-class.** Explorer omnibox + block/tx/box/address/token deep-link views (#149); visual refresh — Inter typography, iconography, elevation (#150); node-health surface with the indexer self-repair status endpoint + real charts (#151); operator event feed — bounded node ring + `/api/v1/events` + live panel (#152); mining panel, wallet pre-auth explainer, focus a11y, theme audit (#153); dedicated table expand toggles + EIP-4 decimal token amounts (#154); miner attribution on block surfaces + dedicated Mining section (#157).
- **Continuous fuzz-differential harness (#155).** Rust node vs the Scala reference / ergo-core 6.0.2 with a scala-cli oracle, a `:9053` archival source, and a 25-entry known-bug acceptance gate.
- **Peer connectivity (#156).** `max_inbound` decoupled from the outbound leftover into its own `PeerLimits` field; defaults raised (out 96 / in 256 / cap 384); `[peers] max_inbound` TOML key; dial budget 24->32; thin-pool GetPeers fanout.

### Fixed

- NiPoPoW proof construction: interlink batch proofs are now built over
  the interlinks-only Merkle subtree (Scala contract); previously any
  proof containing an epoch-boundary block (`h % 1024 == 0`) was
  invalid to downstream verifiers. Genesis popow headers now embed the
  8-byte empty batch proof (Scala wire form) instead of zero bytes, and
  the difficulty-header schedule uses the EIP-37 epoch length
  unconditionally, matching Scala for proofs anchored below the
  activation height.
- `/blocks` JSON: Autolykos v1 `d` values decoded as unsigned (high-bit
  magnitudes previously rendered negative) and emitted as
  arbitrary-precision JSON numbers matching Scala, not strings.
- NiPoPoW P2P serve guard: `GetNipopowProof` requests with non-default
  `(m, k)` or an anchor id are now warned and dropped (Scala parity)
  instead of being answered with the cached default proof.
- `pack_interlinks` and `isBetterThan` now match Scala's exact
  semantics on adversarial interlink vectors and mixed-`m` proof
  comparisons respectively.

## [0.5.0] - 2026-07-01

A self-repair release for the derived secondary index, a native wallet
retrieve-rewards sweep, and consensus-parity fixes since v0.4.0. As always for
this node: re-verify its verdicts against the Scala reference node before relying
on it for funds.

### Fixed

- **Indexer: degrade-not-halt + chain-free self-repair of the derived secondary
  index (#147).** Every indexer-enabled node halted deterministically at a fixed
  mainnet height reporting `db-corruption` — not real corruption: an ancient box
  whose `+gi` creation entry was missing from the shared template segment tripped
  a strict consistency check on its first spend (at its storage-rent eligibility
  height), so the same shared code stopped every indexer node at the same height.
  The indexer now tolerates that specific drift instead of halting (the address
  index stays strict; structural errors stay fatal), sets a sticky repair marker,
  and runs a chain-free rebuild that re-derives the template/token segments from
  the intact primary tables — byte-identical to a fresh linear index — so a node
  recovers automatically on a binary update + restart, with no reindex. Also adds
  lenient `trusted` reads of the node's OWN already-validated stored boxes (legacy
  high-version size-delimited trees, top-level and nested) so reads and the
  rebuild no longer re-reject them; a skip-not-halt fallback with a durable
  skipped-box count for genuinely-undecodable rows; and an interruptible rebuild
  that drains promptly on shutdown and resumes from its checkpoint. Consensus,
  validation, and chain state are untouched (derived `indexer.redb` only).
- **Consensus: reject a box script whose deserialized root is not `SigmaProp`
  (`CheckDeserializedScriptIsSigmaProp`, validation rule 1001).** The lenient
  `read_ergo_tree` codec accepted a sizeless ErgoTree whose root statically types
  to a non-`SigmaProp` value — a bare `Const(SBoolean/SLong/…)` or a `TrueLeaf` /
  `FalseLeaf` boolean leaf — and coerced it to a trivial proposition, where the
  Scala reference hard-rejects it at `deserializeErgoTree` (a `ValidationException`
  with no size bit to wrap into an `UnparsedErgoTree`, re-raised as a
  `SerializerException`). A block carrying such an output box would have been
  accepted by this node and rejected by every Scala node (accept-invalid / fork).
  Adds a `check_sigma_prop_root` gate alongside the existing box-script gates
  (`check_header_size_bit`, `check_tree_version_supported`,
  `check_resolvable_methods`) at every consensus box reader; the `has_size` wrap
  path already handled the same case. Found by the new `reduce` eval/cost
  differential (below) and pinned against the 6.0.2 oracle.

### Added

- **API: native `/api/v1/wallet/rewards/retrieve` to sweep matured mining rewards
  into a single P2PK output (#146).** EIP-27-correct (burns the re-emission token
  and pays the re-emission contract where required) so the consolidation can never
  produce a consensus-invalid reward transaction; input-pinned, capped, and
  conflict / relay-floor hardened, with an operator UI button.
- **Test: a `reduce` eval/cost differential surface in `ergo-difftest`.** Extends
  the JVM-oracle fuzzer to deserialize an ErgoTree, reduce its root to the
  on-chain sigma proposition + raw JIT cost under a minimal dummy context, and
  diff the `(prop, cost)` pair byte-for-byte against the Scala reference's
  reduction — surfacing accept/reject and cost divergences that the
  deserialize-only surfaces cannot see (the reject-arm of conformance). The node
  half mirrors the consensus box-script path (full deserialize gates + the
  tx-validation GroupElement curve-check, scoped to this surface). Also: the
  `--surface` filter now works in `--oracle` mode, and the deserialize gate logic
  is shared between the `ergo_tree` and `reduce` surfaces.

## [0.4.3] - 2026-06-21

A consensus-parity release driven by the SANTA/vixen differential conformance
suite and a new wire-decoder fuzzer against the Scala reference (sigma-state
6.0.x). It enforces EIP-27 re-emission burning across block, mempool, and
mining; closes a cluster of node-vs-Scala divergences across the v6 / EIP-50
evaluator, ErgoTree wire-deserialization, and cost paths; and adds a native
`/api/v1/wallet` REST surface with an EIP-27-correct balance. As always for this
node: re-verify its verdicts against the Scala reference node before relying on
it for funds.

### Added

- **API: native `/api/v1/wallet` read surface with EIP-27-correct balance
  (#112).** The bundled operator UI over-reported spendable ERG by showing the
  gross confirmed balance, ignoring the EIP-27 re-emission holdback and immature
  reward boxes — the same blind spot behind the invalid reward-consolidation tx
  fixed in #109 / #111. Adds seven native, api-key-gated read endpoints
  (`balance`, `status`, `addresses`, `boxes`, `boxes/{boxId}`, `transactions`,
  `transactions/{txId}`) where balance is the factual
  `{confirmed, available, reserved, immature}` with `available = confirmed -
  reserved`, `reserved` computed at candidate height `tip+1` against a live redb
  tip. The re-emission obligation is hoisted into a shared
  `reemission_obligation_core` that the consensus validator, wallet balance, and
  burn-aware builder all call, so the figures cannot drift; behaviour-preserving
  for the consensus path (the re-emission oracle tests still pin it).
- **API: native `/api/v1/wallet` lifecycle + key-derivation surface (#113).**
  Adds the write side of the native wallet API (`POST init` / `restore` /
  `unlock` / `lock` / `mnemonic/verify` / `addresses` / `rescan`, `GET` / `PUT
  change-address`), all api-key-gated thin adapters over the existing
  `WalletAdmin` methods. Bodies go through a new `StrictJson<T>` extractor
  (`deny_unknown_fields`, empty body treated as `{}`, no-store for
  secret-bearing responses). Shared correctness fixes: `init` / `restore` refuse
  to overwrite an existing wallet (`WalletExists`) instead of persisting a
  second secret file (a data-loss guard), and derive / rescan errors return
  `400` / `409` instead of `500`. Not a consensus path.
- **Wallet: native `/api/v1/wallet` tx construction + EIP-27 burn-aware builder
  (#114).** Completes the native wallet transaction family (`boxes/select`,
  `transactions/build` / `sign` / `send`) and makes every wallet tx-building
  path EIP-27 burn-aware — the root fix for the wallet previously building
  invalid reward-consolidation txs that the node's own validator (#109 / #111)
  rejects. The owed burn comes from the same
  `ergo_validation::reemission_obligation_core` the consensus validator and
  balance use, so the figures cannot drift; a fixed-point reselection loop
  reserves the burn (which can pull in another reward box) until the reservation
  covers it. The re-emission token is stripped from change and rejected on any
  payment output, exactly `to_burn` nanoErg is routed to the pay-to-reemission
  contract, and `send` is txId-first idempotent. Wallet-side construction only —
  not a change to node block validation.

### Fixed

- **Consensus parity: signed-byte header/block version comparisons (#106).**
  Follow-up to the signed-`Byte` header-serializer gate (#103): four remaining
  version comparisons still read the header/block version as unsigned `u8` where
  Scala uses a signed `Byte` — the `ergo-ser` v2+ block-marker gate, the
  `SGlobal.serialize(SHeader)` cost gate, and the rule-124 (HardeningVersion) and
  rule-414 (Interpreter60) height/voting gates. They agree for all real versions
  (1–4) and diverge only for a malformed version > 127, where the direction
  differs per gate (both reject-valid and accept-invalid arise) — computationally
  unreachable, since such a version cannot ride a PoW-valid header. Now matched
  via signed casts; `activated_script_version` (`= version - 1`) is left as
  documented unreachable parity.
- **Consensus parity: signed-byte `FunDef` nTpeArgs bound (#107).** The ErgoTree
  opcode parser read `FunDef`'s `nTpeArgs` count as an unsigned `u8` and looped
  that many `STypeVar` reads, so wire bytes `0x80..=0xFF` parsed and evaluated.
  Scala reads `nTpeArgs` as a signed `Byte` and hands it to
  `safeNewArray[STypeVar]`, which throws `NegativeArraySizeException` and fails
  the deserialize. That was an accept-invalid divergence on the consensus
  `read_ergo_tree` path (box scripts are non-opaque): a crafted high-bit count
  was accepted here while every Scala node rejects it. `nTpeArgs > 0x7f` is now
  rejected (accept `0..=127`, reject `128..=255`).
- **Consensus parity: short-circuit `Coll`-equality cost at first mismatch
  (#108).** `EQ` / `NEQ` on a primitive collection (`Coll[Byte]` / `Bool` /
  `Int` / `Long` / `Short`, `SString`) charged the per-item `PerItemCost` over
  the full left-operand length, but Scala's `DataValueComparer.equalCOA_Prim`
  short-circuits both value and cost at the first unequal element — for
  equal-length colls differing at index `k < len`, Scala bills `chunks(k+1)`
  while the node billed `chunks(len)`. This is an over-charge only, a
  reject-valid divergence: an input whose true cost sits just under the cost
  limit but whose equality short-circuits early could be over-billed past the
  limit and rejected where Scala accepts — and `Coll[Byte]` equality (token ids,
  `propositionBytes`, digests) is pervasive. The primitive carriers in
  `eq_with_cost_inner` now walk both arrays, stop at the first mismatch, and
  charge over that compared prefix; all-equal and length-mismatch costs are
  unchanged, and `Box` / `Header` / `Tokens` colls are untouched.
- **Consensus: Scala-faithful token-equality cost (#115).** `Coll[(Coll[Byte],
  Long)]` (`tokens`) equality diverged from `DataValueComparer` on three counts:
  two spurious `MatchType` units, no first-mismatch short-circuit, and a
  cross-carrier undercharge (`CollGeneric == Tokens`). Over-charge is a
  reject-valid risk at the block cost limit; the cross-carrier case was an
  undercharge (accept-invalid). Token equality (`SELF.tokens == OUTPUT.tokens`)
  is pervasive in real contracts. Found via 17 captured mainnet/testnet spend
  vectors that graded a +1/+2 cost over the blessed value.
- **Consensus: enforce EIP-27 re-emission burning across block, mempool, and
  mining (#109, #111).** The validator never implemented Scala's
  `ErgoTransaction.verifyReemissionSpending`: a transaction spending a
  mining-reward box holding EIP-27 re-emission tokens was accepted even when it
  kept the tokens on an output or underpaid the pay-to-reemission contract — an
  accept-invalid (P0) a malicious miner could use to fork every Rust node off
  mainnet, observed on a Rust-wallet reward-consolidation tx. Above the
  activation height, a non-emission input (value `<= 100K` ERG) carrying the
  re-emission token must now burn it (no output keeps it) and pay the
  pay-to-reemission contract exactly 1 nanoErg per token spent; pay-to-reemission
  outputs are matched by `ErgoTree` structural equality (header byte + constants
  + root), not serialized bytes, so a non-canonical re-encoding is neither
  reject-valid nor accept-invalid. The check lives inside the shared
  `validate_transaction` (after scripts, before sealing — Scala's
  `validateStateful` order), gated on a `TxValidationRules` bundle that
  block-apply, mempool, and mining/candidate assembly all thread by construction
  — closing the candidate-assembly seam where a locally-built storage-rent tx
  could otherwise carry an EIP-27-invalid spend that block validation later
  rejects. Soak: 172 real on-chain reward-box re-emission burns over heights
  1,761,000–1,762,000 accepted, 0 reject-valid; the emission-box branch is a
  tracked follow-up (the value floor guarantees it never triggers here).
- **Consensus: reject a v6 / EIP-50 method in a pre-v3 ErgoTree, spend path
  (#116).** A v6-only method id (e.g. `SGlobal.none` / `serialize`,
  `SBox.getReg[T]`) used in a real pre-v3 (tree-header version < 3) tree must be
  rejected: Scala resolves the method table against the tree-header version and
  throws a `ValidationException` eagerly over the whole AST — so even a v6 method
  in a *dead* `If` branch rejects at deserialize. Our lazy evaluator returned
  `true` for such a dead branch — an accept-invalid / fork hazard. Enforced as a
  depth-0 whole-tree gate at reduction (the spend path).
- **Consensus: reject a pre-v3 v6 method at box deserialize, output-box /
  box-constant parity (#117).** Completes the spend-path gate above for boxes
  that are *stored but never spent*: Scala rejects a SIZELESS pre-v3 tree
  carrying a v6 method at box deserialize (with the size bit set it instead wraps
  the tree as `UnparsedErgoTree` and rejects only on spend, so the gate is
  conditioned on the sizeless case). The check is enforced at the box-script
  readers (alongside the rule-1012 size-bit check) and mirrored on the nested
  box-constant / register / context-extension carriers, so a malformed output box
  is rejected at the creating transaction's parse, matching the reference.
- **Consensus: faithful `UnparsedErgoTree` — preserve bytes + eval-error
  (#118).** A soft-fork-wrapped `ErgoTree` (Scala's `Left(UnparsedErgoTree(bytes,
  error))`) was both reduced to `true` on spend and re-serialized from a
  synthetic `Const(SBoolean, true)` placeholder body. Scala's
  `propositionFromErgoTree` returns `TrueSigmaProp` only when `isSoftFork(error)`
  holds — and `isSoftFork` defaults false (true only for a rule the active block
  extensions replaced via voting), which the node models nowhere — so reducing an
  unparsed tree to `true` was a spend-path accept-invalid, and the placeholder
  body diverged byte-for-byte from the wrapped `propositionBytes`. The wrapped
  body is now an `Expr::Unparsed(Vec<u8>)` holding the verbatim original tree
  bytes: `eval_expr` hard-errors with `EvalError::UnparsedErgoTree`,
  `write_ergo_tree` re-emits them byte-identically, and group elements collected
  before the wrap are still forwarded for the deserialize-time curve-check.
  `CheckDeserializedScriptIsSigmaProp` now also resolves a `ConstPlaceholder` root
  against the segregated constants table, so a placeholder pointing at a
  non-`SigmaProp` constant wraps as unspendable like an inline one.
- **Consensus parity: curve-check only pre-method `GroupElement`s in pre-v3
  v6-method trees (#119).** A size-delimited pre-v3 (`has_size && version < 3`)
  `ErgoTree` carrying a v6/EIP-50 method is wrapped by Scala as
  `UnparsedErgoTree`: `MethodCallSerializer.parse` fails to resolve the method
  against `_v5MethodsMap` and throws *before* decoding anything later in the
  body, so a group element positioned after the method is never curve-checked and
  the box is accepted. The node parses version-independently and had curve-checked
  *every* collected group element, rejecting a box Scala accepts — a reject-valid
  / liveness stall a Scala miner could trigger. The parse now records a sideband
  checkpoint at the exact group-element count where Scala's resolution throws
  (after the method's receiver and value args, before its type args); the
  version-aware layer wraps such trees as `Unparsed` and forwards only group
  elements up to that checkpoint, so an off-curve point inside the method's own
  receiver/args (or earlier, or segregated) still rejects while one after the
  method is dropped and accepted. For `version >= 3` the method is valid and
  parsing is unchanged. Oracle-validated against sigma-state 6.0.2
  `deserializeErgoTree` across group-element positions on versions 0 and 3.
- **Consensus: reject `ErgoTree` versions above the activated script version
  (#120).** Scala's `deserializeErgoTree` runs `VersionContext.withVersions`,
  whose `require(treeVersion <= activatedVersion)` throws a `SerializerException`
  — not a `ValidationException` — so a future-version tree is hard-rejected at
  deserialize even with the size bit set. The node instead wrapped a
  `version > MAX_SUPPORTED_TREE_VERSION` tree as `UnparsedErgoTree` and accepted
  the box: accept-invalid. The consensus box-script readers now hard-reject it via
  a new `check_tree_version_supported`, with the nested `SBox`-constant path using
  `HardReject` so an inner future-version tree escapes the enclosing soft-fork
  wrap exactly as Scala's `SerializerException` does; `read_ergo_tree` stays
  lenient for the conformance hook and template-hash path. The
  `tree_version_oracle_parity` test confirms box-parse accept/reject matches the
  sigma-state 6.0.2 oracle for versions 0, 3 (accept) and 4, 5, 7 (reject).
- **Consensus: match Scala `getUInt().toInt` vs `getUIntExact` for ErgoTree
  count/id fields (#122).** The node read every VLQ count/id field with
  `get_u32_exact` (rejects past `i32::MAX`), but Scala uses two readers and the
  node diverged on both. Non-exact (`getUInt().toInt`) sites were reject-valid: an
  overflowed segregated constants count, `ValUse` id, or `FuncValue` arg id is
  accepted by Scala (count wraps to 0; ids fail only at eval) but the node raised
  `ValueTooLarge` and soft-fork-wrapped, rejecting on spend a box Scala spends
  (reachable across two blocks). Exact (`getUIntExact`) sites were accept-invalid:
  an overflowed `ConstantPlaceholder` index was wrapped/accepted where Scala
  throws and hard-rejects. Non-exact sites now route through `get_uint_to_i32`,
  exact sites keep `get_u32_exact` with hardened `ValueTooLarge` rejection, and
  `SigmaAnd` / `SigmaOr` child counts are read/written as u32 (not u16) to match.
  Oracle-checked against sigma-state 6.0.2: `1807808080800808d3` parses,
  `18070073ffffffff0f` throws.
- **Consensus: structure-delimited `has_size` ErgoTree parse (#123).** The node
  parsed a size-delimited ErgoTree by reading the declared size with
  `get_u32_exact` and consuming exactly that many bytes; Scala's
  `deserializeErgoTree` ignores the declared size for the body, bounding it
  instead by a `MaxPropositionSize` (4096) position limit and leaving the reader
  at the actual structural body end (the declared size only sizes the
  `UnparsedErgoTree` on the wrap path). This diverged for any box whose declared
  size ≠ the true body length — adversarial-only, since honest serializers write
  `size == body`. Both directions: a size past `i32::MAX` or exceeding available
  bytes made the node reject a body Scala parses (reject-valid), while a size
  larger or smaller than the body made the node consume trailing box fields as
  padding (mis-reading `creationHeight`) or truncate the body, parsing a structure
  Scala does not (accept-invalid). Body parsing now runs over all remaining bytes
  under a `position_limit` mirroring Scala's pre-read `position > positionLimit`
  check, advancing by the true consumed length and only repositioning to the
  `numBytes` boundary on the soft-fork wrap; oracle-validated against sigma-state
  6.0.2 including negative-size wrap byte counts.
- **Consensus parity: structure-delimit the nested `SBox`-constant inner tree
  skip (#124).** Following #123, the nested `SBox`-constant path still skipped a
  nested box's size-delimited inner tree by its *declared* size (`skip_ergo_tree`
  did `get_bytes(size)`), but Scala deserializes a nested box's proposition inline
  via `ErgoTreeSerializer.deserializeErgoTree` (`ErgoBoxCandidate.parseBody`) —
  structure-delimited, leaving the reader at the actual body end where
  `creationHeight` is read next. For any nested box whose declared tree size ≠ its
  body length (adversarial-only; honest trees match), the node consumed the wrong
  byte count and desynced the box and the enclosing tree's parse — a reject-valid
  / accept-invalid divergence depending on whether the declared size over- or
  under-runs the real body. The skip now rewinds and delegates to
  `read_ergo_tree_tracking_wrap`, advancing by the true body length (or Scala's
  `numBytes` soft-fork boundary), forwarding inner group elements for
  curve-checking, and re-raising `DepthLimitExceeded` / `HardReject`.
- **Consensus: per-version `ErgoTree` method-resolution gates (#125).** The node
  only knew the v6/EIP-50-only method ids (`is_v3_only_method`), so genuinely
  unknown/future `(typeId, methodId)` pairs parsed as generic method nodes and
  slipped past both gates, whereas Scala's `deserializeErgoTree` resolves every
  `MethodCall` / `PropertyCall` against the tree-header version's registry (v5 for
  header 0/1/2, v6 for 3+) and throws on any absent id. Two divergences:
  reject-valid for a size-flagged tree (Scala wraps it as `UnparsedErgoTree` at
  the throw and never curve-checks a trailing off-curve group element; the node
  curve-checked it and rejected the block — now also covering v3 trees), and
  accept-invalid for a sizeless v0 tree (Scala hard-rejects the uncaught
  `ValidationException`; the node accepted it). New `is_v5_method` /
  `is_v6_method` / `is_known_method` predicates are extracted from
  `SMethod.fromIds` (sigma-state 6.0.2) and pinned against a checked-in oracle
  over all 65,536 pairs; the wrap is now decided before the parse-result match so
  a hard parse error in unreachable trailing bytes cannot override it. The
  evaluator's v6-only spend-path gate is unchanged.

## [0.4.2] - 2026-06-19

A consensus-hardening release. A new differential + invariant fuzzer for the
wire-format decoders surfaced a cluster of node-vs-Scala divergences that a
SANTA grade or a state-root soak would not catch; this release fixes them. As
always for this node: re-verify its verdicts against the Scala reference node
before relying on it for funds.

### Added

- **Differential + invariant fuzzer for the consensus wire decoders (#98, #102).**
  New `ergo-difftest` crate. Phase 1 is hermetic and oracle-free — no-panic
  (`catch_unwind`) plus a parse→serialize fixed-point check — across **every
  standalone `ergo-ser` decoder** (23 surfaces). Phase 2 is a JVM differential
  oracle (`scala-cli` + sigma-state/ergo-core 6.0.2) that diffs the node's
  accept/reject and canonical bytes against the reference. This harness found the
  consensus fixes below.

### Fixed

- **Consensus: curve-check `GroupElement`s at deserialize (#99).** The node
  accepted off-curve / bad-prefix compressed EC points that the JVM rejects in
  `GroupElementSerializer.parse` (`decodePoint`), an accept-invalid divergence on
  box/transaction group-element constants. Points are now curve-checked at
  deserialize via parse-time collection on the reader's crypto-free sideband
  (preserving the `ergo-ser`/`ergo-primitives` crypto-free boundary) and validated
  at the transaction chokepoint. Full-history soak: 40,005,152 group elements
  over 1.81M blocks, 0 false rejections.
- **Consensus: deserialize-substitution cost on original tree bytes (#100).** The
  V6 `Deserialize*` substitution cost (`ergoTree.bytes.length × CostPerTreeByte`)
  was computed by **re-serializing** the parsed tree, which is not byte-identical
  to the original wire form for non-canonical encodings (e.g. the compact
  `Relation2` `0x85` boolean pair, re-encoded longer). On a guard tree with such
  a form plus a `Deserialize` node spent under V6, the node over-charged and
  could reject-valid a transaction the reference accepts — a stall-class
  divergence. The cost now uses the spent box's preserved original wire-byte
  length, matching Scala's `ergoTree.bytes.length`.
- **Consensus: JVM lossy UTF-8 for `STypeVar`/`SString` (#97).** The node applied
  strict `from_utf8` to `STypeVar` names and `SString` values, rejecting
  ill-formed UTF-8 that the JVM's `new String(bytes, UTF_8)` accepts via lossy
  replacement. Ported a byte-exact JDK `UTF_8` REPLACE decoder (oracle-tested
  against Corretto-17).
- **Consensus parity: signed-byte header version gate (#103).** The trailing
  `unparsed_bytes` section was gated on an unsigned `version` comparison; Scala
  uses a signed `Byte`. Agrees for all real headers (v1–4); diverges only for a
  malformed version byte > 127 (unreachable — PoW-firewalled), now matched via
  signed semantics. No version-range reject is added (that would be the
  chain-split direction).

### Changed

- **Perf: collect group-element points once at block deserialize (#101).** The
  block validator re-deserialized every transaction a second time solely to
  re-collect group-element points for the curve-check. Points are now collected
  at the single authoritative block parse and borrowed into per-tx validation —
  one deserialize instead of two on the block-apply hot path. Behavior-preserving.
- **Serialization: compact `Relation2` boolean-pair writer (#104).** A relation
  over two boolean constants now re-emits Scala's compact `BoolCollection`
  (`0x85`) form rather than two expanded `Const` children, so re-serialization is
  byte-identical to the reference. No change to validation of preserved on-chain
  bytes (consensus paths transmit the original tree bytes verbatim; #100 covers
  the one cost path that re-serialized); node/wallet-*constructed* trees with such
  a relation now serialize to the Scala-canonical form.

## [0.4.1] - 2026-06-17

A consensus-fix and operator-experience release. The headline is a
reject-valid divergence that stalled the mainnet node at block 1808895; it
also closes the `/scan/*` wallet-scan API, lands the operator voting and
votes-history surfaces, unifies the dashboard UI, and continues the SANTA
conformance and QA hardening. As always for this node: re-verify its
verdicts against the Scala reference node before relying on it for funds.

### Fixed

- **Consensus: register node-provenance in `bytesWithNoRef` (#91).**
  `ExtractBytesWithNoRef` (0xC4) re-serialized box registers from their
  parsed values, emitting every tuple-typed register as a `CreateTuple`
  (0x86) expression. A register encoded on the wire as a plain `Constant`
  then produced a wrong `blake2b256(bytesWithoutRef)`, so an empty-proof
  spend whose guard hashes a successor box's tuple register reduced to
  `false` where Scala reduces to `true` — rejecting the canonical mainnet
  block 1808895 and stalling the node. Registers now re-emit from their
  verbatim wire bytes, preserving each register's node shape (Constant /
  CreateTuple / ConcreteCollection) while still canonicalizing
  `GroupElement` encodings.
- **Consensus QA hardening (#83, #85, #86).** Strict ERG conservation,
  i64 token-sum overflow guards, ErgoTree/`SigmaBoolean` depth bounds (P0);
  reject zero-output / zero-token transactions and distinct deep-reorg
  refusal (P1); interlinks 401/402, NiPoPoW dedup, mempool quarantine,
  eval-depth, and handshake-deadline fixes (P2).
- **SANTA conformance (#68–#74).** Eval-tier (14→1 coal) and chain-tier
  (13→2 coal) parity with the Scala `sigmastate-interpreter`: GroupElement
  / tuple / `SBox` accessor / `bytesWithoutRef` / `deserializeTo[Box]`
  handling; `CheckV6Type` on register types (rule 1019); `CheckHeaderSizeBit`
  on box scripts (rule 1012); hostile 122-without-121 soft-fork table (rule
  407); non-unary `FuncValue` + `atLeast` >255 children; V6 deserialize-
  substitution costing.
- **Mining ADProofs include the data-input Lookup prefix (#66)** plus a
  pre-broadcast candidate-ADProofs self-check (#67).
- Pre-v3 trees auto-upcast mixed-kind numeric operands (#54); mempool
  invalidation-cache Scala parity + address network check (#62).

### Added

- **Unified operator dashboard + shell-level Authorize (#92).** One design
  system (tokens + shared components), SPA section lifecycle, and an
  Authorize chip that sets the `api_key` from anywhere (out of Settings /
  Swagger); the standalone wallet page is folded in as a `#wallet` section;
  native Swagger themed; accessibility pass.
- **Operator voting (#82, #88, #89, #90).** `GET /api/v1/votes`
  (votable-parameters view), auth-gated runtime `POST /api/v1/votes`,
  `GET /api/v1/votes/history` (parameter-change timeline) with vote-bounds
  enforcement, votable-parameter descriptions, and `api_key` carried into
  the Swagger pages.
- **Wallet-scan API `/scan/*` (#57–#61, #75–#81).** Persistent scan
  registry (register / deregister / listAll), block-apply box tracking,
  `unspentBoxes` / `spentBoxes`, `transactionsByScanId`, `stopTracking` /
  `addBox` / `p2sRule`, rescan participation, reserved-id reads,
  off-chain (mempool) boxes via `minConfirmations=-1`, and tag/box purge
  on deregister.
- **REST parity.** `/emission/scripts` (#63), `POST /peers/connect` (#64),
  `/utxo/getSnapshotsInfo` Mode-2 cache (#65), `/script/addressToTree` +
  `/script/addressToBytes` (#56).
- **Observability (#87).** Block-apply rejections surfaced via `/health`,
  `/status`, and `/metrics`.

### Performance

- Cold-resilient candidate hydrate + mining build visibility (#55).

## [0.4.0] - 2026-06-10

A large consensus-behaviour release. It closes the SANTA conformance effort —
the ErgoTree interpreter and serializer now match the Scala
`sigmastate-interpreter` reference bug-for-bug across the suite (`{value, cost,
error}`) — hardens the mining candidate path, and carries a security fix. As
always for this node: re-verify its verdicts against the Scala reference node
before relying on it for funds.

### Security

- **`SHeader` value support + ErgoTree-version threading
  (GHSA-hfj8-hjph-7r78).** Header values reaching script evaluation are now
  modelled and version-gated correctly (#31).

### Added

- **Scala-compat `GET /emission/at/{blockHeight}`** — per-height emission
  schedule data: `{height, minerReward, totalCoinsIssued, totalRemainCoins,
  reemitted}`, EIP-27-aware (mirrors `EmissionApiRoute.emissionInfoAtHeight`).
  Public route, mounted in every node mode; the cumulative-issuance primitives
  join `ergo-mining::emission_rules`, differential-tested against 17 vectors
  captured from a live Scala mainnet node. `GET /emission/scripts` remains
  unimplemented (its oracle capture ships for whoever picks it up) (#15).
- **Node mode identity on the overview page + real mining flag** (#11).

### Fixed

- **ErgoTree interpreter & serializer — consensus parity with the Scala
  reference (SANTA conformance).** ~40 bug-for-bug `{value, cost, error}`
  fixes across the sigma evaluator and `ergo-ser`, verified against the SANTA
  vector suite and the `sigmastate-interpreter` source. Highlights:
  - Numeric arithmetic — Int/Long overflow + div/mod, Byte/Short wrap, BigInt
    256-bit bounds + modulus, out-of-range v6 shift counts, pre-v3 mixed-kind
    operand auto-upcast, get/encode/negate/cast costs (#17, #19, #20, #21,
    #30, #54).
  - UnsignedBigInt carrier — arithmetic, `fromBigEndianBytes`, upcast,
    ordering (#34, #44).
  - AVL tree — graceful bad-proof outcomes for lookup + mutating ops,
    keyLength/valueLength signed-i32 wrap + allowed-op accessors,
    `updateDigest`/`updateOperations`, Scala cost models (#25, #28, #29, #42).
  - Equality & collection cost models — EQ/NEQ + indexOf, SigmaProp equality,
    SigmaAnd/Or evaluate-all-before-collapse, flatMap / indices / updateMany /
    Option.map (#30, #33, #36, #37, #41, #46).
  - `Global.serialize` for Box / AvlTree / Header, `substConstants`,
    DecodePoint curve validation + identity canonicalization (#38, #39, #40,
    #43).
  - Box / Header / register access — SBox value + real txid/index, register
    reads enforce the requested type, `getReg` dynamic index + getRegV5
    reject, `Header.stateRoot` AvlTree flags, zero-arg v6 method dispatch
    (#23, #32, #45, #49, #50, #51).
  - SOption — requires ErgoTree v≥3, any nonzero discriminant is `Some`
    (#24, #47).
  - Other opcode semantics — ByIndex eager (pre-v3) / lazy (v3+) default,
    CreateTuple arity≠2 reject, HOF function values + `hasDeserialize`
    reduction fork, canonical `0x0c0c` prefix for `Coll[Coll[..]]` (#18, #22,
    #48, #52).
- **`atLeast` with a trivial-prop child no longer panics the verifier** — it
  now folds trivial children per Scala `AtLeast.reduce`. Was a reachable
  consensus-path panic + divergence on a crafted-but-plausible spend (#53).
- **Soft-fork-disabled validation rule 215 (unknown header votes) honored**
  (#16).
- **Unknown paths answer a plain `404`, not `403 invalid.api-key`.** Route
  middleware now mounts via `route_layer` (matched routes only); Scala's
  whole-prefix key gating survives via explicit `/wallet/*` and `/node/*`
  catch-alls.
- **Digest-mode (Mode 5/6) survival** — no longer crashes on the first
  `sync_tick`, handshake, or API seam (#8); P2P delivery-tracker type-shadow
  bound (#6).

### Performance

- **Mining candidate generation — from ~seconds to near-instant on the hot
  path.** A per-tip pristine AVL base cache + single-step incremental advance
  + minimal-first publish collapse the candidate dry-run, and the cold /
  cache-miss rehydrate now streams `AVL_NODES` sequentially (readahead-
  friendly) instead of pointer-chasing. With `[mining] candidate_base_cache =
  true`, same-tip / mempool-driven rebuilds reuse the resident tree — a
  multi-GB full rehydrate (minutes under memory pressure, which starved
  external miners with `/mining/candidate` 503s) becomes a ~16 ms reuse
  (#7, #9, #12, #55).

## [0.3.0] - 2026-06-03

First public release of the independent Rust Ergo full node. Rolls up all
development since 0.2.1: the browser wallet UI, the off-loop mining-candidate
engine and zero-fee storage-rent self-claim, digest/headers-only modes (5/6),
EIP-50 / Sigma 6.0 consensus work, the extra-index parity surface, and the full
documentation set (README, ARCHITECTURE, per-crate codebase map).

### Added

- **Browser Wallet UI at `/wallet/ui`** — a static-asset wallet front end
  served by the node's axum app, mirroring the operator dashboard chassis
  (vanilla HTML + ES2017 JS + CSS, embedded via `include_str!`, no build
  chain). The browser is a thin remote control for the existing `/wallet/*`
  REST API: it never holds the master key, derives, or signs.
  - Routes: `GET /wallet/ui`, `GET /wallet/ui/index.html`,
    `GET /wallet/ui/wallet.js`.
  - The UI mount sits on the public operator router, deliberately **outside**
    the `api_key`-gated `/wallet/*` subtree — the page carries no secrets and
    authenticates each `/wallet/*` call with the key the operator pastes in.
    The `api_key` lives only in `sessionStorage` and is sent via the `api_key`
    header; mnemonics live only in the DOM and are never persisted.
  - A response-header layer applies a strict CSP
    (`default-src 'self'; img-src 'self' data:; style-src 'self'
    'unsafe-inline'; script-src 'self'`) plus `Cache-Control: no-store`,
    `Pragma: no-cache`, and `Referrer-Policy: no-referrer` to the bare mount
    and every sibling asset. These headers cover `/wallet/ui*` only, not the
    dashboard at `/`.
  - Surfaces lifecycle (status / unlock / lock), init / restore with an
    explicit post-unlock step, balances / addresses, payment send (with a
    confirm modal), `deriveNextKey`, and `updateChangeAddress`.
  - Tests pin the auth scope (UI public while `/wallet/*` stays `403`), the
    security headers (and their absence on the dashboard), and the
    init/restore → unlock request contract.

- **Mode 5 (digest verifier) — partial, not yet bootable.** This is an
  independent reimplementation of Scala's `StateType.Digest` backend that
  validates transactions via AD-proofs instead of holding box bytes, keeping
  only a 33-byte authenticated UTXO root plus a per-height history ledger.
  The schema, persistence sibling, proof-verifier, and apply seam have
  landed but are `pub(crate)` and unwired into boot dispatch. The runtime
  mode gate rejects any non-canonical-Mode-6 digest config, so Mode 5 cannot
  be selected today.
  - `DigestProofVerifier` helper with full ADProofs binding.
  - Net-`boxChanges` apply seam plus a Mode 1 parity oracle.
  - `DigestStateStore` persistence sibling to `StateStore`, mirroring the
    same single-redb-write-transaction atomic-commit invariant over its own
    ledgers.
  - `StateBackend` trait family (`ChainStateRead` / `HeaderSectionStore` /
    `BlockApply`) abstracting the UTXO and digest persistence backends so the
    single-writer action loop can later dispatch on `state_type`. `StateStore`
    implements all three by delegating to its existing inherent methods; no
    consumer binds the traits yet (additive, no behavior change).

- **Mode-aware `/utxo/*` route subtree + unsupported-subsystem gates.** Under
  the digest backend (`state_type = "digest"`), the six `/utxo/*` lookup
  routes (`genesis`, `byId`, `byIdBinary`, `withPool/byId`,
  `withPool/byIdBinary`, `POST withPool/byIds`) mount with the same
  path/method shapes but return `503` with reason
  `"Lookup is not supported for stateType=digest"` instead of resolving boxes.
  Config load additionally rejects `[mining] enabled` and `[indexer] enabled`
  when `state_type = "digest"`. (The `503` envelope is locally authored — no
  Scala oracle pin yet.)

- **Mode 4 (pruned + UTXO bootstrap) — partial.** `NodeMode` classifier over
  the full cross-product of `(state_type, verify_transactions, blocks_to_keep,
  utxo_bootstrap, nipopow_bootstrap)`, install-once semantics for the UTXO
  snapshot (`UTXO_BOOTSTRAP_INSTALLED_V1` marker), a NiPoPoW-resume truth
  table, an operator-facing mode label, and a captured NiPoPoW proof test
  fixture. Mode 4 builds on Mode 3 plus this bootstrap path.

- **Mode 3 (pruned / suffix window) — partial.** Pruning activation
  envelope landed across `ergo-state` / `ergo-node` / `ergo-sync`: the prune
  sentinel infrastructure, a `SECTION_HEIGHT_INDEX`, bootstrap-aware sentinel
  seeding on the writer side, and end-to-end activation parity across the
  coordinator / executor / storage path. The prune-window floor formula
  (`blocks_to_keep >= ROLLBACK_WINDOW + SAFETY_MARGIN`) is pinned against a
  Scala-source-derived parity test and a Scala-runtime oracle. `/api/v1/identity`
  refreshes the live mode. The `block_sections` eviction job is still pending,
  so Mode 3 remains gated.

- **HD wallet (`ergo-wallet` crate) with a Scala-compatible `/wallet/*` REST
  surface.** All 27 `WalletApiRoute` endpoints are mounted and respond with
  well-formed Scala-compatible JSON. Single-prover signing, AES-GCM secret
  storage, BIP39 + BIP32 / EIP-3 derivation, and the multi-sig primitive
  surface are in place; the cooperative distributed multi-signing protocol is
  deferred (primitives and hint-replay ship, the multi-party dance does not).
  - **Key derivation.** BIP39 mnemonic generation / import, post-1627 BIP32
    HD derivation for modern / fresh wallets, BIP44 Ergo coin-type 429,
    pubkey → P2PK address rendering, and a `cargo run -p ergo-wallet --bin
    ergo-wallet` CLI with `generate` / `import` / `derive` / `pubkey` /
    `address` subcommands (operators can generate `miner_public_key_hex` for
    `[mining]` config without external tooling). Backed by `k256` +
    `hmac-sha512` + `bip39`; no `sigma-rust` runtime dependency. Also ships
    pre-1627 (`ExtendedSecretKeyLegacy`) derivation for legacy Scala wallet
    import compatibility, matching the Ergo issue #1627 derivation behavior.
  - **Encrypted secret storage + view-only scan.** `encryption.rs`
    (PBKDF2-HMAC-SHA512 128k + AES-256-GCM), `storage.rs` (Scala-compatible
    `<data_dir>/wallet/<uuid>.json` matching `JsonSecretStorage`), and an
    in-memory `WalletState`. Wallet tables live in the same `state.redb` as
    chain state (apply + rollback atomic with chain mutation); output
    classification follows `WalletScanLogic.scala` (Owned / MinerReward +
    maturity / Custom / ignored) with mining-reward maturity gating
    (`REWARD_MATURITY_MAINNET = 720`). The wallet runs as a single-writer
    task (`run_wallet_writer`) behind the channel-backed `NodeWalletAdmin`
    bridge.
  - **Send + proving.** Transaction building, box selection
    (`DefaultBoxSelector` greedy ascending-value with exact change and
    multi-asset support), and a Sigma proving engine: Schnorr (`ProveDlog`)
    and DH-tuple (`ProveDHTuple`) proofs with Fiat-Shamir challenges, AND / OR
    compound composition, and threshold (k-of-n) proofs via Lagrange
    interpolation over GF(2^192). Send routes: `POST /wallet/payment/send`,
    `POST /wallet/transaction/{send,generate,generateUnsigned,sign}`, and
    `POST /wallet/boxes/collect`. Every signed tx passes a mandatory tx-level
    self-verify gate (`verify_spending_proof_with_context_and_cost` per input)
    before submission. A locked wallet can still sign via the external-secret
    lock-matrix path when an `ExternalSecretDto` array covers all input
    propositions.
  - **Multi-sig primitives + advanced HD.** `generate_commitments_for` /
    `bag_for_multisig` (and their tx-level wrappers) mirror Scala
    `ProverUtils.generateCommitmentsFor` / `bagForTransaction`, with a
    `NodePosition` type for hint disambiguation across compound Sigma trees.
    `prove_sigma` consumes `OwnCommitment` / `RealSecretProof` /
    `SimulatedSecretProof` from a supplied `HintsBag`, matching leaves by
    `(image, position)`. REST: `POST /wallet/generateCommitments`,
    `POST /wallet/extractHints`, `POST /wallet/deriveKey`,
    `GET /wallet/deriveNextKey`, and `POST /wallet/getPrivateKey` (returns the
    raw scalar only when `[wallet] expose_private_keys = true`, otherwise
    `403`).
  - **Wallet sync mode.** Ships in rescan-on-demand plus an incremental
    per-block apply / rollback hook wired through production apply and
    rollback atomically with chain mutation. Full multi-party distributed
    signing (2-of-3, dApp commitment exchange) and the
    `ReplaceCompactCollectBoxSelector` compaction algorithm remain deferred.

### Changed

- **Documentation: `ergo-api::types` module gains an id-encoding
  contract section** — pins the lowercase-hex, no-`0x`-prefix convention
  across the operator API surface and groups the load-bearing id- and
  root-shaped String fields by width: 32 bytes / 64 hex chars for every
  id and content hash (`header_id`, `parent_id`, `tx_id`, `box_id`,
  `token_id`, `manifest_id` — all `Digest32` under the hood per the
  shared `ergo-indexer-types` aliases); 33 bytes / 66 hex chars for
  `state_root_avl` (`Digest32 || balance-byte`). No code or wire
  changes — this is a reader-facing contract that was previously
  implicit. Numeric fields on this surface (peer score, heights,
  timestamps, n_bits) wire as JSON numbers, not hex.
- **`/api/v1/mempool/{submit,check}` rejection body drops the `error` field** —
  the Rust-native error envelope is now `ApiNativeSubmitError`
  (`{reason, detail?}`) instead of `ApiSubmitError`
  (`{error, reason, detail?}`). The dropped `error: u16` field
  duplicated the response's HTTP status code (e.g. body `error: 400`
  on a `400 Bad Request` response), which Rust-native clients already
  read from the response status line. Scala-compat
  `POST /transactions`, `/transactions/bytes`, `/transactions/checkBytes`
  still emit the full `ApiSubmitError` shape for Scala-client parity.
  Internally the conversion is a one-line `From<ApiSubmitError>`
  impl, so the existing `map_submit_error` mapping table stays the
  authoritative source of `(StatusCode, reason)` pairs.
- **`/api/v1/mempool/transactions.size` removed** — the envelope's `size`
  field was a literal duplicate of `transactions.len()` (the producer
  emitted `transactions.len() as u32`). Clients read the array length
  directly. Saves a u32 per response and removes the only fail point
  where the count and the array could drift. Scala-compat
  `/transactions/unconfirmed` (which returns a bare array, no envelope)
  is unaffected. The Scala-compat bridge's internal `pool_size()`
  helper now derives the count from `.transactions.len()` instead of
  reading the dropped field.
- **`/api/v1/tip.best_full_block.state_digest` renamed to `state_root_avl`** —
  the old name was ambiguous now that the same struct also carries
  `n_bits` and `difficulty` (added in the dashboard difficulty/hashrate
  work); a reader could reasonably assume `state_digest` was a digest
  *of the header* (cumulative score / header hash) rather than the AVL+
  authenticated UTXO-tree root. The value is unchanged (33-byte
  `Digest32 || balance-byte` payload, hex-encoded, 66 chars) and matches
  the on-chain `Header.stateRoot` field. Clients reading
  `tip.best_full_block.state_digest` must read `state_root_avl`
  instead. Scala-compat `/info` already exposes this value as
  `stateRoot`; that surface is unaffected and the bridge layer reads
  from the renamed field internally.
- **`/api/v1/identity.bootstrap_status` enum tightening + field rename** —
  three `String` fields become typed enums and one field is renamed:
  - `.phase` becomes `ApiBootstrapPhase` (`"discovery"` /
    `"manifest_requested"` / `"manifest_verified"` / `"downloading_chunks"` /
    `"reconstructing"` / `"installing"` / `"post_install_catchup"`).
  - `.popow_phase` becomes `Option<ApiPopowPhase>` (`"requesting"` /
    `"quorum_met"` / `"applied"` / `"catchup"`); the field is omitted from
    the JSON when `None` (which is the only value the producer emits today,
    until the popow_bootstrap reducer is wired in Part 2 §14.6).
  - `.history_mode` is **renamed to `.header_availability`** and becomes
    `Option<ApiHeaderAvailability>`. The variants serialize as
    `"sparse"` (NiPoPoW dense-suffix header section) and `"dense"` (full
    history from genesis), and the field is omitted from the JSON when
    `None` — today the producer only ever emits `Some("sparse")` or
    omits the field for the Dense store reading. The old name collided
    with `/api/v1/identity.history_mode` (`ApiHistoryMode`, a different
    concept: archive / utxo-bootstrapped / headers-only / pruned). The
    new name reflects what the field actually reports — whether the
    on-disk header section is dense from genesis or sparse with a
    NiPoPoW dense-suffix anchor. Wire strings for the values the
    producer can emit today are unchanged from the previous String
    emission; the schema is now exhaustive and the producer in
    `snapshot_emit::build_bootstrap_status` can no longer drift from
    the consumer set by typo. Clients consuming
    `bootstrap_status.history_mode` must read `header_availability`
    instead. Scala-compat `/info` does not expose any of these fields.
- **`/api/v1/identity.state_type` is now a typed enum** — `"utxo"` /
  `"digest"` were already the only documented values, but the wire field
  was a free `String`. The new `ApiStateType` enum encodes those two
  variants directly; clients pattern-matching on the string set lose
  nothing and gain a typed schema entry in the OpenAPI document.
- **`/api/v1/peers[].direction` and `.state` are now typed enums** —
  `direction` becomes `ApiPeerDirection` (`"inbound"` / `"outbound"`);
  `.state` becomes `ApiPeerState` (`"connecting"` / `"handshaking"` /
  `"active"` / `"degraded"` / `"disconnected"`). Wire strings are
  unchanged from the previous String emission, but the schema is now
  exhaustive and the producer match in `snapshot::project_peer` no
  longer can drift from the consumer set by typo. Scala-compat
  `/peers/{all,connected}` is unaffected (its own `connection_type`
  string is mapped from `ApiPeerDirection` at the bridge layer).
- **`/api/v1/host` byte fields are now `Option<u64>`** — `rss_bytes`,
  `state_db_bytes`, `index_db_bytes`, `disk_free_bytes`, and
  `disk_total_bytes` wire as `null` when the underlying measurement fails
  (sysinfo refresh failure, missing file, indexer disabled, mount point not
  in sysinfo's disk list). `Some(0)` now unambiguously means a legitimately
  zero measurement. Previously all five wired as `0` for both "could not
  determine" and "legitimately zero," which broke monitoring scrapers that
  pattern-matched `0` as "disk full" or "process died." Clients reading
  `/api/v1/host` must null-check these fields. Scala-compat `/info` is
  unaffected. The `NodeReadState::host()` trait default body now returns all
  measurable fields as `None` instead of all-zeros, matching the new
  semantics.
- **`/api/v1/mempool/transactions[/{tx_id}]` `.source` field is now a tagged
  union** — wires as `{"kind": "peer", "addr": "..."}` for the peer-relayed
  case, or `{"kind": "<api|wallet|demoted_from_block>"}` for the unit
  variants. Previously a flat string (`"peer:1.2.3.4:9030"` / `"api"` /
  `"wallet"` / `"demoted_from_block"`) that clients had to split on `:`.
  Clients must switch on `source.kind` and read `source.addr` only when
  `kind === "peer"`. Scala-compat `/transactions/unconfirmed[/{id}]` is
  unaffected (Scala does not expose a source field).
- **`/api/v1/mempool/transactions[/{tx_id}]` cost / weight field renames +
  new envelope `weight_function`**:
  - `cost` → `validation_cost_units` on each `ApiMempoolTransaction` —
    sigma-interpreter execution cost in block-budget units (compare against
    the active epoch's `maxBlockCost`).
  - `weight` → `priority_weight` on each `ApiMempoolTransaction` —
    mempool-ordering scalar `(fee × 1024) / denom`, where `denom` depends on
    the configured weight function.
  - New `weight_function` field on the `ApiMempoolTransactions` envelope —
    one of `"cost"` / `"size"` / `"min"`. The boot path converts the
    configured weight function via `TryFrom<&str>`; an unknown name fails the
    boot loudly (no silent fallback). Empty-pool snapshots still emit the
    envelope field. Scala-compat `/transactions/unconfirmed[/{id}]` is
    unaffected.
- **`/api/v1/identity.blocks_to_keep` replaced with structured `history_mode`
  tagged union** — was an `i32` carrying sentinel values (`-1` = full
  archive, `-2` = utxo-bootstrapped, `N >= 0` = pruned suffix length). Now a
  tagged object: `{"kind": "archive"}` / `{"kind": "utxo_bootstrapped"}` /
  `{"kind": "headers_only"}` / `{"kind": "pruned", "suffix_len": N}`.
  Semantics are config-intent only (what `NodeConfig` asked for at boot); to
  observe runtime progress, read `fullHeight` / `bestFullHeaderId` on
  adjacent endpoints. Clients must switch on `history_mode.kind`. Scala-compat
  `/info` is unaffected (Scala emits `blocksToKeep` as a numeric field there).
  The `history_mode` value is projected once at boot from the node's
  configured intent, so it can be reasoned about against a fixture config
  without booting a node.

## [0.2.1] - 2026-05-10

### Added
- Operator dashboard rewrite (`ergo-api/web/`) — multi-pane layout with
  hero status strip, sync pipeline (3 fills: headers / blocks / indexer),
  identity grid, time-series charts (block height / block time / mempool
  depth), recent-blocks list, host-resources strip, mempool fee
  histogram, and peer-composition distribution bars. Live data only —
  no mocks; missing endpoints render `—` with a `mock` pill until they
  ship. Three themes (dark / light / contrast), per-panel toggles.
- `GET /api/v1/identity` — node mode (state_type, verify_transactions,
  blocks_to_keep, utxo_bootstrap, nipopow_bootstrap), mining flag,
  extra-index / submission toggles, declared and bind addresses.
  Captured at boot from `NodeConfig` + the hardcoded `Mode` peer-feature.
- `GET /api/v1/host` — process RSS, on-disk size of `state.redb` and
  `indexer.redb`, free / total bytes on the data-directory volume.
  CPU / network / load fields reserved; sampling cadence to land in a
  follow-up.
- `ApiPeer` extended with optional `bytes_in`, `bytes_out`,
  `peer_height`. Schema-only — populating these requires p2p layer
  cumulative byte counters and SyncInfo height plumbing (deferred).
- Workspace-wide structured logging via `tracing` with rolling-file
  output, JSON format option, and per-handler correlation spans
  (`validate_block`, `apply_block`, `admit`, `admit_check`, `msg`,
  axum HTTP request).
- `[logging]` TOML section with `default_level`, `format`, and
  `[logging.file]` (dir, prefix, rotation cadence, max retention).
- Typed `BridgeError` for the Scala-compat encoder layer; preserves
  upstream `ReadError` / `WriteError` / `StateError` source via
  `#[source]` instead of flattening to a `String`.
- Typed `PeerOrigin::{Seed, Gossip}` replacing the `from_seed: bool`
  parameter / field across `ergo-p2p`. Wire-format flag-bit unchanged.
- `SECURITY.md`, `CHANGELOG.md`, `rust-toolchain.toml`.
- Per-test span-emission tests pinning the `#[instrument]` contract
  on the four hot-path entry points.
- `expectedConsensusBranch` (`wholeBoxTake` / `recreateWithFee` /
  `overflowInverted`) and `practicallyCollectable` boolean on every
  storage-rent eligibility entry. Replaces the `subsidyRequired` /
  `profitableNoSubsidy` pair, which were misleading: the i32-wrap
  case ("subsidy required") forces the recreate branch with a
  required output value at the original owner's ergoTree, so the
  "subsidy" is an unrecoverable gift, not a bridge loan a miner
  recoups. The `overflowInverted` value flags boxes that consensus
  rules nominally accept for collection but no rational party
  collects in practice — the actual data shape needed to filter
  "things a rent collector will work on" vs "consensus dust." Also
  adds `consensusFeeOverflow: bool` and `mathematicalStorageFee: i64`
  for clients that want to see the un-wrapped product.
- **Breaking** (alpha API): the response shape of every
  `/blockchain/storageRent/*` endpoint changed by this rename. No
  v1 client commitments exist yet; consumers tracking master should
  switch to the new fields.
- `unspent_by_creation_height` indexer table (storage-rent eligibility
  slice 1): apply/rollback hooks insert/delete in the same redb txn
  as `INDEXED_BOX`; `INDEXER_SCHEMA_VERSION` bumped 1 → 2 (existing
  v1 DBs are wiped + resynced on first boot).
- `GET /blockchain/storageRent/eligible?height={H}&offset=&limit=&sortDirection=`
  (storage-rent eligibility slice 2): paged list of unspent boxes
  with `creationHeight ≤ H − StoragePeriod`, each carrying
  consensus-correct `storageFeeI32`, `mathematicalStorageFee`,
  `consensusFeeOverflow`, `expectedConsensusBranch`,
  `practicallyCollectable`, `rentOwed`, and `minRecreatedOutputValue`.
  Mounts only when `[indexer] enabled = true`
  AND the bridge supplies a `ChainParamsView`. Rust-node-exclusive;
  no Scala equivalent.
- `ChainParamsView` API trait + `ergo_validation::storage_rent::compute_storage_fee`
  helper. Both consumers — block validation and the API endpoint —
  reach the same i32 wrapping multiplication, so the API never
  diverges from the consensus path on wrap-eligible boxes.
- `ChainStoreReader::active_params_at` pass-through, used by the
  storage-rent endpoint's voted-params lookup.

### Changed
- Mempool notifier `TooFarBehind` / `ReorgTooDeep` errors during IBD
  are logged at `debug` level (down from `warn`) — the mempool is
  IBD-gated anyway, so the diff path is throwaway during catch-up.
  `MissingSections` (a real chain-index inconsistency) stays at warn.
- `PersistPipeline::send` returns `Result<(), StateError>`; previously
  panicked on a closed worker channel, now propagates so the caller
  can shut down cleanly on disk-full / redb fsync failure.
- `ChainStoreReader::header_id_at_height` renamed to
  `get_header_id_at_height` to match the `get_*` convention used by
  every other inherent read on the struct.

### Fixed
- Block validation: `BlockUtxoOverlay::get_box_from_base` now resolves
  data inputs through the union of pre-block UTXO + intra-block
  creates. Previous behavior incorrectly excluded boxes created by
  earlier transactions in the same block; mainnet block 422,179 (tx 2
  data-inputs a box with `settlementHeight = 422,179`) is the proof.
- `ergo-node` startup no longer panics on a duplicate
  `tracing_log::LogTracer::init()` install. `tracing-subscriber`'s
  default features already pull in the bridge.

### Removed
- 8 stale `#[allow(dead_code)]` annotations in `ergo-indexer/src/store/*.rs`.
  Four functions (`write_box`, `write_numeric_box`, `write_numeric_tx`,
  `write_tx`) deleted as truly unused; the other four (`write_address`,
  `delete_address`, `write_spill`, `delete_spill`) gated under
  `#[cfg(test)]` to match their actual call surface.
