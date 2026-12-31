# Wallet extraction

Phase 2 extracts the shared wallet implementation and proves a standalone
watch-only daemon against the embedded wallet. Phase 1 landed in main through
[#381](https://github.com/arkadianet/ergo/pull/381). All seven Phase 2 items
landed on `integration/wallet-extraction`; [#574](https://github.com/arkadianet/ergo/pull/574)
completed their refresh and validation. A later merge from main carried the
0.13.0 node changes across the extracted boundaries in
[#618](https://github.com/arkadianet/ergo/pull/618). In Phase 3,
[#619](https://github.com/arkadianet/ergo/pull/619) added
the seed lifecycle host and [#620](https://github.com/arkadianet/ergo/pull/620)
completed the daemon engine, migration, packaging and portable library work.
Phase 4 removes the embedded wallet: the node hosts no wallet, and
`ergo-walletd` is the only wallet host (see [Phase 4](#phase-4-the-node-hosts-no-wallet)).
The integration branch was merged to main in
[#638](https://github.com/arkadianet/ergo/pull/638), and releases since 0.13.0
ship the daemon. To install or upgrade, follow [Wallet setup](wallet-setup.md).

## Phase 2 milestones

| Item | Result | Original PR |
|---|---|---|
| 1 | Wallet-store and reward-key boundaries; explicit embedded/external ownership | [#394](https://github.com/arkadianet/ergo/pull/394) |
| 2 | Protocol and service crates; wallet persistence and chain runtime relocation | [#400](https://github.com/arkadianet/ergo/pull/400) |
| 3 | Published committed-chain endpoints for external wallets | [#401](https://github.com/arkadianet/ergo/pull/401) |
| 4 | Standalone watch-only daemon with its own database and local read API | [#403](https://github.com/arkadianet/ergo/pull/403) |
| 5 | Embedded/daemon shadow comparison, reorg, restart and rescan coverage | [#404](https://github.com/arkadianet/ergo/pull/404) |
| 6 | Header identity authentication using the original serialized header bytes | [#415](https://github.com/arkadianet/ergo/pull/415) |
| 7 | Shared `WalletEngine` for lifecycle, reads, construction, signing, sending, keys, scans and rescans | [#416](https://github.com/arkadianet/ergo/pull/416) |

## Ownership and behavior

- `ergo-wallet-protocol` owns transport-neutral DTOs and wallet error mappings.
  Its normal dependency graph has no node, storage or executor dependency.
- `ergo-wallet-service` owns the wallet engine, stores, scan/sync implementation,
  persistence and operation coordination. Pure selection and construction
  live in `ergo-wallet` with service compatibility exports. Chain snapshots, coherent mempool
  overlays and transaction submission enter through capability traits. The
  service's normal graph has no `ergo-node`, `ergo-state`, `ergo-api`,
  `ergo-mempool` or Tokio dependency.
- `ergo-node` hosts no wallet. It serves the committed-chain API and private
  mining queue the daemon uses, writes no wallet rows, and hands a wallet an
  earlier release left in `state.redb` to the daemon.
- `ergo-walletd` owns a separate `wallet.redb`, resumes from a durable cursor,
  and defaults to an authenticated watch-only local read API. Opt-in seed mode hosts
  `WalletEngine` for lifecycle, selection, construction, signing, sending,
  scans, rescans and finite private mining jobs through an authenticated API. Both modes authenticate header identity and box
  IDs, check every header's proof of work and bind every block's transactions
  to its header, while trusting the node for chain selection and difficulty.
  Watch reads and short diagnostic projections remain confirmed-only. Seed
  routes use the shared engine and coherently captured node/pool state.

The node never opens wallet secrets and runs no wallet writer, scheduler,
rescan worker or chain-apply hook. Privileged wallet routes require a
configured API key before returning `410 wallet_moved` with `[wallet]
daemon_address`. Public wallet UI/watch routes retain their public ownership
guidance. The node does not proxy requests. Mining pays a reward key from the
node's own configuration.

The refresh retains main's rescan ownership and cancellation guarantees,
atomic cache hydration, tracked-key/master checks, path visibility and
derivation-counter fixes, native register/mint/burn/eligibility support, and
coherent selection/signing snapshots. The 0.13.0 refresh also retains durable
private mining jobs, scoped API credentials, offline current-UTXO discovery,
and pruned restore invalidation. The service owns job preparation and durable
records; the node supplies private queue access and bounded background RPCs.
Discovery retains its anchor and incomplete-history metadata without inventing
historical inclusion heights. It uses the current workspace toolchain
and dependency lock. Legacy redb files require the existing offline copy
migration; this file-format migration is separate from the explicit
embedded-to-daemon wallet cutover below.

## Completion checks

Each phase requires the workspace formatting/fragment checks, all-target/
all-feature Clippy, workspace tests and doctests, strict rustdoc,
dependency-boundary checks and CI shard coverage. Phases 2 and 3 also ran the
embedded-vs-daemon shadow comparison (synthetic, reorg, restart, rescan and
mainnet 1–1000 scenarios). Phase 4 retired it with the embedded wallet: there
is no second wallet path left to compare.

## Phase 3: daemon engine hosting

`mode = "watch_only"` remains the daemon default. Seed hosting is explicit:
use `mode = "seed"`, a fresh separate data directory, no `descriptor_file`,
and two different protected credentials. `api_key_file` authenticates outbound
node requests; `local_api_key_file` authenticates local wallet operations.
An outbound scoped node credential needs `wallet` and, for private mining jobs,
`operator`. An `admin` credential or the legacy master key also authorizes these
requests.
Seed wallets restart sealed: `wallet.redb` is encrypted at rest and its key is
released only by the wallet password. Once unsealed, persisted public keys
continue syncing while spending is locked.
The durable `wallet-mode` and `wallet-network` markers prevent incompatible
ownership and network changes.

The seed daemon serves the shared native `/api/v1/wallet/*` operations, Scala
`/wallet/*` and `/scan/*` adapters, native scan/watch-account routes, and wallet
private-queue operations. These include selection, build, sign, signed or
intent send, reward sweeps, key management, scan management, full/partial
rescan, multisig commitments/hints and durable private mining jobs. The separate
`/status` diagnostic projection reports cursor, tip, lag and sync failures;
`/api/v1/wallet/status` uses the shared engine's native status schema and a
refreshed node context for pruning and EIP-27 flags. It returns a typed
`node_unavailable` error when that context cannot be obtained.
`/api/v1/wallet/lifecycle/status` returns local `{initialized, locked}` flags
without requiring a reachable node. Private-key export retains its disabled
operator default.

Every seed API request requires exactly one local `api_key` header, on both
Unix sockets and loopback TCP. Authentication precedes parsing. Secret bodies
are limited to 16 KiB; transaction and scan bodies are bounded separately at
8 MiB. Responses use the appropriate native or Scala error envelope, with
internal details withheld and `Cache-Control: no-store`. The engine retains
password/mnemonic attempt budgets. Public static wallet UI assets use CSP and
no-store; the browser enters a separate daemon credential, never the node key.

Spending commands refresh one versioned authenticated node context under the
wallet writer. It contains committed header bytes and original header IDs,
adopted validation settings, complete protocol and re-emission parameters,
relay limits and pruning/history availability, a coherent immutable mempool
publication, and private-queue reservations with their revision. Responses are
bounded and validated before entering the engine; failures cannot become an
empty pool or default consensus settings.

The node lists each pool transaction in its own encoding. The received
encoding may differ from it while the transaction id, signed bytes and box ids
are the same, and the daemon derives pool inputs, outputs and ids from the
parsed transactions. The daemon asks with `GET /api/v1/wallet-sync/spending-context`,
which lists the whole pool, or answers HTTP 503 with the reason
`spending_context_over_budget` when the context is over the 8 MiB response
budget. The daemon reads that reason for at most two seconds. Only on that
reason does it read its hints from the store and ask with `POST` on the same
path (at most 4 MiB of JSON, which must arrive within 10 seconds or the node
answers HTTP 408 `idle_timeout`):

- `relevantBoxIds`: the wallet's unspent box ids, confirmed or immature;
- `relevantTrees`: the pay-to-public-key trees of its tracked keys, which its
  unconfirmed outputs pay to;
- `relevantScanBoxIds`: the unspent boxes tracked by scans and watch-only
  accounts;
- `relevantScanTrees`: the trees of exact-tree scan rules.

The first two must fit, or the daemon does not ask; scan entries are added
while they fit. A pool that fits the budget is listed whole, as with `GET`. A
larger pool is listed as the transactions that spend a named box, create a
named box or an output to a named tree, or spend an output of such a
transaction, and the response carries `mempoolComplete: false`. Pool spends of
the wallet's own boxes (confirmed, immature, and its unconfirmed outputs) are
always listed, with their relevant parents in the pool; when they do not all
fit, the context is unavailable, as it was before. Other pool outputs to its
keys and scan matches follow in pool priority order, a child once its parents
are decided (an always-listed parent counts as listed). Connected pool
transactions relevant to the request are listed as a whole group: every
unlisted relevant pool transaction connected to it through spent outputs, in
either direction. When the group does not fit, they are left out together. Unrelated pool
outputs are not listed, and a named input or signing input that is not found
then says the pool listing is incomplete. The field is omitted from a
complete context, so an older daemon reads it unchanged. A balance read with
`includeUnconfirmed=true` marks its `unconfirmed` delta
`mempoolComplete: false` while the daemon holds such a listing, since pool
payments to the wallet may then be missing from `incomingNanoErg`; the field
is omitted otherwise. The compat `GET /wallet/balances/withUnconfirmed` has
no such field, so while the listing is partial it answers HTTP 503
`node_unavailable` (`node signing context unavailable`), as it did for an
over-budget context before partial listings. When the `POST` fails, the
`GET` answer stands; the `POST` is not sent again for an hour after a `404` or
`405`, or for five minutes after a `413` or a connection that fails or closes
before the answer arrives (a timeout waiting for the answer, or a failure while
reading its body, does not count), and a daemon restart clears both. UTXO
lookups and admission retain the committed-tip guard. Node
admission remains responsible for current conflicts;
a context does not reserve inputs against concurrent external transactions.
The preheader's provenance is explicit: a deterministic next-block estimate
cannot promise the timestamp/miner fields of a future mined block.

Lifecycle, public-key writes, sync and spending share one engine writer.
Actual key additions reset history atomically. Rescan claims its fence under
that writer, suspends normal public-state mutations and sync, and owns a
supervised cancellable replay. `/status` and local lifecycle status remain
available. An explicit rescan also unparks a terminal sync failure. Mining jobs
recover their durable journal on boot and poll through the same writer; exact
signed bytes are persisted before private admission and retried idempotently.
Shutdown closes admission, cancels replay, stops listeners/workers and erases
unlocked secrets after admitted commands drain.

### Migration and rollback

[Wallet setup](wallet-setup.md) describes the routine upgrade: the node
publishes `wallet-handoff/` while running, and `ergo-walletd adopt` takes it
over. The offline `migrate` command below remains for a stopped node.

Stop the node and retain a complete backup. If its database uses an old redb
format, first run the existing `ergo-node migrate-redb` copy migration. The
export requires the current wallet application schema; a wallet last opened by
an older release fails closed. Before stopping, cancel queued wallet jobs and withdraw their private
transactions through the wallet/node APIs. Mined and conflicted job records
with a transaction ID still belong to the scheduler because they follow that
transaction through chain reorganizations. Default migration refuses these
retained records as well as unfinished jobs.

```sh
ergo-walletd migrate --source-data-dir /path/to/node-data \
  --destination /path/to/new-wallet-data --network mainnet
```

If reviewed job records still retain scheduler ownership, explicitly quarantine
the journal in the private migration copy:

```sh
ergo-walletd migrate --source-data-dir /path/to/node-data \
  --destination /path/to/new-wallet-data --network mainnet \
  --quarantine-mining-jobs
```

This preserves every complete job record and its signed bytes in
`wallet_mining_jobs_quarantined_v1`, retains the next job ID, and leaves the
destination's active journal empty. The report records the quarantine count.
The original database remains byte-for-byte unchanged. The flag does not
withdraw or copy the node's private queue: queued transactions can still run
when mining is enabled, so cancel unwanted entries before stopping the node.
The daemon's builder continues to exclude the node's reserved private inputs.

For a custom secret-store location, add `--source-secret-dir /path/to/secrets`.
The destination must not exist and its parent must exist. The tool exclusively
locks the raw stopped source, opens and recovers only a private temporary copy,
and copies supported wallet tables into a fresh `wallet.redb`. It preserves
keys, derivation head, change address, balances/history, scans, discovery
coverage and applied-header anchors; chain databases are not copied. It copies
the original encrypted secret bytes without decrypting them; the daemon's first
successful unlock rewrites that copy in the version-2 Argon2id keystore format,
seals a new database key into it and encrypts the copied `wallet.redb`, leaving
the node's files untouched. Typed row
comparison and source/secret byte checks run before publication. Unknown wallet
tables, unfinished discovery work, invalid anchors, scheduler-owned jobs without
explicit quarantine, and existing paths fail closed. `migration.json` records
content hashes and row counts.
An interrupted publication remains unmarked and cannot be adopted as a seed
wallet; inspect and retain that directory before retrying at another path.

Point the seed config at the resulting directory with the recorded network.
Set the node's `[wallet] daemon_address`, retain the original node directory,
and pin a mining reward key if mining is used. Start the node and daemon,
inspect authenticated status/balances/addresses, and unlock only when needed.
The node returns ownership guidance and never proxies secrets.

Rolling back means running the previous node release, which hosted the wallet,
against the retained node directory. The node never modifies the legacy
wallet's rows or keystore, so this works until `ergo-node wallet-legacy-purge`
removes them. Stop both processes first and do not run both owners
concurrently. Transactions sent from the daemon since cutover still exist on
chain and must be rescanned before trusting the old balance. The original job
journal and node private queue also remain available; review their approvals
before rolling back, because retained work may resume.
Current-UTXO discovery retains its incomplete-history metadata rather than
inventing historical inclusion heights. See [standalone offline discovery](wallet-extraction-offline-discovery.md)
for the stopped-node traversal command and its ownership/network checks.

### Distribution and deployment

Release archives include `ergo-walletd`, both daemon config templates, the
wallet documentation and [the systemd unit](../deploy/ergo-walletd.service).
All extracted binaries are version/help checked. Wallet smoke checks exercise
independent API authentication, seed initialization/unlock, graceful stop and
locked reopen, without a remote node. Windows templates use loopback TCP;
Unix deployments may use the owner-only socket.

For systemd, install the binary and sample unit, create
`/etc/ergo-walletd/walletd.toml` from the seed template, and provision distinct
owner-only `/etc/ergo-walletd/node-api-key` and `wallet-api-key` files.
The unit uses `LoadCredential` to present private credential copies to its
dynamic account, with state under `/var/lib/ergo-walletd` and the socket under
`/run/ergo-walletd`. Its default Unix socket is suitable for local clients;
configure loopback TCP for a browser. Adjust `shutdown_timeout_secs` for the
node's bounded RPC deadline and set `TimeoutStopSec` above it. The unit keeps
daemon memory out of swap and core files, filters system calls, drops all
capabilities and allows only loopback networking; add a remote `https` node's
address with `IPAddressAllow`. Installing these examples does not change the
watch-only daemon default.

The daemon's security controls — the version-2 Argon2id keystore and its
automatic upgrade, idle and maximum-duration locks, the persisted unlock
budget, local authentication in both modes, the `Host` allowlist, node
transport rules and process hardening — are described in the
[daemon configuration reference](configuration.md#ergo-walletdtoml-security).

## Phase 4: the node hosts no wallet

Upgrading is non-breaking; downgrading after the daemon upgrades its keystore copy, or after
a purge, is not supported.

| Change | PR |
|---|---|
| Daemon hardening: version-2 Argon2id keystore with automatic upgrade, idle and maximum-duration locks, a persisted unlock budget, local authentication in both modes, `Host` allowlist, node transport rules, process hardening | [#631](https://github.com/arkadianet/ergo/pull/631) |
| Encrypted `wallet.redb` with sealed start, proof-of-work and transactions-root verification of every synced block, daemon-held multisig nonces | [#632](https://github.com/arkadianet/ergo/pull/632) |
| Legacy-wallet handoff and `ergo-walletd adopt`, `wallet-legacy-purge`, `miner_reward_address`, `ergo-walletd init` / `reward-key`, [wallet setup](wallet-setup.md) | [#634](https://github.com/arkadianet/ergo/pull/634) |
| Embedded wallet removed from the node; `wallet-scan-utxo` reads the daemon's encrypted database with its exported key | [#635](https://github.com/arkadianet/ergo/pull/635) |
| Wallet hook removed from chain apply, rollback and sync; shadow comparison retired | [#636](https://github.com/arkadianet/ergo/pull/636) |
| Node API wallet handlers replaced by one router answering `410 wallet_moved` | [#637](https://github.com/arkadianet/ergo/pull/637) |

A miner without a configured reward key keeps the first-address key of a
wallet an earlier release left in `state.redb`; otherwise `[mining]` needs
`miner_reward_address` or `miner_public_key_hex`.

### One address for applications written for the Scala node

The node answers `/wallet/*` and `/scan/*` with `410 wallet_moved`, so an
application that expects both APIs at one address needs a second base URL. To
use one, point it at the daemon and set in the daemon's configuration:

```toml
[api]
serve_node_api = true
```

The daemon answers `/wallet/*` and `/scan/*` itself and passes these on to
`node_url`, without a credential, as the node serves them:

- `GET /info`, and the reads below `/blocks`, `/blockchain`, `/transactions`,
  `/utxo`, `/utils`, `/script`, `/emission`, `/nipopow` and `/peers`;
- `POST /transactions`, `/transactions/bytes`, `/transactions/check` and
  `/transactions/checkBytes`.

The exact list is `PASSED_ON` in `ergo-walletd/src/node_routes.rs`. Everything
else is `403 not-passed-on`: `/mining/*`, `/node/shutdown`, `/peers/connect`,
`POST /blocks`, the node's dashboard, and routes neither side knows.
`/api/v1/*` is always the daemon's own; the node's native routes are at the node
only.

- **Credentials.** The node sees the path, the query, the body and the
  `Accept`, `Accept-Encoding` and `Content-Type` headers. `api_key`,
  `Authorization` and cookies stay at the daemon. The node never passes
  requests on to the daemon, because it would then see the wallet password.
- **Answers.** Status, body and content type are the node's. Redirects are not
  followed. The daemon adds headers that keep a browser from running an answer
  as a page.
- **Browsers.** The `Host` check applies. A request that a browser sends for a
  page of another site is `403 origin-not-allowed`.
- **Limits.** Request bodies have the node's limits. An answer may have 64 MiB
  and take 60 seconds, and one that is cut off ends the connection. 16 requests
  run at the same time; one that waits 5 seconds for its turn is `503 busy`. The
  daemon's own routes are not counted. A passed-on request does not reset the
  idle lock.
- **Node down.** `503` with `{"error": 503, "reason": "node-unreachable", …}`.
  With `node-no-answer` or `504 node-timeout` the node may have received the
  request, so look for a transaction before sending it again.

Whoever reaches the daemon's address reaches the routes that `serve_node_api`
adds. Behind a reverse
proxy that is everyone the proxy lets in, and a node on the same host counts
them as local clients, which have no request budget.

### Differences from the Scala node's wallet API

The daemon's `/wallet/*` and `/scan/*` routes follow the Scala node 6.0.9 in
their field names, types, `null`s, status codes and error body.
`ergo-walletd/tests/it/scala_shapes.rs` holds a request and the expected answer
for each of them. These differences are deliberate:

- **Private keys stay in the daemon.** `/wallet/getPrivateKey` is always `403`.
- **Signing nonces.** `/wallet/generateCommitments` gives a single-use handle as
  `secret`, not the nonce. Pass the hints back unchanged. See
  [`multisig_nonces`](configuration.md#ergo-walletdtoml-security).
- **Errors.** The body has one more member, `code`, which names the cause, such
  as `wallet_locked` or `insufficient_funds`. Three statuses have no counterpart
  in the Scala node: `409` while the wallet has to read blocks again
  (`scan_invalidated`) or the chain moved during a request (`stale_chain_tip`),
  `429` after too many wrong passwords, and `503` when the node does not answer.
- **A daemon that has just started is sealed.** `/wallet/status` then answers a
  locked wallet, with `"sealed": true` added, and `/wallet/unlock` opens it. Every
  other route is `503` until then.
- **Past transactions come from the node.** The wallet keeps which transactions
  are its own, not their content. `/wallet/transactions`, `transactionById` and
  `transactionsByScanId` read them from the node's blocks, check them and keep
  them in memory. The first listing of a long history takes a while; `offset` and
  `limit` shorten it. If the node has pruned such a block, the answer is `503`.
- **Mining rewards.** Scan 9 lists every reward, also after it matured, and
  `scans` of such a box stays `[9]`. The Scala node moves it to scan 10.
- **Boxes given as bytes.** `inputsRaw` and `dataInputsRaw` may name boxes that
  neither the chain nor the pool has in `/wallet/transaction/sign`,
  `/wallet/generateCommitments` and `/wallet/extractHints`. Requests that build a
  transaction need boxes the node knows. A box that the transaction does not use
  is refused.
- **Unconfirmed transactions.** With `includeUnconfirmed=true` the pool's come
  after the confirmed ones, and `offset` and `limit` count both. While the node's
  pool is too large for one answer to the daemon, only those related to the
  wallet's boxes and scans are known, and some can be missing. The list is that
  of one block: it waits up to 16 seconds until the wallet has read the node's
  newest one, and is refused with `stale_chain_tip` when it has not by then.
- **Issuing a token.** Without `ergValue` the box holds 0.001 ERG, not the
  smallest amount possible. Additional `registers` are refused.
- **Fee.** Without `fee`, `/wallet/transaction/*` pays the minimum fee. The Scala
  node builds a transaction without one.
- **Scans.** A removed scan lists nothing, and `/scan/p2sRule` refuses P2SH
  addresses.
- **Additions.** `/wallet/init` takes `strength` and adds a `warning` about a weak
  password; `/wallet/rescan` takes `noActivityBefore`; `/wallet/deriveKey` and
  `deriveNextKey` take `fresh`; the `/wallet/transaction/*` requests take
  `inputs` and `dataInputs`, boxes by id.

## Parallel library work

[#612](https://github.com/arkadianet/ergo/issues/612) follows Phase 3 as two
separate reviews. The first adds explicit-context reduction, EIP-43 reduced
transaction bytes for EIP-19 cold signing, offline proofs and commitments.
Its fixtures cross-check AppKit and sigma-rust, including QR and ErgoPay
round trips. The existing `Prover::sign` gate remains unchanged in that review.
The second adds direct signing with an explicit intended candidate and an
optional host capability tied to its committed view. The daemon's standard
views retain their synthetic-context script gate until an actual candidate
provider supplies the full context. See the [library guide](wallet-reduced-transactions.md)
and [oracle provenance](../test-vectors/wallet/README.md#reduced-transactions-and-cold-transport).

Implemented in [#620](https://github.com/arkadianet/ergo/pull/620),
[#613](https://github.com/arkadianet/ergo/issues/613) makes the portable
`ergo-wallet` core the default. The `keystore` feature enables encrypted file
storage; `cli` enables the binary and includes keystore. Hosts explicitly opt
into keystore. Portable master keys, selection and construction avoid node,
redb, Tokio, CLI and file-keystore dependencies. CI checks both Android library
targets without an NDK link and guards the normal no-default dependency graph.
