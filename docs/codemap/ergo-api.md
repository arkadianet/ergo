# ergo-api

**Purpose:** Operator-facing read-mostly HTTP/JSON server for the node. Hosts the axum router that serves the Scala API (`/info`, `/blocks/*`, `/transactions*`, `/utxo/*`, `/peers/*`, `/utils/*`, `/blockchain/*`, `/mining/*`) and the RUST API under `/api/v1/*`, plus the embedded browser UIs. The node hosts no wallet: the retired wallet, scan and account paths answer `410 wallet_moved`. Its contract with the rest of the workspace is a small set of `Arc<dyn …>` traits — the node implements them against a runtime snapshot and hands the trait objects to `serve`; `ergo-api` never reaches into node internals. Transport-neutral wallet wire DTOs come from `ergo-wallet-protocol`; the service and node remain behind the API traits.

**Depends on (workspace):** ergo-compiler, ergo-indexer-types, ergo-primitives, ergo-rest-json, ergo-ser, ergo-sigma, ergo-wallet-protocol (plus dev-only: ergo-indexer)
**Depended on by:** (see codemap index)

## Start here
- `src/lib.rs` — the module tree + re-export list; the crate's public face in 40 lines.
- `src/pool_outputs.rs` — `PoolOutputIndex`: pool-created boxes by script, template and token, built once per pool.
- `src/traits.rs` — the load-bearing seam: `NodeReadState`, `NodeSubmit`, `NodeAdmin`, `MempoolView`, `ChainParamsView`, `WalletChain`. Read this to understand the whole boundary.
- `src/api_family.rs` — the canonical two-family descriptor table and documentation URLs.
- `src/server/{scala_api,rust_api}.rs` — family-owned router composition; transport, assets, metrics, and shared node-service wiring remain in `server/mod.rs`.
- `src/compat/traits.rs` — `NodeChainQuery`, the live id-keyed read trait the Scala-compat surface needs (block/utxo/tx/peers/pool by id).
- `src/types/mod.rs` (module doc) — the wire DTO contract, especially the id-encoding rules (lowercase hex, 64 hex chars for ids, 66 for `state_root_avl`).

## Modules
- `src/lib.rs` — crate root: module tree + the curated re-export set.
- `src/traits.rs` — node-implemented reader/submit/admin/mempool/chain-params/wallet-chain traits + `Noop*` test impls; `PoolTxDetail` type alias.
- `src/emission.rs` — Scala-compat `/emission/at/{height}` schedule view + `/emission/scripts` static P2S addresses; `EmissionSchedule` trait + `EmissionScriptsJson` type; public (no auth, mirrors Scala `EmissionApiRoute`).
- `src/server/mod.rs` — transport entry points, infrastructure routes, shared node-service wiring, and final family-router merge.
- `src/server/body_limit.rs` — the largest request body by route.
- `src/server/services.rs` — per-node `ApiServices`, listener-owned background workers, retained shutdown joins, and the shared webhook blocking executor.
- `src/v1/tx_check/` — `POST /api/v1/transactions/check`: reads the body and names the place of what is malformed (`body.rs`), the report's shape (`report.rs`), and `NodeTxCheck`, which the node implements.
- `src/v1/webhooks/{engine,blocking,worker,routes}.rs` — durable webhook state machine and storage trait, bounded off-runtime execution, signed outbound delivery, and operator management routes. The node supplies the private redb store; admitted delivery obligations survive restart, while source fanout remains best effort.
- `src/server/scala_api.rs` — Scala API facade: compatibility reads/writes, extra index, retired wallet paths, mining, emission, script, utility, and Scala-auth routes.
- `src/server/rust_api.rs` — RUST API facade: legacy operator routes, Rust-only indexer/storage-rent routes, retired native wallet paths, and versioned product modules.
- `src/server/route_registry.rs` — production router composition paired with per-family operation descriptors; capability-gated mounts contribute descriptors only when mounted.
- `src/server/openapi.rs` — checked RUST fragment merge, established-contract migration with referenced schemas, canonical operation inventories, and Scala-only spec filtering.
- `src/auth.rs` — `api_key`-header middleware (`require_api_key`), `ApiSecurity` (Blake2b-256 hex, constant-time compare), Scala-parity 403 envelope.
- `src/mining.rs` — `/mining/*` sub-router + `NodeMining` trait + `MiningApiError`→HTTP mapping; `mining_router`, `NoopNodeMining`.
- `src/utils.rs` — stateless `/utils/*` helpers (seed, blake2b hash, address ⇄ raw, address validation, ergoTree→address); pure functions of input + `NetworkPrefix`.
- `src/web.rs` — compile-time-embedded static assets (dashboard HTML/CSS/JS, Swagger pages, openapi.yaml, JetBrains Mono font, wallet UI bundle).
- `src/types/activity.rs`, `server/handlers.rs::activity_handler` — operator-key-gated, no-store structured log pagination at `/api/v1/diagnostics/activity`; `NodeReadState::activity` reads the bounded node capture ring. `web/js/activity{,-model}.js` render current conditions and grouped/filterable history with evidence export. See [logging](../logging.md#dashboard-activity-and-logs) for retention and cursor semantics.
- `src/types/mod.rs` — node-native wire DTOs (`Api*`, `SubmitError`/`SubmitMode`, `RawTransactionBytes`, difficulty series) with `utoipa::ToSchema` for the RUST API OpenAPI spec.
- `src/compat/` — Scala API surface mounted at bare paths.
  - `compat/traits.rs` — `NodeChainQuery` live-read trait + `UtxoBoxBytes` envelope.
  - `compat/types.rs` — `ScalaInfo` / `Parameters` + re-exports of the shared `ergo-rest-json` Scala DTOs; `ScalaUnconfirmedTransaction` adds a measured `cost` (null when unknown) to the Scala transaction shape for unconfirmed responses only.
  - `compat/handlers.rs` — `/info`, `/blocks/*`, `/utxo/*`, `/peers/*`, `/transactions/unconfirmed/*` GET handlers, plus `/transactions/getFee`; the production `ScalaCompatBridge` applies the configured minimum relay fee floor.
  - `compat/blocks.rs` — `POST /blocks` (sendMinedBlock) handler.
  - `compat/transactions.rs` — `POST /transactions[/bytes][/check[Bytes]]` submit/check handlers.
- `src/blockchain.rs` + `src/blockchain/*` — the optional `/blockchain/*` extra-index parity surface. `blockchain.rs` holds `BlockchainState`, `enforce_status_gate` middleware, `indexed_height_handler`, the error envelopes, and paging/sort parsing (`resolve_page`, `parse_sort_direction`, `MAX_ITEMS = 16384`). Submodules: `balance`, `blocks`, `boxes`, `byaddress`, `byergotree`, `bytemplate`, `range`, `storage_rent`, `tokens`, `transactions`, `unspent_byaddress`.
- `src/wallet/mod.rs` — the retired wallet paths: `compat_router` (`/wallet/*`, `/scan/*`), `native_router` (`/api/v1/wallet/*`) and `product_router` (`/api/v1/scan/*`, `/api/v1/accounts/*`, `/api/v1/transactions-psbt/*`). Catch-all routes behind `route_layer` guards check the API key (with the credential scope of the request's own path) and answer `410 wallet_moved` with `[wallet] daemon_address`; the two watch-only reads stay public. The wallet's own API is `ergo-walletd`'s.

## Key types, traits & functions
- `NodeReadState` (trait) — sync snapshot reads: info/status/tip/sync/peers/mempool/health/identity/host/recent_blocks/events/votes — `src/traits.rs:32`
- `WalletChain` (trait) — protocol-typed committed tip, snapshot, blocks-since, box lookup, and transaction submit seam — `src/traits.rs:144`
- `NodeSubmit` (trait) — async submit boundary: `submit_transaction` (bytes), `submit_transaction_json` (Scala DTO), `submit_full_block`; returns hex modifier id — `src/traits.rs:89`
- `MempoolView` (trait) — sync pool overlay for the extra-index: `is_spent_by_pool`/`pool_spending_tx`/`pool_outputs`/`pool_output_index`/`pool_tx_detail` — `src/traits.rs:247`
- `NodeAdmin` (trait) — single `request_shutdown` backing `POST /node/shutdown` — `src/traits.rs:167`
- `ChainParamsView` (trait) — voted-param arithmetic for storage-rent (`storage_fee_factor_for_validation_at`, `compute_storage_fee`) without a direct `ergo-validation` dep — `src/traits.rs:306`
- `PoolTxDetail` (type) — `(Arc<[u8]>, Arc<HashMap<BoxId, ErgoBox>>)` coherent single-snapshot tx-bytes + outputs pair — `src/traits.rs:283`
- `NodeChainQuery` (trait) — live id-keyed Scala-compat reads (block/header/utxo/tx/peers/pool by id) — `src/compat/traits.rs:15`
- `NodeMining` (trait) — async external-miner surface: `candidate` (longpoll), `submit_solution`, `reward_address`, `reward_pubkey` — `src/mining.rs:35`
- `MiningApiError` (enum) — categorized mining errors with the HTTP-status mapping (`InvalidPow`→400, `Unavailable`→503, `Timeout`→504, …) — `src/mining.rs:68`
- `ApiSecurity` (struct) + `require_api_key` (fn) — `api_key`-header auth: `hash_key` (Blake2b-256 hex), constant-time compare, Scala-parity 403 — `src/auth.rs:54`, `src/auth.rs:116`
- `ServerCtx` (struct) — the dependency bundle threaded through every entry point; `Option` fields decide which route families mount — `src/server/mod.rs:95`
- `router_with_mempool_and_security` (fn) — the full router builder (mempool overlay + explicit `Option<ApiSecurity>` gate); `router_with_mempool_and_wallet_moved` also takes the daemon address — `src/server/mod.rs`
- `bind` / `serve_on` / `serve` / `serve_on_with_mempool_and_security` (fns) — listener + axum lifecycle, graceful-shutdown contract — `src/server/mod.rs`
- `mining_router` (fn) — builds the `/mining/*` sub-router merged in when mining is enabled — `src/mining.rs:169`
- `BlockchainState` (struct) + `enforce_status_gate` (fn) — extra-index router state + the `503 indexer-syncing/-halted` gate — `src/blockchain.rs:105`, `src/blockchain.rs:258`
- `ApiInfo` / `ApiIdentity` / `ApiStatus` / `ApiSubmitError` / `ApiNativeSubmitError` / `SubmitMode` / `ApiNodeEvents` / `ApiMinerStats` / `ApiMinerStat` (types) — native `/api/v1/*` wire DTOs — `src/types/mod.rs`
- `ScalaInfo` / `Parameters` (types) — Scala `/info` body — `src/compat/types.rs`

## Invariants & contracts
- **Trait-object boundary, no concrete-type leak.** Every dependency on node runtime state enters through `Arc<dyn …>` (`NodeReadState`/`NodeSubmit`/`NodeAdmin`/`MempoolView`/`ChainParamsView`/`NodeChainQuery`/`WalletChain`/`NodeMining`/`IndexerQuery`). The production build never depends on `ergo-indexer`/`ergo-state` (`ergo-indexer` is dev-only).
- **Snapshot-read handlers.** Sync reader-trait methods are contractually cheap snapshot reads invokable on every request with no main-loop coordination; the node backs them from an `ArcSwap<NodeSnapshot>` rebuilt per sync tick.
- **Id/hash wire encoding.** All id- and content-hash `String` fields are lowercase Base16, byte-exact with on-disk/on-chain bytes — no `0x`, no upper-case, no base64. 64 hex chars for 32-byte ids; 66 for `state_root_avl` (33-byte AVL+ root). Scala DTO field names match the reference node byte-for-byte (`ergo-rest-json`, pinned by its byte-parity oracle).
- **Auth scope.** Protected operator routes include the retired wallet paths, admin controls, mining work and `/api/v1/diagnostics/activity` log reads. They fail closed when no `ApiSecurity` is configured. Public chain/status reads retain their existing access policy. `api_key` header (lowercase, underscore), Blake2b-256 → lowercase hex, constant-time compare, `403 {error,reason:"invalid.api-key",detail:null}` — Scala parity. The full-featured builder takes the gate as an explicit `Option`; each family mounts its protected routes with `route_layer`.
- **Conditional route mounting.** `/blockchain/*` mounts only with an `IndexerQuery`; its byId/byIndex routes are fronted by `enforce_status_gate` (only `CaughtUp` passes; otherwise the pinned `503 indexer-syncing`/`indexer-halted` envelope short-circuits before any trait method). `/blockchain/indexedHeight` is always 200, bypassing the gate. `/utxo/*` mounts either the six live handlers (UTXO backend) or the same six path+method shapes returning `503` (digest backend) per `ServerCtx::utxo_reads_supported`. Tx/block-reassembly routes additionally require the chain reader; storage-rent routes require a `ChainParamsView`.
- **Scala-parity error envelopes & paging caps.** `{error, reason, detail}` field order matches Scala's emission; `MAX_ITEMS = 16384` paging cap, default `offset=0/limit=5`, and the verbatim `sortDirection`/over-limit error strings are pinned for router-walk parity.
- **Submit return contract.** `NodeSubmit` success returns the hex-encoded 32-byte modifier id (tx id for tx methods, header id for `submit_full_block`); `submit_full_block` defaults to `route_disabled` (→503) when block submission is not wired.
- **Graceful-shutdown contract.** `serve_on*` pairs axum's graceful drain with the action loop so in-flight submit/check handlers can surface a structured `503 shutting_down` instead of a TCP RST; the request-id `TraceLayer` span logs path only (never the full query string).
- **Retired wallet paths.** Every method on every path under `/wallet`, `/scan`, `/api/v1/wallet`, `/api/v1/scan`, `/api/v1/accounts` and `/api/v1/transactions-psbt` answers `410 wallet_moved` once authenticated; `/wallet/ui*` and the two watch-only reads answer without a key. `/script/p2sAddress` and `/script/p2shAddress` stay on the node and compile with an empty key env.

(Consensus, PoW, AVL, and chain-persistence invariants live in `ergo-validation`/`ergo-state`/`ergo-crypto`. This crate owns wire-shape, auth-scope, route-gating, trait-boundary, and webhook delivery-state contracts; the node implements webhook persistence.)
