# The native API

The node answers two families of routes on one address:

- **`/api/v1/*`, this page:** the node's own API, called RUST API in the
  dashboard. Its document is at
  `/api-docs/openapi-native.yaml` and `/swagger/native`.
- **Everything else** (`/info`, `/blocks`, `/transactions`, `/blockchain`,
  `/mining`, …): routes with the addresses and shapes of the Scala node, for
  programs written for it. Their document is at `/api-docs/openapi-scala.yaml`
  and `/swagger`. They keep their own field names (`headerId`), numbers for
  amounts and error bodies.

Use the native API for a new program. It has one address per question, one style
in all answers, and it says why something is not available: a node without the
extra index answers `indexer_disabled`, not a bare 404. Use the other family for
a tool that already speaks it, and for NiPoPoW proofs.

Before 1.0 a minor version may change the native API; the changelog says so.

## Groups

| Group | Questions |
|---|---|
| `node` | What the node is (`info`), where it is on the chain (`sync`), its machine (`host`), probes (`liveness`, `readiness`), and with a key `config`, `credentials`, `shutdown` |
| `chain` | Blocks, headers and proofs. `{header_id}` also takes a block height; the answer lists every header id known at that height |
| `transactions` | One transaction and its status, build, submit, and [check](transaction-check.md), which says everything that is wrong with one |
| `boxes`, `tokens`, `addresses` | The extra index: boxes by address, ErgoTree, template or token, storage rent, token holders, balances. Without that index: `boxes/proofs`, which [proves](#box-proofs) that boxes are unspent |
| `mempool` | Summary with history, the listing with filters, fee histogram, fee estimate |
| `stats` | Series by height: supply, difficulty, fees |
| `diagnostics` | Whether something is wrong: a verdict with its reasons, reorgs, and with a key the log |
| `network` | Peers, and with a key connections and bans |
| `mining`, `voting` | Work, policy, rewards and votes; most of it needs a key |
| `script` | Compile, run and explain ErgoScript |
| `events`, `ws`, `webhooks` | What happens, polled, streamed or posted; see [events.md](events.md) |
| `indexer` | How far the extra index is |
| `wallet-sync` | **Internal.** The protocol between the node and `ergo-walletd`. It changes without notice; both programs must have the same version |

## Conventions

- Field names are `snake_case`, and so are values of fixed sets (`at_tip`).
- Amounts of nanoERG and tokens are decimal strings, since they can exceed what a
  JavaScript number holds exactly. Ids and bytes are lower-case hex without a prefix.
- Times are `*_unix_ms`, often with a readable `*_iso` beside it.
- Query names mean the same everywhere: `limit`, `cursor`, `state`, and `order`,
  which is `asc` or `desc`. Where a list can be sorted by several things, `sort_by`
  chooses. An unknown query name is `400 invalid_params`, so a typing error does
  not go unnoticed. Only the two probes, `node/liveness` and `node/readiness`,
  take any name, because load balancers add their own.

## Paging

A list answers `items` and `page`, some also `meta` with facts about the whole
list:

```json
{ "items": [], "page": { "limit": 50, "next_cursor": "AXsi…", "has_more": true } }
```

Send `next_cursor` back as `cursor`, with the same other parameters, until it is
`null`. A cursor has no meaning of its own and belongs to the list, order and
filter it came from. A `limit` above the cap is lowered to it.

The next page starts after the last row of this one. With the default
`order=desc`, new blocks arrive ahead of the cursor. Read the first page again
to see them. With `order=asc`, new blocks can appear on later pages. Follow
`next_cursor` even when a page has fewer rows than `limit`.

For `events` and `events/replay`, send the last sequence number you have as
`since`. For `diagnostics/activity`, send the previous page's `session_id` as
`session` and its `next_seq` as `since`. A nonzero `since` without a session
gets `400 invalid_params`. These feeds return `items` too.

## Errors

A request to an unknown native route usually gets HTTP 404 with a flat body
such as `{"error":404,"reason":"not-found","detail":"…"}`. Protected prefixes
can require a key before dispatch.

A native route reports errors in this envelope.

```json
{ "error": { "reason": "indexer_disabled", "message": "…", "detail": "…" } }
```

Use the stable `reason` field in client code. Status codes include 400 for a
wrong request, 401 without a valid `api_key`, 404 for an unknown resource
(`box_not_found`), 409 for something switched off (`*_disabled`) or an extra
index that is catching up (`indexer_syncing`), 503 for a temporary outage and
504 for a timeout.

A rate limit returns 429 with `Retry-After`. Other 429 responses, such as
`connection_limit` for too many WebSocket connections, may omit that header.
After a reorganization the extra index may still point to a replaced block.
Queries for it return `503 overloaded` with `Retry-After: 1` until the index
catches up.

## Access

Reads are public and share a budget per client address
([configuration.md](configuration.md)). A request costs the weight of its class:
a point lookup is a cheap read, a list, a pass over the pool or a whole block a
heavy one, and running scripts or judging a transaction is compute. A request
that reads much costs more on top: one token for every 64 rows beyond the first
64, at most a full budget. So a large page costs more than a small one, and so
do filters of `mempool/transactions`, `tokens/{token_id}/holders` and long
series.

With `[api.script] require_api_key = true`, `script/*` and `transactions/check`
need the key too, since both run scripts the caller sends. Operator and admin routes need the
`api_key` header; a named key needs the scope of the route. Without a configured
key they stay closed.

To check a key of any scope, send it to `GET /api/v1/node/credentials/self`.
A valid key gets `200` and only `{"authenticated":true}`. A missing, invalid
or revoked key gets `401`. After too many wrong keys, wait for the number
of seconds in the `Retry-After` header of the `429` response.

## Box proofs

`POST /api/v1/boxes/proofs` with `{"box_ids": [...]}`, at most 200 ids, proves
for each box that it is, or is not, in the UTXO set:

```json
{ "header_id": "…", "height": 1928400, "state_root": "…", "proof": "…",
  "boxes": [{ "box_id": "…", "present": true }] }
```

`proof` is a batch AVL+ proof with one lookup per id, in the order of the
request. A client that has the header `header_id` needs no trust in the node: it
does the same lookups with a batch verifier that starts from the `stateRoot` of
that header. `present` and `state_root` only repeat what the proof and the
header say. `POST /utxo/getBoxesBinaryProof` gives the same proof in the form of
the Scala node: the request is the list of ids, the answer the proof as a hex
string, and the response header `X-Ergo-Header-Id` names the block.

Both routes limit a proof to 200,000 state node reads. An older database can
need extra reads to recover missing child labels, even for a single box. When
the limit is reached the native route returns HTTP 422 with
`box_proof_read_limit`. The compatibility route returns HTTP 422 with
`box-proof-read-limit`. Try fewer boxes or a different node. Repeating the
same request against the same state can hit the limit again.

## Addresses that changed in 0.19.0

The old addresses are gone: each answers `404`, like any unknown address. The
table names the address that answers the same question now, or why none does.
All addresses are below `/api/v1`.

| Until 0.18 | Now |
|---|---|
| `/addresses/{address}/boxes` | `/boxes/by-address/{address}` |
| `/addresses/{address}/unspent` | `/boxes/by-address/{address}?state=unspent` |
| `/batch` | removed: nobody used it; send the requests one by one |
| `/blocks/recent` | `/chain/blocks` |
| `/boxes/range` | removed: the Scala-compatible route GET /blockchain/box/range lists boxes by global index |
| `/boxes/unspent/by-address/{address}` | `/boxes/by-address/{address}?state=unspent` |
| `/boxes/unspent/by-ergo-tree` | `/boxes/by-ergo-tree?state=unspent` |
| `/boxes/unspent/by-template/{template_hash}` | `/boxes/by-template/{template_hash}?state=unspent` |
| `/boxes/unspent/by-token/{token_id}` | `/boxes/by-token/{token_id}?state=unspent` |
| `/chain/admission` | `/wallet-sync/admission` |
| `/chain/blocks-since` | `/wallet-sync/blocks-since` |
| `/chain/blocks/at-height/{height}` | `/chain/blocks/{height}` |
| `/chain/boxes/{id}` | `/wallet-sync/boxes/{id}` |
| `/chain/headers/at-height/{height}` | `/chain/headers/{height}` |
| `/chain/modifiers/{modifier_id}` | removed: the Scala-compatible route GET /blocks/modifier/{id} answers it |
| `/chain/snapshot` | `/wallet-sync/snapshot` |
| `/chain/spending-context` | `/wallet-sync/spending-context` |
| `/chain/tip` | `/wallet-sync/tip` |
| `/chain/transactions` | `/wallet-sync/transactions` |
| `/chain/wallet-blocks/{height}` | `/wallet-sync/wallet-blocks/{height}` |
| `/diagnostics/candidate-build` | `/mining/status` |
| `/diagnostics/chain-position` | `/node/sync` |
| `/diagnostics/fork-risk` | `/diagnostics` |
| `/diagnostics/peer-quality` | `/diagnostics` |
| `/diagnostics/tip-health` | `/diagnostics` |
| `/difficulty/history` | `/stats/difficulty` |
| `/health` | `/node/readiness` |
| `/host` | `/node/host` |
| `/identity` | `/node/info` |
| `/info` | `/node/info` |
| `/light/bootstrap-proof` | removed: nobody used it; the Scala-compatible /nipopow routes serve NiPoPoW proofs |
| `/light/headers-interlinks` | removed: nobody used it; the Scala-compatible /nipopow routes serve NiPoPoW proofs |
| `/light/membership-proof` | removed: the same proof is at /api/v1/chain/proofs/{header_id}/transactions/{tx_id} |
| `/light/status` | removed: nobody used it; the Scala-compatible /nipopow routes serve NiPoPoW proofs |
| `/mempool/by-address/{address}` | `/mempool/transactions?address={address}` |
| `/mempool/by-box-id/{box_id}` | `/mempool/transactions?box={box_id}` |
| `/mempool/by-ergo-tree/{ergo_tree}` | `/mempool/transactions?ergo_tree={ergo_tree}` |
| `/mempool/by-token-id/{token_id}` | `/mempool/transactions?token={token_id}` |
| `/mempool/check` | `/transactions/check` |
| `/mempool/submit` | `/transactions/submit` |
| `/mining/minerStats` | `/mining/miner-stats` |
| `/mining/reward-pubkey` | `/mining/reward-address` |
| `/network/blacklisted` | `/network/peers?state=blacklisted` |
| `/network/connected` | `/network/peers?state=active` |
| `/network/sync-info` | `/network/peers` |
| `/network/track-info` | `/network/peers` |
| `/node/health` | `/node/readiness` |
| `/node/identity` | `/node/info` |
| `/node/startup` | `/node/liveness` (and `started` in `/node/readiness`; readiness answers 503 while the node syncs, so it does not fit a Kubernetes `startupProbe`) |
| `/node/status` | `/node/sync` |
| `/node/tip` | `/node/sync` |
| `/node/version` | `/node/info` |
| `/peers` | `/network/peers` |
| `/prices` | removed: it knew one exchange only, and prices are not the job of a node |
| `/protocols` | removed: a list of a few known protocols is not the job of a node; ?decode=true still decodes their boxes |
| `/protocols/{protocol_id}` | removed: a list of a few known protocols is not the job of a node; ?decode=true still decodes their boxes |
| `/protocols/{protocol_id}/state` | removed: a list of a few known protocols is not the job of a node; ?decode=true still decodes their boxes |
| `/script/cost` | `/script/explain` |
| `/script/diff` | removed: it was a development tool that needed a second node |
| `/script/inspect` | `/script/explain` |
| `/script/simulate` | `/script/explain` |
| `/stats/emission-schedule` | `/stats/supply` |
| `/stats/holders` | `/tokens/{token_id}/holders` |
| `/stats/mempool-depth` | `/mempool/summary?history=720` |
| `/status` | `/node/sync` |
| `/sync` | `/node/sync` |
| `/tip` | `/node/sync` |
| `/tokens` | removed: it never listed any token; read one by its id |
| `/tokens/{token_id}/stats` | `/tokens/{token_id}/holders` |
| `/transactions/fee-estimate` | `/mempool/fee-estimate` |
| `/transactions/simulate` | `/transactions/check` |
| `/transactions/{tx_id}/detail` | `/transactions/{tx_id}` |
| `POST /votes` | `/voting/operator-votes` |
| `/votes` | `/voting/votes` |
| `/votes/history` | `/voting/history` |
| `/voting/candidate` | `/voting/votes` |

Some answers changed with their address:

- `node/readiness` is `503` while the node syncs. A monitor that used `health`
  reads `health.status` in the body, or asks `node/liveness`.
- `transactions/check` takes the transaction as JSON or `{"bytes": "<hex>"}`, not raw
  bytes, and answers a report with status `200` for an invalid transaction too.
- `voting/votes` no longer shows the operator's own votes. They are at
  `voting/operator-votes`, which needs the key.
- `sort=asc` is now `order=asc`; in `mempool/transactions` the former `order` is `sort_by`.
- `events`, `indexer/status`, `diagnostics/activity` and `diagnostics/reorgs` use
  `snake_case`, and their lists are called `items`.
- `node/shutdown` and `diagnostics/activity` answer `401` in the envelope above
  without a valid key; they answered `403` in the shape of the Scala node.
- `stats/fees` stays: it lists the fees of blocks by height, which is a different
  question from the pool's `mempool/fee-histogram`.
