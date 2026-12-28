# Guide for exchanges, pools and other services

This guide shows how to follow the chain, detect deposits, send payments and
mine with this node. It describes the version of the node that it came with, and
only what that version does.

> The node is pre-1.0 alpha software. Do not make it the only source for funds
> custody. Compare its answers with an independent node, for example with
> [shadow validation](operating.md#shadow-validation), before you credit or pay
> money. Routes and response fields can change in any minor release, so pin a
> version and read the changelog before you upgrade.

The full route reference is served by the node itself: `/swagger/native` for the
`/api/v1` routes and `/swagger` for the Scala-compatible ones.

## Setup

- Use the default archive mode with the indexer: `[indexer] enabled = true`.
  Address, balance and token queries need it. Following blocks does not.
- Keep the API on loopback or a private network. For anything public, see
  [the reverse proxy guide](reverse-proxy.md).
- Clients on the same machine have no request limit. Any other address gets 20
  ordinary requests per second on `/api/v1`, with bursts of 40, and 200 on the
  Scala-compatible routes, with bursts of 1000. Above that the answer is `429`.
  Large reads count as several requests. A Scala-compatible request with an
  [API key](configuration.md#apisecurity) is not counted.
  [`[api.limits]`](configuration.md#apilimits-and-apireadiness) changes the values.
- The node closes a connection that is idle for 75 seconds, and accepts 128
  connections from one other address. Let your HTTP client reconnect.
- Privileged routes need an [API key](configuration.md#apisecurity) in the
  `api_key` header.

Wait until both of these are true before you trust any answer:

```sh
curl -s http://127.0.0.1:9099/api/v1/node/readiness    # 200 and "ready":true
curl -s http://127.0.0.1:9099/api/v1/indexer/status    # "status":"caughtUp"
```

`readiness` answers `503` with the reasons when the node is behind. Use it in
your health check, and stop crediting deposits while it fails.

## Conventions

- Amounts are decimal strings in nanoERG (1 ERG = 1000000000 nanoERG) or in the
  token's smallest unit. Parse them as integers, never as floating point.
- Ids are 64 lowercase hex characters.
- Lists return `{"items": [...], "page": {"limit", "next_cursor", "has_more"}}`.
  Pass `next_cursor` back as `cursor`. Do not parse or build cursors yourself.
- Errors return `{"error": {"reason", "message", "detail"}}`. Test `reason`,
  not the text. On `429` and `503`, wait for the `Retry-After` time if present.

The Scala-compatible routes have their own shapes and use JSON numbers for amounts.

## Follow the chain and detect deposits

Read blocks in order and keep the id of the last one you processed. This finds
every deposit, works without the indexer, and makes reorgs visible.

1. Read the tip height: `best_full_block.height` in `GET /api/v1/node/tip`.
2. For the next height, get the id on the main chain:
   `GET /api/v1/chain/blocks/at-height/{height}`. `items` holds that one id and
   is empty above the tip.
3. Get the block: `GET /api/v1/chain/blocks/{header_id}`.
4. Compare its `parent_id` with the last id you processed.
   - If they are equal, process the block and store its height and id together
     with your changes.
   - If they differ, the chain was reorganized. Undo your last block, step back
     one height and compare again until the ids match.
5. In each transaction, check `outputs[]`. Each output has `address`, `value`,
   `assets`, `box_id` and `output_index`. Record a deposit by its `box_id`,
   which is unique.

```json
{
  "header_id": "c9b205a9…", "height": 1944700, "parent_id": "…",
  "transactions": [{
    "tx_id": "fe756d21…",
    "outputs": [{
      "box_id": "8f6e61bc…", "address": "9…", "value": "1000000000",
      "assets": [{"token_id": "20fa2bf2…", "amount": "1"}],
      "output_index": 0, "creation_height": 1944700
    }]
  }]
}
```

Things to decide in your own code:

- **Confirmations.** The block that contains the transaction counts as the
  first confirmation in this guide: `tip height - block height + 1`. The
  `confirmations` field in REST answers is one less, because it counts only the
  blocks above it. Choose the number by the value at risk.
- **One payment, several outputs.** One transaction can pay you in more than one
  output, and one address can receive many times. Do not key deposits by
  transaction id or by address.
- **Tokens.** An output can carry tokens that you did not expect. Every output
  also holds a small amount of ERG. Credit only token ids that you support.
- **Memos.** Ergo has no memo field. Give each customer their own address.

### Confirm that a transaction is in a block

`GET /api/v1/light/membership-proof?header_id=…&tx_id=…` returns a Merkle proof
that you can check against the header's `transactions_root`.

## Balances and history of an address

These need the indexer.

| Request | Returns |
|---|---|
| `GET /api/v1/addresses/{address}/balance` | `confirmed`, and `unconfirmed` for what the mempool would add |
| `GET /api/v1/boxes/unspent/by-address/{address}` | Unspent boxes |
| `GET /api/v1/addresses/{address}/transactions?sort=asc` | Transactions, oldest first |

Use `sort=asc` when you read a whole history. The default is newest first, and
there a new transaction moves the others, so a page can repeat an entry. Remove
duplicates by `tx_id`. A reorg can also change the last entries, so read the
most recent ones again.

`unconfirmed` can disappear. Never credit it.

## Send a payment

The node holds no keys. There are two ways to sign.

**With the wallet daemon.** `ergo-walletd` keeps an encrypted seed, signs, and
sends through your node. See [wallet setup](wallet-setup.md).

**With your own signer.** Your software builds and signs the transaction, and the
node checks and sends it.

1. Read your unspent boxes and build an unsigned transaction with an Ergo SDK,
   such as [Fleet](https://github.com/fleet-sdk/fleet) or
   [sigma-rust](https://github.com/ergoplatform/sigma-rust). Use the current
   height and the fee estimate below. The node's own builder,
   `POST /api/v1/transactions/build`, always answers `503`.
2. Sign with your own software. Store the signed bytes and the `tx_id` before
   you send, so that a crash cannot make you pay twice. Signing does not change
   the `tx_id`.
3. Send the signed bytes in binary form:

   ```sh
   curl -s http://127.0.0.1:9099/api/v1/transactions/submit \
     -H 'Content-Type: application/octet-stream' --data-binary @signed.bin
   ```

   `200` returns the `tx_id`. **No other answer proves that the payment failed.**
   After any error or a lost connection, read the
   [status](#track-it) of the `tx_id` before you do anything else:

   - `pending` or `confirmed`: the payment is on its way. Do not pay again.
   - `unknown`: fix the cause if you can, wait, and send the **same** bytes again.

   A `400` needs the same care as a `503`. Sending a transaction that is already
   in the mempool gives `400` with the reason `bad_request`. So do temporary
   conditions: the node is still syncing, its mempool is full, or its
   validation budget for this block is used up. `unresolved_input` is also the
   answer for a transaction that has already confirmed, because its inputs are
   spent. `detail` sometimes says more, and is often empty. Record the whole
   answer.

   `POST /api/v1/transactions/check` runs the same checks without sending, and
   its `400` has the same limits.

`POST /transactions` accepts signed transactions as JSON in the Scala form.

Build the next payment only from boxes that no pending payment uses.

### Track it

`GET /api/v1/transactions/{tx_id}/status` returns one of:

| `state` | Meaning |
|---|---|
| `pending` | In this node's mempool. `pool` shows its rank and an estimate. |
| `confirmed` | In a block. Has `inclusion_height`, `header_id` and `confirmations`. |
| `unknown` | Neither. It may have been dropped, or never arrived. |

`confirmed` needs the indexer. While the indexer is off or catching up, a
confirmed transaction also shows as `unknown`, so first check that
`/api/v1/indexer/status` says `caughtUp`. Without the indexer, look for the
`tx_id` in the blocks that you follow.

`unknown` does not mean that the payment failed. Another node may still have the
transaction. Send the same signed bytes again. To pay with a new transaction,
whatever the last answer was, make it spend at least one of the same boxes, so
that only one can confirm.

A confirmed transaction can return to `pending` or `unknown` after a reorg.

`GET /api/v1/transactions/fee-estimate?target_blocks=3&tx_size_bytes=400`
returns `recommended_fee`.

## Get events instead of polling

`GET /api/v1/ws` is a WebSocket. Use it to learn that something changed, then
read the change through REST. Messages can be lost while you are disconnected,
so keep the block loop above as the source of truth.

The node greets you, and you subscribe:

```json
{"type": "welcome", "session_id": "f8d70c1e…", "latest_seq": 12094633587484, "heartbeat_ms": 15000,
 "limits": {"max_channels": 64, "max_message_bytes": 65536, "resume_window": 8192}}
```

```json
{"op": "subscribe", "id": "s1", "channels": ["blocks", "address:9…", "tx:ab…"]}
```

```json
{"type": "ack", "id": "s1", "op": "subscribe", "channels": ["blocks", "…"], "channel_count": 3}
{"type": "subscribe_rejected", "id": "s2", "channel": "nope", "reason": "invalid_selector", "message": "…"}
{"type": "event", "channel": "blocks", "event": "block_applied", "seq": 12094633587661, "confirmed": true,
 "height": 1944714, "emitted_at_unix_ms": 1798055868565, "emitted_at_iso": "2026-12-23T19:57:48.565Z",
 "data": {"header_id": "0bb81329…", "height": 1944714, "size_bytes": 252968, "tx_count": 14}}
{"type": "heartbeat", "emitted_at_unix_ms": 1798055742323, "latest_seq": 12094633587484}
```

- Send `{"op": "ping"}` at least every 20 seconds. The node closes a socket that
  stays silent for 30 seconds.
- After a reconnect, send `{"op": "resume", "since": LAST_SEQ, "channels": [...]}`.
  If the answer is `{"type": "resync", "gap": true}`, events are missing: read
  the state again through REST and subscribe afresh.
- `seq` values can be larger than 2^53. Parse them as 64-bit integers.
- One address can hold at most 16 sockets.

[Operator events](events.md) describes every channel and event.

Webhooks send the same events to an HTTPS address and retry on failure. They
need the API key to set up. Each delivery carries `X-Ergo-Delivery-Id`, which you
use to ignore repeats, and `X-Ergo-Signature`: `sha256=` and the hex
HMAC-SHA256 of `{X-Ergo-Timestamp}.{body}` with your secret. The node refuses
loopback and private addresses as targets, so use the WebSocket inside your network.

## Mining pools

- Set `[mining] enabled = true` and a reward address, and give your pool
  software the API key. All `/mining/*` routes need it by default.
- `GET /mining/candidate` returns the work: `msg`, `b`, `h` and `pk`.
  `POST /mining/solution` takes a solution. A block found on an old tip is refused.
- Ask for work again whenever the tip changes. `GET /api/v1/mining/candidate?longpoll=LAST_MSG`
  waits until there is new work.
- `POST /mining/candidateWithTxs` adds your own transactions, such as payouts,
  to the next block.
- The node speaks only HTTP. Miners that use Stratum need a bridge such as
  [ergo-solo](https://github.com/arkadianet/ergo-stratum-rs), or your own pool server.
- On mainnet, a block reward can be spent only 720 blocks later. Until then a reorg can
  remove them, so pay miners from matured rewards.

See [operator mining](operator-mining.md), [the block policy](miner-block-policy.md)
and [Lithos](lithos.md).

## Running it in production

- Run two nodes. Treat a difference in block ids at the same height as an
  incident, and stop crediting deposits until you understand it.
- Install the [alert rules](metrics.md).
- Back up as described in [operating the node](operating.md#data-directory-layout-and-backup).
- Read [known limitations](compatibility.md#known-limitations). In particular,
  `GET /api/v1/tokens`, `GET /api/v1/voting/candidate` and
  `POST /api/v1/transactions/build` always answer `503`.
