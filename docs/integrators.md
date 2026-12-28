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

- Use the default archive mode. Crediting deposits and tracking payments need no more.
  Address, balance and token queries need the indexer: `[indexer] enabled = true`.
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

Wait for the first of these before you trust any answer, and for both before you use
answers of the index:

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

## Follow the chain and credit deposits

These rules must hold at any moment, also when the node or your own service dies:

- Every deposit is credited once: only from a block that is an ancestor of the node's
  applied tip, and only with enough confirmations.
- When a reorg replaces that block, the credit is taken back once, also when the
  customer has already used it. If the payment comes back in another block, it is
  credited again.
- No deposit is missed, however long either side was away.

[`deposit_client.py`](examples/deposit_client.py) follows them. It is one file that
needs only Python, and it is tested against a recorded private chain with real
reorgs, with a crash at every request and every database statement. Use it, or
port it with its test, instead of writing the loop from memory.

```sql
CREATE TABLE blocks (            -- the applied chain, one row per height, without gaps
  height INTEGER PRIMARY KEY, header_id TEXT NOT NULL UNIQUE);
CREATE TABLE addresses (address TEXT PRIMARY KEY, customer TEXT NOT NULL);
CREATE TABLE deposits (          -- only deposits in a block of the table above
  box_id TEXT NOT NULL, asset TEXT NOT NULL,             -- 'ERG' or a token id
  amount INTEGER NOT NULL, customer TEXT NOT NULL, tx_id TEXT NOT NULL,
  height INTEGER NOT NULL REFERENCES blocks,
  credited INTEGER NOT NULL DEFAULT 0,                   -- 0 or 1
  PRIMARY KEY (box_id, asset));
CREATE TABLE ledger (            -- append only; a balance is the sum of its rows
  entry INTEGER PRIMARY KEY, customer TEXT NOT NULL, asset TEXT NOT NULL, amount INTEGER NOT NULL,
  kind TEXT NOT NULL,                                    -- 'deposit', 'reversal' or 'payment'
  reference TEXT NOT NULL,                               -- box id or payment number
  reviewed INTEGER NOT NULL DEFAULT 1);                  -- 0: a reversal nobody has looked at
CREATE TABLE payments (
  payment TEXT PRIMARY KEY,                              -- your number for the customer's request
  address TEXT NOT NULL, asset TEXT NOT NULL, amount INTEGER NOT NULL,
  guard TEXT UNIQUE);                                    -- box that every transaction of it spends
CREATE TABLE payment_inputs (box_id TEXT PRIMARY KEY, payment TEXT NOT NULL REFERENCES payments);
CREATE TABLE transactions (
  tx_id TEXT PRIMARY KEY, payment TEXT NOT NULL REFERENCES payments,
  signed BLOB NOT NULL, stored_at INTEGER NOT NULL,      -- height of the newest row at that time
  height INTEGER REFERENCES blocks);                     -- NULL: not in a block of the table above
```

`blocks` is your copy of the applied chain. A deposit exists only together with its
block, and `credited` changes only together with a row in `ledger`. Keep all rows.

One round, repeated every few seconds:

1. **Ask whether the node is ready.** `GET /api/v1/node/readiness`. Unless it answers
   `200`, end the round without any change.
2. **Read the tip.** Take `best_full_block` from `GET /api/v1/node/tip`: `height` and
   `header_id`. The applied chain is this block and its ancestors.
3. **Walk back to a block that you have.** If `blocks` holds this id at this height,
   stop. If not, remember the block, read `GET /api/v1/chain/headers/{header_id}` and
   go on with its `parent_id`, one height lower. If you reach the height of your first
   row and it holds another id, call a person. If the tip itself is one of your rows, no block was replaced, even when
   you have rows above it: a node reports a lower tip for a moment while it switches
   to another branch or after a crash. Leave those rows alone.
4. **Undo what was replaced.** If step 3 remembered a block and you have rows above the
   one it stopped at, then in one transaction: write a `reversal` with the negative
   amount for each credited deposit in those rows, delete the deposits, set `height`
   of your payments' transactions there to `NULL`, and delete the rows.
5. **Read the remembered blocks, oldest first.** For each one,
   `GET /api/v1/chain/blocks/{header_id}/transactions`. In one transaction, add its row, a
   deposit for every output to an address in `addresses`, and the `height` of your
   payments' transactions that it contains. One database transaction can store many
   blocks, but never a part of one.
6. **Credit.** Read the tip again. If it is not the one from step 2, start over. In one
   transaction, write a `deposit` row to `ledger` for each deposit with
   `credited = 0` and `tip height - height + 1` of at least your number of
   confirmations, and set `credited = 1`. Skip this step and the next one while a
   reversal waits for a [person](#when-a-credit-is-taken-back).
7. **Send payments** that are in no block, as [described below](#send-a-payment).

Each transaction in steps 4 to 6 first checks that the newest row is still the one that
the round knows, so a second copy of your service cannot interfere. If a request fails
or the process dies, start again at step 1; every transaction leaves the tables in a
state from which the next round goes on.

Why this is enough: a block id is the hash of the header, the header contains the id of
its parent, and the node applies a block only on top of its parent. So the one answer in
step 2 fixes the whole chain below it, and blocks read later belong to it even if the
node switches branches meanwhile. The next round notices the switch.

The answer of step 5 looks like this. Amounts are strings, and an output can list the
same token twice.

```json
{"items": [{
  "tx_id": "fe756d21…",
  "inputs": [{"box_id": "77c1…"}],
  "outputs": [{
    "box_id": "8f6e61bc…", "address": "9…", "value": "1000000000",
    "assets": [{"token_id": "20fa2bf2…", "amount": "1"}], "output_index": 0
  }]
}]}
```

### First start and long pauses

- **First start.** Store one block as the first row, reached by the walk of step 3. The
  loop finds deposits in the blocks above it. The client takes a block 720 blocks below
  the tip, or the height that you give: one below the first payment you expect.
- **New addresses.** Save an address before a customer sees it. Payments in blocks that
  were already read are not found later.
- **After a pause** the same round catches up. It needs two requests for each missed block.
  With node and client on one machine, a week of mainnet took about 100 seconds. From
  another machine, the request limit sets the pace.

### Do not use for crediting

- `GET /api/v1/chain/blocks/at-height/{height}` and the lists of blocks and headers. They
  show the best *header* chain, whose newest blocks the node may not have checked yet.
  Above its tip, `at-height` can list only replaced blocks.
- The `confirmations` in the answers. They only compare heights, also for replaced blocks,
  and are one less than the number in step 6.
- Anything from the search index (`/addresses`, `/boxes`, `/transactions/{tx_id}`) and from
  the mempool. The index follows a reorg a moment after the tip, and says `caughtUp` until then.

### Decide before you start

- **Confirmations.** Choose the number by the value at risk. The client uses 30, about
  one hour. For large deposits, use more.
- **Tokens.** Credit only token ids that you support. Every output also holds some ERG.
- **Addresses.** Ergo has no memo field. Give each customer their own address from your
  wallet. Use P2PK addresses, which start with `9` on mainnet: the node shows an output to a
  P2SH address in another form, so it would never match.
- **Collecting deposits.** Move deposits to an address that no customer has, and never pay
  a customer's address directly from a deposit. The client therefore ignores outputs
  of a transaction that spends a deposit. This also covers storage rent: after four years
  a miner may charge a box and create it again at the same address, which is no new money.
- **Other systems.** If balances live elsewhere, copy the `ledger` rows there in order and
  use `entry` to ignore repeats.

### When a credit is taken back

The reorg was deeper than your number of confirmations. The client keeps following the
chain, but credits and payments wait until a person has looked:

1. Find out why. Compare with a second node, and consider more confirmations.
2. If `deposits` has the box again, the payment is in the new chain and is credited again by
   itself. If not, the money may never come: its sender can have spent it elsewhere.
3. If the customer already used the money, the balance is negative. Only you can decide:
   hold the account until the money arrives, claim it, or carry the loss. A payment to that
   customer which is in no block yet can still be [cancelled](#pay-again-or-cancel). Store
   the cancelling transaction now: the client sends only the newest one of a payment.
4. `deposit_client.py deposits.db status` lists the reversals with their entry numbers. Run
   `deposit_client.py deposits.db reviewed ENTRY` with the last one that you looked at.

### When to call a person

| What happens | What the client does |
|---|---|
| The first row is not in the node's chain, or a reorg would undo more than 200 blocks, which the node does not follow with its default [`keep_versions`](configuration.md#node) | Stops and changes nothing. Check the node, its network and the database. |
| A credit is taken back | Follows the chain, but neither credits nor pays |
| A payment is in no block after 100 blocks | Warns and goes on sending it |
| The newest row of `blocks` stays the same for 30 minutes | Repeats the round. Set an alert for this yourself. |

## Send a payment

The node holds no keys. Sign with the wallet daemon or with your own software.

A signed transaction stays valid until one of its inputs is spent in a block. **No error,
timeout or `unknown` status proves that it failed**: another node can still have it. So
never "pay again". Instead:

1. Store the customer's request under your own payment number and take the amount off the
   balance, in one transaction. The same request again changes nothing.
2. Build and sign a transaction, but do not send it. Use only boxes that have enough
   confirmations and are not in `payment_inputs`. Send the change to an address of
   yours that no customer has. The change can be used once this payment has enough
   confirmations, so keep several boxes.
3. Test it with `POST /api/v1/transactions/check`. It must answer `200` and your `tx_id`.
4. Store `tx_id`, the signed bytes and the input ids in one transaction. The first input
   becomes the payment's `guard`.
5. Only now send the stored bytes. Step 7 of the round does this, and repeats it for each
   new tip until one of your `blocks` contains the transaction:

   ```sh
   curl -s http://127.0.0.1:9099/api/v1/transactions/submit \
     -H 'Content-Type: application/octet-stream' --data-binary @signed.bin
   ```

   The answer never decides anything. A transaction that is already in the mempool
   gives `400` with `bad_request`, one that has confirmed gives `unresolved_input`, and a
   node that is busy or still syncing refuses good transactions too.
6. The payment is final when its block has enough confirmations. If a reorg replaces the
   block first, step 4 of the round puts the payment back among those that are sent.

If your service dies before step 4, nobody has seen the transaction: build another one.
After step 4, only the stored bytes are sent.

### Pay again or cancel

To replace a transaction, for example because its fee is too low, sign another one for the
same payment that also **spends the `guard`**, and store it next to the first. Two
transactions that spend one box can never both be in the chain. Keep watching both. The
node takes the second only if it pays a higher fee.

To cancel, do the same with a transaction that pays yourself. Give the customer the money
back only when that one is final.

If the guard itself was spent by a transaction that is not one of this payment, and that one
is final, the payment can never confirm. Only then give the money back and start a new payment.
`GET /api/v1/boxes/{box_id}` shows `spent_by`; check it against a second node.

After you restore an older copy of your database, it lacks the latest payments and
credits. Before you go on, compare it with the transactions of your payment address and with
every system that received `ledger` rows.

### Build and sign

**With the wallet daemon** ([setup](wallet-setup.md)):
`POST /api/v1/wallet/transactions/build` with
`"inputs": {"type": "auto", "minConfirmations": 30, "excludeBoxIds": [...]}` returns
`unsignedTransaction` and `inputsSelected`. `POST /api/v1/wallet/transactions/sign` returns
the signed bytes and `txId`. Do not use the calls that also send, such as
`/wallet/payment/send`: if their answer is lost, you do not know what was sent.

**With your own signer:** an Ergo SDK such as [Fleet](https://github.com/fleet-sdk/fleet) or
[sigma-rust](https://github.com/ergoplatform/sigma-rust) builds and signs.
`GET /api/v1/boxes/unspent/by-address/{address}` lists your boxes. This use of the index is
safe: a wrong answer can only give a transaction that no block accepts. The node's own
builder, `POST /api/v1/transactions/build`, always answers `503`.

`GET /api/v1/transactions/fee-estimate?target_blocks=3&tx_size_bytes=400` returns
`recommended_fee`.

## Look things up for people

These answers need the index. Use them for display and support, not to credit or to decide
about a payment.

| Request | Returns |
|---|---|
| `GET /api/v1/addresses/{address}/balance` | `confirmed`, and `unconfirmed` for what the mempool would add |
| `GET /api/v1/addresses/{address}/transactions?sort=asc` | Transactions, oldest first. With the default order, a new one moves the others between pages. |
| `GET /api/v1/transactions/{tx_id}/status` | `pending`, `confirmed` with `inclusion_height` and `header_id`, or `unknown` |

`GET /api/v1/light/membership-proof?header_id=…&tx_id=…` returns a Merkle proof that a block
contains a transaction. It does not prove that the block is in the applied chain.

## Get events instead of polling

`GET /api/v1/ws` is a WebSocket. Use it to start a round at once instead of after a few
seconds. Messages can be lost, so the round above stays the only source of truth.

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

- Run two nodes. Follow the second one with its own copy of the client and its own
  database, and compare the two ledgers. If they differ for longer than a few blocks,
  stop withdrawals until you understand it.
- Install the [alert rules](metrics.md).
- Back up as described in [operating the node](operating.md#data-directory-layout-and-backup).
- Read [known limitations](compatibility.md#known-limitations). In particular,
  `GET /api/v1/tokens`, `GET /api/v1/voting/candidate` and
  `POST /api/v1/transactions/build` always answer `503`.
