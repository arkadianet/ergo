# Checking a transaction

`POST /api/v1/transactions/check` tells the author of a transaction or of a
contract why the transaction fails. It lists everything that is wrong, not
only the first thing, and for a script that is false it names the conditions
that are false, with their values. Nothing is sent to the network and nothing
is kept. No key is needed, unless `[api.script]
require_api_key = true` is set.

```sh
curl -s http://127.0.0.1:9099/api/v1/transactions/check -d @transaction.json
```

The node needs its UTXO set for this; a digest node answers `409`.

## What to send

One transaction, in one of these forms:

- The JSON that `GET /blocks/{id}/transactions` returns, or that wallets and
  libraries produce. `id`, `size` and the fields explorers add are ignored.
  Amounts are numbers or strings.
- An EIP-12 transaction, whose inputs carry the data of their boxes. When all
  of `value`, `ergoTree`, `creationHeight`, `transactionId` and `index` are
  there, a box that the node does not know can still have its script checked.
- `{"bytes": "<hex>"}`, the serialized transaction.

If no input has a proof, the transaction is taken as unsigned: the scripts are
evaluated, and the signatures are not checked. The answer then has
`"signed": false`, and `valid` means "valid once signed".

| Query parameter | Meaning |
| --- | --- |
| `mempool=false` | Leave the pool out: outputs of pool transactions are unknown, and inputs that the pool spends are free. |
| `signed=true` | Check the proofs even if there are none. |
| `signed=false` | Do not check the proofs that are there. |

A body that is no transaction gives `400`, and `error.detail` names the place:

```text
outputs[2].assets[0].tokenId: 63 characters, expected 64
```

A field that is unknown does not stop the check. It is named in `notes`, so a
misspelt `assets` does not go unseen.

## What comes back

Status `200` for every transaction that could be read, valid or not.

| Field | Meaning |
| --- | --- |
| `valid` | Whether the next block could hold the transaction. `null`: a limit of the check came first. |
| `tx_id`, `size_bytes`, `fee`, `height` | The transaction id, its bytes, the fee in nanoERG, and the height it was checked for. |
| `cost`, `cost_limit` | Block cost units, and the most a block may cost. `cost` is `null` when a script did not run to its end. |
| `balance` | ERG and each token (`token_id`): in, out, minted, burned. `complete` is `false` when an input box is not known. |
| `inputs` | For each input: box id, value, where the box was found, and a status. `needs` is what has to be proven. |
| `problems` | The rules of the network that are broken. |
| `pool` | What this node's own pool declines. None of it makes the transaction invalid. |
| `notes` | Remarks that are no problems. |
| `truncated` | `true`: a list was cut, and there are more problems, inputs or tokens than it has. `valid` does not depend on it. |

A problem has a stable `code`, the number of the `input`, `data_input` or
`output` it is about, one sentence in `message`, and the numbers in `details`.

| Code | About |
| --- | --- |
| `input_missing`, `data_input_missing` | The box is not in the UTXO set. With the extra index: which transaction spent it, and at which height. |
| `script_false`, `script_error` | The script is false, or an operation in it failed. |
| `proof_missing`, `proof_wrong` | The script needs a signature that is not there or does not fit. |
| `storage_rent_refused`, `duplicate_rent_output` | A storage rent claim that does not carry the box on as it must. |
| `erg_not_balanced`, `token_not_balanced` | Inputs and outputs differ, and by how much. |
| `value_below_minimum`, `value_too_high`, `token_amount_not_positive`, `token_amount_too_high`, `too_many_tokens` | An amount in an output. |
| `creation_height_too_high`, `creation_height_too_low` | The creation height of an output. |
| `box_too_large`, `script_too_large`, `too_large`, `too_many`, `cost_limit` | Size and cost. |
| `no_inputs`, `no_outputs`, `duplicate_input`, `duplicate_data_inputs` | The shape of the transaction. |
| `register_not_writable`, `output_not_readable`, `not_readable`, `reemission_rules`, `rule_broken` | Other rules; the message has the details. |

In `pool.problems`: `fee_too_low`, `too_large_for_pool`,
`too_costly_for_pool`, `spent_in_pool` (with the transaction that spends the
box), `already_in_pool`, `storage_rent_policy`, `reemission_policy`,
`script_policy`, `output_policy`, `serialized_form` and `pool_disabled`.

## Example 1: a contract that is false

The box belongs to this contract, and the seller's script is in `R4`:

```scala
{
  val seller = SELF.R4[Coll[Byte]].get
  val paid = OUTPUTS(0).propositionBytes == seller && OUTPUTS(0).value >= 5000000L
  sigmaProp(paid || HEIGHT > 2000000)
}
```

The transaction pays 4,000,000 nanoERG in output 0. The answer, shortened:

```json
{
  "valid": false,
  "height": 1900000,
  "cost": 12329,
  "inputs": [{ "index": 0, "source": "utxo", "value": "1000000000", "status": "script_false" }],
  "problems": [
    {
      "code": "script_false",
      "input": 0,
      "message": "The script of input 0 is false: OUTPUTS(0).value >= 5000000: 4000000 (and 1 more).",
      "explanation": {
        "available": true,
        "conditions": [
          {
            "text": "OUTPUTS(0).value >= 5000000: 4000000",
            "condition": "OUTPUTS(0).value >= 5000000",
            "values": [{ "expression": "OUTPUTS(0).value", "value": "4000000" }],
            "path": ["alternative 1 of 2"]
          },
          {
            "text": "HEIGHT > 2000000: 1900000",
            "condition": "HEIGHT > 2000000",
            "values": [{ "expression": "HEIGHT", "value": "1900000" }],
            "path": ["alternative 2 of 2"]
          }
        ]
      }
    }
  ]
}
```

The script of the seller is right, so it is not listed. The two conditions are
alternatives of the `||`: one of them has to become true. Conditions without
an `alternative` in their `path` all have to.

## Example 2: several problems at once

An unsigned transaction with two inputs. Another transaction spent the first
box already, and the outputs do not add up. The body has the data of the first
box, so its script could be evaluated all the same. Shortened:

```json
{
  "valid": false,
  "signed": false,
  "inputs": [
    { "index": 0, "source": "request", "status": "missing" },
    { "index": 1, "source": "utxo", "status": "needs_signature", "needs": "proveDlog(0279be66…)" }
  ],
  "problems": [
    {
      "code": "input_missing",
      "input": 0,
      "message": "Input 0 spends box d111c4f8…, which transaction abababab… spent at height 1899990.",
      "details": { "spent_by": "abababab…", "spent_at_height": 1899990 }
    },
    {
      "code": "value_below_minimum",
      "output": 2,
      "message": "Output 2 has 10000 nanoERG; a box of its size needs at least 29520.",
      "details": { "value": "10000", "minimum": "29520", "short_by": "19520" }
    },
    {
      "code": "erg_not_balanced",
      "message": "The outputs hold 999990000 nanoERG less than the inputs (1000010000 against 2000000000); the miner's fee is an output too.",
      "details": { "in": "2000000000", "out": "1000010000", "unspent": "999990000" }
    },
    {
      "code": "token_not_balanced",
      "message": "The outputs hold 6 of token 09090909…, the inputs only 5.",
      "details": { "in": "5", "out": "6", "missing": "1" }
    }
  ]
}
```

## Example 3: valid, but not for this pool

An unsigned transaction with a fee of 500,000 nanoERG, on a node that asks for
1,000,000. Shortened:

```json
{
  "valid": true,
  "signed": false,
  "fee": "500000",
  "inputs": [{ "index": 0, "status": "needs_signature", "needs": "proveDlog(0279be66…)" }],
  "problems": [],
  "pool": {
    "accepted": false,
    "problems": [
      {
        "code": "fee_too_low",
        "message": "Valid in a block, but this node's pool declines it because it pays a fee of 500000 nanoERG, less than 1000000.",
        "details": { "fee": "500000", "minimum": "1000000" }
      }
    ]
  },
  "notes": ["No input has a proof, so the transaction was taken as unsigned: …"]
}
```

`pool.accepted` is `null` when the answer is open: the transaction still has
to be signed, it competes with a pool transaction for a box, or the pool is
full and takes it only if it pays more than another one there.

## How conditions are found

The verdict comes from the node's validation. The check keeps the result of
a failing input, including the proposition a missing or wrong proof must
prove. With the remaining budget it follows the false parts of the script
down to the smallest ones through `&&`, `||`, `allOf`, `anyOf`, `atLeast`, `if`, `forall`,
`exists`, functions and `val`s, and through code that the script loads with
`executeFromVar`. When an operation fails, it names that operation:

```text
SELF.R4[Long].get: register R4 of SELF is not set
SELF.R5[Long]: register R5 of SELF holds Coll[Byte], the script reads Long
OUTPUTS(1).tokens(0): there is no element 0, the collection is empty
```

What to know when you read it:

- A compiled script has no names. A long `val` appears as `v7`, and `values`
  says what it stands for. The parameter of a lambda appears as `x7`.
- A `&&` stops at its first false side. The other side is listed as well if it
  is false too.
- For a missing or wrong signature the conditions are those of the other ways
  to spend the box, and `note` says so.
- A `fold`, or a list of conditions that the script computes, is one condition
  with its value. The search does not look into it unless an operation fails.
- Scripts need all boxes of the transaction. If one is unknown and the request
  does not bring its data, no script is evaluated, and `notes` says so.

When the cost budget runs out during this search, a false script or an
evaluation error can still be shown for the whole script. In that case
`note` says so. The check does not guess which branch failed.

If `explanation.available` is `false`, the script fails, but its condition
could not be named; `note` has the reason.

## Limits

The check shares its cost and memory limits (`max_cost` and `max_eval_bytes`
in [`[api.script]`](configuration.md#apiscript)), its worker slots and its rate limit
with `/api/v1/script/*`. All scripts evaluated for one answer draw on one
budget, explanations included. If the cost or memory limit stops evaluation,
`valid` is `null` unless a network-rule violation already establishes that the
transaction is invalid. In that case `valid` stays `false`. A transaction may
have 512 KiB. Boxes and scripts are only checked up to the size that this
node's pool takes. Of a transaction larger than a block
only that is said. At most 8 inputs are explained, with 12 conditions each.

The answer has a largest size, 256 KiB. `problems` has at most 20 problems of
one kind and about 100 in all, but always the first of every kind. `inputs` has
the first 100 inputs, and `balance.tokens` 100 tokens, first those that change.
A text longer than 1,000 bytes ends in `…`. When anything is left out of a list,
`truncated` is `true`.
