# Miner candidate inspection and local accounting

The Mining page includes an operator-authenticated **Candidate contents** panel.
It inspects the exact work ID (`msg`) and publish sequence the miner received,
including recently superseded templates while the node retains them.

The report lists transactions in block order with their origin, fee, measured
validation cost, serialized size, inputs, outputs, scripts, token amounts and
canonical signed bytes. An export button saves the same frozen JSON report.
Exclusions name the transactions the build considered and left out, with the
reason. A reason starting with `required_` marks a block-policy requirement
that this template does not satisfy; the panel lists those first and work is
published without them (see [miner-block-policy.md](miner-block-policy.md)).

Mempool admission checks scripts against a predicted next block that uses the
generator point as miner key, the tip timestamp plus one and no votes; a
candidate uses this node's key, the clock and its votes. A transaction whose
script reads those values can pass admission and fail every candidate. The
builder remembers such a failure: later builds on the same parent leave the
transaction out without validating it again (`consensus_validation_failed`),
and at the next height it is tried after the other public transactions, with
the public transactions that depend on it (required and private transactions
keep their place). After it has failed at three heights with no pass in
between, the node evicts it and its descendants from the mempool and does not
fetch its ID from peers again while the invalidation cache holds it. A
transaction submitted directly through the API still goes through admission.

Block assembly applies the mempool's local script policy: a transaction whose
script goes over a limit of that policy under the candidate context is left out
as `script_policy`. Ordinary scripts stay far below these limits. The same goes
for a proof longer than its check reads. It can still
be valid in a block, so it is not a suspect; otherwise the
builder treats it like a failure: later builds on the same parent leave it out
without validating it again, it is tried after the other public transactions at
the next height, and it counts towards the eviction after three heights.

Some transactions that use a box created in the candidate wait for the next
block. They are reported as `parent_unconfirmed`, are not suspects, and are
considered again once the box is in the chain.

A transaction that the output policy of the mempool declines is left out as
`output_policy`, and one that cannot be put into a block as it is as
`serialized_form`, also when it was requested or submitted privately. It is not
a suspect.

Before work is published, the whole block is read back from its own serialized
sections and judged by block validation. If that fails, the node logs an
error, leaves out the transaction at fault (`assembled_block_refused`) or the
storage-rent claim, fee collection or emission transaction, and builds again.
The check costs about as much as validating the block. A mined block is
announced to peers once this node has applied it.

Each validation is limited to the cost the candidate can still accept; a
transaction stopped by that limit is reported as `cost_budget` and is not a
suspect. A stop the admission cost did not predict (the admission cost fit what
remained) puts the transaction after the other public transactions at the next
height, as does a stop in an otherwise empty candidate with no storage-rent
claim or prioritized transactions in it. A stop the admission cost did not
predict counts towards eviction like a failure when it comes at a remaining
cost of at least `[mempool] max_tx_cost`: the transaction needs more under the
candidate context than the mempool accepts for one transaction.

Consensus failures and stops the admission cost did not predict share a budget
of one maximum block cost per build. The budget is checked before each
validation, so a build can go over it by at most one transaction's validation,
which is limited to the cost the candidate can still accept. Once it is spent,
the transactions that still need script validation are left for a later build
(`failed_work_budget`),
and the node schedules another build on the same parent under the usual
candidate refresh interval. Later builds on the same parent skip the remembered
results and reach further down the order. A build that could remember none of
its new results (the memory holds 4,096 per parent, after dropping transactions
that left the pool) does not schedule another build. Stops the admission cost
predicted have a budget of their own of one maximum block cost, checked the
same way; beyond it, transactions whose admission cost exceeds what remains are
reported as
`cost_budget` without validation, while those whose admission cost fits are
still validated. The admission cost can be higher than the cost under the
candidate context, so the node schedules another build for those too, on the
same terms.
Requested transactions are always validated. In a requested build under this
node's reward key, a requested transaction that passes counts as a pass: its
failure count is cleared and a queued eviction is withdrawn. Requested builds
under a reward key other than this node's do not read or change the remembered
results.

Header votes and extension fields show the commitments actually present in that
template. All ERG and token quantities in the inspection API are decimal strings;
browser clients must keep them as strings or use `BigInt`.

Miner proceeds distinguish emission, collected transaction fees and storage rent,
with the actual payout boxes and their spendable heights. Since EIP-27 an emission
reward box also holds re-emission tokens, and the spend that unlocks it must pay
1 nanoERG per token to the re-emission contract. The report shows the reward box
value, that obligation and the emission kept; only the kept emission counts in the
totals and the submission history, and re-emission tokens are never reported as
received. Rent collection can
produce several payout boxes; the report includes every miner payout and excludes
recreated owner outputs, even when their owner is also the miner. Tokens held in
recreated boxes are not miner income. Recovered and burned token amounts come from
the final claim's input/output difference, after selection and trimming.

Storage-rent self-claims pause automatically when the indexer trails the
candidate's parent by more than two blocks, avoiding stale-index scans while
allowing normal one- or two-block apply lag; they resume on the next build within
that margin, with one WARN on pause and one INFO on resume.
`GET /api/v1/mining/status` reports the latest worker observation in
`rent_self_claim`: `active`, `paused_indexer_behind` (with `indexed_height` and
parent `chain_height`), or `disabled`, under its `state` field; a disabled claim
setting or zero claim cap reports disabled.

The storage-rent scan count is the bounded set resolved for that build, rather
than the whole eligible backlog. It includes overdue boxes. Actual selected inputs,
recreation/consumption branches, collected ERG and token-preservation deferrals are
shown separately. `/blockchain/storageRent/eligibleAt/{height}` can inspect the
index's wider eligibility view; it is a separate live/indexed read and must not be
presented as the frozen candidate inventory. Upcoming rent on Overview measures
newly maturing boxes and serves a different purpose.

## Operator endpoints

Send the configured `api_key` header to all inventory and history endpoints:

- `GET /api/v1/mining/candidate-details?msg=<64-hex>&template_seq=<sequence>`
  matches both selectors against one retained template. Omitting both selects
  current offered work. An evicted or mismatched historical selector returns 404
  with reason `template_not_found`; missing current work returns 503 with
  `candidate_unavailable`. Both use the v1 error envelope. Status distinguishes
  `current`, `superseded`, `stale_parent` and `withdrawn`.
- `GET /api/v1/mining/history` returns the retained templates (the newest 16,
  plus older ones still inside `[mining] template_retention_ms`) and at most 128
  local solution outcomes. Template retention resets on restart. A solution for
  a template that has aged out is recorded as `expired`.
- `GET /api/v1/mining/status` is public and reports real current-template age,
  height, work ID and sequence without transaction or wallet contents. With mining
  enabled its `synced` flag is the mining-started latch, matching the candidate
  serve gate.

An `initial` template is the first emission-only publish after a new parent; its
`enriched` refresh includes selected private/public transactions and rent. The
published timestamp comes from the cache, rather than browser observation time.

## Submission history

The node atomically persists bounded local mining outcomes in
`<data_dir>/mining-history.json` with owner-only permissions. Applied-block entries
retain the candidate's actual emission, fees, rent and received tokens, so later
cache eviction and restarts do not erase that accounting. Retrying an accepted
submission for the same block does not duplicate its proceeds.

The history endpoint checks accepted block IDs against **the applied full-block
chain**, with the tip and requested heights taken from one committed database
snapshot. Each accepted entry reports canonical membership and confirmations;
reorged blocks remain visible as orphaned, with their original proceeds. A missing
chain-reader capability or unavailable height yields an unknown status, not proof
of canonical membership. This is a bounded local ledger, not an all-time wallet
balance or a complete record of blocks found by other nodes using the same key.

A history-write failure does not invalidate an already applied block. The endpoint
reports `journal_error` and retains the observation in memory for the operator to
inspect. An unreadable or invalid journal does not stop the node: it is moved aside
as `mining-history.json.corrupt-<unix ms>`, a new history starts, and
`journal_error` names where the old file went for as long as the node runs. If it
cannot be moved, that run keeps history in memory only rather than overwrite it.

Candidate inventories and signed private transaction bytes remain behind the
operator gate. Public status and public mempool/explorer endpoints do not publish
those contents before a block containing them is announced.
