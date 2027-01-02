# Draft EIP — Negotiated P2P extensions for Ergo peers

| Field | Value |
| --- | --- |
| Status | Draft for implementation review |
| Category | Networking |
| Registry requests | PeerFeature 120 and MessageCode 120, separately |
| Activation | Per connection, by mutual opt-in |
| Consensus impact | None |

## Abstract

Two Ergo peers can agree on any subset of these capabilities in one
`PeerSpec` feature. The first three pairs add **16 bytes** together.
The first four add **18 bytes**, including the feature ID and length.
Each additional pair adds two bytes while the length fits one octet.
A single Scorex message code carries the agreed messages.

| Pair (decimal) | Purpose | Payload bytes, including pair |
| --- | --- | ---: |
| (1, 1) | One Zstd-compressed bulk section reply | 7–2,048,575 before Zstd validity checks |
| (2, 1) | Tagged section request | 41–12,810 |
| (2, 1) | Decline specific positions, with reasons | 8–107 |
| (3, 1) | Anchored history ranges | 78 |
| (4, 1) | Request contiguous headers | 41 |
| (4, 1) | Plain header page | 9–400,409 |
| (4, 1) | Zstd header page | 12–400,408 before Zstd validity checks |
| (7, 1) | GetBoxProof or GetTxProof | 72–296 |
| (7, 1) | BoxProof | 8–131,079 |
| (7, 1) | TxProof | 9–4,240 |
| (7, 1) | Unavailable | 7 |
| (8, 1) | GetAddrV2 / AddrV2 | 7 / 8–1,160 |
| (9, 1) | Ping / Pong | 11 |
| (10, 1) | FeeFilter | 10 |
| (11, 1) | GetMempool / Mempool | 20 / 8–131,072 |

A digest verifier needs the AD proof for block *h*. A UTXO archive may
have the transactions and extension but retain proofs only for recent
blocks. A range hint lets the downloader choose a different proof supplier
up front. If the archive has already swept the proof, a decline lets the
downloader retry that one item immediately. A successful bulk reply can
use compression independently of both features.

No change is required to block or transaction serialization, modifier IDs,
validation, chain selection, storage layout or snapshot verification.
An implementation may continue using standard requests and replies on
every connection. Silence still requires a timeout.

## Common wire contract

The words MUST, MUST NOT, SHOULD and MAY indicate requirements,
prohibitions, recommendations and options. Numbers are decimal unless
prefixed by `0x` or inside a hex vector. `u8` is one unsigned octet.
`u16` is a two-byte unsigned big-endian integer. `u32` and `i32` are
four-byte big-endian unsigned and signed integers.
`id[32]` is the usual 32 raw Ergo ID bytes in wire order. `|` denotes
concatenation. `VLQ` is Scorex unsigned base-128, least significant group
first, high bit set on every nonfinal octet. Emit the shortest encoding.
For example, 127, 128 and 400 encode as `7f`, `80 01` and `90 03`.

### PeerFeature 120 (0x78)

Use one feature in the existing, unframed handshake's `PeerSpec`.

```text
78 | bodyLength:VLQ UShort | body[bodyLength]
body = 45 52 47 4f 2d 45 58 | 01 | (extensionId:u8 | version:u8) × k
```

The first seven bytes spell ASCII `ERGO-EX`. The next byte is the list
revision, independent of the versions in the pairs. There is no pair
count. The length is exactly `8 + 2k`, with `1 ≤ k ≤ 255`. IDs and
versions MUST be nonzero. IDs MUST increase strictly in unsigned order,
including unknown IDs. Advertise at most one version per ID. Omit the
feature when no capability is enabled. Preserve the outer limit of 127
features and the 8,096-byte handshake limit. Heights and per-peer state
never appear in this feature.

Count raw occurrences of feature 120 before discarding any parser failures.
A duplicate feature, bad tag, unsupported revision, empty or odd pair list,
zero field, duplicate ID or incorrect ordering disables **all** pairs for
that connection. Invalid outer handshakes follow existing framing rules.
Ignore well-formed unknown pairs.

After both handshakes, intersect the exact pairs actually sent and
received on **this socket**. Only a pair in that intersection authorizes
either direction of that pair. A peer advertising version 2 of an ID has
made no offer of version 1. No probing, inference from agent/version strings,
or use of offers learned from `Peers` gossip or cached addresses is allowed.
Discard all agreement, tags and hints on disconnect. Fence queued messages
and timers by the connection instance, even on reconnect to the same address.

### MessageCode 120 (0x78)

Use the ordinary nonempty Scorex frame. The payload length excludes the
13 bytes of framing. The checksum is the first four bytes of BLAKE2b with
a 32-byte output, over the complete on-wire payload.

```text
networkMagic[4] | 78 | payloadLength:i32 | checksum[4] | payload
payload = extensionId:u8 | version:u8 | body
```

Reject negative lengths, payloads too short for the pair, and declarations
above the largest negotiated cap at the header. Inspect a bounded prefix
(pair and, for IDs 2, 4, 7, 8, 9 and 11, operation) to enforce the tighter cap before
a large allocation. Close a connection that sends 120 without agreement or uses
an unnegotiated pair, without a misbehavior penalty for that mismatch.
Verify the frame checksum before dispatch or decompression. Reject
malformed negotiated messages as protocol errors. Use checked arithmetic,
bound counts before allocating, consume each extension body exactly and
never unwrap nested envelopes. Only (1, 1) and operation 2 of (4, 1)
permit decompression.

The ordinary message set stays valid throughout. In particular,
`RequestModifier` 22 and `Modifier` 33 remain available regardless of
negotiation. A peer without an offer, including Scala 6.0.9, receives no
code 120. A peer offering only (1, 1) continues to issue and receive 22
and may exchange plain or compressed eligible replies.

## (1, 1) Zstd bulk replies

```text
01 01 | originalLength:u32 | zstdFrame
```

The uncompressed bytes are exactly one ordinary code-33 **payload**,
without a Scorex header or checksum. Its existing form is

```text
modifierType:u8 | count:VLQ UInt | (id[32] | size:VLQ UInt | object[size]) × count
```

* Only BlockTransactions (102) and Extension (108) qualify, with 2–400
  entries and `4,096 ≤ originalLength ≤ 2,048,576`.
* Let `L` be the entire encoded payload length, including the six-byte
  prefix. Require `L < originalLength ≤ max(65,536, 128 × L)`.
* Encode one ordinary Zstd frame without a dictionary. Level 1 is
  recommended. Require a content checksum, explicit content size equal
  to `originalLength`, dictionary ID zero and a window no larger than
  2,048,576 bytes. Reject skippable frames, concatenation, trailing bytes,
  checksum failure, and any difference in actual output length.
* Reserve input and output capacity before decoding. Restore the original
  bytes and apply the ordinary 33 parser, sender and typed-ID ownership,
  byte accounting and section verification. A valid checksum grants no
  delivery credit by itself.

Sending plain 33 is always permitted, including when encoding would cost
more than it saves. A decoder-only implementation can advertise this pair
and always send plain replies. This pair changes no request format.

## (2, 1) Tagged section requests and explicit declines

A tag binds a negative reply to a particular request. The same ID may
have been assigned to that peer several times by the time a delayed
negative reply arrives.

### Operation 0 — Get sections

```text
02 01 00 | tag:u32 | modifierType:u8 | n:VLQ UInt | id[32] × n
```

Use this in place of one 22. The suffix after the tag is the ordinary
typed ID list, restricted to one of 102, 104 (ADProofs) or 108. Require
1–400 distinct IDs, a shortest-form count and exactly `32n` ID bytes.
Tags are nonzero, strictly increasing in wire order per direction on
this connection. They need not be consecutive. Never wrap or reuse.
Use 22 if tags or tracking capacity run out. A receiver remembers the
greatest valid incoming tag and ignores repeats and lower tags before
doing any lookup.

Apply the same serving eligibility, pruning, lookup, queue and byte
limits as for 22. Return hits in zero or more ordinary 33 replies, each
eligible for (1, 1) only by separate agreement. A positive reply still
identifies its objects by type and ID. It carries no tag.

### Operation 1 — Decline

```text
02 01 01 | tag:u32 | reasons[ceil(n / 4)]
```

The sender SHOULD promptly report skipped items in at most one decline
per request. The original request supplies `n`. For zero-based position
`i`, use `(reasons[i / 4] >> (2 × (i % 4))) & 3` with integer division
and an unsigned shift. The first ID occupies the low two bits.

| Value | Meaning |
| ---: | --- |
| 0 | No decline for this position. No delivery promise. |
| 1 | `NotFound` — no servable object was found, including unknown history or a proof never retained. |
| 2 | `Pruned` — the serving policy is known to exclude this object. |
| 3 | `Busy` — cannot serve now, including queue, size, work or read limits. |

Unused high bits of the last byte MUST be zero. At least one position
MUST be nonzero. Never decline an item selected for a positive reply to
this request. No all-hit acknowledgment or end marker exists. An
unexamined suffix can be marked `Busy` without more reads. The sender
may omit the decline under pressure. The receiver MUST tolerate either
ordering of hits and declines.

### Matching and retry

1. Retain the original order and a local assignment identity per position.
   Check the socket, tag, exact mask length and padding before acting.
   Ignore unknown, duplicate and retired replies within rate limits.
   Consume the decline opportunity once. Reclaim positions as requests
   settle, move, expire or disconnect.
2. Only a nonzero position that still matches that sender's outstanding
   request can release its wait. A secondary supplier cannot cancel the
   primary or another hedge. A previous assignment cannot cancel a new
   one. Suppress obsolete timeout events. Preserve bounded acceptance of
   late positives and normal duplicate handling. Valid data wins.
3. Retry a declined primary promptly on an eligible alternative. Coalesce
   requests, respect existing in-flight and hedge limits, and back off
   when no alternative is available. Keep ordinary timeout recovery for
   silence. Count only positive deliveries as successes. An honest decline
   incurs no non-delivery penalty. It has no effect on block validity or global
   availability. Reasons are advisory.

## (3, 1) History ranges

Send a one-way hint after agreement, with no query or acknowledgment.

```text
03 01 | anchorHeight:u32 | anchorHeaderId[32] | (low:u32 | high:u32) × 5
```

Offsets are zero-based within the 78-byte payload.

| Bytes | Meaning |
| --- | --- |
| 0–1 | Pair `03 01` |
| 2–5 | Anchor height |
| 6–37 | Header ID on the sender's selected chain at that height |
| 38–45 | Headers (101) |
| 46–53 | BlockTransactions (102) |
| 54–61 | ADProofs (104) |
| 62–69 | Extension (108) |
| 70–77 | UTXO snapshots at eligible snapshot heights |

Require `1 ≤ anchorHeight ≤ 2^31 − 1`. Each interval is inclusive and
MUST satisfy `1 ≤ low ≤ high ≤ anchorHeight`, except for exactly two
sentinels. `(0,0)` means unknown and `(0,1)` means no service. Any other
invalid interval invalidates the entire update. Heights above the anchor
carry no information.

Report a conservative contiguous interval per type on the anchored
branch. Use a dense run for sparse headers, the applied and actually
servable interval for bodies, and the independent proof interval for
ADProofs. A node bootstrapped at height *s* may have bodies only from
*s + 1*. A snapshot interval describes expected manifest and chunk
service at the network's snapshot heights in that interval. A single
available snapshot can use `[s,s]`. Snapshot discovery (76–77), manifest
and chunk requests (78–81), quorum, state-root binding, ownership and
verification remain unchanged. A hint cannot supply a vote.

Keep only the latest record per live socket. Rate-limit before looking
up an anchor. Give the hint **no scheduling weight** until the local
selected header at that height has the same ID. Never fetch headers to
satisfy a hint. Discard a conflicting record, recheck after chain changes
and expire stale records. Senders SHOULD coalesce changes and send at most
once per 30 seconds, with a refresh around 120 seconds. Receivers SHOULD
expire records after 180 seconds. Loss of a hint restores ordinary
selection.

Use coverage per type and height alongside demonstrated performance,
capacity and peer diversity. Prefer suppliers likely to have that item,
including peers retaining only a suffix. Allow work on legacy peers and
fallback if all hints are negative or unreliable. A range can contain
holes, a fork can diverge and a pruning boundary can move. Lookups decide
what can actually be served. Never forward hints or use them for chain
selection, local pruning, validation or peer height votes.

## (4, 1) Contiguous header pages

A node with a validated tip can ask for its direct successors. One
request and one reply replace the sequence SyncInfo (65), Inv (55),
RequestModifier (22), Modifier (33) for a page. This saves one round
trip and omits repeated IDs. Use ordinary sync for discovery, forks,
gaps and recovery. This pair is independent of (1, 1). A peer offering
(4, 1) MUST accept both plain and Zstd pages and MAY always send plain.

### Operation 0 — Get headers

```text
04 01 00 | tag:u32 | afterHeaderId[32] | limit:u16
```

The request is exactly 41 payload bytes. Require `1 ≤ limit ≤ 400`.
Follow the nonzero, strictly increasing tag rules from (2, 1), with
independent counters per pair, direction and connection. Ignore repeats
and lower tags before looking up the anchor. Store the requested anchor,
limit and deadline against the live socket and tag. The request owns
one page even though the successor IDs are still unknown.

Use a locally validated selected-chain header as the exclusive anchor.
A height claim, a history range and an unvalidated future ID cannot
establish this anchor. The supplier MUST reserve work for the entire
limit before looking it up. Verify the anchor is on the selected chain,
then walk its immediate successors oldest first in a consistent view.
Stop at the limit, the tip, a missing or oversized header, a gap, a
change of branch or a resource limit. Never skip a height. An unknown
or off-chain anchor can return an empty page. Allow silence under load.

### Operations 1 and 2 — One reply

```text
page = n:u16 | (length:u16 | header[length]) × n
04 01 01 | tag:u32 | page
04 01 02 | tag:u32 | originalLength:u32 | zstdFrame
```

Echo the request tag. Require `0 ≤ n ≤ limit`. Each length is 1–999
bytes. Use canonical full serialized Ergo headers, including PoW.
The plain payload is 9–400,409 bytes. An empty plain page is a
valid response. It makes no claim about chain height.

Operation 2 compresses exactly `page`, beginning with the two-byte
count. Let `L` be the entire compressed payload length including its
11-byte prefix. Enforce all of the following.

* `2 ≤ originalLength ≤ 2 + 1,001 × limit ≤ 400,402`.
* `L < 7 + originalLength`, so `L ≤ 400,408`. Also require
  `originalLength ≤ max(65,536, 128 × L)`.
* Apply the single-frame Zstd requirements of (1, 1) with a maximum
  window of 400,402 bytes and an explicit content size equal to
  `originalLength`. Use the above size and savings rules for this pair.
  Reject missing checksums, dictionaries, trailing bytes, concatenated
  frames and mismatched output lengths.

### Admission and continuation

1. Check the frame and the live socket, pair and tag. Ignore unmatched
   replies within rate limits. Retire a matched request once, including
   on failure. Discard a page whose anchor has gone stale. Enforce the
   live limit and reserve decoded memory and validation work before
   decompressing. Never give an unsolicited page delivery credit.
2. Require exact consumption of the page and each header. Re-encode
   each header and require byte equality. Derive IDs locally. Starting
   at the anchor, check each parent ID and consecutive height and reject
   duplicate IDs before expensive work. Reject the entire page on a
   structural error.
3. Parallel PoW prevalidation is permitted. Apply results in wire order
   using ordinary difficulty, timestamp, checkpoint, score, fork choice
   and persistence rules. Stop at the first failure. Keep only the
   validated prefix. Never enqueue the remainder as orphans or choose a
   chain by page length. Settle racing legacy deliveries only for
   validated IDs.
4. Continue from the validated selected tip after a full page. Use
   standard sync on an empty page, mismatch or timeout. A short page
   can be followed by standard sync to check for a fork or tip.
   Keep independent suppliers available while waiting.

A suggested policy caps requests at one per socket and eight globally,
avoids duplicate anchors and uses a three-second deadline. Bound queued
replies separately, including pages being compressed and written.
Charge original page bytes, limit lookup work per peer and globally,
and reserve validation work across peers even for pages that turn out
to be invalid. The snapshot chunk exception never applies.

## (7, 1) On-demand authenticated proofs

IDs 5 and 6 are left open for separate proposals. The client chooses
an independently validated header and retains its ID, the ordered keys
and the request kind on the socket until a short deadline. Tags are
nonzero and strictly increasing across both request kinds on each
connection in each direction. Do not wrap. Ignore replays and responses
without a matching live request. Never infer absence from a timeout.

```text
GetBoxProof = 07 01 00 | tag:u32 | headerId[32] | count:u8 | boxId[32] × count
BoxProof    = 07 01 01 | tag:u32 | proof[remaining]
GetTxProof  = 07 01 02 | tag:u32 | headerId[32] | count:u8 | txId[32] × count
TxProof     = 07 01 03 | tag:u32 | count:u8 | branch × count
branch      = depth:u8 | step × depth
step        = 00 | right[32]   OR   01 | left[32]   OR   02
Unavailable = 07 01 04 | tag:u32
```

Request 1–8 distinct IDs. Exclude all-zero and all-FF box IDs, the
AVL+ boundary sentinels. Reply once with the same tag, in request order.
Use Unavailable when the header, state or section cannot be served or
the proof would exceed a limit. Overloaded peers MAY drop requests.
A mismatched kind, count or invalid witness invalidates the entire reply.
A client MUST use its original header for verification. These requests
disclose the queried IDs and their grouping to the supplier.

### Box lookups

Use the standard Ergo AVL+ batch proof of exactly these read-only
lookups with 32-byte keys and variable-length values (1–131,072 proof
bytes). The trusted stateRoot consists of a root label and one height
byte. Bound height to 64. Encode the union of the lookup paths as a
postorder tree, left subtree first, with these tokens in hex.

* `03` followed by a 32-byte label stands for a hidden subtree.
* `02` followed by key, next key, value length (u32) and value reveals
  a leaf. Each key is 32 bytes. Omit the key if the preceding leaf in
  the traversal was revealed with no intervening hidden subtree. It
  equals that leaf's next key. Internal nodes do not break this rule.
* `ff`, `00` or `01` joins the two top stack entries with AVL balance
  −1, 0 or +1. The last pushed entry is the right child.
* `04` terminates the single tree. Append one direction bit per
  comparison, in lookup order, least significant bit first, 1 for left.
  Zero-pad only the last partial byte. Reject unused expanded paths,
  surplus bytes, stack errors and lookups entering hidden subtrees.

With H = BLAKE2b-256, the leaf label is H(00 | key | value | next key)
and the internal label is H(01 | balance | left label | right label).
Validate against stateRoot with the standard batch verifier. A matching
leaf supplies the exact serialized box value once, with H(value) equal
to the requested ID. A predecessor proves absence only for a key strictly
between its key and its next key. No separate hit flags or values follow.

### Transaction branches

Each depth is 0–16. Zero conveys **no evidence**, including for a missing
transaction. For positive depths, start with H(00 | txId) and fold each
step from leaf to root. Operation 0 computes H(01 | current | right),
1 computes H(01 | left | current) and 2 computes H(01 | current) with
an empty right sibling. Require equality with transactionsRoot. Even
one transaction in a version 1 block has one such empty-sibling step.
Use the existing block tree in transaction order. For versions committing
to witnesses, append all 31-byte witness IDs after all transaction IDs.

### Serving policy

Reserve queue space, read and CPU budgets before accessing storage.
The reference node opts in with `[peers] proofs = true`. It admits two
batches per socket and four globally per second. It serves box proofs
at its applied tip only, with at most 520 AVL node reads. It checks the
retention floor for transaction proofs, reads at most one section and
parses at most 2 MiB and 32,768 transactions per request. These local
limits imply no retention or storage mode on the wire.

## (8, 1) Extended peer discovery

Keep standard GetPeers (1) and Peers (2) for ordinary IP discovery on
every connection. An independent request can accompany GetPeers on a
negotiated socket. Each reply consumes only its own request allowance.

```text
GetAddrV2 = 08 01 00 | tag:u32
AddrV2    = 08 01 01 | tag:u32 | count:u8 | endpoint × count
endpoint  = network:u8 | size:u8 | address[size] | port:u16
```

The [BIP 155 network identifiers](https://bips.dev/155/) for IP, Tor v3
and I2P keep their meanings. This Ergo encoding uses fixed-width integers,
omits timestamps and service bits, and assigns 128 locally for Reticulum.

| Network | Size | Address | Port |
| --- | ---: | --- | --- |
| 1 | 4 | IPv4 in network order | 1–65,535 |
| 2 | 16 | IPv6 in network order, excluding IPv4-mapped addresses | 1–65,535 |
| 4 | 32 | Tor v3 public key | 1–65,535 |
| 5 | 32 | I2P destination hash | 0 |
| 128 | 16 | Reticulum destination hash | 0 |

Reject unsupported networks, incorrect sizes or ports, all-zero overlay
identifiers and duplicate endpoints. Count is 0–32. Nothing on the wire
is a hostname. Reconstruct a [Tor v3 address](https://spec.torproject.org/rend-spec/encoding-onion-addresses.html)
by appending the two-byte checksum and version 3 to the key and encoding
in unpadded base32 before the `.onion` suffix. Encode the I2P hash in
unpadded base32 with `.b32.i2p`. This implementation writes Reticulum
destinations as `rns:` followed by 32 hexadecimal digits.

Tags are nonzero, strictly increasing per direction on each connection.
Allow one pending request. Ignore stale, unsolicited and replayed replies.
Apply the usual IP reachability, self-address, local-network and ban
checks. Never hand an overlay identifier to a DNS resolver or IP dialer.
Gossip conveys no authority to select extensions on a later connection.

The reference node uses a 15-second response window and at least 30
seconds between requests or answers per peer. It limits requests, imports
and responses to eight batches each per second node-wide. Its volatile
overlay cache holds at most 256 entries and eight per source IP for 30
minutes. Duplicate reports cannot renew an entry. Configure `addr_v2`
under `[peers]` to opt in and optionally publish up to eight destinations
with `addr_v2_announce`. Publishing may link the overlay and IP identities.
Discovery and relay require no native overlay transport.

## (9, 1) Ping and Pong

```text
Ping = 09 01 00 | nonce:u64
Pong = 09 01 01 | nonce:u64
```

A u64 is an unsigned eight-byte big-endian integer. Choose a fresh random
nonzero nonce and allow only one outstanding Ping per socket. Answer
a Ping with the identical nonce in a Pong. Only a timely matching Pong
retires the challenge. Crossed Pings are independent. Ignore unsolicited,
late or mismatched Pongs. Neither message counts as sync progress or
extends a delivery deadline.

The reference node opts in with `[peers] keepalive = true`. It probes
when the write queue is empty, waits at least 30 seconds after a match
and echoes at most one challenge per second per socket. It measures
monotonic elapsed time from successful enqueue, including write delay,
and disconnects without penalty on a 60-second timeout.

## (10, 1) Transaction announcement fee filter

```text
FeeFilter = 0a 01 | minRate:u64
```

Rate is nanoERG per 1,024 bytes, using the canonical serialized transaction
including proofs. Divide the sum of ordinary miner-fee outputs times 1,024
by the byte length, rounding down. Use wide intermediates and clamp to
the largest u64. A zero threshold clears a previous preference.

A sender SHOULD omit unsolicited transaction inventory for this recipient
when the transaction's own rate is strictly below the last live threshold.
Equality passes. Apply this to new and repeated announcements, independently
on each socket. It MUST NOT affect local admission, block propagation,
other peers, or the handling of explicit RequestModifier messages. A hint
is advisory. It conveys neither a consensus rule nor a guarantee that
a transaction will be accepted.

The reference implementation enables this pair with `[peers] fee_filter`.
Its baseline is the absolute minimum relay fee converted at the largest
permitted transaction size. When the pool reaches its count limit or
lacks room for another maximum-size transaction, it raises the hint to
at least the following local threshold.

* For fee-per-size and minimum-of-size-and-cost ranking, use one more
  than the lowest eviction weight, saturating at the u64 maximum.
* For cost ranking there is no exact byte-rate cutoff. Use the lowest
  priority transaction's own rate as an estimate.

Recompute when pressure subsides. Coalesce changes for at least 30 seconds
between sends, refresh after 120 seconds and forget hints after 180 seconds
or on disconnect. Rate-limit incoming updates as well. No hint means zero.

## (11, 1) Bounded mempool sync

```text
GetMempool = 0b 01 00 | tag:u32 | minRate:u64 | maxCount:u8 | maxBytes:u32
Mempool    = 0b 01 01 | tag:u32 | count:u8 | (length:u32 | tx[length]) × count
```

GetMempool requests one bounded sample of public, unconfirmed transactions.
No separate inventory or fetch round is required. This pair works without
(10, 1) and uses its rate definition. A tag is nonzero, strictly increasing
per direction and socket, with no wrap. Require 1–16 for maxCount and
8–131,072 for maxBytes. The latter includes the **complete reply payload**
starting at `0b`, including all length fields, and excludes the outer
13-byte Scorex frame. The minimum permits an empty reply.

Return 0–maxCount transactions. Each is 1–98,304 ordinary serialized
transaction bytes. Exclude duplicates, private transactions and entries
below the requested rate. The supplier may apply a stricter live
FeeFilter from the same peer. Keep pooled parents before children where
possible. A partial sample implies no ordering or completeness guarantee
for the rest of the pool. Never serve staged or unchecked transactions.

Match socket, tag, deadline, count and byte limits before copying or
parsing transactions. Reject repeated byte strings. Deduplicate by the
locally computed transaction ID as different witnesses can share an ID.
Recheck the fee rate and pass transactions through normal untrusted peer
admission, including script validation, cost budgets and chain readiness.
Never install a remote pool directly. Cancel stale batches on disconnect
or tip change. Ignore late and unsolicited replies. Sampling may expose
pool contents and timing to the requester.

The reference node enables `[peers] mempool_sync` independently. It omits
both pool offers when the mempool is disabled. It waits for a usable
UTXO tip and the normal transaction download gate. Suppliers examine at
most 256 priority entries per request, serve once per 30 seconds per socket
and at most twice per second globally. The client allows one outstanding
request or batch across the node, waits 10 seconds for a reply and tries
up to three sockets at least 30 seconds apart until admission succeeds.
It drains one transaction per mempool tick, normally every 250 ms,
and discards unprocessed entries after 30 seconds.

## Resource and deployment considerations

Charge every frame to message and wire limits. Bound decoded bytes,
concurrent codec jobs, queue entries and retained allocations separately.
Charge each requested ID, including misses, to the same work budgets as
22. Apply ordinary serving limits to the original reply size. A matched header
page spends its reserved work budget. Requests, declines and history
hints earn no solicited-data allowance and extend no delivery deadline.
The snapshot chunk size exception does not apply to 120.

One implementation policy is 64 live tags and 1,200 retained positions
per peer, with 38,400 retained positions and retry cooldown entries
combined across the node. Limit accelerated retries to one
per typed ID per three seconds, cool down repeated decliners and retain
ordinary fallback. These are local policies. A malicious peer can lie
about availability or repeatedly decline. Neither technique should buy
exclusive access to the download window, induce fan-out or invalidate
another supplier's work.

For incremental Scala deployment, first register the feature descriptor
and a single bounded message dispatcher. Count duplicate feature IDs
before optional parsing drops errors. Keep advertisements disabled until
the corresponding inbound paths are safe. Each capability can then ship
independently.

* For (3, 1), publish known intervals and leave uncertain ones unknown.
  Add scheduling after anchor checks and expiry work.
* For (2, 1), reuse the typed request lookup loop and preserve positions
  before converting hits to a map. Start by serving requests. Before
  sending tagged requests, match queued delivery checks against the
  assignment identity, even when cancellation raced the actor mailbox.
* For (1, 1), ship bounded decoding first and enable encoding separately.
* For (4, 1), reuse the selected-chain continuation lookup. Match a
  response to its page request before decoding. Pass canonical headers
  directly to the header validation pipeline. Keep ordinary unsolicited
  Modifier handling unchanged.

Roll back a capability by omitting its pair on fresh handshakes. No
fork height, minimum application version or database migration is needed.

## Interoperability vectors

Whitespace between hex bytes is insignificant. The feature examples
include the feature ID and length. The handshake is unframed. The
message examples include mainnet magic `01 00 02 04`, code, length and
checksum. Synthetic IDs and object bytes exercise the codec only.
The final mainnet example also exercises validation.

### Features

```text
78 0a 45 52 47 4f 2d 45 58 01 01 01
78 0e 45 52 47 4f 2d 45 58 01 01 01 02 01 03 01
78 10 45 52 47 4f 2d 45 58 01 01 01 02 01 03 01 04 01
```

The first offers only (1, 1). The second offers the first three pairs
in 16 bytes. The third offers the first four in 18 bytes. The first and third
negotiate only (1, 1). Replacing `02 01` in the second with `01 02`
repeats an ID and disables the whole list.

### Legacy handshake

This 64-byte Rust handshake inserts the complete offer between the Mode
and SessionId features. The feature count at offset 32 is `03`.

```text
80 d0 95 ff bc 31 10 65 72 67 6f 2d 72 75 73 74
2f 30 2e 32 31 2e 30 06 00 09 04 74 65 73 74 00
03
10 04 00 01 00 01
78 10 45 52 47 4f 2d 45 58 01 01 01 02 01 03 01 04 01
03 05 01 00 02 04 54
```

The Scala 6.0.9 `HandshakeSerializer` at `cf631e4c` skips feature 120
and retains Mode and SessionId in order. Reserializing yields the same
first 32 bytes followed by these 14 bytes.

```text
02 10 04 00 01 00 01 03 05 01 00 02 04 54
```

### Zstd reply

```text
01 00 02 04 78 00 00 00 2b c7 3c fe 50
01 01 00 00 18 46 28 b5 2f fd 64 46 17 bd 00 00
50 66 02 01 80 20 a5 02 80 10 bb 04 10 00 fc ff
d3 5c fe fb a3 19 02 41 16 98 0c
```

The 43-byte payload decodes to 6,214 bytes. In the following description
`×` repeats one byte. Different valid Zstd encoders can produce different
compressed bytes for this same payload.

```text
66 02 | 01 × 32 | 80 20 | a5 × 4096 | 02 × 32 | 80 10 | bb × 2048
BLAKE2b-256 = fb9788b661aedb05db11cead1683ab1112548c137092e404f733ef393c448e6e
```

### Tagged request and two alternative replies

Request BlockTransactions A, B and C using tag 7.

```text
01 00 02 04 78 00 00 00 69 31 ee 23 ca
02 01 00 00 00 00 07 66 03
aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa
aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa aa
bb bb bb bb bb bb bb bb bb bb bb bb bb bb bb bb
bb bb bb bb bb bb bb bb bb bb bb bb bb bb bb bb
cc cc cc cc cc cc cc cc cc cc cc cc cc cc cc cc
cc cc cc cc cc cc cc cc cc cc cc cc cc cc cc cc
```

If A and C are served, decline B as `Pruned` (`2 << 2 = 08`).

```text
01 00 02 04 78 00 00 00 08 0f 25 95 a7 02 01 01 00 00 00 07 08
```

Alternatively decline A as `NotFound`, B as `Pruned` and C as `Busy`.

```text
01 00 02 04 78 00 00 00 08 a3 6e 54 30 02 01 01 00 00 00 07 39
```

For this live request, reason byte `00` is empty and `40` sets padding.
Reject both. Replacing count `03` with `83 00` in the request is invalid
even with an updated frame length and checksum.

### History

The anchor is 200,000 with an ID of 32 bytes of `11`. Headers cover
1–200,000. BlockTransactions and Extension cover 180,001–200,000.
The peer offers no AD proofs and a single snapshot at 156,671.

```text
01 00 02 04 78 00 00 00 4e 8e e2 7e a9
03 01 00 03 0d 40
11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11
11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11
00 00 00 01 00 03 0d 40
00 02 bf 21 00 03 0d 40
00 00 00 00 00 00 00 01
00 02 bf 21 00 03 0d 40
00 02 63 ff 00 02 63 ff
```

A range of `00 00 00 00 00 00 00 00` would mean unknown. A high bound
of `00 03 0d 41` exceeds this anchor and invalidates the update.

### Contiguous header pages

Request at most two headers after the anchor consisting of 32 bytes of
`11`, with tag 7.

```text
01 00 02 04 78 00 00 00 29 8c 31 d0 9d
04 01 00 00 00 00 07 11 11 11 11 11 11 11 11 11
11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11
11 11 11 11 11 11 11 00 02
```

The following three frames are alternative responses. The nonempty
examples use synthetic bytes to exercise framing and decoding. They
must fail header validation.

Empty page, for example when the anchor is unknown.

```text
01 00 02 04 78 00 00 00 09 df 26 89 ff
04 01 01 00 00 00 07 00 00
```

Plain page with two entries of lengths 2 and 3.

```text
01 00 02 04 78 00 00 00 12 96 04 8b 01
04 01 01 00 00 00 07 00 02 00 02 aa aa 00 03 bb
bb bb
```

Compressed page with two entries of 48 bytes each.

```text
01 00 02 04 78 00 00 00 28 95 d9 c9 96
04 01 02 00 00 00 07 00 00 00 66 28 b5 2f fd 24
66 85 00 00 40 00 02 00 30 aa 00 30 bb 02 00 80
68 10 01 2d 1b db 91 76
```

The decompressed page is exactly 102 bytes.

```text
00 02 00 30 | aa × 48 | 00 30 | bb × 48
BLAKE2b-256 = 429eec529614c305881aeb5684785573518debbb2a8ffd01f1ae55511d238b61
```

A request limit of 1 makes either two-entry reply invalid. Changing the
last byte of the Zstd frame and recomputing the outer checksum must
still fail the inner checksum. A second reply for tag 7 cannot advance
sync again.

### Validated mainnet page

Starting with the selected Ergo mainnet header at height 1, request 400
successors with tag 8.

```text
01 00 02 04 78 00 00 00 29 7c 2a 79 89
04 01 00 00 00 00 08
b0 24 4d fc 26 7b ac a9 74 a4 ca ee 06 12 03 21
56 27 84 30 3a 8a 68 89 76 ae 56 17 0e 4d 17 5b
01 90
```

Encode the canonical headers at heights 2 through 401 in ascending
order. Their 111,473 bytes produce a 112,275-byte `page` including the
count and lengths. The plain reply to tag 8 is 112,295 bytes including
framing. Its outer checksum is `80 9a 58 4d`. Both reply forms must give
these results after decoding and validation.

```text
BLAKE2b-256(page) = 5b0a32b474e1b9c3687857f768bd4899968e080ca80157b2036220354dfd3fb2
headerId(401)    = 1ad70106e443d6617a33505075413c9ac8de7d0a8adf7751097ef4838567250a
```

### Authenticated proof vectors

The five offers for IDs 1–4 and 7 occupy 20 bytes.

```text
78 12 45 52 47 4f 2d 45 58 01 01 01 02 01 03 01
04 01 07 01
```

GetBoxProof and BoxProof use a synthetic header ID of 32 `11` bytes
and stateRoot `c33e5b3247f1d5607c4662c9ac516ffec20e3818120142f859b936973078289101`.
The first key returns a 45-byte box. The sentinel proves the second absent.

```text
01 00 02 04 78 00 00 00 68 d0 bf 5a 80 07 01 00
00 00 00 07 11 11 11 11 11 11 11 11 11 11 11 11
11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11
11 11 11 11 02 8b 96 ab 11 82 73 f5 d5 17 7e 20
59 85 03 68 60 49 29 38 e0 d0 02 3f a0 c1 6d 95
83 4a 7a 55 c1 22 22 22 22 22 22 22 22 22 22 22
22 22 22 22 22 22 22 22 22 22 22 22 22 22 22 22
22 22 22 22 22
```

```text
01 00 02 04 78 00 00 00 a1 14 28 cc e3 07 01 01
00 00 00 07 02 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 8b 96 ab 11 82 73 f5 d5 17 7e 20
59 85 03 68 60 49 29 38 e0 d0 02 3f a0 c1 6d 95
83 4a 7a 55 c1 00 00 00 00 02 ff ff ff ff ff ff
ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff
ff ff ff ff ff ff ff ff ff ff 00 00 00 2d c0 84
3d 00 d1 91 a3 04 00 01 00 00 11 11 11 11 11 11
11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11
11 11 11 11 11 11 11 11 11 11 00 00 04 02
```

GetTxProof and TxProof use mainnet height 1 and transactionsRoot
`93fb06aa44413ff57ac878fda9377207d5db0e78833556b331b4d9727b3153ba`.

```text
01 00 02 04 78 00 00 00 48 aa ef c0 b6 07 01 02
00 00 00 08 b0 24 4d fc 26 7b ac a9 74 a4 ca ee
06 12 03 21 56 27 84 30 3a 8a 68 89 76 ae 56 17
0e 4d 17 5b 01 4c 62 82 be 41 3c 6e 30 0a 53 06
18 b3 77 90 be 5f 28 6d ed 75 8a cc c2 ae bd 41
55 4a 1b e3 08
```

```text
01 00 02 04 78 00 00 00 0a c9 73 2e aa 07 01 03
00 00 00 08 01 01 02
```

Unavailable answers a different request with tag 9.

```text
01 00 02 04 78 00 00 00 07 ed bd df bc 07 01 04
00 00 00 09
```

The next pair uses mainnet height 417792, version 2, with transactionsRoot
`d56f5d1ab2bdc87e238daeccf61f0085c20c14813891207346a5d024d9c5e415`.
Here the right sibling commits to a witness ID.

```text
01 00 02 04 78 00 00 00 48 df 5f 59 37 07 01 02
00 00 00 0a 0b a6 0a 7d b4 48 77 aa de 55 3b eb
05 20 0f 7d 67 b5 86 94 54 18 d7 33 e4 55 84 0d
28 3e 05 08 01 de e9 90 9f b6 a5 21 1d 62 a7 7e
64 45 c9 b0 a4 d2 06 5f 25 c1 da 76 2d 7c a7 6e
42 ab 74 f8 8b
```

```text
01 00 02 04 78 00 00 00 2a a4 03 51 34 07 01 03
00 00 00 0a 01 01 00 16 5a cf 47 05 3d 38 63 66
a5 09 a4 a6 c0 ac 25 d3 c2 c4 6d a6 92 dc 8a 22
df 4e 61 18 94 dc 95
```

### AddrV2 and keepalive vectors

All seven offers occupy 24 bytes.

```text
78 16 45 52 47 4f 2d 45 58 01 01 01 02 01 03 01
04 01 07 01 08 01 09 01
```

GetAddrV2 with tag 7, followed by two alternative replies. The first is
empty. The second lists 192.0.2.1, 2001:db8::1, Tor v3, I2P and Reticulum
in that order. The first three use port 9030.

```text
01 00 02 04 78 00 00 00 07 52 78 fa c6 08 01 00
00 00 00 07
```

```text
01 00 02 04 78 00 00 00 08 9f c4 e2 58 08 01 01
00 00 00 07 00
```

```text
01 00 02 04 78 00 00 00 80 6a 96 51 46 08 01 01
00 00 00 07 05 01 04 c0 00 02 01 23 46 02 10 20
01 0d b8 00 00 00 00 00 00 00 00 00 00 00 01 23
46 04 20 11 11 11 11 11 11 11 11 11 11 11 11 11
11 11 11 11 11 11 11 11 11 11 11 11 11 11 11 11
11 11 11 23 46 05 20 22 22 22 22 22 22 22 22 22
22 22 22 22 22 22 22 22 22 22 22 22 22 22 22 22
22 22 22 22 22 22 22 00 00 80 10 33 33 33 33 33
33 33 33 33 33 33 33 33 33 33 33 00 00
```

Ping and Pong echo the same nonce.

```text
01 00 02 04 78 00 00 00 0b c1 cf 2b 4e 09 01 00
01 02 03 04 05 06 07 08
```

```text
01 00 02 04 78 00 00 00 0b 0d 17 72 16 09 01 01
01 02 03 04 05 06 07 08
```

### Fee and mempool vectors

The nine offers occupy 28 bytes. Each can be omitted independently.

```text
78 1a 45 52 47 4f 2d 45 58 01 01 01 02 01 03 01
04 01 07 01 08 01 09 01 0a 01 0b 01
```

FeeFilter advertises 1,000,000 nanoERG per 1,024 bytes, then clears it.

```text
01 00 02 04 78 00 00 00 0a d4 0c ee 62 0a 01 00
00 00 00 00 0f 42 40
```

```text
01 00 02 04 78 00 00 00 0a ce 5e 7f 07 0a 01 00
00 00 00 00 00 00 00
```

GetMempool uses tag 7, the same nonzero minimum rate, 16 transactions
and 131,072 payload bytes. The two alternative replies show an empty
sample and two opaque codec examples. The short sample entries are
deliberately invalid transactions and must fail admission.

```text
01 00 02 04 78 00 00 00 14 f5 af 90 0e 0b 01 00
00 00 00 07 00 00 00 00 00 0f 42 40 10 00 02 00
00
```

```text
01 00 02 04 78 00 00 00 08 12 40 8a 47 0b 01 01
00 00 00 07 00
```

```text
01 00 02 04 78 00 00 00 15 22 16 d5 4a 0b 01 01
00 00 00 07 02 00 00 00 03 01 02 03 00 00 00 02
04 05
```
