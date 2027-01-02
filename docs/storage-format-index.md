# Index files, draft 1

The [block storage draft](storage-format.md) defines the integers, hashes,
checksums, padding, error handling and seal used here. This format is
provisional until independent review and the release candidate.

The optional index is derived from the applied chain. Resolve the
configured `[indexer] db_filename` relative to the data directory if it
is a relative path, then append `.files` to the entire name. The default
is `indexer.redb.files/`. For example, `archive/history` selects
`archive/history.files/`. Keep the configured name unchanged during an
[upgrade](storage-upgrade.md).

Only the manifest names live files. Each request holds one view of the
manifest, recent layers and the matching applied chain. A header-only
fork cannot change the header ID returned by that view.

## Manifest

`MANIFEST.A` and `MANIFEST.B` are complete copies, written successively.
There is no native serialization. The bytes before the final digest are
as follows.

| Offset | Field | Encoding |
| ---: | --- | --- |
| 0 | Magic | `"ERGOIDX1"` |
| 8 | Version | `u16 = 1` |
| 10 | Reserved | `[2]` |
| 12 | Generation | `u64`, begins at 1 |
| 20 | Last sealed height | `u32` |
| 24 | Applied header ID there | `[32]` |
| 56 | Next transaction number | `u64` |
| 64 | Next box number | `u64` |
| 72 | File count F | `u32` |
| 76 | Descriptors | F entries of 48 bytes |
| 76+48F | Manifest digest | `H(all preceding bytes)[32]` |

A descriptor is `u8 kind, [3] reserved, u32 first, u32 last, u32 N,
H(sealed file)[32]`. Kind 1 means directory, kind 2 sorted run. N counts
data pages only. The names are `d-<file hash>.idx` and `r-<file hash>.idx`.
The hash is the 64 hex digits of the descriptor's final field.
Descriptors are in strictly increasing (kind, first) order. For each
kind, the inclusive intervals cover heights 1 through the sealed height
exactly once. Check the exact length `108 + 48*F` before decoding them.
The whole manifest is at most 64 MiB. At height 0 the ID, both counters
and F are zero. A new, empty index can start without a manifest.

### Publishing a generation

Directory sync has the same [Windows limitation](storage-format.md#publication-and-recovery)
for new index files and manifest renames as for block files. Keep a complete
backup of the state and block files. The optional index can be rebuilt from them.

1. Resolve the durable applied height **and header ID**. Persist only
   complete, aligned groups of 512 blocks strictly outside the retained
   rollback window and no higher than the durable chain. Catch-up can
   seal four groups together. A retry of a possibly published manifest
   or a merge at the same sealed height rechecks both applied IDs and
   the durable height. Only a new seal advances the rollback boundary.
   A directory always covers one group.
   A run covers `512 * 2^k` blocks, beginning at one plus a multiple
   of its span. The small [fixtures](../test-vectors/storage-v1/README.md)
   use short intervals solely to exercise the byte encodings.
2. Stream new files to temporary names. Check, sync and rename each
   complete file. Sync the directory. Write a complete new manifest to
   a temporary file, sync it, rename to A, sync the directory. Repeat for B
   with identical bytes. Advance the view and retire old files only after
   both copies are durable and the old readers have finished.
   A failure before the first rename allows discarding the new outputs.
   From the first rename attempt, retain all files named by the old and
   pending generations and retry only those exact manifest bytes.
3. On restart, check the hashes, bounds, coverage, referenced files and
   anchor of each candidate. Pick the greatest valid generation anchored
   in the recovered applied chain. Equal generations must agree. Before
   restoring the other copy, remove abandoned builds and files named by
   neither readable manifest. Release files specific to the superseded
   copy only after the replacement is durable. With no usable copy,
   report the index unavailable and rebuild it. Never treat a damaged
   manifest as an empty result.
4. Replay recent heights into the window. For a live sync, pass the applied
   block and its exact section bytes directly to the index, in applied
   order. Check the parent, height and applied header. A missed handoff,
   restart or changed branch requires reconciliation with the state.
   Drop displaced layers. The layer budget can be smaller than a block.
   Move completed layers into an anonymous temporary file on the index
   volume as needed. The current projection, a 4 MiB page cache and the
   per-height counters are separate from the resident layer budget.
   Readers pin their versions across rollback. A seal reduces private
   and resident data to exactly the same complete groups. A restart
   replays from the published prefix and never reads temporary data.
   If the disk fills, let the node continue and recover the gap from storage.
   A partially rebuilt index returns HTTP 503 on `/blockchain/...`.

## Page layout

Both file kinds use the shared seal. Data pages have this layout.

| Offset | Field | Encoding |
| ---: | --- | --- |
| 0 | Magic | `"EIP1"` |
| 4 | Page number | `u32`, zero based, equal to the physical position |
| 8 | Page kind | `u8` |
| 9 | Flags | `u8 = 0` |
| 10 | Payload size L | `u16`, at most 4,080 |
| 12 | Payload | `[L]` |
| 12+L | Padding | `[4080-L]` |
| 4092 | Check | `C(bytes[0..4092])` |

Verify the page number and CRC on each read. The seal table covers **all**
4,096 bytes per page, including its CRC. The first page has kind 0,
L = 88 and this payload.

| Offset in payload | Field | Encoding |
| ---: | --- | --- |
| 0 | Version | `u16 = 1` |
| 2 | File kind | `u8`, same as descriptor |
| 3 | Reserved | `u8` |
| 4 | First and last heights | `u32 first, u32 last` |
| 12 | Applied header ID at last | `[32]` |
| 44 | Transaction numbers | `u64 first_tx, u64 tx_count` |
| 60 | Box numbers | `u64 first_box, u64 box_count` |
| 76 | Root page | `u32` |
| 80 | Records | `u64` |

Both number sequences start at 0 and must be contiguous across each
kind of file, ending at the manifest's next numbers. Check the descriptor
against the file kind, interval and physical page count. Check each file's
last header ID, first numbers and counts against the directory records
in its interval. The final ID must match the manifest. In a
directory the root is zero and records counts heights. In a run it counts
physical leaf entries, including removals. Only the header page has kind 0.

## Directory and input numbers

Directory files cover at most 512 heights. Starting at page 1, kind 1
pages contain one 12-byte locator per block, in height order. Pack 340
locators per page except on the last. A locator is `u32 offset, u32
previous_txs, u32 previous_boxes`. The latter two fields count transactions
and boxes **earlier in this file**. Add the file's first number to obtain
the block's first number. All three locator fields start at zero.

Kind 2 pages follow the locators and hold one logical byte stream. Pack
4,080 bytes per page except on the last. Offsets count payload bytes from
the start of this stream, excluding page headers and checks. Each record
ends at the next offset or the stream end. An integer or record may cross
a page boundary. The stream fits a `u32` length. Require strictly increasing
offsets, agreement with all counts and exact consumption of each record.

A block record begins with `header_id[32], u8 block_version, V preamble,
V transaction_count`. Preamble counts the bytes before the first
transaction in the original transactions section, including the header
ID, version marker if present and transaction count. Use the version
carried by the transactions section. Read the first unsigned integer
after its header ID. If this exceeds 10,000,000, take the low byte of
its difference from 10,000,000. Otherwise use 1. Neither the header
version nor a current voting parameter replaces this wire version.
Then, in wire order, each transaction is encoded as follows.

| Field | Encoding |
| --- | --- |
| Size in the original section | `V` |
| Size returned by the index API | `V`, the existing transaction serializer's size |
| Transaction ID | full `[32]` |
| Layout | `u8`, 0 requires whole-transaction decoding, 1 permits direct reads |
| Number of distinct tokens in the wire table | `V` |
| Output count O | `V` |
| Lengths of the O indexed output candidates in the original section | O unsigned `V` values |
| Input count I | `V` |
| Lengths of the I inputs in the original section | I unsigned `V` values |
| Global box numbers of those inputs | I unsigned `V` values |

I and O fit `u16`. The two sizes, token count and lengths fit `u32`.
Input and output lengths are positive. Always store all input lengths,
including at height 1. The directory always stores exactly I global
numbers. A protocol-genesis input occupies a number with value 0, even
at height 1. Identify it by its full wire box ID in the active network's genesis
set. A number alone is insufficient. Such an input never spends a live
row or emits a tag 03 entry. No genesis output is inserted before global
box 0. Only the API returns an empty input number list for height 1.
For a later protocol-genesis spend the API list contains the
placeholder 0. A real spend of global box 0 must match that box's ID.

### Reading one output and its spending proof

Sum preceding wire sizes after the preamble to locate the transaction.
Let E be its exclusive end, `v(n)` the length of the canonical V encoding
of n, and T its token count. The first output begins at
`E - sum(output lengths)`. The T raw token IDs occupy the 32T bytes ending
`v(O)` bytes before that position. The token count immediately precedes
them. Input 0 begins `v(I)` bytes after the transaction start. Prefix
sums give the individual ranges. Let A be the transaction start, B the
end of the inputs, C the start of the token count, K the start of the
token IDs and P the first output. Use checked arithmetic throughout.

When indexing and inspecting, parse the complete accepted transaction
in its original scope. Require the counts, lengths and positions to
agree with this parse. Set layout 1 exactly when the following hold.

* The count bytes at `[A,A+v(I))`, `[C,K)` and `[P-v(O),P)` are exactly
  `V(I)`, `V(T)` and `V(O)`.
* `[B,C)` consists of a minimal `V(D)` and exactly D data-input IDs of
  32 bytes. All ranges are disjoint and inside the transaction.
* Each input and indexed output decodes independently, consuming its
  entire original slice, with the same result as in the full parse.
  Use the same wire version and token table. Earlier elements can
  leave bindings, constants or nesting state on the transaction reader.

Otherwise set layout 0. This byte avoids reading distant count fields
or earlier elements on every lookup. Layout 0, a failed direct parse,
a layout mismatch or an ID mismatch requires a checked full transaction
read in its original scope. Consume exactly the recorded wire size,
check the transaction ID and positions against the directory and repeat
all required identity checks. Reject any remaining discrepancy.

Decode the selected candidate in the context of this block version and
header. Expand token indices using its token table. Serialize a standalone
box using the existing standalone serializer's version-1 register
encoding, the full originating transaction ID and zero-based output index.
Compare H of those bytes to the full live ID or to the box ID in the
referenced spending input. For a live box found by number require a
tag 20 entry under that hash with the same global number. Also compare
with the caller's full ID where
supplied. A short lookup prefix cannot establish a match. For a spent
box read the spending input by ordinal, checking its full ID before using
its proof. The hash of a box does not cover that proof. Check the containing
frames and verify the source transactions at indexing and during inspection.

## Sorted runs

Keys are nonempty byte strings of at most 65 bytes, ordered by unsigned
lexicographic order. A key occurs once per run. Comparisons include the
table tag. The root is page zero only for an empty run, whose sole page
is the header. Otherwise it is the final non-overflow tree page.

A leaf (kind 3) begins with a `u16` entry count. Each entry has
`V common, blob suffix, V code`. Its key is the first `common` bytes
of the previous key plus the suffix. Use the longest common prefix,
starting from an empty key on every page. Code 0 means removal. Otherwise
the value length is `code - 1`, with a maximum of 16 MiB. An empty value
has code 1. Lengths through 3,072 are followed by that many bytes.
Larger lengths are followed instead by a `u32` first overflow page.

Overflow pages (kind 5) immediately follow the leaf in the order of
the large values in it. Each value starts on a fresh page and occupies
exactly `ceil(length / 4080)` consecutive pages. Concatenate their payloads
using exactly 4,080 bytes per page except for that value's last page.
The final length must agree. No overflow page is shared.

Branches (kind 4) start with a `u16` child count. Each entry has
`blob first_key, u32 child_page, u64 child_records`. Store each child's
exact first key and its total number of leaf entries. This supports
counting or skipping a range without visiting every key. Children are
nonempty, strictly ordered, disjoint and at the same depth. References
go to lower page numbers. A branch root has at least two children.
A non-root branch may have one. The tree is at most 32 levels deep.

Pack leaves greedily in key order, beginning each next leaf after any
overflow pages. Then pack each branch level greedily from left to right
until there is exactly one root. Do not split an entry between pages.
Reject zero counts, out-of-order keys, incorrect separators or counts,
bad child types, unreachable pages, overlapping ranges or multiple parents.

### Table definitions

Tags below are hexadecimal bytes. Unless specified otherwise, `n` means
a zero-based global box number, `t` a transaction number, `a` the full
address tree hash, `s` the template hash and `k` a token ID. Hashes and
IDs occupy 32 bytes. `empty` means a present zero-length value.

| Tag | Key after tag | Value |
| --- | --- | --- |
| `01` | first 8 box ID bytes, `V n` | empty |
| `02` | first 8 transaction ID bytes, `V t` | empty |
| `03` | `be64 n` | `V t, V input_ordinal` of the spend |
| `10` | `a, be64 n` | empty, address boxes |
| `11` | `a, be64 t` | empty, once per touched address and transaction |
| `12` | `s, be64 n` | empty, template boxes |
| `13` | `k, be64 n, u8 ordinal` | empty, once per token entry in a box |
| `20` | full box ID | live box record below |
| `21` | `a, be64 n` | empty, unspent by address |
| `22` | `s, be64 n` | empty, unspent by template |
| `23` | `k, be64 n` | empty, unspent by token |
| `24` | `be32 creation_height, be64 n` | `box_id[32], V value, V standalone_length` |
| `25` | `a` | `V nano_ergs` |
| `26` | `a, k` | `V amount, be64 first_box, be32 token_ordinal` |
| `27` | `k` | `creating_box_id[32], V emission_amount, text name, text description, i32 decimals` |

For tag 13 the ordinal is the zero-based position in the original box's
token list, from 0 to 254. The wire count is one byte. Count all positions
for token totals and offset pages, even when a box repeats an ID. A cursor
page returns each box number once and skips all positions for that number
on continuation. Tag 23 holds a single live entry per token and box.
Balances include the amounts of every occurrence.

A live record contains `V n, V value, V inclusion_height, V creation_height,
V standalone_length, a, u8 has_template`, then s only if the flag is 1,
then `V token_count` and that many `k, V amount` pairs in original order.
The flag is 0 or 1. Use the same address, template, rent and token
derivations as on the original accepted box. Preserve the order of
address tokens by sorting their first positive (box, token ordinal)
positions, both zero based. In each transaction process all inputs
before all outputs, in wire order. Zero ERG and zero token balances
are removals for tags 25 and 26 respectively. A later positive token
balance gets a new position, even within the same transaction. An
address with history and no ERG row has balance zero.

Prefix-ID lookup enumerates all matching candidates and checks full IDs.
History entries are immutable. The newest occurrence of a live key or
removal wins, including unsealed layers. Use the same rules when sealing
and when merging adjacent equal aligned spans. Reduce in chronological
order. For tags 20 through 24, a creation followed by a removal of the
same key in this interval cancels both. Retain every other removal,
including those for tags 25 and 26, unless the interval starts at
height 1. In that case discard all remaining removals. Merges preserve
history in number order and never copy whole boxes, transactions or
spending proofs.

## Sealed index compression experiment (2027-01-02)

**Keep version 1.** Compressing one page at a time saved 1.28 GB but
raised warm p95 latency by 38% for run lookups and nearly tripled it
for directory lookups. Grouping 16 pages saved another 0.19 GB and made
both lookups slower still. The OS can cache compressed bytes, but each
read of a compressed page still has to decode its group.

The mainnet snapshot at generation 6,681 covered heights 1 through
1,950,720. Its 3,810 directories and seven runs occupied 5.31 GB of the
21.72 GB allocated to block files, index, state tree and state database.
These allocated sizes cover just the sealed files named in the manifest.

| Layout | Runs (GB) | Directories (GB) | Total (GB) | Saved |
| --- | ---: | ---: | ---: | ---: |
| Version 1 | 4.304 | 1.006 | 5.310 | — |
| Zstd 3, 4 KiB | 3.185 | 0.844 | 4.030 | 24.1% |
| Zstd 3, 64 KiB | 3.034 | 0.804 | 3.838 | 27.7% |

Warm p50/p95 in microseconds and peak RSS of the read benchmark are
medians across three processes per row. The reference row uses the
`perf/lean-node-0200` run reader (`959a7a6a0ede`) in the same harness.
Directory code was identical. Both prototypes used the merged reader
(`faeb3b24aba1`).

| Reader | Run hit | Directory hit | Open directory and read | Peak RSS (KiB) |
| --- | ---: | ---: | ---: | ---: |
| Lean reference | 13.95/20.11 | 2.90/6.50 | 14.57/18.57 | 5,516 |
| Merged, version 1 | 11.89/17.31 | 3.04/6.88 | 14.76/20.30 | 5,520 |
| Zstd 3, 4 KiB | 18.85/23.96 | 9.22/19.23 | 22.35/33.08 | 5,692 |
| Zstd 3, 64 KiB | 71.40/95.16 | 60.39/115.99 | 90.39/161.49 | 5,936 |

### Measurement method

The prototype checked the original seals and repacked the files in a
separate directory. It left headers, locators and branch pages directly
addressable. It grouped consecutive directory record pages or run leaf
and overflow pages into independent Zstd 1.6.0 level 3 frames of one or 16
pages. A group that did not shrink stayed literal. Each file had four
extra `u32` fields in its header and a `u64` byte offset per group plus an
end offset. Sizes include this table, final page padding and a fresh seal
over the physical pages.

Sealed reads use positional I/O through the OS page cache. The 4 MiB
redb cache is for unsealed layers. The prototype read two adjacent offsets
and the selected group, reused a decoder and bounded scratch buffers,
then checked the requested page as usual. It retained no decoded pages
between calls.

For the warm read test, use a release build pinned to one logical CPU
(Ryzen 9 5950X, Linux). Iterate runs in manifest order. Draw 2,048 record
ranks per run with replacement and fetch the keys from the original
files before timing `Run::get`. Then select directory numbers
`floor(i * 3810 / 128)` for `0 <= i < 128` and draw 32 heights per
directory. Time `Directory::get` on open directories and separately
include opening the file and loading its locators. The draws use one
xorshift64 stream seeded with 42, with successive shifts left 13, right
7 and left 17, reduced modulo the record count or 512. Check the results
against the original records. After one warm-up pass, four measured
passes give 57,344 run hits and 16,384 calls per directory test per
process. These timings measure storage calls and exclude HTTP and block
body reads.
