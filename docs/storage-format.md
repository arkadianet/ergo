# Block and index storage, draft 1

This is a review draft for the 0.20 release candidate. The on-disk format
remains provisional until independent review and the release candidate.
Use disposable copies for testing intermediate builds.

This document defines the shared protection bytes, the two block streams
and their state database entries. [Index files](storage-format-index.md)
defines the index. The [example bytes](../test-vectors/storage-v1/README.md)
and [independent encoder](../scripts/storage_vectors.py) are part of the
specification. These files are local to a node. The network encodings of
headers, sections, transactions, boxes and spending proofs stay unchanged.

## Notation

Fields appear consecutively in the order given, with no native padding.
Offsets and lengths count bytes from zero. Ranges exclude their upper bound.
`u8`, `u16`, `u32`, `u64` and `i32` are little-endian integers of the
indicated bit width, signed values in two's complement. `be32` and `be64`
are big-endian unsigned integers. `[n]` means exactly n bytes. Quoted
literals are ASCII without a terminator. `H` is BLAKE2b with a 32-byte
output, no key or personalization. IDs are 32 raw bytes in display order.
`C` is CRC-32/ISO-HDLC (the CRC of `123456789` is `cbf43926`), stored as
`u32`. Concatenation is written `||`. All reserved fields and padding
bytes are zero.

`V` is an unsigned 64-bit integer. Emit its low seven bits, set bit 7 if
more remain, shift right seven and repeat until done. Zero is `00`, 128
is `80 01`. Reject a redundant final zero, a tenth byte greater than 1,
overflow or an unfinished integer. `blob` is `V length` and exactly that
many bytes. `text` is a blob of valid UTF-8. Hexadecimal file names use
lower case, exactly two digits per byte, most significant digit first
for integers.

Validate the enclosing bounds and all additions, products, conversions
and counts before reserving memory or reading a child. Reject unknown
versions, tags, flags, codecs, dangling references, inconsistent copies
of a field, unexpected trailing bytes and noncanonical encodings. Return
an explicit storage error for malformed or incomplete promised data. A
failed I/O operation is distinct from both corruption and an absent key.

## Sealed files

A sealed file contains N consecutive 4,096-byte data pages, a table of
N checksums and parity, in that order. The enclosing catalog or manifest
gives N and `H(entire sealed file)`. N is positive. A block file has at
most 16,384 data pages including its prefix. An index file has at most
2^28 data pages. Use 64-bit arithmetic for file sizes.

* The table has `C(page i)` for `i = 0 .. N-1`, in order, without padding.
* Divide the data into consecutive groups of 16,384 pages. Only the last
  group may be shorter. A group of G pages contributes `W = ceil(G/64)`
  parity pages, immediately following the previous group's parity.
* Parity page j is the bytewise XOR of the data pages with group-relative
  numbers `j, j+W, j+2W, ... < G`, for `0 <= j < W`. No parity or table
  bytes contribute to the XOR. The file length is exactly
  `4096*N + 4*N + 4096*sum(W)`.

Repair writes a fresh file. One missing or damaged page per parity lane
can be reconstructed if the other pages and that lane's parity are
usable. After a failed bulk read, retry in 4,096-byte pages and mark
unreadable data as missing. A damaged table or parity can be recomputed
from intact data.
**Require the exact expected file hash before replacing anything.**
If that fails, retain the source and obtain verified replacements or
report unavailable data. Never infer an absent block from a read error.

## Block files

A state database owns `blocks-<store id>/` beside it. The store ID is
16 bytes, assigned once when creating the store. File names are
`b-<number>.blk` for transactions and extensions (stream 1), and
`p-<number>.blk` for AD proofs (stream 2). Numbers are nonzero 64-bit
integers written as 16 hex digits. A store never reuses a published
number, even after all its files have been pruned. Readers pin the store,
file number and offset.

### Prefix

| Offset | Field | Encoding |
| ---: | --- | --- |
| 0 | Magic | `"ERGOBLK1"` |
| 8 | Version | `u16 = 1` |
| 10 | Stream | `u8` |
| 11 | Flags | `u8 = 0` |
| 12 | File number | `u64` |
| 20 | Dictionary length D | `u32`, 1 through 131,072 |
| 24 | Dictionary hash | `H(dictionary)[32]` |
| 56 | Store ID | `[16]` from `state_meta.block_files` |
| 72 | Reserved | `[4]` |
| 76 | Prefix check | `C(bytes[0..76])` |
| 80 | Dictionary | `[D]` |
| 80+D | Padding | to the next 4,096-byte boundary, zero bytes if already aligned |

Compare the store ID with the pinned catalog on every open, including
recovery and offline reads. A matching stream, file number and dictionary
are insufficient if the file belongs to another store.

**Every file contains the complete dictionary**, including files containing
only raw frames. Compare the store's expected hash, the prefix hash and the
hash of the bytes in *that file* on first open. A cached dictionary does
not excuse a damaged local copy. Keep one immutable dictionary in memory
per store, shared by both streams and all readers. Check additional copies
by streaming them through the hash. Use the embedded bytes as the Zstd
dictionary. Its Zstd identifier alone does not establish identity.
Use Zstd's automatic dictionary mode. A dictionary with the formatted
dictionary magic must parse as such. Otherwise use the bytes as raw
content. If the catalog has no files, a writer may choose a new dictionary
when publishing the next file. Change the store hash in that transaction
and keep the number sequence. With any files present the hash is fixed.

New stores use a 112 KiB dictionary trained on transactions and extensions
from mainnet versions 1 through 4. Existing stores continue to read and
append with their original dictionary. Offline repair retains the 0.20
dictionary in case the only active prefix needs reconstruction. See the
[measurements and training procedure](storage-format-compression.md).

### Frames

The first frame starts at the end of the prefix padding. Subsequent frames
are adjacent except for zero padding at a durability boundary. A zero at
the next frame position means skip only to the next 4,096-byte boundary,
checking every skipped byte. At an aligned position a zero can only be
outside the committed data. A frame never crosses a file boundary.

| Offset | Field | Encoding |
| ---: | --- | --- |
| 0 | Magic | `"EGF1"` |
| 4 | Codec | `u8`, 0 literal or 1 Zstd |
| 5 | Stream | `u8`, equal to the file stream |
| 6 | Part count K | `u16`, 1 through 4,096 |
| 8 | Decoded length U | `u32`, at most 1,048,576 |
| 12 | Stored length S | `u32`, at most 1,056,768 |
| 16 | Lowest height | `u32`, minimum of the part heights |
| 20 | Highest height | `u32`, maximum of the part heights |
| 24 | Content check | `C(decoded payload)` |
| 28 | Frame check | `C(bytes[0..28] || part table || stored payload)` |
| 32 | Part table | K entries of 52 bytes |
| 32+52K | Stored payload | `[S]` |

The exact frame length is `32 + 52*K + S`. **Readers accept every size
within these bounds.** Writers use Zstd level 3. Targets are writer policy
and may change between frames in one file. Decoding and locating a frame
are independent of the targets.

* Stream 1 normally targets 64 KiB, including single-height tip writes and
  by-ID writes. In a multi-height applied batch (including conversion), a
  transaction section **larger than 64 KiB** starts a fresh frame with a
  256 KiB target. Split at that limit as needed. Its extension can share
  the final frame. Flush before the next height, even if the extension is
  absent, and select the target for that height independently.
* Stream 2 targets 128 KiB and flushes after each AD proof. Both streams
  flush at batch end.

Codec 0 requires `S = U`. Codec 1 is exactly one standard Zstd frame using
the file dictionary. Require the **exact** decoded window size, including
the mantissa, to be at most 1,048,576 bytes. A dictionary ID may be absent
or zero. A nonzero ID must match the formatted dictionary. The content
size and Zstd content checksum are optional. Check each if present.
Reject skippable frames, concatenation, extra input or an output other
than U bytes. Check the frame CRC before decompression, then
the content CRC. The catalog hash is `H(the exact stored frame including
the 32-byte header and table)`. Verify it on read-back, inspection, backup
verification and repair. A section ID alone cannot detect every change
to the stored bytes.

Each part entry has this layout.

| Offset | Field | Encoding |
| ---: | --- | --- |
| 0 | Section ID | `[32]` |
| 32 | Kind | `u8`, 102 transactions, 108 extension, 104 AD proofs |
| 33 | Reserved | `[3]` |
| 36 | Block height | `u32` |
| 40 | Offset in the original section | `u32` |
| 44 | Complete original length | `u32` |
| 48 | Length of this part | `u32` |

The decoded payload concatenates the listed parts in table order. Their
lengths sum to U. The starting position in this payload is the sum of
preceding lengths. Each part fits the original length. The parts of one
section agree on identity, kind, height and original length. In section
order they cover exactly `[0, original length)` without overlap or gaps.
Within a frame each section ID occurs at most once.
Only an empty section can have a zero-length part, exactly one at offset
zero. A zero-length frame is literal with one such part. Stream 1 contains
102 and 108, stream 2 contains 104. A preserved untyped legacy section
may use kind 0 in stream 1. Height 0 means an unknown legacy height.
Both exceptions require a lookup by full ID and cannot supply a canonical
height lookup. Preserve the original bytes, including any preamble.

For an applied frame the entries follow ascending height, then kind
and part offset. For one request, intersect the selected part ranges with
the requested byte ranges. Read and check a given frame once. Accept only
the section ID belonging to the pinned header. Reassembly is bounded by
the caller's section limit. A missing continuation is an error.

## Authoritative state rows

The following are the bytes supplied to redb. Its page layout belongs
to redb. The key types below are part of the schema. All values are byte
slices. A file offset is always relative to byte zero of its own file.

| Table and key | Value in field order |
| --- | --- |
| `state_meta` string `block_files` | `u16 version=1, store[16], dictionary H[32], u64 next_number` |
| `block_files_v1` redb `u64` number | `u8 stream, u8 sealed, u32 end, H[32]` |
| `block_frames_v1` byte key `u8 stream, be32 last, be64 number, be32 offset` | `u32 first, u32 frame_length, frame H[32]` |
| `block_by_id_v1` byte key `section_id[32]` | `u8 status` and the fields below |
| `block_removed_v1` redb `u32` first height | redb `u32` exclusive limit |
| `block_links_v1` redb `u64` number | redb `u64` reference count |
| `block_side_height_v1` byte key `be32 height, section_id[32]` | redb unit, zero bytes |
| `block_active_v1` byte key `be64 number, be32 offset` | `frame H[32]` then the exact 32-byte frame header and its `52 * count` descriptor bytes |

An active file has `sealed = 0`, a zero hash and an exclusive end just
after its last committed frame, or just after its padded prefix. At seal,
pad the last page, set `sealed = 1` and set end to `4096*N`. The hash
then covers all data, the checksum table and parity. Sealed length is
derived from end by the shared rule. End never includes the table or parity.
Require `1 <= number < next_number` for every file, even after pruning.
Require `next_number >= 1` and at most one active file per stream.
For either status, `padded_prefix <= end <= 67,108,864`. A sealed end
must be divisible by 4,096. Every location must start at or after the
padded prefix and end at or before the pinned end, in the stream of the
corresponding kind. Reference lists follow increasing (number, offset)
order with no overlaps.

An applied row covers the inclusive portion of a frame still on the
applied branch. Require `lowest <= first <= last <= highest` and
`first >= 1`. In key order within one stream, adjacent rows must satisfy
`previous.last <= next.first`. Equality allows continuations. A writer
filling a gap must stop at a neighboring interval boundary. A late
section may instead be stored by ID. Check the full-ID table first.
Otherwise seek to `(stream, height, 0, 0)` and visit rows until the
stream changes or `first > height`. Include ties and continuations.
Use only matching IDs at the requested height. Only after these two
lookups miss may the reader consult the legacy source.

Status 0 is a one-byte deletion marker. Status 1 is followed by
`u8 kind, u32 height, u32 original_length, V count` and that many
`u64 number, u32 offset, u32 frame_length, frame H[32]` references in
section order, one per distinct frame. Require at least one reference.
A by-ID entry takes precedence over height lookup and the old database.
Keep submitted, side and displaced sections readable this way. Preserve
the header-derived section-height catalog and its pruning tombstones.
Deleting one section must not hide neighbors sharing a frame.

### Changing the applied interval

* On rollback to height R, visit rows with `last > R`. For each displaced
  section in their logical intervals, gather all its locations. Install
  a status-1 row only if no by-ID row already exists. Preserve deletions
  and replacements. Drop rows with `first > R`, otherwise change their
  last height to R. Commit all changes together. The physical part table
  stays unchanged. A frame may have references of both kinds.
* When applying a section already stored by ID, a matching status-1 row
  can remain its sole reference. To change to a height lookup, publish
  all its locations and remove its override in one transaction. A
  deletion can be replaced only by an explicit, verified write permitted
  by the pruning floor.
* Pruning advances one persistent floor, the greatest of all contiguous
  prefixes requested for removal plus one. Drop rows ending below it,
  raise `first` on straddling rows, and evict by-ID sections of known
  lower heights including those of side headers. Suppress legacy reads
  below the floor. For isolated deletions use status 0. Coalesce touching
  or overlapping pending deletion intervals, preserving every disjoint
  interval until processed. A deletion marker can be discarded only
  when neither a physical interval reachable by height nor a legacy
  source can expose that section. An unknown height alone never justifies
  deletion.

The removal table stores the coalesced union of nonempty, positive,
half-open height ranges. An interval starting at 1 defines the floor.
A former archive may also have gaps. Split an applied interval around
an interior gap, retaining two references to the same physical frame.
Expiring only proofs clips the proof stream without advancing the
all-section floor.

The two derived tables change atomically with the primary rows. Count
one link per applied interval and one per location in each status-1
row. Include a count of zero for files pending retirement. Index only
status-1 rows of known height in the side-height table. Validate a zero
count against both primary tables before retiring a file. Readers pin
a generation before opening their state transaction. Readers starting
after retirement need not delay unlinking.

### Publication and recovery

**Windows directory entries.** The directory syncs below apply on Unix.
Windows requests a full flush of each file, including its metadata. The
node has no verified barrier that makes a new filename durable before the
catalog commit on Windows. This applies to ordinary block writes, rollover
and repair as well as conversion. A power loss could leave a durable
reference to a missing file. Recovery stops if it cannot open a referenced
file. The simulated power cuts test the publication order under the model's
directory-sync assumption. They do not establish that guarantee on Windows.
See [Windows backup and recovery](operator-recovery.md#windows-power-loss).

1. Append data before referring to it in the same state transaction
   that advances the applied chain. A light commit may leave an unsynced
   tail. Before **any** durable commit or database close, sync all files
   it can name, the directories of new files, and the state tree journal.
   Stop publication and prevent a later close from committing if sync fails.
2. Once a prefix is durable, leave the whole last page untouched.
   Pad to the next page before syncing and resume on that boundary.
   The active catalog end excludes this padding. On restart compute
   `padded = 4096 * ceil(end / 4096)` for each committed active file.
   Require at least `padded` bytes and verify that `[end, padded)` is
   all zero. Truncate only the tail beyond `padded` before reuse, then
   append at `padded`. For the example proof file this means 8,192,
   even though the row stores 4,229. Missing or damaged promised bytes
   are an error. A sealed file is immutable and must have its exact
   sealed length.
3. Remove references durably before unlinking a file. Wait for old snapshots
   to release it and sync the directory after unlink. Reclaim only
   files without surviving references. A new store
   never adopts or cleans another store's directory.

### Repair

For each physical frame of an active file, keep exactly one active layout
row in the state transaction that publishes the frame. It contains no
payload. The key points to the start of the frame header. The count and
stored length in the header determine the exact extent. Include frames
whose logical references have since been clipped or removed. Verify all
physical frame hashes and padding while computing parity. Remove the
layouts in the same transaction that seals or retires the file.

Recover a sealed file only if the regenerated data, checksum table and
parity reproduce its full hash. For active files, use the saved part
lengths and offsets to assemble one bounded frame from full sections.
Require the catalog length and hash of the exact encoded frame before
installation. This covers witnesses even when a section ID omits them.
When a compressor cannot reproduce the recorded bytes, keep the original
and report the failure.

Serialize replacement of an active file with appends. Recheck that a
current reference still names the frame. Sync the active end, write a
separate file, sync and check the copy, rename, then sync the directory
before appending again. A repair never creates or restores a logical
reference. Snapshots opened before pruning cannot reverse it.
