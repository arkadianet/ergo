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
usable. A damaged table or parity can be recomputed from intact data.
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
| 56 | Reserved | `[4]` |
| 60 | Prefix check | `C(bytes[0..60])` |
| 64 | Dictionary | `[D]` |
| 64+D | Padding | to the next 4,096-byte boundary, zero bytes if already aligned |

**Every file contains the complete dictionary**, including files containing
only raw frames. Compare the store's expected hash, the prefix hash and the
hash of the bytes in *that file* on first open. A cached dictionary does
not excuse a damaged local copy. Keep one immutable dictionary in memory
per store, shared by both streams and all readers. Check additional copies
by streaming them through the hash. Use the embedded bytes as the Zstd
dictionary. Its Zstd identifier alone does not establish identity.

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
within these bounds.** The current writing targets of 64 KiB for stream 1
and 128 KiB for stream 2 are policy. They may change between frames in
one file. Neither target is needed for decoding or locating a frame.

Codec 0 requires `S = U`. Codec 1 is exactly one standard Zstd frame,
with window at most 1 MiB and the file dictionary. Reject skippable frames,
concatenation, an inconsistent declared content size, extra input or an
output other than U bytes. Check the frame CRC before decompression, then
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

An active file has `sealed = 0`, a zero hash and an exclusive end just
after its last committed frame, or just after its padded prefix. At seal,
pad the last page, set `sealed = 1` and set end to `4096*N`. The hash
then covers all data, the checksum table and parity. Sealed length is
derived from end by the shared rule. End never includes the table or parity.

An applied row covers an inclusive height interval. Seek to the first key
for the stream with `last >= height`, continuing over all matching rows,
including ties and continuations. The interval is the portion still on
the applied branch. A rollback can shorten the upper bound of a frame
spanning the fork. Move displaced sections to the full-ID lookup in
the same transaction. A frame can consequently have both kinds of
reference. The physical part table never changes.

Status 0 is a one-byte deletion marker. Status 1 is followed by
`u8 kind, u32 height, u32 original_length, V count` and that many
`u64 number, u32 offset, u32 frame_length, frame H[32]` references in
section order, one per distinct frame. Require at least one reference.
A by-ID entry takes precedence over height lookup and the old database.
Keep submitted, side and displaced sections readable this way. Preserve
the header-derived section-height catalog and its pruning tombstones.
Deleting one section must not hide neighbors sharing a frame.

### Publication and recovery

1. Append data before referring to it in the same state transaction
   that advances the applied chain. A light commit may leave an unsynced
   tail. Before **any** durable commit or database close, sync all files
   it can name, the directories of new files, and the state tree journal.
   Stop publication and prevent a later close from committing if sync fails.
2. Once a prefix is durable, leave the whole last page untouched.
   Pad to the next page before syncing and resume on that boundary.
   A sealed file is immutable. On restart the recovered state rows determine
   the valid ends. Check referenced lengths and identities. Ignore uncommitted
   tails, truncate them before reuse and preserve the last published page.
   Never silently shorten a committed prefix.
3. Remove references durably before unlinking a file. Wait for old snapshots
   to release it and sync the directory after unlink. Merge every pruned
   range. Reclaim only files without surviving references. A new store
   never adopts or cleans another store's directory.
