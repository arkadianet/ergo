# Storage draft 1 examples

See the [block](../../docs/storage-format.md) and
[index](../../docs/storage-format-index.md) layouts. Run
`python3 scripts/storage_vectors.py` from the repository root for an
independent byte comparison. Use `--write` only to regenerate fixtures
after reviewing a change to the draft. All names here are short aliases.
All three block files carry the catalog store ID
`000102030405060708090a0b0c0d0e0f` at bytes 56 through 71.

* [body.blk](body.blk) is sealed block file 1. Two data pages are
  followed by eight checksum bytes and one parity page. It contains
  transaction and extension sections from
  [blocks 1 and 2](../mainnet/blocks_1_5.json), using
  [their headers](../mainnet/headers_1_10.json).
* [proof.blk](proof.blk) is active proof file 2. The committed end is
  4,229. The remaining bytes are sync padding. Its proof is an opaque,
  synthetic seven-byte value to exercise the envelope. It is not an AVL
  proof of the second block. Both files embed the same 128-byte
  dictionary. Their Zstd frames contain single literal blocks, making
  the examples independent of compression heuristics.
* [catalog.json](catalog.json) lists the corresponding state rows
  and four complete box IDs. File numbers are decimal redb integers.
  Frame keys and values are hex. The all-ff key demonstrates a deletion
  marker. The status-1 override names both frames of the first transactions
  section. The derived counts include both references. The side-height
  key is hex and the empty string is a zero-byte unit. The two half-open
  removal intervals illustrate a gap. The active proof layout contains
  its independent hash and complete frame prefix. The box IDs are test
  expectations.
* [directory.idx](directory.idx), [run.idx](run.idx) and
  [manifest.bin](manifest.bin) are a two-height example of the numbered
  directory, 34 sorted entries and either manifest copy. Use a two-height
  test interval in place of the production 512-height interval. Both
  directory records allow direct reads (layout 1).
* [branches.idx](branches.idx) is an independent tree-structure fixture
  outside the manifest. It has two leaves, a removal and three synthetic
  token rows. The middle row's description occupies 4,200 bytes. Its
  value spans pages 2 and 3. Page 5 is the root. Its artificial interval
  starts at 3 so a removal can mask a value from a previous interval.
* [tokens.idx](tokens.idx) is a separate structural fixture for a token
  history entry, a live box with one token, its unspent listing and
  its balance position. The synthetic rows exercise the encodings.
* [two-lanes.blk](two-lanes.blk) is a separate sealed file numbered 3.
  It has 65 data pages, 260 checksum bytes and two parity pages. The
  first frame contains 63 pages of repeating byte values 0 through 255.
  The second starts at 262,228. Its 16-byte Zstd payload requires a
  dictionary match and expands to exactly the 128 dictionary bytes.

## Reassemble an output

| File | Frame offset | Decoded bytes | Contents |
| --- | ---: | ---: | --- |
| Body | 4,096 | 139 | Start of the first transaction section |
| Body | 4,328 | 268 | Remaining 235 bytes and the 33-byte extension |
| Body | 4,732 | 443 | Second transaction section and its extension |
| Proof | 4,096 | 40 | Header ID, length and seven proof bytes |

Both transactions occupy 341 bytes after a 33-byte preamble. Each has
one 34-byte input and two outputs of 240 and 63 bytes. The first output
therefore occupies `[71, 311)` of the first section. Take `[71, 139)`
from the first decoded frame and `[0, 172)` from the second. Here the
token table is empty. Append the first transaction ID and `00` for the
output index. The 273-byte result hashes to
`71bc9534d4a4fe8ff67698a5d0f29782836970635de8418da39fee1cd964fcbe`.
This equals bytes `[34, 66)` of the second transaction section. Its
spending proof is `00 00`. That transaction's input number is 0 because
it spends box 0. The preceding transaction also has an input number 0,
this time for the protocol-genesis exception. The directory retains
that wire input. The height-1 API input number list stays empty.
