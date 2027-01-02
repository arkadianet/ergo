# Mainnet block compression measurements, 2027-01-02

**Use level 3, 64 KiB ordinary body frames and a 256 KiB cap for large
transaction sections in multi-height batches.** New stores use the mixed
112 KiB dictionary. Together these changes saved **422 MB of body frame
bytes (5.56%)** in a [replay of nearly 1.95 million heights](#packing-policy-for-batched-writes)
with fixed batches. A separate [dictionary replay](#dictionary-replay)
preserved the archive's original frames and included proofs. It saved
279 MB overall. The two estimates overlap and should not be added.

The new cap applies to future batched writes on existing stores too.
They keep their pinned dictionary, including on rollover. Upgrading a
binary leaves all previously stored frames unchanged. No migration or
background rewrite runs.

## Disk inventory

The local 0.20.0 mainnet node reported full, header and maximum peer
heights of 1,951,413 at 14:49 AEST. These are filesystem measurements
on the running node, including the two active block files. The four
components exclude unrelated operator logs, backups and other databases.
GB and MB are decimal. KiB and MiB are binary.

| Component | Allocated bytes | Apparent bytes | Share of allocation |
| --- | ---: | ---: | ---: |
| `blocks-<store id>/` | 13,631,950,848 | 13,631,083,784 | 62.75% |
| `indexer.redb.files/` | 5,310,922,752 | 5,295,134,064 | 24.45% |
| `state.tree/` | 1,049,186,304 | 1,049,159,048 | 4.83% |
| `state.redb` | 1,730,478,080 | 2,155,876,352 | 7.97% |
| **Total** | **21,722,537,984** | **22,131,253,248** | **100%** |

The 114 body files used 7,774,375,936 allocated bytes and the 86 proof
files used 5,857,562,624. The directory itself accounts for the remaining
12,288 bytes. Proof retention varies by store. The
[sealed index experiment](storage-format-index.md#sealed-index-compression-experiment-2027-01-02)
saved 1.28–1.47 GB at a substantial warm latency cost. Index version 1
stays unchanged.

To measure the same components, run both commands in the data directory.
Select the attached store ID if multiple block directories exist.

```sh
du -B1 -s blocks-* indexer.redb.files state.tree state.redb
du -b  -s blocks-* indexer.redb.files state.tree state.redb
```

## Dictionary replay

Recompress the exact decoded payload of every sealed frame at level 3
with the new dictionary. Keep the part tables and frame boundaries, use
the literal fallback, and decode each compressed result to check the
original bytes. The counts include training heights. The disjoint samples
below measure performance on other heights.

| Stream | Sealed files | Frames | Original bytes | Mixed dictionary bytes | Bytes saved |
| --- | ---: | ---: | ---: | ---: | ---: |
| Bodies | 113 | 293,021 | 7,553,993,073 | 7,236,259,810 | 317,733,263 |
| Proofs | 85 | 188,251 | 5,687,276,496 | 5,726,124,394 | −38,847,898 |
| Total | 198 | 481,272 | 13,241,269,569 | 12,962,384,204 | 278,885,365 |

Bodies shrank by 4.21% and proofs grew by 0.68%, yielding 2.11% net.
These totals include frame headers and part tables. They exclude the active
tails, file prefixes, padding, seals and database rows. Actual allocation
on a fresh sync depends on batch sizes, durability boundaries and retained
proofs.

## Block file trials

Linux, Ryzen 9 5950X, release build of `ergo-storage`, Zstd 1.6.0. The
baseline block code at `faeb3b24aba1` matches `perf/lean-node-0200`
(`959a7a6a0ede`). Measure one configuration per process on a pinned
logical CPU. Report the median of three runs per metric. The host was
shared, so small timing and RSS differences are within run-to-run noise.

* Take 2,048 consecutive heights starting at each of 100,000, 300,000,
  500,000, 650,000, 750,000, 805,000, 900,000, 1,060,000, 1,320,000,
  1,510,000, 1,700,000, 1,800,000, 1,900,000 and 1,943,000.
  The 28,672 transaction version markers give 4,096 v1 and 8,192 each
  of v2, v3 and v4. Bodies include the extensions, totalling 458,710,951
  raw bytes. The final window alone contributes 43% of these bytes. Avoid
  extrapolating its weight to the archive. The last three windows also
  supply 6,144 AD proofs totalling 255,990,201 bytes.
* Start a fresh encoder per batch. Flush after each proof and at each
  batch boundary. Use the real frame encoder, file appends, rollover
  and seals, including the last file. File sizes include prefixes, part
  tables, padding at seal, checksums and parity. The trials omit intermediate
  durability padding, catalog commits, validation and networking.
* Write CPU is scheduled thread time from Linux `schedstat` covering
  reading the extracted corpus through the final seal. Peak RSS is
  process `VmHWM` through that point, including the benchmark's locations,
  buffers and prepared dictionaries. The 1 MiB limit applies to the
  decoder window. Neither extraction nor training runs in the measured
  process.
* Warm the files with the same shuffled requests before timing 8,192
  random height reads. Reject a run if `/proc/thread-self/io` reports
  physical read bytes during timing. Each request creates a decoder,
  finds locations in memory, reads each intersecting frame once via
  `BlockFile::read_if`, checks CRCs and assembles the requested sections.
  Body timings cover both transactions and extensions. Proof timings are
  separate. These are storage latencies excluding redb lookup and HTTP.

### Sync batches

Use 16 heights, the persistence worker's batching goal, with the 0.20
dictionary. Actual batches vary from one to 50 blocks.

| Target (KiB) | Level | Sealed MB | Write CPU (s) | Peak KiB | Read p50/p95 (µs) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 3 | 151.837 | 1.900 | 9,616 | 24.84/49.52 |
| 64 | 6 | 149.627 | 3.058 | 10,320 | 27.21/53.17 |
| 64 | 7 | 149.558 | 3.247 | 10,256 | 26.34/52.61 |
| 64 | 9 | 149.504 | 3.763 | 10,348 | 26.51/50.92 |
| 256 | 3 | 134.252 | 1.469 | 10,440 | 38.49/77.50 |
| 256 | 6 | 132.506 | 2.708 | 11,040 | 41.36/80.76 |
| 256 | 7 | 132.420 | 2.876 | 10,928 | 39.77/78.95 |
| 256 | 9 | 132.375 | 3.391 | 10,928 | 40.28/81.71 |
| 512 | 3 | 128.016 | 1.398 | 10,884 | 40.09/97.31 |
| 512 | 6 | 126.294 | 2.720 | 11,284 | 42.83/96.02 |
| 512 | 7 | 126.204 | 2.565 | 11,232 | 40.99/92.56 |
| 512 | 9 | 126.159 | 2.879 | 11,312 | 43.25/103.85 |

At 64 KiB, level 9 saved 1.54% and nearly doubled write CPU. At level 3,
256 and 512 KiB reduced write CPU but increased warm p95 by 56.5% and
96.5% respectively.

### Dictionary, tip and historical controls

Use level 3. A one-height batch models tip packing at 64 KiB. For a
long historical batch, take 512 heights as an upper bound. Actual
conversion also stops after 4 MiB of sections, which can shorten it.

| Batch and dictionary | Sealed MB | Write CPU (s) | Peak KiB | Read p50/p95 (µs) |
| --- | ---: | ---: | ---: | ---: |
| 1, original | 167.913 | 2.047 | 10,560 | 4.26/22.07 |
| 1, mixed | 157.106 | 2.002 | 10,300 | 4.07/21.34 |
| 16, mixed, 64 KiB | 145.769 | 1.779 | 9,584 | 24.03/47.44 |
| 16, mixed, 256 KiB | 131.276 | 1.404 | 10,432 | 38.93/80.30 |
| 16, mixed, 512 KiB | 125.446 | 1.538 | 11,048 | 40.02/96.41 |
| 512, original, 64 KiB | 150.607 | 1.798 | 9,672 | 27.26/53.79 |
| 512, original, 256 KiB | 130.977 | 1.385 | 9,312 | 78.72/114.63 |
| 512, original, 512 KiB | 122.264 | 1.428 | 9,376 | 145.82/203.17 |

The mixed dictionary improved the raw-to-sealed body ratio at 64 KiB from
3.02 to 3.15 for 16-height batches and from 2.73 to 2.92 at the tip.

### Large transactions and range reads

The first prototype kept ordinary bodies at 64 KiB, isolated each transaction
section larger than 64 KiB with its extension, and rebuilt the encoder on
target changes. The 64 KiB row is the unchanged control. All rows used the mixed
dictionary, level 3 and 16-height batches. The range test requests 128
bytes at the midpoint of a large transaction section, cycling through
1,313 shuffled heights for 2,048 reads. Skip decompression for frames
outside the range, as on the API path.

| Large transaction cap | Sealed MB | Write CPU (s) | Peak KiB | Read p50/p95 (µs) | Range p50/p95 (µs) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 64 KiB | 145.769 | 1.956 | 9,500 | 24.40/48.49 | 26.85/59.55 |
| 128 KiB | 141.878 | 1.725 | 10,028 | 26.08/51.52 | 28.82/65.65 |
| 256 KiB | 139.049 | 1.636 | 10,540 | 23.36/40.78 | 29.66/66.36 |
| 512 KiB | 137.348 | 1.620 | 11,268 | 23.71/41.44 | 30.14/74.87 |

Large frames helped some whole-block requests, but each small range
still pays for its intersecting frame. Since range timings varied
on the shared host, a second comparison alternated
the two dictionaries at 64 KiB in eight pairs, reversing order each
pair. Median whole-body p50/p95 was 24.02/45.58 µs with the original
and 23.55/45.37 µs with the mixed dictionary. Range p50/p95 was
22.94/52.51 and 22.48/50.50 µs respectively. Write CPU was 1.796 and
1.782 s, with peak RSS of 9,628 and 9,560 KiB.

### AD proofs

Keep the 128 KiB split cap and flush after each proof. The mixed
dictionary costs 1.03% on this sample. Moving to level 6 would cost
substantially more CPU and raise read latency.

| Level and dictionary | Sealed MB | Write CPU (s) | Peak KiB | Read p50/p95 (µs) |
| --- | ---: | ---: | ---: | ---: |
| 3, original | 224.566 | 2.101 | 10,008 | 10.81/33.60 |
| 6, original | 222.315 | 3.434 | 10,136 | 14.02/45.58 |
| 7, original | 222.258 | 3.564 | 10,152 | 13.69/45.78 |
| 9, original | 222.241 | 3.870 | 10,256 | 13.45/44.45 |
| 3, mixed | 226.870 | 1.987 | 10,168 | 10.52/32.33 |

## Packing policy for batched writes

The writer keeps one encoder per stream per batch. For multiple applied
heights, it isolates each transaction section larger than 64 KiB with
its own extension and caps those frames at 256 KiB. Ordinary frames,
single-height writes and by-ID writes keep the 64 KiB target. The proof
stream and the 1 MiB decode window are unchanged.

To measure the effect across eras, repack the ordered bodies from height
1 through 1,947,408 in batches of 16 with the mixed dictionary at level 3.
Only 34,877 transaction sections (1.79%) exceeded 64 KiB. These totals
include frame headers and part tables and exclude file-level overhead.
The baseline is the writer at `2d7ccf011`.

| Policy | Frames | Body frame bytes | Savings |
| --- | ---: | ---: | ---: |
| Uniform 64 KiB | 352,850 | 7,263,013,606 | — |
| 256 KiB large-section cap | 311,947 | 7,175,131,516 | 87.88 MB (1.21%) |
| Uniform 256 KiB | 149,953 | 6,851,380,394 | 411.63 MB (5.67%) |

Repeating the same batches with the 0.20 dictionary gave 7,597,230,005
bytes at 64 KiB and 7,476,494,837 with the cap, a saving of 120.74 MB
(1.59%) for that dictionary. Comparing the original 64 KiB writer with
the mixed dictionary and cap gives the combined 422.10 MB saving above.
This comparison covers bodies only. The proof stream uses the same
dictionary as the body stream, and its size grew in the dictionary replay.

For timing, use the 28,672-height sample above with the same dictionary,
level and batch size. Each row gives the median of six processes, running
the three policies in all six orders. Read columns give warm p50/p95 in
µs. Measure 8,192 whole bodies and 8,192 ranges at shuffled heights, plus
2,048 ranges restricted to the 1,313 large transaction sections. Each
range starts halfway through a transaction section and covers up to 128
bytes. All timed passes recorded zero physical read bytes.

| Policy | Sealed MB | Write CPU (s) | Peak KiB | Whole body | Range, all heights | Range, large only |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Uniform 64 KiB | 145.769 | 1.790 | 9,562 | 23.28/44.65 | 22.65/33.55 | 23.81/52.47 |
| 256 KiB large-section cap | 139.049 | 1.565 | 10,558 | 23.07/40.11 | 22.43/35.68 | 29.67/65.38 |
| Uniform 256 KiB | 131.276 | 1.419 | 10,460 | 38.67/78.67 | 40.01/76.12 | 48.73/94.29 |

The cap reduced write CPU by 13% and whole-body p95 by 10%. Peak writer
RSS rose by 996 KiB. Small reads within large sections pay for decoding
more data, adding 12.9 µs at p95 in that subset and 2.1 µs across the
sample. The uniform 256 KiB target raised whole-body p95 by 76% and
more than doubled range p95 across the sample. In a single-height control
both the baseline and the capped writer produced 157,105,540 sealed bytes.

For stores pinned to the 0.20 dictionary, six further pairs of runs
alternated which policy ran first. Whole-body p95 went from 48.11 to
43.48 µs and all-height range p95 from 39.49 to 39.43 µs. Large-section
range p95 rose from 50.44 to 64.04 µs. Peak writer RSS went from 9,618
to 10,848 KiB and write CPU from 1.781 to 1.623 s.

## Reproduction

Use a local mainnet block directory with the listed heights and the
same proof coverage. The ignored Linux tests read the source files
directly. They skip the highest numbered file per stream, check sealed
lengths and decode physical frames. They assume one unambiguous set of
sections at each sampled height and fail on gaps or conflicting pieces.
This is a measurement tool for a known archive. Use the normal offline
integrity check to verify the catalog and seals.

Run from the repository root. Choose an available logical CPU for
`taskset`. Use a fresh scratch directory on the filesystem being measured.

```sh
export ERGO_BLOCK_SOURCE="/path/to/data/blocks-<store-id>"
export ERGO_BLOCK_BENCH="$(mktemp -d)"
old="$PWD/ergo-state/src/block_files/mainnet-0.20.dict"
mixed="$PWD/ergo-state/src/block_files/mainnet.dict"
cargo test --locked --release -p ergo-storage --lib --no-run

block_trial() {
  taskset -c 6 cargo test --locked --release -p ergo-storage --lib \
    "block::benchmark::$1" -- --exact --ignored --nocapture
}
block_trial extract
PROOFS=1 block_trial extract
for level in 3 6 7 9; do
  for kib in 64 256 512; do
    DICT="$old" LEVEL=$level KIB=$kib block_trial measure
  done
  DICT="$old" PROOFS=1 LEVEL=$level block_trial measure
done
DICT="$mixed" LEVEL=3 block_trial measure
DICT="$mixed" PROOFS=1 LEVEL=3 block_trial measure
DICT="$mixed" block_trial replay
DICT="$mixed" PROOFS=1 block_trial replay

# Compare the three packing policies with the default mixed dictionary.
KIB=64 block_trial measure
ADAPTIVE=1 block_trial measure
KIB=256 block_trial measure
BATCH=1 ADAPTIVE=1 block_trial measure
KIB=64 block_trial repack
ADAPTIVE=1 block_trial repack
KIB=256 block_trial repack
for trial in measure repack; do
  DICT="$old" KIB=64 block_trial "$trial"
  DICT="$old" ADAPTIVE=1 block_trial "$trial"
done
```

Repeat each measured configuration in a fresh test process. Set
`BATCH=1` or `BATCH=512` for the other batch sizes in `measure`. Without
`ADAPTIVE`, the benchmark uses a fixed target of `KIB` KiB (default 64 for
bodies and 128 for proofs). With `ADAPTIVE=1`, `measure` uses `KIB` as
the large transaction cap, defaulting to 256. Supplying `LEVEL` prepares
a replacement compression dictionary before timing so all matrix rows
include the same startup procedure in peak RSS.

`repack` requires sealed transaction sections and extensions in physical
height order from 1 through 1,947,408. It always uses batches of 16 and
reads the archive directly. Its `ADAPTIVE=1` mode uses the production
cap, ignoring `KIB`.

### Rebuild the mixed dictionary

For each start height above, take 256 heights starting 10,000 blocks
earlier. Concatenate each height's full transaction section and then
its extension in ascending height order, including preambles. This
gives 512 v1 and 1,024 each of v2, v3 and v4. No AD proofs are in this
training set. The extraction test pins the BLAKE2b-256 digest of these
51,181,523 bytes. Train on 8 KiB chunks using the Zstd 1.5.5 CLI
(the writer uses the workspace's 1.6.0 library).

```sh
zstd --train -B8192 --maxdict=114688 --dictID=276127034 -T1 \
  "$ERGO_BLOCK_BENCH/Body.train" -o "$ERGO_BLOCK_BENCH/mixed.dict"
cmp "$mixed" "$ERGO_BLOCK_BENCH/mixed.dict"
```

The 114,688-byte result hashes to
`950d3d32e53a56ed043640683aaffd2e726526c0e0a030eee49d454dd241c9a0`.
The original `train_block_dictionary` example reproduces the 0.20 dictionary.
Its bytes remain available to offline repair if an old store's only
prefix is damaged. The catalog hash selects the matching dictionary.
