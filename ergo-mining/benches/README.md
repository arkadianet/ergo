# Candidate assembly benchmarks for 0.21.0

The [workload test](../tests/it/engine_published_parity/candidate_workloads.rs) times one call to
`generate_candidate_with_failures_cancellable`. It starts from a committed UTXO snapshot, a
mempool snapshot and resolved rent boxes. The measurement includes policy and dependency
ordering, script validation, fee collection, AVL dry run or proof lookup, commitments,
extension construction, the independent full block check and work generation. It excludes
fixture setup, pool publication, rent discovery, engine scheduling, submission and PoW.

## Results

Baseline `5947be58b` (0.20.0) and the optimized builder used the same test harness and
dependencies. Measurements are before → after on a shared Linux x86-64 Ryzen 9 5950X host
using Rust 1.99.0 release builds, CPUs 8–11 and four Rayon workers. Each binary ran three
warmups and 21 timed builds in each of 12 paired rounds. We rotated the cases and
alternated which binary ran first. The median and nearest-rank p95 use all 252 samples
per binary and case. No rounds were discarded.

| Case | Median ms | Reduction | p95 ms | Allocator calls (k) | Heap MB |
| --- | ---: | ---: | ---: | ---: | ---: |
| minimal | 0.92 → 0.91 | 1.5% | 1.17 → 1.14 | 7.8 → 7.7 | 1.14 → 1.13 |
| tip | 41.28 → 37.02 | 10.3% | 51.55 → 46.94 | 410.5 → 349.8 | 91.25 → 83.61 |
| update | 31.24 → 27.11 | 13.2% | 42.47 → 51.91 | 363.9 → 306.1 | 54.61 → 47.16 |
| refresh | 30.12 → 26.34 | 12.6% | 40.85 → 38.40 | 350.0 → 292.2 | 53.84 → 46.26 |
| saturated | 36.42 → 28.65 | 21.3% | 54.61 → 40.69 | 433.5 → 308.2 | 66.29 → 51.31 |
| size | 22.83 → 19.57 | 14.3% | 32.51 → 25.52 | 270.7 → 221.5 | 40.62 → 34.86 |
| signed | 85.97 → 83.75 | 2.6% | 114.39 → 107.46 | 355.1 → 299.7 | 94.83 → 87.80 |
| rent | 43.97 → 36.82 | 16.3% | 57.80 → 54.00 | 527.4 → 393.0 | 85.91 → 72.64 |
| epoch | 41.85 → 34.20 | 18.3% | 56.67 → 47.38 | 515.1 → 389.0 | 76.92 → 64.38 |

The `update` p95 rose in the main run. One optimized round had a 55.64 ms median, with
slower selection, dry run and assembly. In 100 further paired rounds of 11 builds,
median time was **32.45 → 27.81 ms** and p95 was **56.63 → 49.81 ms**. The optimized
median was lower in 92 of these 100 rounds. Tail latency varies with host load.
Treat small changes, especially `minimal` and signature-heavy `signed`, cautiously.

Allocator counts and cumulative bytes requested per build come from separate glibc
`libmemusage.so` runs with one Rayon worker. Subtracting totals for one measured build
from totals for eleven, then dividing by ten, removes nearly all fixed harness and fixture
costs. Calls include malloc, calloc and realloc. MB are decimal and measure allocation
traffic. They do not measure peak memory or RSS.

## Workloads and checks

All cases use a fixed parent timestamp, mainnet v4 rules after EIP-27, an 8,000,000 cost
limit, a 500,000 safety gap and a custom extension field. Synthetic transactions spend
cheap `sigmaProp(true)` boxes and pay the real fee proposition. Four-deep families arrive child first
and read an already spent in-block output as a data input. Every build checks the pinned
work message, pooled count, fees, cost, section bytes, expected proof-cache disposition
and request count. The first build also checks rent counts, the canonical section writer,
epoch fields and requested proofs. The ordinary test suite includes the chained rent case.

| Case | Pool and scenario | Pooled txs | Rent inputs | Cost | Section bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| minimal | Emission only, cold proof and AVL caches | 0 | 0 | 13,266 | 461 |
| tip | 512 independent spends, cold caches | 512 | 0 | 7,347,014 | 102,419 |
| update | 512 chained, rotate a family to change ordering on the same tip | 512 | 0 | 7,359,814 | 106,515 |
| refresh | 512 chained, unchanged on the same tip | 512 | 0 | 7,359,814 | 106,515 |
| saturated | 2,048 chained, cost limited | 521 | 0 | 7,488,750 | 108,370 |
| size | 512 chained, 100,000-byte cap with fee reserve | 386 | 0 | 5,554,310 | 80,417 |
| signed | 256 chained plus 125 captured mainnet P2PK spends | 381 | 0 | 6,843,134 | 150,474 |
| rent | 512 chained plus 384 rent boxes | 473 | 303 | 7,486,308 | 119,752 |
| epoch | Rent case at an epoch boundary plus 16 atomic requests | 471 | 214 | 7,491,114 | 116,656 |

The cold cases model a tip change by resetting failure memory and both caches against the
same deterministic parent. `update` alternates two orders and always misses the proof
cache on a warm AVL base. Other full cases hit after warmup. Script and final block
validation still run on hits. The signed case resolves original input boxes from local
AD proof replay fixtures and keeps their original transactions and witnesses. The rent
cases mix recreations, full consumption, token merges and distinct payout indices. A 15%
rent cost ceiling forces a smaller second attempt. The epoch fixture supplies all 1,024
voting headers and requests transactions already in the pool. Its 471 pooled transactions
exclude the 16 requests.

## Hot path findings

- `candidate_selection.rs` handles live selection. `tx_selection.rs` supplies the cost
  gap and a separate budget-only helper, now available with borrowed entries. The builder
  plans dependencies once for rent and selection and borrows pending entries even on retries.
  It avoids decoding scripts just to establish an empty data-input list. Nonempty lists
  and context extensions use the full reader. Selection always validates the block form.
- `candidate.rs` retains checked bodies, indexes fees once and reuses the selection overlay.
  `coinbase.rs` consumes unspent fee boxes in block order. Trimming unwinds spends, outputs,
  fee order, costs and section bytes together. On the saturated pool, median selection
  time fell from 20.49 to 16.96 ms and the extra rent-planning pass (3.78 ms) disappeared.
- `storage_rent_claim.rs` reuses box IDs and fees based on received byte lengths across
  attempts. Within an attempt it reuses token buffers and recalculates payout dust only
  when the encoded index grows. Every attempted claim still undergoes validation for its
  exact cost. Median rent work fell from 10.14 to 6.32 ms in the rent case. The builder now
  counts shared dependency planning under selection, so compare total times first.
- `state_view.rs` compares the parent ID, state root, ordered checked IDs, lengths and
  complete canonical transaction bytes including witnesses. It saves an owned key only
  after a successful dry run on the expected tip. On unchanged refreshes this phase fell
  from 142 to 12 µs. `candidate_proof.rs` reuses the checked IDs and witness digests and
  derives the root from the first requested path when generating membership proofs.
- `assembled_block.rs` and `extension_builder.rs` retain the exact bytes used to enforce
  the section limits. They fill in the fixed-width header ID, decode the sections and run
  the peer block validator before publishing work. The signed case still spends most of
  its time in transaction selection and independent validation.

## Reproduction

Run from the repository root. On Linux a RAM-backed temporary directory speeds up the
untimed history fixture. Omit `TMPDIR` on systems without a suitable directory.

```sh
cargo test --locked -p ergo-mining
TMPDIR=/dev/shm RAYON_NUM_THREADS=4 MINING_SAMPLES=21 MINING_RAW=1 \
  cargo test --locked --release -p ergo-mining --test it benchmark_candidate_workloads \
  -- --ignored --nocapture --test-threads=1
```

Set `MINING_CASE` to one case name from the results table to isolate it. The optional
`sample_us` columns after the name are elapsed, setup, emission, rent, selection, dry run,
roots and final assembly. They are wall times in microseconds.

For a paired comparison, use the benchmark-only commit `b148bab3c` as the baseline, or
apply only the changes under `ergo-mining/tests/it/` to `5947be58b`. Build the baseline
and the optimized version with the same toolchain and dependencies. Save each executable
printed by `cargo test --locked --release -p ergo-mining --test it --no-run` under a
distinct name. The following example assumes the saved names are `./before` and `./after`
and CPUs 8–11 are available. The Python 3 runner needs only the standard library.
Omit `--allocations` if glibc's `libmemusage.so` is unavailable.

```sh
TMPDIR=/dev/shm RAYON_NUM_THREADS=4 taskset -c 8-11 \
  python3 ergo-mining/benches/compare_candidates.py ./before ./after --allocations
TMPDIR=/dev/shm RAYON_NUM_THREADS=4 taskset -c 8-11 \
  python3 ergo-mining/benches/compare_candidates.py ./before ./after \
  --case update --rounds 100 --samples 11
```
