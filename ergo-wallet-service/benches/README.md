# Wallet performance measurements

The baseline is `5947be58be53` with the same two benchmark sources and
`[[bench]]` entries as the optimized wallet. Both builds used the locked
dependencies, the default Cargo bench profile, and Rust 1.99.0 on a shared
Linux host with a Ryzen 9 5950X. The benchmark dependency features matched
between builds.

## Results

| Workload | Before, boxes/s | After, boxes/s | Speedup |
|---|---:|---:|---:|
| Exact scripts, matching only | 187,420 | 74,206,427 | 396× |
| Live block apply | 622,321 | 1,102,603 | 1.77× |
| Full rescan, no rules | 199,325 | 395,876 | 1.99× |
| Full rescan, 32 exact scripts | 91,588 | 364,255 | 3.98× |
| Full rescan, 32 mixed rules | 100,948 | 327,572 | 3.24× |
| UTXO publication | 178,795 | 279,270 | 1.56× |

| Operation | Before, µs/op | After, µs/op | Speedup |
|---|---:|---:|---:|
| Select from 32, ERG only | 1.423 | 0.670 | 2.12× |
| Select from 10,000, ERG only | 1,161.84 | 235.38 | 4.94× |
| Select from 10,000, 8 token IDs | 2,331.64 | 720.93 | 3.23× |
| Reduce 64 P2PK inputs | 61.41 | 42.22 | 1.45× |
| Sign 64 P2PK inputs | 6,881.01 | 5,025.25 | 1.37× |

| Peak process RSS | Before, MiB | After, MiB | Change |
|---|---:|---:|---:|
| Full rescan, no rules | 23.10 | 17.08 | −26.1% |
| Full rescan, 32 exact scripts | 23.34 | 17.73 | −24.0% |
| Full rescan, 32 mixed rules | 24.65 | 18.87 | −23.5% |
| UTXO publication | 31.23 | 30.08 | −3.7% |

The isolated predicate test repeatedly matches a small set of decoded boxes.
Its large speedup comes from indexing exact script bytes and parsing the 32
rule constants once. The rescan rows include decoding, matching, database
writes and page construction. They give a better estimate of the combined
effect for these fixtures.

## What the benchmarks measure

- `scan` makes 131,072 calls to the registry using 128 predecoded boxes and
  32 exact R1 equality rules. Each group of 128 has one hit.
- `live` applies prebuilt wallet payloads for 512 blocks, committing once per
  block. Preparing the payloads and header index is untimed. The process
  retains all the payloads, so its peak RSS is unsuitable for estimating
  rescan memory.
- `rescan`, `rescan_rules`, and `rescan_mixed` call `WalletService::rescan_full`
  on a generated chain. Each of the 512 blocks contains 32 transactions with
  four outputs each. Each output carries one token. The wallet owns one
  output per block and the next transaction spends it. The chain generates
  pages of up to 256 blocks on demand. Timed repetitions replace the history
  left by the previous run. The fixtures use zero rules, 32 exact R1 rules,
  or eight each of R1 equality, token membership, AND and OR. The mixed
  fixture gives the owned box two scan memberships.
- `utxo` publishes 8,192 verified staged boxes into the wallet tables.
  Creating the staging rows is untimed. Chain traversal and state root
  verification belong to the chain adapter and are outside this benchmark.
- `selection_signing` selects from deterministic summaries for 32 or 10,000
  candidates. The token workload requests eight token IDs out of 32.
  Separate measurements reduce a 64-input P2PK transaction with an explicit
  context and sign it with the legacy synthetic context and the usual OS
  randomness. All 64 proofs are verified outside the timed loop.

The service uses redb's in-memory backend with real transactions. Absolute
rates exclude network time, node disk reads and durable filesystem flushes.
Peak RSS includes fixture generation, redb pages, the allocator and result
checks for the entire process. It is a high-water mark for this fixture.
Mainnet box sizes, rule selectivity, history length and hardware will all
affect the results.

## Reproduce

From the workspace root, run the two targets independently.

```sh
cargo bench --locked -p ergo-wallet-service --bench scanning
cargo bench --locked -p ergo-wallet --bench selection_signing
```

To compare revisions, put the same [scanning harness](scanning.rs) and
[selection and signing harness](../../ergo-wallet/benches/selection_signing.rs)
in both checkouts. For a revision predating the benches, copy only the two
`[[bench]]` entries from the corresponding crate manifests as well.
Build each target with `--no-run`. Use the executable path Cargo prints
for each build. To measure one workload on Linux without counting Cargo
or compilation in peak RSS, set `scan_bin` to that build's scanning executable.

```sh
WALLET_BENCH=rescan_mixed /usr/bin/time -f 'peak RSS %M KiB' "$scan_bin"
```

Run the six scanning workloads in separate processes, repeating both builds
seven times and alternating which runs first. Run the selection and signing
executable once per build per pass. Each process warms up once per workload
and reports a median of five runs for scanning or seven batches for the
portable wallet. The tables use the median of the seven process medians and
the median of the seven RSS readings. Speedups use the unrounded baseline
time divided by the optimized time. The host is shared, so small differences
can reflect scheduling noise.
