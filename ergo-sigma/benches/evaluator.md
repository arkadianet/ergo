# ErgoScript reduction benchmarks

The harness times `reduce_tree_with_cost` on already parsed scripts. It checks the expected proposition and JIT cost for every reduction. Parsing fixtures and the first reduction happen before timing. The results cover warmed evaluator work and exclude proof verification and transaction processing.

The mainnet cases replay 134 DEX/oracle, 895 emission and 201 treasury spends of three contracts. The synthetic cases use serialized scripts, including a 32-input filter/map/fold, 64-item integer collections, early and late predicate exits, R4 and script reads, four tokens per input, and one or sixteen substitutions into a DEX template.

## Reproduce

Keep the same files in `ergo-sigma/benches` for both builds. From the workspace root, save each executable with its corresponding evaluator revision. Choose an available logical CPU for the comparison.

```sh
python3 ergo-sigma/benches/run-evaluator.py --save target/before
# Build again with the optimized evaluator.
python3 ergo-sigma/benches/run-evaluator.py --save target/after
taskset -c 12 python3 ergo-sigma/benches/run-evaluator.py \
    --compare target/before target/after --rounds 21 --evals 20000 --counters
```

The runner links the harness to the ordinary release library. A Cargo test build enables cost tracing through the validation dev dependency. Use `--cases dex_oracle multi_input` to select cases. Omit `--counters` for wall time alone. The runner prints one JSON object per case, with `jit` per batch and metrics under `before` and `after` per evaluation.

## Measurements against `5947be58b`

AMD Ryzen 9 5950X, Linux, glibc 2.39 and rustc 1.99.0. The table shows original → optimized per reduction. CPU times are medians of 21 alternating pairs, at least 20,000 timed reductions per run. The JIT column is identical in both builds.

| Workload | JIT | CPU ns | CPU saved | Allocator calls | Heap bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| `dex_oracle` | 1,001 | 12,393 → 8,476 | 31.6% | 69 → 41 | 13,231 → 3,966 |
| `emission` | 997 | 11,113 → 7,628 | 31.4% | 63 → 39 | 6,665 → 2,674 |
| `treasury` | 1,663 | 16,087 → 10,640 | 33.9% | 102 → 63 | 17,793 → 4,562 |
| `multi_input` | 2,568 | 26,349 → 15,032 | 43.0% | 107 → 34 | 18,080 → 6,648 |
| `map_equal` | 1,995 | 25,870 → 11,259 | 56.5% | 54 → 13 | 13,824 → 2,312 |
| `filter_equal` | 2,315 | 22,510 → 12,273 | 45.5% | 52 → 14 | 10,544 → 2,104 |
| `forall_exists` | 2,287 | 29,235 → 13,508 | 53.8% | 55 → 13 | 8,964 → 2,680 |
| `early_exists` | 80 | 2,722 → 1,174 | 56.9% | 34 → 8 | 5,808 → 1,480 |
| `box_reads` | 7,749 | 62,863 → 27,697 | 55.9% | 325 → 140 | 45,204 → 5,992 |
| `token_equality` | 5,701 | 69,075 → 15,367 | 77.8% | 1,292 → 74 | 142,660 → 8,392 |
| `subst_constants` | 855 | 3,209 → 2,139 | 33.3% | 60 → 25 | 4,602 → 1,971 |
| `subst_repeated` | 13,550 | 23,120 → 10,801 | 53.3% | 306 → 77 | 16,170 → 6,668 |
| `deserialize_default` | 80 | 6,325 → 3,657 | 42.2% | 113 → 52 | 10,640 → 5,264 |
| `height` | 66 | 619 → 476 | 23.1% | 5 → 2 | 776 → 100 |

Linux `perf stat` measured user-space task time and instructions. Separate glibc `libmemusage` runs counted malloc, calloc and realloc calls and cumulative heap traffic. Process counters subtract a one-batch run to remove setup. Peak live memory was outside this measurement.

All 294 CPU comparisons favored the optimized build. A repeat on a second logical CPU with nine pairs and at least 10,000 reductions per run reproduced the allocator counts and all 126 CPU wins. The host was shared, so absolute timings vary.
