# Metrics, alerts and dashboard

`GET /metrics` on the API port returns every metric below in the Prometheus text
format. It needs no API key, so keep it on loopback or on a private network.

```yaml
rule_files: [ergo-node-rules.yml]
scrape_configs:
  - job_name: ergo-node        # the alert rules expect this name
    scrape_interval: 15s
    static_configs:
      - targets: ['127.0.0.1:9099']
```

Two files in `deploy/` build on these metrics:

- [`prometheus/ergo-node-rules.yml`](../deploy/prometheus/ergo-node-rules.yml):
  alert rules. Copy the file next to `prometheus.yml`. Its unit tests are in
  [`ergo-node-rules.test.yml`](../deploy/prometheus/ergo-node-rules.test.yml).
- [`grafana/ergo-node.json`](../deploy/grafana/ergo-node.json): a dashboard.
  In Grafana, choose **Dashboards → New → Import** and select your Prometheus
  data source.

The thresholds suit a mainnet node that is already synced. During a first sync,
`ErgoNodeDiskFilling` can fire if the disk is too small for the chain.
`ErgoNodeNotApplyingBlocks`, `ErgoNodeNoNewHeaders` and `ErgoNodeDiskFilling`
compare with earlier values, so they need 30 minutes, one hour and six hours of
history before they can fire.

`ErgoNodeNotApplyingBlocks` starts after the first full block. A first sync
collects all headers before it applies a block, which can take hours. In that
time, `ErgoNodeNoNewHeaders` and the peer alerts watch the progress, and
`ErgoNodeBlockRejected` and `ErgoNodeApplyWedged` report a block that fails or
hangs. No alert reports a node that has all headers and never starts to apply
blocks, so check that `ergo_node_best_full_block_height` rises above 0. On a
headers-only node it stays 0.

During a [storage upgrade](storage-upgrade.md) check
`GET /blockchain/indexedHeight` for progress. The storage failure counters
cannot tell you whether the index has caught up.

## Reading the values

- A name that ends in `_total` is a counter. It starts at zero when the node starts.
- Ages and durations are in milliseconds. `-1` means "none yet" or "idle".
- Sizes are in bytes, except `ergo_rss_kb`, which is in KiB.
- `0` for a file size, a disk size or memory also means "not available".

## Chain and sync

| Metric | Type | Meaning |
|---|---|---|
| `ergo_node_uptime_seconds` | gauge | Seconds since the node started. |
| `ergo_node_best_header_height` | gauge | Height of the best header chain. |
| `ergo_node_best_full_block_height` | gauge | Height of the best fully validated block. |
| `ergo_node_sync_gap` | gauge | Headers ahead of full blocks. Near 0 when synced. |
| `ergo_node_snapshot_age_ms` | gauge | Age of the view that the API and most metrics read. Normally below a few seconds. |
| `ergo_node_sync_wedged` | gauge | 1 when the network's chain forks below the rollback window. The node cannot recover alone. |
| `ergo_node_reorg_total` | counter | Times the best block was replaced by another branch. |
| `ergo_node_last_reorg_depth` | gauge | Blocks replaced by the most recent reorg that is still kept in history. 0 if none. |
| `ergo_node_last_reorg_age_ms` | gauge | Age of that reorg. |

## Applying blocks

| Metric | Type | Meaning |
|---|---|---|
| `ergo_node_apply_in_progress` | gauge | 1 while a full block is being applied. |
| `ergo_node_apply_age_ms` | gauge | How long the current apply has run. Stays current even when the main loop is busy. |
| `ergo_node_apply_wedged` | gauge | 1 when the current apply has run for more than 10 minutes. |
| `ergo_node_last_apply_duration_ms` | gauge | Duration of the last finished apply. |
| `ergo_node_last_applied_height` | gauge | Height of the last successful apply since the start. 0 if none. |
| `ergo_node_last_apply_age_ms` | gauge | Time since the last finished apply. |
| `ergo_node_block_apply_errors_total` | counter | Blocks rejected by validation. |

## Storage and host

| Metric | Type | Meaning |
|---|---|---|
| `ergo_node_storage_errors_state_total` | counter | Failed writes to the state database. Restart the node when it is above 0. |
| `ergo_node_storage_errors_indexer_total` | counter | File I/O failures while opening or following the index. The worker retries. Waiting for the free-space reserve does not increment this counter. |
| `ergo_node_storage_errors_peers_total` | counter | Failed writes to the peer address book. |
| `ergo_state_db_bytes` | gauge | Size of `state.redb`. |
| `ergo_index_db_bytes` | gauge | Bytes in published index directories and runs, including parity. Excludes manifests, temporary files and retired generations. Before a file index exists this shows the table database size. |
| `ergo_disk_free_bytes` | gauge | Free space on the filesystem that holds the data directory. |
| `ergo_disk_total_bytes` | gauge | Size of that filesystem. |
| `ergo_rss_kb` | gauge | Resident memory of the process (the working set on Windows). |

## Peers and downloads

| Metric | Type | Meaning |
|---|---|---|
| `ergo_node_peer_count` | gauge | Connected peers that completed the handshake. |
| `ergo_known_addrs` | gauge | Addresses in the address book. |
| `ergo_bans` | gauge | Bans in force. |
| `ergo_dl_inflight` | gauge | Block parts and transactions requested and not yet received. |
| `ergo_dl_peers_inflight` | gauge | Peers with at least one open request. |
| `ergo_dl_received` | gauge | Recently received ids, kept to ignore duplicates. |
| `ergo_dl_late_acceptable` | gauge | Requests that expired but whose answer is still accepted. Should not grow without limit. |
| `ergo_dl_recently_released` | gauge | Released requests that are remembered for a short time. |
| `ergo_orphan_headers` | gauge | Headers that wait for their parent. |
| `ergo_orphan_groups` | gauge | Distinct missing parents of those headers. |
| `ergo_p2p_block_reply_wire_bytes_total` | counter | Framed bytes of eligible block replies, including plain replies. |
| `ergo_p2p_block_reply_saved_bytes_total` | counter | Bytes saved against standard framing for the same block replies. |
| `ergo_p2p_block_reply_compressed_total` | counter | Eligible block replies sent or received compressed. |
| `ergo_p2p_block_reply_plain_total` | counter | Eligible block replies sent or received uncompressed. |

The block reply counters use `direction="in"` and `direction="out"`. They
cover complete block transaction and extension replies with 2–400 sections
and 4,096–2,048,576 payload bytes. Plain fallbacks count too. Counters
advance at decode or completed write, before block validation. Divide saved
bytes by the sum of wire and saved bytes for the fraction saved.

## Mempool

| Metric | Type | Meaning |
|---|---|---|
| `ergo_node_mempool_size` | gauge | Transactions in the pool. |
| `ergo_node_mempool_bytes` | gauge | Their total size. |
| `ergo_node_mempool_capacity_count` | gauge | Configured limit on the number of transactions. |
| `ergo_node_mempool_capacity_bytes` | gauge | Configured limit on the total size. |
| `ergo_node_mempool_revalidation_pending` | gauge | Transactions that wait to be checked again after a block. |
| `ergo_node_mempool_tx_requested_total` | counter | Transactions requested from peers. |
| `ergo_node_mempool_peer_tx_admitted_total` | counter | Transactions from peers that entered the pool. |
| `ergo_node_mempool_peer_tx_rejected_total` | counter | Transactions from peers that were refused. Normal in small numbers. |

## Mining

These stay at 0 unless `[mining] enabled = true`.

| Metric | Type | Meaning |
|---|---|---|
| `ergo_solutions_accepted_total` | counter | Solutions accepted from miners. |
| `ergo_solutions_invalid_pow_total` | counter | Solutions with invalid proof of work. |
| `ergo_solutions_stale_parent_total` | counter | Solutions for a block that is no longer the tip. |

## Shadow validation

These exist only while [shadow validation](operating.md#shadow-validation) is enabled.

| Metric | Type | Meaning |
|---|---|---|
| `ergo_node_shadow_divergence_total` | counter | Confirmed differences from the reference node. |
| `ergo_node_shadow_diverged` | gauge | 1 while a confirmed difference is active. |
| `ergo_node_shadow_last_compared_height` | gauge | Highest height that was compared. |
| `ergo_node_shadow_reference_unreachable` | gauge | 1 when the reference node did not answer the last comparison. |
