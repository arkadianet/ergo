//! Live-read trait the node implements for the Scala-compat surface.
//!
//! Distinct from `NodeReadState` — that one is purely snapshot-driven and
//! cannot serve id-keyed lookups (block by id, utxo by id, tx by id). The
//! parity surface needs both: snapshot reads for tip/peer counts, plus
//! live store reads for content. Implementations are expected to be cheap
//! per call; handlers do not coordinate with the node's main loop.

use crate::compat::types::{
    ScalaBlacklistedPeers, ScalaBlockSection, ScalaBlockTransactions, ScalaFullBlock, ScalaHeader,
    ScalaInfo, ScalaInput, ScalaMerkleProof, ScalaOutput, ScalaPeer, ScalaPeersStatus,
    ScalaSyncInfoEntry, ScalaTrackInfo, ScalaTransaction, ScalaUnconfirmedTransaction,
};
use ergo_rest_json::types::{ScalaNipopowProof, ScalaPopowHeader};

/// Failure to read or materialise a stored chain record.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainReadError {
    /// Store could not be read: v1 responds with 503 chain_reader_unavailable.
    #[error("{0}")]
    Unavailable(String),
    /// The state is readable but constructing this proof requires too many reads.
    #[error("box proof exceeded the node read limit")]
    BoxProofReadLimit,
    /// Stored record could not be decoded or encoded: v1 responds with 500.
    #[error("{0}")]
    Corrupt(String),
}

/// Number of pool rows requested per bounded compatibility scan step.
pub const POOL_SCAN_BATCH_ROWS: u32 = 128;

/// Why a bounded pool scan stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolScanOutcome {
    Complete,
    ItemLimit,
    ScanLimit,
    Cancelled,
}

/// A predicate applied to projected pool transactions during a bounded scan.
#[derive(Debug, Clone, Copy)]
pub enum PoolTxFilter<'a> {
    ErgoTree(&'a [u8]),
    BoxId(&'a [u8; 32]),
    TokenId(&'a [u8; 32]),
    Registers(&'a [(String, Vec<u8>)]),
    Ids(&'a std::collections::HashSet<String>),
}

impl PoolTxFilter<'_> {
    pub(crate) fn matches(&self, tx: &ScalaTransaction) -> bool {
        match self {
            Self::ErgoTree(expected) => tx.outputs.iter().any(|output| {
                hex::decode(output.ergo_tree.trim()).is_ok_and(|actual| actual == *expected)
            }),
            Self::BoxId(expected) => tx.inputs.iter().any(|input| {
                hex::decode(&input.box_id)
                    .ok()
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                    .is_some_and(|actual| &actual == *expected)
            }),
            Self::TokenId(expected) => tx.outputs.iter().any(|output| {
                output.assets.iter().any(|asset| {
                    hex::decode(&asset.token_id)
                        .ok()
                        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                        .is_some_and(|actual| &actual == *expected)
                })
            }),
            Self::Registers(expected) => tx.outputs.iter().any(|output| {
                expected.iter().all(|(name, expected)| {
                    output
                        .additional_registers
                        .get(name)
                        .and_then(|actual| hex::decode(actual).ok())
                        .is_some_and(|actual| &actual == expected)
                })
            }),
            Self::Ids(requested) => requested.contains(&tx.id),
        }
    }
}

/// Parse the compatibility register filter once. Invalid names or values mean
/// no match, matching the existing bridge contract.
pub(crate) fn parse_pool_register_filter(
    registers: &std::collections::BTreeMap<String, String>,
) -> Option<Vec<(String, Vec<u8>)>> {
    registers
        .iter()
        .map(|(name, value)| {
            if !matches!(name.as_str(), "R4" | "R5" | "R6" | "R7" | "R8" | "R9") {
                return None;
            }
            Some((name.clone(), hex::decode(value).ok()?))
        })
        .collect()
}

pub trait NodeChainQuery: Send + Sync {
    /// Bounded mining-ledger lookups on the applied chain, with a consistent
    /// committed full-block tip. None means the capability is unavailable.
    fn applied_chain_at_heights(
        &self,
        _heights: &[u32],
    ) -> Result<Option<ergo_rest_json::mining_inspection::MiningAppliedChainJson>, ChainReadError>
    {
        Ok(None)
    }

    /// `/info` — node identity, tip pointers, peer/mempool counts,
    /// protocol parameters. Volatile fields may differ slightly from the
    /// instant a client polls; stable fields are config-derived and do
    /// not change after boot.
    fn info(&self) -> ScalaInfo;

    /// `GET /api/v1/voting/history` — the protocol-parameter change timeline,
    /// reconstructed from the node's stored per-epoch parameter rows. Native
    /// (`/api/v1/*`), not a Scala route, but it rides this store-backed trait
    /// because the history comes from `voted_params`, not the snapshot.
    ///
    /// The default returns an empty timeline. Any store-backed (production)
    /// bridge MUST override it — a missing override compiles cleanly but then
    /// silently serves an empty history on this live endpoint. The production
    /// bridge in `ergo-node` overrides it from `voted_params`.
    fn votes_history(&self) -> crate::types::ApiVotesHistory {
        crate::types::ApiVotesHistory::default()
    }

    /// Fallible [`Self::votes_history`] for callers that must distinguish read failures from empty history.
    fn try_votes_history(&self) -> Result<crate::types::ApiVotesHistory, ChainReadError> {
        Ok(self.votes_history())
    }

    /// `/blocks/at/{height}` — header IDs at a given height.
    ///
    /// Like Scala's `history.headerIdsAtHeight(h)`: the header on the best
    /// header chain comes first, then the headers of forks seen at that
    /// height. After a reorg to a shorter branch, heights above the tip still
    /// list the replaced headers. Empty when no header is known there.
    fn header_ids_at_height(&self, height: u32) -> Vec<String>;

    /// Fallible [`Self::header_ids_at_height`] for callers that must distinguish read failures from misses.
    fn try_header_ids_at_height(&self, height: u32) -> Result<Vec<String>, ChainReadError> {
        Ok(self.header_ids_at_height(height))
    }

    /// `(height, hex manifest id)` of the locally-served UTXO snapshot
    /// set — Scala `UtxoSetSnapshotPersistence.getSnapshotInfo()`, which
    /// backs BOTH the REST `/utxo/getSnapshotsInfo` route and the P2P
    /// `SnapshotsInfo` reply, so the two views can never disagree. This
    /// build holds at most one entry (the latest 52,224-boundary serve
    /// cache; in-memory only, so empty at boot). Default empty for
    /// bridges without a snapshot view.
    fn snapshots_info(&self) -> Vec<(i32, String)> {
        Vec::new()
    }

    /// `/blocks/{header_id}` — full block reassembly.
    ///
    /// `header_id_hex` is an unprefixed lowercase 64-char hex string; the
    /// implementation is responsible for hex-decoding and treating malformed
    /// or unknown ids as `None`. Returns `None` when any required section
    /// (header, blockTransactions, extension) is missing — partial blocks
    /// must not be served. `adProofs` is `Option`-typed inside the DTO so
    /// pruned/non-archive nodes can still serve the wrapper with
    /// `adProofs: null`.
    fn full_block_by_id(&self, header_id_hex: &str) -> Option<ScalaFullBlock>;

    /// Fallible [`Self::full_block_by_id`]: missing blocks return `Ok(None)`,
    /// unreadable storage returns [`ChainReadError::Unavailable`], and stored
    /// records that cannot be decoded or encoded return [`ChainReadError::Corrupt`].
    /// v1 maps those failures to 503 and 500 respectively; compat maps both
    /// to its existing 500 envelope using the error's unchanged display text.
    /// The default delegates; store-backed bridges override it.
    fn try_full_block_by_id(
        &self,
        header_id_hex: &str,
    ) -> Result<Option<ScalaFullBlock>, ChainReadError> {
        Ok(self.full_block_by_id(header_id_hex))
    }

    /// `POST /blocks/headerIds` — bulk full-block fetch.
    ///
    /// Mirrors Scala's `getFullBlockByHeaderIds`
    /// (`BlocksApiRoute.scala:70-73`): `flatMap` filters out missing ids
    /// silently, preserving request order for the ones that do resolve.
    /// Hex parsing happens upstream in the handler (see V4 verification:
    /// any malformed id fails the whole request with 400 at the directive
    /// layer); this trait method only sees pre-validated hex strings.
    /// Default delegates to `full_block_by_id` per id; bridges may override
    /// for batched lookups when redb txn reuse becomes worth it.
    fn full_blocks_by_header_ids(&self, header_id_hexes: &[String]) -> Vec<ScalaFullBlock> {
        header_id_hexes
            .iter()
            .filter_map(|id| self.full_block_by_id(id))
            .collect()
    }

    /// `/blocks/{header_id}/header` — single header DTO. Same id-parse and
    /// not-found semantics as `full_block_by_id`. The Scala emission shape
    /// is identical to the `header` field inside a full block.
    ///
    /// Default impl returns `None` so test stubs that only care about a
    /// subset of the surface need not opt in; production bridges override.
    fn header_by_id(&self, _header_id_hex: &str) -> Option<ScalaHeader> {
        None
    }

    /// Fallible [`Self::header_by_id`] for callers that must distinguish read failures from misses.
    fn try_header_by_id(&self, header_id_hex: &str) -> Result<Option<ScalaHeader>, ChainReadError> {
        Ok(self.header_by_id(header_id_hex))
    }

    /// `GET /nipopow/popowHeaderById/{headerId}` — header + interlinks +
    /// interlinks batch Merkle proof (`NipopowApiRoute.scala:55-57`).
    /// `header_id_hex` is pre-validated 64-char hex (the handler rejects
    /// malformed ids with Scala's `Wrong modifierId format` 400 before
    /// this is called). `None` = unknown id OR the header's extension
    /// section is unavailable → 404 (Scala behaves identically: the
    /// popow header cannot be assembled without the extension).
    fn nipopow_header_by_id(&self, _header_id_hex: &str) -> Option<ScalaPopowHeader> {
        None
    }

    /// `GET /nipopow/popowHeaderByHeight/{height}` — as above, keyed by
    /// canonical-chain height (`NipopowApiRoute.scala:62-64`). `None`
    /// (→ 404) for height 0, heights past the tip, or a missing
    /// extension. Oracle-pinned: Scala 404s with `detail: null` here.
    fn nipopow_header_at_height(&self, _height: u32) -> Option<ScalaPopowHeader> {
        None
    }

    /// `GET /nipopow/proof/{m}/{k}[/{headerId}]` — construct a NiPoPoW
    /// proof on demand (`NipopowApiRoute.scala:69-90`, always
    /// `continuous = true`). `Err(detail)` maps to Scala's blanket
    /// 400-on-prover-failure (`onComplete Failure → ApiError.BadRequest`),
    /// with `detail` carried into the error envelope. Bridges must
    /// enforce Scala's `require(k >= 1)` ("requirement failed: 0 < 1")
    /// and reject proving while the store lacks a dense header chain.
    fn nipopow_proof(
        &self,
        _m: u32,
        _k: u32,
        _header_id_hex: Option<&str>,
    ) -> Result<ScalaNipopowProof, String> {
        Err("nipopow proving unavailable on this bridge".to_string())
    }

    /// `/blocks/{header_id}/transactions` — block-transactions section
    /// DTO. Returns `None` if the header itself is unknown OR the
    /// transactions section has not been downloaded yet (Scala emits 404
    /// in either case).
    fn block_transactions_by_id(&self, _header_id_hex: &str) -> Option<ScalaBlockTransactions> {
        None
    }

    /// Fallible [`Self::block_transactions_by_id`] with the failure
    /// distinctions of [`Self::try_full_block_by_id`]. Default delegates.
    fn try_block_transactions_by_id(
        &self,
        header_id_hex: &str,
    ) -> Result<Option<ScalaBlockTransactions>, ChainReadError> {
        Ok(self.block_transactions_by_id(header_id_hex))
    }

    /// `/blocks/{headerId}/proofFor/{txId}` — Merkle membership proof
    /// for a transaction in a block. Mirrors Scala's `getProofForTx`
    /// (`BlocksApiRoute.scala:78-91`):
    /// 1. Load the header. If unknown → `None` (handler 404).
    /// 2. Compute `blockTxsId = NonHeaderBlockSection.computeId(102,
    ///    headerId, header.transactionsRoot)`.
    /// 3. Load block transactions section. If pruned → `None`.
    /// 4. Find tx_id index in `txIds`. If not in block → `None`.
    /// 5. Build proof against the leaf array
    ///    (v1: `txIds`; v2+: `txIds ++ witnessIds`).
    fn proof_for_tx(&self, _header_id_hex: &str, _tx_id_hex: &str) -> Option<ScalaMerkleProof> {
        None
    }

    /// Fallible [`Self::proof_for_tx`] for callers that must distinguish read failures from misses.
    fn try_proof_for_tx(
        &self,
        header_id_hex: &str,
        tx_id_hex: &str,
    ) -> Result<Option<ScalaMerkleProof>, ChainReadError> {
        Ok(self.proof_for_tx(header_id_hex, tx_id_hex))
    }

    /// `/blocks/modifier/{modifierId}` — generic-by-id lookup spanning
    /// headers and the three non-header block sections. Mirrors Scala's
    /// `getModifierById` (`BlocksApiRoute.scala:75-76`,
    /// `HistoryStorage.scala:79-90`,
    /// `HistoryModifierSerializer.scala:30-43`). The implementation
    /// dispatches via `MODIFIER_TYPE_INDEX` populated at write time +
    /// boot-time back-fill, then routes to the variant's existing
    /// per-type encoder. Returns `None` for unknown ids — the handler
    /// converts `None` to 404 (V3 verification:
    /// `ApiResponse.scala:30-31`).
    fn modifier_by_id(&self, _modifier_id_hex: &str) -> Option<ScalaBlockSection> {
        None
    }

    /// Fallible [`Self::modifier_by_id`] for callers that must distinguish read failures from misses.
    fn try_modifier_by_id(
        &self,
        modifier_id_hex: &str,
    ) -> Result<Option<ScalaBlockSection>, ChainReadError> {
        Ok(self.modifier_by_id(modifier_id_hex))
    }

    /// Fallible [`Self::nipopow_header_at_height`]; a clean miss means header or extension data is absent.
    fn try_nipopow_header_at_height(
        &self,
        height: u32,
    ) -> Result<Option<ScalaPopowHeader>, ChainReadError> {
        Ok(self.nipopow_header_at_height(height))
    }

    /// Fallible [`Self::last_headers`] that fails the entire range on a read error.
    fn try_last_headers(&self, count: u32) -> Result<Vec<ScalaHeader>, ChainReadError> {
        Ok(self.last_headers(count))
    }

    /// Fallible [`Self::chain_slice`] with the same bounds and ordering; read failures fail the range.
    fn try_chain_slice(
        &self,
        from_height: u32,
        to_height: u32,
    ) -> Result<Vec<ScalaHeader>, ChainReadError> {
        Ok(self.chain_slice(from_height, to_height))
    }

    /// `/blocks/lastHeaders/{count}` — last `count` headers from the
    /// canonical best-header chain, ascending heights. If the chain has
    /// fewer than `count` headers, the returned vec is shorter.
    fn last_headers(&self, _count: u32) -> Vec<ScalaHeader> {
        Vec::new()
    }

    /// `/blocks/chainSlice?fromHeight=&toHeight=` — replicates Scala's
    /// `getChainSlice` (`BlocksApiRoute.scala:93-109`), which uses
    /// `headerChainBack(MaxHeaders, top, _.height <= fromHeight + 1)`.
    ///
    /// Semantic notes (per `HeadersProcessor.scala:280-307`, doc explicitly
    /// says "it includes one header satisfying until condition"):
    /// - `top` = header at `to_height` if that height is in our chain,
    ///   otherwise the current tip (matches Scala's
    ///   `headerIdsAtHeight(toHeight).headOption.flatMap(typedModifierById).orElse(bestHeaderOpt)`).
    /// - Output is ascending, **always includes the header at `top`**.
    /// - When `top > from_height + 1`, the lowest height returned is
    ///   `from_height + 1` — `from_height` itself is **excluded** (this
    ///   off-by-one is in Scala; preserve it for parity).
    /// - Output is capped at 16384 entries walking back from `top`.
    /// - `to_height` semantics for "use tip": pass `u32::MAX` (handler
    ///   maps Scala's `-1` to that sentinel; the bridge's chain-index
    ///   miss falls back to tip, identical to Scala).
    fn chain_slice(&self, _from_height: u32, _to_height: u32) -> Vec<ScalaHeader> {
        Vec::new()
    }

    /// `/blocks?limit=&offset=` — Scala's `headerIdsAt(offset, limit)`
    /// (`ErgoHistoryReader.scala:423-425`):
    /// `(offset until (limit + offset)).flatMap(bestHeaderIdAtHeight)`.
    ///
    /// `offset` is a **start height**, not "skip from tip". Returns
    /// ascending header IDs over heights `[offset, offset + limit)`,
    /// silently dropping heights with no header (e.g. past the tip,
    /// or the impossible `height = 0`). Validation of `offset >= 0`,
    /// `limit >= 0`, `limit <= 16384` happens in the handler.
    fn header_ids_paged(&self, _limit: u32, _offset: u32) -> Vec<String> {
        Vec::new()
    }

    /// `/peers/all` — every peer the node currently tracks (any state).
    /// Parity gap to flag: Scala's `getAllPeers` includes address-book
    /// entries for peers it has merely *learned about* (gossip, seed
    /// list) without ever connecting; we emit only what's in the live
    /// `PeerManager` table. Closing this gap requires an address-book
    /// projection in the snapshot.
    fn peers_all(&self) -> Vec<ScalaPeer> {
        Vec::new()
    }

    /// `/peers/connected` — peers with a live, handshake-complete
    /// connection. Implementations should mirror Scala's `Connected`
    /// notion (post-handshake), not "TCP socket open".
    fn peers_connected(&self) -> Vec<ScalaPeer> {
        Vec::new()
    }

    /// `/peers/blacklisted` — `{"addresses": [...]}` envelope.
    /// Each entry mirrors Java `InetAddress.toString()` output
    /// (form: `hostname/literal-ip` or `/literal-ip` when no
    /// hostname bound). NOT bare IPs — see `ScalaBlacklistedPeers`
    /// doc for the byte-parity rationale. Default returns an
    /// empty envelope so bridges without blacklist exposure
    /// don't break their handler. Scala source:
    /// `ErgoPeersApiRoute.scala:98-102`.
    fn peers_blacklisted(&self) -> ScalaBlacklistedPeers {
        ScalaBlacklistedPeers {
            addresses: Vec::new(),
        }
    }

    /// `/peers/syncInfo` — per-peer sync state, projected from the
    /// most recent SyncInfo classification (Equal/Younger/Older/
    /// Fork/Unknown/Nonsense) per peer. Production bridges back
    /// this from a `SyncCoordinator::peer_sync_snapshots()`
    /// projection on the `ApiState` snapshot; default empty so
    /// bridges without sync-coord access don't break their handler.
    /// Scala source: `ErgoPeersApiRoute.scala:36-38`.
    fn peers_sync_info(&self) -> Vec<ScalaSyncInfoEntry> {
        Vec::new()
    }

    /// `/peers/trackInfo` — aggregate delivery-tracker counters
    /// `{numRequested, numReceived, numFailed}`. Production
    /// bridges populate from `DeliveryTracker::total_inflight()`
    /// / `received_count()` / `failed_count()` on the
    /// snapshot; default zeros. Scala source:
    /// `ErgoPeersApiRoute.scala:40-42`.
    fn peers_track_info(&self) -> ScalaTrackInfo {
        ScalaTrackInfo {
            num_requested: 0,
            num_received: 0,
            num_failed: 0,
        }
    }

    /// `/peers/status` — P2P-layer freshness probe. Scala returns
    /// `{lastIncomingMessage, currentSystemTime}` both in unix-ms.
    /// `lastIncomingMessage` is the wall-clock timestamp of the
    /// most recent peer message handled; `currentSystemTime` is
    /// the node's clock at response time. Default returns zeros
    /// for bridges without freshness instrumentation. Scala source:
    /// `ErgoPeersApiRoute.scala:76-82`.
    fn peers_status(&self) -> ScalaPeersStatus {
        ScalaPeersStatus {
            last_incoming_message: 0,
            current_system_time: 0,
        }
    }

    /// Visit a bounded window of projected pool transactions. The default
    /// scans `pool_txs_paged` in small steps so callers never need the whole
    /// pool in memory. Implementations may override with a single-snapshot
    /// visitor while preserving the same limits and outcome contract.
    fn pool_txs_bounded(
        &self,
        offset: u32,
        max_items: u32,
        max_scan_rows: u32,
        max_scan_bytes: u64,
        filter: Option<&PoolTxFilter<'_>>,
        visit: &mut dyn FnMut(ScalaUnconfirmedTransaction) -> bool,
    ) -> PoolScanOutcome {
        if max_items == 0 {
            return PoolScanOutcome::ItemLimit;
        }
        if max_scan_rows == 0 {
            return PoolScanOutcome::ScanLimit;
        }
        if max_scan_bytes == 0 {
            return PoolScanOutcome::ScanLimit;
        }
        let mut skip = u64::from(offset);
        let mut emitted = 0u32;
        let mut scanned = 0u32;
        let mut scanned_bytes = 0u64;
        let mut read_off = 0u32;
        loop {
            let scan_remaining = max_scan_rows.saturating_sub(scanned);
            if scan_remaining == 0 {
                return PoolScanOutcome::ScanLimit;
            }
            let mut want = scan_remaining.min(POOL_SCAN_BATCH_ROWS);
            if skip == 0 && filter.is_none() {
                want = want.min(max_items.saturating_sub(emitted));
            }
            if want == 0 {
                return PoolScanOutcome::ItemLimit;
            }
            let rows = self.pool_txs_paged(read_off, want);
            if rows.is_empty() {
                return PoolScanOutcome::Complete;
            }
            let got = rows.len() as u32;
            scanned = scanned.saturating_add(got);
            for row in rows {
                let row_bytes = u64::from(row.transaction.size);
                if scanned_bytes.saturating_add(row_bytes) > max_scan_bytes {
                    return PoolScanOutcome::ScanLimit;
                }
                scanned_bytes = scanned_bytes.saturating_add(row_bytes);
                if skip > 0 {
                    skip -= 1;
                    continue;
                }
                if filter.is_none_or(|filter| filter.matches(&row.transaction)) {
                    emitted = emitted.saturating_add(1);
                    if !visit(row) {
                        return PoolScanOutcome::Cancelled;
                    }
                    if emitted >= max_items {
                        return PoolScanOutcome::ItemLimit;
                    }
                }
            }
            read_off = read_off.saturating_add(got);
            if got < want {
                return PoolScanOutcome::Complete;
            }
        }
    }

    /// Visit a bounded list of pooled transaction ids without projecting full
    /// transactions. The default delegates to the bounded transaction scan;
    /// snapshot-backed bridges can serve ids directly.
    fn pool_tx_ids_bounded(
        &self,
        max_items: u32,
        max_scan_rows: u32,
        max_scan_bytes: u64,
        filter: Option<&PoolTxFilter<'_>>,
        visit: &mut dyn FnMut(String) -> bool,
    ) -> PoolScanOutcome {
        self.pool_txs_bounded(
            0,
            max_items,
            max_scan_rows,
            max_scan_bytes,
            filter,
            &mut |row| visit(row.transaction.id),
        )
    }

    /// `/transactions/unconfirmed/transactionIds` — array of pooled tx
    /// id hex strings. Order is implementation-defined; Scala iterates
    /// the pool in priority order. `POST byTransactionIds` filters this
    /// list by the requested ids.
    fn pool_tx_ids(&self) -> Vec<String> {
        Vec::new()
    }

    /// `HEAD /transactions/unconfirmed/{txId}` — true iff the pool has
    /// `tx_id_hex`. The handler turns the bool into 200 / 404 with no
    /// body, per Scala.
    fn pool_contains(&self, _tx_id_hex: &str) -> bool {
        false
    }

    /// `GET /transactions/unconfirmed?offset=&limit=` — paged list of
    /// full unconfirmed transactions. Scala iterates the pool in
    /// priority order (`MempoolReader.getAll`); the bridge should
    /// honour the same ordering when wiring this trait method.
    /// Default returns empty so legacy bridges (only implementing
    /// `pool_tx_ids`) don't break their handlers.
    fn pool_txs_paged(&self, _offset: u32, _limit: u32) -> Vec<ScalaUnconfirmedTransaction> {
        Vec::new()
    }

    /// `GET /transactions/unconfirmed/byTransactionId/{txId}` — full
    /// `ScalaTransaction` envelope for a single pooled tx. `None` →
    /// 404 with the standard `ApiError` envelope.
    fn pool_tx_by_id(&self, _tx_id_hex: &str) -> Option<ScalaUnconfirmedTransaction> {
        None
    }

    /// `GET /transactions/unconfirmed/size` — current pool size as a
    /// JSON integer. Scala returns it bare (`ApiResponse(mempool.size)`).
    fn pool_size(&self) -> u32 {
        0
    }

    /// `POST /transactions/unconfirmed/byErgoTree` — pool txs whose
    /// outputs include a box paying to the supplied ergoTree.
    ///
    /// `tree_bytes` is the canonical ergoTree wire form (the result of
    /// `Base16.decode` on the request body's hex string — the handler
    /// owns the hex parse and surfaces 400 on bad hex). Bytes are compared
    /// directly: the pool is small enough that this is cheaper than hashing
    /// every script.
    ///
    /// Always 200 with a (possibly empty) JSON array; no pagination
    /// (matches Scala's bare-list response for this endpoint). Order
    /// follows the mempool's priority iteration.
    fn pool_txs_by_ergo_tree(&self, _tree_bytes: &[u8]) -> Vec<ScalaUnconfirmedTransaction> {
        Vec::new()
    }

    /// Operator fee estimate with observation coverage and explicit unknowns.
    /// Compatibility scalar endpoints may fall back to the relay floor when
    /// recent canonical block observations are insufficient.
    fn pool_fee_estimate(
        &self,
        _target_wait_ms: u64,
        _tx_size_bytes: u32,
        _tx_cost_units: u64,
    ) -> Option<crate::types::ApiFeeEstimate> {
        None
    }

    /// [`Self::pool_fee_estimate`], and [`Self::pool_recommended_fee`] for each
    /// of `waits_minutes`. An implementation answers all from one state of the
    /// pool, read once.
    fn pool_fee_forecast(
        &self,
        target_wait_ms: u64,
        tx_size_bytes: u32,
        tx_cost_units: u64,
        waits_minutes: &[u32],
    ) -> Option<(crate::types::ApiFeeEstimate, Vec<u64>)> {
        let estimate = self.pool_fee_estimate(target_wait_ms, tx_size_bytes, tx_cost_units)?;
        let fees = waits_minutes
            .iter()
            .map(|minutes| self.pool_recommended_fee(*minutes, tx_size_bytes));
        Some((estimate, fees.collect()))
    }

    /// `POST /transactions/unconfirmed/byBoxId` — pool txs that
    /// spend the supplied 32-byte box id (input side). The handler
    /// owns the hex+length validation; this method receives the
    /// already-decoded id.
    ///
    /// Match scope: only `tx.inputs[i].box_id == box_id`. Pool tx
    /// outputs are NOT matched against `box_id` because output box
    /// ids are derived deterministically from `(tx_id, output_index)`
    /// and a caller looking for "this box's existence" would query
    /// `/utxo/byId/{boxId}` for confirmed state. Scala's mempool
    /// reader uses the same input-side scoping.
    fn pool_txs_by_box_id(&self, _box_id: &[u8; 32]) -> Vec<ScalaUnconfirmedTransaction> {
        Vec::new()
    }

    /// `GET /transactions/unconfirmed/inputs/byBoxId/{boxId}` — the
    /// pool input that spends `box_id`, paired with the spent box as
    /// the committed UTXO set holds it. `None` when no pool tx spends
    /// the box, or when the spent box is not a committed UTXO (a pool
    /// tx spending another pool tx's output): Scala resolves the box
    /// from its UTXO state only (`TransactionsApiRoute.scala:331-352`).
    /// A store that cannot be read, or a record that cannot be decoded, is an
    /// error, never `None`.
    fn pool_input_by_box_id(
        &self,
        _box_id: &[u8; 32],
    ) -> Result<Option<(ScalaInput, ScalaOutput)>, ChainReadError> {
        Ok(None)
    }

    /// `GET /transactions/unconfirmed/outputs/byBoxId/{boxId}` — the
    /// pool output whose id is `box_id`, whether or not another pool tx
    /// spends it (`TransactionsApiRoute.scala:355-360`). A pool box that
    /// cannot be encoded is an error, never `None`.
    fn pool_output_by_box_id(
        &self,
        _box_id: &[u8; 32],
    ) -> Result<Option<ScalaOutput>, ChainReadError> {
        Ok(None)
    }

    /// Every box the pooled transactions create, in pool order and, within a
    /// transaction, in output order. The unconfirmed `outputs/byErgoTree`,
    /// `outputs/byTokenId` and `outputs/byRegisters` routes filter this list
    /// (`TransactionsApiRoute.scala:363-405`). A pool transaction that cannot
    /// be encoded is an error, never skipped.
    fn pool_output_boxes(&self) -> Result<Vec<ScalaOutput>, ChainReadError> {
        Ok(Vec::new())
    }

    /// `POST /transactions/unconfirmed/byTokenId` — pool txs that
    /// reference the supplied 32-byte token id in any output's
    /// `tokens` list. Bridge implementations should NOT chase
    /// input-box token contents (would require UTXO lookup per
    /// input — too expensive for a pool overlay); the output-only
    /// match matches Scala's `MempoolReader.getTransactionsByTokenId`
    /// scope.
    fn pool_txs_by_token_id(&self, _token_id: &[u8; 32]) -> Vec<ScalaUnconfirmedTransaction> {
        Vec::new()
    }

    /// `POST /transactions/unconfirmed/byRegisters` — pool txs with
    /// at least one output whose `additionalRegisters` contains
    /// every (name, hex-bytes) pair in `registers`.
    ///
    /// Register names are `R4..R9`; values are the canonical
    /// register-byte hex Scala emits for `additionalRegisters` on
    /// `ScalaOutput`. The handler passes the request map through
    /// verbatim; bridge implementations are responsible for
    /// canonicalizing both sides (parsing the request hex, parsing
    /// each output's `register_bytes` slice).
    fn pool_txs_by_registers(
        &self,
        _registers: &std::collections::BTreeMap<String, String>,
    ) -> Vec<ScalaUnconfirmedTransaction> {
        Vec::new()
    }

    /// `GET /transactions/poolHistogram?bins=&maxtime=` — wait-time
    /// histogram of the current mempool. The returned vec has
    /// `bins + 1` entries; bin `i` (`0..bins`) covers wait times
    /// in `[i*maxtime_ms/bins, (i+1)*maxtime_ms/bins)` and the
    /// last entry covers `>= maxtime_ms`. OpenAPI defaults:
    /// `bins = 10`, `maxtime = 60000` ms (1 minute).
    ///
    /// Bins measure time already spent in the pool, matching Scala's
    /// HistogramStats. totalFee sums each transaction's fee per factor
    /// (scaled by 1024), using the configured cost/size/min weighting.
    fn pool_fee_histogram(
        &self,
        _bins: u32,
        _maxtime_ms: u64,
    ) -> Vec<crate::compat::types::ScalaFeeHistogramBin> {
        Vec::new()
    }

    /// `GET /transactions/getFee?waitTime=<minutes>&txSize=<bytes>` —
    /// recommended fee in nanoErgs to land within `wait_time_minutes`.
    /// Default impl returns the protocol minimum fee for a tx of
    /// `tx_size_bytes` (matches Scala's `feeFromBuckets` floor when
    /// the pool is empty / smaller than the buckets account for).
    fn pool_recommended_fee(&self, _wait_time_minutes: u32, _tx_size_bytes: u32) -> u64 {
        0
    }

    /// Observed wait for native transaction status; absent when statistics
    /// cannot support a forecast. Scalar compatibility fallbacks are separate.
    fn pool_wait_estimate_ms(&self, _fee: u64, _tx_size_bytes: u32) -> Option<u64> {
        None
    }

    /// `GET /transactions/waitTime?fee=<nanoErgs>&txSize=<bytes>` —
    /// expected wait in milliseconds for a tx with the given
    /// `fee` and `tx_size_bytes`. Returns 0 without sufficient observed
    /// statistics, matching Scala; native estimates remain optional.
    fn pool_expected_wait_time_ms(&self, _fee: u64, _tx_size_bytes: u32) -> u64 {
        0
    }

    /// `/utxo/byId/{boxId}` — single UTXO by id. Returns `None` for
    /// unknown ids and for malformed-hex ids; the handler emits 404 in
    /// either case to match Scala's `ApiResponse(Option)` semantics
    /// (`UtxoApiRoute.scala:65-71`).
    ///
    /// The DTO's register hex is sliced from the raw box bytes preserved
    /// by the parser, so output matches what was originally serialized
    /// into the AVL tree.
    fn utxo_box_by_id(&self, _box_id_hex: &str) -> Option<ScalaOutput> {
        None
    }

    /// `/utxo/byIdBinary/{boxId}` — `{boxId, bytes}` envelope, where
    /// `bytes` is the hex of the canonical box serialization. `None`
    /// rules match `utxo_box_by_id` (`UtxoApiRoute.scala:73-85`). The
    /// returned hex is the raw bytes from the store, not a re-serialized
    /// copy.
    fn utxo_box_bytes_by_id(&self, _box_id_hex: &str) -> Option<UtxoBoxBytes> {
        None
    }

    /// `/utxo/genesis` — the three genesis state boxes (`emission`,
    /// `no-premine`, `founders`). Scala's `genesis` route returns a
    /// non-Optional `Seq[ErgoBox]` (`UtxoApiRoute.scala:87-89`,
    /// `ErgoState.scala:262-264`), so the handler always emits 200.
    fn utxo_genesis_boxes(&self) -> Vec<ScalaOutput> {
        Vec::new()
    }

    /// `/utxo/withPool/byId/{boxId}` — single UTXO with mempool overlay.
    /// Scala's `usr.withMempool(mp).boxById(...)` (`UtxoApiRoute.scala:33-39`,
    /// `UtxoStateReader.scala:164-172`) is purely additive: committed UTXOs
    /// are returned as-is and pool-created outputs supplement them. Pool
    /// inputs do **not** subtract from the committed view, so a UTXO
    /// being spent by a pool tx is still returned. Same `Option` semantics
    /// as `utxo_box_by_id` — `None` → 404 with the standard error envelope.
    fn utxo_with_pool_box_by_id(&self, _box_id_hex: &str) -> Option<ScalaOutput> {
        None
    }

    /// `/utxo/withPool/byIdBinary/{boxId}` — `{boxId, bytes}` envelope
    /// over the same overlay as `utxo_with_pool_box_by_id`. For committed
    /// UTXOs `bytes` is the store-preserved canonical box bytes; for
    /// pool-only outputs the bridge re-serializes via `write_ergo_box`
    /// (no preserved verbatim bytes exist for pool boxes — the parser
    /// only preserves register hex on `ErgoBoxCandidate`, not whole-box
    /// bytes). `None` rules match `utxo_box_bytes_by_id`
    /// (`UtxoApiRoute.scala:50-63`).
    fn utxo_with_pool_box_bytes_by_id(&self, _box_id_hex: &str) -> Option<UtxoBoxBytes> {
        None
    }

    /// `POST /utxo/withPool/byIds` — batch lookup with mempool overlay.
    /// Scala filters out misses (`flatMap` in `UtxoApiRoute.scala:41-48`),
    /// returning only the boxes that resolved. Same overlay rule as
    /// `utxo_with_pool_box_by_id`. Always 200 with a (possibly empty)
    /// JSON array; malformed-hex ids are skipped, matching the upstream
    /// `Base16.decode(id).get` failure mode (drops the id, no 400).
    fn utxo_with_pool_boxes_by_ids(&self, _box_ids_hex: &[String]) -> Vec<ScalaOutput> {
        Vec::new()
    }

    /// `POST /utxo/getBoxesBinaryProof` — prove for each id that its box is,
    /// or is not, in the committed UTXO set, all against one state. `None`
    /// when the node holds no UTXO set. The caller bounds the number of ids
    /// and refuses those [`crate::batch_ids::provable_box_id`] refuses.
    fn prove_boxes(&self, _box_ids: &[[u8; 32]]) -> Result<Option<BoxProof>, ChainReadError> {
        Ok(None)
    }
}

/// A batch proof that boxes are, or are not, in the UTXO set of one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoxProof {
    /// The last applied block; `state_root` is the one in its header.
    pub header_id: [u8; 32],
    pub height: u32,
    pub state_root: [u8; 33],
    /// Lookups of the ids in the order of the request, repeated ones included.
    pub proof: Vec<u8>,
    /// For each id of the request, whether the box is there.
    pub present: Vec<bool>,
}

/// `/utxo/byIdBinary` envelope: `{boxId, bytes}`. The `bytes` field is
/// the hex of the canonical box serialization, identical byte-for-byte
/// to what the store returned (no re-serialization).
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct UtxoBoxBytes {
    #[serde(rename = "boxId")]
    pub box_id: String,
    pub bytes: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Pool(Vec<ScalaUnconfirmedTransaction>);

    impl NodeChainQuery for Pool {
        fn info(&self) -> ScalaInfo {
            unreachable!()
        }
        fn header_ids_at_height(&self, _height: u32) -> Vec<String> {
            Vec::new()
        }
        fn full_block_by_id(&self, _header_id_hex: &str) -> Option<ScalaFullBlock> {
            None
        }
        fn pool_txs_paged(&self, offset: u32, limit: u32) -> Vec<ScalaUnconfirmedTransaction> {
            self.0
                .iter()
                .skip(offset as usize)
                .take(limit as usize)
                .cloned()
                .collect()
        }
    }

    fn tx(id: u8) -> ScalaUnconfirmedTransaction {
        ScalaTransaction {
            id: format!("{id:02x}").repeat(32),
            inputs: Vec::new(),
            data_inputs: Vec::new(),
            outputs: Vec::new(),
            size: 100,
        }
        .into()
    }

    #[test]
    fn bounded_pool_scan_honours_offset_item_and_work_limits() {
        let pool = Pool((0..10).map(tx).collect());
        let mut seen = Vec::new();
        let outcome = pool.pool_txs_bounded(2, 3, 100, 100_000, None, &mut |row| {
            seen.push(row.transaction.id);
            true
        });
        assert_eq!(outcome, PoolScanOutcome::ItemLimit);
        assert_eq!(seen.len(), 3);
        assert!(seen[0].starts_with("02"));

        let mut visits = 0;
        let outcome = pool.pool_txs_bounded(0, 100, 4, 100_000, None, &mut |_| {
            visits += 1;
            true
        });
        assert_eq!(outcome, PoolScanOutcome::ScanLimit);
        assert_eq!(visits, 4);
    }

    #[test]
    fn bounded_pool_scan_stops_at_byte_budget() {
        let pool = Pool((0..3).map(tx).collect());
        let mut visits = 0;
        let outcome = pool.pool_txs_bounded(0, 10, 10, 150, None, &mut |_| {
            visits += 1;
            true
        });
        assert_eq!(outcome, PoolScanOutcome::ScanLimit);
        assert_eq!(visits, 1);
    }

    #[test]
    fn bounded_pool_scan_stops_when_visitor_cancels() {
        let pool = Pool((0..10).map(tx).collect());
        let mut visits = 0;
        let outcome = pool.pool_txs_bounded(0, 100, 100, 100_000, None, &mut |_| {
            visits += 1;
            visits < 2
        });
        assert_eq!(outcome, PoolScanOutcome::Cancelled);
        assert_eq!(visits, 2);
    }
}
