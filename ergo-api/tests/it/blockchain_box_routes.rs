//! `GET /blockchain/box/byId/{id}` and `GET /blockchain/box/byIndex/{n}`.
//!
//! These tests focus on the routing primitives and the status-gate
//! middleware contract. The wire-shape success-path test (round-trip an
//! `IndexedErgoBox` from a real `IndexerStore`) lives with the
//! corpus-backed integration suite where the indexer DB is loaded from
//! the 700k–700200 mainnet fixture.
//!
//! What this file pins:
//! - `Syncing` returns the pinned `503 indexer-syncing` envelope with
//!   exact field set + body bytes deterministic given (`indexed_height`,
//!   `best_full_block_height`).
//! - `Halted(reason)` returns the `503 indexer-halted` envelope; the
//!   `<reason>` substitution is the kebab-case form of `IndexerHaltReason`.
//! - `CaughtUp` lets the handler run; with no record in an actual empty store
//!   the handler emits the canonical `404 not-found` envelope.
//! - Negative byIndex values short-circuit to 404 (i64 → u64 guard).
//! - Malformed byId hex (wrong length, non-hex chars) maps to 404 — Scala's
//!   "Option-driven not found" pattern conflates parse failure with miss.
//!
//! Test wiring: `IndexerHandle::syncing()` / `::halted()` are the existing
//! store-less constructors; their `box_by_id` / `box_by_global_index`
//! always return `None`, which is exactly what we want for testing the
//! gate + miss paths in isolation.

use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ergo_api::server::router;
use ergo_api::traits::NodeReadState;
use ergo_api::types::{
    ApiFullBlockRef, ApiHeaderRef, ApiHealth, ApiInfo, ApiMempoolSummary, ApiMempoolTransaction,
    ApiMempoolTransactions, ApiPeer, ApiStatus, ApiSyncStatus, ApiTip, ApiWeightFunction,
    HealthStatus, SyncStateLabel,
};
use ergo_indexer::{IndexerHaltReason, IndexerHandle, IndexerQuery, IndexerStatus};
use ergo_indexer_types::*;
use http_body_util::BodyExt;
use tower::ServiceExt;

const HEX_64_AA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

// ---------- gate: Syncing → 503 indexer-syncing -------------------------

#[tokio::test]
async fn box_by_id_503_indexer_syncing_pins_envelope() {
    let app = build_app(|| {
        let h = IndexerHandle::syncing(500);
        h.set_status(IndexerStatus::Syncing);
        h
    });
    let (status, body) = json_get(app, &format!("/blockchain/box/byId/{HEX_64_AA}")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], 503);
    assert_eq!(body["reason"], "indexer-syncing");
    // Detail substitution: indexed_height=500 (handle), full_height=1234 (read).
    assert_eq!(body["detail"], "indexer at height 500, target 1234");
}

#[tokio::test]
async fn box_by_index_503_indexer_syncing_pins_envelope() {
    let app = build_app(|| IndexerHandle::syncing(0));
    let (status, body) = json_get(app, "/blockchain/box/byIndex/42").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], 503);
    assert_eq!(body["reason"], "indexer-syncing");
    assert_eq!(body["detail"], "indexer at height 0, target 1234");
}

#[tokio::test]
async fn box_by_index_503_indexer_migrating_pins_envelope() {
    let app = build_app(|| {
        let h = IndexerHandle::syncing(500);
        h.set_status(IndexerStatus::Migrating);
        h
    });
    let (status, body) = json_get(app, "/blockchain/box/byIndex/42").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["reason"], "indexer-migrating");
    assert_eq!(body["detail"], "indexer schema migration in progress");
}

/// While the index takes in a block that has just arrived, what it holds is
/// served. Only "not found" waits: the answer may be in that block.
#[tokio::test]
async fn a_new_block_does_not_interrupt_reads() {
    // The stub node's applied tip is 1234.
    for (height, served) in [(1231, false), (1232, true), (1233, true), (1236, true)] {
        let app = build_app_with(StoredBox {
            height,
            repair_pending: false,
            ..Default::default()
        });
        let (status, body) = json_get(app.clone(), "/blockchain/box/byIndex/7").await;
        if !served {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body["reason"], "indexer-syncing");
            continue;
        }
        assert_eq!(status, StatusCode::OK, "{height}: {body}");
        assert_eq!(body["globalIndex"], 7);
        let missing = app
            .oneshot(
                Request::builder()
                    .uri("/blockchain/box/byIndex/8")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(missing.headers()["retry-after"], "1");
    }
    // An index that rebuilds its lists is not served at any height.
    let app = build_app_with(StoredBox {
        height: 1234,
        repair_pending: true,
        ..Default::default()
    });
    let (status, _) = json_get(app, "/blockchain/box/byIndex/7").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

/// The holders of a token are added up once for each state of the index, and a
/// history longer than the scan budget gives a ranking marked as incomplete.
#[tokio::test]
async fn token_holders_are_read_once_and_within_the_budget() {
    let index = StoredBox {
        height: 1234,
        ..Default::default()
    };
    let pages = index.holder_pages.clone();
    let branch = index.branch.clone();
    let views = index.views.clone();
    let app = build_app_with(index);
    let token = "07".repeat(32);
    for route in [
        format!("/api/v1/tokens/{token}/holders"),
        format!("/api/v1/tokens/{token}/holders?limit=1"),
    ] {
        let (status, body) = json_get(app.clone(), &route).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["items"][0]["amount"], "15000");
        assert_eq!(body["items"][0]["share_pct"], "100.0");
        let meta = &body["meta"];
        assert_eq!(meta["scan_capped"], true);
        assert_eq!(meta["holder_count"], 1);
        assert_eq!(meta["circulating_supply"], "15000");
        assert_eq!(meta["box_count"], 9);
        assert_eq!(meta["top10_share_pct"], "100.0");
        assert!(meta["emission_amount"].is_string());
        assert!(meta["gini"].is_string());
        assert_eq!(pages.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
    // A different block can have exactly the same height and row counts.
    branch.store(1, Ordering::SeqCst);
    let (status, body) = json_get(app, &format!("/api/v1/tokens/{token}/holders")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"][0]["amount"], "20000");
    assert_eq!(pages.load(Ordering::SeqCst), 4);
    assert_eq!(views.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_pinned_miss_stays_temporary_if_the_live_index_finishes_during_the_gate() {
    let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let app = build_app_with(StoredBox {
        height: 1233,
        finish_during_health: Some(finished.clone()),
        ..Default::default()
    });
    let (status, body) = json_get(app.clone(), "/blockchain/box/byIndex/8").await;
    assert!(finished.load(Ordering::SeqCst));
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["reason"], "indexer-syncing");
    // The next request pins the new height. A real miss is now final.
    let (status, _) = json_get(app, "/blockchain/box/byIndex/8").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_status_gate_and_box_lookup_use_one_view_per_request() {
    let index = StoredBox {
        height: 1233,
        ..Default::default()
    };
    let views = index.views.clone();
    let app = build_app_with(index);
    for request in 1..=2 {
        let (status, _) = json_get(app.clone(), "/blockchain/box/byIndex/7").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(views.load(Ordering::SeqCst), request);
    }
}

// ---------- gate: Halted → 503 indexer-halted ---------------------------

#[tokio::test]
async fn box_by_id_503_indexer_halted_pins_envelope_db_corruption() {
    let app = build_app(|| IndexerHandle::halted(IndexerHaltReason::DbCorruption));
    let (status, body) = json_get(app, &format!("/blockchain/box/byId/{HEX_64_AA}")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], 503);
    assert_eq!(body["reason"], "indexer-halted");
    assert_eq!(body["detail"], "indexer halted: db-corruption");
}

#[tokio::test]
async fn box_by_index_503_indexer_halted_pins_envelope_undo_missing() {
    let app = build_app(|| IndexerHandle::halted(IndexerHaltReason::UndoMissing));
    let (status, body) = json_get(app, "/blockchain/box/byIndex/0").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], 503);
    assert_eq!(body["reason"], "indexer-halted");
    assert_eq!(body["detail"], "indexer halted: undo-missing");
}

#[tokio::test]
async fn halt_reason_kebab_case_covers_every_variant() {
    // The error-envelope contract pins the exact set of `<reason>`
    // substitutions. If a future variant lands without a kebab-case
    // mapping the
    // `as_kebab_case` panic would be silent in production — this
    // test exists to catch it.
    let cases = [
        (IndexerHaltReason::DbCorruption, "db-corruption"),
        (IndexerHaltReason::UndoMissing, "undo-missing"),
        (IndexerHaltReason::SectionMissing, "section-missing"),
        (IndexerHaltReason::InputMissing, "input-missing"),
        (IndexerHaltReason::SchemaCorruption, "schema-corruption"),
    ];
    for (reason, expected) in cases {
        let app = build_app(move || IndexerHandle::halted(reason));
        let (status, body) = json_get(app, &format!("/blockchain/box/byId/{HEX_64_AA}")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body["detail"],
            format!("indexer halted: {expected}"),
            "halt reason {reason:?} must serialize as {expected:?} in the error envelope"
        );
    }
}

// ---------- gate passthrough: CaughtUp → handler runs -------------------

#[tokio::test]
async fn box_by_id_404_when_caught_up_and_record_absent() {
    let (_directory, handle) = crate::empty_index_at(1234);
    let app = build_app(|| handle);
    let (status, body) = json_get(app, &format!("/blockchain/box/byId/{HEX_64_AA}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], 404);
    assert_eq!(body["reason"], "not-found");
    assert_eq!(body["detail"], "box not found");
}

#[tokio::test]
async fn box_by_index_404_when_caught_up_and_record_absent() {
    let (_directory, handle) = crate::empty_index_at(1234);
    let app = build_app(|| handle);
    let (status, body) = json_get(app, "/blockchain/box/byIndex/123456789").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["reason"], "not-found");
}

// ---------- input validation ---------------------------------------------

#[tokio::test]
async fn box_by_id_404_on_malformed_hex_short() {
    let app = build_app(caught_up);
    let (status, body) = json_get(app, "/blockchain/box/byId/aabbcc").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["reason"], "not-found");
}

#[tokio::test]
async fn box_by_id_404_on_malformed_hex_nonhex_chars() {
    let app = build_app(caught_up);
    // 64 chars but contains 'z'.
    let bad = format!("z{}", &HEX_64_AA[1..]);
    let (status, _) = json_get(app, &format!("/blockchain/box/byId/{bad}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn box_by_index_404_on_negative_value() {
    let app = build_app(caught_up);
    // axum's `:n` extractor accepts negative i64 because we typed it
    // as i64. The handler must reject sub-zero before casting to u64.
    let (status, body) = json_get(app, "/blockchain/box/byIndex/-1").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["reason"], "not-found");
}

// ---------- helpers ------------------------------------------------------

fn caught_up() -> IndexerHandle {
    let h = IndexerHandle::syncing(700_000);
    h.set_status(IndexerStatus::CaughtUp);
    h
}

fn build_app<F>(make: F) -> axum::Router
where
    F: FnOnce() -> IndexerHandle,
{
    let read: Arc<dyn NodeReadState> = Arc::new(StubReadState { full_height: 1234 });
    let indexer: Arc<dyn IndexerQuery> = Arc::new(make());
    router(
        read,
        None,
        None,
        Some(indexer),
        ergo_ser::address::NetworkPrefix::Mainnet,
    )
}

/// An index in the middle of a sync step, with box 7.
#[derive(Clone, Default)]
struct StoredBox {
    height: u64,
    repair_pending: bool,
    finish_during_health: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// The holder pages read.
    holder_pages: Arc<AtomicU32>,
    branch: Arc<AtomicU8>,
    views: Arc<AtomicU32>,
    view: Option<u8>,
}

impl StoredBox {
    fn boxed(&self, n: u64) -> Option<ergo_indexer_types::types::IndexedErgoBox> {
        let mut tx = vec![1];
        tx.extend([1; 32]);
        tx.extend(hex::decode("0000000001c0843d0008d3000000").unwrap());
        let mut reader = ergo_primitives::reader::VlqReader::new(&tx);
        let tx = ergo_ser::transaction::read_transaction(&mut reader).unwrap();
        (n == 7).then(|| ergo_indexer_types::types::IndexedErgoBox {
            inclusion_height: 100,
            spending_tx_id: None,
            spending_height: None,
            spending_proof: None,
            box_data: ergo_ser::ergo_box::ErgoBox {
                candidate: tx.output_candidates[0].clone(),
                transaction_id: ergo_primitives::digest::ModifierId::from_bytes([2; 32]),
                index: 0,
            },
            global_index: n as i64,
        })
    }
}

impl IndexerQuery for StoredBox {
    fn request_view(&self) -> Option<Arc<dyn IndexerQuery>> {
        assert!(self.view.is_none());
        self.views.fetch_add(1, Ordering::SeqCst);
        Some(Arc::new(Self {
            height: if self
                .finish_during_health
                .as_ref()
                .is_some_and(|v| v.load(Ordering::SeqCst))
            {
                1234
            } else {
                self.height
            },
            view: Some(self.branch.load(Ordering::SeqCst)),
            ..self.clone()
        }))
    }
    fn indexed_tip(&self) -> Result<Option<(u64, HeaderId)>, IndexerReadError> {
        let branch = self.view.expect("request view");
        Ok(Some((self.height, HeaderId::from_bytes([branch; 32]))))
    }
    fn indexed_height(&self) -> u64 {
        self.height
    }
    fn status(&self) -> IndexerStatus {
        if (self.height == 1234
            || self
                .finish_during_health
                .as_ref()
                .is_some_and(|v| v.load(Ordering::SeqCst)))
            && !self.repair_pending
        {
            IndexerStatus::CaughtUp
        } else {
            IndexerStatus::Syncing
        }
    }
    fn box_by_id(&self, _box_id: &BoxId) -> Result<Option<IndexedBoxDto>, IndexerReadError> {
        unimplemented!()
    }
    fn box_by_global_index(&self, n: u64) -> Result<Option<IndexedBoxDto>, IndexerReadError> {
        assert!(self.view.is_some(), "box lookup used the live reader");
        Ok(self.boxed(n))
    }
    fn boxes_by_global_range(
        &self,
        _lo: u64,
        _hi: u64,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        unimplemented!()
    }
    fn tx_by_id(&self, _tx_id: &TxId) -> Result<Option<IndexedTxDto>, IndexerReadError> {
        unimplemented!()
    }
    fn tx_by_global_index(&self, _n: u64) -> Result<Option<IndexedTxDto>, IndexerReadError> {
        unimplemented!()
    }
    fn txs_by_global_range(
        &self,
        _lo: u64,
        _hi: u64,
    ) -> Result<Vec<IndexedTxDto>, IndexerReadError> {
        unimplemented!()
    }
    fn address_balance(
        &self,
        _tree_hash: &TreeHash,
    ) -> Result<Option<BalanceDto>, IndexerReadError> {
        unimplemented!()
    }
    fn address_txs_paged(
        &self,
        _tree_hash: &TreeHash,
        _p: Page,
        _dir: SortDir,
    ) -> Result<Vec<IndexedTxDto>, IndexerReadError> {
        unimplemented!()
    }
    fn address_boxes_paged(
        &self,
        _tree_hash: &TreeHash,
        _p: Page,
        _dir: SortDir,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        unimplemented!()
    }
    fn address_unspent_paged(
        &self,
        _tree_hash: &TreeHash,
        _p: Page,
        _dir: SortDir,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        unimplemented!()
    }
    fn address_total_txs(&self, _tree_hash: &TreeHash) -> Result<u64, IndexerReadError> {
        unimplemented!()
    }
    fn address_total_boxes(&self, _tree_hash: &TreeHash) -> Result<u64, IndexerReadError> {
        unimplemented!()
    }
    fn template_boxes_paged(
        &self,
        _template_hash: &TemplateHash,
        _p: Page,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        unimplemented!()
    }
    fn template_unspent_paged(
        &self,
        _template_hash: &TemplateHash,
        _p: Page,
        _dir: SortDir,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        unimplemented!()
    }
    fn template_total_boxes(&self, _template_hash: &TemplateHash) -> Result<u64, IndexerReadError> {
        unimplemented!()
    }
    fn token_by_id(&self, token_id: &TokenId) -> Result<Option<IndexedTokenDto>, IndexerReadError> {
        Ok(Some(IndexedTokenDto {
            token_id: *token_id,
            creating_box_id: BoxId::from_bytes([0; 32]),
            emission_amount: 1,
            name: String::new(),
            description: String::new(),
            decimals: 0,
        }))
    }
    /// One box holds any token; past it the history is longer than a budget.
    fn token_unspent_paged_with_budget(
        &self,
        token_id: &TokenId,
        page: Page,
        _dir: SortDir,
        _max_scan_rows: u32,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        self.holder_pages
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if page.offset > 0 {
            return Err(IndexerReadError::scan_limit_exceeded());
        }
        let mut one = self.boxed(7).unwrap();
        one.box_data.candidate.tokens = vec![ergo_ser::token::Token {
            token_id: *token_id,
            amount: 3 + u64::from(self.view.expect("request view")),
        }];
        // A full page, so that another one is asked for.
        Ok(vec![one; page.limit as usize])
    }
    fn tokens_by_ids(&self, _ids: &[TokenId]) -> Result<Vec<IndexedTokenDto>, IndexerReadError> {
        unimplemented!()
    }
    fn token_boxes_paged(
        &self,
        _token_id: &TokenId,
        _p: Page,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        unimplemented!()
    }
    fn token_unspent_paged(
        &self,
        _token_id: &TokenId,
        _p: Page,
        _dir: SortDir,
    ) -> Result<Vec<IndexedBoxDto>, IndexerReadError> {
        unimplemented!()
    }
    fn token_total_boxes(&self, _token_id: &TokenId) -> Result<u64, IndexerReadError> {
        Ok(9)
    }
    fn health(&self) -> Result<IndexerHealthDto, IndexerReadError> {
        assert!(self.view.is_some(), "health check used the live reader");
        if let Some(finished) = &self.finish_during_health {
            finished.store(true, Ordering::SeqCst);
        }
        Ok(IndexerHealthDto {
            repair_pending: self.repair_pending,
            ..Default::default()
        })
    }
}

fn build_app_with(index: StoredBox) -> axum::Router {
    let read: Arc<dyn NodeReadState> = Arc::new(StubReadState { full_height: 1234 });
    router(
        read,
        None,
        None,
        Some(Arc::new(index)),
        ergo_ser::address::NetworkPrefix::Mainnet,
    )
}

async fn json_get(app: axum::Router, path: &str) -> (StatusCode, serde_json::Value) {
    let resp = app
        .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let value = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    (status, value)
}

struct StubReadState {
    full_height: u32,
}

impl NodeReadState for StubReadState {
    fn info(&self) -> ApiInfo {
        ApiInfo {
            agent_name: "ergo-rust".into(),
            node_name: "stub".into(),
            network: "mainnet".into(),
            version: "0.1.0".into(),
            started_at_unix_ms: 0,
            uptime_seconds: 0,
            target_block_interval_ms: 120_000,
        }
    }
    fn status(&self) -> ApiStatus {
        ApiStatus {
            sync_state: SyncStateLabel::AtTip,
            best_header_height: self.full_height,
            best_full_block_height: self.full_height,
            ..Default::default()
        }
    }
    fn tip(&self) -> ApiTip {
        ApiTip {
            best_header: ApiHeaderRef {
                height: 0,
                header_id: String::new(),
                parent_id: String::new(),
                timestamp_unix_ms: 0,
                n_bits: 0,
                difficulty: String::new(),
            },
            best_full_block: ApiFullBlockRef {
                height: 0,
                header_id: String::new(),
                parent_id: String::new(),
                timestamp_unix_ms: 0,
                state_root_avl: String::new(),
                n_bits: 0,
                difficulty: String::new(),
            },
            headers_ahead_of_full_blocks: 0,
        }
    }
    fn sync(&self) -> ApiSyncStatus {
        ApiSyncStatus {
            headers_chain_synced: true,
            best_header_height: 0,
            best_full_block_height: 0,
            gap: 0,
            download_window: 0,
            pending_blocks: 0,
            recovery_done: true,
        }
    }
    fn peers(&self) -> Vec<ApiPeer> {
        Vec::new()
    }
    fn mempool_summary(&self) -> ApiMempoolSummary {
        ApiMempoolSummary {
            size: 0,
            total_bytes: 0,
            capacity_count: 0,
            capacity_bytes: 0,
            revalidation_pending: 0,
        }
    }
    fn mempool_transactions(&self) -> ApiMempoolTransactions {
        ApiMempoolTransactions {
            transactions: Vec::new(),
            weight_function: ApiWeightFunction::Cost,
        }
    }
    fn mempool_transaction(&self, _tx_id_hex: &str) -> Option<ApiMempoolTransaction> {
        None
    }
    fn health(&self) -> ApiHealth {
        ApiHealth {
            status: HealthStatus::Ok,
            behind: 0,
            last_progress_age_ms: 0,
            peer_count: 0,
        }
    }
}
