mod api_family_inventory;
mod auth;
mod blockchain_balance_routes;
mod blockchain_block_routes;
mod blockchain_box_range_route;
mod blockchain_box_routes;
mod blockchain_byaddress_routes;
mod blockchain_byergotree_routes;
mod blockchain_indexed_height;
mod blockchain_scala_parity;
mod blockchain_template_routes;
mod blockchain_token_routes;
mod blockchain_transaction_range_route;
mod blockchain_tx_routes;
mod blockchain_unspent_byaddress_routes;
mod blocks_at_parity;
mod blocks_header_ids_parity;
mod blocks_id_parity;
mod blocks_modifier_parity;
mod blocks_proof_for_tx_parity;
mod boundary;
mod box_proof_routes;
mod compat_blocks_submit_route;
mod compat_submit_routes;
mod dashboard_assets;
mod events_endpoint;
mod extra_index_router_walk;
mod host_allowlist;
mod host_schema;
mod identity_schema;
mod indexer_status_endpoint;
mod local_reverse_proxy;
mod mempool_overlay_oracle;
mod mempool_source_schema;
mod metrics_gauges;
mod mining_auth_gate;
mod native_addresses;
mod nipopow_routes_parity;
mod openapi_native_runtime_mount;
mod openapi_native_snapshot;
mod published_schema;
mod router_layout;
mod scala_parity;
mod script_address_routes;
mod script_compile_routes;
mod serve_shutdown;
mod storage_rent_assets_route;
mod submit_routes;
mod track_b_touch_surface;
mod utils_routes;
mod v1_boxes_tokens_addresses_routes;
mod v1_chain_tx_routes;
mod v1_light_stats_diag_routes;
mod v1_mempool_routes;
mod v1_operator_routes;
mod v1_script_routes;
mod v1_wallet_chain_routes;
mod wallet_moved;
mod wallet_ui_headers;

mod optional_api_key;
mod v1_blocking_reads;
mod v1_remaining_read_errors;

/// For stubs of what reads a database or the whole pool: a handler must call it
/// from a blocking thread. A test's runtime polls handlers on the test's own
/// thread, which has the test's name.
fn assert_off_runtime() {
    let thread = std::thread::current();
    assert_eq!(
        thread.name(),
        Some("tokio-rt-worker"),
        "read on the runtime"
    );
}

/// Create a reader whose durable height matches the node in a route test.
/// A live height alone leaves the first request pinned to the empty store.
fn empty_index_at(height: u64) -> (tempfile::TempDir, ergo_indexer::IndexerHandle) {
    use ergo_indexer::{store::UndoEntry, IndexerHandle, IndexerMeta, IndexerStatus, IndexerStore};
    let dir = tempfile::tempdir().unwrap();
    let (store, _) = IndexerStore::open(&dir.path().join("indexer.redb")).unwrap();
    let meta = IndexerMeta {
        indexed_height: height,
        indexed_header_id: Some(ergo_primitives::digest::Digest32::from_bytes([1; 32])),
        ..IndexerMeta::empty()
    };
    let undo = UndoEntry {
        prev_indexed_header_id: Some(ergo_primitives::digest::Digest32::from_bytes([2; 32])),
        prev_global_tx_index: 0,
        prev_global_box_index: 0,
    };
    store.commit_apply_meta_only(&meta, height, &undo).unwrap();
    let handle = IndexerHandle::with_store(store, height);
    handle.set_status(IndexerStatus::CaughtUp);
    (dir, handle)
}
