//! `/blockchain/box/unspent/byAddress` (POST + GET twin) — routes #11, #12.
//!
//! Both routes pair a base58 address with a paged + sortDirection query
//! and a pair of mempool-overlay flags, then emit a bare
//! `[IndexedErgoBox]` array (NOT `{items, total}`) per the openapi
//! schema. Validation order mirrors the Scala directive chain: paging →
//! sortDirection → address parse → indexer read + mempool overlay merge.

use axum::extract::{Path, Query, State};
use axum::response::Response;
use ergo_indexer_types::types::IndexedErgoBox;
use ergo_indexer_types::{IndexerReadError, Page, SortDir, TreeHash};
use ergo_ser::ergo_tree::tree_hash_from_bytes;
use serde::Deserialize;

use crate::traits::MempoolView;

use super::{
    address_to_tree_hash, build_indexed_box_response, index_read_failed, invalid_address,
    page_response, parse_sort_direction, resolve_page, BlockchainState, JsonOrPlain, PagedQuery,
};

/// Query payload for routes #11/#12: paged + sortDirection + the two
/// pre-P5-stubbed mempool flags. Field names use serde rename to match
/// Scala's camelCase param spelling.
#[derive(Debug, Default, Deserialize)]
pub struct UnspentByAddressQuery {
    #[serde(default)]
    pub offset: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default, rename = "sortDirection")]
    pub sort_direction: Option<String>,
    #[serde(default, rename = "includeUnconfirmed")]
    pub include_unconfirmed: Option<bool>,
    #[serde(default, rename = "excludeMempoolSpent")]
    pub exclude_mempool_spent: Option<bool>,
}

/// `POST /blockchain/box/unspent/byAddress`. Body is a bare JSON-string
/// address; query carries paging + sortDirection + the two pre-P5
/// mempool flags.
pub async fn boxes_unspent_by_address_post_handler(
    State(state): State<BlockchainState>,
    Query(q): Query<UnspentByAddressQuery>,
    JsonOrPlain(address): JsonOrPlain,
) -> Response {
    render_unspent_by_address(&state, &address, q)
}

/// `GET /blockchain/box/unspent/byAddress/{address}`. GET twin of #11.
pub async fn boxes_unspent_by_address_get_handler(
    State(state): State<BlockchainState>,
    Path(address): Path<String>,
    Query(q): Query<UnspentByAddressQuery>,
) -> Response {
    render_unspent_by_address(&state, &address, q)
}

/// Shared render path so the POST and GET twins emit byte-identical
/// responses for the same effective request. Validation order mirrors
/// the Scala directive chain: paging → sortDirection → address parse,
/// then the read + mempool overlay.
fn render_unspent_by_address(
    state: &BlockchainState,
    address: &str,
    q: UnspentByAddressQuery,
) -> Response {
    let page = match UnspentPage::parse(q) {
        Ok(page) => page,
        Err(resp) => return *resp,
    };
    match address_to_tree_hash(address, state.network) {
        Ok(tree_hash) => render_unspent_for_tree(state, &tree_hash, page),
        Err(e) => invalid_address(&e),
    }
}

/// Unspent boxes under one ErgoTree, however the caller named it.
pub(super) fn render_unspent_for_tree(
    state: &BlockchainState,
    tree_hash: &TreeHash,
    page: UnspentPage,
) -> Response {
    render_unspent(
        state,
        page,
        |page, dir, rows| {
            state
                .indexer
                .address_unspent_paged_with_budget(tree_hash, page, dir, rows)
        },
        |exclude_spent| pool_unspent_for_tree(state.mempool.as_ref(), tree_hash, exclude_spent),
    )
}

/// Validated query of the four `unspent/*` routes.
pub(super) struct UnspentPage {
    page: Page,
    dir: SortDir,
    include_unconfirmed: bool,
    exclude_mempool_spent: bool,
}

impl UnspentPage {
    pub(super) fn parse(q: UnspentByAddressQuery) -> Result<Self, Box<Response>> {
        let page = resolve_page(
            PagedQuery {
                offset: q.offset,
                limit: q.limit,
            },
            "boxes",
        )?;
        Ok(Self {
            page,
            dir: parse_sort_direction(q.sort_direction.as_deref())?,
            include_unconfirmed: q.include_unconfirmed.unwrap_or(false),
            exclude_mempool_spent: q.exclude_mempool_spent.unwrap_or(false),
        })
    }
}

/// The confirmed page of an `unspent/*` route merged with the mempool overlay.
/// `fetch` reads the confirmed page within the given number of index rows;
/// `pool` lists the matching pool outputs, without the ones already spent in
/// the pool when its argument is `true`.
pub(super) fn render_unspent(
    state: &BlockchainState,
    q: UnspentPage,
    fetch: impl FnOnce(Page, SortDir, u32) -> Result<Vec<IndexedErgoBox>, IndexerReadError>,
    pool: impl FnOnce(bool) -> Vec<IndexedErgoBox>,
) -> Response {
    let max_rows = state.limits().max_index_scan_rows;
    let mut confirmed = match fetch(q.page, q.dir, max_rows) {
        Ok(value) => value,
        Err(error) => {
            return index_read_failed(&error, "This page", "max_index_scan_rows", max_rows)
        }
    };
    if q.exclude_mempool_spent {
        // `Segment.scala:265` filters confirmed unspent by
        // `spentBoxesIdsInMempool`. The same filter set is reused for
        // the unconfirmed extension below — flag is route-wide, not
        // per-slice.
        confirmed.retain(|b| match b.box_data.box_id() {
            Ok(id) => !state.mempool.is_spent_by_pool(&id),
            // box_id failure means the indexer record can't be
            // canonicalized; the row would also fail downstream
            // `build_indexed_box_response`. Keep it so the existing
            // 500 envelope fires rather than silently dropping.
            Err(_) => true,
        });
    }
    let unconfirmed = if q.include_unconfirmed {
        pool(q.exclude_mempool_spent)
    } else {
        Vec::new()
    };
    // `Segment.scala:269-272`:
    //   DESC -> unconfirmedBoxes ++ confirmedBoxes  (unconfirmed first)
    //   ASC  -> confirmedBoxes ++ unconfirmedBoxes  (confirmed first)
    // Confirmed slicing already happened at the indexer above; the
    // unconfirmed extension is *not* re-paged, so the response can
    // exceed `limit` by `|pool_outputs|` — `[inherited]` Scala quirk.
    let (first, second) = match q.dir {
        SortDir::Desc => (unconfirmed, confirmed),
        SortDir::Asc => (confirmed, unconfirmed),
    };
    // Wire shape is a bare JSON array (NOT `{items, total}`) — Scala emits
    // `[IndexedErgoBox]` for unspent/* routes per the openapi schema.
    let items = first
        .iter()
        .chain(&second)
        .map(|b| build_indexed_box_response(state.network, b));
    page_response(state, items, None)
}

/// Build the unconfirmed pool-output extension for `unspent/byAddress`.
///
/// Each pool output whose canonical `tree_hash` matches the queried
/// address is emitted as `IndexedErgoBox(0, None, None, None, _, 0)` —
/// the `inclusionHeight = 0` sentinel is the unique discriminator from
/// confirmed boxes (heights start at 1). When `exclude_spent=true` we
/// also drop pool outputs already consumed by another pool tx (chained
/// pool spend) so the unconfirmed slice respects the same mempool-spent
/// filter as the confirmed slice (`Segment.scala:268`).
///
/// Iteration order is HashMap-natural and not deterministic across
/// snapshot rebuilds; this matches Scala's `mempool.getAll` order being
/// `pool.orderedTransactions.values` (insertion order, also unstable
/// across re-orgs / replacements). Tests assert membership, not order.
pub(crate) fn pool_unspent_for_tree(
    mempool: &dyn MempoolView,
    tree_hash: &TreeHash,
    exclude_spent: bool,
) -> Vec<IndexedErgoBox> {
    let outputs = mempool.pool_outputs();
    if outputs.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<IndexedErgoBox> = Vec::new();
    for (box_id, ergo_box) in outputs.iter() {
        if exclude_spent && mempool.is_spent_by_pool(box_id) {
            continue;
        }
        let computed = match tree_hash_from_bytes(ergo_box.candidate.ergo_tree_bytes()) {
            Ok(h) => TreeHash::from_bytes(h),
            // Same justification as `unconfirmed_balance_for_tree`: a
            // canonicalization failure here means the snapshot
            // publisher / admission canonicalizer drifted; skip the
            // box rather than poisoning the whole response.
            Err(err) => {
                tracing::warn!(error = ?err, "unspent/byAddress: skipping pool output with unparseable ergo_tree (snapshot/admission canonicalization drift?)");
                continue;
            }
        };
        if computed != *tree_hash {
            continue;
        }
        out.push(IndexedErgoBox {
            inclusion_height: 0,
            spending_tx_id: None,
            spending_height: None,
            spending_proof: None,
            box_data: ergo_box.clone(),
            global_index: 0,
        });
    }
    out
}
