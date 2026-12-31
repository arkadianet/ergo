use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use ergo_wallet_protocol::scala::query::{TransactionsQuery, TxIdQuery};
use ergo_wallet_protocol::scala::scan::{ScanBoxEntry, ScanBoxFilter, FIRST_USER_SCAN_ID};
use ergo_wallet_protocol::scala::types::{self, WalletTransactionEntry};
use ergo_wallet_protocol::WalletAdminError;
use serde::Serialize;

use super::super::facade::WalletApi;
use super::extract::{ScalaQuery, ScanId};
use super::history::{Fetched, Wanted};
use super::transactions::{self as json, WalletBoxJson, WalletTransactionJson};
use crate::scala_error::ScalaError;

/// Scala's `WalletDigest`: the tokens are one object, id to amount.
#[derive(Serialize)]
pub(crate) struct Balances {
    height: u32,
    balance: u64,
    assets: BTreeMap<String, u64>,
}

impl From<types::WalletBalances> for Balances {
    fn from(balances: types::WalletBalances) -> Self {
        Self {
            height: balances.height,
            balance: balances.balance,
            assets: balances
                .assets
                .into_iter()
                .map(|asset| (asset.token_id, asset.amount))
                .collect(),
        }
    }
}

pub(crate) async fn balances(
    State(admin): State<Arc<WalletApi>>,
) -> Result<Json<Balances>, ScalaError> {
    Ok(Json(admin.balances().await?.into()))
}

pub(crate) async fn balances_with_unconfirmed(
    State(admin): State<Arc<WalletApi>>,
) -> Result<Json<Balances>, ScalaError> {
    Ok(Json(admin.balances_with_unconfirmed().await?.into()))
}

pub(crate) async fn addresses(
    State(admin): State<Arc<WalletApi>>,
) -> Result<Json<types::WalletAddressList>, ScalaError> {
    Ok(Json(admin.addresses().await?))
}

impl WalletApi {
    /// The bytes of past transactions, from memory or from the node's blocks.
    async fn past(self: &Arc<Self>, wanted: Vec<Wanted>) -> Result<Fetched, ScalaError> {
        if wanted.is_empty() {
            return Ok(Default::default());
        }
        let api = self.clone();
        tokio::task::spawn_blocking(move || {
            api.history
                .fetch(api.reads.service.chain().as_ref(), &wanted)
        })
        .await
        .map_err(|error| WalletAdminError::Internal(error.to_string()))?
    }

    pub(super) async fn render_boxes(
        self: &Arc<Self>,
        entries: Vec<ScanBoxEntry>,
    ) -> Result<Json<Vec<WalletBoxJson>>, ScalaError> {
        let origins = self.past(json::missing_origins(&entries)).await?;
        let network = self.reads.network.prefix();
        entries
            .into_iter()
            .map(|entry| json::wallet_box(entry, &origins, network))
            .collect::<Result<_, _>>()
            .map(Json)
    }

    pub(super) async fn render_plain_boxes(
        self: &Arc<Self>,
        entries: &[ScanBoxEntry],
    ) -> Result<Vec<ergo_rest_json::types::ScalaOutput>, ScalaError> {
        let origins = self.past(json::missing_origins(entries)).await?;
        entries
            .iter()
            .map(|entry| json::plain_box(entry, &origins))
            .collect()
    }

    async fn render_transactions(
        self: &Arc<Self>,
        entries: Vec<WalletTransactionEntry>,
    ) -> Result<Vec<WalletTransactionJson>, ScalaError> {
        let wanted: Vec<_> = entries.iter().map(json::wanted).collect::<Result<_, _>>()?;
        let ids: Vec<_> = wanted.iter().map(|wanted| wanted.id).collect();
        let bytes = self.past(wanted).await?;
        let height = self.status().await?.wallet_height;
        let network = self.reads.network.prefix();
        entries
            .into_iter()
            .zip(ids)
            .map(|(entry, id)| json::wallet_transaction(entry, &bytes[&id], height, network))
            .collect()
    }

    /// The pool transactions a registered scan matches, with no confirmation
    /// and the wallet's height.
    async fn pool_transactions(
        self: &Arc<Self>,
        scan_id: u16,
    ) -> Result<Vec<WalletTransactionJson>, ScalaError> {
        let ids = self.scan_pool_transactions(scan_id).await?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let chain = self.reads.service.chain().clone();
        let pool = tokio::task::spawn_blocking(move || chain.spending_context())
            .await
            .map_err(|error| WalletAdminError::Internal(error.to_string()))?
            .map_err(|error| WalletAdminError::NodeUnavailable(error.to_string()))?;
        let height = self.status().await?.wallet_height;
        let network = self.reads.network.prefix();
        pool.mempool_transactions
            .iter()
            .filter_map(|transaction| {
                let bytes = hex::decode(transaction).ok()?;
                let id = hex::encode(json::id_of(&bytes).ok()?);
                // One that has left the pool in between is not there any more.
                ids.contains(&id).then_some((id, bytes))
            })
            .map(|(id, bytes)| {
                let entry = WalletTransactionEntry {
                    tx_id: id,
                    block_height: height,
                    block_id: String::new(),
                    wallet_outputs: Vec::new(),
                    wallet_inputs: Vec::new(),
                    scan_ids: vec![scan_id],
                };
                json::wallet_transaction(entry, &bytes, height, network)
            })
            .collect()
    }
}

pub(crate) async fn boxes(
    State(admin): State<Arc<WalletApi>>,
    ScalaQuery(filter): ScalaQuery<ScanBoxFilter>,
) -> Result<Json<Vec<WalletBoxJson>>, ScalaError> {
    filter.validate()?;
    let entries = admin.wallet_boxes(false, filter).await?;
    admin.render_boxes(entries).await
}

pub(crate) async fn boxes_unspent(
    State(admin): State<Arc<WalletApi>>,
    ScalaQuery(filter): ScalaQuery<ScanBoxFilter>,
) -> Result<Json<Vec<WalletBoxJson>>, ScalaError> {
    filter.validate()?;
    let entries = admin.wallet_boxes(true, filter).await?;
    admin.render_boxes(entries).await
}

fn page(query: &TransactionsQuery) -> types::Page {
    types::Page {
        offset: query.offset,
        limit: query.limit,
    }
}

pub(crate) async fn transactions(
    State(admin): State<Arc<WalletApi>>,
    ScalaQuery(query): ScalaQuery<TransactionsQuery>,
) -> Result<Json<Vec<WalletTransactionJson>>, ScalaError> {
    let listed = admin.transactions(page(&query), query.filter()).await?;
    admin.render_transactions(listed.items).await.map(Json)
}

pub(crate) async fn transaction_by_id(
    State(admin): State<Arc<WalletApi>>,
    ScalaQuery(query): ScalaQuery<TxIdQuery>,
) -> Result<Json<WalletTransactionJson>, ScalaError> {
    let not_found =
        |code, detail: &str| ScalaError::new(StatusCode::NOT_FOUND, code, detail.to_owned());
    let id = query.id.ok_or_else(|| {
        not_found(
            "bad_request",
            "Request is missing required query parameter 'id'",
        )
    })?;
    let missing = || not_found("tx_not_found", "The wallet has no such transaction");
    let entry = admin.transaction_by_id(id).await?.ok_or_else(missing)?;
    let mut rendered = admin.render_transactions(vec![entry]).await?;
    rendered.pop().map(Json).ok_or_else(missing)
}

pub(crate) async fn transactions_by_scan_id(
    State(admin): State<Arc<WalletApi>>,
    ScanId(scan_id): ScanId,
    ScalaQuery(query): ScalaQuery<TransactionsQuery>,
) -> Result<Json<Vec<WalletTransactionJson>>, ScalaError> {
    let listed = admin
        .transactions_by_scan_id(u32::from(scan_id), page(&query), query.filter())
        .await?;
    let mut transactions = admin.render_transactions(listed.items).await?;
    if query.include_unconfirmed && scan_id >= FIRST_USER_SCAN_ID {
        transactions.extend(admin.pool_transactions(scan_id).await?);
    }
    Ok(Json(transactions))
}
