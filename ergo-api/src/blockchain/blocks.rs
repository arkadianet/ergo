//! Block reassembly routes (#21, #22).
//!
//! GET  /blockchain/block/byHeaderId/{headerId} — single IndexedFullBlock or 404.
//! POST /blockchain/block/byHeaderIds           — bare [IndexedFullBlock]; misses dropped.
//!
//! Reassembles `IndexedFullBlock` from chain-side block sections (header,
//! blockTransactions, extension, adProofs) joined with per-tx
//! `IndexedErgoTransaction` rows from the indexer. Chain reads come through
//! `NodeChainQuery::full_block_by_id`, which already produces a parsed
//! `ScalaFullBlock`; we replace its bare-tx list with the indexed-tx list
//! keyed by `tx_id`.
//!
//! `ScalaHeader`, `ScalaExtension`, and `ScalaAdProofs` already serialize
//! to the openapi `BlockHeader`, `Extension`, `BlockADProofs` shapes — they
//! are reused as-is. Only the inner block-transactions wrapper is rebuilt
//! with `IndexedErgoTransactionResponse`.
//!
//! The status gate fronts both routes via the layered middleware. Bad
//! hex on the path param surfaces as 404 (Akka path-matcher parity); on
//! the POST batch, malformed ids are silently dropped (Scala flatMap
//! parity), as are header-misses and reassembly failures.

use crate::compat::types::{ScalaAdProofs, ScalaExtension, ScalaFullBlock, ScalaHeader};
use axum::extract::Path;
use axum::response::{IntoResponse, Response};
use axum::Extension;
use axum::Json;
use ergo_indexer_types::TxId;
use serde::Serialize;

use super::{
    build_indexed_tx_responses, internal_error, not_found, parse_modifier_id, BlockchainState,
    IndexedErgoTransactionResponse,
};

#[derive(Debug, Serialize)]
pub struct IndexedFullBlockResponse {
    pub header: ScalaHeader,
    #[serde(rename = "blockTransactions")]
    pub block_transactions: IndexedBlockTransactionsResponse,
    pub extension: ScalaExtension,
    #[serde(rename = "adProofs")]
    pub ad_proofs: Option<ScalaAdProofs>,
    pub size: u32,
}

#[derive(Debug, Serialize)]
pub struct IndexedBlockTransactionsResponse {
    #[serde(rename = "headerId")]
    pub header_id: String,
    pub transactions: Vec<IndexedErgoTransactionResponse>,
    pub size: u32,
}

pub async fn block_by_header_id_handler(
    Extension(state): Extension<BlockchainState>,
    Path(header_id_hex): Path<String>,
) -> Response {
    if parse_modifier_id(&header_id_hex).is_none() {
        return not_found("block not found");
    }
    let chain = match state.chain.as_ref() {
        Some(c) => c,
        None => {
            return internal_error("chain reader missing; block routes require chain plumbing");
        }
    };
    let scala_block = match chain.try_full_block_by_id(&header_id_hex) {
        Ok(Some(b)) => b,
        Ok(None) => return not_found("block not found"),
        Err(error) => {
            return super::index_error(&ergo_indexer_types::IndexerReadError::temporary(
                error.to_string(),
            ))
        }
    };
    let height = scala_block.header.height as i32;
    match build_indexed_full_block_response(&state, scala_block) {
        Ok(Some(resp)) => match super::replaced(&state, height) {
            Some(refusal) => refusal,
            None => Json(resp).into_response(),
        },
        // Reassembly failure (indexer lag or data inconsistency) presents
        // to the client as a clean miss — same observable shape as Scala
        // when `IndexedBlock.fromOption` returns None.
        Ok(None) => not_found("block not found"),
        Err(error) => super::index_error(&error),
    }
}

/// `POST /blockchain/block/byHeaderIds`. Repeated ids are answered once;
/// the distinct-id cap and the response-size budget come from
/// [`crate::batch_ids::BlockBatchLimits`] and both refusals are a 400.
/// Blocks are assembled and serialized one at a time, so an oversized
/// request stops at the block that crosses the budget.
pub async fn blocks_by_header_ids_handler(
    Extension(state): Extension<BlockchainState>,
    limits: Option<axum::Extension<crate::batch_ids::BlockBatchLimits>>,
    Json(ids): Json<Vec<String>>,
) -> Response {
    let limits = crate::batch_ids::BlockBatchLimits::from_extension(limits);
    let chain = match state.chain.as_ref() {
        Some(c) => c,
        None => {
            return internal_error("chain reader missing; block routes require chain plumbing");
        }
    };
    let ids = match crate::batch_ids::dedupe_and_cap(ids, limits.max_blocks) {
        Ok(ids) => ids,
        Err(detail) => return super::bad_request(&detail),
    };
    let too_large = || {
        super::bad_request(&crate::batch_ids::response_too_large(
            limits.max_response_bytes,
        ))
    };
    let mut out = crate::batch_ids::BudgetedJsonArray::new(limits.max_response_bytes);
    for id in &ids {
        if parse_modifier_id(id).is_none() {
            continue;
        }
        let scala_block = match chain.try_full_block_by_id(id) {
            Ok(Some(block)) => block,
            Ok(None) => continue,
            Err(error) => {
                return super::index_error(&ergo_indexer_types::IndexerReadError::temporary(
                    error.to_string(),
                ))
            }
        };
        match build_indexed_full_block_response(&state, scala_block) {
            Ok(Some(resp)) => {
                if out.push(&resp).is_err() {
                    return too_large();
                }
            }
            Ok(None) => {}
            Err(error) => return super::index_error(&error),
        }
    }
    if let Some(refusal) = super::replaced(&state, i32::MAX) {
        return refusal;
    }
    match out.finish() {
        Ok(bytes) => crate::batch_ids::json_bytes_response(bytes),
        Err(_) => too_large(),
    }
}

fn build_indexed_full_block_response(
    state: &BlockchainState,
    scala_block: ScalaFullBlock,
) -> Result<Option<IndexedFullBlockResponse>, ergo_indexer_types::IndexerReadError> {
    let ScalaFullBlock {
        header,
        block_transactions,
        extension,
        ad_proofs,
        size,
    } = scala_block;

    let header_id_hex = block_transactions.header_id;
    let bt_size = block_transactions.size;
    if state
        .indexer
        .indexed_header(header.height)?
        .is_some_and(|id| hex::encode(id.as_bytes()) != header_id_hex)
    {
        // The chain can retain a sibling whose transactions were included
        // on the indexed branch as well. Do not assemble a mixed block.
        return Ok(None);
    }

    // Drop the chain's parsed transactions before fetching the indexed
    // rows. Look up only the valid prefix so a later malformed ID cannot
    // hide an earlier index read error.
    let count = block_transactions.transactions.len();
    let ids = block_transactions
        .transactions
        .into_iter()
        .map_while(|tx| parse_modifier_id(&tx.id).map(TxId::from_bytes))
        .collect::<Vec<_>>();
    let Some(transactions) = state.indexer.txs_by_ids(&ids)? else {
        return Ok(None);
    };
    if ids.len() != count || transactions.len() != count {
        return Ok(None);
    }
    drop(ids);
    let indexed_txs =
        build_indexed_tx_responses(state, &transactions).collect::<Result<Vec<_>, _>>()?;

    Ok(Some(IndexedFullBlockResponse {
        header,
        block_transactions: IndexedBlockTransactionsResponse {
            header_id: header_id_hex,
            transactions: indexed_txs,
            size: bt_size,
        },
        extension,
        ad_proofs,
        size,
    }))
}
