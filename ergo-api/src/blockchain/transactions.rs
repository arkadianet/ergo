//! `/blockchain/transaction/{byId,byIndex}` (#3, #4) plus the shared
//! `IndexedErgoTransaction → JSON` rendering pipeline.
//!
//! All `Option` fields on `IndexedErgoTransactionResponse` model the
//! construction pipeline, not on-wire absence: every field is `required`
//! per `openapi.yaml`, so build failures surface as 500 rather than
//! emitting a sparsely populated DTO.

use axum::extract::Path;
use axum::response::{IntoResponse, Response};
use axum::Extension;
use axum::Json;
use ergo_indexer_types::types::IndexedErgoTransaction;
use ergo_indexer_types::{IndexedBoxDto, IndexerReadError, TxId};
use ergo_ser::address::{encode_p2s, NetworkPrefix};
use serde::Serialize;

use super::{
    build_indexed_box_response, not_found, parse_modifier_id, AssetEntry, BlockchainState,
    IndexedErgoBoxResponse, SpendingProofEntry,
};
use crate::compat::types::ScalaFullBlock;
use crate::types::hex32;

/// JSON wire shape for `IndexedErgoTransaction` per `openapi.yaml`. All
/// fields are `required` per the schema, so none of the `Option` fields
/// here represent absence on the wire — they're modeling the construction
/// pipeline (fail-fast when chain enrichment can't resolve).
#[derive(Debug, Serialize)]
pub struct IndexedErgoTransactionResponse {
    pub id: String,
    pub inputs: Vec<IndexedErgoBoxResponse>,
    #[serde(rename = "dataInputs")]
    pub data_inputs: Vec<DataInputEntry>,
    pub outputs: Vec<IndexedErgoBoxResponse>,
    #[serde(rename = "inclusionHeight")]
    pub inclusion_height: i32,
    #[serde(rename = "numConfirmations")]
    pub num_confirmations: i32,
    #[serde(rename = "blockId")]
    pub block_id: String,
    pub timestamp: u64,
    pub index: i32,
    #[serde(rename = "globalIndex")]
    pub global_index: i64,
    pub size: i32,
}

#[derive(Debug, Serialize)]
pub struct DataInputEntry {
    #[serde(rename = "boxId")]
    pub box_id: String,
}

/// `GET /blockchain/transaction/byId/{tx_id}`. 404 on miss.
pub async fn tx_by_id_handler(
    Extension(state): Extension<BlockchainState>,
    Path(tx_id_hex): Path<String>,
) -> Response {
    let Some(raw) = parse_modifier_id(&tx_id_hex) else {
        return not_found("transaction not found");
    };
    let tx_id: TxId = TxId::from_bytes(raw);
    match state.indexer.tx_by_id(&tx_id) {
        Ok(Some(tx)) => render_indexed_tx(&state, &tx),
        Ok(None) => not_found("transaction not found"),
        Err(error) => super::index_error(&error),
    }
}

/// `GET /blockchain/transaction/byIndex/{n}`. 404 on miss / negative `n`.
pub async fn tx_by_index_handler(
    Extension(state): Extension<BlockchainState>,
    Path(n): Path<i64>,
) -> Response {
    if n < 0 {
        return not_found("transaction not found");
    }
    match state.indexer.tx_by_global_index(n as u64) {
        Ok(Some(tx)) => render_indexed_tx(&state, &tx),
        Ok(None) => not_found("transaction not found"),
        Err(error) => super::index_error(&error),
    }
}

fn render_indexed_tx(state: &BlockchainState, tx: &IndexedErgoTransaction) -> Response {
    if let Some(refusal) = super::replaced(state, tx.height) {
        return refusal;
    }
    match build_indexed_tx_response(state, tx) {
        Ok(resp) => Json(resp).into_response(),
        Err(error) => super::index_error(&error),
    }
}

pub(crate) fn build_indexed_tx_response(
    state: &BlockchainState,
    tx: &IndexedErgoTransaction,
) -> Result<IndexedErgoTransactionResponse, IndexerReadError> {
    build_indexed_tx_responses(state, std::slice::from_ref(tx))
        .next()
        .ok_or_else(|| IndexerReadError::new("missing transaction response"))?
}

/// Group inputs and outputs across neighbouring transactions. Keep the page
/// lazy so a response budget stops work before the next batch is fetched.
/// A single transaction is never split.
pub(crate) fn build_indexed_tx_responses<'a>(
    state: &'a BlockchainState,
    mut remaining: &'a [IndexedErgoTransaction],
) -> impl Iterator<Item = Result<IndexedErgoTransactionResponse, IndexerReadError>> + 'a {
    std::iter::from_fn(move || {
        if remaining.is_empty() {
            return None;
        }
        let mut count = 0;
        let mut size = 0;
        for tx in remaining.iter().take(64) {
            let n = tx.input_nums.len() + tx.output_nums.len();
            if count != 0 && size + n > 256 {
                break;
            }
            count += 1;
            size += n;
        }
        let (batch, rest) = remaining.split_at(count);
        remaining = rest;
        Some(batch)
    })
    .flat_map(move |batch| {
        let rows = (|| {
            let numbers = batch
                .iter()
                .flat_map(|tx| tx.input_nums.iter().chain(&tx.output_nums))
                .map(|&n| {
                    u64::try_from(n)
                        .map_err(|_| IndexerReadError::new(format!("negative box index {n}")))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let rows = state.indexer.transaction_boxes(&numbers)?;
            if rows.len() != numbers.len() {
                return Err(IndexerReadError::new("incomplete transaction box batch"));
            }
            Ok(rows)
        })();
        let mut rows = match rows {
            Ok(rows) => rows.into_iter(),
            Err(error) => return vec![Err(error)],
        };
        let mut replies = Vec::with_capacity(batch.len());
        for tx in batch {
            let reply = state
                .indexer
                .indexed_header(tx.height.max(0) as u32)
                .and_then(|pinned| {
                    render_transaction(state, tx, pinned, &mut rows).map_err(IndexerReadError::new)
                });
            if reply.is_err() {
                return vec![reply];
            }
            replies.push(reply);
        }
        replies
    })
}

fn render_transaction(
    state: &BlockchainState,
    tx: &IndexedErgoTransaction,
    pinned: Option<ergo_indexer_types::HeaderId>,
    rows: &mut impl Iterator<Item = Option<IndexedBoxDto>>,
) -> Result<IndexedErgoTransactionResponse, String> {
    // `chain` is required to enrich `blockId` / `timestamp`. The tx
    // routes mount only when chain is plumbed; reaching the handler with
    // `None` here would mean the router was misconfigured — surface as
    // 500 internal-error rather than silently emit an empty blockId.
    let chain = state
        .chain
        .as_ref()
        .ok_or_else(|| "chain reader missing; tx routes require chain plumbing".to_string())?;

    let data_inputs = tx
        .data_inputs
        .iter()
        .map(|id| DataInputEntry {
            box_id: hex32(id.as_bytes()),
        })
        .collect();

    let height = tx.height;
    if height < 0 {
        return Err(format!("tx height is negative: {height}"));
    }
    let height_u32 = height as u32;
    // The index follows the applied chain. The best header there can already be
    // of another branch, whose blocks are still to come.
    let block_id = if let Some(id) = pinned {
        hex32(id.as_bytes())
    } else {
        match super::applied_id(chain.as_ref(), height_u32) {
            Ok(applied) => applied,
            Err(None) => chain.header_ids_at_height(height_u32).into_iter().next(),
            Err(Some(error)) => return Err(error),
        }
        .ok_or_else(|| format!("no canonical header at indexed tx height {height_u32}"))?
    };
    let header = chain.header_by_id(&block_id).ok_or_else(|| {
        format!("header {block_id} missing despite indexed tx at height {height_u32}")
    })?;

    let mut boxes = |numbers: &[i64], role: BoxRole| {
        numbers
            .iter()
            .enumerate()
            .map(|(place, &number)| {
                match rows
                    .next()
                    .ok_or_else(|| "incomplete transaction box batch".to_string())?
                {
                    Some(record) => build_indexed_box_response(state.network, &record),
                    None => chain
                        .try_full_block_by_id(&block_id)
                        .map_err(|error| error.to_string())?
                        .and_then(|block| {
                            box_of_block(state.network, &block, tx, role, place, number)
                        })
                        .ok_or_else(|| {
                            format!(
                                "{role:?} box at global index {number} cannot be read by this node"
                            )
                        }),
                }
            })
            .collect::<Result<Vec<_>, String>>()
    };
    let inputs = boxes(&tx.input_nums, BoxRole::Input)?;
    let outputs = boxes(&tx.output_nums, BoxRole::Output)?;

    // Confirmation count: `best - inclusion`, matching Scala
    // `IndexedErgoTransaction.scala:62`
    // (`_numConfirmations = history.fullBlockHeight - height`).
    // Note this is *not* the conventional Bitcoin-style
    // `tip - inclusion + 1` — Scala counts blocks ABOVE the tx's
    // block, not the inclusion block itself. Floored at 0 if the
    // chain tip has temporarily slipped below the indexed height
    // (e.g. a deep reorg in flight); the mirror is monotonic in
    // steady state.
    let best = state.read.status().best_full_block_height as i64;
    let raw_confirmations = best - height as i64;
    let num_confirmations = raw_confirmations.max(0).min(i32::MAX as i64) as i32;

    Ok(IndexedErgoTransactionResponse {
        id: hex32(tx.id.as_bytes()),
        inputs,
        data_inputs,
        outputs,
        inclusion_height: height,
        num_confirmations,
        block_id,
        timestamp: header.timestamp,
        index: tx.index_in_block,
        global_index: tx.global_index,
        size: tx.size,
    })
}

/// The side of a transaction a box is on.
#[derive(Clone, Copy, Debug, PartialEq)]
enum BoxRole {
    Input,
    Output,
}

/// The box at `place` of `tx`, taken from `block`, which holds `tx`. For a box
/// that does not read from its row.
fn box_of_block(
    network: NetworkPrefix,
    block: &ScalaFullBlock,
    tx: &IndexedErgoTransaction,
    role: BoxRole,
    place: usize,
    global_index: i64,
) -> Option<IndexedErgoBoxResponse> {
    let transactions = &block.block_transactions.transactions;
    let tx_id = hex32(tx.id.as_bytes());
    let this = transactions.iter().find(|shown| shown.id == tx_id)?;
    let box_id = match role {
        BoxRole::Input => &this.inputs.get(place)?.box_id,
        BoxRole::Output => &this.outputs.get(place)?.box_id,
    };
    let output = transactions
        .iter()
        .flat_map(|shown| &shown.outputs)
        .find(|output| output.box_id == *box_id)?;
    let spent = transactions.iter().find_map(|shown| {
        let input = shown.inputs.iter().find(|input| input.box_id == *box_id)?;
        Some((shown.id.clone(), &input.spending_proof))
    });
    let (spent_transaction_id, spending_proof) = spent.unzip();
    Some(IndexedErgoBoxResponse {
        box_id: output.box_id.clone(),
        value: output.value,
        ergo_tree: output.ergo_tree.clone(),
        assets: output
            .assets
            .iter()
            .map(|asset| AssetEntry {
                token_id: asset.token_id.clone(),
                amount: asset.amount,
            })
            .collect(),
        creation_height: output.creation_height,
        additional_registers: output.additional_registers.clone(),
        transaction_id: output.transaction_id.clone(),
        index: output.index,
        address: encode_p2s(network, &hex::decode(&output.ergo_tree).ok()?),
        spent_transaction_id,
        inclusion_height: tx.height,
        spending_proof: spending_proof.map(|proof| SpendingProofEntry {
            proof_bytes: proof.proof_bytes.clone(),
            extension: proof.extension.clone().into_iter().collect(),
        }),
        global_index,
    })
}
