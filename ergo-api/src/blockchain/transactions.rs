//! `/blockchain/transaction/{byId,byIndex}` (#3, #4) plus the shared
//! `IndexedErgoTransaction → JSON` rendering pipeline.
//!
//! All `Option` fields on `IndexedErgoTransactionResponse` model the
//! construction pipeline, not on-wire absence: every field is `required`
//! per `openapi.yaml`, so build failures surface as 500 rather than
//! emitting a sparsely populated DTO.

use std::collections::HashMap;

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use ergo_indexer_types::types::IndexedErgoTransaction;
use ergo_indexer_types::{BoxId, TxId};
use ergo_ser::address::{encode_address, encode_p2s, NetworkPrefix};
use ergo_ser::ergo_box::{ErgoBox, ErgoBoxCandidate};
use ergo_ser::transaction::read_transaction_of_any_version;
use serde::Serialize;

use super::{
    build_indexed_box_response, internal_error, not_caught_up, not_found, parse_modifier_id,
    AssetEntry, BlockchainState, IndexedErgoBoxResponse, SpendingProofEntry,
};
use crate::compat::types::ScalaFullBlock;
use crate::types::{ApiAsset, ApiIoBox, ApiTxDetail};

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
    State(state): State<BlockchainState>,
    Path(tx_id_hex): Path<String>,
) -> Response {
    let Some(raw) = parse_modifier_id(&tx_id_hex) else {
        return not_found("transaction not found");
    };
    let tx_id: TxId = TxId::from_bytes(raw);
    match state.indexer.tx_by_id(&tx_id) {
        Ok(Some(tx)) => render_indexed_tx(&state, &tx),
        Ok(None) => not_found("transaction not found"),
        Err(error) => internal_error(&format!("indexer read failed: {error}")),
    }
}

/// `GET /blockchain/transaction/byIndex/{n}`. 404 on miss / negative `n`.
pub async fn tx_by_index_handler(
    State(state): State<BlockchainState>,
    Path(n): Path<i64>,
) -> Response {
    if n < 0 {
        return not_found("transaction not found");
    }
    match state.indexer.tx_by_global_index(n as u64) {
        Ok(Some(tx)) => render_indexed_tx(&state, &tx),
        Ok(None) => not_found("transaction not found"),
        Err(error) => internal_error(&format!("indexer read failed: {error}")),
    }
}

fn render_indexed_tx(state: &BlockchainState, tx: &IndexedErgoTransaction) -> Response {
    match build_indexed_tx_response(state, tx) {
        Ok(resp) => Json(resp).into_response(),
        Err(detail) => internal_error(&detail),
    }
}

pub(crate) fn build_indexed_tx_response(
    state: &BlockchainState,
    tx: &IndexedErgoTransaction,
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
            box_id: hex::encode(id.as_bytes()),
        })
        .collect();

    let height = tx.height;
    if height < 0 {
        return Err(format!("tx height is negative: {height}"));
    }
    let height_u32 = height as u32;
    let header_ids = chain.header_ids_at_height(height_u32);
    let block_id = header_ids
        .into_iter()
        .next()
        .ok_or_else(|| format!("no canonical header at indexed tx height {height_u32}"))?;
    let header = chain.header_by_id(&block_id).ok_or_else(|| {
        format!("header {block_id} missing despite indexed tx at height {height_u32}")
    })?;

    let boxes =
        |numbers: &[i64], role: BoxRole| {
            numbers
                .iter()
                .enumerate()
                .map(
                    |(place, number)| {
                        match dereference_box(state, *number, role)? {
                Some(shown) => Ok(shown),
                None => chain
                    .try_full_block_by_id(&block_id)
                    .map_err(|error| error.to_string())?
                    .and_then(|block| box_of_block(state.network, &block, tx, role, place, *number))
                    .ok_or_else(|| {
                        format!("{role:?} box at global index {number} cannot be read by this node")
                    }),
            }
                    },
                )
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
        id: hex::encode(tx.id.as_bytes()),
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

/// Dereference a box global index back to its full `IndexedErgoBox`
/// record and project it to the wire DTO. Missing rows are a consistency
/// failure (apply writes box rows + tx rows in the same redb txn), so we
/// surface them as 500 rather than silently producing partial output. `None`
/// for a box that is intact but does not read.
fn dereference_box(
    state: &BlockchainState,
    global_index: i64,
    role: BoxRole,
) -> Result<Option<IndexedErgoBoxResponse>, String> {
    if global_index < 0 {
        return Err(format!(
            "tx references negative {role:?} global index {global_index}"
        ));
    }
    match state.indexer.box_by_global_index(global_index as u64) {
        Ok(Some(b)) => build_indexed_box_response(state.network, &b).map(Some),
        Ok(None) => Err(format!(
            "tx references missing {role:?} box at global index {global_index}"
        )),
        Err(error) if error.is_unreadable_box() => Ok(None),
        Err(error) => Err(error.to_string()),
    }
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
    let tx_id = hex::encode(tx.id.as_bytes());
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

// ---------------------------------------------------------------------------
// /api/v1/transactions/{tx_id}/detail — resolved inputs/outputs for the UI
// ---------------------------------------------------------------------------

/// `GET /api/v1/transactions/{tx_id}/detail`. Returns each input/output
/// resolved to `{address, value, tokens}` for the UI detail drawer.
/// A confirmed (extra-indexed) tx wins over an unconfirmed pool tx of the
/// same id (turnover can briefly leave a tx in both). 404 when neither
/// surface has it. Mounted ungated so the unconfirmed drawer works while
/// the indexer is still syncing. While no index store is open, a pool tx is
/// still answered and any other id gets the status gate's 503.
pub async fn tx_detail_handler(
    State(state): State<BlockchainState>,
    Path(tx_id_hex): Path<String>,
) -> Response {
    let Some(raw) = parse_modifier_id(&tx_id_hex) else {
        return not_found("transaction not found");
    };
    let tx_id = TxId::from_bytes(raw);

    let confirmed = |tx: &IndexedErgoTransaction| match build_tx_detail_confirmed(&state, tx) {
        Ok(d) => Json(d).into_response(),
        Err(detail) => internal_error(&detail),
    };
    let read_failed = |error| internal_error(&format!("indexer read failed: {error}"));
    let index_open = match state.indexer.tx_by_id(&tx_id) {
        Ok(Some(tx)) => return confirmed(&tx),
        Ok(None) => true,
        Err(error) if error.is_store_unavailable() => false,
        Err(error) => return read_failed(error),
    };
    if let Some((bytes, pool_outputs)) = state.mempool.pool_tx_detail(&tx_id) {
        return match build_tx_detail_unconfirmed(&state, &tx_id_hex, &bytes, &pool_outputs) {
            Ok(d) => Json(d).into_response(),
            Err(detail) => internal_error(&detail),
        };
    }
    if !index_open {
        if let Some(refusal) = not_caught_up(&state) {
            return refusal;
        }
        // The store opened since the lookup above, so that one says nothing.
        match state.indexer.tx_by_id(&tx_id) {
            Ok(Some(tx)) => return confirmed(&tx),
            Ok(None) => {}
            Err(error) => return read_failed(error),
        }
    }
    not_found("transaction not found")
}

/// Map a fully-resolved confirmed box projection to the drawer DTO.
fn io_from_indexed(b: IndexedErgoBoxResponse) -> ApiIoBox {
    ApiIoBox {
        box_id: Some(b.box_id),
        address: Some(b.address),
        value: Some(b.value),
        tokens: Some(
            b.assets
                .into_iter()
                .map(|a| ApiAsset {
                    token_id: a.token_id,
                    amount: a.amount,
                })
                .collect(),
        ),
    }
}

/// Confirmed path: reuse the extra-index tx renderer so input/output box
/// projection (and its address/value/token resolution) never drifts from
/// `/blockchain/transaction/byId`.
fn build_tx_detail_confirmed(
    state: &BlockchainState,
    tx: &IndexedErgoTransaction,
) -> Result<ApiTxDetail, String> {
    let resp = build_indexed_tx_response(state, tx)?;
    Ok(ApiTxDetail {
        tx_id: resp.id,
        inputs: resp.inputs.into_iter().map(io_from_indexed).collect(),
        outputs: resp.outputs.into_iter().map(io_from_indexed).collect(),
    })
}

/// Project an output candidate (or a resolved source box) to the drawer
/// DTO. Uses the shared `encode_address` — no serializer fork.
fn io_from_candidate(
    network: NetworkPrefix,
    box_id: Option<String>,
    c: &ErgoBoxCandidate,
) -> ApiIoBox {
    ApiIoBox {
        box_id,
        address: Some(encode_address(
            network,
            c.ergo_tree(),
            c.serialized_ergo_tree_bytes(),
        )),
        value: Some(c.value),
        tokens: Some(
            c.tokens
                .iter()
                .map(|t| ApiAsset {
                    token_id: hex::encode(t.token_id.as_bytes()),
                    amount: t.amount,
                })
                .collect(),
        ),
    }
}

/// Unconfirmed path: parse the pooled tx bytes and resolve each spent
/// input against the confirmed UTXO set first, then the (same-snapshot)
/// pool-output overlay. Inputs that resolve to neither emit `null`
/// address/value rather than a fabricated figure. Outputs always resolve
/// (the candidate carries value + ergoTree + tokens).
fn build_tx_detail_unconfirmed(
    state: &BlockchainState,
    tx_id_hex: &str,
    bytes: &[u8],
    pool_outputs: &HashMap<BoxId, ErgoBox>,
) -> Result<ApiTxDetail, String> {
    let (tx, _) =
        read_transaction_of_any_version(bytes).map_err(|e| format!("pool tx parse: {e}"))?;

    let outputs = tx
        .output_candidates
        .iter()
        .map(|c| io_from_candidate(state.network, None, c))
        .collect();

    let inputs = tx
        .inputs
        .iter()
        .map(|input| -> Result<ApiIoBox, String> {
            let box_id_hex = hex::encode(input.box_id.as_bytes());
            Ok(
                if let Some(b) = match state.indexer.box_by_id(&input.box_id) {
                    Ok(found) => found,
                    Err(error) if error.is_store_unavailable() => None,
                    Err(error) => return Err(error.to_string()),
                } {
                    io_from_candidate(state.network, Some(box_id_hex), &b.box_data.candidate)
                } else if let Some(eb) = pool_outputs.get(&input.box_id) {
                    io_from_candidate(state.network, Some(box_id_hex), &eb.candidate)
                } else {
                    // Unresolved: emit null for every projected field —
                    // including tokens — so "unknown" can't read as
                    // "known to have none".
                    ApiIoBox {
                        box_id: Some(box_id_hex),
                        address: None,
                        value: None,
                        tokens: None,
                    }
                },
            )
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(ApiTxDetail {
        tx_id: tx_id_hex.to_string(),
        inputs,
        outputs,
    })
}
