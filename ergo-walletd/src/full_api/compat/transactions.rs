//! Transactions and boxes between the engine's bytes and the Scala JSON.

use std::collections::BTreeMap;

use ergo_primitives::reader::VlqReader;
use ergo_rest_json::types::{
    ScalaAsset, ScalaDataInput, ScalaInput, ScalaOutput, ScalaTransaction, ScalaTransactionInput,
    ScalaUnsignedTransaction, ScalaUnsignedTransactionInput,
};
use ergo_rest_json::{decode_scala_transaction, decode_scala_unsigned_transaction, encode};
use ergo_ser::address::{encode_address_from_tree_bytes, NetworkPrefix};
use ergo_ser::ergo_box::{read_stored_ergo_box, ErgoBox};
use ergo_ser::transaction::{
    read_transaction_of_any_version, read_transaction_with_id, read_unsigned_transaction,
    Transaction,
};
use ergo_wallet_protocol::scala::scan::ScanBoxEntry;
use ergo_wallet_protocol::scala::types::WalletTransactionEntry;
use ergo_wallet_protocol::WalletAdminError;
use serde::Serialize;

use super::history::{Fetched, Wanted};
use crate::scala_error::ScalaError;

type Id = [u8; 32];

fn internal(error: impl std::fmt::Display) -> ScalaError {
    WalletAdminError::Internal(error.to_string()).into()
}

/// Read a transaction under the script version that gives it its id. Under
/// another one the same bytes can be another transaction.
fn parse(id: &Id, bytes: &[u8]) -> Result<Transaction, ScalaError> {
    read_transaction_with_id(bytes, id).map_err(internal)
}

pub(super) fn signed_json(hex: &str) -> Result<ScalaTransaction, ScalaError> {
    let bytes = hex::decode(hex).map_err(internal)?;
    let (tx, _) = read_transaction_of_any_version(&bytes).map_err(internal)?;
    encode::transaction(&tx).map_err(internal)
}

pub(super) fn unsigned_json(hex: &str) -> Result<ScalaUnsignedTransaction, ScalaError> {
    let bytes = hex::decode(hex).map_err(internal)?;
    let tx = read_unsigned_transaction(&mut VlqReader::new(&bytes)).map_err(internal)?;
    encode::unsigned_transaction(&tx).map_err(internal)
}

pub(super) fn signed_hex(tx: &ScalaTransactionInput) -> Result<String, ScalaError> {
    decode_scala_transaction(tx)
        .map(hex::encode)
        .map_err(|(_, detail)| ScalaError::bad_request(format!("tx: {detail}")))
}

pub(super) fn unsigned_hex(tx: &ScalaUnsignedTransactionInput) -> Result<String, ScalaError> {
    decode_scala_unsigned_transaction(tx)
        .map(hex::encode)
        .map_err(|(_, detail)| ScalaError::bad_request(format!("tx: {detail}")))
}

/// Scala's `WalletBox`: a tracked box with its confirmations and address.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WalletBoxJson {
    spent: bool,
    onchain: bool,
    creation_out_index: u16,
    inclusion_height: Option<u32>,
    spending_height: Option<u32>,
    scans: Vec<u16>,
    #[serde(rename = "box")]
    ergo_box: ScalaOutput,
    creation_transaction: String,
    spending_transaction: Option<String>,
    confirmations_num: Option<i64>,
    address: Option<String>,
}

/// The transactions to fetch for boxes the wallet stored without their bytes.
pub(super) fn missing_origins(entries: &[ScanBoxEntry]) -> Vec<Wanted> {
    entries
        .iter()
        .filter_map(|entry| {
            let (tx, _) = entry.origin.as_ref()?;
            Some(Wanted {
                id: hex::decode(tx).ok()?.try_into().ok()?,
                height: entry.inclusion_height?,
            })
        })
        .collect()
}

fn box_of(entry: &ScanBoxEntry, origins: &Fetched) -> Result<ErgoBox, ScalaError> {
    let Some((creating, index)) = &entry.origin else {
        let bytes = hex::decode(&entry.bytes).map_err(internal)?;
        return read_stored_ergo_box(&bytes).map_err(internal);
    };
    let unknown = || {
        ScalaError::from(WalletAdminError::RescanUnavailable(format!(
            "box {} was stored without its content; run a full rescan",
            entry.box_id
        )))
    };
    let id: Id = hex::decode(creating)
        .ok()
        .and_then(|id| id.try_into().ok())
        .ok_or_else(unknown)?;
    let mut creating = parse(&id, origins.get(&id).ok_or_else(unknown)?)?;
    if usize::from(*index) >= creating.output_candidates.len() {
        return Err(unknown());
    }
    Ok(ErgoBox {
        candidate: creating.output_candidates.swap_remove(usize::from(*index)),
        transaction_id: ergo_primitives::digest::ModifierId::from_bytes(id),
        index: *index,
    })
}

/// The boxes themselves, as `boxes/collect` answers them.
pub(super) fn plain_box(
    entry: &ScanBoxEntry,
    origins: &Fetched,
) -> Result<ScalaOutput, ScalaError> {
    encode::ergo_box(&box_of(entry, origins)?).map_err(internal)
}

pub(super) fn wallet_box(
    entry: ScanBoxEntry,
    origins: &Fetched,
    network: NetworkPrefix,
) -> Result<WalletBoxJson, ScalaError> {
    let ergo_box = plain_box(&entry, origins)?;
    let (spending_transaction, spending_height) = entry.spent_in.unzip();
    Ok(WalletBoxJson {
        spent: entry.spent,
        onchain: entry.onchain,
        creation_out_index: ergo_box.index,
        inclusion_height: entry.inclusion_height,
        spending_height,
        scans: entry.scans,
        creation_transaction: ergo_box.transaction_id.clone(),
        spending_transaction,
        confirmations_num: entry.confirmations_num,
        address: address(network, &ergo_box.ergo_tree),
        ergo_box,
    })
}

fn address(network: NetworkPrefix, ergo_tree: &str) -> Option<String> {
    encode_address_from_tree_bytes(network, &hex::decode(ergo_tree).ok()?).ok()
}

/// Scala's `AugWalletTransaction`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WalletTransactionJson {
    id: String,
    inputs: Vec<ScalaInput>,
    data_inputs: Vec<ScalaDataInput>,
    outputs: Vec<WalletOutputJson>,
    size: u32,
    inclusion_height: u32,
    scans: Vec<u16>,
    num_confirmations: u32,
}

/// An output with its address; its transaction and index are left out.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WalletOutputJson {
    box_id: String,
    value: u64,
    ergo_tree: String,
    address: Option<String>,
    assets: Vec<ScalaAsset>,
    creation_height: u32,
    additional_registers: BTreeMap<String, String>,
}

fn id(hex: &str) -> Result<Id, ScalaError> {
    let id = hex::decode(hex).map_err(internal)?;
    id.try_into()
        .map_err(|_| internal("a transaction id of another length"))
}

pub(super) fn wanted(entry: &WalletTransactionEntry) -> Result<Wanted, ScalaError> {
    Ok(Wanted {
        id: id(&entry.tx_id)?,
        height: entry.block_height,
    })
}

pub(super) fn wallet_transaction(
    entry: WalletTransactionEntry,
    bytes: &[u8],
    current_height: u32,
    network: NetworkPrefix,
) -> Result<WalletTransactionJson, ScalaError> {
    let id = id(&entry.tx_id)?;
    let tx = encode::transaction(&parse(&id, bytes)?).map_err(internal)?;
    Ok(WalletTransactionJson {
        id: tx.id,
        inputs: tx.inputs,
        data_inputs: tx.data_inputs,
        outputs: tx
            .outputs
            .into_iter()
            .map(|output| WalletOutputJson {
                address: address(network, &output.ergo_tree),
                box_id: output.box_id,
                value: output.value,
                ergo_tree: output.ergo_tree,
                assets: output.assets,
                creation_height: output.creation_height,
                additional_registers: output.additional_registers,
            })
            .collect(),
        size: tx.size,
        inclusion_height: entry.block_height,
        scans: entry.scan_ids,
        num_confirmations: current_height.saturating_sub(entry.block_height),
    })
}
