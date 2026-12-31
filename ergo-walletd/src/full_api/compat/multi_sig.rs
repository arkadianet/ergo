use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use ergo_rest_json::types::{ScalaTransactionInput, ScalaUnsignedTransactionInput};
use ergo_wallet_protocol::scala::multi_sig::{GenerateCommitmentsRequest, HintExtractionRequest};
use serde::Deserialize;
use serde_json::Value;

use super::super::facade::WalletApi;
use super::extract::{nullable, ScalaJson};
use super::hints::{bag_to_scala, proposition, Secrets};
use super::transactions::{signed_hex, unsigned_hex};
use crate::scala_error::ScalaError;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CommitmentsBody {
    tx: ScalaUnsignedTransactionInput,
    #[serde(default, deserialize_with = "nullable")]
    secrets: Secrets,
    #[serde(default)]
    inputs_raw: Option<Vec<String>>,
    #[serde(default)]
    data_inputs_raw: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ExtractionBody {
    tx: ScalaTransactionInput,
    real: Vec<Value>,
    simulated: Vec<Value>,
    #[serde(default)]
    inputs_raw: Option<Vec<String>>,
    #[serde(default)]
    data_inputs_raw: Option<Vec<String>>,
}

pub(crate) async fn generate_commitments(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(body): ScalaJson<CommitmentsBody>,
) -> Result<Json<Value>, ScalaError> {
    let request = GenerateCommitmentsRequest {
        unsigned_tx: unsigned_hex(&body.tx)?,
        external_secrets: body.secrets.into_engine(),
        inputs: body.inputs_raw,
        data_inputs: body.data_inputs_raw,
    };
    let made = admin.generate_commitments(request).await?;
    Ok(Json(bag_to_scala(&made.hints)))
}

pub(crate) async fn extract_hints(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(body): ScalaJson<ExtractionBody>,
) -> Result<Json<Value>, ScalaError> {
    let propositions = |values: &[Value]| {
        values
            .iter()
            .map(proposition)
            .collect::<Result<Vec<_>, _>>()
            .map_err(ScalaError::bad_request)
    };
    let request = HintExtractionRequest {
        tx: signed_hex(&body.tx)?,
        real: propositions(&body.real)?,
        simulated: propositions(&body.simulated)?,
        inputs: body.inputs_raw,
        data_inputs: body.data_inputs_raw,
    };
    let extracted = admin.extract_hints(request).await?;
    Ok(Json(bag_to_scala(&extracted.hints)))
}
