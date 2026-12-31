use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use ergo_rest_json::types::{
    ScalaOutput, ScalaTransaction, ScalaUnsignedTransaction, ScalaUnsignedTransactionInput,
};
use ergo_wallet_protocol::native::dto::{
    DataInputSource, InputSource, OutputIntent, SendTxRequest, SignTxRequest, TxIntent, TxRepr,
    WalletAssetDto,
};
use ergo_wallet_protocol::scala::sending::{
    AssetDto, BoxesCollectRequest, ChangeBoxDto, PaymentRequestDto, TransactionGenerateRequest,
    TransactionGenerateUnsignedRequest, TransactionSendRequest, TransactionSignRequest,
    UnsignedTxDto,
};
use ergo_wallet_protocol::WalletAdminError;
use serde::{Deserialize, Deserializer, Serialize};

use super::super::facade::WalletApi;
use super::extract::{nullable, ScalaJson};
use super::hints::{ScalaBag, Secrets};
use super::transactions::{signed_json, unsigned_hex, unsigned_json};
use crate::scala_error::ScalaError;

#[derive(Deserialize)]
pub(crate) struct Payment {
    address: String,
    value: u64,
    #[serde(default, deserialize_with = "nullable")]
    assets: Vec<AssetDto>,
    #[serde(default)]
    registers: Option<BTreeMap<String, String>>,
}

impl From<Payment> for PaymentRequestDto {
    fn from(payment: Payment) -> Self {
        Self {
            address: payment.address,
            value: payment.value,
            assets: payment.assets,
            registers: payment.registers.filter(|registers| !registers.is_empty()),
        }
    }
}

/// Scala's `AssetIssueRequest`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Issue {
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    erg_value: Option<u64>,
    amount: u64,
    name: String,
    description: String,
    decimals: u8,
    #[serde(default)]
    registers: Option<BTreeMap<String, String>>,
}

/// Scala's `BurnTokensRequest`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Burn {
    assets_to_burn: Vec<AssetDto>,
}

/// One entry of `requests`, told apart by its members as in Scala.
enum Generation {
    Payment(Payment),
    Issue(Issue),
    Burn(Burn),
}

impl<'de> Deserialize<'de> for Generation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Not `untagged`: serde's buffer loses numbers that serde_json keeps
        // as text.
        let value = serde_json::Value::deserialize(deserializer)?;
        let read = if value.get("assetsToBurn").is_some() {
            serde_json::from_value(value).map(Self::Burn)
        } else if value.get("amount").is_some() {
            serde_json::from_value(value).map(Self::Issue)
        } else {
            serde_json::from_value(value).map(Self::Payment)
        };
        read.map_err(serde::de::Error::custom)
    }
}

/// Scala's `RequestsHolder`. `inputs` and `dataInputs` are an addition: boxes
/// by id.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequestsHolder {
    requests: Vec<Generation>,
    #[serde(default)]
    fee: Option<u64>,
    #[serde(default)]
    inputs: Option<Vec<String>>,
    #[serde(default)]
    data_inputs: Option<Vec<String>>,
    #[serde(default)]
    inputs_raw: Option<Vec<String>>,
    #[serde(default)]
    data_inputs_raw: Option<Vec<String>>,
}

/// How the engine builds a request: payments alone, or an intent, which can
/// also issue and burn tokens.
enum Plan {
    Payments(TransactionGenerateRequest),
    Intent(TxIntent),
}

impl WalletApi {
    async fn plan(&self, holder: RequestsHolder) -> Result<Plan, ScalaError> {
        if holder
            .requests
            .iter()
            .all(|request| matches!(request, Generation::Payment(_)))
        {
            let payments = holder.requests.into_iter().filter_map(|request| {
                if let Generation::Payment(payment) = request {
                    Some(payment.into())
                } else {
                    None
                }
            });
            return Ok(Plan::Payments(TransactionGenerateRequest {
                requests: payments.collect(),
                inputs: holder.inputs,
                data_inputs: holder.data_inputs,
                fee: holder.fee,
                inputs_raw: holder.inputs_raw,
                data_inputs_raw: holder.data_inputs_raw,
            }));
        }
        let named = |ids: &Option<Vec<String>>, raw: &Option<Vec<String>>| {
            let given = |list: &Option<Vec<String>>| list.as_ref().is_some_and(|l| !l.is_empty());
            if given(ids) && given(raw) {
                return Err(ScalaError::bad_request(
                    "give boxes by id or by their bytes, not both",
                ));
            }
            Ok(())
        };
        named(&holder.inputs, &holder.inputs_raw)?;
        named(&holder.data_inputs, &holder.data_inputs_raw)?;
        let filled = |list: Option<Vec<String>>| list.filter(|list| !list.is_empty());
        let mut outputs = Vec::with_capacity(holder.requests.len());
        for request in holder.requests {
            outputs.push(self.output(request).await?);
        }
        Ok(Plan::Intent(TxIntent {
            allow_token_burn: outputs
                .iter()
                .any(|output| matches!(output, OutputIntent::Burn { .. })),
            outputs,
            fee: holder.fee.map(|fee| fee.to_string()),
            inputs: match (filled(holder.inputs), filled(holder.inputs_raw)) {
                (Some(box_ids), _) => InputSource::BoxIds { box_ids },
                (_, Some(boxes_hex)) => InputSource::Boxes { boxes_hex },
                _ => InputSource::default(),
            },
            data_inputs: match (filled(holder.data_inputs), filled(holder.data_inputs_raw)) {
                (Some(box_ids), _) => DataInputSource::BoxIds { box_ids },
                (_, Some(boxes_hex)) => DataInputSource::Boxes { boxes_hex },
                _ => DataInputSource::default(),
            },
            change_address: None,
            allow_reemission_spend: false,
        }))
    }

    async fn output(&self, request: Generation) -> Result<OutputIntent, ScalaError> {
        let assets = |assets: Vec<AssetDto>| {
            assets
                .into_iter()
                .map(|asset| WalletAssetDto {
                    token_id: asset.token_id,
                    amount: asset.amount.to_string(),
                })
                .collect::<Vec<_>>()
        };
        Ok(match request {
            Generation::Payment(payment) => OutputIntent::Payment {
                address: payment.address,
                value: payment.value.to_string(),
                assets: assets(payment.assets),
                registers: payment.registers.filter(|registers| !registers.is_empty()),
            },
            Generation::Burn(burn) => OutputIntent::Burn {
                assets: assets(burn.assets_to_burn),
            },
            Generation::Issue(issue) => {
                if issue
                    .registers
                    .is_some_and(|registers| !registers.is_empty())
                {
                    return Err(ScalaError::bad_request(
                        "additional registers of an issued token are not supported",
                    ));
                }
                let address = match issue.address {
                    Some(address) => address,
                    None => self
                        .addresses()
                        .await?
                        .0
                        .into_iter()
                        .next()
                        .ok_or(WalletAdminError::Uninitialized)?,
                };
                OutputIntent::Mint {
                    address,
                    amount: issue.amount.to_string(),
                    name: Some(issue.name),
                    decimals: Some(issue.decimals),
                    description: Some(issue.description),
                    value: issue.erg_value,
                }
            }
        })
    }
}

pub(crate) async fn payment_send(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(requests): ScalaJson<Vec<Payment>>,
) -> Result<Json<String>, ScalaError> {
    let requests = requests.into_iter().map(Into::into).collect();
    Ok(Json(admin.payment_send(requests).await?))
}

pub(crate) async fn transaction_generate(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(holder): ScalaJson<RequestsHolder>,
) -> Result<Json<ScalaTransaction>, ScalaError> {
    let bytes = match admin.plan(holder).await? {
        Plan::Payments(request) => admin.transaction_generate(request).await?.transaction.bytes,
        Plan::Intent(intent) => {
            let unsigned_transaction = admin.build_transaction(intent).await?.unsigned_transaction;
            let request = SignTxRequest {
                unsigned_transaction,
                external_secrets: Vec::new(),
            };
            let signed = admin.sign_transaction(request).await?;
            signed.signed_transaction.bytes_hex().to_owned()
        }
    };
    signed_json(&bytes).map(Json)
}

pub(crate) async fn transaction_generate_unsigned(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(holder): ScalaJson<RequestsHolder>,
) -> Result<Json<ScalaUnsignedTransaction>, ScalaError> {
    let bytes = match admin.plan(holder).await? {
        Plan::Payments(request) => {
            let request = TransactionGenerateUnsignedRequest {
                requests: request.requests,
                inputs: request.inputs,
                data_inputs: request.data_inputs,
                fee: request.fee,
                inputs_raw: request.inputs_raw,
                data_inputs_raw: request.data_inputs_raw,
            };
            let built = admin.transaction_generate_unsigned(request).await?;
            built.unsigned_tx.bytes
        }
        Plan::Intent(intent) => {
            let TxRepr::Bytes { bytes } =
                admin.build_transaction(intent).await?.unsigned_transaction;
            bytes
        }
    };
    unsigned_json(&bytes).map(Json)
}

pub(crate) async fn transaction_send(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(holder): ScalaJson<RequestsHolder>,
) -> Result<Json<String>, ScalaError> {
    let id = match admin.plan(holder).await? {
        Plan::Payments(request) => {
            admin
                .transaction_send(TransactionSendRequest {
                    requests: request.requests,
                    inputs: request.inputs,
                    data_inputs: request.data_inputs,
                    fee: request.fee,
                    inputs_raw: request.inputs_raw,
                    data_inputs_raw: request.data_inputs_raw,
                })
                .await?
        }
        Plan::Intent(intent) => {
            let request = SendTxRequest::Intent {
                intent,
                delivery: Default::default(),
                private_options: None,
            };
            admin.send_transaction(request).await?.tx_id
        }
    };
    Ok(Json(id))
}

/// Scala's `TransactionSigningRequest`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SigningBody {
    tx: ScalaUnsignedTransactionInput,
    #[serde(default, deserialize_with = "nullable")]
    secrets: Secrets,
    #[serde(default)]
    hints: Option<ScalaBag>,
    #[serde(default)]
    inputs_raw: Option<Vec<String>>,
    #[serde(default)]
    data_inputs_raw: Option<Vec<String>>,
}

pub(crate) async fn transaction_sign(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(body): ScalaJson<SigningBody>,
) -> Result<Json<ScalaTransaction>, ScalaError> {
    let hints = body.hints.map(ScalaBag::into_engine).transpose();
    let request = TransactionSignRequest {
        unsigned_tx: UnsignedTxDto {
            bytes: unsigned_hex(&body.tx)?,
        },
        external_secrets: body.secrets.into_engine(),
        hints: hints.map_err(ScalaError::bad_request)?,
        inputs: None,
        data_inputs: None,
        inputs_raw: body.inputs_raw,
        data_inputs_raw: body.data_inputs_raw,
    };
    let signed = admin.transaction_sign(request).await?;
    signed_json(&signed.transaction.bytes).map(Json)
}

/// Scala's `BoxesRequest`: the target tokens are one object, id to amount.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CollectBody {
    target_balance: u64,
    target_assets: BTreeMap<String, u64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Collected {
    boxes: Vec<ScalaOutput>,
    change_boxes: Vec<ChangeBoxDto>,
}

pub(crate) async fn boxes_collect(
    State(admin): State<Arc<WalletApi>>,
    ScalaJson(body): ScalaJson<CollectBody>,
) -> Result<Json<Collected>, ScalaError> {
    let target_assets = body
        .target_assets
        .into_iter()
        .map(|(token_id, amount)| AssetDto { token_id, amount });
    let request = BoxesCollectRequest {
        target_assets: target_assets.collect(),
        target_balance: body.target_balance,
    };
    let collected = admin.boxes_collect(request).await.map_err(|error| {
        // Scala answers "no such boxes" when the wallet holds too little.
        let short = matches!(error, WalletAdminError::InsufficientFunds(_));
        let error = ScalaError::from(error);
        match short {
            true => error.with_status(StatusCode::NOT_FOUND),
            false => error,
        }
    })?;
    let entries = admin.wallet_boxes_by_id(collected.boxes).await?;
    Ok(Json(Collected {
        boxes: admin.render_plain_boxes(&entries).await?,
        change_boxes: collected.change_boxes,
    }))
}
