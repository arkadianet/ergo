//! Transaction-construction DTOs (§3.5): the tagged TxRepr wire shape,
//! OutputIntent / InputSource / DataInputSource (manual Deserialize with
//! cross-variant field-leak rejection, moved verbatim), TxIntent, box
//! selection, and the sign/send request/response shapes. SECURITY: the
//! ExternalSecret / SignTxRequest Debug impls redact secret material and
//! are moved verbatim.

use serde::{Deserialize, Serialize};

use super::balance::WalletAssetDto;
use super::transactions::WalletTransactionSummary;

// ----- transaction construction (§3.5) -----

/// Wire representation of a transaction (unsigned or signed), tagged (P2-1). Only
/// `bytes` (hex of the serialized tx) is active today; `{type:"json"}` is reserved
/// (additive). One shape everywhere a tx crosses the wire — `build` output, `sign`
/// in/out, `send`, multisig in/out — never a second composition form. Manual
/// `Deserialize` so unknown sibling fields are rejected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum TxRepr {
    /// Hex of the serialized transaction bytes.
    Bytes {
        /// Lowercase hex of the serialized transaction.
        bytes: String,
    },
}

impl TxRepr {
    /// The hex payload (the only field of the only active variant).
    pub fn bytes_hex(&self) -> &str {
        match self {
            TxRepr::Bytes { bytes } => bytes,
        }
    }

    /// Wrap raw serialized bytes as a `TxRepr::Bytes`.
    pub fn from_bytes(raw: &[u8]) -> Self {
        TxRepr::Bytes {
            bytes: hex::encode(raw),
        }
    }
}

impl<'de> Deserialize<'de> for TxRepr {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "camelCase")]
        struct Raw {
            #[serde(rename = "type")]
            ty: String,
            #[serde(default)]
            bytes: Option<String>,
        }
        let r = Raw::deserialize(d)?;
        match r.ty.as_str() {
            "bytes" => {
                let bytes = r
                    .bytes
                    .ok_or_else(|| serde::de::Error::missing_field("bytes"))?;
                Ok(TxRepr::Bytes { bytes })
            }
            other => Err(serde::de::Error::unknown_variant(other, &["bytes"])),
        }
    }
}

/// One requested output of a [`TxIntent`], tagged. Payments support assets and
/// dense R4..R9 registers; mint emits one token with EIP-4 metadata, and burn
/// destroys an explicit quantity with `allowTokenBurn`. Manual Deserialize
/// rejects unknown sibling fields and cross-variant field leakage.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum OutputIntent {
    /// Pay `value` nanoErg (+ optional `assets`/`registers`) to `address`.
    #[serde(rename_all = "camelCase")]
    Payment {
        /// Recipient P2PK address for this network. P2S (contract) recipients are
        /// not yet supported — the builder decodes the recipient as P2PK, so a P2S
        /// address is rejected as a bad address.
        address: String,
        /// nanoErg to send (decimal string).
        value: String,
        /// Tokens to send alongside.
        #[serde(default)]
        assets: Vec<WalletAssetDto>,
        /// Non-default registers (R4..R9), densely packed hex-encoded evaluated constants.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        registers: Option<std::collections::BTreeMap<String, String>>,
    },
    /// Mint a new token to `address` in a box carrying 1,000,000 nanoErg.
    /// Its token ID is the selected first input box ID; at most one mint intent is allowed.
    #[serde(rename_all = "camelCase")]
    Mint {
        /// Recipient of the minted token.
        address: String,
        /// Amount to mint (decimal string).
        amount: String,
        /// Optional EIP-4 token name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// Optional EIP-4 decimals.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decimals: Option<u8>,
        /// Optional EIP-4 description.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        /// nanoErg of the box, for the Scala-compatible routes. Not part of the
        /// native request, which always takes the default.
        #[serde(skip)]
        value: Option<u64>,
    },
    /// Destroy a token surplus (no output keeps these). Requires `allowTokenBurn`.
    #[serde(rename_all = "camelCase")]
    Burn {
        /// Tokens to burn (≥1).
        assets: Vec<WalletAssetDto>,
    },
}

impl<'de> Deserialize<'de> for OutputIntent {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "camelCase")]
        struct Raw {
            #[serde(rename = "type")]
            ty: String,
            address: Option<String>,
            value: Option<String>,
            assets: Option<Vec<WalletAssetDto>>,
            registers: Option<std::collections::BTreeMap<String, String>>,
            amount: Option<String>,
            name: Option<String>,
            decimals: Option<u8>,
            description: Option<String>,
        }
        // Reject a field that belongs to a different variant (cross-variant leak),
        // matching the strict tagged-enum convention used by `DeriveKeyRequest`.
        fn forbid<E: serde::de::Error>(present: bool, field: &str, ty: &str) -> Result<(), E> {
            if present {
                Err(E::custom(format!("`{ty}` output does not take `{field}`")))
            } else {
                Ok(())
            }
        }
        let r = Raw::deserialize(d)?;
        match r.ty.as_str() {
            "payment" => {
                forbid::<D::Error>(r.amount.is_some(), "amount", "payment")?;
                forbid::<D::Error>(r.name.is_some(), "name", "payment")?;
                forbid::<D::Error>(r.decimals.is_some(), "decimals", "payment")?;
                forbid::<D::Error>(r.description.is_some(), "description", "payment")?;
                Ok(OutputIntent::Payment {
                    address: r
                        .address
                        .ok_or_else(|| D::Error::missing_field("address"))?,
                    value: r.value.ok_or_else(|| D::Error::missing_field("value"))?,
                    assets: r.assets.unwrap_or_default(),
                    registers: r.registers,
                })
            }
            "mint" => {
                forbid::<D::Error>(r.value.is_some(), "value", "mint")?;
                forbid::<D::Error>(r.assets.is_some(), "assets", "mint")?;
                forbid::<D::Error>(r.registers.is_some(), "registers", "mint")?;
                Ok(OutputIntent::Mint {
                    address: r
                        .address
                        .ok_or_else(|| D::Error::missing_field("address"))?,
                    amount: r.amount.ok_or_else(|| D::Error::missing_field("amount"))?,
                    name: r.name,
                    decimals: r.decimals,
                    description: r.description,
                    value: None,
                })
            }
            "burn" => {
                forbid::<D::Error>(r.address.is_some(), "address", "burn")?;
                forbid::<D::Error>(r.value.is_some(), "value", "burn")?;
                forbid::<D::Error>(r.registers.is_some(), "registers", "burn")?;
                forbid::<D::Error>(r.amount.is_some(), "amount", "burn")?;
                forbid::<D::Error>(r.name.is_some(), "name", "burn")?;
                forbid::<D::Error>(r.decimals.is_some(), "decimals", "burn")?;
                forbid::<D::Error>(r.description.is_some(), "description", "burn")?;
                let assets = r.assets.ok_or_else(|| D::Error::missing_field("assets"))?;
                if assets.is_empty() {
                    return Err(D::Error::custom("`burn` requires at least one asset"));
                }
                Ok(OutputIntent::Burn { assets })
            }
            other => Err(D::Error::unknown_variant(
                other,
                &["payment", "mint", "burn"],
            )),
        }
    }
}

/// Where a [`TxIntent`]/[`BoxSelectRequest`] draws its inputs from, tagged.
/// `auto` = wallet box selection (the default); `boxIds` = explicit wallet box
/// ids; `boxes` = explicit serialized boxes (hex). Manual `Deserialize` for strict
/// rejection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum InputSource {
    /// Automatic wallet box selection.
    #[serde(rename_all = "camelCase")]
    Auto {
        /// Minimum block depth (`tip - inclusionHeight`; `-1` also includes unspent wallet pool outputs).
        #[serde(default)]
        min_confirmations: i64,
        /// Box ids to exclude from selection.
        #[serde(default)]
        exclude_box_ids: Vec<String>,
    },
    /// Explicit wallet box ids.
    #[serde(rename_all = "camelCase")]
    BoxIds {
        /// 32-byte box ids, hex.
        box_ids: Vec<String>,
    },
    /// Explicit serialized boxes, hex.
    #[serde(rename_all = "camelCase")]
    Boxes {
        /// Serialized `ErgoBox` bytes, hex.
        boxes_hex: Vec<String>,
    },
}

impl Default for InputSource {
    fn default() -> Self {
        InputSource::Auto {
            min_confirmations: 0,
            exclude_box_ids: Vec::new(),
        }
    }
}

impl<'de> Deserialize<'de> for InputSource {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "camelCase")]
        struct Raw {
            #[serde(rename = "type")]
            ty: String,
            min_confirmations: Option<i64>,
            exclude_box_ids: Option<Vec<String>>,
            box_ids: Option<Vec<String>>,
            boxes_hex: Option<Vec<String>>,
        }
        let r = Raw::deserialize(d)?;
        let extra = |a: bool, b: bool, c: bool| a || b || c;
        match r.ty.as_str() {
            "auto" => {
                if extra(r.box_ids.is_some(), r.boxes_hex.is_some(), false) {
                    return Err(D::Error::custom(
                        "`auto` takes only minConfirmations/excludeBoxIds",
                    ));
                }
                Ok(InputSource::Auto {
                    min_confirmations: r.min_confirmations.unwrap_or(0),
                    exclude_box_ids: r.exclude_box_ids.unwrap_or_default(),
                })
            }
            "boxIds" => {
                if extra(
                    r.min_confirmations.is_some(),
                    r.exclude_box_ids.is_some(),
                    r.boxes_hex.is_some(),
                ) {
                    return Err(D::Error::custom("`boxIds` takes only boxIds"));
                }
                Ok(InputSource::BoxIds {
                    box_ids: r.box_ids.ok_or_else(|| D::Error::missing_field("boxIds"))?,
                })
            }
            "boxes" => {
                if extra(
                    r.min_confirmations.is_some(),
                    r.exclude_box_ids.is_some(),
                    r.box_ids.is_some(),
                ) {
                    return Err(D::Error::custom("`boxes` takes only boxesHex"));
                }
                Ok(InputSource::Boxes {
                    boxes_hex: r
                        .boxes_hex
                        .ok_or_else(|| D::Error::missing_field("boxesHex"))?,
                })
            }
            other => Err(D::Error::unknown_variant(
                other,
                &["auto", "boxIds", "boxes"],
            )),
        }
    }
}

/// Where a [`TxIntent`] draws its data inputs from, tagged (default: empty `boxIds`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum DataInputSource {
    /// Explicit data-input box ids.
    #[serde(rename_all = "camelCase")]
    BoxIds {
        /// 32-byte box ids, hex.
        box_ids: Vec<String>,
    },
    /// Explicit serialized data-input boxes, hex.
    #[serde(rename_all = "camelCase")]
    Boxes {
        /// Serialized `ErgoBox` bytes, hex.
        boxes_hex: Vec<String>,
    },
}

impl Default for DataInputSource {
    fn default() -> Self {
        DataInputSource::BoxIds {
            box_ids: Vec::new(),
        }
    }
}

impl<'de> Deserialize<'de> for DataInputSource {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "camelCase")]
        struct Raw {
            #[serde(rename = "type")]
            ty: String,
            box_ids: Option<Vec<String>>,
            boxes_hex: Option<Vec<String>>,
        }
        let r = Raw::deserialize(d)?;
        match r.ty.as_str() {
            "boxIds" => {
                if r.boxes_hex.is_some() {
                    return Err(D::Error::custom("`boxIds` takes only boxIds"));
                }
                Ok(DataInputSource::BoxIds {
                    box_ids: r.box_ids.ok_or_else(|| D::Error::missing_field("boxIds"))?,
                })
            }
            "boxes" => {
                if r.box_ids.is_some() {
                    return Err(D::Error::custom("`boxes` takes only boxesHex"));
                }
                Ok(DataInputSource::Boxes {
                    boxes_hex: r
                        .boxes_hex
                        .ok_or_else(|| D::Error::missing_field("boxesHex"))?,
                })
            }
            other => Err(D::Error::unknown_variant(other, &["boxIds", "boxes"])),
        }
    }
}

/// `POST /api/v1/wallet/transactions/build` request (also `send.intent`). At least
/// one output. `fee` `null` uses `MIN_FEE`; `changeAddress` `null` uses the
/// persisted change address. `allowReemissionSpend`/`allowTokenBurn` default
/// `false` (fail-closed against accidental reward-box spend / token loss).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TxIntent {
    /// Requested outputs (≥1; validated by the handler).
    pub outputs: Vec<OutputIntent>,
    /// Miner fee in nanoErg (decimal string); `null` → `MIN_FEE`.
    #[serde(default)]
    pub fee: Option<String>,
    /// Where inputs come from (default: `auto`).
    #[serde(default)]
    pub inputs: InputSource,
    /// Where data inputs come from (default: empty `boxIds`).
    #[serde(default)]
    pub data_inputs: DataInputSource,
    /// Change address; `null` → persisted change address.
    #[serde(default)]
    pub change_address: Option<String>,
    /// Permit spending a reward box carrying the re-emission token.
    #[serde(default)]
    pub allow_reemission_spend: bool,
    /// Permit the explicit destruction quantities requested by `burn` intents.
    /// Unrequested token surplus remains in change.
    #[serde(default)]
    pub allow_token_burn: bool,
}

/// `POST /api/v1/wallet/boxes/select` target — what the selection must cover.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelectTarget {
    /// nanoErg the selection must cover (decimal string).
    pub nano_erg: String,
    /// Tokens the selection must cover.
    #[serde(default)]
    pub assets: Vec<WalletAssetDto>,
}

/// `POST /api/v1/wallet/boxes/select` request.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BoxSelectRequest {
    /// What to cover.
    pub target: SelectTarget,
    /// Where to draw inputs from (default: `auto`).
    #[serde(default)]
    pub inputs: InputSource,
    /// Change address; `null` → persisted change address.
    #[serde(default)]
    pub change_address: Option<String>,
    /// Permit selecting a reward box carrying the re-emission token.
    #[serde(default)]
    pub allow_reemission_spend: bool,
}

/// A selected input box (lean; additive fields later).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectedBoxRef {
    /// 32-byte box id, hex.
    pub box_id: String,
    /// Box value, nanoErg (decimal string).
    pub value: String,
    /// Tokens the box carries.
    pub assets: Vec<WalletAssetDto>,
}

/// The real computed change of a selection/build (replaces the Scala synthetic
/// placeholder).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangePlan {
    /// Change nanoErg (decimal string).
    pub nano_erg: String,
    /// Change tokens.
    pub assets: Vec<WalletAssetDto>,
}

/// The EIP-27 re-emission burn a selection/build incurs. Present (non-null) only
/// when the selected inputs trigger the burn; computed exactly from the selected
/// inputs via `reemission_obligation_core`, never the wallet-wide estimate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReemissionBurn {
    /// 32-byte re-emission token id, hex.
    pub token_id: String,
    /// Re-emission tokens burned (decimal string).
    pub tokens_burned: String,
    /// nanoErg routed to the pay-to-reemission contract (= `tokensBurned`).
    pub nano_erg_routed: String,
}

/// `POST /api/v1/wallet/boxes/select` response — a real dry-run plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoxSelectResponse {
    /// Boxes the selector chose.
    pub inputs_selected: Vec<SelectedBoxRef>,
    /// The real computed change.
    pub change: ChangePlan,
    /// EIP-27 burn the selection incurs, or `null`.
    pub reemission_burn: Option<ReemissionBurn>,
    /// Wallet height the read was taken at.
    pub as_of: u32,
}

/// `POST /api/v1/wallet/transactions/build` response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildTxResponse {
    /// The built unsigned transaction.
    pub unsigned_transaction: TxRepr,
    /// Boxes selected as inputs.
    pub inputs_selected: Vec<SelectedBoxRef>,
    /// Change outputs (real values), if any.
    pub change_outputs: Vec<ChangePlan>,
    /// Miner fee, nanoErg (decimal string).
    pub fee: String,
    /// EIP-27 burn the build incurs, or `null`.
    pub reemission_burn: Option<ReemissionBurn>,
    /// Wallet height the inputs were read at.
    pub as_of: u32,
}

/// An externally-supplied prover secret (tagged). SENSITIVE: body-only, never
/// logged (the `Debug` impl redacts the scalar). `secret` is a 32-byte big-endian
/// hex scalar for both members; the DH-tuple member adds its four compressed SEC1
/// group elements. Manual `Deserialize` for strict rejection. Deliberately NOT
/// `Serialize` — it is request-only, and deriving `Serialize` would route the raw
/// scalar straight to JSON, defeating the `Debug` redaction.
#[derive(Clone)]
pub enum ExternalSecret {
    /// Discrete-log secret.
    Dlog {
        /// 32-byte big-endian hex scalar (SENSITIVE).
        secret: String,
    },
    /// Diffie-Hellman tuple secret.
    DhTuple {
        /// Compressed SEC1 generator point, hex.
        g: String,
        /// Compressed SEC1 `h` point, hex.
        h: String,
        /// Compressed SEC1 `u` point, hex.
        u: String,
        /// Compressed SEC1 `v` point, hex.
        v: String,
        /// 32-byte big-endian hex scalar (SENSITIVE).
        secret: String,
    },
}

impl std::fmt::Debug for ExternalSecret {
    // Redact: an `ExternalSecret` carries raw private-key material; never let it
    // reach a log via `{:?}`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExternalSecret::Dlog { .. } => f.write_str("ExternalSecret::Dlog(<redacted>)"),
            ExternalSecret::DhTuple { .. } => f.write_str("ExternalSecret::DhTuple(<redacted>)"),
        }
    }
}

impl<'de> Deserialize<'de> for ExternalSecret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "camelCase")]
        struct Raw {
            #[serde(rename = "type")]
            ty: String,
            g: Option<String>,
            h: Option<String>,
            u: Option<String>,
            v: Option<String>,
            secret: Option<String>,
        }
        let r = Raw::deserialize(d)?;
        let secret = r.secret.ok_or_else(|| D::Error::missing_field("secret"))?;
        match r.ty.as_str() {
            "dlog" => {
                if r.g.is_some() || r.h.is_some() || r.u.is_some() || r.v.is_some() {
                    return Err(D::Error::custom("`dlog` takes only `secret`"));
                }
                Ok(ExternalSecret::Dlog { secret })
            }
            "dhTuple" => Ok(ExternalSecret::DhTuple {
                g: r.g.ok_or_else(|| D::Error::missing_field("g"))?,
                h: r.h.ok_or_else(|| D::Error::missing_field("h"))?,
                u: r.u.ok_or_else(|| D::Error::missing_field("u"))?,
                v: r.v.ok_or_else(|| D::Error::missing_field("v"))?,
                secret,
            }),
            other => Err(D::Error::unknown_variant(other, &["dlog", "dhTuple"])),
        }
    }
}

/// `POST /api/v1/wallet/transactions/sign` request. Signs a caller-supplied
/// unsigned tx. Runs no `Locked` precondition: it succeeds while locked when
/// `externalSecrets` cover every input; otherwise the prover's missing-secret →
/// `missing_secret(422)`. The EIP-27 self-verify gate runs before emitting.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignTxRequest {
    /// The unsigned transaction to sign.
    pub unsigned_transaction: TxRepr,
    /// Externally-supplied prover secrets (default `[]`).
    #[serde(default)]
    pub external_secrets: Vec<ExternalSecret>,
}

// `SignTxRequest` carries `ExternalSecret` (secret material); redact under `{:?}`.
impl std::fmt::Debug for SignTxRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignTxRequest")
            .field("unsigned_transaction", &self.unsigned_transaction)
            .field("external_secrets", &self.external_secrets.len())
            .finish()
    }
}

/// `POST /api/v1/wallet/transactions/sign` response. `Cache-Control: no-store`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignTxResponse {
    /// The signed transaction.
    pub signed_transaction: TxRepr,
    /// 32-byte transaction id, hex.
    pub tx_id: String,
}

/// Delivery controls who can include the transaction before confirmation.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TxDelivery {
    #[default]
    Broadcast,
    MinePrivate,
}

/// `POST /api/v1/wallet/transactions/send` request (tagged). `intent` builds +
/// signs with the wallet's own secrets (needs unlock); `signed` submits a
/// caller-supplied signed tx (no unlock). Manual `Deserialize` for strictness.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum SendTxRequest {
    /// Build + sign + send from an intent.
    #[serde(rename_all = "camelCase")]
    Intent {
        /// The transaction intent.
        intent: TxIntent,
        #[serde(default)]
        delivery: TxDelivery,
        private_options: Option<crate::mining::PrivateTransactionOptions>,
    },
    /// Send a pre-signed transaction.
    #[serde(rename_all = "camelCase")]
    Signed {
        /// The signed transaction.
        signed_transaction: TxRepr,
        #[serde(default)]
        delivery: TxDelivery,
        private_options: Option<crate::mining::PrivateTransactionOptions>,
    },
}

impl<'de> Deserialize<'de> for SendTxRequest {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "camelCase")]
        struct Raw {
            #[serde(rename = "type")]
            ty: String,
            intent: Option<TxIntent>,
            signed_transaction: Option<TxRepr>,
            #[serde(default)]
            delivery: TxDelivery,
            private_options: Option<crate::mining::PrivateTransactionOptions>,
        }
        let r = Raw::deserialize(d)?;
        if r.private_options.is_some() && r.delivery != TxDelivery::MinePrivate {
            return Err(D::Error::custom(
                "privateOptions requires mine_private delivery",
            ));
        }
        match r.ty.as_str() {
            "intent" => {
                if r.signed_transaction.is_some() {
                    return Err(D::Error::custom(
                        "`intent` does not take `signedTransaction`",
                    ));
                }
                Ok(SendTxRequest::Intent {
                    intent: r.intent.ok_or_else(|| D::Error::missing_field("intent"))?,
                    delivery: r.delivery,
                    private_options: r.private_options,
                })
            }
            "signed" => {
                if r.intent.is_some() {
                    return Err(D::Error::custom("`signed` does not take `intent`"));
                }
                Ok(SendTxRequest::Signed {
                    signed_transaction: r
                        .signed_transaction
                        .ok_or_else(|| D::Error::missing_field("signedTransaction"))?,
                    delivery: r.delivery,
                    private_options: r.private_options,
                })
            }
            other => Err(D::Error::unknown_variant(other, &["intent", "signed"])),
        }
    }
}

/// `POST /api/v1/wallet/transactions/send` response. `accepted` is `true` both on
/// a fresh submission and on an idempotent re-send of an already-known tx.
/// `transaction` is the lean summary only when a confirmed wallet row exists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendTxResponse {
    /// 32-byte transaction id, hex.
    pub tx_id: String,
    /// Whether the tx is accepted (fresh submit or known-tx idempotent re-send).
    pub accepted: bool,
    /// The wallet tx summary when a confirmed row exists, else `null`.
    pub transaction: Option<WalletTransactionSummary>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_options_require_explicit_private_delivery() {
        let value = serde_json::json!({"type":"signed", "signedTransaction":{"type":"bytes", "bytes":"00"}, "privateOptions":{"expires_at_height":100}});
        assert!(serde_json::from_value::<SendTxRequest>(value.clone()).is_err());
        let mut private = value;
        private["delivery"] = serde_json::json!("mine_private");
        let request: SendTxRequest = serde_json::from_value(private).unwrap();
        assert!(matches!(
            request,
            SendTxRequest::Signed {
                delivery: TxDelivery::MinePrivate,
                ..
            }
        ));
    }

    // ----- transaction construction DTOs (§3.5) -----

    #[test]
    fn tx_repr_round_trips_and_is_tagged() {
        let t = TxRepr::from_bytes(&[0xde, 0xad, 0xbe, 0xef]);
        let v = serde_json::to_value(&t).unwrap();
        assert_eq!(v, serde_json::json!({"type": "bytes", "bytes": "deadbeef"}));
        let back: TxRepr = serde_json::from_value(v).unwrap();
        assert_eq!(t, back);
        assert_eq!(back.bytes_hex(), "deadbeef");
        // Unknown discriminator + unknown sibling field rejected.
        assert!(serde_json::from_str::<TxRepr>(r#"{"type":"json"}"#).is_err());
        assert!(serde_json::from_str::<TxRepr>(r#"{"type":"bytes","bytes":"00","x":1}"#).is_err());
        assert!(serde_json::from_str::<TxRepr>(r#"{"type":"bytes"}"#).is_err());
    }

    #[test]
    fn output_intent_tagged_and_strict() {
        // payment with assets parses; fields are camelCase.
        let p: OutputIntent = serde_json::from_str(
            r#"{"type":"payment","address":"9xyz","value":"1000000000","assets":[]}"#,
        )
        .unwrap();
        assert!(matches!(p, OutputIntent::Payment { .. }));
        // burn requires ≥1 asset.
        assert!(serde_json::from_str::<OutputIntent>(r#"{"type":"burn","assets":[]}"#).is_err());
        let b: OutputIntent =
            serde_json::from_str(r#"{"type":"burn","assets":[{"tokenId":"ab","amount":"5"}]}"#)
                .unwrap();
        assert!(matches!(b, OutputIntent::Burn { .. }));
        // Cross-variant field leakage rejected: payment with mint's `amount`.
        assert!(serde_json::from_str::<OutputIntent>(
            r#"{"type":"payment","address":"9x","value":"1","amount":"2"}"#
        )
        .is_err());
        // Unknown field + unknown variant rejected.
        assert!(serde_json::from_str::<OutputIntent>(
            r#"{"type":"payment","address":"9x","value":"1","bogus":1}"#
        )
        .is_err());
        assert!(serde_json::from_str::<OutputIntent>(r#"{"type":"swap"}"#).is_err());
    }

    #[test]
    fn input_source_defaults_to_auto_and_is_strict() {
        // Default (field absent in TxIntent) is auto.
        assert!(matches!(InputSource::default(), InputSource::Auto { .. }));
        let a: InputSource = serde_json::from_str(r#"{"type":"auto"}"#).unwrap();
        assert!(matches!(
            a,
            InputSource::Auto {
                min_confirmations: 0,
                ..
            }
        ));
        let ids: InputSource =
            serde_json::from_str(r#"{"type":"boxIds","boxIds":["ab"]}"#).unwrap();
        assert!(matches!(ids, InputSource::BoxIds { .. }));
        // `auto` must not carry boxIds; `boxIds` must not carry minConfirmations.
        assert!(serde_json::from_str::<InputSource>(r#"{"type":"auto","boxIds":["ab"]}"#).is_err());
        assert!(serde_json::from_str::<InputSource>(
            r#"{"type":"boxIds","boxIds":["ab"],"minConfirmations":1}"#
        )
        .is_err());
        // DataInputSource default is empty boxIds.
        assert!(matches!(
            DataInputSource::default(),
            DataInputSource::BoxIds { .. }
        ));
    }

    #[test]
    fn tx_intent_defaults_and_strictness() {
        // Minimal intent: outputs only; inputs default auto, flags default false.
        let i: TxIntent = serde_json::from_str(
            r#"{"outputs":[{"type":"payment","address":"9x","value":"1000000000"}]}"#,
        )
        .unwrap();
        assert!(matches!(i.inputs, InputSource::Auto { .. }));
        assert!(!i.allow_reemission_spend);
        assert!(!i.allow_token_burn);
        assert!(i.fee.is_none());
        assert!(i.change_address.is_none());
        // Unknown top-level field rejected.
        assert!(serde_json::from_str::<TxIntent>(r#"{"outputs":[],"bogus":1}"#).is_err());
    }

    #[test]
    fn select_and_build_response_shapes_use_decimal_strings() {
        let resp = BoxSelectResponse {
            inputs_selected: vec![SelectedBoxRef {
                box_id: "ab".repeat(32),
                value: "15000000000".to_string(),
                assets: vec![],
            }],
            change: ChangePlan {
                nano_erg: "1999000000".to_string(),
                assets: vec![],
            },
            reemission_burn: Some(ReemissionBurn {
                token_id: "cd".repeat(32),
                tokens_burned: "12000000000".to_string(),
                nano_erg_routed: "12000000000".to_string(),
            }),
            as_of: 1_811_103,
        };
        let v = serde_json::to_value(&resp).unwrap();
        assert!(v["inputsSelected"][0]["value"].is_string());
        assert!(v["change"]["nanoErg"].is_string());
        assert!(v["reemissionBurn"]["nanoErgRouted"].is_string());
        let back: BoxSelectResponse = serde_json::from_value(v).unwrap();
        assert_eq!(resp, back);
    }

    #[test]
    fn external_secret_tagged_strict_and_redacts() {
        let d: ExternalSecret = serde_json::from_str(r#"{"type":"dlog","secret":"ab"}"#).unwrap();
        assert!(matches!(d, ExternalSecret::Dlog { .. }));
        // Debug must NOT leak the secret material.
        assert_eq!(format!("{d:?}"), "ExternalSecret::Dlog(<redacted>)");
        let dh: ExternalSecret = serde_json::from_str(
            r#"{"type":"dhTuple","g":"01","h":"02","u":"03","v":"04","secret":"ab"}"#,
        )
        .unwrap();
        assert!(matches!(dh, ExternalSecret::DhTuple { .. }));
        // `dlog` may not carry DH-tuple fields; `secret` is required; unknown variant rejected.
        assert!(serde_json::from_str::<ExternalSecret>(
            r#"{"type":"dlog","secret":"ab","g":"01"}"#
        )
        .is_err());
        assert!(serde_json::from_str::<ExternalSecret>(r#"{"type":"dlog"}"#).is_err());
        assert!(
            serde_json::from_str::<ExternalSecret>(r#"{"type":"schnorr","secret":"ab"}"#).is_err()
        );
    }

    #[test]
    fn sign_request_strict_and_defaults_externals() {
        let r: SignTxRequest =
            serde_json::from_str(r#"{"unsignedTransaction":{"type":"bytes","bytes":"00"}}"#)
                .unwrap();
        assert!(r.external_secrets.is_empty());
        // Unknown field rejected.
        assert!(serde_json::from_str::<SignTxRequest>(
            r#"{"unsignedTransaction":{"type":"bytes","bytes":"00"},"bogus":1}"#
        )
        .is_err());
    }

    #[test]
    fn send_request_tagged_intent_or_signed() {
        let s: SendTxRequest = serde_json::from_str(
            r#"{"type":"signed","signedTransaction":{"type":"bytes","bytes":"00"}}"#,
        )
        .unwrap();
        assert!(matches!(s, SendTxRequest::Signed { .. }));
        let i: SendTxRequest = serde_json::from_str(
            r#"{"type":"intent","intent":{"outputs":[{"type":"payment","address":"9x","value":"1"}]}}"#,
        )
        .unwrap();
        assert!(matches!(i, SendTxRequest::Intent { .. }));
        // Cross-variant field + unknown variant rejected.
        assert!(serde_json::from_str::<SendTxRequest>(
            r#"{"type":"signed","intent":{"outputs":[]},"signedTransaction":{"type":"bytes","bytes":"00"}}"#
        )
        .is_err());
        assert!(serde_json::from_str::<SendTxRequest>(r#"{"type":"broadcast"}"#).is_err());
    }

    #[test]
    fn send_response_shape() {
        let v = serde_json::to_value(SendTxResponse {
            tx_id: "ab".repeat(32),
            accepted: true,
            transaction: None,
        })
        .unwrap();
        assert_eq!(v["accepted"], serde_json::json!(true));
        assert!(v.get("transaction").is_some_and(serde_json::Value::is_null));
    }
}
