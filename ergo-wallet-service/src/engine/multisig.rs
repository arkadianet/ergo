//! Multi-sig commands: `generateCommitments` / `extractHints`, and the
//! box resolution they share.

use ergo_primitives::digest::Digest32;
use parking_lot::RwLock;

use ergo_wallet_protocol::scala::multi_sig::{
    GenerateCommitmentsRequest, GenerateCommitmentsResponse, HintExtractionRequest,
    HintExtractionResponse,
};

use super::hints_codec::tx_hints_bag_to_dto;
use super::send::view_with_supplied_boxes;
use super::sign::decode_external_secret;
use crate::engine::{SigningView, WalletChainAccess, WalletEngine};
use ergo_wallet_protocol::WalletAdminError;

/// Collect all `SigmaBoolean` propositions the registry can prove.
///
/// Builds the `generate_for` list from:
/// - All tracked DLog pubkeys (when the wallet is unlocked).
/// - All externally-supplied DLog and DHT secrets.
///
/// Used by `generate_commitments_impl` to tell `generate_commitments_for_tx`
/// which leaves to generate commitments for.
fn collect_generate_for(
    storage: &ergo_wallet::storage::SecretStorage,
    store: &dyn crate::wallet::WalletStore,
    externals: &[ergo_wallet::proving::external::ProverExternalSecret],
) -> Result<Vec<ergo_ser::sigma_value::SigmaBoolean>, WalletAdminError> {
    use ergo_primitives::group_element::GroupElement;
    use ergo_ser::sigma_value::SigmaBoolean;
    use ergo_wallet::proving::external::ProverExternalSecret;

    let mut generate_for: Vec<SigmaBoolean> = Vec::new();

    // Wallet-derived DLog keys (available when unlocked).
    if storage.unlocked().is_some() {
        let read = store
            .read()
            .map_err(|e| WalletAdminError::Internal(e.to_string()))?;
        let tracked: Vec<(u64, [u8; 33], Vec<u32>)> = read
            .tracked_pubkeys_with_paths()
            .map_err(|e| WalletAdminError::Internal(e.to_string()))?;
        for (_, pk, _) in tracked {
            generate_for.push(SigmaBoolean::ProveDlog(GroupElement::from_bytes(pk)));
        }
    }

    // Externally-supplied secrets.
    for ext in externals {
        match ext {
            ProverExternalSecret::Dlog { pk, .. } => {
                generate_for.push(SigmaBoolean::ProveDlog(GroupElement::from_bytes(*pk)));
            }
            ProverExternalSecret::DhTuple { g, h, u, v, .. } => {
                generate_for.push(SigmaBoolean::ProveDHTuple {
                    g: GroupElement::from_bytes(*g),
                    h: GroupElement::from_bytes(*h),
                    u: GroupElement::from_bytes(*u),
                    v: GroupElement::from_bytes(*v),
                });
            }
        }
    }

    Ok(generate_for)
}

/// Parse a proposition string for `POST /wallet/extractHints`.
///
/// Accepts two forms:
/// - **Hex string** (66 hex chars = 33 bytes): `ProveDlog(GroupElement)`.
///   Kept for backwards compatibility with the original DLog-only REST API.
/// - **JSON object**: `{"g":"<hex>","h":"<hex>","u":"<hex>","v":"<hex>"}` →
///   `ProveDHTuple`. Detect by trying `serde_json::from_str` first; fall back
///   to hex-DLog parse on failure.
pub(crate) fn hex_pk_to_sigma_boolean(
    s: &str,
) -> Result<ergo_ser::sigma_value::SigmaBoolean, WalletAdminError> {
    use ergo_primitives::group_element::GroupElement;
    use ergo_ser::sigma_value::SigmaBoolean;

    // Try structured JSON form first (ProveDHTuple).
    let trimmed = s.trim();
    if trimmed.starts_with('{') {
        #[derive(serde::Deserialize)]
        struct DhtJson {
            g: String,
            h: String,
            u: String,
            v: String,
        }

        fn decode_ge_field(hex_str: &str, field: &str) -> Result<GroupElement, WalletAdminError> {
            let bytes: [u8; 33] = hex::decode(hex_str)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| {
                    WalletAdminError::BadRequest(format!(
                        "extractHints: ProveDHTuple bad point hex for '{field}'"
                    ))
                })?;
            Ok(GroupElement::from_bytes(bytes))
        }

        let dto: DhtJson = serde_json::from_str(trimmed).map_err(|e| {
            WalletAdminError::BadRequest(format!(
                "extractHints: JSON proposition parse failed: {e}"
            ))
        })?;
        return Ok(SigmaBoolean::ProveDHTuple {
            g: decode_ge_field(&dto.g, "g")?,
            h: decode_ge_field(&dto.h, "h")?,
            u: decode_ge_field(&dto.u, "u")?,
            v: decode_ge_field(&dto.v, "v")?,
        });
    }

    // Fall back to hex-encoded 33-byte DLog pubkey.
    let bytes: [u8; 33] = hex::decode(trimmed)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| {
            WalletAdminError::BadRequest(format!(
                "extractHints: bad proposition (expected 33-byte hex pubkey or DHT JSON object): {s}"
            ))
        })?;
    Ok(SigmaBoolean::ProveDlog(GroupElement::from_bytes(bytes)))
}

/// The boxes of a transaction's inputs or data inputs, in its order.
fn resolve_boxes<'a>(
    ids: impl Iterator<Item = &'a Digest32>,
    snapshot: &dyn SigningView,
) -> Result<Vec<ergo_ser::ergo_box::ErgoBox>, WalletAdminError> {
    ids.map(|id| {
        let found = snapshot.lookup_utxo(id.as_bytes());
        found
            .map_err(|error| WalletAdminError::Internal(format!("box read: {error}")))?
            .ok_or(WalletAdminError::BoxNotFound)
    })
    .collect()
}

/// `POST /wallet/generateCommitments` writer-task implementation.
///
/// Decodes the unsigned tx, collects all propositions the wallet knows
/// secrets for (HD-derived + external), builds a signing context, and
/// calls `generate_commitments_for_tx`.
pub(crate) fn generate_commitments_impl(
    request: &ergo_wallet_protocol::scala::multi_sig::GenerateCommitmentsRequest,
    storage: &RwLock<ergo_wallet::storage::SecretStorage>,
    store: &dyn crate::wallet::WalletStore,
    chain: &dyn WalletChainAccess,
    mempool: &dyn crate::engine::MempoolOverlay,
    custody: Option<&dyn super::NonceCustody>,
) -> Result<ergo_wallet_protocol::scala::multi_sig::GenerateCommitmentsResponse, WalletAdminError> {
    use ergo_wallet_protocol::scala::multi_sig::GenerateCommitmentsResponse;

    let unsigned_tx_bytes = hex::decode(&request.unsigned_tx).map_err(|_| {
        WalletAdminError::BadRequest("generateCommitments: unsigned_tx bad hex".into())
    })?;
    let unsigned_tx = {
        let mut r = ergo_primitives::reader::VlqReader::new(&unsigned_tx_bytes);
        ergo_ser::transaction::read_unsigned_transaction(&mut r).map_err(|e| {
            WalletAdminError::BadRequest(format!("generateCommitments: unsigned_tx decode: {e:?}"))
        })?
    };

    let externals: Vec<ergo_wallet::proving::external::ProverExternalSecret> = request
        .external_secrets
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(decode_external_secret)
        .collect::<Result<_, _>>()?;

    let storage_guard = storage.read();
    let generate_for = collect_generate_for(&storage_guard, store, &externals)?;
    drop(storage_guard);

    let inputs = || unsigned_tx.inputs.iter().map(|input| &input.box_id);
    let data_inputs = || unsigned_tx.data_inputs.iter().map(|input| &input.box_id);
    let snapshot = view_with_supplied_boxes(
        chain,
        mempool,
        || Some(inputs().chain(data_inputs()).copied().collect()),
        request.inputs.as_deref().unwrap_or(&[]),
        request.data_inputs.as_deref().unwrap_or(&[]),
    )?;
    let boxes_to_spend = resolve_boxes(inputs(), &snapshot)?;
    let data_boxes = resolve_boxes(data_inputs(), &snapshot)?;

    let intended = super::chain::intended_signing_context(&snapshot)?;
    let mut rng = ergo_wallet::proving::randomness::OsRngBackend;
    let tbag = match intended.as_ref() {
        Some(context) => {
            let prover = ergo_wallet::proving::prover::Prover::new(
                ergo_wallet::proving::secrets::SecretRegistry::empty(),
                snapshot.signing_params().clone(),
            );
            let reduced = prover
                .reduce_transaction(&unsigned_tx, &boxes_to_spend, &data_boxes, context)
                .map_err(|e| {
                    WalletAdminError::Internal(format!("generateCommitments reduction: {e}"))
                })?;
            ergo_wallet::proving::commitments::generate_commitments_for_reduced(
                &reduced,
                snapshot.signing_params().block_version,
                &generate_for,
                &mut rng,
            )
        }
        None => {
            ergo_wallet::proving::prover::Prover::require_context_independent_scripts(
                &boxes_to_spend,
            )
            .map_err(super::sign::map_sign_error)?;
            ergo_wallet::proving::commitments::generate_commitments_for_tx(
                &unsigned_tx,
                &boxes_to_spend,
                &data_boxes,
                snapshot.state_context(),
                &generate_for,
                &mut rng,
            )
        }
    }
    .map_err(|e| WalletAdminError::Internal(format!("generateCommitments: {e}")))?;

    let hints_dto = tx_hints_bag_to_dto(&tbag, custody);
    Ok(GenerateCommitmentsResponse { hints: hints_dto })
}

/// `POST /wallet/extractHints` writer-task implementation.
///
/// Decodes the signed tx, parses the `real` / `simulated` pubkey lists,
/// and calls `bag_for_transaction`.
pub(crate) fn extract_hints_impl(
    request: &ergo_wallet_protocol::scala::multi_sig::HintExtractionRequest,
    _storage: &RwLock<ergo_wallet::storage::SecretStorage>,
    chain: &dyn WalletChainAccess,
    mempool: &dyn crate::engine::MempoolOverlay,
) -> Result<ergo_wallet_protocol::scala::multi_sig::HintExtractionResponse, WalletAdminError> {
    use ergo_wallet_protocol::scala::multi_sig::HintExtractionResponse;

    let tx_bytes = hex::decode(&request.tx)
        .map_err(|_| WalletAdminError::BadRequest("extractHints: tx bad hex".into()))?;
    let tx = {
        let mut r = ergo_primitives::reader::VlqReader::new(&tx_bytes);
        ergo_ser::transaction::read_transaction(&mut r)
            .map_err(|e| WalletAdminError::BadRequest(format!("extractHints: tx decode: {e:?}")))?
    };

    let real: Vec<ergo_ser::sigma_value::SigmaBoolean> = request
        .real
        .iter()
        .map(|s| hex_pk_to_sigma_boolean(s))
        .collect::<Result<_, _>>()?;

    let simulated: Vec<ergo_ser::sigma_value::SigmaBoolean> = request
        .simulated
        .iter()
        .map(|s| hex_pk_to_sigma_boolean(s))
        .collect::<Result<_, _>>()?;

    let inputs = || tx.inputs.iter().map(|input| &input.box_id);
    let data_inputs = || tx.data_inputs.iter().map(|input| &input.box_id);
    let snapshot = view_with_supplied_boxes(
        chain,
        mempool,
        || Some(inputs().chain(data_inputs()).copied().collect()),
        request.inputs.as_deref().unwrap_or(&[]),
        request.data_inputs.as_deref().unwrap_or(&[]),
    )?;
    let boxes_to_spend = resolve_boxes(inputs(), &snapshot)?;
    let data_boxes = resolve_boxes(data_inputs(), &snapshot)?;

    let intended = super::chain::intended_signing_context(&snapshot)?;
    let tbag = match intended.as_ref() {
        Some(context) => {
            let unsigned = ergo_ser::transaction::UnsignedTransaction {
                inputs: tx
                    .inputs
                    .iter()
                    .map(|input| ergo_ser::input::UnsignedInput {
                        box_id: input.box_id,
                        extension: input.spending_proof.extension().clone(),
                    })
                    .collect(),
                data_inputs: tx.data_inputs.clone(),
                output_candidates: tx.output_candidates.clone(),
            };
            let prover = ergo_wallet::proving::prover::Prover::new(
                ergo_wallet::proving::secrets::SecretRegistry::empty(),
                snapshot.signing_params().clone(),
            );
            let reduced = prover
                .reduce_transaction(&unsigned, &boxes_to_spend, &data_boxes, context)
                .map_err(|e| WalletAdminError::Internal(format!("extractHints reduction: {e}")))?;
            ergo_wallet::proving::extract::bag_for_reduced_transaction(
                &reduced,
                &tx,
                snapshot.signing_params().block_version,
                &real,
                &simulated,
            )
        }
        None => {
            ergo_wallet::proving::prover::Prover::require_context_independent_scripts(
                &boxes_to_spend,
            )
            .map_err(super::sign::map_sign_error)?;
            ergo_wallet::proving::extract::bag_for_transaction(
                &tx,
                &boxes_to_spend,
                &data_boxes,
                snapshot.state_context(),
                &real,
                &simulated,
            )
        }
    }
    .map_err(|e| WalletAdminError::Internal(format!("extractHints: {e}")))?;

    // Extraction yields public hints only: no own secret nonce exists here.
    let hints_dto = tx_hints_bag_to_dto(&tbag, None);
    Ok(HintExtractionResponse { hints: hints_dto })
}

impl WalletEngine {
    pub fn generate_commitments(
        &self,
        request: GenerateCommitmentsRequest,
    ) -> Result<GenerateCommitmentsResponse, WalletAdminError> {
        self.require_valid_scan()?;
        super::multisig::generate_commitments_impl(
            &request,
            &self.storage,
            self.store.as_ref(),
            self.chain.as_ref(),
            self.mempool.as_ref(),
            self.nonce_custody.as_deref(),
        )
    }

    pub fn extract_hints(
        &self,
        request: HintExtractionRequest,
    ) -> Result<HintExtractionResponse, WalletAdminError> {
        self.require_valid_scan()?;
        super::multisig::extract_hints_impl(
            &request,
            &self.storage,
            self.chain.as_ref(),
            self.mempool.as_ref(),
        )
    }
}
