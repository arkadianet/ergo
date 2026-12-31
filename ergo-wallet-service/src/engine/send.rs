//! The send-side wallet commands — compat `PaymentSend` /
//! `TransactionGenerate*` / `TransactionSign` / `TransactionSend` /
//! `BoxesCollect`, the native `boxes/select` / `transactions/{build,sign,send}`,
//! and the reward sweep — plus the shared build → sign → submit paths behind
//! the compat routes.

use ergo_primitives::digest::{blake2b256, Digest32};
use parking_lot::RwLock;

use ergo_wallet_protocol::native::dto as ndto;
use ergo_wallet_protocol::scala::sending::{
    BoxesCollectRequest, BoxesCollectResponse, ChangeBoxDto, PaymentRequestDto,
    TransactionGenerateRequest, TransactionGenerateResponse, TransactionGenerateUnsignedRequest,
    TransactionGenerateUnsignedResponse, TransactionSendRequest, TransactionSignRequest,
    TransactionSignResponse,
};

use super::build::{build_unsigned_tx_with_pool, MIN_BOX_VALUE};
use super::hints_codec::tx_hints_bag_from_dto;
use super::sign::{decode_external_secret, serialize_signed_tx, sign_unsigned_tx};
use crate::engine::{
    map_chain_error, map_send_error, SigningView, TxSubmitter, WalletChainAccess, WalletEngine,
};
use ergo_wallet_protocol::WalletAdminError;

/// The committed signing view, extended with the pool outputs a caller-named
/// input resolved from, when there is a pool snapshot.
fn signing_view(
    chain: &dyn WalletChainAccess,
    pool: Option<crate::engine::mempool::MempoolBoxSnapshot>,
) -> Result<Box<dyn SigningView>, WalletAdminError> {
    let view = chain.signing_view().map_err(map_chain_error)?;
    Ok(match pool {
        Some(pool) => Box::new(super::chain::PoolSigningView::new(view, pool.outputs)),
        None => view,
    })
}

/// `PaymentSend` + `TransactionSend` shared path: build, sign, self-verify, submit.
///
/// Requires an unlocked wallet: change-address derivation and HD-key signing
/// both need the decrypted master key. Returns `WalletAdminError::Locked`
/// (HTTP 400 wallet_locked) before attempting to build the tx, preventing a
/// confusing Internal/500 from `MissingSecret` deep in the signing path.
/// `transaction_sign` is the only route that accepts the locked + externals path.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn payment_send_impl(
    requests: &[PaymentRequestDto],
    override_inputs: Option<&[String]>,
    override_data_inputs: Option<&[String]>,
    fee_override: Option<u64>,
    storage: &RwLock<ergo_wallet::storage::SecretStorage>,
    state: &RwLock<crate::state::WalletState>,
    store: &dyn crate::wallet::WalletStore,
    chain: &dyn WalletChainAccess,
    submitter: &dyn TxSubmitter,
    network: ergo_ser::address::NetworkPrefix,
    mempool: &dyn crate::engine::MempoolOverlay,
) -> Result<String, WalletAdminError> {
    // Reject immediately with a clean 400 wallet_locked rather than letting
    // the signing path fail deep inside prove_sigma with MissingSecret → 500.
    if storage.read().unlocked().is_none() {
        return Err(WalletAdminError::Locked);
    }

    // Caller-named inputs may chain off the wallet's own unconfirmed outputs.
    let pool = override_inputs.map(|_| mempool.box_snapshot(&[]));
    let unsigned_bytes = build_unsigned_tx_with_pool(
        requests,
        override_inputs,
        override_data_inputs,
        fee_override,
        None, // change_address_override (compat path uses the persisted change address)
        state,
        store,
        chain,
        network,
        pool.clone(),
        mempool,
    )?
    .bytes;

    let unsigned_tx = {
        let mut r = ergo_primitives::reader::VlqReader::new(&unsigned_bytes);
        ergo_ser::transaction::read_unsigned_transaction(&mut r)
            .map_err(|e| WalletAdminError::Internal(format!("deserialize unsigned tx: {e:?}")))?
    };

    // Scope the guard so it lexically ends before the .await below —
    // `parking_lot::RwLockReadGuard` is `!Send`, and the future returned by
    // `payment_send_impl` is spawned on a multi-thread runtime where any
    // value live across an .await must be `Send`. An explicit `drop()`
    // does not shrink the future state machine's scope; a block does.
    let snapshot = signing_view(chain, pool)?;
    let signed_tx = {
        let storage = storage.read();
        sign_unsigned_tx(
            &unsigned_tx,
            &storage,
            store,
            snapshot.as_ref(),
            &[],
            &ergo_wallet::proving::hints::TransactionHintsBag::empty(),
        )?
    };
    chain
        .ensure_view_current(snapshot.as_ref())
        .map_err(map_chain_error)?;
    drop(snapshot);

    let tx_id = ergo_ser::transaction::transaction_id(&signed_tx)
        .map_err(|e| WalletAdminError::Internal(format!("transaction_id: {e:?}")))?;
    let tx_id_hex = hex::encode(tx_id.as_bytes());

    let tx_bytes = serialize_signed_tx(&signed_tx)?;
    // As on the native path: a transaction the pool already holds is sent, and
    // any other answer keeps its reason.
    match submitter.submit_transaction(tx_bytes).await {
        Ok(_) => {}
        Err(e) if e.reason == "duplicate" => {}
        Err(e) => return Err(map_send_error(e, &tx_id_hex)),
    }

    Ok(tx_id_hex)
}

/// `TransactionGenerate` path: build, sign, self-verify; do NOT submit.
///
/// Requires an unlocked wallet for the same reason as `payment_send_impl`.
/// Returns `WalletAdminError::Locked` (400 wallet_locked) when locked.
#[allow(clippy::too_many_arguments)]
pub(crate) fn transaction_generate_impl(
    requests: &[PaymentRequestDto],
    override_inputs: Option<&[String]>,
    override_data_inputs: Option<&[String]>,
    fee_override: Option<u64>,
    storage: &RwLock<ergo_wallet::storage::SecretStorage>,
    state: &RwLock<crate::state::WalletState>,
    store: &dyn crate::wallet::WalletStore,
    chain: &dyn WalletChainAccess,
    network: ergo_ser::address::NetworkPrefix,
    mempool: &dyn crate::engine::MempoolOverlay,
) -> Result<Vec<u8>, WalletAdminError> {
    if storage.read().unlocked().is_none() {
        return Err(WalletAdminError::Locked);
    }

    // Caller-named inputs may chain off the wallet's own unconfirmed outputs.
    let pool = override_inputs.map(|_| mempool.box_snapshot(&[]));
    let unsigned_bytes = build_unsigned_tx_with_pool(
        requests,
        override_inputs,
        override_data_inputs,
        fee_override,
        None, // change_address_override (compat path uses the persisted change address)
        state,
        store,
        chain,
        network,
        pool.clone(),
        mempool,
    )?
    .bytes;

    let unsigned_tx = {
        let mut r = ergo_primitives::reader::VlqReader::new(&unsigned_bytes);
        ergo_ser::transaction::read_unsigned_transaction(&mut r)
            .map_err(|e| WalletAdminError::Internal(format!("deserialize unsigned tx: {e:?}")))?
    };

    let storage = storage.read();
    let snapshot = signing_view(chain, pool)?;
    let signed_tx = sign_unsigned_tx(
        &unsigned_tx,
        &storage,
        store,
        snapshot.as_ref(),
        &[],
        &ergo_wallet::proving::hints::TransactionHintsBag::empty(),
    )?;
    drop(storage);
    drop(snapshot);

    serialize_signed_tx(&signed_tx)
}

/// `TransactionGenerateUnsigned` path: build only; no sign, no submit.
#[allow(clippy::too_many_arguments)]
pub(crate) fn transaction_generate_unsigned_impl(
    requests: &[PaymentRequestDto],
    override_inputs: Option<&[String]>,
    override_data_inputs: Option<&[String]>,
    fee_override: Option<u64>,
    storage: &RwLock<ergo_wallet::storage::SecretStorage>,
    state: &RwLock<crate::state::WalletState>,
    store: &dyn crate::wallet::WalletStore,
    chain: &dyn WalletChainAccess,
    network: ergo_ser::address::NetworkPrefix,
    mempool: &dyn crate::engine::MempoolOverlay,
) -> Result<Vec<u8>, WalletAdminError> {
    // Require the wallet to be unlocked so change-address is available.
    {
        let _storage = storage.read();
    }
    // Caller-named inputs may chain off the wallet's own unconfirmed outputs.
    let pool = override_inputs.map(|_| mempool.box_snapshot(&[]));
    build_unsigned_tx_with_pool(
        requests,
        override_inputs,
        override_data_inputs,
        fee_override,
        None, // change_address_override (compat path uses the persisted change address)
        state,
        store,
        chain,
        network,
        pool,
        mempool,
    )
    .map(|built| built.bytes)
}

/// `TransactionSign` path: decode an unsigned tx hex, sign it, self-verify.
/// Works with external secrets even when the wallet is locked.
#[allow(clippy::too_many_arguments)]
pub(crate) fn transaction_sign_impl(
    unsigned_tx_hex: &str,
    external_secret_dtos: Option<&[ergo_wallet_protocol::scala::sending::ExternalSecretDto]>,
    hints: Option<&ergo_wallet_protocol::scala::sending::TxHintsBagDto>,
    storage: &RwLock<ergo_wallet::storage::SecretStorage>,
    state: &RwLock<crate::state::WalletState>,
    store: &dyn crate::wallet::WalletStore,
    chain: &dyn WalletChainAccess,
    custody: Option<&dyn super::NonceCustody>,
    supplied_inputs: &[String],
    supplied_data_inputs: &[String],
    mempool: &dyn crate::engine::MempoolOverlay,
) -> Result<Vec<u8>, WalletAdminError> {
    // Keys the caller supplied in this request: a hex nonce for one of them
    // reveals nothing the caller does not already hold.
    let caller_images: Vec<ergo_ser::sigma_value::SigmaBoolean> = match (hints, custody) {
        (Some(_), Some(_)) => external_secret_dtos
            .unwrap_or(&[])
            .iter()
            .map(|dto| decode_external_secret(dto).map(|secret| proven_image(&secret)))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .collect(),
        _ => Vec::new(),
    };
    let policy = super::hints_codec::OwnNoncePolicy {
        custody,
        caller_images: &caller_images,
    };
    let hints = hints
        .map(|dto| {
            tx_hints_bag_from_dto(dto, policy).map_err(|e| match e {
                WalletAdminError::BadRequest(_) => e,
                other => WalletAdminError::Internal(format!("decode hints: {other:?}")),
            })
        })
        .transpose()?;
    let snapshot = view_with_supplied_boxes(
        chain,
        mempool,
        || {
            let bytes = hex::decode(unsigned_tx_hex).ok()?;
            let mut reader = ergo_primitives::reader::VlqReader::new(&bytes);
            let tx = ergo_ser::transaction::read_unsigned_transaction(&mut reader).ok()?;
            let inputs = tx.inputs.iter().map(|input| input.box_id);
            Some(
                inputs
                    .chain(tx.data_inputs.iter().map(|input| input.box_id))
                    .collect(),
            )
        },
        supplied_inputs,
        supplied_data_inputs,
    )?;
    transaction_sign_impl_with_snapshot(
        unsigned_tx_hex,
        external_secret_dtos,
        hints,
        storage,
        state,
        store,
        &snapshot,
    )
}

/// A box list entry of a compat request: `None` for 32 bytes, which are a box
/// id, else the serialized box in it and its id. The same bytes can read as
/// different boxes under different script versions; the reading with a `known`
/// id counts.
fn read_box_entry(
    field: &str,
    entry: &str,
    known: impl Fn(&Digest32, &[u8]) -> bool,
) -> Result<Option<(Digest32, ergo_ser::ergo_box::ErgoBox)>, WalletAdminError> {
    let bytes = hex::decode(entry)
        .map_err(|_| WalletAdminError::BadRequest(format!("{field}: bad hex")))?;
    if bytes.len() == 32 {
        return Ok(None);
    }
    let readings = [None, Some(ergo_ser::transaction::NEWEST_SCRIPT_VERSION)].map(|version| {
        let mut reader = ergo_primitives::reader::VlqReader::new(&bytes);
        reader.set_activated_script_version(version);
        let ergo_box = ergo_ser::ergo_box::read_ergo_box(&mut reader).ok()?;
        let id = ergo_box.box_id().ok()?;
        reader.is_empty().then_some((id, ergo_box))
    });
    let mut readings: Vec<_> = readings.into_iter().flatten().collect();
    if readings.is_empty() {
        return Err(WalletAdminError::BadRequest(format!(
            "{field}: not a serialized box"
        )));
    }
    let matching = readings.iter().position(|(id, _)| known(id, &bytes));
    Ok(Some(readings.swap_remove(matching.unwrap_or(0))))
}

/// The box ids a build request names: `ids` as they are, or those of the
/// serialized boxes in `raw`, the Scala node's form. An empty `raw` names
/// nothing, as there. The build looks every id up on the chain or in the pool.
pub fn named_boxes(
    (id_field, ids): (&str, Option<Vec<String>>),
    (raw_field, raw): (&str, Option<Vec<String>>),
) -> Result<Option<Vec<String>>, WalletAdminError> {
    let Some(raw) = raw.filter(|raw| !raw.is_empty()) else {
        return Ok(ids);
    };
    if ids.is_some_and(|ids| !ids.is_empty()) {
        return Err(WalletAdminError::BadRequest(format!(
            "use either {id_field} or {raw_field}, not both"
        )));
    }
    raw.into_iter()
        .map(|entry| {
            // A box id is the hash of the box.
            let known = |id: &Digest32, bytes: &[u8]| *id == blake2b256(bytes);
            Ok(match read_box_entry(raw_field, &entry, known)? {
                Some((id, _)) => hex::encode(id.as_bytes()),
                None => entry,
            })
        })
        .collect::<Result<_, _>>()
        .map(Some)
}

/// What a transaction's boxes resolve from: the committed UTXO set, then the
/// pool (an unconfirmed parent), then the serialized boxes the caller supplied,
/// the Scala node's `inputsRaw` and `dataInputsRaw`.
///
/// An entry of 32 bytes is a box id, resolved as without it. A longer entry is a
/// box, which must be one of the transaction's, `wanted`. Its id is the hash of
/// its content, so a supplied box is the real one or matches no input, and what
/// is signed is what the box holds.
pub(crate) fn view_with_supplied_boxes(
    chain: &dyn WalletChainAccess,
    mempool: &dyn crate::engine::MempoolOverlay,
    wanted: impl FnOnce() -> Option<std::collections::HashSet<Digest32>>,
    inputs: &[String],
    data_inputs: &[String],
) -> Result<super::chain::PoolSigningView, WalletAdminError> {
    let mut supplied = std::collections::HashMap::new();
    if !inputs.is_empty() || !data_inputs.is_empty() {
        let wanted =
            wanted().ok_or_else(|| WalletAdminError::BadRequest("tx decode failed".into()))?;
        let entries = inputs.iter().map(|entry| ("inputs", entry));
        for (field, entry) in entries.chain(data_inputs.iter().map(|entry| ("dataInputs", entry))) {
            let known = |id: &Digest32, _: &[u8]| wanted.contains(id);
            let Some((id, ergo_box)) = read_box_entry(field, entry, known)? else {
                continue; // a box id
            };
            if !wanted.contains(&id) {
                return Err(WalletAdminError::BadRequest(format!(
                    "{field}: box {} is not an input of this transaction",
                    hex::encode(id.as_bytes())
                )));
            }
            supplied.insert(id, ergo_box);
        }
    }
    Ok(super::chain::PoolSigningView::new(
        Box::new(super::chain::PoolSigningView::new(
            chain.signing_view().map_err(map_chain_error)?,
            mempool.box_snapshot(&[]).outputs,
        )),
        std::sync::Arc::new(supplied),
    ))
}

/// The public image a caller-supplied secret proves. A DH tuple counts only
/// when its scalar really maps `g`, `h` to `u`, `v`: the tuple's points are
/// caller-chosen, unlike a discrete-log key derived from its scalar.
pub(crate) fn proven_image(
    secret: &ergo_wallet::proving::external::ProverExternalSecret,
) -> Option<ergo_ser::sigma_value::SigmaBoolean> {
    use ergo_primitives::group_element::GroupElement;
    use ergo_ser::sigma_value::SigmaBoolean;
    use ergo_wallet::proving::external::ProverExternalSecret;
    use k256::elliptic_curve::group::GroupEncoding;
    use k256::{CompressedPoint, ProjectivePoint};

    match secret {
        ProverExternalSecret::Dlog { pk, .. } => {
            Some(SigmaBoolean::ProveDlog(GroupElement::from_bytes(*pk)))
        }
        ProverExternalSecret::DhTuple { g, h, u, v, scalar } => {
            let point = |bytes: &[u8; 33]| {
                Option::<ProjectivePoint>::from(ProjectivePoint::from_bytes(
                    &CompressedPoint::from(*bytes),
                ))
            };
            let (pg, ph, pu, pv) = (point(g)?, point(h)?, point(u)?, point(v)?);
            (pg * **scalar == pu && ph * **scalar == pv).then(|| SigmaBoolean::ProveDHTuple {
                g: GroupElement::from_bytes(*g),
                h: GroupElement::from_bytes(*h),
                u: GroupElement::from_bytes(*u),
                v: GroupElement::from_bytes(*v),
            })
        }
    }
}

pub(crate) fn transaction_sign_impl_with_snapshot(
    unsigned_tx_hex: &str,
    external_secret_dtos: Option<&[ergo_wallet_protocol::scala::sending::ExternalSecretDto]>,
    hints: Option<ergo_wallet::proving::hints::TransactionHintsBag>,
    storage: &RwLock<ergo_wallet::storage::SecretStorage>,
    _state: &RwLock<crate::state::WalletState>,
    store: &dyn crate::wallet::WalletStore,
    snapshot: &dyn SigningView,
) -> Result<Vec<u8>, WalletAdminError> {
    let unsigned_tx_bytes = hex::decode(unsigned_tx_hex)
        .map_err(|_| WalletAdminError::BadRequest("unsigned_tx: bad hex".into()))?;
    let unsigned_tx = {
        let mut r = ergo_primitives::reader::VlqReader::new(&unsigned_tx_bytes);
        ergo_ser::transaction::read_unsigned_transaction(&mut r)
            .map_err(|e| WalletAdminError::BadRequest(format!("unsigned_tx decode: {e:?}")))?
    };

    let externals: Vec<ergo_wallet::proving::external::ProverExternalSecret> = external_secret_dtos
        .unwrap_or(&[])
        .iter()
        .map(decode_external_secret)
        .collect::<Result<_, _>>()?;

    let hints_bag = hints.unwrap_or_else(ergo_wallet::proving::hints::TransactionHintsBag::empty);

    let storage = storage.read();
    let signed_tx = sign_unsigned_tx(
        &unsigned_tx,
        &storage,
        store,
        snapshot,
        &externals,
        &hints_bag,
    )?;
    drop(storage);

    serialize_signed_tx(&signed_tx)
}

/// `BoxesCollect` path: run box selection; no signing, no submit.
pub(crate) fn boxes_collect_impl(
    request: &BoxesCollectRequest,
    _storage: &RwLock<ergo_wallet::storage::SecretStorage>,
    _state: &RwLock<crate::state::WalletState>,
    store: &dyn crate::wallet::WalletStore,
    chain: &dyn WalletChainAccess,
    mempool: &dyn crate::engine::MempoolOverlay,
) -> Result<BoxesCollectResponse, WalletAdminError> {
    // The same candidates automatic selection uses for a send.
    let mut summaries = super::build::wallet_summaries(store)?;
    let pending = super::build::drop_pool_spent(&mut summaries, mempool);
    let mut reserved = chain.reserved_wallet_inputs()?;
    reserved.extend(super::jobs::reserved_inputs(store)?);
    summaries.retain(|summary| !reserved.contains(&summary.box_id));

    let target_entries = request
        .target_assets
        .iter()
        .map(|a| {
            let id: [u8; 32] = hex::decode(&a.token_id)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| {
                    WalletAdminError::BadRequest(format!("bad token_id: {}", a.token_id))
                })?;
            Ok((id, a.amount))
        })
        .collect::<Result<Vec<_>, WalletAdminError>>()?;
    let target_tokens = crate::box_selector::sum_token_entries(target_entries)
        .map_err(|e| WalletAdminError::BadRequest(e.to_string()))?;

    let target = crate::box_selector::SelectionTarget {
        erg_amount: request.target_balance,
        tokens: target_tokens,
        min_change_value: MIN_BOX_VALUE,
    };

    let selector = crate::box_selector::default::DefaultBoxSelector;
    let selection = crate::box_selector::BoxSelector::select(&selector, &summaries, &target)
        .map_err(|error| {
            super::build::name_pending_funds(super::build::map_build_error(error), pending)
        })?;

    let boxes = selection.selected_ids.iter().map(hex::encode).collect();
    let change_boxes = if selection.change_erg > 0 || !selection.change_tokens.is_empty() {
        vec![ChangeBoxDto {
            value: selection.change_erg,
            tokens: selection
                .change_tokens
                .iter()
                .map(|(id, amount)| (hex::encode(id), *amount))
                .collect(),
        }]
    } else {
        vec![]
    };

    Ok(BoxesCollectResponse {
        boxes,
        change_boxes,
    })
}

impl WalletEngine {
    pub fn native_select_boxes(
        &self,
        req: ndto::BoxSelectRequest,
    ) -> Result<ndto::BoxSelectResponse, WalletAdminError> {
        self.require_valid_scan()?;
        if self.is_locked() {
            return Err(WalletAdminError::Locked);
        }
        super::build::select_boxes_impl(
            &req,
            &self.state,
            self.store.as_ref(),
            self.chain.as_ref(),
            self.config.network,
            self.mempool.as_ref(),
        )
    }

    pub fn native_build_transaction(
        &self,
        intent: ndto::TxIntent,
    ) -> Result<ndto::BuildTxResponse, WalletAdminError> {
        self.require_valid_scan()?;
        if self.is_locked() {
            return Err(WalletAdminError::Locked);
        }
        super::build::build_transaction_impl(
            &intent,
            &self.state,
            self.store.as_ref(),
            self.chain.as_ref(),
            self.config.network,
            self.mempool.as_ref(),
        )
    }

    pub fn native_sign_transaction(
        &self,
        req: ndto::SignTxRequest,
    ) -> Result<ndto::SignTxResponse, WalletAdminError> {
        self.require_valid_scan()?;
        // No `Locked` precondition: signing succeeds while locked when
        // external secrets cover every input; otherwise the prover's missing-secret
        // surfaces as `missing_secret`, never `wallet_locked`.
        super::sign::sign_transaction_native_impl(
            &req,
            &self.storage,
            &self.state,
            self.store.as_ref(),
            self.chain.as_ref(),
            self.mempool.as_ref(),
        )
    }

    pub async fn native_send_transaction(
        &self,
        req: ndto::SendTxRequest,
    ) -> Result<ndto::SendTxResponse, WalletAdminError> {
        self.require_valid_scan()?;
        // `intent` builds + signs with the wallet's own secrets → needs unlock;
        // `signed` submits caller-supplied bytes → no unlock needed.
        if matches!(req, ndto::SendTxRequest::Intent { .. }) && self.is_locked() {
            return Err(WalletAdminError::Locked);
        }
        super::sign::send_transaction_native_impl(
            &req,
            &self.storage,
            &self.state,
            self.store.as_ref(),
            self.chain.as_ref(),
            self.submitter.as_ref(),
            self.config.network,
            self.mempool.as_ref(),
        )
        .await
    }

    pub async fn payment_send(
        &self,
        requests: Vec<PaymentRequestDto>,
    ) -> Result<String, WalletAdminError> {
        self.require_valid_scan()?;
        super::send::payment_send_impl(
            &requests,
            None,
            None,
            None,
            &self.storage,
            &self.state,
            self.store.as_ref(),
            self.chain.as_ref(),
            self.submitter.as_ref(),
            self.config.network,
            self.mempool.as_ref(),
        )
        .await
    }

    pub async fn retrieve_rewards(
        &self,
        req: ndto::RetrieveRewardsRequest,
    ) -> Result<ndto::RetrieveRewardsResultDto, WalletAdminError> {
        self.require_valid_scan()?;
        // Fee arrives as a decimal nanoErg string (native amount convention) — parse
        // it before building so an out-of-range/garbage fee is a clean 400, not a 500.
        let fee = match req.fee.as_deref().map(str::parse::<u64>).transpose() {
            Ok(f) => f,
            Err(_) => {
                return Err(WalletAdminError::BadRequest(
                    "fee must be a nanoErg decimal string".into(),
                ));
            }
        };
        super::sweep::retrieve_rewards_impl(
            req.destination.as_deref(),
            fee,
            self.config.min_relay_fee_nano_erg,
            self.config.max_tx_size_bytes,
            req.box_ids.as_deref(),
            req.dry_run,
            &self.storage,
            &self.state,
            self.store.as_ref(),
            self.chain.as_ref(),
            self.submitter.as_ref(),
            self.mempool.as_ref(),
            self.config.network,
        )
        .await
        .map(|o| ndto::RetrieveRewardsResultDto {
            box_count: o.box_count,
            box_ids: o.box_ids,
            remaining: o.remaining,
            gross_erg: o.gross_erg.to_string(),
            reemission_paid: o.reemission_paid.to_string(),
            fee: o.fee.to_string(),
            net_to_destination: o.net_to_destination.to_string(),
            other_tokens: o
                .other_tokens
                .into_iter()
                .map(|(id, amt)| ndto::SweptTokenDto {
                    token_id: hex::encode(id),
                    amount: amt.to_string(),
                })
                .collect(),
            destination: o.destination,
            tx_id: o.tx_id,
        })
    }

    pub fn transaction_generate(
        &self,
        request: TransactionGenerateRequest,
    ) -> Result<TransactionGenerateResponse, WalletAdminError> {
        self.require_valid_scan()?;
        let inputs = named_boxes(
            ("inputs", request.inputs),
            ("inputsRaw", request.inputs_raw),
        )?;
        let data_inputs = named_boxes(
            ("dataInputs", request.data_inputs),
            ("dataInputsRaw", request.data_inputs_raw),
        )?;
        let result = super::send::transaction_generate_impl(
            &request.requests,
            inputs.as_deref(),
            data_inputs.as_deref(),
            request.fee,
            &self.storage,
            &self.state,
            self.store.as_ref(),
            self.chain.as_ref(),
            self.config.network,
            self.mempool.as_ref(),
        );
        result.map(|signed_tx_bytes| {
            use ergo_wallet_protocol::scala::sending::{SignedTxDto, TransactionGenerateResponse};
            TransactionGenerateResponse {
                transaction: SignedTxDto {
                    bytes: hex::encode(signed_tx_bytes),
                },
            }
        })
    }

    pub fn transaction_generate_unsigned(
        &self,
        request: TransactionGenerateUnsignedRequest,
    ) -> Result<TransactionGenerateUnsignedResponse, WalletAdminError> {
        self.require_valid_scan()?;
        let inputs = named_boxes(
            ("inputs", request.inputs),
            ("inputsRaw", request.inputs_raw),
        )?;
        let data_inputs = named_boxes(
            ("dataInputs", request.data_inputs),
            ("dataInputsRaw", request.data_inputs_raw),
        )?;
        let result = super::send::transaction_generate_unsigned_impl(
            &request.requests,
            inputs.as_deref(),
            data_inputs.as_deref(),
            request.fee,
            &self.storage,
            &self.state,
            self.store.as_ref(),
            self.chain.as_ref(),
            self.config.network,
            self.mempool.as_ref(),
        );
        result.map(|unsigned_tx_bytes| {
            use ergo_wallet_protocol::scala::sending::{
                TransactionGenerateUnsignedResponse, UnsignedTxDto,
            };
            TransactionGenerateUnsignedResponse {
                unsigned_tx: UnsignedTxDto {
                    bytes: hex::encode(unsigned_tx_bytes),
                },
            }
        })
    }

    pub fn transaction_sign(
        &self,
        request: TransactionSignRequest,
    ) -> Result<TransactionSignResponse, WalletAdminError> {
        self.require_valid_scan()?;
        let supplied = |named: &Option<Vec<String>>, raw: &Option<Vec<String>>| {
            [named, raw]
                .into_iter()
                .flatten()
                .flatten()
                .cloned()
                .collect::<Vec<_>>()
        };
        let result = super::send::transaction_sign_impl(
            &request.unsigned_tx.bytes,
            request.external_secrets.as_deref(),
            request.hints.as_ref(),
            &self.storage,
            &self.state,
            self.store.as_ref(),
            self.chain.as_ref(),
            self.nonce_custody.as_deref(),
            &supplied(&request.inputs, &request.inputs_raw),
            &supplied(&request.data_inputs, &request.data_inputs_raw),
            self.mempool.as_ref(),
        );
        result.map(|signed_tx_bytes| {
            use ergo_wallet_protocol::scala::sending::{SignedTxDto, TransactionSignResponse};
            TransactionSignResponse {
                transaction: SignedTxDto {
                    bytes: hex::encode(signed_tx_bytes),
                },
            }
        })
    }

    pub async fn transaction_send(
        &self,
        request: TransactionSendRequest,
    ) -> Result<String, WalletAdminError> {
        self.require_valid_scan()?;
        let inputs = named_boxes(
            ("inputs", request.inputs),
            ("inputsRaw", request.inputs_raw),
        )?;
        let data_inputs = named_boxes(
            ("dataInputs", request.data_inputs),
            ("dataInputsRaw", request.data_inputs_raw),
        )?;
        super::send::payment_send_impl(
            &request.requests,
            inputs.as_deref(),
            data_inputs.as_deref(),
            request.fee,
            &self.storage,
            &self.state,
            self.store.as_ref(),
            self.chain.as_ref(),
            self.submitter.as_ref(),
            self.config.network,
            self.mempool.as_ref(),
        )
        .await
    }

    pub fn boxes_collect(
        &self,
        request: BoxesCollectRequest,
    ) -> Result<BoxesCollectResponse, WalletAdminError> {
        self.require_valid_scan()?;
        super::send::boxes_collect_impl(
            &request,
            &self.storage,
            &self.state,
            self.store.as_ref(),
            self.chain.as_ref(),
            self.mempool.as_ref(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOX_HEX: &str = include_str!("../../../test-vectors/wallet/native_mint_burn_scala.json");

    #[test]
    fn a_build_names_its_boxes_by_id_or_by_serialized_bytes() {
        let oracle: serde_json::Value = serde_json::from_str(BOX_HEX).unwrap();
        let raw = oracle["input_hex"].as_str().unwrap().to_owned();
        let id = oracle["input_id"].as_str().unwrap().to_owned();
        let named = |ids: Option<Vec<String>>, raw: Option<Vec<String>>| {
            named_boxes(("inputs", ids), ("inputsRaw", raw))
        };
        assert_eq!(named(None, None), Ok(None));
        // The Scala node's "choose the inputs for me".
        assert_eq!(named(None, Some(vec![])), Ok(None));
        assert_eq!(named(Some(vec![]), Some(vec![])), Ok(Some(vec![])));
        assert_eq!(
            named(None, Some(vec![raw.clone()])),
            Ok(Some(vec![id.clone()]))
        );
        assert_eq!(
            named(Some(vec![]), Some(vec![raw.clone()])),
            Ok(Some(vec![id.clone()]))
        );
        assert_eq!(
            named(None, Some(vec![id.clone()])),
            Ok(Some(vec![id.clone()]))
        );
        assert_eq!(
            named(Some(vec![id.clone()]), None),
            Ok(Some(vec![id.clone()]))
        );
        for (ids, raw) in [
            (Some(vec![id]), vec![raw.clone()]),
            (None, vec!["zz".into()]),
            (None, vec![raw + "00"]),
        ] {
            assert!(matches!(
                named(ids, Some(raw)),
                Err(WalletAdminError::BadRequest(_))
            ));
        }
    }

    /// The request bodies the served API document describes keep every field.
    #[test]
    fn node_compatible_request_bodies_keep_registers_and_raw_boxes() {
        let body = serde_json::json!({
            "requests": [{"address": "9x", "value": 1, "assets": [], "registers": {"R4": "0402"}}],
            "fee": 1_000_000,
            "inputsRaw": ["aa"],
            "dataInputsRaw": ["bb"],
        });
        let send: TransactionSendRequest = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(send.requests[0].registers.as_ref().unwrap()["R4"], "0402");
        assert_eq!(send.inputs_raw.as_deref(), Some(&["aa".to_owned()][..]));
        assert_eq!(
            send.data_inputs_raw.as_deref(),
            Some(&["bb".to_owned()][..])
        );
        let generate: TransactionGenerateRequest = serde_json::from_value(body.clone()).unwrap();
        assert!(generate.inputs_raw.is_some() && generate.data_inputs_raw.is_some());
        let unsigned: TransactionGenerateUnsignedRequest = serde_json::from_value(body).unwrap();
        assert!(unsigned.inputs_raw.is_some() && unsigned.data_inputs_raw.is_some());
    }
}
