//! Native transaction construction (`boxes/select` + `transactions/build`),
//! and the shared burn-aware unsigned-tx builder both the compat and native
//! send paths route through.

use std::collections::BTreeMap;

use parking_lot::RwLock;

use crate::engine::{map_chain_error, WalletChainAccess};
use ergo_wallet_protocol::scala::sending::PaymentRequestDto;
use ergo_wallet_protocol::WalletAdminError;

/// Minimum fee in nanoERG. Mirrors Scala's `Parameters.MinFee`.
pub(crate) const MIN_FEE: u64 = 1_000_000;
/// Minimum box value in nanoERG. Mirrors Scala's `BoxUtils.MinBoxValue`.
pub(crate) const MIN_BOX_VALUE: u64 = 1_000_000;

/// A selected input box, captured for the native `transactions/build` response.
#[derive(Debug, Clone)]
pub(crate) struct SelectedInputInfo {
    pub(crate) box_id: [u8; 32],
    pub(crate) value: u64,
    pub(crate) tokens: BTreeMap<[u8; 32], u64>,
}

/// What [`build_unsigned_tx`] produced: the serialized unsigned tx plus the exact
/// selection / change / fee / EIP-27 burn it was built from, so the native
/// `transactions/build` surface can report it precisely without re-deriving it
/// from the serialized bytes. Compat callers use only [`BuiltTx::bytes`].
pub(crate) struct BuiltTx {
    /// Serialized `UnsignedTransaction` bytes.
    pub(crate) bytes: Vec<u8>,
    /// Selected inputs (box_id, value, tokens), in input order.
    pub(crate) selected: Vec<SelectedInputInfo>,
    /// Emitted change boxes (0 or 1): `(erg, tokens)`. Empty when the change was
    /// folded into the fee or the selection was exact.
    pub(crate) change_outputs: Vec<(u64, BTreeMap<[u8; 32], u64>)>,
    /// Actual miner-fee-box value (the requested fee plus any folded sub-minimum
    /// change). Both branches preserve the requested fee — an EIP-27 burn is
    /// debited from change, never the fee.
    pub(crate) fee: u64,
    /// EIP-27 burn `(reemission_token_id, to_burn_nanoerg)`, or `None`.
    pub(crate) reemission_burn: Option<([u8; 32], u64)>,
    /// Wallet scan height the inputs were read at (`asOf`).
    pub(crate) as_of: u32,
}

/// Build an unsigned transaction from payment requests (the shared build path).
///
/// `override_inputs` / `override_data_inputs`: hex box ids supplied by the
/// caller; `None` means "use automatic box selection".
/// `fee_override`: explicit fee; `None` uses `MIN_FEE`.
///
/// Returns the [`BuiltTx`] (serialized bytes + the selection/change/fee/burn plan).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_unsigned_tx(
    requests: &[PaymentRequestDto],
    override_inputs: Option<&[String]>,
    override_data_inputs: Option<&[String]>,
    fee_override: Option<u64>,
    change_address_override: Option<&str>,
    state: &RwLock<crate::state::WalletState>,
    store: &dyn crate::wallet::WalletStore,
    chain: &dyn WalletChainAccess,
    network: ergo_ser::address::NetworkPrefix,
) -> Result<BuiltTx, WalletAdminError> {
    build_unsigned_tx_with_options(
        requests,
        override_inputs,
        override_data_inputs,
        fee_override,
        change_address_override,
        state,
        store,
        chain,
        network,
        &NativeBuildOptions::default(),
    )
}

/// [`build_unsigned_tx`] for the compat routes: caller-named inputs also
/// resolve from a pool snapshot (see [`resolve_explicit_input`]), automatic
/// selection leaves out the boxes `mempool` spends, and payments carry the
/// registers they ask for.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_unsigned_tx_with_pool(
    requests: &[PaymentRequestDto],
    override_inputs: Option<&[String]>,
    override_data_inputs: Option<&[String]>,
    fee_override: Option<u64>,
    change_address_override: Option<&str>,
    state: &RwLock<crate::state::WalletState>,
    store: &dyn crate::wallet::WalletStore,
    chain: &dyn WalletChainAccess,
    network: ergo_ser::address::NetworkPrefix,
    pool: Option<crate::engine::mempool::MempoolBoxSnapshot>,
    mempool: &dyn crate::engine::MempoolOverlay,
) -> Result<BuiltTx, WalletAdminError> {
    let registers = requests
        .iter()
        .map(|request| parse_native_registers(request.registers.as_ref()))
        .collect::<Result<_, _>>()?;
    build_unsigned_tx_with_options(
        requests,
        override_inputs,
        override_data_inputs,
        fee_override,
        change_address_override,
        state,
        store,
        chain,
        network,
        &NativeBuildOptions {
            registers,
            pool,
            pool_spends: Some(mempool),
            ..NativeBuildOptions::default()
        },
    )
}

#[derive(Default)]
struct NativeBuildOptions<'a> {
    registers: Vec<ergo_ser::register::AdditionalRegisters>,
    burn_tokens: BTreeMap<[u8; 32], u64>,
    available: Option<Vec<crate::box_selector::BoxSummary>>,
    /// Pool outputs an input may resolve from (0-conf chaining).
    pool: Option<crate::engine::mempool::MempoolBoxSnapshot>,
    /// The pool whose spends automatic selection over the wallet's own rows
    /// leaves out. `available` was already filtered by its caller.
    pool_spends: Option<&'a dyn crate::engine::MempoolOverlay>,
}

/// Why a caller-named unconfirmed box can't be spent, or `None` if it can: it
/// must not be spent by a pending transaction, and must pay a tree this wallet
/// tracks.
fn pool_input_refusal(
    id: &[u8; 32],
    output: &ergo_ser::ergo_box::ErgoBox,
    pool: &crate::engine::mempool::MempoolBoxSnapshot,
    state: &crate::state::WalletState,
) -> Option<WalletAdminError> {
    let digest = ergo_primitives::digest::Digest32::from_bytes(*id);
    if pool.spent_box_ids.contains(&digest) {
        return Some(WalletAdminError::BadRequest(format!(
            "input {} is already spent by a pending transaction",
            hex::encode(id)
        )));
    }
    if !state.is_tracked_tree(output.candidate.ergo_tree_bytes()) {
        return Some(WalletAdminError::BadRequest(format!(
            "input {} is an unconfirmed output of a script this wallet does not track",
            hex::encode(id)
        )));
    }
    None
}

/// The not-found error for a box absent from `pool` and the committed set:
/// it says so when the pool lists only part of the node's pool.
fn box_not_found(pool: &crate::engine::mempool::MempoolBoxSnapshot) -> WalletAdminError {
    if pool.complete {
        WalletAdminError::BoxNotFound
    } else {
        WalletAdminError::BoxNotFoundIncompletePool
    }
}

/// A caller-named input: the committed UTXO set first (unchanged), then, only
/// when the caller supplied a pool snapshot, an unconfirmed output of a
/// pending transaction that pays a tracked tree and that no pending
/// transaction spends.
fn resolve_explicit_input(
    id: &[u8; 32],
    chain: &dyn WalletChainAccess,
    state: &crate::state::WalletState,
    pool: Option<&crate::engine::mempool::MempoolBoxSnapshot>,
) -> Result<ergo_ser::ergo_box::ErgoBox, WalletAdminError> {
    if let Some(confirmed) = chain.lookup_utxo(id).map_err(map_chain_error)? {
        return Ok(confirmed);
    }
    let pool = pool.ok_or(WalletAdminError::BoxNotFound)?;
    let output = pool
        .outputs
        .get(&ergo_primitives::digest::Digest32::from_bytes(*id))
        .ok_or_else(|| box_not_found(pool))?;
    match pool_input_refusal(id, output, pool, state) {
        Some(refusal) => Err(refusal),
        None => Ok(output.clone()),
    }
}

/// Native payment registers are applied before serialization; compat callers
/// use the wrapper above and retain empty registers on payment outputs.
#[allow(clippy::too_many_arguments)]
fn build_unsigned_tx_with_options(
    requests: &[PaymentRequestDto],
    override_inputs: Option<&[String]>,
    override_data_inputs: Option<&[String]>,
    fee_override: Option<u64>,
    change_address_override: Option<&str>,
    state: &RwLock<crate::state::WalletState>,
    store: &dyn crate::wallet::WalletStore,
    chain: &dyn WalletChainAccess,
    network: ergo_ser::address::NetworkPrefix,
    options: &NativeBuildOptions<'_>,
) -> Result<BuiltTx, WalletAdminError> {
    let state = state.read();
    let as_of = chain
        .wallet_scan_height()
        .map_err(|e| WalletAdminError::Internal(e.to_string()))?;

    // Decode payment requests: address → pubkey → ErgoTree bytes.
    let payment_reqs: Vec<crate::tx_builder::PaymentRequest> = requests
        .iter()
        .map(|r| {
            let pubkey =
                ergo_ser::address::decode_p2pk_address(&r.address, network).map_err(|e| {
                    WalletAdminError::BadRequest(format!("bad address {}: {e}", r.address))
                })?;
            // Canonical (non-segregated) P2PK tree — matches Scala
            // ErgoAddressEncoder and the wallet's own tracked_p2pk_trees.
            // The segregated build_prove_dlog_ergo_tree would emit a P2S
            // shape that recipients' wallets render as the wrong address
            // and that our own scan would not recognize as change.
            let to_ergo_tree = ergo_ser::address::build_p2pk_tree_bytes(&pubkey)
                .map_err(|e| WalletAdminError::Internal(format!("recipient p2pk tree: {e:?}")))?;
            let entries = r
                .assets
                .iter()
                .map(|a| {
                    let id = hex::decode(&a.token_id)
                        .ok()
                        .and_then(|v| v.try_into().ok())
                        .ok_or_else(|| {
                            WalletAdminError::BadRequest(format!("bad token_id: {}", a.token_id))
                        })?;
                    Ok((id, a.amount))
                })
                .collect::<Result<Vec<_>, WalletAdminError>>()?;
            // A request may name one token twice; the recipient gets the sum.
            let assets = crate::box_selector::sum_token_entries(entries)
                .map_err(|e| WalletAdminError::BadRequest(e.to_string()))?;
            Ok(crate::tx_builder::PaymentRequest {
                to_ergo_tree,
                value: r.value,
                assets,
            })
        })
        .collect::<Result<_, WalletAdminError>>()?;

    let fee = fee_override.unwrap_or(MIN_FEE);

    // Resolve change address → ErgoTree bytes. A native caller may override the
    // persisted change address (`TxIntent.changeAddress`); the override MUST decode
    // as a P2PK for this network AND be a tracked wallet tree, else
    // `change_address_untracked(422)` — so change never leaves the wallet.
    let change_address = match change_address_override {
        Some(addr) => addr,
        None => state
            .change_address()
            .ok_or_else(|| WalletAdminError::Internal("no change address set".into()))?,
    };
    let change_pubkey =
        ergo_ser::address::decode_p2pk_address(change_address, network).map_err(|_| {
            if change_address_override.is_some() {
                WalletAdminError::ChangeAddressUntracked
            } else {
                WalletAdminError::Internal("change address decode failed".into())
            }
        })?;
    // Canonical (non-segregated) P2PK tree so the change box matches the
    // wallet's own tracked_p2pk_trees and is recognized on the next scan.
    let change_ergo_tree = ergo_ser::address::build_p2pk_tree_bytes(&change_pubkey)
        .map_err(|e| WalletAdminError::Internal(format!("change p2pk tree: {e:?}")))?;
    if change_address_override.is_some() && !state.is_tracked_tree(&change_ergo_tree) {
        return Err(WalletAdminError::ChangeAddressUntracked);
    }

    let fee_ergo_tree = ergo_validation::fee::MAINNET_FEE_PROPOSITION_BYTES.to_vec();

    // Get the chain tip height for candidate creation_height.
    let current_height = chain
        .tip_height()
        .map_err(|e| WalletAdminError::Internal(e.to_string()))?;

    if let Some(ids) = override_inputs {
        let mut reserved = chain.reserved_wallet_inputs()?;
        reserved.extend(super::jobs::reserved_inputs(store)?);
        if ids
            .iter()
            .filter_map(|id| hex::decode(id).ok())
            .filter_map(|id| <[u8; 32]>::try_from(id).ok())
            .any(|id| reserved.contains(&id))
        {
            return Err(WalletAdminError::BadRequest(
                "an input is reserved for private mining".into(),
            ));
        }
    }

    // Build unsigned tx.
    if let Some(explicit_inputs) = override_inputs {
        // Caller-supplied box ids: decode, look up full boxes from UTXO set,
        // sum ERG + tokens, compute change, emit change output if any.

        let data_inputs: Vec<ergo_ser::input::DataInput> = override_data_inputs
            .unwrap_or(&[])
            .iter()
            .map(|hex_id| {
                let id: [u8; 32] = hex::decode(hex_id)
                    .ok()
                    .and_then(|v| v.try_into().ok())
                    .ok_or_else(|| {
                        WalletAdminError::BadRequest(format!("bad data input id: {hex_id}"))
                    })?;
                Ok(ergo_ser::input::DataInput {
                    box_id: ergo_primitives::digest::Digest32::from_bytes(id),
                })
            })
            .collect::<Result<_, WalletAdminError>>()?;

        // Decode, look up, and sum all provided input boxes.
        let mut input_erg_total: u64 = 0;
        let mut input_token_entries: Vec<([u8; 32], u64)> = Vec::new();
        let mut inputs: Vec<ergo_ser::input::UnsignedInput> =
            Vec::with_capacity(explicit_inputs.len());
        // EIP-27 rules for this net (None off EIP-27); per-input (value, token)
        // captured for the shared re-emission obligation below.
        let owned_reemission = chain.reemission_rules_owned();
        let reemission_rules = owned_reemission.as_ref();
        let mut per_input_reemission: Vec<(u64, u64)> = Vec::with_capacity(explicit_inputs.len());
        let mut selected: Vec<SelectedInputInfo> = Vec::with_capacity(explicit_inputs.len());

        let mut seen_inputs = std::collections::BTreeSet::new();
        for hex_id in explicit_inputs {
            let id: [u8; 32] = hex::decode(hex_id)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| WalletAdminError::BadRequest(format!("bad input id: {hex_id}")))?;
            if !seen_inputs.insert(id) {
                return Err(WalletAdminError::BadRequest(format!(
                    "duplicate input id: {hex_id}"
                )));
            }

            // A caller-named input absent from the UTXO set (and, when a pool
            // snapshot is supplied, from the wallet's spendable pool outputs) is
            // a client error, not a server fault.
            let ergo_box = resolve_explicit_input(&id, chain, &state, options.pool.as_ref())?;

            input_erg_total = input_erg_total
                .checked_add(ergo_box.candidate.value)
                .ok_or_else(|| WalletAdminError::Internal("input ERG overflow".into()))?;

            let box_tokens = crate::box_selector::sum_token_entries(token_entries(&ergo_box))
                .map_err(map_build_error)?;
            input_token_entries.extend(token_entries(&ergo_box));

            let reemission_tok = reemission_rules.map_or(0, |r| {
                box_tokens.get(&r.reemission_token_id).copied().unwrap_or(0)
            });
            per_input_reemission.push((ergo_box.candidate.value, reemission_tok));
            selected.push(SelectedInputInfo {
                box_id: id,
                value: ergo_box.candidate.value,
                tokens: box_tokens,
            });

            inputs.push(ergo_ser::input::UnsignedInput {
                box_id: ergo_primitives::digest::Digest32::from_bytes(id),
                extension: ergo_ser::input::ContextExtension::empty(),
            });
        }

        let input_tokens_total =
            crate::box_selector::sum_token_entries(input_token_entries.iter().copied())
                .map_err(map_build_error)?;

        // Sum required outputs (payments + fee).
        let mut required_erg: u64 = fee;
        let mut required_tokens = options.burn_tokens.clone();
        for req in &payment_reqs {
            required_erg = required_erg
                .checked_add(req.value)
                .ok_or_else(|| WalletAdminError::Internal("output ERG overflow".into()))?;
            for (&id, &amt) in &req.assets {
                let entry = required_tokens.entry(id).or_insert(0);
                *entry = entry
                    .checked_add(amt)
                    .ok_or_else(|| WalletAdminError::Internal("output token overflow".into()))?;
            }
        }

        // Verify ERG coverage (a shortfall is a fundable-request failure, not a 500).
        if input_erg_total < required_erg {
            return Err(WalletAdminError::InsufficientFunds(format!(
                "explicit inputs hold {input_erg_total} nanoErg, need {required_erg}"
            )));
        }

        // Verify token coverage.
        for (token_id, &required_amt) in &required_tokens {
            let available = input_tokens_total.get(token_id).copied().unwrap_or(0);
            if available < required_amt {
                return Err(WalletAdminError::InsufficientFunds(format!(
                    "explicit inputs hold {available} of token {}, need {required_amt}",
                    hex::encode(token_id)
                )));
            }
        }

        // Compute change.
        let mut change_erg = input_erg_total - required_erg;
        let mut change_tokens: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        for (&id, &input_amt) in &input_tokens_total {
            let required_amt = required_tokens.get(&id).copied().unwrap_or(0);
            let rem = input_amt - required_amt;
            if rem > 0 {
                change_tokens.insert(id, rem);
            }
        }

        // EIP-27 burn-aware adjustment. When a selected input is a reward box
        // carrying the re-emission token at the candidate height (`tip+1`),
        // consensus requires the token to be BURNED (on NO output) and 1
        // nanoErg/token paid to the pay-to-reemission contract. Mirror the SHARED
        // validator obligation so the built tx passes self-verify. The burn is
        // funded from CHANGE ONLY — the requested fee is preserved (matching the
        // auto-selection branch); the explicit path never reselects, so an input
        // set whose change cannot cover the burn is `insufficient_funds`.
        let mut reemission_burn: Option<(Vec<u8>, u64)> = None; // (pay2r_tree_bytes, to_burn)
        if let Some(rules) = reemission_rules {
            let obl = ergo_validation::reemission_obligation_core(
                per_input_reemission.iter().copied(),
                current_height.saturating_add(1),
                rules.activation_height,
            );
            if obl.triggered {
                // No output may keep the re-emission token: a requested SEND of it is
                // rejected (it can only be burned), and the change surplus is stripped.
                if required_tokens
                    .get(&rules.reemission_token_id)
                    .is_some_and(|&a| a > 0)
                {
                    return Err(WalletAdminError::ReemissionSpendNotAllowed(
                        "the re-emission token cannot be sent to an output; it is burned \
                         when a reward box is spent"
                            .into(),
                    ));
                }
                change_tokens.remove(&rules.reemission_token_id);
                let to_burn = obl.to_burn;
                if to_burn > change_erg {
                    return Err(WalletAdminError::InsufficientFunds(format!(
                        "explicit inputs cannot fund the {to_burn} nanoErg EIP-27 \
                         re-emission burn from change ({change_erg} available)"
                    )));
                }
                change_erg -= to_burn;
                reemission_burn = Some((rules.pay_to_reemission_tree.clone(), to_burn));
            }
        }

        // Build output candidates.
        let mut output_candidates: Vec<ergo_ser::ergo_box::ErgoBoxCandidate> = Vec::new();
        for (index, req) in payment_reqs.iter().enumerate() {
            let ergo_tree = {
                let mut r = ergo_primitives::reader::VlqReader::new(&req.to_ergo_tree);
                ergo_ser::ergo_tree::read_ergo_tree(&mut r)
                    .map_err(|e| WalletAdminError::Internal(format!("payment ergo_tree: {e:?}")))?
            };
            let tokens = req
                .assets
                .iter()
                .map(|(&id, &amt)| ergo_ser::token::Token {
                    token_id: ergo_primitives::digest::Digest32::from_bytes(id),
                    amount: amt,
                })
                .collect();
            output_candidates.push(
                ergo_ser::ergo_box::ErgoBoxCandidate::new(
                    req.value,
                    ergo_tree,
                    current_height,
                    tokens,
                    options.registers.get(index).cloned().unwrap_or_default(),
                )
                .map_err(|e| {
                    WalletAdminError::Internal(format!("ErgoBoxCandidate (payment): {e:?}"))
                })?,
            );
        }

        // Decide change vs fee-fold, matching the auto-selection builder and
        // Scala `TransactionBuilder.buildUnsignedTx` (`changeGoesToFee`):
        // token-less change below MIN_BOX_VALUE is folded into the miner fee
        // rather than emitted as a dust box the validator rejects; change
        // carrying tokens is always kept as a box regardless of ERG value.
        let change_goes_to_fee =
            change_erg > 0 && change_erg < MIN_BOX_VALUE && change_tokens.is_empty();
        if fee == 0 && change_goes_to_fee {
            return Err(WalletAdminError::BadRequest(
                "zero-fee transactions need exact inputs or change above the minimum box value"
                    .into(),
            ));
        }
        let fee_value = if change_goes_to_fee {
            fee.checked_add(change_erg)
                .ok_or_else(|| WalletAdminError::Internal("fee + folded change overflow".into()))?
        } else {
            fee
        };

        if fee_value > 0 {
            // Fee output (value includes any folded sub-minimum change).
            let fee_tree = {
                let mut r = ergo_primitives::reader::VlqReader::new(&fee_ergo_tree);
                ergo_ser::ergo_tree::read_ergo_tree(&mut r)
                    .map_err(|e| WalletAdminError::Internal(format!("fee ergo_tree: {e:?}")))?
            };
            output_candidates.push(
                ergo_ser::ergo_box::ErgoBoxCandidate::new(
                    fee_value,
                    fee_tree,
                    current_height,
                    vec![],
                    ergo_ser::register::AdditionalRegisters::empty(),
                )
                .map_err(|e| {
                    WalletAdminError::Internal(format!("ErgoBoxCandidate (fee): {e:?}"))
                })?,
            );
        }

        // EIP-27 pay-to-reemission output (exactly `to_burn` nanoErg = 1 per
        // burned token). For a real reward box `to_burn` is ERG-scale, so this is
        // never dust; the value must match `to_burn` exactly (the validator
        // requires equality, so it cannot be padded to MIN_BOX_VALUE).
        if let Some((pay2r_tree_bytes, to_burn)) = &reemission_burn {
            let pay2r_tree = {
                let mut r = ergo_primitives::reader::VlqReader::new(pay2r_tree_bytes);
                ergo_ser::ergo_tree::read_ergo_tree(&mut r).map_err(|e| {
                    WalletAdminError::Internal(format!("pay-to-reemission tree: {e:?}"))
                })?
            };
            output_candidates.push(
                ergo_ser::ergo_box::ErgoBoxCandidate::new(
                    *to_burn,
                    pay2r_tree,
                    current_height,
                    vec![],
                    ergo_ser::register::AdditionalRegisters::empty(),
                )
                .map_err(|e| {
                    WalletAdminError::Internal(format!("ErgoBoxCandidate (pay2reemission): {e:?}"))
                })?,
            );
        }

        // Change output — emitted unless folded into the fee above. Exact
        // selection (change_erg == 0, no tokens) emits nothing.
        if !change_goes_to_fee && (change_erg > 0 || !change_tokens.is_empty()) {
            let change_tree = {
                let mut r = ergo_primitives::reader::VlqReader::new(&change_ergo_tree);
                ergo_ser::ergo_tree::read_ergo_tree(&mut r)
                    .map_err(|e| WalletAdminError::Internal(format!("change ergo_tree: {e:?}")))?
            };
            let change_token_vec: Vec<ergo_ser::token::Token> = change_tokens
                .iter()
                .map(|(&id, &amt)| ergo_ser::token::Token {
                    token_id: ergo_primitives::digest::Digest32::from_bytes(id),
                    amount: amt,
                })
                .collect();
            output_candidates.push(
                ergo_ser::ergo_box::ErgoBoxCandidate::new(
                    change_erg,
                    change_tree,
                    current_height,
                    change_token_vec,
                    ergo_ser::register::AdditionalRegisters::empty(),
                )
                .map_err(|e| {
                    WalletAdminError::Internal(format!("ErgoBoxCandidate (change): {e:?}"))
                })?,
            );
        }

        let unsigned_tx = ergo_ser::transaction::UnsignedTransaction {
            inputs,
            data_inputs,
            output_candidates,
        };
        let bytes = super::sign::serialize_unsigned_tx(&unsigned_tx)?;

        // Mirror the change-output decision above for the response plan.
        let change_outputs = if !change_goes_to_fee && (change_erg > 0 || !change_tokens.is_empty())
        {
            vec![(change_erg, change_tokens.clone())]
        } else {
            vec![]
        };
        let reemission_burn = reemission_burn.as_ref().map(|(_, to_burn)| {
            (
                reemission_rules
                    .expect("a re-emission burn implies the rules are present")
                    .reemission_token_id,
                *to_burn,
            )
        });
        refuse_token_loss(
            input_token_entries,
            &unsigned_tx.output_candidates,
            &options.burn_tokens,
            reemission_burn,
        )?;
        Ok(BuiltTx {
            bytes,
            selected,
            change_outputs,
            fee: fee_value,
            reemission_burn,
            as_of,
        })
    } else {
        let mut summaries = if let Some(available) = &options.available {
            available.clone()
        } else {
            wallet_summaries(store)?
        };
        let pending = match options.pool_spends {
            Some(mempool) => drop_pool_spent(&mut summaries, mempool),
            None => 0,
        };

        let mut reserved = chain.reserved_wallet_inputs()?;
        reserved.extend(super::jobs::reserved_inputs(store)?);
        summaries.retain(|box_summary: &crate::box_selector::BoxSummary| {
            !reserved.contains(&box_summary.box_id)
        });

        let data_inputs: Vec<ergo_ser::input::DataInput> = override_data_inputs
            .unwrap_or(&[])
            .iter()
            .map(|hex_id| {
                let id: [u8; 32] = hex::decode(hex_id)
                    .ok()
                    .and_then(|v| v.try_into().ok())
                    .ok_or_else(|| {
                        WalletAdminError::BadRequest(format!("bad data input id: {hex_id}"))
                    })?;
                Ok(ergo_ser::input::DataInput {
                    box_id: ergo_primitives::digest::Digest32::from_bytes(id),
                })
            })
            .collect::<Result<_, WalletAdminError>>()?;

        let owned_reemission = chain.reemission_rules_owned();
        let reemission_rules = owned_reemission.as_ref();
        let selector = crate::box_selector::default::DefaultBoxSelector;
        let builder = crate::tx_builder::UnsignedTxBuilder {
            available_summaries: &summaries,
            selector: &selector,
            fee,
            fee_ergo_tree,
            change_ergo_tree,
            current_height,
            min_box_value: MIN_BOX_VALUE,
            data_inputs,
            // EIP-27 burn rules for this net (None off EIP-27). The obligation is
            // evaluated at the candidate height `tip + 1` (the height the validator
            // runs the tx at), while output `creation_height` stays `tip`.
            reemission: reemission_rules,
            reemission_height: current_height.saturating_add(1),
        };

        // The builder itself rejects a burn-triggering build that keeps the
        // re-emission token on a payment output (→ `ReemissionTokenOnOutput`,
        // mapped to `reemission_spend_not_allowed` by `map_build_error`), so the
        // invariant holds even on a direct builder call — no extra guard here.
        let (mut unsigned_tx, plan) = builder
            .build_with_token_burns(&payment_reqs, &options.burn_tokens)
            .map_err(|error| name_pending_funds(map_build_error(error), pending))?;
        for (candidate, regs) in unsigned_tx
            .output_candidates
            .iter_mut()
            .zip(&options.registers)
        {
            *candidate = ergo_ser::ergo_box::ErgoBoxCandidate::new(
                candidate.value,
                candidate.ergo_tree().clone(),
                candidate.creation_height,
                candidate.tokens.clone(),
                regs.clone(),
            )
            .map_err(|e| WalletAdminError::BadRequest(format!("payment registers: {e}")))?;
        }
        let bytes = super::sign::serialize_unsigned_tx(&unsigned_tx)?;

        // Reconstruct the response plan from the builder's `SelectionPlan` + the
        // SHARED change-fold rule, so the reported fee/change match the bytes.
        let change_has_tokens = !plan.change_tokens.is_empty();
        let folded = crate::tx_builder::change_goes_to_fee(
            plan.change_erg,
            change_has_tokens,
            MIN_BOX_VALUE,
        );
        let fee_value = if folded { fee + plan.change_erg } else { fee };
        let change_outputs = if !folded && (plan.change_erg > 0 || change_has_tokens) {
            vec![(plan.change_erg, plan.change_tokens.clone())]
        } else {
            vec![]
        };
        let summary_by_id: std::collections::HashMap<[u8; 32], &crate::box_selector::BoxSummary> =
            summaries.iter().map(|s| (s.box_id, s)).collect();
        let selected: Vec<SelectedInputInfo> = plan
            .selected_ids
            .iter()
            .map(|id| {
                let s = summary_by_id.get(id).ok_or_else(|| {
                    WalletAdminError::Internal("selected box not in summaries".into())
                })?;
                Ok(SelectedInputInfo {
                    box_id: *id,
                    value: s.value,
                    tokens: s.tokens.clone(),
                })
            })
            .collect::<Result<_, WalletAdminError>>()?;
        let reemission_burn = (plan.to_burn > 0).then(|| {
            reemission_rules
                .map(|r| (r.reemission_token_id, plan.to_burn))
                .expect("a re-emission burn implies the rules are present")
        });
        refuse_token_loss(
            selected_token_entries(&selected, store, options.pool.as_ref())?,
            &unsigned_tx.output_candidates,
            &options.burn_tokens,
            reemission_burn,
        )?;

        Ok(BuiltTx {
            bytes,
            selected,
            change_outputs,
            fee: fee_value,
            reemission_burn,
            as_of,
        })
    }
}

/// The wallet's confirmed unspent boxes as selection candidates.
pub(crate) fn wallet_summaries(
    store: &dyn crate::wallet::WalletStore,
) -> Result<Vec<crate::box_selector::BoxSummary>, WalletAdminError> {
    let read = store
        .read()
        .map_err(|e| WalletAdminError::Internal(e.to_string()))?;
    read.unspent_boxes()
        .map_err(|e| WalletAdminError::Internal(e.to_string()))?
        .into_iter()
        .map(|record| {
            crate::box_selector::BoxSummary::new(record.box_id, record.value, record.assets)
        })
        .collect::<Result<_, _>>()
        .map_err(map_build_error)
}

/// Leave out the candidates a pending transaction already spends, so a new
/// payment does not compete with an earlier one. Returns the nanoErg they
/// hold.
pub(crate) fn drop_pool_spent(
    summaries: &mut Vec<crate::box_selector::BoxSummary>,
    mempool: &dyn crate::engine::MempoolOverlay,
) -> u64 {
    use ergo_primitives::digest::Digest32;
    let ids: Vec<_> = summaries
        .iter()
        .map(|summary| Digest32::from_bytes(summary.box_id))
        .collect();
    let spent = mempool.box_snapshot(&ids).spent_box_ids;
    let mut pending = 0u64;
    summaries.retain(|summary| {
        let free = !spent.contains(&Digest32::from_bytes(summary.box_id));
        if !free {
            pending = pending.saturating_add(summary.value);
        }
        free
    });
    pending
}

/// Say in a shortfall that `pending` nanoErg wait on unconfirmed transactions.
pub(crate) fn name_pending_funds(error: WalletAdminError, pending: u64) -> WalletAdminError {
    match error {
        WalletAdminError::InsufficientFunds(message) if pending > 0 => {
            WalletAdminError::InsufficientFunds(format!(
                "{message}; boxes with {pending} nanoErg are spent by pending transactions, \
                 whose change can be used once they confirm"
            ))
        }
        other => other,
    }
}

/// The token entries of a box, as the box lists them.
fn token_entries(
    ergo_box: &ergo_ser::ergo_box::ErgoBox,
) -> impl Iterator<Item = ([u8; 32], u64)> + '_ {
    ergo_box
        .candidate
        .tokens
        .iter()
        .map(|token| (*token.token_id.as_bytes(), token.amount))
}

/// Token entries of auto-selected inputs, read again from the wallet row or the
/// pool output. The check on the finished transaction then does not depend on
/// the per-box totals the change was calculated from.
fn selected_token_entries(
    selected: &[SelectedInputInfo],
    store: &dyn crate::wallet::WalletStore,
    pool: Option<&crate::engine::mempool::MempoolBoxSnapshot>,
) -> Result<Vec<([u8; 32], u64)>, WalletAdminError> {
    let read = store
        .read()
        .map_err(|e| WalletAdminError::Internal(e.to_string()))?;
    let mut entries = Vec::new();
    for input in selected {
        let row = read
            .box_by_id(&input.box_id)
            .map_err(|e| WalletAdminError::Internal(e.to_string()))?;
        let id = ergo_primitives::digest::Digest32::from_bytes(input.box_id);
        if let Some(row) = row {
            entries.extend(row.assets);
        } else if let Some(output) = pool.and_then(|pool| pool.outputs.get(&id)) {
            entries.extend(token_entries(output));
        } else {
            // The row left the store after selection (a rollback).
            return Err(WalletAdminError::BoxNotFound);
        }
    }
    Ok(entries)
}

/// Refuse a built transaction that burns more than the caller declared plus the
/// EIP-27 re-emission burn.
fn refuse_token_loss(
    input_entries: Vec<([u8; 32], u64)>,
    outputs: &[ergo_ser::ergo_box::ErgoBoxCandidate],
    requested_burn: &BTreeMap<[u8; 32], u64>,
    reemission_burn: Option<([u8; 32], u64)>,
) -> Result<(), WalletAdminError> {
    let mut declared = requested_burn.clone();
    declared.extend(reemission_burn);
    crate::tx_builder::refuse_undeclared_token_burn(input_entries, outputs, &declared)
        .map_err(map_build_error)
}

/// Map an `ergo_wallet` build error to a typed [`WalletAdminError`]. A box-selection
/// shortfall (including a reward-box burn the inputs cannot fund) is a well-formed
/// request the wallet cannot satisfy → `InsufficientFunds(422)`, not `Internal`.
/// A target the wallet can fund only past the input cap → `BadRequest(400)`.
pub(crate) fn map_build_error(e: ergo_wallet::error::WalletError) -> WalletAdminError {
    match &e {
        ergo_wallet::error::WalletError::BoxSelection(m) => {
            WalletAdminError::InsufficientFunds(m.clone())
        }
        ergo_wallet::error::WalletError::InputLimit(m) => WalletAdminError::BadRequest(m.clone()),
        ergo_wallet::error::WalletError::ReemissionTokenOnOutput(m) => {
            WalletAdminError::ReemissionSpendNotAllowed(m.clone())
        }
        _ => WalletAdminError::Internal(e.to_string()),
    }
}

/// Parse a decimal-string amount into `u64`. A non-numeric / overflowing value is
/// a client error (`bad_request`), the native amounts being decimal strings.
pub(crate) fn parse_u64_dec(s: &str, field: &str) -> Result<u64, WalletAdminError> {
    s.parse::<u64>()
        .map_err(|_| WalletAdminError::BadRequest(format!("{field}: not a u64 decimal string")))
}

/// Decode a 32-byte hex id, `bad_request` on a malformed value.
pub(crate) fn parse_box_id_hex(s: &str) -> Result<[u8; 32], WalletAdminError> {
    hex::decode(s)
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .ok_or_else(|| WalletAdminError::BadRequest(format!("bad 32-byte hex id: {s}")))
}

/// Native asset list (`token_id` hex + decimal `amount`) → `(id, amount)` map.
pub(crate) fn parse_native_assets(
    assets: &[ergo_wallet_protocol::native::dto::WalletAssetDto],
) -> Result<BTreeMap<[u8; 32], u64>, WalletAdminError> {
    let mut out: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    for a in assets {
        let id = parse_box_id_hex(&a.token_id)?;
        let amt = parse_u64_dec(&a.amount, "asset.amount")?;
        if amt == 0 || amt > i64::MAX as u64 {
            return Err(WalletAdminError::BadRequest(
                "asset amounts must be between 1 and i64::MAX".into(),
            ));
        }
        let entry = out.entry(id).or_insert(0);
        *entry = entry
            .checked_add(amt)
            .filter(|amount| *amount <= i64::MAX as u64)
            .ok_or_else(|| WalletAdminError::BadRequest("asset amount overflow".into()))?;
    }
    Ok(out)
}

/// `(id, amount)` map → native asset DTO list (decimal-string amounts).
pub(crate) fn assets_map_to_dto(
    tokens: &BTreeMap<[u8; 32], u64>,
) -> Vec<ergo_wallet_protocol::native::dto::WalletAssetDto> {
    tokens
        .iter()
        .map(
            |(id, amt)| ergo_wallet_protocol::native::dto::WalletAssetDto {
                token_id: hex::encode(id),
                amount: amt.to_string(),
            },
        )
        .collect()
}

/// The `ReemissionBurn` DTO for a `to_burn` (or `None` when no burn). `to_burn > 0`
/// implies EIP-27 rules are present (the obligation only triggers under them).
pub(crate) fn reemission_burn_dto(
    to_burn: u64,
    reemission: Option<&ergo_validation::ReemissionRuleInputs>,
) -> Option<ergo_wallet_protocol::native::dto::ReemissionBurn> {
    (to_burn > 0).then(|| {
        let rules = reemission.expect("a re-emission burn implies the rules are present");
        ergo_wallet_protocol::native::dto::ReemissionBurn {
            token_id: hex::encode(rules.reemission_token_id),
            tokens_burned: to_burn.to_string(),
            nano_erg_routed: to_burn.to_string(),
        }
    })
}

/// Validate a supplied change address: it must decode as a P2PK for `network` AND
/// be a tracked wallet tree, else `change_address_untracked(422)`.
pub(crate) fn validate_tracked_change_address(
    addr: &str,
    state: &RwLock<crate::state::WalletState>,
    network: ergo_ser::address::NetworkPrefix,
) -> Result<(), WalletAdminError> {
    let pubkey = ergo_ser::address::decode_p2pk_address(addr, network)
        .map_err(|_| WalletAdminError::ChangeAddressUntracked)?;
    let tree = ergo_ser::address::build_p2pk_tree_bytes(&pubkey)
        .map_err(|e| WalletAdminError::Internal(format!("change p2pk tree: {e:?}")))?;
    if !state.read().is_tracked_tree(&tree) {
        return Err(WalletAdminError::ChangeAddressUntracked);
    }
    Ok(())
}

/// Burn-aware plan over an EXACT input set (no sub-selection). The explicit
/// `boxIds` path uses this so `boxes/select` and `transactions/build` agree on
/// WHICH boxes are spent (and therefore on the burn) — selecting a subset on one
/// and spending all on the other would let a dry-run under-report the burn. Funds
/// the burn from change only (fee preserved); an exact set whose change cannot
/// cover it is `insufficient_funds`. The re-emission token is stripped from change.
pub(crate) fn exact_set_plan(
    boxes: &[crate::box_selector::BoxSummary],
    target_erg: u64,
    target_tokens: &BTreeMap<[u8; 32], u64>,
    reemission: Option<&ergo_validation::ReemissionRuleInputs>,
    reemission_height: u32,
) -> Result<crate::tx_builder::SelectionPlan, WalletAdminError> {
    let mut input_erg: u64 = 0;
    let mut input_tokens: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    for b in boxes {
        input_erg = input_erg
            .checked_add(b.value)
            .ok_or_else(|| WalletAdminError::Internal("input ERG overflow".into()))?;
        for (&id, &amt) in &b.tokens {
            let e = input_tokens.entry(id).or_insert(0);
            *e = e
                .checked_add(amt)
                .ok_or_else(|| WalletAdminError::Internal("input token overflow".into()))?;
        }
    }
    for (id, &req) in target_tokens {
        let have = input_tokens.get(id).copied().unwrap_or(0);
        if have < req {
            return Err(WalletAdminError::InsufficientFunds(format!(
                "explicit inputs hold {have} of token {}, need {req}",
                hex::encode(id)
            )));
        }
    }
    let to_burn = match reemission {
        Some(rules) => {
            ergo_validation::reemission_obligation_core(
                boxes.iter().map(|b| {
                    (
                        b.value,
                        b.tokens
                            .get(&rules.reemission_token_id)
                            .copied()
                            .unwrap_or(0),
                    )
                }),
                reemission_height,
                rules.activation_height,
            )
            .to_burn
        }
        None => 0,
    };
    let needed = target_erg
        .checked_add(to_burn)
        .ok_or_else(|| WalletAdminError::Internal("target + burn overflow".into()))?;
    if input_erg < needed {
        return Err(WalletAdminError::InsufficientFunds(format!(
            "explicit inputs hold {input_erg} nanoErg, need {needed} (target + EIP-27 burn)"
        )));
    }
    let change_erg = input_erg - needed;
    let mut change_tokens: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    for (&id, &amt) in &input_tokens {
        let req = target_tokens.get(&id).copied().unwrap_or(0);
        if amt > req {
            change_tokens.insert(id, amt - req);
        }
    }
    if to_burn > 0 {
        if let Some(rules) = reemission {
            change_tokens.remove(&rules.reemission_token_id);
        }
    }
    Ok(crate::tx_builder::SelectionPlan {
        selected_ids: boxes.iter().map(|b| b.box_id).collect(),
        change_erg,
        change_tokens,
        to_burn,
    })
}

/// Shared candidate policy for native selection/build. Confirmations follow
/// Scala wallet depth (`tip - inclusionHeight`); -1 additionally includes
/// unspent pool outputs paying a tracked wallet tree.
fn selection_candidates(
    source: &ergo_wallet_protocol::native::dto::InputSource,
    state: &RwLock<crate::state::WalletState>,
    store: &dyn crate::wallet::WalletStore,
    chain: &dyn WalletChainAccess,
    mempool: &dyn crate::engine::MempoolOverlay,
) -> Result<
    (
        Vec<crate::box_selector::BoxSummary>,
        crate::engine::mempool::MempoolBoxSnapshot,
    ),
    WalletAdminError,
> {
    use crate::box_selector::BoxSummary;
    use ergo_primitives::digest::Digest32;
    use ergo_wallet_protocol::native::dto::InputSource;
    let pool_summary = |id: &[u8; 32], output: &ergo_ser::ergo_box::ErgoBox| {
        BoxSummary::new(*id, output.candidate.value, token_entries(output)).map_err(map_build_error)
    };
    let (minimum, excluded) = match source {
        InputSource::Auto {
            min_confirmations,
            exclude_box_ids,
        } => {
            if *min_confirmations < -1 {
                return Err(WalletAdminError::BadRequest(
                    "minConfirmations must be -1 or nonnegative".into(),
                ));
            }
            (
                *min_confirmations,
                exclude_box_ids
                    .iter()
                    .map(|id| parse_box_id_hex(id))
                    .collect::<Result<std::collections::HashSet<_>, _>>()?,
            )
        }
        InputSource::BoxIds { .. } => (0, std::collections::HashSet::new()),
        InputSource::Boxes { .. } => return Err(WalletAdminError::UnsupportedIntent),
    };
    let read = store
        .read()
        .map_err(|e| WalletAdminError::Internal(e.to_string()))?;
    let boxes = read
        .unspent_boxes()
        .map_err(|e| WalletAdminError::Internal(e.to_string()))?;
    let ids: Vec<_> = boxes
        .iter()
        .map(|record| Digest32::from_bytes(record.box_id))
        .collect();
    let overlay = mempool.box_snapshot(&ids);
    let tip = chain
        .tip_height()
        .map_err(|e| WalletAdminError::Internal(e.to_string()))?;
    let mut reserved = chain.reserved_wallet_inputs()?;
    reserved.extend(super::jobs::reserved_inputs(store)?);
    let mut summaries: BTreeMap<[u8; 32], BoxSummary> = boxes
        .into_iter()
        .filter(|record| {
            // WalletBox records the inclusion block height, not the candidate's
            // caller-declared creationHeight field.
            record.creation_height <= tip
                && (minimum < 0 || i64::from(tip - record.creation_height) >= minimum)
                && !excluded.contains(&record.box_id)
                && !reserved.contains(&record.box_id)
                && !overlay
                    .spent_box_ids
                    .contains(&Digest32::from_bytes(record.box_id))
        })
        .map(|record| {
            BoxSummary::new(record.box_id, record.value, record.assets)
                .map(|summary| (summary.box_id, summary))
        })
        .collect::<Result<_, _>>()
        .map_err(map_build_error)?;
    if minimum == -1 {
        let wallet = state.read();
        for (id, output) in overlay.outputs.iter() {
            if !excluded.contains(id.as_bytes())
                && !reserved.contains(id.as_bytes())
                && !overlay.spent_box_ids.contains(id)
                && wallet.is_tracked_tree(output.candidate.ergo_tree_bytes())
            {
                let summary = pool_summary(id.as_bytes(), output)?;
                summaries.entry(*id.as_bytes()).or_insert(summary);
            }
        }
    }
    if let InputSource::BoxIds { box_ids } = source {
        let requested: Vec<_> = box_ids
            .iter()
            .map(|id| parse_box_id_hex(id))
            .collect::<Result<_, _>>()?;
        let wanted: std::collections::HashSet<_> = requested.iter().copied().collect();
        if wanted.len() != box_ids.len() {
            return Err(WalletAdminError::BadRequest(
                "duplicate box id in boxIds input source".into(),
            ));
        }
        // A named box not among the confirmed candidates may be an output of a
        // pending transaction (0-conf chaining): spendable when it pays a
        // tracked tree and no pending transaction spends it. Only for named
        // ids; auto-selection reaches the pool only with minConfirmations -1.
        let wallet = state.read();
        for id in &requested {
            if summaries.contains_key(id) || reserved.contains(id) {
                continue;
            }
            let Some(output) = overlay.outputs.get(&Digest32::from_bytes(*id)) else {
                continue;
            };
            if let Some(refusal) = pool_input_refusal(id, output, &overlay, &wallet) {
                return Err(refusal);
            }
            summaries.insert(*id, pool_summary(id, output)?);
        }
        drop(wallet);
        // A named box the store holds unspent was left out because a listed
        // pool transaction spends it or a job reserves it: the pool listing
        // being incomplete is not the reason, so the note is not added.
        let not_found = |id: &[u8; 32]| {
            if ids.iter().any(|known| known.as_bytes() == id) {
                WalletAdminError::BoxNotFound
            } else {
                box_not_found(&overlay)
            }
        };
        if let Some(id) = requested.iter().find(|id| !summaries.contains_key(*id)) {
            return Err(not_found(id));
        }
        // Preserve explicit order: construction uses this same order, and an
        // issuance token ID is bound to the first input.
        let selected = requested
            .iter()
            .map(|id| summaries.remove(id).ok_or_else(|| not_found(id)))
            .collect::<Result<_, _>>()?;
        return Ok((selected, overlay));
    }
    Ok((summaries.into_values().collect(), overlay))
}

/// Native `boxes/select`: a read-only, burn-aware selection dry-run over the
/// eligible wallet inputs, including pool parents when requested — selected
/// inputs, the real change plan,
/// and the exact EIP-27 burn. `auto` uses the SHARED `select_with_reemission`;
/// `boxIds` uses the exact set (so it agrees with `transactions/build`).
pub(crate) fn select_boxes_impl(
    req: &ergo_wallet_protocol::native::dto::BoxSelectRequest,
    state: &RwLock<crate::state::WalletState>,
    store: &dyn crate::wallet::WalletStore,
    chain: &dyn WalletChainAccess,
    network: ergo_ser::address::NetworkPrefix,
    mempool: &dyn crate::engine::MempoolOverlay,
) -> Result<ergo_wallet_protocol::native::dto::BoxSelectResponse, WalletAdminError> {
    use ergo_wallet_protocol::native::dto as ndto;

    let target_erg = parse_u64_dec(&req.target.nano_erg, "target.nanoErg")?;
    let target_tokens = parse_native_assets(&req.target.assets)?;

    let (summaries, _) = selection_candidates(&req.inputs, state, store, chain, mempool)?;

    let owned_reemission = chain.reemission_rules_owned();
    let reemission = owned_reemission.as_ref();
    let reemission_height = chain
        .tip_height()
        .map_err(|e| WalletAdminError::Internal(e.to_string()))?
        .saturating_add(1);

    // Narrow to the requested input set, then plan: `auto` sub-selects greedily;
    // `boxIds` uses the EXACT set (same as `transactions/build`).
    let plan = match &req.inputs {
        ndto::InputSource::Auto { .. } => crate::tx_builder::select_with_reemission(
            &crate::box_selector::default::DefaultBoxSelector,
            &summaries,
            target_erg,
            &target_tokens,
            MIN_BOX_VALUE,
            reemission,
            reemission_height,
        )
        .map_err(map_build_error)?,
        ndto::InputSource::BoxIds { .. } => exact_set_plan(
            &summaries,
            target_erg,
            &target_tokens,
            reemission,
            reemission_height,
        )?,
        ndto::InputSource::Boxes { .. } => return Err(WalletAdminError::UnsupportedIntent),
    };

    if let Some(addr) = &req.change_address {
        validate_tracked_change_address(addr, state, network)?;
    }

    if plan.to_burn > 0 {
        if !req.allow_reemission_spend {
            return Err(WalletAdminError::ReemissionSpendNotAllowed(format!(
                "selection includes a reward box; {} re-emission token(s) would be burned \
                 (set allowReemissionSpend to permit it)",
                plan.to_burn
            )));
        }
        // The re-emission token may not be a selection target: when a reward box is
        // spent it can only be burned, never delivered to an output.
        if let Some(rules) = reemission {
            if target_tokens
                .get(&rules.reemission_token_id)
                .is_some_and(|&a| a > 0)
            {
                return Err(WalletAdminError::ReemissionSpendNotAllowed(
                    "the re-emission token cannot be a selection target; it is burned \
                     when a reward box is spent"
                        .into(),
                ));
            }
        }
    }

    let summary_by_id: std::collections::HashMap<[u8; 32], &crate::box_selector::BoxSummary> =
        summaries.iter().map(|s| (s.box_id, s)).collect();
    let inputs_selected = plan
        .selected_ids
        .iter()
        .map(|id| {
            let s = summary_by_id.get(id).ok_or_else(|| {
                WalletAdminError::Internal("selected box not in summaries".into())
            })?;
            Ok(ndto::SelectedBoxRef {
                box_id: hex::encode(id),
                value: s.value.to_string(),
                assets: assets_map_to_dto(&s.tokens),
            })
        })
        .collect::<Result<_, WalletAdminError>>()?;

    Ok(ndto::BoxSelectResponse {
        inputs_selected,
        change: ndto::ChangePlan {
            nano_erg: plan.change_erg.to_string(),
            assets: assets_map_to_dto(&plan.change_tokens),
        },
        reemission_burn: reemission_burn_dto(plan.to_burn, reemission),
        as_of: chain
            .wallet_scan_height()
            .map_err(|e| WalletAdminError::Internal(e.to_string()))?,
    })
}

/// Decode each register independently so trailing bytes cannot turn into a
/// different register. The consensus register reader enforces evaluated values
/// and type restrictions. Dense R4..R9 packing is enforced at the API boundary.
fn parse_native_registers(
    registers: Option<&BTreeMap<String, String>>,
) -> Result<ergo_ser::register::AdditionalRegisters, WalletAdminError> {
    let mut result = ergo_ser::register::AdditionalRegisters::empty();
    let Some(registers) = registers else {
        return Ok(result);
    };
    if registers.len() > 6 {
        return Err(WalletAdminError::BadRequest(
            "at most six registers (R4..R9) are allowed".into(),
        ));
    }
    for (index, (key, value)) in registers.iter().enumerate() {
        if key != &format!("R{}", index + 4) {
            return Err(WalletAdminError::BadRequest(
                "registers must be densely packed from R4 through R9".into(),
            ));
        }
        let bytes = hex::decode(value).map_err(|_| {
            WalletAdminError::BadRequest(format!("{key}: invalid hexadecimal constant"))
        })?;
        let mut bytes_with_count = vec![1];
        bytes_with_count.extend(bytes);
        let mut reader = ergo_primitives::reader::VlqReader::new(&bytes_with_count);
        let decoded = ergo_ser::register::read_registers(&mut reader)
            .map_err(|e| WalletAdminError::BadRequest(format!("{key}: {e}")))?;
        if !reader.is_empty() {
            return Err(WalletAdminError::BadRequest(format!(
                "{key}: trailing bytes after constant"
            )));
        }
        for point in reader.group_elements() {
            ergo_sigma::evaluator::validate_group_element(*point).map_err(|e| {
                WalletAdminError::BadRequest(format!("{key}: invalid group element: {e:?}"))
            })?;
        }
        result.registers.extend(decoded.registers);
    }
    Ok(result)
}

/// EIP-4 metadata is UTF-8 Coll[Byte] in dense R4(name), R5(description),
/// R6(decimal digits). Missing metadata uses the EIP-4 empty/zero defaults.
fn eip4_registers(
    name: Option<&str>,
    description: Option<&str>,
    decimals: Option<u8>,
) -> ergo_ser::register::AdditionalRegisters {
    use ergo_ser::{
        register::{AdditionalRegisters, RegisterValue},
        sigma_type::SigmaType,
        sigma_value::{CollValue, SigmaValue},
    };
    AdditionalRegisters {
        registers: [
            name.unwrap_or_default().to_owned(),
            description.unwrap_or_default().to_owned(),
            decimals.unwrap_or(0).to_string(),
        ]
        .into_iter()
        .map(|value| RegisterValue {
            tpe: SigmaType::coll(SigmaType::SByte),
            value: SigmaValue::Coll(CollValue::Bytes(value.into_bytes())),
        })
        .collect(),
    }
}

/// Native `transactions/build`: map a [`TxIntent`] to the burn-aware
/// [`build_unsigned_tx`] and report exactly what was built. `payment` outputs are
/// payment and mint outputs, custom R4..R9 registers, and authorized token
/// burns are supported. Inline-serialized box sources remain unsupported.
pub(crate) fn build_transaction_impl(
    intent: &ergo_wallet_protocol::native::dto::TxIntent,
    state: &RwLock<crate::state::WalletState>,
    store: &dyn crate::wallet::WalletStore,
    chain: &dyn WalletChainAccess,
    network: ergo_ser::address::NetworkPrefix,
    mempool: &dyn crate::engine::MempoolOverlay,
) -> Result<ergo_wallet_protocol::native::dto::BuildTxResponse, WalletAdminError> {
    build_transaction_impl_with_snapshot(intent, state, store, chain, network, mempool)
        .map(|(response, _)| response)
}

/// Retain the same pool outputs and spend marks used for candidate selection
/// so an intent send can sign against that view after the live pool changes.
pub(crate) fn build_transaction_impl_with_snapshot(
    intent: &ergo_wallet_protocol::native::dto::TxIntent,
    state: &RwLock<crate::state::WalletState>,
    store: &dyn crate::wallet::WalletStore,
    chain: &dyn WalletChainAccess,
    network: ergo_ser::address::NetworkPrefix,
    mempool: &dyn crate::engine::MempoolOverlay,
) -> Result<
    (
        ergo_wallet_protocol::native::dto::BuildTxResponse,
        crate::engine::mempool::MempoolBoxSnapshot,
    ),
    WalletAdminError,
> {
    use ergo_wallet_protocol::native::dto as ndto;

    if intent.outputs.is_empty() {
        return Err(WalletAdminError::BadRequest(
            "at least one output is required".into(),
        ));
    }
    let mut payment_reqs: Vec<PaymentRequestDto> = Vec::with_capacity(intent.outputs.len());
    let mut options = NativeBuildOptions::default();
    let mut mint_output: Option<(usize, u64)> = None;
    for o in &intent.outputs {
        match o {
            ndto::OutputIntent::Payment {
                address,
                value,
                assets,
                registers,
            } => {
                options
                    .registers
                    .push(parse_native_registers(registers.as_ref())?);
                let assets = parse_native_assets(assets)?
                    .into_iter()
                    .map(
                        |(id, amount)| ergo_wallet_protocol::scala::sending::AssetDto {
                            token_id: hex::encode(id),
                            amount,
                        },
                    )
                    .collect();
                payment_reqs.push(PaymentRequestDto {
                    address: address.clone(),
                    value: parse_u64_dec(value, "output value")?,
                    assets,
                    registers: None, // applied from `options.registers`
                });
            }
            ndto::OutputIntent::Mint {
                address,
                amount,
                name,
                decimals,
                description,
                value,
            } => {
                if mint_output.is_some() {
                    return Err(WalletAdminError::BadRequest(
                        "only one mint intent is allowed per transaction".into(),
                    ));
                }
                let amount = parse_u64_dec(amount, "mint amount")?;
                if amount == 0 || amount > i64::MAX as u64 {
                    return Err(WalletAdminError::BadRequest(
                        "mint amount must be between 1 and i64::MAX".into(),
                    ));
                }
                mint_output = Some((payment_reqs.len(), amount));
                payment_reqs.push(PaymentRequestDto {
                    address: address.clone(),
                    value: value.unwrap_or(MIN_BOX_VALUE),
                    ..Default::default()
                });
                options.registers.push(eip4_registers(
                    name.as_deref(),
                    description.as_deref(),
                    *decimals,
                ));
            }
            ndto::OutputIntent::Burn { assets } => {
                if !intent.allow_token_burn {
                    return Err(WalletAdminError::TokenBurnNotAllowed(
                        "set allowTokenBurn to permit explicit token destruction".into(),
                    ));
                }
                for (id, amount) in parse_native_assets(assets)? {
                    if amount == 0 || amount > i64::MAX as u64 {
                        return Err(WalletAdminError::BadRequest(
                            "burn amounts must be between 1 and i64::MAX".into(),
                        ));
                    }
                    if chain
                        .reemission_rules_owned()
                        .is_some_and(|rules| rules.reemission_token_id == id)
                    {
                        return Err(WalletAdminError::ReemissionSpendNotAllowed(
                            "re-emission tokens use the automatic EIP-27 spending obligation"
                                .into(),
                        ));
                    }
                    let total = options.burn_tokens.entry(id).or_default();
                    *total = total
                        .checked_add(amount)
                        .filter(|n| *n <= i64::MAX as u64)
                        .ok_or_else(|| {
                            WalletAdminError::BadRequest("burn amount overflow".into())
                        })?;
                }
            }
        }
    }

    let fee_override = match &intent.fee {
        Some(f) => Some(parse_u64_dec(f, "fee")?),
        None => None,
    };

    let (available, pool_snapshot) =
        selection_candidates(&intent.inputs, state, store, chain, mempool)?;
    options.pool = Some(pool_snapshot.clone());
    let override_inputs: Option<Vec<String>> = match &intent.inputs {
        ndto::InputSource::Auto { .. } => {
            options.available = Some(available);
            None
        }
        ndto::InputSource::BoxIds { box_ids } => Some(box_ids.clone()),
        ndto::InputSource::Boxes { .. } => return Err(WalletAdminError::UnsupportedIntent),
    };
    let override_data_inputs: Option<Vec<String>> = match &intent.data_inputs {
        ndto::DataInputSource::BoxIds { box_ids } => (!box_ids.is_empty()).then(|| box_ids.clone()),
        ndto::DataInputSource::Boxes { .. } => return Err(WalletAdminError::UnsupportedIntent),
    };

    let mut built = build_unsigned_tx_with_options(
        &payment_reqs,
        override_inputs.as_deref(),
        override_data_inputs.as_deref(),
        fee_override,
        intent.change_address.as_deref(),
        state,
        store,
        chain,
        network,
        &options,
    )?;

    if mint_output.is_some()
        || !options.burn_tokens.is_empty()
        || options.registers.iter().any(|r| r.count() != 0)
    {
        // Registers change box size and therefore its required minimum value.
        // Validate the complete candidate against the current voted parameters.
        let bytes = &built.bytes;
        let mut reader = ergo_primitives::reader::VlqReader::new(bytes);
        let mut unsigned = ergo_ser::transaction::read_unsigned_transaction(&mut reader)
            .map_err(|e| WalletAdminError::Internal(format!("built transaction decode: {e}")))?;
        if let Some((index, amount)) = mint_output {
            let first = unsigned.inputs.first().ok_or_else(|| {
                WalletAdminError::InsufficientFunds("mint requires an input box".into())
            })?;
            unsigned.output_candidates[index]
                .tokens
                .push(ergo_ser::token::Token {
                    token_id: first.box_id,
                    amount,
                });
        }
        built.bytes = super::sign::serialize_unsigned_tx(&unsigned)?;
        let tx = ergo_ser::transaction::Transaction {
            inputs: unsigned
                .inputs
                .into_iter()
                .map(|input| {
                    Ok(ergo_ser::input::Input {
                        box_id: input.box_id,
                        spending_proof: ergo_ser::input::SpendingProof::new(
                            vec![],
                            input.extension,
                        )
                        .map_err(|e| WalletAdminError::Internal(format!("built input: {e}")))?,
                    })
                })
                .collect::<Result<Vec<_>, WalletAdminError>>()?,
            data_inputs: unsigned.data_inputs,
            output_candidates: unsigned.output_candidates,
        };
        let params = chain.build_protocol_params().map_err(map_chain_error)?;
        ergo_validation::tx::structural::validate_structural(&tx, &params)
            .map_err(|e| WalletAdminError::BadRequest(format!("built transaction: {e}")))?;
    }

    // Fail-closed: a reward-box spend (EIP-27 burn) needs explicit opt-in.
    if built.reemission_burn.is_some() && !intent.allow_reemission_spend {
        return Err(WalletAdminError::ReemissionSpendNotAllowed(
            "the build spends a reward box; set allowReemissionSpend to permit it".into(),
        ));
    }

    let reemission_burn = built
        .reemission_burn
        .map(|(token_id, to_burn)| ndto::ReemissionBurn {
            token_id: hex::encode(token_id),
            tokens_burned: to_burn.to_string(),
            nano_erg_routed: to_burn.to_string(),
        });
    let inputs_selected = built
        .selected
        .iter()
        .map(|s| ndto::SelectedBoxRef {
            box_id: hex::encode(s.box_id),
            value: s.value.to_string(),
            assets: assets_map_to_dto(&s.tokens),
        })
        .collect();
    let change_outputs = built
        .change_outputs
        .iter()
        .map(|(erg, tokens)| ndto::ChangePlan {
            nano_erg: erg.to_string(),
            assets: assets_map_to_dto(tokens),
        })
        .collect();

    Ok((
        ndto::BuildTxResponse {
            unsigned_transaction: ndto::TxRepr::from_bytes(&built.bytes),
            inputs_selected,
            change_outputs,
            fee: built.fee.to_string(),
            reemission_burn,
            as_of: built.as_of,
        },
        pool_snapshot,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergo_ser::address::NetworkPrefix;

    // ----- helpers -----

    fn register_map(value: &str) -> BTreeMap<String, String> {
        BTreeMap::from([("R4".into(), value.into())])
    }

    // ----- error paths -----

    #[test]
    fn native_registers_malformed_sparse_or_trailing_rejected() {
        for registers in [
            BTreeMap::from([("R5".into(), "0402".into())]),
            BTreeMap::from([("R3".into(), "0402".into())]),
            register_map("zz"),
            register_map(""),
            register_map("040200"),
            register_map("280102"),
            register_map(&format!("0702{}", "00".repeat(32))),
            (4..=10).map(|n| (format!("R{n}"), "0402".into())).collect(),
        ] {
            assert!(matches!(
                parse_native_registers(Some(&registers)),
                Err(WalletAdminError::BadRequest(_))
            ));
        }
        assert_eq!(
            parse_native_registers(Some(&BTreeMap::new()))
                .unwrap()
                .count(),
            0
        );
    }

    // ----- oracle parity -----

    #[test]
    fn native_registers_group_normalization_matches_scala_candidate() {
        // Scala-generated candidate fixtures, with provenance and extraction
        // script recorded in their _comment. All cases carry only R4.
        let oracle: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-vectors/scala/canonical_extension_and_group_element.json"
        ))
        .unwrap();
        for case in oracle["boxes"].as_array().unwrap() {
            let input = case["candidate_wire_hex"]
                .as_str()
                .unwrap()
                .strip_prefix("c0843d10010101d17300000001")
                .unwrap();
            let regs = parse_native_registers(Some(&register_map(input))).unwrap();
            let mut writer = ergo_primitives::writer::VlqWriter::new();
            ergo_ser::register::write_registers(&mut writer, &regs).unwrap();
            let expected = case["canonical_candidate_hex"]
                .as_str()
                .unwrap()
                .strip_prefix("c0843d10010101d173000000")
                .unwrap();
            assert_eq!(hex::encode(writer.result()), expected, "{}", case["label"]);
        }
    }

    #[test]
    fn native_build_registers_auto_and_explicit_preserve_payment_only() {
        use crate::wallet::{
            tables::WALLET_BOXES,
            types::{BoxProvenance, BoxStatus, WalletBox},
        };
        use ergo_wallet_protocol::native::dto::{InputSource, TxIntent};
        let address = test_addr();
        let input_id = [0xAB; 32];
        let chain = BurnTestChain {
            reward_id: input_id,
            reward_box: ergo_ser::ergo_box::ErgoBox {
                candidate: ergo_ser::ergo_box::ErgoBoxCandidate::new(
                    5_000_000,
                    p2pk_tree(&address),
                    100,
                    vec![],
                    Default::default(),
                )
                .unwrap(),
                transaction_id: ergo_primitives::digest::ModifierId::from(
                    ergo_primitives::digest::Digest32::from_bytes([0xCD; 32]),
                ),
                index: 0,
            },
            rules: ergo_validation::ReemissionRuleInputs {
                check_rules: true,
                emission: None,
                activation_height: 1000,
                reemission_token_id: REEMISSION_TOKEN,
                pay_to_reemission_tree: hex::decode(PAY2R_HEX).unwrap(),
            },
            tip: 200,
        };
        let mut wallet = crate::state::WalletState::empty(false);
        wallet.set_change_address(address.clone());
        let state = RwLock::new(wallet);
        let dir = tempfile::tempdir().unwrap();
        let db = redb::Database::create(dir.path().join("wallet.redb")).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut table = write.open_table(WALLET_BOXES).unwrap();
            let wb = WalletBox {
                box_id: input_id,
                creation_tx_id: [0xCD; 32],
                creation_output_index: 0,
                creation_height: 100,
                value: 5_000_000,
                assets: vec![],
                status: BoxStatus::Confirmed,
                provenance: BoxProvenance::Owned,
            };
            table
                .insert(input_id, bincode::serialize(&wb).unwrap())
                .unwrap();
        }
        write.commit().unwrap();
        let mut intent: TxIntent = serde_json::from_value(serde_json::json!({
            "outputs": [{"type":"payment", "address":address, "value":"2000000",
                "registers":{"R4":"070279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"}}]
        })).unwrap();
        for inputs in [
            InputSource::default(),
            InputSource::BoxIds {
                box_ids: vec![hex::encode(input_id)],
            },
        ] {
            intent.inputs = inputs;
            let built = build_transaction_impl(
                &intent,
                &state,
                &db,
                &chain,
                NetworkPrefix::Mainnet,
                &crate::engine::NoopMempoolOverlay::new(),
            )
            .unwrap();
            let bytes = hex::decode(built.unsigned_transaction.bytes_hex()).unwrap();
            let mut reader = ergo_primitives::reader::VlqReader::new(&bytes);
            let tx = ergo_ser::transaction::read_unsigned_transaction(&mut reader).unwrap();
            // Scala fixture's R4 generator constant, retained byte-for-byte.
            assert_eq!(
                hex::encode(tx.output_candidates[0].register_bytes()),
                "01070279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            );
            assert!(tx.output_candidates[1..]
                .iter()
                .all(|b| b.additional_registers().count() == 0));
            assert_eq!(built.change_outputs[0].nano_erg, "2000000");
        }
        for length in [3900, 5000] {
            let mut writer = ergo_primitives::writer::VlqWriter::new();
            ergo_ser::sigma_value::write_constant(
                &mut writer,
                &ergo_ser::sigma_type::SigmaType::coll(ergo_ser::sigma_type::SigmaType::SByte),
                &ergo_ser::sigma_value::SigmaValue::Coll(ergo_ser::sigma_value::CollValue::Bytes(
                    vec![0; length],
                )),
            )
            .unwrap();
            intent.outputs = vec![ergo_wallet_protocol::native::dto::OutputIntent::Payment {
                address: address.clone(),
                value: "1000000".into(),
                assets: vec![],
                registers: Some(register_map(&hex::encode(writer.result()))),
            }];
            assert!(matches!(
                build_transaction_impl(
                    &intent,
                    &state,
                    &db,
                    &chain,
                    NetworkPrefix::Mainnet,
                    &crate::engine::NoopMempoolOverlay::new()
                ),
                Err(WalletAdminError::BadRequest(_))
            ));
        }
    }

    #[test]
    fn native_build_mint_burn_matches_scala_transaction_builder() {
        use crate::wallet::{
            tables::WALLET_BOXES,
            types::{BoxProvenance, BoxStatus, WalletBox},
        };
        use ergo_wallet_protocol::native::dto::{InputSource, OutputIntent, TxIntent};
        let oracle: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-vectors/wallet/native_mint_burn_scala.json"
        ))
        .unwrap();
        let input_bytes = hex::decode(oracle["input_hex"].as_str().unwrap()).unwrap();
        let mut reader = ergo_primitives::reader::VlqReader::new(&input_bytes);
        let input = ergo_ser::ergo_box::read_ergo_box(&mut reader).unwrap();
        let input_id = parse_box_id_hex(oracle["input_id"].as_str().unwrap()).unwrap();
        let chain = BurnTestChain {
            reward_id: input_id,
            reward_box: input,
            rules: ergo_validation::ReemissionRuleInputs {
                check_rules: true,
                emission: None,
                activation_height: 1000,
                reemission_token_id: [0x22; 32],
                pay_to_reemission_tree: hex::decode(PAY2R_HEX).unwrap(),
            },
            tip: 200,
        };
        let address = test_addr();
        let mut wallet = crate::state::WalletState::empty(false);
        wallet.set_change_address(address.clone());
        let state = RwLock::new(wallet);
        let dir = tempfile::tempdir().unwrap();
        let db = redb::Database::create(dir.path().join("wallet.redb")).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut table = write.open_table(WALLET_BOXES).unwrap();
            let wb = WalletBox {
                box_id: input_id,
                creation_tx_id: [0xCD; 32],
                creation_output_index: 0,
                creation_height: 100,
                value: 10_000_000,
                assets: vec![([0x11; 32], 10)],
                status: BoxStatus::Confirmed,
                provenance: BoxProvenance::Owned,
            };
            table
                .insert(input_id, bincode::serialize(&wb).unwrap())
                .unwrap();
        }
        write.commit().unwrap();
        let token = hex::encode([0x11; 32]);
        let mut intent: TxIntent = serde_json::from_value(serde_json::json!({
            "outputs": [
                {"type":"payment", "address":address, "value":"2000000", "assets":[{"tokenId":token,"amount":"2"}]},
                {"type":"mint", "address":address, "amount":"1000", "name":"Native Token", "description":"Scala oracle", "decimals":2},
                {"type":"burn", "assets":[{"tokenId":token,"amount":"5"}]}
            ], "allowTokenBurn":true
        })).unwrap();
        for inputs in [
            InputSource::default(),
            InputSource::BoxIds {
                box_ids: vec![hex::encode(input_id)],
            },
        ] {
            intent.inputs = inputs;
            let built = build_transaction_impl(
                &intent,
                &state,
                &db,
                &chain,
                NetworkPrefix::Mainnet,
                &crate::engine::NoopMempoolOverlay::new(),
            )
            .unwrap();
            let bytes = hex::decode(built.unsigned_transaction.bytes_hex()).unwrap();
            let mut reader = ergo_primitives::reader::VlqReader::new(&bytes);
            let tx = ergo_ser::transaction::read_unsigned_transaction(&mut reader).unwrap();
            assert_eq!(
                hex::encode(tx.inputs[0].box_id.as_bytes()),
                oracle["input_id"].as_str().unwrap()
            );
            assert_eq!(tx.output_candidates.len(), 4);
            for (output, expected) in tx
                .output_candidates
                .iter()
                .zip(oracle["output_candidates_hex"].as_array().unwrap())
            {
                let mut writer = ergo_primitives::writer::VlqWriter::new();
                ergo_ser::ergo_box::write_ergo_box_candidate(&mut writer, output).unwrap();
                assert_eq!(hex::encode(writer.result()), expected.as_str().unwrap());
            }
            assert_eq!(built.change_outputs[0].nano_erg, "6000000");
            assert_eq!(built.change_outputs[0].assets[0].amount, "3");
            assert_eq!(built.fee, "1000000");
        }
        intent.allow_token_burn = false;
        assert!(matches!(
            build_transaction_impl(
                &intent,
                &state,
                &db,
                &chain,
                NetworkPrefix::Mainnet,
                &crate::engine::NoopMempoolOverlay::new()
            ),
            Err(WalletAdminError::TokenBurnNotAllowed(_))
        ));
        intent.allow_token_burn = true;
        intent.outputs = vec![OutputIntent::Burn {
            assets: vec![ergo_wallet_protocol::native::dto::WalletAssetDto {
                token_id: token.clone(),
                amount: "11".into(),
            }],
        }];
        assert!(matches!(
            build_transaction_impl(
                &intent,
                &state,
                &db,
                &chain,
                NetworkPrefix::Mainnet,
                &crate::engine::NoopMempoolOverlay::new()
            ),
            Err(WalletAdminError::InsufficientFunds(_))
        ));
        intent.outputs = vec![OutputIntent::Mint {
            address,
            amount: "0".into(),
            name: None,
            description: None,
            decimals: None,
            value: None,
        }];
        assert!(matches!(
            build_transaction_impl(
                &intent,
                &state,
                &db,
                &chain,
                NetworkPrefix::Mainnet,
                &crate::engine::NoopMempoolOverlay::new()
            ),
            Err(WalletAdminError::BadRequest(_))
        ));
        if let OutputIntent::Mint { amount, .. } = &mut intent.outputs[0] {
            *amount = "1".into();
        }
        intent.outputs.push(intent.outputs[0].clone());
        assert!(matches!(
            build_transaction_impl(
                &intent,
                &state,
                &db,
                &chain,
                NetworkPrefix::Mainnet,
                &crate::engine::NoopMempoolOverlay::new()
            ),
            Err(WalletAdminError::BadRequest(_))
        ));
    }

    #[test]
    fn native_selection_constraints_match_build_and_pool_policy() {
        use crate::wallet::{
            tables::WALLET_BOXES,
            types::{BoxProvenance, BoxStatus, WalletBox},
        };
        use ergo_primitives::digest::Digest32;
        use ergo_wallet_protocol::native::dto::{
            BoxSelectRequest, InputSource, SelectTarget, TxIntent,
        };
        use std::collections::{HashMap, HashSet};
        struct Pool {
            outputs: std::sync::Arc<HashMap<Digest32, ergo_ser::ergo_box::ErgoBox>>,
            spent: HashSet<Digest32>,
        }
        impl crate::engine::MempoolOverlay for Pool {
            fn is_spent_by_pool(&self, id: &Digest32) -> bool {
                self.spent.contains(id)
            }
            fn pool_spending_tx(&self, _: &Digest32) -> Option<Digest32> {
                None
            }
            fn pool_outputs(
                &self,
            ) -> std::sync::Arc<HashMap<Digest32, ergo_ser::ergo_box::ErgoBox>> {
                self.outputs.clone()
            }
        }
        let address = test_addr();
        let oracle: serde_json::Value = serde_json::from_str(include_str!(
            "../../../test-vectors/wallet/native_mint_burn_scala.json"
        ))
        .unwrap();
        let input_bytes = hex::decode(oracle["input_hex"].as_str().unwrap()).unwrap();
        let mut reader = ergo_primitives::reader::VlqReader::new(&input_bytes);
        let input = ergo_ser::ergo_box::read_ergo_box(&mut reader).unwrap();
        let input_id = parse_box_id_hex(oracle["input_id"].as_str().unwrap()).unwrap();
        let chain = BurnTestChain {
            reward_id: input_id,
            reward_box: input.clone(),
            rules: ergo_validation::ReemissionRuleInputs {
                check_rules: true,
                emission: None,
                activation_height: 1000,
                reemission_token_id: [0x22; 32],
                pay_to_reemission_tree: hex::decode(PAY2R_HEX).unwrap(),
            },
            tip: 200,
        };
        let mut wallet = crate::state::WalletState::empty(false);
        let public_key =
            ergo_ser::address::decode_p2pk_address(&address, NetworkPrefix::Mainnet).unwrap();
        wallet
            .insert_tracked_pubkey(0, public_key, NetworkPrefix::Mainnet)
            .unwrap();
        wallet.set_change_address(address.clone());
        let state = RwLock::new(wallet);
        let dir = tempfile::tempdir().unwrap();
        let db = redb::Database::create(dir.path().join("wallet.redb")).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut table = write.open_table(WALLET_BOXES).unwrap();
            for (id, value, height, status) in [
                (input_id, 10_000_000, 100, BoxStatus::Confirmed),
                ([2; 32], 20_000_000, 200, BoxStatus::Confirmed),
                ([3; 32], 40_000_000, 100, BoxStatus::Confirmed),
                (
                    [4; 32],
                    60_000_000,
                    100,
                    BoxStatus::Immature { matures_at: 1000 },
                ),
                ([5; 32], 80_000_000, 100, BoxStatus::Confirmed),
            ] {
                let record = WalletBox {
                    box_id: id,
                    creation_tx_id: [0xCD; 32],
                    creation_output_index: 0,
                    creation_height: height,
                    value,
                    assets: vec![],
                    status,
                    provenance: BoxProvenance::Owned,
                };
                table
                    .insert(id, bincode::serialize(&record).unwrap())
                    .unwrap();
            }
        }
        write.commit().unwrap();
        let mut pool_output = input.clone();
        pool_output.candidate.value = 100_000_000;
        let pool_id = Digest32::from_bytes([6; 32]);
        let pool_spent_id = Digest32::from_bytes([7; 32]);
        let mut pool_spent = input.clone();
        pool_spent.candidate.value = 200_000_000;
        let mut external = input;
        external.candidate.value = 300_000_000;
        external.candidate = ergo_ser::ergo_box::ErgoBoxCandidate::new(
            300_000_000,
            ergo_ser::ergo_tree::read_ergo_tree(&mut ergo_primitives::reader::VlqReader::new(&[
                0, 8, 0xd3, 1,
            ]))
            .unwrap(),
            200,
            vec![],
            Default::default(),
        )
        .unwrap();
        let pool = Pool {
            outputs: std::sync::Arc::new(HashMap::from([
                (pool_id, pool_output),
                (pool_spent_id, pool_spent),
                (Digest32::from_bytes([8; 32]), external),
            ])),
            spent: HashSet::from([Digest32::from_bytes([5; 32]), pool_spent_id]),
        };
        let mut intent: TxIntent = serde_json::from_value(serde_json::json!({"outputs":[{
            "type":"payment", "address":address, "value":"2000000"}]}))
        .unwrap();
        // Scala WalletBox.apply(currentHeight) computes currentHeight minus
        // trackedBox.inclusionHeightOpt, including zero at the tip. Source:
        // ergoplatform/ergo v6.0.3, nodeView/wallet/WalletBox.scala.
        for (depth, expected) in [(0, [2; 32]), (1, input_id), (100, input_id), (-1, [6; 32])] {
            let source = InputSource::Auto {
                min_confirmations: depth,
                exclude_box_ids: vec![hex::encode([3; 32])],
            };
            intent.inputs = source.clone();
            let request = BoxSelectRequest {
                target: SelectTarget {
                    nano_erg: "3000000".into(),
                    assets: vec![],
                },
                inputs: source,
                change_address: None,
                allow_reemission_spend: false,
            };
            let selected =
                select_boxes_impl(&request, &state, &db, &chain, NetworkPrefix::Mainnet, &pool)
                    .unwrap();
            let built =
                build_transaction_impl(&intent, &state, &db, &chain, NetworkPrefix::Mainnet, &pool)
                    .unwrap();
            assert_eq!(selected.inputs_selected, built.inputs_selected);
            assert_eq!(built.inputs_selected[0].box_id, hex::encode(expected));
            assert_eq!(selected.change, built.change_outputs[0]);
        }
        intent.inputs = InputSource::Auto {
            min_confirmations: -1,
            exclude_box_ids: vec![hex::encode([3; 32]), hex::encode([6; 32])],
        };
        assert_eq!(
            build_transaction_impl(&intent, &state, &db, &chain, NetworkPrefix::Mainnet, &pool)
                .unwrap()
                .inputs_selected[0]
                .box_id,
            hex::encode([2; 32])
        );
        for depth in [-2, i64::MAX] {
            intent.inputs = InputSource::Auto {
                min_confirmations: depth,
                exclude_box_ids: vec![],
            };
            assert!(build_transaction_impl(
                &intent,
                &state,
                &db,
                &chain,
                NetworkPrefix::Mainnet,
                &pool
            )
            .is_err());
        }
        intent.inputs = InputSource::Auto {
            min_confirmations: 0,
            exclude_box_ids: vec!["invalid".into()],
        };
        assert!(matches!(
            build_transaction_impl(&intent, &state, &db, &chain, NetworkPrefix::Mainnet, &pool),
            Err(WalletAdminError::BadRequest(_))
        ));
        let explicit_order = vec![hex::encode(input_id), hex::encode([2; 32])];
        let selected = select_boxes_impl(
            &BoxSelectRequest {
                target: SelectTarget {
                    nano_erg: "3000000".into(),
                    assets: vec![],
                },
                inputs: InputSource::BoxIds {
                    box_ids: explicit_order.clone(),
                },
                change_address: None,
                allow_reemission_spend: false,
            },
            &state,
            &db,
            &chain,
            NetworkPrefix::Mainnet,
            &pool,
        )
        .unwrap();
        assert_eq!(
            selected
                .inputs_selected
                .iter()
                .map(|input| input.box_id.clone())
                .collect::<Vec<_>>(),
            explicit_order
        );
        intent.inputs = InputSource::BoxIds {
            box_ids: vec![hex::encode(input_id), hex::encode(input_id)],
        };
        assert!(matches!(
            build_transaction_impl(&intent, &state, &db, &chain, NetworkPrefix::Mainnet, &pool),
            Err(WalletAdminError::BadRequest(_))
        ));
        intent.inputs = InputSource::BoxIds {
            box_ids: vec![hex::encode([5; 32])],
        };
        assert!(matches!(
            build_transaction_impl(&intent, &state, &db, &chain, NetworkPrefix::Mainnet, &pool),
            Err(WalletAdminError::BoxNotFound)
        ));
    }

    /// Real mainnet pay-to-reemission contract tree (valid; header byte 0x19).
    const PAY2R_HEX: &str = "193c03040004000e20d3feeffa87f2df63a7a15b4905e618ae3ce4c69a7975f171bd314d0b877927b8d1938cb2e4c6b2a5730000020c4d0e730100017302";
    const REEMISSION_TOKEN: [u8; 32] = [0x11; 32];

    /// A valid mainnet P2PK address derived from the secp256k1 generator pubkey
    /// (used as both change + recipient here).
    fn test_addr() -> String {
        let pk: [u8; 33] =
            hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .unwrap()
                .try_into()
                .unwrap();
        ergo_wallet::address::pubkey_to_p2pk_address(&pk, NetworkPrefix::Mainnet).unwrap()
    }

    struct BurnTestChain {
        reward_id: [u8; 32],
        reward_box: ergo_ser::ergo_box::ErgoBox,
        rules: ergo_validation::ReemissionRuleInputs,
        tip: u32,
    }

    impl WalletChainAccess for BurnTestChain {
        fn wallet_scan_height(&self) -> Result<u32, crate::engine::ChainAccessError> {
            Ok(self.tip)
        }
        fn tip_height(&self) -> Result<u32, crate::engine::ChainAccessError> {
            Ok(self.tip)
        }
        fn is_pruned(&self) -> bool {
            false
        }
        fn read_block_at(
            &self,
            _h: u32,
        ) -> Result<Option<crate::wallet::scan::RescanBlock>, crate::wallet::scan::RescanReadError>
        {
            Ok(None)
        }
        fn reemission_rules(&self) -> Option<&ergo_validation::ReemissionRuleInputs> {
            Some(&self.rules)
        }
        fn build_protocol_params(
            &self,
        ) -> Result<ergo_validation::ProtocolParams, crate::engine::ChainAccessError> {
            Ok(ergo_validation::ProtocolParams::mainnet_default())
        }
        fn lookup_utxo(
            &self,
            box_id: &[u8; 32],
        ) -> Result<Option<ergo_ser::ergo_box::ErgoBox>, crate::engine::ChainAccessError> {
            Ok((box_id == &self.reward_id).then(|| self.reward_box.clone()))
        }
    }

    fn p2pk_tree(addr: &str) -> ergo_ser::ergo_tree::ErgoTree {
        let pk = ergo_ser::address::decode_p2pk_address(addr, NetworkPrefix::Mainnet).unwrap();
        let bytes = ergo_ser::address::build_p2pk_tree_bytes(&pk).unwrap();
        let mut r = ergo_primitives::reader::VlqReader::new(&bytes);
        ergo_ser::ergo_tree::read_ergo_tree(&mut r).unwrap()
    }

    /// Auto selection for ERG plus an NFT held in a minimum-value box takes that
    /// box and the fewest larger boxes, not every box worth more than it (#693).
    /// A payment that needs more than the input cap is a 400, not a 500.
    #[test]
    fn auto_selection_takes_the_token_box_and_caps_inputs() {
        use crate::wallet::{
            tables::WALLET_BOXES,
            types::{BoxProvenance, BoxStatus, WalletBox},
        };
        let addr = test_addr();
        let nft = [0x42; 32];
        let nft_box = [0xAA; 32];
        let chain = BurnTestChain {
            reward_id: nft_box,
            reward_box: ergo_ser::ergo_box::ErgoBox {
                candidate: ergo_ser::ergo_box::ErgoBoxCandidate::new(
                    1_000_000,
                    p2pk_tree(&addr),
                    100,
                    vec![],
                    Default::default(),
                )
                .unwrap(),
                transaction_id: ergo_primitives::digest::ModifierId::from(
                    ergo_primitives::digest::Digest32::from_bytes([0xCD; 32]),
                ),
                index: 0,
            },
            rules: ergo_validation::ReemissionRuleInputs {
                check_rules: true,
                emission: None,
                activation_height: 1000,
                reemission_token_id: REEMISSION_TOKEN,
                pay_to_reemission_tree: hex::decode(PAY2R_HEX).unwrap(),
            },
            tip: 200,
        };
        let mut wallet = crate::state::WalletState::empty(false);
        wallet.set_change_address(addr.clone());
        let state = RwLock::new(wallet);

        // 1,000 boxes of 0.01 ERG and the NFT in a 0.001 ERG box.
        let dir = tempfile::tempdir().unwrap();
        let db = redb::Database::create(dir.path().join("wallet.redb")).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut table = write.open_table(WALLET_BOXES).unwrap();
            let boxes = (1..=1_000u32)
                .map(|n| {
                    let mut box_id = [0; 32];
                    box_id[..4].copy_from_slice(&n.to_be_bytes());
                    (box_id, 10_000_000, vec![])
                })
                .chain([(nft_box, 1_000_000, vec![(nft, 1)])]);
            for (box_id, value, assets) in boxes {
                let wb = WalletBox {
                    box_id,
                    creation_tx_id: [0xCD; 32],
                    creation_output_index: 0,
                    creation_height: 100,
                    value,
                    assets,
                    status: BoxStatus::Confirmed,
                    provenance: BoxProvenance::Owned,
                };
                table
                    .insert(box_id, bincode::serialize(&wb).unwrap())
                    .unwrap();
            }
        }
        write.commit().unwrap();

        let pay = |value| {
            build_unsigned_tx(
                &[PaymentRequestDto {
                    address: addr.clone(),
                    value,
                    assets: vec![ergo_wallet_protocol::scala::sending::AssetDto {
                        token_id: hex::encode(nft),
                        amount: 1,
                    }],
                    registers: None,
                }],
                None,
                None,
                None,
                None,
                &state,
                &db,
                &chain,
                NetworkPrefix::Mainnet,
            )
        };

        // 0.5 ERG + 0.001 fee: the NFT box and 50 boxes, with no change.
        let built = pay(500_000_000).unwrap();
        assert_eq!(built.selected[0].box_id, nft_box);
        assert_eq!(built.selected.len(), 51);
        assert!(built.change_outputs.is_empty());

        // 2 ERG would take the NFT box and 200 more.
        match pay(2_000_000_000).err() {
            Some(WalletAdminError::BadRequest(detail)) => {
                assert!(detail.contains("within 100 inputs"), "{detail}")
            }
            other => panic!("expected bad_request, got {other:?}"),
        }
    }

    /// ORACLE: an explicit-input spend of a reward box (value <= floor, carrying
    /// the re-emission token) at a height past activation must BURN the token (no
    /// output keeps it) and pay exactly `to_burn` nanoErg to the pay-to-reemission
    /// contract — the structure the consensus validator requires.
    #[test]
    fn explicit_input_reward_box_spend_burns_and_pays_reemission() {
        let addr = test_addr();
        let reward_id = [0xAA; 32];
        let reward_box = ergo_ser::ergo_box::ErgoBox {
            candidate: ergo_ser::ergo_box::ErgoBoxCandidate::new(
                15_000_000_000, // 15 ERG, <= 100k ERG floor → reward box
                p2pk_tree(&addr),
                100,
                vec![ergo_ser::token::Token {
                    token_id: ergo_primitives::digest::Digest32::from_bytes(REEMISSION_TOKEN),
                    amount: 12_000_000_000, // 12e9 re-emission tokens → to_burn = 12e9 nanoErg
                }],
                ergo_ser::register::AdditionalRegisters::empty(),
            )
            .unwrap(),
            transaction_id: ergo_primitives::digest::ModifierId::from(
                ergo_primitives::digest::Digest32::from_bytes([0xBB; 32]),
            ),
            index: 0,
        };
        let pay2r_tree = hex::decode(PAY2R_HEX).unwrap();
        let chain = BurnTestChain {
            reward_id,
            reward_box,
            rules: ergo_validation::ReemissionRuleInputs {
                check_rules: true,
                emission: None,
                activation_height: 100,
                reemission_token_id: REEMISSION_TOKEN,
                pay_to_reemission_tree: pay2r_tree.clone(),
            },
            tip: 200, // candidate height 201 > activation 100 → burn triggers
        };

        let mut ws = crate::state::WalletState::empty(false);
        ws.set_change_address(addr.clone());
        let state = RwLock::new(ws);

        let dir = tempfile::tempdir().unwrap();
        let db = redb::Database::create(dir.path().join("w.redb")).unwrap();

        let requests = vec![PaymentRequestDto {
            address: addr.clone(),
            value: 1_000_000_000,
            ..Default::default()
        }];
        let override_inputs = vec![hex::encode(reward_id)];

        let bytes = build_unsigned_tx(
            &requests,
            Some(&override_inputs),
            None,
            None,
            None, // change_address_override
            &state,
            &db,
            &chain,
            NetworkPrefix::Mainnet,
        )
        .expect("burn-aware build of a reward-box spend must succeed")
        .bytes;

        let mut r = ergo_primitives::reader::VlqReader::new(&bytes);
        let utx = ergo_ser::transaction::read_unsigned_transaction(&mut r).unwrap();

        // (a) NO output keeps the re-emission token (it must be burned).
        for out in &utx.output_candidates {
            assert!(
                !out.tokens
                    .iter()
                    .any(|t| t.token_id.as_bytes() == &REEMISSION_TOKEN),
                "no output may keep the re-emission token",
            );
        }

        // (b) Exactly `to_burn` (12e9) nanoErg goes to the pay-to-reemission tree.
        let pay2r_header = pay2r_tree.first().copied();
        let pay2r_parsed = {
            let mut pr = ergo_primitives::reader::VlqReader::new(&pay2r_tree);
            ergo_ser::ergo_tree::read_ergo_tree(&mut pr).unwrap()
        };
        let paid: u64 = utx
            .output_candidates
            .iter()
            .filter(|o| {
                o.ergo_tree_bytes().first().copied() == pay2r_header
                    && *o.ergo_tree() == pay2r_parsed
            })
            .map(|o| o.value)
            .sum();
        assert_eq!(
            paid, 12_000_000_000,
            "must pay exactly to_burn nanoErg to pay-to-reemission",
        );

        // (c) the explicit branch funds the burn from CHANGE ONLY — the
        // requested fee is preserved (NOT shaved), matching the auto branch.
        let fee_tree_bytes = ergo_validation::fee::MAINNET_FEE_PROPOSITION_BYTES;
        let fee_paid: u64 = utx
            .output_candidates
            .iter()
            .filter(|o| o.ergo_tree_bytes() == fee_tree_bytes)
            .map(|o| o.value)
            .sum();
        assert_eq!(
            fee_paid, MIN_FEE,
            "the miner fee must be preserved (burn funded from change, not fee)",
        );
    }

    struct NoBlocksChain;
    impl WalletChainAccess for NoBlocksChain {
        fn wallet_scan_height(&self) -> Result<u32, crate::engine::ChainAccessError> {
            Ok(0)
        }
        fn tip_height(&self) -> Result<u32, crate::engine::ChainAccessError> {
            Ok(0)
        }
        fn is_pruned(&self) -> bool {
            false
        }
        fn read_block_at(
            &self,
            _h: u32,
        ) -> Result<Option<crate::wallet::scan::RescanBlock>, crate::wallet::scan::RescanReadError>
        {
            Ok(None)
        }
    }

    /// A `boxIds` input source listing the same id twice must be rejected as
    /// a client error, not silently collapsed into "spend it once" by the
    /// dedup `HashSet` — matches `build_unsigned_tx`'s explicit-input path,
    /// which would instead double-count the same box's value.
    #[test]
    fn select_boxes_rejects_duplicate_box_id_in_boxids_source() {
        use ergo_wallet_protocol::native::dto as ndto;

        let ws = crate::state::WalletState::empty(false);
        let state = RwLock::new(ws);
        let dir = tempfile::tempdir().unwrap();
        let db = redb::Database::create(dir.path().join("w.redb")).unwrap();
        let chain = NoBlocksChain;

        let dup_id = hex::encode([0x42u8; 32]);
        let req = ndto::BoxSelectRequest {
            target: ndto::SelectTarget {
                nano_erg: "1000000".to_string(),
                assets: vec![],
            },
            inputs: ndto::InputSource::BoxIds {
                box_ids: vec![dup_id.clone(), dup_id],
            },
            change_address: None,
            allow_reemission_spend: false,
        };

        let err = select_boxes_impl(
            &req,
            &state,
            &db,
            &chain,
            NetworkPrefix::Mainnet,
            &crate::engine::NoopMempoolOverlay::new(),
        )
        .expect_err("duplicate box id must be rejected");
        assert!(
            matches!(err, WalletAdminError::BadRequest(_)),
            "expected BadRequest, got {err:?}",
        );
    }
    enum LookupOutcome {
        Absent,
        ReadFailure,
    }

    struct LookupOutcomeChain {
        tip: u32,
        outcome: LookupOutcome,
    }

    impl WalletChainAccess for LookupOutcomeChain {
        fn wallet_scan_height(&self) -> Result<u32, crate::engine::ChainAccessError> {
            Ok(self.tip)
        }

        fn tip_height(&self) -> Result<u32, crate::engine::ChainAccessError> {
            Ok(self.tip)
        }

        fn is_pruned(&self) -> bool {
            false
        }

        fn read_block_at(
            &self,
            _h: u32,
        ) -> Result<Option<crate::wallet::scan::RescanBlock>, crate::wallet::scan::RescanReadError>
        {
            Ok(None)
        }

        fn lookup_utxo(
            &self,
            _box_id: &[u8; 32],
        ) -> Result<Option<ergo_ser::ergo_box::ErgoBox>, crate::engine::ChainAccessError> {
            match self.outcome {
                LookupOutcome::Absent => Ok(None),
                LookupOutcome::ReadFailure => Err(crate::engine::ChainAccessError::State(
                    "injected UTXO read failure".to_string(),
                )),
            }
        }
    }

    #[test]
    fn explicit_input_distinguishes_absent_box_from_lookup_failure() {
        let addr = test_addr();
        let mut wallet_state = crate::state::WalletState::empty(false);
        wallet_state.set_change_address(addr.clone());
        let state = RwLock::new(wallet_state);
        let dir = tempfile::tempdir().unwrap();
        let db = redb::Database::create(dir.path().join("w.redb")).unwrap();
        let requests = vec![PaymentRequestDto {
            address: addr,
            value: 1_000_000,
            ..Default::default()
        }];
        let inputs = vec![hex::encode([0x42; 32])];

        let absent = build_unsigned_tx(
            &requests,
            Some(&inputs),
            None,
            None,
            None,
            &state,
            &db,
            &LookupOutcomeChain {
                tip: 10,
                outcome: LookupOutcome::Absent,
            },
            NetworkPrefix::Mainnet,
        );
        assert!(matches!(absent, Err(WalletAdminError::BoxNotFound)));

        let failed = build_unsigned_tx(
            &requests,
            Some(&inputs),
            None,
            None,
            None,
            &state,
            &db,
            &LookupOutcomeChain {
                tip: 10,
                outcome: LookupOutcome::ReadFailure,
            },
            NetworkPrefix::Mainnet,
        );
        assert!(matches!(
            failed,
            Err(WalletAdminError::Internal(detail)) if detail.contains("injected UTXO read failure")
        ));
    }

    /// 0-conf chaining: a caller-named input may be an unconfirmed output of a
    /// pending transaction when it pays a tracked tree and nothing in the pool
    /// spends it. Confirmed inputs and calls without a pool snapshot are
    /// unchanged.
    mod zero_conf {
        use super::*;
        use crate::engine::mempool::MempoolBoxSnapshot;
        use ergo_primitives::digest::Digest32;
        use std::collections::{HashMap, HashSet};

        const CONFIRMED: [u8; 32] = [0xAA; 32];
        const CHANGE: [u8; 32] = [0x61; 32];
        const SPENT: [u8; 32] = [0x62; 32];
        const FOREIGN: [u8; 32] = [0x63; 32];

        fn boxed(value: u64, tree: ergo_ser::ergo_tree::ErgoTree, tx: u8) -> ErgoBox {
            ErgoBox::new(
                ergo_ser::ergo_box::ErgoBoxCandidate::new(
                    value,
                    tree,
                    150,
                    vec![],
                    ergo_ser::register::AdditionalRegisters::empty(),
                )
                .unwrap(),
                ergo_primitives::digest::ModifierId::from_bytes([tx; 32]),
                0,
            )
        }

        use ergo_ser::ergo_box::ErgoBox;

        fn untracked_tree() -> ergo_ser::ergo_tree::ErgoTree {
            ergo_ser::ergo_tree::read_ergo_tree(&mut ergo_primitives::reader::VlqReader::new(&[
                0, 8, 0xd3, 1,
            ]))
            .unwrap()
        }

        struct Fixture {
            chain: BurnTestChain,
            state: RwLock<crate::state::WalletState>,
            _dir: tempfile::TempDir,
            db: redb::Database,
            pool: MempoolBoxSnapshot,
        }

        fn fixture() -> Fixture {
            let addr = test_addr();
            let chain = BurnTestChain {
                reward_id: CONFIRMED,
                reward_box: boxed(50_000_000, p2pk_tree(&addr), 0xC0),
                rules: ergo_validation::ReemissionRuleInputs {
                    check_rules: false,
                    emission: None,
                    activation_height: u32::MAX,
                    reemission_token_id: REEMISSION_TOKEN,
                    pay_to_reemission_tree: hex::decode(PAY2R_HEX).unwrap(),
                },
                tip: 200,
            };
            let mut wallet = crate::state::WalletState::empty(false);
            let pk = ergo_ser::address::decode_p2pk_address(&addr, NetworkPrefix::Mainnet).unwrap();
            wallet
                .insert_tracked_pubkey(0, pk, NetworkPrefix::Mainnet)
                .unwrap();
            wallet.set_change_address(addr.clone());
            let dir = tempfile::tempdir().unwrap();
            let db = redb::Database::create(dir.path().join("w.redb")).unwrap();
            let write = db.begin_write().unwrap();
            write
                .open_table(crate::wallet::tables::WALLET_BOXES)
                .unwrap();
            write.commit().unwrap();
            let pool = MempoolBoxSnapshot {
                outputs: std::sync::Arc::new(HashMap::from([
                    // The change of the wallet's own just-sent transaction.
                    (
                        Digest32::from_bytes(CHANGE),
                        boxed(40_000_000, p2pk_tree(&addr), 0xC1),
                    ),
                    // Wallet change that another pending transaction already spends.
                    (
                        Digest32::from_bytes(SPENT),
                        boxed(40_000_000, p2pk_tree(&addr), 0xC2),
                    ),
                    // A pending output paying a script the wallet does not track.
                    (
                        Digest32::from_bytes(FOREIGN),
                        boxed(40_000_000, untracked_tree(), 0xC3),
                    ),
                ])),
                spent_box_ids: HashSet::from([Digest32::from_bytes(SPENT)]),
                complete: true,
            };
            Fixture {
                chain,
                state: RwLock::new(wallet),
                _dir: dir,
                db,
                pool,
            }
        }

        fn build(
            f: &Fixture,
            input: [u8; 32],
            pool: Option<MempoolBoxSnapshot>,
        ) -> Result<BuiltTx, WalletAdminError> {
            let requests = vec![PaymentRequestDto {
                address: test_addr(),
                value: 10_000_000,
                ..Default::default()
            }];
            build_unsigned_tx_with_pool(
                &requests,
                Some(&[hex::encode(input)]),
                None,
                None,
                None,
                &f.state,
                &f.db,
                &f.chain,
                NetworkPrefix::Mainnet,
                pool,
                &crate::engine::NoopMempoolOverlay::new(),
            )
        }

        fn input_ids(built: &BuiltTx) -> Vec<[u8; 32]> {
            let tx = ergo_ser::transaction::read_unsigned_transaction(
                &mut ergo_primitives::reader::VlqReader::new(&built.bytes),
            )
            .unwrap();
            tx.inputs.iter().map(|i| *i.box_id.as_bytes()).collect()
        }

        #[test]
        fn a_named_input_chains_off_the_wallets_own_unconfirmed_change() {
            let f = fixture();
            let built = build(&f, CHANGE, Some(f.pool.clone())).unwrap();
            assert_eq!(input_ids(&built), vec![CHANGE]);
            // Without a pool snapshot (every other caller) it is not found, as before.
            assert!(matches!(
                build(&f, CHANGE, None),
                Err(WalletAdminError::BoxNotFound)
            ));
        }

        #[test]
        fn an_unconfirmed_box_already_spent_in_the_pool_is_refused() {
            let f = fixture();
            assert!(matches!(
                build(&f, SPENT, Some(f.pool.clone())),
                Err(WalletAdminError::BadRequest(m)) if m.contains("already spent by a pending transaction")
            ));
        }

        #[test]
        fn an_unconfirmed_box_of_an_untracked_script_is_refused() {
            let f = fixture();
            assert!(matches!(
                build(&f, FOREIGN, Some(f.pool.clone())),
                Err(WalletAdminError::BadRequest(m)) if m.contains("does not track")
            ));
        }

        #[test]
        fn confirmed_and_unknown_inputs_behave_as_before() {
            let f = fixture();
            let with_pool = build(&f, CONFIRMED, Some(f.pool.clone())).unwrap();
            let without = build(&f, CONFIRMED, None).unwrap();
            assert_eq!(with_pool.bytes, without.bytes);
            assert_eq!(input_ids(&with_pool), vec![CONFIRMED]);
            assert!(matches!(
                build(&f, [0x99; 32], Some(f.pool.clone())),
                Err(WalletAdminError::BoxNotFound)
            ));
        }

        /// Give the wallet confirmed boxes of these values, ids `[1; 32]` on.
        fn add_confirmed(f: &Fixture, values: &[u64]) {
            use crate::wallet::types::{BoxProvenance, BoxStatus, WalletBox};
            let write = f.db.begin_write().unwrap();
            for (index, value) in values.iter().enumerate() {
                let box_id = [index as u8 + 1; 32];
                let record = WalletBox {
                    box_id,
                    creation_tx_id: [0xCD; 32],
                    creation_output_index: 0,
                    creation_height: 100,
                    value: *value,
                    assets: vec![],
                    status: BoxStatus::Confirmed,
                    provenance: BoxProvenance::Owned,
                };
                write
                    .open_table(crate::wallet::tables::WALLET_BOXES)
                    .unwrap()
                    .insert(box_id, bincode::serialize(&record).unwrap())
                    .unwrap();
            }
            write.commit().unwrap();
        }

        fn pay(
            f: &Fixture,
            request: PaymentRequestDto,
            inputs: Option<&[String]>,
            mempool: &dyn crate::engine::MempoolOverlay,
        ) -> Result<BuiltTx, WalletAdminError> {
            build_unsigned_tx_with_pool(
                &[request],
                inputs,
                None,
                None,
                None,
                &f.state,
                &f.db,
                &f.chain,
                NetworkPrefix::Mainnet,
                inputs.map(|_| f.pool.clone()),
                mempool,
            )
        }

        struct Spends(HashSet<Digest32>);
        impl crate::engine::MempoolOverlay for Spends {
            fn is_spent_by_pool(&self, id: &Digest32) -> bool {
                self.0.contains(id)
            }
            fn pool_spending_tx(&self, _: &Digest32) -> Option<Digest32> {
                None
            }
            fn pool_outputs(&self) -> std::sync::Arc<HashMap<Digest32, ErgoBox>> {
                std::sync::Arc::default()
            }
        }

        /// A second payment sent while the first is unconfirmed spends other
        /// boxes, so neither replaces the other in the pool.
        #[test]
        fn automatic_selection_leaves_boxes_of_pending_transactions_alone() {
            let f = fixture();
            add_confirmed(&f, &[50_000_000, 30_000_000]);
            let request = || PaymentRequestDto {
                address: test_addr(),
                value: 10_000_000,
                ..Default::default()
            };
            let spends =
                |ids: &[u8]| Spends(ids.iter().map(|i| Digest32::from_bytes([*i; 32])).collect());
            let first = pay(&f, request(), None, &spends(&[])).unwrap();
            assert_eq!(input_ids(&first), vec![[1; 32]]);
            let second = pay(&f, request(), None, &spends(&[1])).unwrap();
            assert_eq!(input_ids(&second), vec![[2; 32]]);
            // Nothing free is left: a shortfall that says what it waits for.
            match pay(&f, request(), None, &spends(&[1, 2])) {
                Err(WalletAdminError::InsufficientFunds(m)) => {
                    assert!(m.contains("80000000 nanoErg are spent by pending"), "{m}");
                }
                other => panic!("expected a shortfall, got {:?}", other.map(|b| b.bytes)),
            }
        }

        /// The registers of a node-compatible payment reach the payment box,
        /// and only that one; malformed ones refuse the request.
        #[test]
        fn a_payment_carries_the_registers_it_asks_for() {
            let f = fixture();
            add_confirmed(&f, &[50_000_000]);
            let request = |register: &str| PaymentRequestDto {
                address: test_addr(),
                value: 10_000_000,
                registers: Some(BTreeMap::from([(register.to_owned(), "0402".to_owned())])),
                ..Default::default()
            };
            let mempool = crate::engine::NoopMempoolOverlay::new();
            for inputs in [None, Some([hex::encode(CONFIRMED)])] {
                let inputs = inputs.as_ref().map(|ids| ids.as_slice());
                let built = pay(&f, request("R4"), inputs, &mempool).unwrap();
                let tx = ergo_ser::transaction::read_unsigned_transaction(
                    &mut ergo_primitives::reader::VlqReader::new(&built.bytes),
                )
                .unwrap();
                let registers: Vec<_> = tx
                    .output_candidates
                    .iter()
                    .map(|output| hex::encode(output.register_bytes()))
                    .collect();
                assert_eq!(registers, ["010402", "00", "00"]);
                assert!(matches!(
                    pay(&f, request("R5"), inputs, &mempool),
                    Err(WalletAdminError::BadRequest(_))
                ));
            }
        }

        /// A named input found nowhere says when the pool listing is
        /// incomplete; confirmed and listed pool boxes resolve as before.
        #[test]
        fn a_missing_named_input_notes_an_incomplete_pool_listing() {
            use ergo_wallet_protocol::native::dto::InputSource;
            let f = fixture();
            let mut partial = f.pool.clone();
            partial.complete = false;
            assert!(matches!(
                build(&f, [0x99; 32], Some(partial.clone())),
                Err(WalletAdminError::BoxNotFoundIncompletePool)
            ));
            assert_eq!(
                input_ids(&build(&f, CHANGE, Some(partial.clone())).unwrap()),
                vec![CHANGE]
            );
            assert_eq!(
                input_ids(&build(&f, CONFIRMED, Some(partial.clone())).unwrap()),
                vec![CONFIRMED]
            );

            let named = InputSource::BoxIds {
                box_ids: vec![hex::encode([0x99; 32])],
            };
            for (pool, complete) in [(f.pool.clone(), true), (partial, false)] {
                let error = selection_candidates(&named, &f.state, &f.db, &f.chain, &Pool(pool))
                    .err()
                    .unwrap();
                if complete {
                    assert!(matches!(error, WalletAdminError::BoxNotFound), "{error}");
                } else {
                    assert!(
                        matches!(error, WalletAdminError::BoxNotFoundIncompletePool),
                        "{error}"
                    );
                }
            }

            // A confirmed wallet box that a listed pool transaction spends is
            // not found for that reason, not because the listing is partial.
            {
                use crate::wallet::types::{BoxProvenance, BoxStatus, WalletBox};
                let write = f.db.begin_write().unwrap();
                {
                    let mut table = write
                        .open_table(crate::wallet::tables::WALLET_BOXES)
                        .unwrap();
                    let row = WalletBox {
                        box_id: CONFIRMED,
                        creation_tx_id: [0xCD; 32],
                        creation_output_index: 0,
                        creation_height: 100,
                        value: 50_000_000,
                        assets: vec![],
                        status: BoxStatus::Confirmed,
                        provenance: BoxProvenance::Owned,
                    };
                    table
                        .insert(CONFIRMED, bincode::serialize(&row).unwrap())
                        .unwrap();
                }
                write.commit().unwrap();
            }
            let mut spends_confirmed = f.pool.clone();
            spends_confirmed.complete = false;
            spends_confirmed
                .spent_box_ids
                .insert(Digest32::from_bytes(CONFIRMED));
            let named = InputSource::BoxIds {
                box_ids: vec![hex::encode(CONFIRMED)],
            };
            let error =
                selection_candidates(&named, &f.state, &f.db, &f.chain, &Pool(spends_confirmed))
                    .err()
                    .unwrap();
            assert!(matches!(error, WalletAdminError::BoxNotFound), "{error}");
        }

        struct Pool(MempoolBoxSnapshot);
        impl crate::engine::MempoolOverlay for Pool {
            fn is_spent_by_pool(&self, id: &Digest32) -> bool {
                self.0.spent_box_ids.contains(id)
            }
            fn pool_spending_tx(&self, _: &Digest32) -> Option<Digest32> {
                None
            }
            fn pool_outputs(&self) -> std::sync::Arc<HashMap<Digest32, ErgoBox>> {
                self.0.outputs.clone()
            }
            fn box_snapshot(&self, _: &[Digest32]) -> MempoolBoxSnapshot {
                self.0.clone()
            }
        }

        #[test]
        fn native_box_ids_name_unconfirmed_wallet_outputs_but_auto_needs_minus_one() {
            use ergo_wallet_protocol::native::dto::InputSource;
            let f = fixture();
            let pool = Pool(f.pool.clone());
            let named = |id: [u8; 32]| InputSource::BoxIds {
                box_ids: vec![hex::encode(id)],
            };
            let (selected, _) =
                selection_candidates(&named(CHANGE), &f.state, &f.db, &f.chain, &pool).unwrap();
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].box_id, CHANGE);
            assert_eq!(selected[0].value, 40_000_000);
            assert!(matches!(
                selection_candidates(&named(SPENT), &f.state, &f.db, &f.chain, &pool),
                Err(WalletAdminError::BadRequest(m)) if m.contains("already spent")
            ));
            assert!(matches!(
                selection_candidates(&named(FOREIGN), &f.state, &f.db, &f.chain, &pool),
                Err(WalletAdminError::BadRequest(m)) if m.contains("does not track")
            ));
            // Auto-selection is unchanged: pool outputs only with minConfirmations -1.
            for (depth, includes_change) in [(0, false), (-1, true)] {
                let auto = InputSource::Auto {
                    min_confirmations: depth,
                    exclude_box_ids: vec![],
                };
                let (candidates, _) =
                    selection_candidates(&auto, &f.state, &f.db, &f.chain, &pool).unwrap();
                assert_eq!(
                    candidates.iter().any(|c| c.box_id == CHANGE),
                    includes_change,
                    "minConfirmations {depth}"
                );
                assert!(!candidates
                    .iter()
                    .any(|c| c.box_id == SPENT || c.box_id == FOREIGN));
            }
        }
    }
}
