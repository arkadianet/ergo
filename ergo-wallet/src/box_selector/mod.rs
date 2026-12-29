//! Box selection: choose UTXO subset that funds a payment.
//!
//! Two implementations per Scala:
//! - DefaultBoxSelector: needed-token boxes first, then greedy by value DESC
//!   (default)
//! - ReplaceCompactCollectBoxSelector: compaction-aware (currently delegates
//!   to DefaultBoxSelector; full compaction optimization not yet implemented)

use crate::error::WalletError;
use std::collections::BTreeMap;

/// Most boxes one selection may spend. Every input adds the `inputCost`
/// parameter (2,000 on mainnet) to a transaction's cost before any script
/// runs, so a few thousand inputs exceed the block cost limit (about 8
/// million) and the transaction cannot be signed. 100 P2PK inputs come to
/// about 10 KB against the 98 KB mempool size limit; the reward sweep uses
/// the same cap.
pub const MAX_SELECTED_INPUTS: usize = 100;

/// What the selector must cover.
#[derive(Debug, Clone)]
pub struct SelectionTarget {
    /// Required ERG (nanoERG) including fee + outputs.
    pub erg_amount: u64,
    /// Token id → required amount.
    pub tokens: BTreeMap<[u8; 32], u64>,
    /// Minimum change box ERG if any (typically the network's minBoxValue).
    /// Prefer additional boxes when change is below this amount. If every
    /// candidate still leaves dust, return the funded selection and let the
    /// transaction builder decide whether that change can become a box or fee.
    pub min_change_value: u64,
}

/// Selection-time summary of a wallet box. Built from WALLET_BOXES rows
/// (which store value + tokens; see ergo-state's WalletBox). The selector
/// does not need full ErgoTree bytes — only value + tokens. Full ErgoBox
/// data is fetched via `WalletChainAccess::lookup_utxo` at the
/// engine boundary.
#[derive(Debug, Clone)]
pub struct BoxSummary {
    pub box_id: [u8; 32],
    pub value: u64,
    pub tokens: BTreeMap<[u8; 32], u64>,
}

impl BoxSummary {
    /// Summary of a box from its token entries. A box may list one token in
    /// several entries; the summary holds their sum.
    pub fn new(
        box_id: [u8; 32],
        value: u64,
        token_entries: impl IntoIterator<Item = ([u8; 32], u64)>,
    ) -> Result<Self, WalletError> {
        Ok(Self {
            box_id,
            value,
            tokens: sum_token_entries(token_entries)?,
        })
    }
}

/// Total amount per token id. Token lists may repeat an id, and block rules
/// count the sum, so a list must never be collected into a map directly: that
/// keeps only the last entry.
pub fn sum_token_entries(
    entries: impl IntoIterator<Item = ([u8; 32], u64)>,
) -> Result<BTreeMap<[u8; 32], u64>, WalletError> {
    let mut totals: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    for (id, amount) in entries {
        let total = totals.entry(id).or_insert(0);
        *total = total.checked_add(amount).ok_or_else(|| {
            WalletError::TxBuild(format!("total of token {} exceeds u64", hex::encode(id)))
        })?;
    }
    Ok(totals)
}

/// What the selector returns: selected box ids + change metadata.
/// Caller fetches full ErgoBox bytes via `WalletChainAccess::lookup_utxo`
/// post-selection.
#[derive(Debug, Clone)]
pub struct SelectionResult {
    /// Box ids to spend, in selector-preferred order.
    pub selected_ids: Vec<[u8; 32]>,
    /// Change tokens (input tokens − target tokens). Empty when no surplus.
    pub change_tokens: BTreeMap<[u8; 32], u64>,
    /// Change ERG (total input ERG − target ERG). Zero on exact match.
    pub change_erg: u64,
}

/// Selects a subset of wallet boxes that covers a payment target.
pub trait BoxSelector {
    /// `candidates` is a SUMMARY view: `(box_id, value, tokens)` tuples from
    /// WALLET_BOXES (the wallet's tracked-set). Returns selected box ids and
    /// change amounts on success, or `WalletError::BoxSelection` if no valid
    /// selection exists (insufficient funds, missing token, duplicate candidate
    /// ids, or an unrepresentable selected ERG/token total), or
    /// `WalletError::InputLimit` if the candidates fund the target but no
    /// selection within [`MAX_SELECTED_INPUTS`] boxes was found.
    fn select(
        &self,
        candidates: &[BoxSummary],
        target: &SelectionTarget,
    ) -> Result<SelectionResult, WalletError>;
}

pub mod default;
pub mod replace_compact;
