//! OpenAPI mirrors of the portable, versioned spending wire contract.

use utoipa::ToSchema;

use super::{WalletChainBlock, WalletChainHeader, WalletChainTip};

#[derive(ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletChainBlockAtResponse {
    pub tip: WalletChainTip,
    pub block: WalletChainBlock,
}

#[derive(ToSchema)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum WalletChainAdmissionResponse {
    Accepted {
        #[schema(rename = "txId")]
        tx_id: String,
    },
    Duplicate {
        #[schema(rename = "txId")]
        tx_id: String,
    },
    Rejected {
        reason: String,
        detail: Option<String>,
    },
}

#[derive(ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletSpendingParameters {
    pub missing_core_parameters: u16,
    pub epoch_start_height: u32,
    pub block_version: u8,
    pub storage_fee_factor: i32,
    pub min_value_per_byte: i32,
    pub max_block_size: i32,
    pub max_block_cost: i32,
    pub token_access_cost: i32,
    pub input_cost: i32,
    pub data_input_cost: i32,
    pub output_cost: i32,
    pub subblocks_per_block: Option<i32>,
    pub extra: Vec<(u8, i32)>,
    pub proposed_update: String,
    pub activated_update: String,
    pub announced_settings: Option<String>,
}

#[derive(ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletSpendingPreHeader {
    pub version: u8,
    pub parent_id: String,
    pub height: u32,
    pub timestamp: u64,
    pub n_bits: u32,
    pub votes: [u8; 3],
    pub miner_pubkey: String,
}

#[derive(ToSchema)]
#[serde(rename_all = "camelCase")]
pub enum WalletSpendingPreHeaderSource {
    SyntheticCommittedTip,
}

#[derive(ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletSpendingMonetaryParameters {
    pub fixed_rate: u64,
    pub fixed_rate_period: u32,
    pub epoch_length: u32,
    pub one_epoch_reduction: u64,
    pub founders_initial_reward: u64,
    pub miner_reward_delay: u32,
}

#[derive(ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletSpendingEmissionRules {
    pub monetary: WalletSpendingMonetaryParameters,
    pub emission_nft_id: String,
    pub emission_tree: String,
}

#[derive(ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletSpendingReemissionRules {
    pub check_rules: bool,
    pub emission: Option<WalletSpendingEmissionRules>,
    pub activation_height: u32,
    pub reemission_token_id: String,
    pub pay_to_reemission_tree: String,
}

#[derive(ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletSpendingContext {
    pub version: u16,
    pub network: String,
    pub tip: WalletChainTip,
    pub headers: Vec<WalletChainHeader>,
    pub pre_header: WalletSpendingPreHeader,
    pub pre_header_source: WalletSpendingPreHeaderSource,
    pub previous_state_digest: String,
    pub parameters: WalletSpendingParameters,
    pub validation_settings: String,
    pub reemission: Option<WalletSpendingReemissionRules>,
    pub pruned: bool,
    pub minimum_history_height: Option<u32>,
    pub min_relay_fee_nano_erg: u64,
    pub max_tx_size_bytes: u32,
    pub mempool_sequence: u64,
    /// Pool transactions in the node's own encoding, in pool priority order.
    pub mempool_transactions: Vec<String>,
    /// Present and `false` only when the pool did not fit the wire budget and
    /// `mempoolTransactions` lists only the transactions relevant to a
    /// `POST` request. Omitted when the whole pool is listed.
    #[serde(default)]
    #[schema(default = true)]
    pub mempool_complete: bool,
    pub private_mining_configured: bool,
    pub private_queue_revision: Option<u64>,
    pub private_reserved_inputs: Vec<String>,
}

/// What the caller tracks, so a node whose pool does not fit the wire budget
/// can list the pool transactions that concern it. The body is limited to
/// 4 MiB and must arrive within 10 seconds. A pool that fits is listed whole
/// whatever the request names. Otherwise every pool spend of a box in
/// `relevantBoxIds`, and of a pool output to a tree in `relevantTrees`, is
/// listed with its relevant parents in the pool, or the context is
/// unavailable. Matches of the scan fields, and other pool outputs to the
/// trees, follow in pool priority order: connected pool transactions relevant
/// to the request are listed as a whole group, or left out together when the
/// group does not fit.
#[derive(ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WalletSpendingContextRequest {
    /// The caller's own unspent box ids, as 64 lowercase hex characters each.
    #[serde(default)]
    #[schema(pattern = "^[0-9a-f]{64}$", min_length = 64, max_length = 64)]
    pub relevant_box_ids: Vec<String>,
    /// Serialized ErgoTree bytes the caller's own outputs pay to, as
    /// lowercase hex, 1 to 4096 bytes each.
    #[serde(default)]
    #[schema(pattern = "^([0-9a-f]{2})+$", min_length = 2, max_length = 8192)]
    pub relevant_trees: Vec<String>,
    /// Unspent box ids the caller's scans track, as 64 lowercase hex
    /// characters each.
    #[serde(default)]
    #[schema(pattern = "^[0-9a-f]{64}$", min_length = 64, max_length = 64)]
    pub relevant_scan_box_ids: Vec<String>,
    /// Serialized ErgoTree bytes the caller's scans match, as lowercase hex,
    /// 1 to 4096 bytes each.
    #[serde(default)]
    #[schema(pattern = "^([0-9a-f]{2})+$", min_length = 2, max_length = 8192)]
    pub relevant_scan_trees: Vec<String>,
}
