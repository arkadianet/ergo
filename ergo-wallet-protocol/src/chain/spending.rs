//! Versioned inputs for an owned, operation-scoped wallet signing context.
//!
//! Headers carry their original consensus bytes; mempool transactions carry
//! the node's own encoding of each pool transaction. Adopted settings use the
//! consensus validation-settings codec; parameter fields are explicit, rather
//! than exposing the node's internal database codec.

use serde::{Deserialize, Serialize};

use super::{validate_hex_bytes, validate_id32, ChainBlock, ChainHeader, ChainTip};

pub const SPENDING_CONTEXT_VERSION: u16 = 1;
pub const MAX_SPENDING_CONTEXT_BYTES: usize = 8 * 1024 * 1024;
/// Largest JSON body the node reads for a [`SpendingContextRequest`].
pub const MAX_SPENDING_CONTEXT_REQUEST_BYTES: usize = 4 * 1024 * 1024;
/// Largest relevant tree a request may name: the most a box can hold.
pub const MAX_SPENDING_HINT_TREE_BYTES: usize = 4096;

/// The V1 error reason a node gives when the spending context does not fit
/// the wire budget. It answers with HTTP 503, as for any other unavailable
/// context; a caller that reads this reason may ask again with a
/// [`SpendingContextRequest`].
pub const SPENDING_CONTEXT_OVER_BUDGET_REASON: &str = "spending_context_over_budget";

/// What the caller tracks, so a node whose pool does not fit the wire budget
/// can send the pool transactions that concern the caller.
///
/// A pool that fits is sent whole whatever the request names. Otherwise the
/// node lists every pool spend of a box in `relevant_box_ids` and of a pool
/// output to a tree in `relevant_trees`, with their relevant parents in the
/// pool, or answers that the context is unavailable. Matches of the scan
/// fields, and other pool outputs to the trees, follow in pool priority
/// order: connected pool transactions relevant to the request are listed as
/// a whole group, or left out together when the group does not fit.
/// The daemon sends a request only after the plain `GET` answered with
/// [`SPENDING_CONTEXT_OVER_BUDGET_REASON`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpendingContextRequest {
    /// The caller's own unspent box ids, as lowercase hex.
    #[serde(default)]
    pub relevant_box_ids: Vec<String>,
    /// Serialized ErgoTree bytes the caller's own outputs pay to, as
    /// lowercase hex.
    #[serde(default)]
    pub relevant_trees: Vec<String>,
    /// Unspent box ids the caller's scans track, as lowercase hex.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relevant_scan_box_ids: Vec<String>,
    /// Serialized ErgoTree bytes the caller's scans match, as lowercase hex.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relevant_scan_trees: Vec<String>,
}

impl SpendingContextRequest {
    /// Checks every entry. The node's API runs this once when the request
    /// arrives; later stages only decode the hex.
    pub fn validate(&self) -> Result<(), String> {
        for (ids, field) in [
            (&self.relevant_box_ids, "relevantBoxIds"),
            (&self.relevant_scan_box_ids, "relevantScanBoxIds"),
        ] {
            for id in ids {
                validate_id32(id, field)?;
            }
        }
        for (trees, field) in [
            (&self.relevant_trees, "relevantTrees"),
            (&self.relevant_scan_trees, "relevantScanTrees"),
        ] {
            for tree in trees {
                validate_hex_bytes(tree, field)?;
                if tree.is_empty() || tree.len() / 2 > MAX_SPENDING_HINT_TREE_BYTES {
                    return Err(format!(
                        "{field} entries must hold 1 to {MAX_SPENDING_HINT_TREE_BYTES} bytes"
                    ));
                }
            }
        }
        Ok(())
    }
}

fn mempool_complete_default() -> bool {
    true
}

fn is_mempool_complete(complete: &bool) -> bool {
    *complete
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlockAtResponse {
    pub tip: ChainTip,
    pub block: ChainBlock,
}

/// Exact node admission outcome; rejection reason codes remain structured.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase", deny_unknown_fields)]
pub enum AdmissionResponse {
    Accepted {
        #[serde(rename = "txId")]
        tx_id: String,
    },
    Duplicate {
        #[serde(rename = "txId")]
        tx_id: String,
    },
    Rejected {
        reason: String,
        detail: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpendingParameters {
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpendingPreHeader {
    pub version: u8,
    pub parent_id: String,
    pub height: u32,
    pub timestamp: u64,
    pub n_bits: u32,
    pub votes: [u8; 3],
    pub miner_pubkey: String,
}

/// Explicit provenance: the embedded wallet currently signs using a synthetic
/// successor of the committed tip, not an advertised mining candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SpendingPreHeaderSource {
    SyntheticCommittedTip,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpendingMonetaryParameters {
    pub fixed_rate: u64,
    pub fixed_rate_period: u32,
    pub epoch_length: u32,
    pub one_epoch_reduction: u64,
    pub founders_initial_reward: u64,
    pub miner_reward_delay: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpendingEmissionRules {
    pub monetary: SpendingMonetaryParameters,
    pub emission_nft_id: String,
    pub emission_tree: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpendingReemissionRules {
    pub check_rules: bool,
    pub emission: Option<SpendingEmissionRules>,
    pub activation_height: u32,
    pub reemission_token_id: String,
    pub pay_to_reemission_tree: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpendingContext {
    pub version: u16,
    pub network: String,
    pub tip: ChainTip,
    pub headers: Vec<ChainHeader>,
    pub pre_header: SpendingPreHeader,
    pub pre_header_source: SpendingPreHeaderSource,
    /// The committed AVL+ digest, including its height byte (33 bytes).
    pub previous_state_digest: String,
    pub parameters: SpendingParameters,
    /// Complete adopted update from initial settings, not a proposed delta.
    pub validation_settings: String,
    pub reemission: Option<SpendingReemissionRules>,
    pub pruned: bool,
    pub minimum_history_height: Option<u32>,
    pub min_relay_fee_nano_erg: u64,
    pub max_tx_size_bytes: u32,
    /// Monotonic publication number within this node process. The pool
    /// transactions below belong to this publication and its committed
    /// full-block tip.
    pub mempool_sequence: u64,
    /// Admitted pool transactions in the node's own encoding, including
    /// spending proofs, in pool priority order. The receiver derives pool
    /// outputs and input reservations from these.
    pub mempool_transactions: Vec<String>,
    /// False when the pool did not fit the wire budget and
    /// `mempool_transactions` holds only the transactions relevant to the
    /// request. Omitted when the whole pool is listed, so a complete context
    /// has the same fields as before this field existed.
    #[serde(
        default = "mempool_complete_default",
        skip_serializing_if = "is_mempool_complete"
    )]
    pub mempool_complete: bool,
    pub private_mining_configured: bool,
    pub private_queue_revision: Option<u64>,
    pub private_reserved_inputs: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(complete: bool) -> SpendingContext {
        SpendingContext {
            version: SPENDING_CONTEXT_VERSION,
            network: "mainnet".into(),
            tip: ChainTip {
                height: 1,
                header_id: "11".repeat(32),
            },
            headers: Vec::new(),
            pre_header: SpendingPreHeader {
                version: 2,
                parent_id: "11".repeat(32),
                height: 2,
                timestamp: 1,
                n_bits: 1,
                votes: [0; 3],
                miner_pubkey: "02".repeat(33),
            },
            pre_header_source: SpendingPreHeaderSource::SyntheticCommittedTip,
            previous_state_digest: "00".repeat(33),
            parameters: SpendingParameters {
                missing_core_parameters: 0,
                epoch_start_height: 0,
                block_version: 2,
                storage_fee_factor: 0,
                min_value_per_byte: 0,
                max_block_size: 0,
                max_block_cost: 0,
                token_access_cost: 0,
                input_cost: 0,
                data_input_cost: 0,
                output_cost: 0,
                subblocks_per_block: None,
                extra: Vec::new(),
                proposed_update: String::new(),
                activated_update: String::new(),
                announced_settings: None,
            },
            validation_settings: String::new(),
            reemission: None,
            pruned: false,
            minimum_history_height: Some(0),
            min_relay_fee_nano_erg: 1,
            max_tx_size_bytes: 1,
            mempool_sequence: 1,
            mempool_transactions: vec!["00".into()],
            mempool_complete: complete,
            private_mining_configured: false,
            private_queue_revision: None,
            private_reserved_inputs: Vec::new(),
        }
    }

    /// A daemon built before `mempoolComplete` refuses unknown fields, so a
    /// complete context must not carry it.
    #[test]
    fn complete_context_omits_the_completeness_field() {
        let json = serde_json::to_value(context(true)).unwrap();
        assert!(json.get("mempoolComplete").is_none(), "{json}");
        let decoded: SpendingContext = serde_json::from_value(json).unwrap();
        assert!(decoded.mempool_complete);
    }

    #[test]
    fn incomplete_context_names_itself_and_round_trips() {
        let json = serde_json::to_value(context(false)).unwrap();
        assert_eq!(json["mempoolComplete"], serde_json::json!(false));
        let decoded: SpendingContext = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, context(false));
    }

    #[test]
    fn request_fields_default_to_empty_and_entries_are_checked() {
        let empty: SpendingContextRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, SpendingContextRequest::default());
        assert!(empty.validate().is_ok());
        assert!(serde_json::from_str::<SpendingContextRequest>(r#"{"other":[]}"#).is_err());
        let valid = SpendingContextRequest {
            relevant_box_ids: vec!["ab".repeat(32)],
            relevant_trees: vec!["0008cd".into()],
            relevant_scan_box_ids: vec!["cd".repeat(32)],
            relevant_scan_trees: vec!["0008cd".into()],
        };
        assert!(valid.validate().is_ok());
        // Empty scan fields are left out of the body.
        let json = serde_json::to_value(SpendingContextRequest::default()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"relevantBoxIds": [], "relevantTrees": []})
        );
        let json = serde_json::to_value(&valid).unwrap();
        assert_eq!(json["relevantScanBoxIds"][0], "cd".repeat(32));
        assert_eq!(
            serde_json::from_value::<SpendingContextRequest>(json).unwrap(),
            valid
        );
        for request in [
            SpendingContextRequest {
                relevant_box_ids: vec!["AB".repeat(32)],
                ..Default::default()
            },
            SpendingContextRequest {
                relevant_box_ids: vec!["ab".repeat(31)],
                ..Default::default()
            },
            SpendingContextRequest {
                relevant_trees: vec![String::new()],
                ..Default::default()
            },
            SpendingContextRequest {
                relevant_trees: vec!["0".into()],
                ..Default::default()
            },
            SpendingContextRequest {
                relevant_trees: vec!["00".repeat(MAX_SPENDING_HINT_TREE_BYTES + 1)],
                ..Default::default()
            },
            SpendingContextRequest {
                relevant_scan_box_ids: vec!["ab".repeat(31)],
                ..Default::default()
            },
            SpendingContextRequest {
                relevant_scan_trees: vec![String::new()],
                ..Default::default()
            },
            SpendingContextRequest {
                relevant_scan_trees: vec!["0A".into()],
                ..Default::default()
            },
        ] {
            assert!(request.validate().is_err(), "{request:?}");
        }
    }
}
