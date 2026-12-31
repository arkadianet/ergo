//! DTO conversion helpers: wallet-row → entry projections, and pagination.

use ergo_wallet_protocol::scala::types::{Page, WalletTransactionEntry, WalletTransactionsPage};

pub(crate) fn wallet_tx_to_entry(
    wt: crate::wallet::types::WalletTransaction,
) -> WalletTransactionEntry {
    WalletTransactionEntry {
        tx_id: hex::encode(wt.tx_id),
        block_height: wt.block_height,
        block_id: hex::encode(wt.block_id),
        wallet_outputs: wt.wallet_outputs.iter().map(hex::encode).collect(),
        wallet_inputs: wt.wallet_inputs.iter().map(hex::encode).collect(),
        // Wallet rows carry no scan ids; `reads::tag_scans` adds them.
        scan_ids: Vec::new(),
    }
}

pub(crate) fn paginate_transactions(
    all: Vec<WalletTransactionEntry>,
    page: Page,
) -> WalletTransactionsPage {
    WalletTransactionsPage {
        total: all.len() as u32,
        items: all
            .into_iter()
            .skip(page.offset as usize)
            .take(page.limit as usize)
            .collect(),
    }
}

/// Map a stored [`crate::wallet::types::WalletTransaction`] to the lean summary.
pub(crate) fn tx_to_summary(
    wt: crate::wallet::types::WalletTransaction,
) -> ergo_wallet_protocol::native::dto::WalletTransactionSummary {
    use ergo_wallet_protocol::native::dto::WalletTransactionSummary;
    WalletTransactionSummary {
        tx_id: hex::encode(wt.tx_id),
        block_id: hex::encode(wt.block_id),
        block_height: wt.block_height,
        wallet_input_box_ids: wt.wallet_inputs.iter().map(hex::encode).collect(),
        wallet_output_box_ids: wt.wallet_outputs.iter().map(hex::encode).collect(),
    }
}
