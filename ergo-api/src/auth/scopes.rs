//! Explicit scope assignments for both authentication gates.

use super::CredentialScope;

/// The caller can check its own key without reading any operator data.
pub(super) fn accepts_any_scope(method: &str, path: &str) -> bool {
    matches!(method, "GET" | "HEAD") && path == "/api/v1/node/credentials/self"
}

/// Returns the specific scope a route needs, if any. Only the caller's own
/// key check takes any active scope. Unknown operations deny all scoped keys.
///
/// `path` is a route template (`/wallet/boxes/:id`) or a concrete request
/// path (`/wallet/boxes/ab12…`); a template's placeholder segment matches any
/// one concrete segment. A literal template wins over a placeholder one, so
/// `/a/select` never resolves through `/a/{id}`.
pub fn required_scope(method: &str, path: &str) -> Option<CredentialScope> {
    let method = if method == "HEAD" { "GET" } else { method };
    let candidates = || SCOPES.iter().filter(|(verb, ..)| *verb == method);
    candidates()
        .find(|(_, template, _)| matches_path(template, path, false))
        .or_else(|| candidates().find(|(_, template, _)| matches_path(template, path, true)))
        .map(|(_, _, scope)| *scope)
}

fn is_placeholder(part: &str) -> bool {
    part.starts_with(':') || (part.starts_with('{') && part.ends_with('}'))
}

fn matches_path(template: &str, path: &str, placeholders_match_values: bool) -> bool {
    let template: Vec<_> = template.split('/').collect();
    let path: Vec<_> = path.split('/').collect();
    template.len() == path.len()
        && template.iter().zip(&path).all(|(expected, actual)| {
            expected == actual
                || (is_placeholder(expected) && is_placeholder(actual))
                || (placeholders_match_values && is_placeholder(expected) && !actual.is_empty())
        })
}

const SCOPES: &[(&str, &str, CredentialScope)] = &[
    (
        "DELETE",
        "/api/v1/accounts/watch/{scan_id}",
        CredentialScope::Wallet,
    ),
    (
        "DELETE",
        "/api/v1/accounts/{account_id}",
        CredentialScope::Wallet,
    ),
    (
        "DELETE",
        "/api/v1/network/blacklist/{addr}",
        CredentialScope::Operator,
    ),
    (
        "DELETE",
        "/api/v1/network/peers/{addr}",
        CredentialScope::Operator,
    ),
    (
        "DELETE",
        "/api/v1/node/credentials/{id}",
        CredentialScope::Admin,
    ),
    (
        "DELETE",
        "/api/v1/scan/scans/{scan_id}",
        CredentialScope::Wallet,
    ),
    (
        "DELETE",
        "/api/v1/scan/scans/{scan_id}/boxes/{box_id}",
        CredentialScope::Wallet,
    ),
    (
        "DELETE",
        "/api/v1/webhooks/{webhook_id}",
        CredentialScope::Operator,
    ),
    ("GET", "/api/v1/accounts", CredentialScope::Wallet),
    (
        "GET",
        "/api/v1/accounts/{account_id}",
        CredentialScope::Wallet,
    ),
    (
        "GET",
        "/api/v1/accounts/{account_id}/addresses",
        CredentialScope::Wallet,
    ),
    (
        "GET",
        "/api/v1/accounts/{account_id}/balance",
        CredentialScope::Wallet,
    ),
    (
        "GET",
        "/api/v1/wallet-sync/blocks-since",
        CredentialScope::Wallet,
    ),
    (
        "GET",
        "/api/v1/wallet-sync/boxes/{id}",
        CredentialScope::Wallet,
    ),
    (
        "GET",
        "/api/v1/wallet-sync/snapshot",
        CredentialScope::Wallet,
    ),
    (
        "GET",
        "/api/v1/wallet-sync/spending-context",
        CredentialScope::Wallet,
    ),
    ("GET", "/api/v1/wallet-sync/tip", CredentialScope::Wallet),
    (
        "GET",
        "/api/v1/wallet-sync/wallet-blocks/{height}",
        CredentialScope::Wallet,
    ),
    (
        "GET",
        "/api/v1/diagnostics/activity",
        CredentialScope::Operator,
    ),
    ("GET", "/api/v1/mining/candidate", CredentialScope::Mining),
    (
        "GET",
        "/api/v1/mining/candidate-details",
        CredentialScope::Mining,
    ),
    ("GET", "/api/v1/mining/history", CredentialScope::Mining),
    ("GET", "/api/v1/mining/policy", CredentialScope::Mining),
    (
        "GET",
        "/api/v1/mining/private-transactions",
        CredentialScope::Operator,
    ),
    (
        "GET",
        "/api/v1/mining/reward-address",
        CredentialScope::Mining,
    ),
    ("GET", "/api/v1/node/config", CredentialScope::Operator),
    ("GET", "/api/v1/node/credentials", CredentialScope::Admin),
    ("GET", "/api/v1/scan/scans", CredentialScope::Wallet),
    (
        "GET",
        "/api/v1/scan/scans/{scan_id}",
        CredentialScope::Wallet,
    ),
    (
        "GET",
        "/api/v1/scan/scans/{scan_id}/transactions",
        CredentialScope::Wallet,
    ),
    (
        "GET",
        "/api/v1/scan/scans/{scan_id}/unspent",
        CredentialScope::Wallet,
    ),
    (
        "GET",
        "/api/v1/transactions-psbt/{psbt_id}",
        CredentialScope::Wallet,
    ),
    (
        "GET",
        "/api/v1/voting/operator-votes",
        CredentialScope::Operator,
    ),
    ("GET", "/api/v1/wallet/addresses", CredentialScope::Wallet),
    ("GET", "/api/v1/wallet/balance", CredentialScope::Wallet),
    ("GET", "/api/v1/wallet/boxes", CredentialScope::Wallet),
    (
        "GET",
        "/api/v1/wallet/boxes/{boxId}",
        CredentialScope::Wallet,
    ),
    (
        "GET",
        "/api/v1/wallet/change-address",
        CredentialScope::Wallet,
    ),
    ("GET", "/api/v1/wallet/mining-jobs", CredentialScope::Wallet),
    ("GET", "/api/v1/wallet/status", CredentialScope::Wallet),
    (
        "GET",
        "/api/v1/wallet/transactions",
        CredentialScope::Wallet,
    ),
    (
        "GET",
        "/api/v1/wallet/transactions/{txId}",
        CredentialScope::Wallet,
    ),
    ("GET", "/api/v1/webhooks", CredentialScope::Operator),
    (
        "GET",
        "/api/v1/webhooks/{webhook_id}",
        CredentialScope::Operator,
    ),
    (
        "GET",
        "/api/v1/webhooks/{webhook_id}/deliveries",
        CredentialScope::Operator,
    ),
    ("GET", "/mining/candidate", CredentialScope::Mining),
    ("GET", "/mining/rewardAddress", CredentialScope::Mining),
    ("GET", "/mining/rewardPublicKey", CredentialScope::Mining),
    ("GET", "/scan/listAll", CredentialScope::Wallet),
    ("GET", "/scan/spentBoxes/{scanId}", CredentialScope::Wallet),
    (
        "GET",
        "/scan/unspentBoxes/{scanId}",
        CredentialScope::Wallet,
    ),
    ("GET", "/wallet/addresses", CredentialScope::Wallet),
    ("GET", "/wallet/balances", CredentialScope::Wallet),
    (
        "GET",
        "/wallet/balances/withUnconfirmed",
        CredentialScope::Wallet,
    ),
    ("GET", "/wallet/boxes", CredentialScope::Wallet),
    ("GET", "/wallet/boxes/unspent", CredentialScope::Wallet),
    ("GET", "/wallet/deriveNextKey", CredentialScope::Wallet),
    ("GET", "/wallet/lock", CredentialScope::Wallet),
    ("GET", "/wallet/status", CredentialScope::Wallet),
    ("GET", "/wallet/transactionById", CredentialScope::Wallet),
    ("GET", "/wallet/transactions", CredentialScope::Wallet),
    (
        "GET",
        "/wallet/transactionsByScanId/{scanId}",
        CredentialScope::Wallet,
    ),
    (
        "PATCH",
        "/api/v1/accounts/{account_id}",
        CredentialScope::Wallet,
    ),
    ("PATCH", "/api/v1/node/config", CredentialScope::Admin),
    (
        "PATCH",
        "/api/v1/webhooks/{webhook_id}",
        CredentialScope::Operator,
    ),
    ("POST", "/api/v1/accounts", CredentialScope::Wallet),
    (
        "POST",
        "/api/v1/accounts/private-key",
        CredentialScope::Admin,
    ),
    ("POST", "/api/v1/accounts/watch", CredentialScope::Wallet),
    (
        "POST",
        "/api/v1/wallet-sync/admission",
        CredentialScope::Wallet,
    ),
    (
        "POST",
        "/api/v1/wallet-sync/spending-context",
        CredentialScope::Wallet,
    ),
    (
        "POST",
        "/api/v1/wallet-sync/transactions",
        CredentialScope::Wallet,
    ),
    (
        "POST",
        "/api/v1/accounts/{account_id}/addresses",
        CredentialScope::Wallet,
    ),
    (
        "POST",
        "/api/v1/mining/candidate-with-txs",
        CredentialScope::Mining,
    ),
    (
        "POST",
        "/api/v1/mining/private-transactions",
        CredentialScope::Operator,
    ),
    (
        "POST",
        "/api/v1/mining/private-transactions/{tx_id}/cancel",
        CredentialScope::Operator,
    ),
    ("POST", "/api/v1/mining/solution", CredentialScope::Mining),
    (
        "POST",
        "/api/v1/network/blacklist",
        CredentialScope::Operator,
    ),
    ("POST", "/api/v1/network/connect", CredentialScope::Operator),
    (
        "POST",
        "/api/v1/network/disconnect",
        CredentialScope::Operator,
    ),
    ("POST", "/api/v1/node/shutdown", CredentialScope::Admin),
    ("POST", "/api/v1/scan/scans", CredentialScope::Wallet),
    (
        "POST",
        "/api/v1/scan/scans/{scan_id}/boxes",
        CredentialScope::Wallet,
    ),
    ("POST", "/api/v1/script/compile", CredentialScope::Operator),
    ("POST", "/api/v1/script/execute", CredentialScope::Operator),
    ("POST", "/api/v1/script/explain", CredentialScope::Operator),
    ("POST", "/api/v1/transactions-psbt", CredentialScope::Wallet),
    (
        "POST",
        "/api/v1/transactions-psbt/{psbt_id}/contributions",
        CredentialScope::Wallet,
    ),
    (
        "POST",
        "/api/v1/transactions-psbt/{psbt_id}/finalize",
        CredentialScope::Wallet,
    ),
    (
        "POST",
        "/api/v1/transactions/check",
        CredentialScope::Operator,
    ),
    (
        "POST",
        "/api/v1/voting/operator-votes",
        CredentialScope::Operator,
    ),
    ("POST", "/api/v1/wallet/addresses", CredentialScope::Wallet),
    (
        "POST",
        "/api/v1/wallet/boxes/select",
        CredentialScope::Wallet,
    ),
    ("POST", "/api/v1/wallet/init", CredentialScope::Wallet),
    ("POST", "/api/v1/wallet/lock", CredentialScope::Wallet),
    (
        "POST",
        "/api/v1/wallet/mining-jobs",
        CredentialScope::Wallet,
    ),
    (
        "POST",
        "/api/v1/wallet/mining-jobs/{job_id}/cancel",
        CredentialScope::Wallet,
    ),
    (
        "POST",
        "/api/v1/wallet/mnemonic/verify",
        CredentialScope::Wallet,
    ),
    ("POST", "/api/v1/wallet/rescan", CredentialScope::Wallet),
    ("POST", "/api/v1/wallet/restore", CredentialScope::Wallet),
    (
        "POST",
        "/api/v1/wallet/rewards/retrieve",
        CredentialScope::Wallet,
    ),
    (
        "POST",
        "/api/v1/wallet/transactions/build",
        CredentialScope::Wallet,
    ),
    (
        "POST",
        "/api/v1/wallet/transactions/send",
        CredentialScope::Wallet,
    ),
    (
        "POST",
        "/api/v1/wallet/transactions/sign",
        CredentialScope::Wallet,
    ),
    ("POST", "/api/v1/wallet/unlock", CredentialScope::Wallet),
    ("POST", "/api/v1/webhooks", CredentialScope::Operator),
    ("POST", "/blocks", CredentialScope::Operator),
    ("POST", "/mining/candidateWithTxs", CredentialScope::Mining),
    (
        "POST",
        "/mining/candidateWithTxsAndPk",
        CredentialScope::Mining,
    ),
    ("POST", "/mining/solution", CredentialScope::Mining),
    ("POST", "/node/shutdown", CredentialScope::Admin),
    ("POST", "/peers/connect", CredentialScope::Operator),
    ("POST", "/scan/addBox", CredentialScope::Wallet),
    ("POST", "/scan/deregister", CredentialScope::Wallet),
    ("POST", "/scan/p2sRule", CredentialScope::Wallet),
    ("POST", "/scan/register", CredentialScope::Wallet),
    ("POST", "/scan/stopTracking", CredentialScope::Wallet),
    ("POST", "/wallet/boxes/collect", CredentialScope::Wallet),
    ("POST", "/wallet/check", CredentialScope::Wallet),
    ("POST", "/wallet/deriveKey", CredentialScope::Wallet),
    ("POST", "/wallet/extractHints", CredentialScope::Wallet),
    (
        "POST",
        "/wallet/generateCommitments",
        CredentialScope::Wallet,
    ),
    ("POST", "/wallet/getPrivateKey", CredentialScope::Admin),
    ("POST", "/wallet/init", CredentialScope::Wallet),
    ("POST", "/wallet/payment/send", CredentialScope::Wallet),
    ("POST", "/wallet/rescan", CredentialScope::Wallet),
    ("POST", "/wallet/restore", CredentialScope::Wallet),
    (
        "POST",
        "/wallet/transaction/generate",
        CredentialScope::Wallet,
    ),
    (
        "POST",
        "/wallet/transaction/generateUnsigned",
        CredentialScope::Wallet,
    ),
    ("POST", "/wallet/transaction/send", CredentialScope::Wallet),
    ("POST", "/wallet/transaction/sign", CredentialScope::Wallet),
    ("POST", "/wallet/unlock", CredentialScope::Wallet),
    (
        "POST",
        "/wallet/updateChangeAddress",
        CredentialScope::Wallet,
    ),
    ("PUT", "/api/v1/mining/policy", CredentialScope::Operator),
    (
        "PUT",
        "/api/v1/wallet/change-address",
        CredentialScope::Wallet,
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concrete_paths_resolve_through_their_templates() {
        for (method, path, scope) in [
            ("GET", "/wallet/status", Some(CredentialScope::Wallet)),
            ("GET", "/wallet/status/", None),
            (
                "POST",
                "/wallet/getPrivateKey",
                Some(CredentialScope::Admin),
            ),
            (
                "POST",
                "/api/v1/wallet/mining-jobs/7/cancel",
                Some(CredentialScope::Wallet),
            ),
            (
                "POST",
                "/api/v1/wallet/mining-jobs/{job_id}/cancel",
                Some(CredentialScope::Wallet),
            ),
            ("POST", "/api/v1/wallet/mining-jobs//cancel", None),
            ("GET", "/wallet/unknown", None),
            ("HEAD", "/wallet/status", Some(CredentialScope::Wallet)),
        ] {
            assert_eq!(required_scope(method, path), scope, "{method} {path}");
        }
    }

    #[test]
    fn only_the_key_check_accepts_any_scope() {
        let path = "/api/v1/node/credentials/self";
        assert!(accepts_any_scope("GET", path));
        assert!(accepts_any_scope("HEAD", path));
        assert!(!accepts_any_scope("GET", "/api/v1/node/credentials"));
        assert!(!accepts_any_scope("GET", "/api/v1/node/credentials/other"));
        assert!(!accepts_any_scope("GET", "/api/v1/node/credentials/self/"));
        assert!(!accepts_any_scope("POST", path));
        assert!(!accepts_any_scope("DELETE", path));
        assert_eq!(required_scope("DELETE", path), Some(CredentialScope::Admin));
    }

    #[test]
    fn a_literal_template_wins_over_a_placeholder_one() {
        assert!(matches_path("/a/{id}", "/a/select", true));
        assert!(!matches_path("/a/{id}", "/a/select", false));
        assert!(matches_path("/a/:id", "/a/{id}", false));
    }
}
