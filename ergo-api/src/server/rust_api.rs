//! RUST API router facade.

use std::sync::Arc;

use axum::routing::get;
use axum::Router;

use crate::api_family::ApiFamily;
use crate::blockchain::{enforce_status_gate, BlockchainState};

use super::route_registry::FamilyRouter;

/// The `/blockchain/storageRent/*` routes: this node's own, in the namespace of
/// the Scala-compatible index routes. `/api/v1/boxes/storage-rent` answers the
/// same in the native style. For a node with the voted parameters.
pub(super) fn storage_rent_router(state: BlockchainState) -> FamilyRouter {
    FamilyRouter::new(ApiFamily::Rust)
        .route(
            "/blockchain/storageRent/eligibleAt/{height}",
            "/blockchain/storageRent/eligibleAt/{height}",
            &["get"],
            get(crate::blockchain::storage_rent_eligible_handler),
        )
        .route(
            "/blockchain/storageRent/maturesAt/{height}",
            "/blockchain/storageRent/maturesAt/{height}",
            &["get"],
            get(crate::blockchain::storage_rent_matures_at_handler),
        )
        .route(
            "/blockchain/storageRent/maturesInRange",
            "/blockchain/storageRent/maturesInRange",
            &["get"],
            get(crate::blockchain::storage_rent_matures_in_range_handler),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            enforce_status_gate,
        ))
        .with_state(state)
}

/// The retired native `/api/v1/wallet/*` paths, which answer `410
/// wallet_moved`. Undocumented: the wallet's API is `ergo-walletd`'s.
pub(super) fn wallet_router(
    security: Option<Arc<crate::auth::ApiSecurity>>,
    wallet_moved: Option<&str>,
) -> FamilyRouter {
    FamilyRouter::new(ApiFamily::Rust)
        .merge_documented(crate::wallet::native_router(wallet_moved, security), [])
}

pub(super) struct ProductRouterState {
    pub script: crate::v1::script::ScriptState,
    pub tx_check: crate::v1::tx_check::TxCheckState,
    pub api: crate::v1::V1State,
    pub wallet_chain: Option<Arc<dyn crate::traits::WalletChain>>,
    pub operator: crate::v1::OperatorState,
    pub webhooks: crate::v1::WebhooksState,
    pub governor: Arc<crate::v1::governor::Governor>,
    pub auth: Arc<crate::v1::auth::V1AuthConfig>,
    pub wallet_moved: Option<String>,
}

pub(super) fn product_router(state: ProductRouterState) -> FamilyRouter {
    let router = Router::new()
        .merge(crate::v1::wallet_chain_router(
            crate::v1::WalletChainState::new(state.wallet_chain),
            state.governor.clone(),
            state.auth.clone(),
        ))
        .merge(crate::v1::script::script_router(
            state.script,
            state.governor.clone(),
            state.auth.clone(),
        ))
        .merge(crate::v1::tx_check::tx_check_router(
            state.tx_check,
            state.governor.clone(),
            state.auth.clone(),
        ))
        .merge(crate::v1::v1_router(state.api, state.governor.clone()))
        .merge(crate::v1::operator_router(
            state.operator,
            state.governor,
            state.auth.clone(),
        ))
        .merge(crate::wallet::product_router(
            state.wallet_moved.as_deref(),
            state.auth.clone(),
        ))
        .merge(crate::v1::webhooks_router(state.webhooks, state.auth));
    let document = crate::v1::openapi::document();
    let router = router.route_layer(axum::middleware::from_fn_with_state(
        crate::v1::query_names::QueryNames::of(&document),
        crate::v1::query_names::refuse_unknown_names,
    ));
    let operations = super::openapi_operations(&document);
    FamilyRouter::new(ApiFamily::Rust).merge_documented(router, operations)
}
