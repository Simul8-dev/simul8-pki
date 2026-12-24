// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:Pki
// SPDX-License-Identifier: Apache-2.0

//! Axum state and router for Simul8:Pki (`simul8/DESIGN.md` §2.1).

use std::collections::HashMap;
use std::sync::Arc;

use axum::routing::{get, post};

use crate::handlers::AppState;

/// The simulator ids this family owns.
pub const SIMULATORS: &[&str] = &["acme-ca", "dns-provider"];

/// The schema this family owns.
pub const SCHEMA: &str = "mail";

/// Build the service state.
///
/// # Errors
///
/// Returns the error from any boot step the shell surfaces.
pub async fn build_state(core: sentin8::shell::ServiceCore) -> anyhow::Result<AppState> {
    let workload_registry =
        match sentin8::auth::workload_registry::WorkloadMap::boot_load("simul8:pki").await {
            Ok(map) => map,
            Err(e) => {
                tracing::warn!(error = %e, "simul8-pki: workload registry unavailable at boot");
                sentin8::auth::workload_registry::WorkloadMap::boot_load_empty("simul8:pki")
            }
        };

    let runtime = simul8::runtime::SimulatorState {
        config: Arc::new(simul8::runtime::SimulatorConfig::new(
            "simul8:pki",
            simul8::contracts::SimulatorFamily::Pki,
            SIMULATORS,
            SCHEMA,
        )
            .declaring(simul8::contracts::ProviderConfigDeclaration {
                provider_kind: "acme_upstream".to_string(),
                config_keys: vec!["directory_url".to_string()],
                target: "SENTIN8_ACME_UPSTREAM_DIRECTORY_URL".to_string(),
                description: "The ACME upstream directory URL pointing at the simulator".to_string(),
            })),
        pool: core.pool.clone(),
        shell_config: core.config.clone(),
        workload_registry,
        policy: core.admin.policy.clone(),
        admin: core.admin.clone(),
        scenarios: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
        opt_ins: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
    };

    let env_id = std::env::var("SIMUL8_PKI_ENV_ID")
        .ok()
        .and_then(|v| uuid::Uuid::parse_str(v.trim()).ok());

    simul8::runtime::boot_load_opt_in(&runtime, env_id).await;

    Ok(AppState {
        runtime,
        env_id,
        acme: Arc::new(tokio::sync::Mutex::new(crate::acme::AcmeState::new())),
        dns: Arc::new(tokio::sync::Mutex::new(crate::dns_provider::DnsState::new())),
    })
}

/// Add this service's routes onto the shell-provided router.
pub fn routes(router: axum::Router<AppState>) -> axum::Router<AppState> {
    router
        .route("/v1/health", get(crate::handlers::health))
        // The RFC 8555 upstream ACME directory + flow.
        .route("/directory", get(crate::acme::directory))
        .route(
            "/new-nonce",
            axum::routing::head(crate::acme::new_nonce).get(crate::acme::new_nonce),
        )
        .route("/new-account", post(crate::acme::new_account))
        .route("/new-order", post(crate::acme::new_order))
        .route("/order/{id}", get(crate::acme::get_order))
        .route("/authz/{id}", get(crate::acme::get_authz))
        .route("/challenge/{token}", post(crate::acme::notify_challenge))
        .route("/finalize/{id}", post(crate::acme::finalize))
        .route("/cert/{id}", get(crate::acme::get_cert))
        .route("/root", get(crate::acme::get_root))
        .route("/revoke-cert", post(crate::acme::revoke_cert))
        // The Cloudflare-compatible DNS provider API.
        .route("/zones", get(crate::dns_provider::list_zones))
        .route(
            "/zones/{zone}/dns_records",
            get(crate::dns_provider::list_records).post(crate::dns_provider::create_record),
        )
        .route(
            "/zones/{zone}/dns_records/{record}",
            axum::routing::delete(crate::dns_provider::delete_record),
        )
        .merge(simul8::runtime::management_routes(axum::Router::new()))
        .route(
            "/v1/admin/policy-sets",
            get(sentin8::shield::admin::list_policy_sets::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/{name}",
            get(sentin8::shield::admin::get_policy_set::<AppState>)
                .put(sentin8::shield::admin::put_policy_set::<AppState>)
                .delete(sentin8::shield::admin::delete_policy_set::<AppState>),
        )
        .route(
            "/v1/admin/policy-sets/{name}/test",
            post(sentin8::shield::admin::test_policy_set::<AppState>),
        )
}
