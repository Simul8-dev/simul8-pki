// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:Pki
// SPDX-License-Identifier: Apache-2.0

//! Simul8:Pki handlers - the shared management surface helpers plus the
//! simulator endpoints (the ACME CA is in `acme`, the DNS provider in
//! `dns_provider`).

use std::sync::Arc;

use axum::Json;
use uuid::Uuid;

/// The shared service state.
#[derive(Clone)]
pub struct AppState {
    /// The shared simulator runtime state.
    pub runtime: simul8::runtime::SimulatorState,
    /// The environment the protocol endpoints answer for.
    pub env_id: Option<Uuid>,
    /// The simulated ACME CA state.
    pub acme: Arc<tokio::sync::Mutex<crate::acme::AcmeState>>,
    /// The simulated DNS provider state.
    pub dns: Arc<tokio::sync::Mutex<crate::dns_provider::DnsState>>,
}

impl sentin8::shield::admin::HasPolicyAdmin for AppState {
    fn policy_admin(&self) -> &sentin8::shield::admin::SharedAdminState {
        &self.runtime.admin
    }
}

impl simul8::runtime::HasSimulatorState for AppState {
    fn simulator_state(&self) -> &simul8::runtime::SimulatorState {
        &self.runtime
    }
}

/// The scripted outcome for a simulator, when an active scenario declares one
/// for this recipient.
///
/// A scenario script may carry `outcomes: [{ "match": "...", "outcome": "permanent|rate_limited|unavailable" }]`.
/// When no scenario is active or nothing matches, the simulator answers the
/// provider's success path.
#[allow(dead_code)]
pub async fn outcome_for(state: &AppState, simulator: &str, match_value: &str) -> Option<String> {
    let env_id = state.env_id?;
    let scenario = simul8::runtime::active_scenario(&state.runtime, env_id, simulator).await?;
    let outcomes = scenario.script.get("outcomes")?.as_array()?;
    for entry in outcomes {
        let matches = entry
            .get("match")
            .and_then(|v| v.as_str())
            .map(|m| m == match_value)
            .unwrap_or(false);
        if matches {
            return entry
                .get("outcome")
                .and_then(|v| v.as_str())
                .map(str::to_string);
        }
    }
    None
}

/// Record one simulated interaction in this family's run log and audit
/// journal. Returns the run id (nil when there is no environment to attribute
/// it to).
pub async fn record_simulated(
    state: &AppState,
    simulator: &str,
    request: serde_json::Value,
    response: serde_json::Value,
    outcome: &str,
) -> Uuid {
    let Some(env_id) = state.env_id else {
        return Uuid::nil();
    };
    match simul8::runtime::record_run(
        &state.runtime,
        env_id,
        simulator,
        None,
        &request,
        &response,
        outcome,
    )
    .await
    {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!(error = ?e, simulator, "simul8-pki: run record failed");
            Uuid::nil()
        }
    }
}

/// `GET /v1/health` - liveness probe.
#[utoipa::path(get, path = "/v1/health", tag = "health",
    responses((status = 200, description = "Service is alive")))]
pub async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "service": "simul8:pki",
        "version": sentin8::build_info::id(),
        "build": sentin8::build_info::build_hash(),
    }))
}

