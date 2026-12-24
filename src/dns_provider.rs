// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:Pki
// SPDX-License-Identifier: Apache-2.0

//! The DNS provider API (IDN-5, `design/sentin8-simul8-simulators-design.md`
//! §2.5).
//!
//! `sentin8:acme` publishes the `_acme-challenge` TXT record through a
//! Cloudflare-compatible zone/record API (`SENTIN8_ACME_DNS_API_BASE`). This
//! module serves that exact API shape:
//!
//! - `GET /zones?name=<zone>` → `{ "success": true, "result": [{ "id": ... }] }`
//! - `GET /zones/{zone}/dns_records?type=TXT&name=<name>` → the records
//! - `POST /zones/{zone}/dns_records` → create a TXT record
//! - `DELETE /zones/{zone}/dns_records/{record}` → delete a record
//!
//! so an environment's `SENTIN8_ACME_DNS_API_BASE` can point at the simulator
//! unchanged.

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde_json::{json, Value};

use crate::handlers::AppState;

/// One stored DNS record.
#[derive(Debug, Clone)]
pub struct DnsRecord {
    /// The record id.
    pub id: String,
    /// `TXT` (the only type the simulator stores).
    pub record_type: String,
    /// The record name (`_acme-challenge.example.test`).
    pub name: String,
    /// The record content.
    pub content: String,
}

/// The in-memory DNS zone state.
#[derive(Default)]
pub struct DnsState {
    /// Zones keyed by name.
    pub zones: HashMap<String, String>,
    /// Records keyed by zone id.
    pub records: HashMap<String, Vec<DnsRecord>>,
    /// Next sequence for ids.
    pub seq: u64,
}

impl DnsState {
    /// Build an empty DN state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn next(&mut self, prefix: &str) -> String {
        self.seq += 1;
        format!("{prefix}{:06}", self.seq)
    }

    /// Ensure a zone exists (creating an id on first use) and return its id.
    pub fn ensure_zone(&mut self, name: &str) -> String {
        if let Some(id) = self.zones.get(name) {
            return id.clone();
        }
        let id = self.next("zone");
        self.zones.insert(name.to_string(), id.clone());
        id
    }
}

/// Query for `GET /zones`.
#[derive(Debug, serde::Deserialize, Default)]
pub struct ZonesQuery {
    /// Zone name filter.
    #[serde(default)]
    pub name: Option<String>,
}

/// Query for `GET /zones/{zone}/dns_records`.
#[derive(Debug, serde::Deserialize, Default)]
pub struct RecordsQuery {
    /// Record type filter.
    #[serde(default, rename = "type")]
    pub record_type: Option<String>,
    /// Record name filter.
    #[serde(default)]
    pub name: Option<String>,
}

/// `GET /zones` - list the zones (filtered by `name`).
pub async fn list_zones(
    State(state): State<AppState>,
    Query(q): Query<ZonesQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if let Some(env_id) = state.env_id {
        if let Err((status, msg)) =
            simul8::runtime::gate_protocol(&state.runtime, env_id, "dns-provider").await
        {
            return Err((status, msg));
        }
    }

    let mut guard = state.dns.lock().await;
    let name = q.name.unwrap_or_else(|| "local.sentin8.dev".to_string());
    let id = guard.ensure_zone(&name);
    Ok(Json(json!({
        "success": true,
        "result": [{ "id": id, "name": name, "status": "active" }],
    })))
}

/// `GET /zones/{zone}/dns_records` - list the TXT records.
pub async fn list_records(
    State(state): State<AppState>,
    Path(zone): Path<String>,
    Query(q): Query<RecordsQuery>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if let Some(env_id) = state.env_id {
        if let Err((status, msg)) =
            simul8::runtime::gate_protocol(&state.runtime, env_id, "dns-provider").await
        {
            return Err((status, msg));
        }
    }

    let guard = state.dns.lock().await;
    let records = guard.records.get(&zone).cloned().unwrap_or_default();
    let filtered: Vec<Value> = records
        .into_iter()
        .filter(|r| {
            let type_ok = q
                .record_type
                .as_deref()
                .map(|t| r.record_type.eq_ignore_ascii_case(t))
                .unwrap_or(true);
            let name_ok = q
                .name
                .as_deref()
                .map(|n| r.name.eq_ignore_ascii_case(n))
                .unwrap_or(true);
            type_ok && name_ok
        })
        .map(|r| {
            json!({
                "id": r.id,
                "type": r.record_type,
                "name": r.name,
                "content": r.content,
                "ttl": 60,
            })
        })
        .collect();
    Ok(Json(json!({ "success": true, "result": filtered })))
}

/// `POST /zones/{zone}/dns_records` - create a TXT record.
pub async fn create_record(
    State(state): State<AppState>,
    Path(zone): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if let Some(env_id) = state.env_id {
        if let Err((status, msg)) =
            simul8::runtime::gate_protocol(&state.runtime, env_id, "dns-provider").await
        {
            return Err((status, msg));
        }
    }

    let record_type = body
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("TXT")
        .to_string();
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((StatusCode::BAD_REQUEST, "record name is required".to_string()))?
        .to_string();
    let content = body
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut guard = state.dns.lock().await;
    let id = guard.next("rec");
    guard
        .records
        .entry(zone.clone())
        .or_default()
        .push(DnsRecord {
            id: id.clone(),
            record_type: record_type.clone(),
            name: name.clone(),
            content: content.clone(),
        });
    Ok(Json(json!({
        "success": true,
        "result": { "id": id, "type": record_type, "name": name, "content": content, "ttl": 60 },
    })))
}

/// `DELETE /zones/{zone}/dns_records/{record}` - delete a record.
pub async fn delete_record(
    State(state): State<AppState>,
    Path((zone, record)): Path<(String, String)>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if let Some(env_id) = state.env_id {
        if let Err((status, msg)) =
            simul8::runtime::gate_protocol(&state.runtime, env_id, "dns-provider").await
        {
            return Err((status, msg));
        }
    }

    let mut guard = state.dns.lock().await;
    if let Some(list) = guard.records.get_mut(&zone) {
        list.retain(|r| r.id != record);
    }
    Ok(Json(json!({ "success": true, "result": { "id": record } })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zone_is_created_once_and_reused() {
        let mut st = DnsState::new();
        let a = st.ensure_zone("example.test");
        let b = st.ensure_zone("example.test");
        assert_eq!(a, b);
        assert_eq!(st.zones.len(), 1);
    }
}
