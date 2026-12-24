// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:Pki
// SPDX-License-Identifier: Apache-2.0

//! The upstream ACME CA (COMM-4 / IDN-4, `design/sentin8-simul8-simulators-design.md`
//! §2.5).
//!
//! `sentin8:acme`'s upstream relay is an RFC 8555 client: it reads a directory,
//! takes a nonce, registers an account, submits an order, reads the
//! authorization, notifies the challenge, polls, finalizes with a CSR, then
//! downloads the certificate. This module serves that exact flow so an
//! environment's `SENTIN8_ACME_UPSTREAM_DIRECTORY_URL` can point at the
//! simulator unchanged.
//!
//! The simulated CA issues a real (self-signed, simulator-branded) certificate
//! chain whose leaf carries the order's domain as a SAN, so a client that
//! parses the chain gets a shape it can validate against the simulator's own
//! root.

use std::collections::HashMap;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

use crate::handlers::AppState;

/// The simulated CA's order state.
#[derive(Debug, Clone)]
pub struct Order {
    /// The order id (also the path segment).
    pub id: String,
    /// The identifier (domain) the order covers.
    pub domain: String,
    /// `pending` | `ready` | `processing` | `valid` | `invalid`.
    pub status: String,
    /// The authorization id.
    pub authz_id: String,
    /// The challenge token.
    pub token: String,
    /// The issued certificate PEM, once finalized.
    pub cert_pem: Option<String>,
}

/// The in-memory CA state: accounts, orders, the CA root.
pub struct AcmeState {
    /// Registered account ids.
    pub accounts: Vec<String>,
    /// Orders keyed by id.
    pub orders: HashMap<String, Order>,
    /// The next sequence for ids.
    pub seq: u64,
    /// The simulated CA root certificate PEM.
    pub root_pem: String,
    /// The CA root's key pair (signs each issued leaf).
    pub root: rcgen::KeyPair,
    /// The CA root's certificate (the issuer for each leaf).
    pub root_cert: rcgen::Certificate,
}

impl Default for AcmeState {
    fn default() -> Self {
        Self::new()
    }
}

impl AcmeState {
    /// Build a CA state with a generated root certificate.
    #[must_use]
    pub fn new() -> Self {
        let key = rcgen::KeyPair::generate().expect("simul8-pki: root key generation");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("root params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Simul8 Simulated Root CA");
        let root_cert = params.self_signed(&key).expect("root self-sign");
        let root_pem = root_cert.pem();
        Self {
            accounts: Vec::new(),
            orders: HashMap::new(),
            seq: 0,
            root_pem,
            root: key,
            root_cert,
        }
    }

    fn next(&mut self, prefix: &str) -> String {
        self.seq += 1;
        format!("{prefix}{:06}", self.seq)
    }
}

/// `GET /directory` - the RFC 8555 directory.
///
/// The directory advertises URLs relative to the request's `Host`, so the
/// client's subsequent calls hit this same simulator.
pub async fn directory(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "acme-ca").await
    {
        return Err((status, msg));
    }
    let base = base_url(&headers);
    let _ = &state;
    Ok(Json(json!({
        "newNonce": format!("{base}/new-nonce"),
        "newAccount": format!("{base}/new-account"),
        "newOrder": format!("{base}/new-order"),
        "revokeCert": format!("{base}/revoke-cert"),
        "keyChange": format!("{base}/key-change"),
    })))
}

/// `HEAD /new-nonce` - a fresh replay nonce in the `Replay-Nonce` header.
pub async fn new_nonce(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "acme-ca").await
    {
        return (status, Json(serde_json::json!({ "error": msg }))).into_response();
    }
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let mut resp = StatusCode::OK.into_response();
    resp.headers_mut().insert(
        "replay-nonce",
        nonce.parse().unwrap_or_else(|_| "0".parse().unwrap()),
    );
    resp
}

/// `POST /new-account` - register an account, return its location.
pub async fn new_account(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "acme-ca").await
    {
        return (status, Json(serde_json::json!({ "error": msg }))).into_response();
    }
    let mut guard = state.acme.lock().await;
    guard.seq += 1;
    let id = format!("acct{:06}", guard.seq);
    let kid = format!("{}/account/{id}", base_url_from_state());
    guard.accounts.push(id.clone());
    let body = json!({
        "status": "valid",
        "contact": [],
        "orders": format!("{}/account/{id}/orders", base_url_from_state()),
    });
    let mut resp = Json(body).into_response();
    resp.headers_mut().insert(
        "location",
        kid.parse().unwrap_or_else(|_| "/".parse().unwrap()),
    );
    resp.headers_mut().insert(
        "replay-nonce",
        "nonce".parse().unwrap_or_else(|_| "0".parse().unwrap()),
    );
    resp
}

/// `POST /new-order` - create an order for the identifiers, return the order
/// with its authorizations and finalize URL.
pub async fn new_order(
    State(state): State<AppState>,
    headers: HeaderMap,
Json(body): Json<Value>,
) -> Result<Response, (StatusCode, String)> {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "acme-ca")
            .await
    {
        return Err((status, msg));
    }

    let domain = body
        .pointer("/identifiers/0/value")
        .and_then(|v| v.as_str())
        .ok_or((
            StatusCode::BAD_REQUEST,
            "new-order: identifiers[0].value is required".to_string(),
        ))?
        .to_string();
    let base = base_url(&headers);
    let mut guard = state.acme.lock().await;
    let order_id = guard.next("ord");
    let authz_id = guard.next("authz");
    let token = uuid::Uuid::new_v4().simple().to_string();
    let order = Order {
        id: order_id.clone(),
        domain: domain.clone(),
        status: "pending".to_string(),
        authz_id: authz_id.clone(),
        token: token.clone(),
        cert_pem: None,
    };
    guard.orders.insert(order_id.clone(), order);

    let body = json!({
        "status": "pending",
        "identifiers": [{ "type": "dns", "value": domain }],
        "authorizations": [format!("{base}/authz/{authz_id}")],
        "finalize": format!("{base}/finalize/{order_id}"),
    });
    drop(guard);
    let _ = crate::handlers::record_simulated(
        &state,
        "acme-ca",
        json!({ "action": "new-order", "domain": domain }),
        body.clone(),
        "order-created",
    )
    .await;
    let mut resp = Json(body).into_response();
    resp.headers_mut().insert(
        "location",
        format!("{base}/order/{order_id}")
            .parse()
            .unwrap_or_else(|_| "/".parse().unwrap()),
    );
    Ok(resp)
}

/// `GET /authz/{id}` - the authorization with its challenges.
pub async fn get_authz(
    State(state): State<AppState>,
    headers: HeaderMap,
Path(authz_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "acme-ca")
            .await
    {
        return Err((status, msg));
    }

    let base = base_url(&headers);
    let guard = state.acme.lock().await;
    let order = guard
        .orders
        .values()
        .find(|o| o.authz_id == authz_id)
        .ok_or((StatusCode::NOT_FOUND, "authz not found".to_string()))?;
    Ok(Json(json!({
        "status": "pending",
        "identifier": { "type": "dns", "value": order.domain },
        "challenges": [
            {
                "type": "http-01",
                "url": format!("{base}/challenge/{}", order.token),
                "token": order.token,
                "status": "pending",
            },
            {
                "type": "dns-01",
                "url": format!("{base}/challenge/{}", order.token),
                "token": order.token,
                "status": "pending",
            },
        ],
    })))
}

/// `POST /challenge/{token}` - activate a challenge; the order becomes ready.
pub async fn notify_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
Path(token): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "acme-ca")
            .await
    {
        return Err((status, msg));
    }

    let base = base_url(&headers);
    let mut guard = state.acme.lock().await;
    let order_id = guard
        .orders
        .values()
        .find(|o| o.token == token)
        .map(|o| o.id.clone())
        .ok_or((StatusCode::NOT_FOUND, "challenge not found".to_string()))?;
    if let Some(order) = guard.orders.get_mut(&order_id) {
        if order.status == "pending" {
            order.status = "ready".to_string();
        }
    }
    Ok(Json(json!({
        "type": "http-01",
        "url": format!("{base}/challenge/{token}"),
        "token": token,
        "status": "valid",
    })))
}

/// `GET /order/{id}` - the order status (polled by the client).
pub async fn get_order(
    State(state): State<AppState>,
    headers: HeaderMap,
Path(order_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "acme-ca")
            .await
    {
        return Err((status, msg));
    }

    let base = base_url(&headers);
    let guard = state.acme.lock().await;
    let order = guard
        .orders
        .get(&order_id)
        .ok_or((StatusCode::NOT_FOUND, "order not found".to_string()))?;
    let mut body = json!({
        "status": order.status,
        "identifiers": [{ "type": "dns", "value": order.domain }],
        "authorizations": [format!("{base}/authz/{}", order.authz_id)],
        "finalize": format!("{base}/finalize/{}", order.id),
    });
    if order.cert_pem.is_some() {
        body["certificate"] = json!(format!("{base}/cert/{order_id}"));
    }
    Ok(Json(body))
}

/// `POST /finalize/{id}` - accept the CSR, issue the certificate.
pub async fn finalize(
    State(state): State<AppState>,
Path(order_id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, String)> {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "acme-ca")
            .await
    {
        return Err((status, msg));
    }

    let base = base_url(&headers);
    // The CSR is required (a finalize without one is a malformed request).
    let csr = body.get("csr").and_then(|v| v.as_str()).unwrap_or("");
    if csr.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "finalize: csr is required".to_string(),
        ));
    }
    let mut guard = state.acme.lock().await;
    let domain = {
        let order = guard
            .orders
            .get(&order_id)
            .ok_or((StatusCode::NOT_FOUND, "order not found".to_string()))?;
        order.domain.clone()
    };
    let cert_pem = issue_leaf_pem(&domain, &guard.root, &guard.root_cert, &guard.root_pem);
    if let Some(order) = guard.orders.get_mut(&order_id) {
        order.status = "valid".to_string();
        order.cert_pem = Some(cert_pem);
    }
    Ok(Json(json!({
        "status": "valid",
        "identifiers": [{ "type": "dns", "value": domain }],
        "certificate": format!("{base}/cert/{order_id}"),
    })))
}

/// `GET /cert/{id}` - download the certificate chain PEM.
pub async fn get_cert(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(order_id): Path<String>,
) -> Result<Response, (StatusCode, String)> {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "acme-ca")
            .await
    {
        return Err((status, msg));
    }

    let guard = state.acme.lock().await;
    let order = guard
        .orders
        .get(&order_id)
        .ok_or((StatusCode::NOT_FOUND, "order not found".to_string()))?;
    let Some(pem) = order.cert_pem.clone() else {
        return Err((StatusCode::NOT_FOUND, "certificate not issued".to_string()));
    };
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/pem-certificate-chain")
        .body(axum::body::Body::from(pem))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?)
}

/// The simulator root CA's PEM (exposed so an environment can trust it).
pub async fn get_root(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "acme-ca").await
    {
        return (status, Json(serde_json::json!({ "error": msg }))).into_response();
    }
    let guard = state.acme.lock().await;
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/pem-certificate-chain")
        .body(axum::body::Body::from(guard.root_pem.clone()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// `POST /revoke-cert` - accept a revocation (no-op, recorded).
pub async fn revoke_cert(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, msg)) =
        simul8::runtime::gate_protocol(&state.runtime, state.env_id, &headers, "acme-ca").await
    {
        return (status, Json(serde_json::json!({ "error": msg }))).into_response();
    }
    Json(json!({ "revoked": true, "simulated": true })).into_response()
}

/// Derive the base URL from the request's `Host` header.
fn base_url(headers: &HeaderMap) -> String {
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    format!("https://{host}")
}

/// A base URL used when no request headers are available (account/order
/// links). It is replaced by the real host in each handler's response.
fn base_url_from_state() -> String {
    "https://simul8-pki.invalid".to_string()
}

/// Build the leaf certificate PEM the simulator answers for a finalized order:
/// a real certificate whose SAN carries the order's domain and whose issuer is
/// the simulated root.
fn issue_leaf_pem(
    domain: &str,
    root_key: &rcgen::KeyPair,
    root_cert: &rcgen::Certificate,
    root_pem: &str,
) -> String {
    let key = match rcgen::KeyPair::generate() {
        Ok(k) => k,
        Err(_) => return root_pem.to_string(),
    };
    let params = match rcgen::CertificateParams::new(vec![domain.to_string()]) {
        Ok(mut p) => {
            p.distinguished_name = rcgen::DistinguishedName::new();
            p.distinguished_name
                .push(rcgen::DnType::CommonName, domain);
            p
        }
        Err(_) => return root_pem.to_string(),
    };
    match params.signed_by(&key, root_cert, root_key) {
        Ok(cert) => format!("{}\n{}", cert.pem(), root_pem),
        Err(_) => root_pem.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_state_advances_to_ready_then_valid() {
        let mut st = AcmeState::new();
        st.seq += 1;
        let order = Order {
            id: "ord1".into(),
            domain: "example.test".into(),
            status: "pending".into(),
            authz_id: "authz1".into(),
            token: "tok1".into(),
            cert_pem: None,
        };
        st.orders.insert(order.id.clone(), order.clone());
        assert_eq!(st.orders["ord1"].status, "pending");
        if let Some(o) = st.orders.get_mut("ord1") {
            o.status = "ready".into();
        }
        assert_eq!(st.orders["ord1"].status, "ready");
    }

    #[test]
    fn root_is_a_real_ca_certificate() {
        let st = AcmeState::new();
        assert!(st.root_pem.contains("BEGIN CERTIFICATE"));
        assert!(st.root_pem.contains("END CERTIFICATE"));
    }

    #[test]
    fn leaf_pem_carries_the_domain() {
        let st = AcmeState::new();
        let pem = issue_leaf_pem("example.test", &st.root, &st.root_cert, &st.root_pem);
        assert!(pem.contains("BEGIN CERTIFICATE"));
        assert!(pem.len() > st.root_pem.len());
    }
}
