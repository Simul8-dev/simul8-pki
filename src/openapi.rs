// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:Pki
// SPDX-License-Identifier: Apache-2.0

//! OpenAPI spec for Simul8:Pki.

use utoipa::OpenApi;

/// OpenAPI spec for the Simul8:Pki simulator.
#[derive(OpenApi)]
#[openapi(
    info(title = "Simul8:Pki", version = "1.0.0"),
    paths(crate::handlers::health),
    tags(
        (name = "pki", description = "Upstream ACME CA and DNS provider API"),
        (name = "health", description = "Liveness"),
    )
)]
pub struct PkiOpenApi;

/// Serialize the OpenAPI document for the registration dump.
pub fn dump() -> serde_json::Value {
    use utoipa::OpenApi as _;
    serde_json::to_value(PkiOpenApi::openapi()).unwrap_or(serde_json::Value::Null)
}
