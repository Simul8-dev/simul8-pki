// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Simul8:Pki
// SPDX-License-Identifier: Apache-2.0

//! # Simul8:Pki - the upstream ACME CA and DNS provider
//!
//! Owns the outside-world protocols of COMM-4 and COMM-10 (design of record
//! §2.1):
//!
//! - **IDN-4**: the upstream ACME CA (`sentin8:acme`'s RFC 8555 client drives
//!   a directory, nonce, account, order, challenge, finalize, certificate).
//! - **IDN-5**: the Cloudflare-compatible DNS provider API for the
//!   `_acme-challenge` TXT record.
//!
//! Design reference: `simul8/DESIGN.md` and
//! `../design/sentin8-simul8-simulators-design.md` §2.1, §4.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// HTTP handlers: the management helpers and simulator endpoints.
pub mod handlers;
/// OpenAPI spec assembly.
pub mod openapi;
/// Service self-registration declarations.
pub mod registration;
/// The upstream ACME CA (IDN-4).
pub mod acme;
/// The DNS provider API (IDN-5).
pub mod dns_provider;
/// Axum state construction and the router.
pub mod server;
