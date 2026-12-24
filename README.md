# Simul8:Pki

**Website: [simul8.sentin8.dev](https://simul8.sentin8.dev/)** - the product pages, the per-service design of record, and the security model.

The upstream ACME CA and DNS provider API simulator (IDN-4, IDN-5).

## 1. Summary

Simul8:Pki serves the two outside-world protocols `sentin8:acme`'s upstream
relay needs:

- the **RFC 8555 ACME directory** (`GET /directory`, `HEAD /new-nonce`,
  `POST /new-account`, `POST /new-order`, `GET /authz/{id}`,
  `POST /challenge/{token}`, `GET /order/{id}`, `POST /finalize/{id}`,
  `GET /cert/{id}`);
- the **Cloudflare-compatible DNS provider API** (`GET /zones`,
  `GET/POST /zones/{zone}/dns_records`, `DELETE /zones/{zone}/dns_records/{id}`).

An environment's `SENTIN8_ACME_UPSTREAM_DIRECTORY_URL` (or
`SENTIN8_ACME_DNS_API_BASE`) can point at the simulator unchanged.

## 2. Motivation

`sentin8:acme` had an integration-test mock directory and no way to drive the
upstream relay or the DNS-01 challenge without a public CA or a DNS account.

## 3. Architecture & High-Level Design

```mermaid
graph TD
    ACME["sentin8:acme upstream relay"] -->|"RFC 8555 directory + flow"| A["acme: /directory /new-order /finalize"]
    ACME -->|"Cloudflare-compatible API"| D["dns_provider: /zones /zones/{z}/dns_records"]
    A --> CA[("rcgen root + issued leaf")]
    D --> REC[("DNS records")]
    OP["operator console / Dash"] --> MGMT["shared management surface"]
```

## 4. Key Traits and Data Structures

- **Real certificate issuance**: the simulated CA root is a real self-signed CA
  certificate; each finalized order issues a real leaf certificate whose SAN
  carries the order's domain, signed by that root (`rcgen`).
- **The ACME order state machine**: `pending -> ready -> valid`.
- **The DNS provider state**: zones keyed by name, TXT records keyed by zone id.

## 5. Rationale, Trade-offs, and Alternatives

- **Why real certificates**: a client that parses the chain gets a valid
  certificate shape it can validate against the simulator's root (exposed at
  `GET /root`).
- **Why the Cloudflare API shape**: `sentin8:acme` already speaks it
  (`dns01.rs`); a sandbox environment's `SENTIN8_ACME_DNS_API_BASE` points at
  the simulator.

## 6. Internal Implementation & Invariants

- Every finalized order issues a certificate whose SAN is the order's domain.
- The replay nonce is a fresh UUID per `new-nonce`.
- Every interaction is recorded in the run log and audit journal.

## 7. Unresolved Questions / Future Designs

- Multiple certificates per order and revocation enforcement land with the
  ACME scenario layer.

## Documentation map

`README.md`, `DESIGN.md`, `BUSINESS.md`. Design of record:
`../design/sentin8-simul8-simulators-design.md` §2.5 IDN-4, IDN-5.
