# Simul8:Pki - Business Requirements & Functionality

> Audience: product owners, business analysts, and anyone evaluating what
> Simul8:Pki **does for the business**. For architecture read `README.md`;
> for wire-level detail read `DESIGN.md`.

## 1. Business Purpose

- Issue TLS certificates through a simulated public CA without a live account.
- Exercise the DNS-01 challenge flow without a DNS provider account.
- Test the ACME order lifecycle (pending, ready, valid) end to end.

## 2. Business Scope (What the Service Provides)

| Capability | What it does |
|---|---|
| RFC 8555 ACME CA | Serves the directory, nonce, account, order, authz, challenge, finalize and certificate endpoints |
| Real certificate issuance | Issues a real leaf certificate signed by a simulated CA root, with the domain as SAN |
| Cloudflare-compatible DNS API | Serves zones and TXT records for `_acme-challenge` |

### What the service does NOT own

| Concern | Owner |
|---|---|
| The platform's own CA hierarchy | Sentin8:Acme |
| TLS termination | sentin8-tls |

## 3. Business Capabilities

| Area | Business rule |
|---|---|
| Real certificates | Each finalized order's leaf carries the order's domain as SAN |
| Order lifecycle | `pending -> ready -> valid` |
| Idempotent zone | A zone name maps to one zone id |

## 4. Business Events (Outbound)

| Event | When it fires |
|---|---|
| `simul8:pki:order:created` | An order is created |
| `simul8:pki:certificate:issued` | A certificate is issued |

## 5. Business Rules & Invariants

1. A finalized order issues a real certificate.
2. The replay nonce is fresh per `new-nonce`.
3. Every interaction is recorded.

## 6. Target-User Roles & Use Cases

| Persona | What they do with Simul8:Pki |
|---|---|
| Developer | Points `SENTIN8_ACME_UPSTREAM_DIRECTORY_URL` at the simulator |
| QA | Drives a wildcard order through the DNS provider |

## 7. KPIs / Success Criteria

| KPI | Target |
|---|---|
| ACME fidelity | The upstream relay completes an order against the simulator |
| Real certificates | The issued chain parses with the domain as SAN |

## 8. Dependencies & Reliance on Other Services

Sentin8:Auth (identity), Shield (authorization), Sentin8:Bus (events),
Sentin8:Sys (audit).

## 9. Acceptance Criteria

1. The ACME directory and full order flow complete against the simulator.
2. The DNS provider API creates and clears the `_acme-challenge` TXT record.
3. A finalized order's certificate carries the domain as SAN.

## 10. Open Business Questions

- Multiple certificates per order; revocation enforcement.
