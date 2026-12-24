# Simul8:Pki - Detailed Design Document

> Wire-level design of the upstream ACME CA and DNS provider API. For the
> overview read `README.md`; business functionality `BUSINESS.md`. Design of
> record: `../../design/sentin8-simul8-simulators-design.md` §2.5.

## 1. Scope & Context

**Owns** IDN-4 (an RFC 8555 upstream ACME CA) and IDN-5 (a Cloudflare-compatible
DNS provider API). **Does NOT own** the platform's own CA (Sentin8:Acme owns
that), policy, or any live traffic.

```mermaid
graph TD
    subgraph PKI["simul8:pki (schema pki)"]
        A["acme: RFC 8555 CA"]
        D["dns_provider: zones + records"]
        MGMT["shared management (runtime)"]
    end
    SVC["sentin8:acme upstream relay"] --> A
    SVC --> D
    A --> DB[("pki.runs")]
```

## 2. Runtime Architecture

Boot on `sentin8-shell`; `build_state` builds the shared
`simul8::runtime::SimulatorState` for the pki family, initializes the ACME CA
state (a real root certificate) and the DNS state, and resolves the environment
from `SIMUL8_PKI_ENV_ID`.

## 3. Data Model

Schema `pki`, database `simul8`, role `simul8_pki_service` (`bypass_rls: false`):
`simulators`, `scenarios`, `runs`, `seeds`, `outbox`, `audit_journal` - every
tenant table `ENABLE` + `FORCE ROW LEVEL SECURITY`.

## 4. API Surface

| Method | Path | Who calls it | Auth |
|---|---|---|---|
| GET | `/directory` | ACME client | none |
| HEAD/GET | `/new-nonce` | ACME client | none (returns `Replay-Nonce`) |
| POST | `/new-account` | ACME client | JWS |
| POST | `/new-order` | ACME client | JWS |
| GET | `/order/{id}` | ACME client | JWS |
| GET | `/authz/{id}` | ACME client | JWS |
| POST | `/challenge/{token}` | ACME client | JWS |
| POST | `/finalize/{id}` | ACME client | JWS |
| GET | `/cert/{id}` | ACME client | JWS |
| GET | `/root` | operator / test | none |
| GET | `/zones` | DNS provider client | bearer |
| GET/POST | `/zones/{zone}/dns_records` | DNS provider client | bearer |
| DELETE | `/zones/{zone}/dns_records/{id}` | DNS provider client | bearer |
| GET | `/v1/health` | fleet probe | none |
| - | `/v1/simulators`, `/v1/scenarios`, `/v1/runs`, `/v1/reset`, `/v1/admin/*` | console, Dash | `simul8:pki:simulator:{read,write}` |

## 5. Cross-Cutting Concerns

Shield authorization, tenant + RLS, outbox events, audit journal.

## 6. Failure Modes & Recovery

| Failure | Behaviour |
|---|---|
| Unknown order/authz | 404 |
| Finalize without a CSR | 400 |
| Certificate before finalize | 404 |
| Unknown zone | creates a new zone id (`ensure_zone`) |

## 7. Concurrency & Performance Model

The ACME and DNS states are `Mutex`-guarded; certificate generation runs under
the lock at finalize.

## 8. Invariants, Insecure-Defaults Rejected, Unsafe Rationale

- A finalized order issues a certificate whose SAN is the order's domain.
- The root is a real CA certificate (`rcgen`).
- No `unsafe` code.

## 9. Testing Strategy

- Unit: root is a real CA certificate; leaf carries the domain; zone reuse.
- Integration: the ACME flow and DNS API against a live schema.
- E2E: `sentin8:acme` against the simulator.

## 10. Open Questions

- Multiple certificates per order; revocation enforcement.
