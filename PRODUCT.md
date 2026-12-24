# Simul8:Pki - the upstream ACME CA and DNS provider API

The two outside-world protocols the platform's ACME upstream relay needs, so a
certificate issuance and a DNS-01 challenge can be exercised end to end.

## What it stands in for

- **The RFC 8555 ACME directory** - `GET /directory`, `HEAD /new-nonce`,
  `POST /new-account`, `POST /new-order`, `GET /authz/{id}`,
  `POST /challenge/{token}`, `GET /order/{id}`, `POST /finalize/{id}`,
  `GET /cert/{id}`
- **The Cloudflare-compatible DNS provider API** - `GET /zones`,
  `GET/POST /zones/{zone}/dns_records`,
  `DELETE /zones/{zone}/dns_records/{id}`

## How an environment adopts it

An environment's `SENTIN8_ACME_UPSTREAM_DIRECTORY_URL` (or
`SENTIN8_ACME_DNS_API_BASE`) points at the simulator unchanged.

## What it guarantees

The certificates are **real certificate shapes** under the simulator's own
root, exposed at `GET /root` - a client parses the chain and validates it
against that root, so the platform's real parsing and verification code runs.
The simulator never mints a certificate a public CA would trust.

## Full documentation

- [Architecture (DDD)](design)
- [Business rules (BRD)](business)
- [Security](security)
- [Overview (repo README)](/docs/reference/pki/)
