<div align="center">

<img src="assets/stealthbridge-logo.svg" alt="StealthBridge" width="520" />

# StealthBridge backend

**The server side of private cross-border stablecoin payments on Stellar: accounts, organisations, recipient checks and a narrowly scoped fee relay. It never sees keys, notes or proofs.**

[Live API](https://stealthbridge-backend.vercel.app/v1) · [OpenAPI](api/openapi.yaml) · [Architecture](ARCHITECTURE.md) · [Privacy model](PRIVACY-MODEL.md) · [Roadmap](ROADMAP.md)

![Rust](https://img.shields.io/badge/Rust-Axum%200.8%20·%20SQLx%200.8-0f1c24)
![Network: Stellar Testnet](https://img.shields.io/badge/network-Stellar%20Testnet-0d7867)
![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-0f1c24)

</div>

---

## Contents

- [What this is](#what-this-is)
- [What it never does](#what-it-never-does)
- [Status](#status)
- [Try the live API](#try-the-live-api)
- [Routes](#routes)
- [Signed account requests](#signed-account-requests)
- [The fee relay](#the-fee-relay)
- [Readiness](#readiness)
- [Database and migrations](#database-and-migrations)
- [Getting started](#getting-started)
- [Configuration](#configuration)
- [Project layout](#project-layout)
- [Tests and checks](#tests-and-checks)
- [Deployment](#deployment)
- [Roadmap](#roadmap)
- [Contributing, security, license](#contributing-security-license)

---

## What this is

StealthBridge is open-source financial infrastructure on Stellar being built for privacy-preserving cross-border stablecoin payments for individuals, businesses and fintech providers. This Rust/Axum service supplies account identity, organization permissions, persistence, public-chain observation and provider-facing server capabilities for the shared payment platform.

Private payments are proven and submitted on the customer's device through the [SDK](https://github.com/stealthbridge-labs/stealthbridge-sdk). This Rust service (Axum, SQLx, PostgreSQL) holds only what must live on a server:

- **Identity and profiles:** the signed-in Stellar address and its preferences.
- **Organisations:** businesses, members, roles (owner, admin, operator, approver, viewer) and invitations, with tenant isolation.
- **Saved recipients:** a label and a Stellar address per contact.
- **Public chain reads:** does a recipient account or contract exist; what is a transaction's status on Stellar RPC; how fresh is the ledger.
- **A scoped fee relay** for OpenZeppelin passkey accounts (Phase 1b).
- **Fintech integration:** hashed API credentials and webhook endpoints per organisation (Phase 3).
- **Next (Phase 1):** an archive of public shielded-pool events, so devices can find their notes after Stellar RPC's ~7-day event window.

## What it never does

- Never signs a customer's transaction.
- Never receives spending or viewing keys, notes, witnesses, proofs, or the decrypted recipient or amount of a private payment.
- Never moves money, holds custody or has admin rights over any contract.
- Never connects to Stellar mainnet: it refuses any network passphrase except Testnet (and an explicitly enabled local network for tests).

## Status

| Area | Status |
| --- | --- |
| Health, readiness, per-feature readiness, Testnet ledger, transaction status, recipient checks | **Live** |
| Profiles, organizations, team, invitations and business registration | **Available** where enabled by deployment configuration and database schema |
| Saved recipients/beneficiaries | Feature-gated; check live feature readiness before relying on it |
| Fee relay for OpenZeppelin passkey accounts, allowing the four pinned Testnet pools | **Deployed**, used from Phase 1b |
| `private_payments` | Feature readiness may report **`"testnet"`** for the client-side Personal rail; the backend does not submit customer private payments |
| Event archive (indexer) | Phase 1, needs a persistent host |
| Maker-checker approvals over private sends | Phase 2 |

**Live deployment check (2026-12-02):** `/ready` returned `status: "ready"`, `stellar_rpc: "connected"`, `database: "connected"`, and `payments: "disabled"`. `/v1/diagnostics/features` reported `private_payments: "testnet"`, `relay: "configured"`, and `account_beneficiaries: "disabled"`. These are observations at the time checked, not a promise that every payment workflow is available. Service readiness confirms dependencies and schema, while `payments: "disabled"` means this backend does not execute customer payments. Recheck the live endpoints for current state.

## Try the live API

```bash
B=https://stealthbridge-backend.vercel.app
curl -s $B/v1                          # directory of public routes
curl -s $B/v1/diagnostics/features     # {"features":{"account_beneficiaries":…,"relay":…,"private_payments":"testnet"},…}
curl -s $B/v1/network                  # latest Testnet ledger: sequence, hash, close time, protocol
curl -s $B/ready                       # stellar_rpc, database, payments:"disabled"
curl -s $B/v1/wallet/classic-recipient/GAAACAQDAQCQMBYIBEFAWDANBYHRAEISCMKBKFQXDAMRUGY4DUPB7JZX
curl -s $B/v1/transactions/<64-hex-hash>
```

Open `/` in a browser for a short landing page; API clients get JSON.

## Routes

### Public, read-only

Documented in [`api/openapi.yaml`](api/openapi.yaml) (mirrored by the SDK). Every route is `GET` (except the reviewed history JSON-RPC and client error report), uncached, and rate-limited per client for RPC-backed reads (60 per minute by default, at most 120; at most 16 RPC calls in flight).

| Route | Answers |
| --- | --- |
| `GET /health` | The process is up |
| `GET /ready` | RPC fresh (ledger ≤ 180 s old) and database schema current. `payments` is always `"disabled"`: the server executes no payments |
| `GET /v1/diagnostics` | Dependency diagnostics without secrets or SQL errors |
| `GET /v1/diagnostics/features` | Which features this deployment can actually run, from schema and configuration evidence |
| `GET /v1/network` | Latest Testnet ledger, from RPC |
| `GET /v1/relay/private/status` | Hidden-sender relay health: configured, channel count, channels under the top-up threshold, lowest channel balance, last-24-hour fees against the daily budget. Counts and XLM only, never addresses |
| `GET /v1/wallet/classic-recipient/{address}` | Does a `G…` or `M…` account exist on Testnet (never ownership or asset acceptance) |
| `GET /v1/wallet/recipient/{address}` | Is a `C…` or `W…` contract instance live (never a smart-wallet or authority claim) |
| `GET /v1/transactions/{hash}` | Transaction status, ledger and close time from RPC: the only source for "confirmed" |
| `POST /v1/client-errors` | Privacy-safe client error report `{code, message, route, sdkVersion, appVersion, userAgentFamily?}`. Addresses and keys of every kind, `sbz1:` addresses, long hex, base64 blobs, seed-like word runs, URL queries and any number with a decimal point or 4+ digits are removed before storage; 20 per client per hour; rows deleted after 30 days. Stored in `client_error_reports`; there is no read endpoint (no operator auth exists beyond the metrics token), read it with SQL |
| `GET /internal/metrics` | Prometheus metrics, `Authorization: Bearer <STEALTHBRIDGE_METRICS_TOKEN>` |

### Account (called by the frontend BFF, signed per request)

| Route | Methods | Purpose |
| --- | --- | --- |
| `/v1/account/profile` | GET, PATCH | Display name, use, country of residence |
| `/v1/account/directory` | GET | Organisations the account belongs to, with role |
| `/v1/account/business-onboarding` | GET, POST, PATCH, DELETE | Create a business workspace (active on Testnet, never "verified"), rename it, delete a single-member one |
| `/v1/account/team-invites` | GET, POST | Invite by Stellar address or single-use link; accept, revoke |
| `/v1/account/organizations/{id}/team` | GET, POST | Members (owners and admins); change a role or remove a member |
| `/v1/account/beneficiaries` | GET, PUT, DELETE | Saved recipients (flag-gated) |
| `/v1/business/webhooks` | GET, PUT, DELETE | Organisation webhook endpoints (HTTPS, no private hosts); signing secret shown once |
| `/v1/business/webhooks/test` | POST | Send a signed `webhook.test` event to one endpoint now |
| `/v1/business/webhooks/deliveries` | GET | Latest delivery attempts for one endpoint |
| `/v1/business/webhooks/failed` | GET, POST | Events not delivered yet, waiting for a retry or dead-lettered (owners and admins); send one again now |
| `/v1/business/api-credentials` | GET, POST, DELETE | Issue and revoke API credentials; only a SHA-256 hash is stored |
| `/v1/business/payouts` | GET, POST | Payout requests: create (up to 50 at once), approve, reject, cancel, and name the transaction the approver sent |
| `/v1/account/anchor-transfers` | GET, PUT | Cash-in and cash-out ids and statuses, as the customer's app reports them |
| `/internal/organizations/reviews` | GET, POST | Operators activate, reject or suspend organisations (reviewer token) |
| `/v1/relay/tokens/issue` | POST | Blind-sign a batch of relay tokens for the signed-in account; `GET /v1/relay/tokens/key` is the public key |
| `/v1/account/smart-accounts/oz/relay` | POST | Fee relay for OpenZeppelin passkey accounts |

Errors use one envelope: `{"error":{"code":"…","message":"…"},"trace_id":"…"}` with stable codes (`INVALID_REQUEST`, `UNAUTHORIZED`, `NOT_FOUND`, `RATE_LIMITED`, `DEPENDENCY_UNAVAILABLE`, …). New codes are appended, never renumbered.

## Signed account requests

The browser never calls account routes directly. The frontend BFF checks the session cookie and the request origin, then signs each call with a secret shared with this service (`STEALTHBRIDGE_ACCOUNT_BRIDGE_SECRET`, at least 32 bytes):

```text
HMAC-SHA256(secret,
  "<domain>\n<METHOD>\n<path>\n<account>\n<issued-at>\n<nonce>\n<sha256(body)>\n")

x-stealthbridge-account:   G… address of the signed-in user
x-stealthbridge-issued-at: unix seconds, accepted for 30 s
x-stealthbridge-nonce:     UUID, single use (writes only)
x-stealthbridge-signature: hex HMAC
```

Each route has its own domain string (for example `stealthbridge-customer-profile-v1`), so a signature for one route can't be replayed on another. Nonces are stored and refused on reuse. See `src/account_auth.rs`.

## The fee relay

`POST /v1/account/smart-accounts/oz/relay` lets a passkey account act without holding XLM. It pays the network fee, and only for:

- deploying an OpenZeppelin `stellar-accounts` v0.8.0 account from the pinned WASM through the shared deployer; and
- `transact` on one of the **four pool contracts pinned in the privacy lock**, with exactly the authorisation tree the pool requires: one nested SAC `transfer` from the wallet to the pool for a deposit, none otherwise.

It refuses everything else, including:

- any other contract or function;
- an unknown pool (`POOL_NOT_ALLOWED`);
- a customer wallet as the sender of an in-pool transfer or withdrawal (`POOL_SENDER_LINKABLE`), because that would publicly link every private operation to one identity;
- any network except Testnet.

The customer's passkey signs the authorisation entries; the relayer only signs the envelope as fee payer. A database advisory lock serialises the relayer's sequence numbers. Fees are capped at 2 XLM per transaction.

## Readiness

`/ready` is `ready` only when the Stellar RPC ledger is fresh **and** the database has every migration in this repository applied, plus the core tables the code needs.

The required set is the migrations compiled into the binary (`sqlx::migrate!`), not a hand-written list. Before this, readiness checked 12 of 22 migrations and reported production as current with ten missing.

| `database` | Meaning |
| --- | --- |
| `connected` | Reachable, schema current |
| `schema-behind` | Reachable, at least one migration not applied (degraded, HTTP 503) |
| `unavailable` | Not reachable or didn't answer within 2 s |
| `not-configured` | No `DATABASE_URL` |

### Payment API for fintechs

Non-custodial: your own client proves and sends the private payment with the SDK. StealthBridge never receives keys, proofs, recipients or amounts. With an organisation API key (`Authorization: Bearer sb_test_…`, kept on your server):

```bash
curl -X POST $API/v1/payments -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"id":"<your uuid>","asset":"EURC","reference":"order-1001"}'          # the same id again is safe
# your client sends the payment with the SDK and gives you its transaction hash
curl -X POST $API/v1/payments/<id>/transaction -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"tx_hash":"<hash>"}'
curl $API/v1/payments/<id> -H "Authorization: Bearer $KEY"
```

`sent` means the ledger shows that transaction succeeding on the asset's pool, after the record was created. The ledger hides recipient and amount, so `sent` can't confirm either; only the payer and the recipient know them. One transaction can belong to one record. Described in `api/openapi.yaml`.

### Webhook retries

Payment events are `payout.status_changed`, `payment.status_changed` and `anchor_transfer.status_changed`. They carry ids, a status and at most a public transaction hash, never a recipient or an amount.

A failed delivery (timeout, connection error, non-2xx answer) is retried up to 8 attempts in all: after 15 minutes, then doubling to 8 hours, each delay spread by 20% either way, about a day in total. Then the event is dead-lettered with its last error and kept for 30 days. Errors only the owner can fix (invalid or private address, endpoint switched off, changed signing secret) are dead-lettered at once. A scheduled job, `/v1/jobs/webhook-retries`, runs every 15 minutes, so a retry can be that much later than planned.

Delivery is **at least once**: a retry has the same body and `x-stealthbridge-delivery` id with a new `x-stealthbridge-signature`. Receivers should ignore ids they have already handled. Test events are sent once.

## Database and migrations

PostgreSQL 16 (Neon in production). Remote connections must use TLS; plaintext is accepted only for `localhost`.

- Migrations live in [`migrations/`](migrations) and are applied **only** by `cargo run --bin migrate -- --apply`, run by the owner. Deploys never apply migrations.
- Applied migrations are never edited; every change is a forward migration. `scripts/validate_migrations.py` enforces this: new migrations must be additive unless explicitly reviewed.
- Migration `202612020001` is the one reviewed destructive migration. It drops the tables of features removed in the confidential-payments reset (corridors, settlement, observer, custom smart accounts, drafts and others) with `DROP TABLE IF EXISTS`.
- Kept tables: organisations, members, invitations, login challenges, customer profiles, beneficiaries, business webhooks and API credentials, and the relay's single-use nonce table.
- Code that needs a table degrades cleanly until its migration is applied: the feature reports `schema-missing` or is switched off by its flag.

## Getting started

Prerequisites: Rust stable, Docker or Podman, optionally the [Stellar CLI](https://github.com/stellar/stellar-cli) 30.0.1.

```bash
git clone https://github.com/stealthbridge-labs/stealthbridge-backend
cd stealthbridge-backend

docker run -d --rm --name sb-pg -e POSTGRES_USER=sb -e POSTGRES_PASSWORD=dev -e POSTGRES_DB=sb \
  -p 55432:5432 docker.io/library/postgres:16
export DATABASE_URL=postgres://sb:dev@localhost:55432/sb
export STELLAR_RPC_URL=https://soroban-testnet.stellar.org
export STEALTHBRIDGE_ACCOUNT_BRIDGE_SECRET=$(openssl rand -hex 32)

cargo run --bin migrate -- --apply     # local database only
cargo run --bin api-server             # http://127.0.0.1:8080
curl -s localhost:8080/ready
```

Point the [frontend](https://github.com/stealthbridge-labs/stealthbridge-frontend) at it with `STEALTHBRIDGE_API_URL=http://127.0.0.1:8080` and the same bridge secret.

## Configuration

| Variable | Required | Purpose |
| --- | --- | --- |
| `STELLAR_RPC_URL` | yes | Stellar RPC; the service checks it reports the Testnet passphrase. May be a comma-separated list in order of preference (at most 5, all HTTPS): a call that hits a network error, 5xx or 429 moves to the next URL and stays on the one that answered; with several URLs each must report an allowed network before first use. The history functions read the same variable. See [`indexer/DEPLOY.md`](indexer/DEPLOY.md#adding-a-managed-rpc-provider) |
| `DATABASE_URL` | for account features | PostgreSQL, TLS for remote hosts |
| `STEALTHBRIDGE_ACCOUNT_BRIDGE_SECRET` | for account routes | HMAC secret shared with the BFF (≥ 32 bytes) |
| `STEALTHBRIDGE_RELAYER_SECRET` | no | Fee-payer key for the relay; never returned or logged |
| `STEALTHBRIDGE_OPERATORS` | outside Testnet | Who may review organisations: `G…=<sha256 of that person's token>`, comma separated. Nobody when unset |
| `STEALTHBRIDGE_ANCHOR_DOMAINS` | no | Anchors the app may report transfers for; default `testanchor.stellar.org` |
| `CRON_SECRET` | for scheduled jobs | Bearer secret (≥ 32 bytes) for `/v1/history/archive`, `/v1/jobs/webhook-retries` and `POST /v1/relay/private/top-up` (Testnet only: tops up every relay channel under 100 XLM from Friendbot, answers counts only; refuses any other `STEALTHBRIDGE_NETWORK`) |
| `STEALTHBRIDGE_ACCOUNT_BENEFICIARIES_ENABLED` | no | Saved recipients (public addresses; stays off until recipients are shielded addresses) |
| `STEALTHBRIDGE_METRICS_TOKEN` | no | Bearer token for `/internal/metrics` |
| `STEALTHBRIDGE_RPC_READS_PER_MINUTE` | no | Per-client RPC read limit (default 60, max 120) |
| `STEALTHBRIDGE_ALLOW_LOCAL_NETWORK` | tests only | Lets the relay accept the standalone local network |
| `HOST`, `PORT` | no | Bind address for `api-server` (default `127.0.0.1:8080`) |

## Project layout

```text
src/
  server.rs              router, readiness, diagnostics, RPC client and rate limiting, recipient and transaction reads
  account_auth.rs        BFF request signature verification
  account_profile.rs, account_directory.rs, account_beneficiaries.rs
  business_payouts.rs, platform_payments.rs, pool_evidence.rs (what the ledger says about a payment)
  anchor_transfers.rs, organization_review.rs
  business_onboarding.rs, organization_team.rs, team_invites.rs, account_operations.rs (webhooks, API credentials)
  webhook_delivery.rs    webhook signing secrets, signatures, address policy and delivery
  authz.rs, org_auth.rs  roles, permissions, membership checks, organisation login challenges
  feature_readiness.rs   /v1/diagnostics/features
  oz_relay.rs, relayer.rs   scoped fee relay
  transaction.rs, wallet.rs, b64.rs   RPC transaction projection, StrKey parsing, strict base64
  bin/migrate.rs         the only way migrations are applied
api/
  axum.rs                Vercel serverless entry point
  openapi.yaml           public read-only API
migrations/              SQLx migrations
scripts/                 migration and OpenAPI guards, runtime probes
tests/                   integration tests against an isolated Postgres
```

## Tests and checks

```bash
export DATABASE_URL=postgres://…   # a throwaway database: tests run migrations and write rows
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
python3 scripts/validate_migrations.py
python3 scripts/verify_readonly_openapi.py
python3 scripts/verify_openapi_routes.py
for t in scripts/test_*.py; do python3 -m unittest $t; done
```

94 Rust tests, including:
- signature binding to account, method, path, body, time and nonce;
- relay allow and refuse cases, including mainnet;
- tenant isolation and membership authorisation;
- readiness requiring every migration;
- recipient and transaction projections;
- Protocol 30 address vectors (G, M, C, W).

Never point tests at the production or preview database: they share one store.

## Deployment

Pushes to `main` deploy to Vercel as one serverless function (`vercel.json` rewrites every path to `api/axum`). The process is stateless; nothing runs in the background there. The Phase 1 event archive therefore needs a persistent host, chosen by the owner.

## Roadmap

See [ROADMAP.md](ROADMAP.md) for the detailed backend delivery plan: Personal payment observation and reconciliation; passkey relay constraints; business maker-checker and batch lifecycle; provider payment APIs, credentials and signed outbound webhooks; partner cash-out integration; and Mainnet release prerequisites.

## Contributing, security, license

- [CONTRIBUTING.md](CONTRIBUTING.md): checks and rules.
- [SECURITY.md](SECURITY.md): report vulnerabilities privately through GitHub security advisories.
- [Code of Conduct](CODE_OF_CONDUCT.md).
- [Apache-2.0 license](LICENSE).

Related: [Frontend](https://github.com/stealthbridge-labs/stealthbridge-frontend) · [SDK](https://github.com/stealthbridge-labs/stealthbridge-sdk) · [Contracts](https://github.com/stealthbridge-labs/stealthbridge-contracts) · [Organisation](https://github.com/stealthbridge-labs)
