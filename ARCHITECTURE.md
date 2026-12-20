# Architecture

One Axum application (`src/server.rs`), deployed to Vercel as a single serverless function (`api/axum.rs`, `vercel.json`), backed by PostgreSQL (Neon) and Stellar Testnet RPC.

```mermaid
flowchart LR
  D["User's device<br/>keys, notes, witnesses, proving"]:::device
  F["App server (frontend BFF)<br/>session, HMAC-signed requests"]:::server
  subgraph B["This repository, on Vercel"]
    AC["Account and business routes<br/>account_*.rs, business_onboarding.rs,<br/>organization_team.rs, team_invites.rs"]:::server
    PR["private_relay.rs<br/>signs as a shared channel account"]:::server
    OZ["oz_relay.rs<br/>pays fees for passkey accounts"]:::server
    TX["transaction.rs<br/>status read from RPC"]:::server
    HI["api/history.mjs<br/>pool events older than ~7 days"]:::server
    AR["api/history-archive.mjs<br/>scheduled archive pass"]:::server
  end
  DB[("PostgreSQL")]:::server
  S["Stellar Testnet<br/>RPC and pools"]:::public
  D -->|"signed-in requests"| F
  F --> AC
  F -->|"pool transaction with its proof"| PR
  F -->|"deployment or deposit,<br/>signed on the device"| OZ
  PR -->|"signed transaction, back through the app"| D
  D -->|"submits it"| S
  OZ -->|"submits it"| S
  TX --> S
  D -->|"read public events"| HI
  AC --> DB
  PR -->|"day-keyed hashes, two days"| DB
  OZ -->|"limits and used nonces"| DB
  HI --> DB
  AR --> DB
  AR -->|"public events"| S
  classDef device fill:#80f6db,stroke:#031419,color:#031419
  classDef public fill:#ffd9a0,stroke:#031419,color:#031419
  classDef server fill:#dfe9ec,stroke:#031419,color:#031419
```

Green stays on the user's device; no arrow from it carries a key, note or witness. Orange is public on Stellar. Grey is a StealthBridge server; what it stores is in [PRIVACY-MODEL.md](PRIVACY-MODEL.md).

Because it is serverless, nothing here runs continuously. The pool history archive is filled by scheduled passes instead (Vercel Cron daily, a GitHub workflow hourly); see [indexer/DEPLOY.md](indexer/DEPLOY.md).

## Routes

Public, read-only (documented in `api/openapi.yaml`):

| Route | Answers |
| --- | --- |
| `GET /health` | The process is up |
| `GET /ready` | RPC fresh and database schema current; `database: schema-behind` when any embedded migration is missing |
| `GET /v1/diagnostics`, `GET /v1/diagnostics/features` | Dependency and per-feature readiness (`account_beneficiaries`, `relay`, `private_payments`) |
| `GET /v1/network` | Latest Testnet ledger |
| `GET /v1/wallet/classic-recipient/{address}`, `GET /v1/wallet/recipient/{address}` | Whether a `G…`/`M…` account or a `C…`/`W…` contract exists, never ownership |
| `GET /v1/transactions/{hash}` | Transaction status from RPC, the only source for "confirmed" |

Account routes (called by the frontend BFF, each request HMAC-signed for one account, method, path, body, fresh timestamp and single-use nonce; `src/account_auth.rs`):

`/v1/account/profile`, `/v1/account/directory`, `/v1/account/beneficiaries`, `/v1/account/business-onboarding`, `/v1/account/team-invites`, `/v1/account/organizations/{id}/team`, `/v1/business/webhooks` (with `/test` and `/deliveries`), `/v1/business/api-credentials`, `/v1/business/payouts`, `/v1/account/anchor-transfers`, `/v1/account/sessions`, the fee relay `POST /v1/account/smart-accounts/oz/relay`, and the hidden-sender relay `/v1/relay/private/{lease,sign,release}`.

Also: `GET /v1/relay/private/status` (public), `POST /v1/relay/private/top-up` (scheduled monitor, Testnet only), `POST /v1/client-errors` (error reports without user data), and `/v1/history`, `/v1/history/health`, `/v1/history/archive` (Node functions in `api/`).

## Fee relay (`src/oz_relay.rs`)

Pays fees for an OpenZeppelin `stellar-accounts` passkey account and nothing else: account deployment from the pinned WASM, and pool `transact` on the four locked Testnet pools with exactly the authorisation tree the pool demands. It never has admin rights and never signs for users; their passkey signs the authorisation entries. Testnet (and an opt-in local network) only. A customer wallet may not be the sender of an in-pool transfer or withdrawal (`POOL_SENDER_LINKABLE`).

## Hidden-sender relay (`src/private_relay.rs`)

The pool makes every transaction's sender public. For private sends and withdrawals the device builds the transaction with one of our shared channel accounts as sender; this relay checks that it is exactly one `transact` on a locked pool and not a deposit, signs as that channel, and the device submits it. It never sees keys or private amounts.

## Relay tokens (`src/relay_tokens.rs`)

Both relays take one blind-signed token (RFC 9474) per payment, sent by the page straight to this service without its session. A signed-in device gets tokens in batches; we sign them without seeing them, so a spent token can't be traced to who asked for it. Signing keys last a week and are sealed in the database. A token spent on a lease is spent only if a channel was free; the secret lease token then covers signing and release. What remains visible is in [PRIVACY-MODEL.md](PRIVACY-MODEL.md).

## Database

Migrations live in `migrations/` and are applied only by `cargo run --bin migrate -- --apply`, by the owner, never on deploy. Applied migrations are never edited; changes are forward migrations. `202612020001` drops the tables of features removed in the confidential reset. `/ready` requires every embedded migration, so a database behind its code says so.

## What is not here

Signing, proving, keys, notes and witnesses (customer device, via the SDK). Contract code (upstream, pinned in the contracts repository).
