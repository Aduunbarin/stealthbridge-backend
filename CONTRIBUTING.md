# Contributing to StealthBridge backend

Thank you for contributing to the server-side services for StealthBridge, an open-source Stellar platform for private cross-border stablecoin payments for individuals, businesses and fintechs.

Read these documents before changing the API or data model:

- [README](README.md) — service responsibilities, routes, configuration and local setup;
- [Architecture](ARCHITECTURE.md) — service boundaries and request flow;
- [Privacy model](PRIVACY-MODEL.md) — data that must remain on the client and what the ledger reveals;
- [Roadmap](ROADMAP.md) — backend delivery priorities;
- [API specification](api/openapi.yaml) — public wire contract.

For a cross-repository change, inspect the SDK's generated API types and the frontend BFF consumer before changing a response or route.

## Local development

Requirements: stable Rust, PostgreSQL 16 and Python 3.11 or newer for repository guards. Docker or Podman is suitable for a disposable local database.

```bash
docker run -d --rm --name sb-pg \
  -e POSTGRES_USER=sb -e POSTGRES_PASSWORD=dev -e POSTGRES_DB=sb \
  -p 55432:5432 postgres:16

export DATABASE_URL=postgres://sb:dev@localhost:55432/sb
export STELLAR_RPC_URL=https://soroban-testnet.stellar.org
export STEALTHBRIDGE_ACCOUNT_BRIDGE_SECRET="$(openssl rand -hex 32)"

cargo run --bin migrate -- --apply   # local disposable database only
cargo run --bin api-server
```

Never point local tests at the production or preview Neon database. They share a store; both are off limits for test writes.

## Required checks

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
DATABASE_URL=postgres://sb:dev@localhost:55432/sb cargo test --all-targets --locked
python3 scripts/validate_migrations.py
python3 scripts/verify_readonly_openapi.py
python3 scripts/verify_openapi_routes.py
for test in scripts/test_*.py; do python3 -m unittest "$test"; done
```

Use a fresh, throwaway PostgreSQL database for integration tests. Tests may apply migrations and write records; they must never run against a shared production/preview database.

## Data, privacy and authorization rules

- Never accept or persist customer spending/viewing keys, shielded keys, plaintext notes, witnesses or proof secrets.
- Treat the Stellar ledger and verified partner callbacks as the source of truth for payment status. Never infer `confirmed`, `settled` or `paid` from a frontend assertion.
- Account and organization routes must be tenant-scoped and enforce server-side membership and role checks on every request.
- Use strict validation, bounded request/response sizes, timeouts, rate limits and stable error envelopes.
- API credentials must be stored as hashes; webhook signing secrets must be protected, shown only when created where applicable, and never logged.
- Webhook delivery must sign the exact payload, include replay protection material and record attempts without leaking secret values.
- A public event indexer may retain public chain data needed for note discovery, but it must not receive or decrypt note secrets.
- Do not add a backend route that signs or submits customer payments. Keep the customer's authorisation and proof generation in the SDK/client.

## Database and migration discipline

- Never edit an applied SQLx migration. Add a new forward migration.
- Keep migrations additive unless a destructive change is explicitly reviewed and authorised.
- Validate migration ordering, checksums and rollback/recovery considerations.
- New code that depends on a migration must fail closed or report a truthful unavailable state until the required schema is present.
- Production migrations are controlled operations. Do not apply migrations to production or preview as part of an ordinary code contribution; follow the maintainer's explicit rollout procedure.

## API and cross-repository compatibility

- Update `api/openapi.yaml` with every public route or wire-model change.
- Regenerate/check SDK API types and update SDK validators and frontend consumers in the same coordinated change.
- Keep status enums, error codes and pagination semantics stable. Add new error codes; do not silently repurpose existing ones.
- Add contract tests for malformed payloads, absent fields, stale chain data, retry behavior, replay and permission failures.
- Separate Stellar settlement from fiat payout. A confirmed transaction does not prove that an anchor has paid out local currency.

## Security and release discipline

Report vulnerabilities privately through [SECURITY.md](SECURITY.md). Never include private keys, real customer records, KYC documents, production credentials or shielded payment material in public issues, tests or logs.

External contributors should work in a fork or topic branch and submit a focused pull request for maintainer review; never push directly to the organization's `main`. A push to `main` can deploy the service. Maintainers must run the full gate and verify live health/readiness after release. Never force-push or rewrite shared history.

Use Conventional Commits where practical (`feat(scope):`, `fix(scope):`, `security(scope):`, `docs(scope):`). Keep one concern per change and include a regression test for a defect where practical.

## Licensing

StealthBridge is licensed under the **Apache License, Version 2.0**. The repository root `LICENSE` contains the complete Apache-2.0 text. New contributions to this repository are submitted under Apache-2.0. Preserve copyright notices and all third-party `LICENSE` and `NOTICE` files; this project license change does not alter the licenses of upstream dependencies.
