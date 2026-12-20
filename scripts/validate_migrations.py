#!/usr/bin/env python3
"""Fail-closed checks for the SQLx migration set and backend readiness.

Read-only repository check; it never connects to a database or runs DDL.

- Filenames are unique, sorted and non-empty.
- Migrations after the October baseline are additive, except a reviewed
  destructive migration listed in REVIEWED_DROPS, which may only
  `DROP TABLE IF EXISTS` the tables named for it and never a kept table.
- Readiness derives its required versions from the embedded migration set
  (sqlx::migrate!), so it cannot drift from the files again (regression:
  readiness required 12 of 22 migrations, audit 2026-11-30), and it checks the
  core relations the running code needs.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION_RE = re.compile(r"^(\d{12})_[a-z0-9_]+\.sql$")
BASELINE_LAST = 202610100001  # pre-review baseline; later files are policed
KEPT_TABLES = (
    "organizations", "organization_members", "organization_invitations",
    "organization_login_challenges", "customer_profiles", "customer_profile_update_receipts",
    "account_beneficiaries", "account_beneficiary_receipts",
    "business_webhooks", "business_webhook_receipts",
    "business_api_credentials", "business_api_credential_receipts",
    "account_smart_account_payment_receipts",
    "organization_member_events", "organization_invite_links", "business_webhook_deliveries",
    "business_webhook_queue", "account_sessions",
)
REVIEWED_DROPS = {
    202612020001: (
        "business_payment_receipts", "business_payment_events", "business_payment_decisions",
        "business_payment_requests", "payment_events", "payment_lifecycle", "worker_checkpoints",
        "account_smart_account_payments", "account_smart_account_deploy_receipts",
        "account_smart_account_deployments", "account_smart_account_receipts", "account_smart_accounts",
        "business_invoice_receipts", "business_invoices", "account_settlement_receipts",
        "account_settlement_outbox", "account_settlement_events", "account_settlement_lifecycles",
        "customer_payment_instruction_receipts", "customer_payment_instruction_events",
        "customer_payment_instructions", "customer_ciphertext_draft_receipts", "customer_ciphertext_drafts",
        "business_review_records", "business_review_requests", "stellar_contract_event_journal",
        "stellar_contract_event_cursors", "stellar_ledger_observer", "settlement_outbox",
        "settlement_transition_log", "provider_event_inbox", "settlement_intents", "corridors",
    ),
}
REQUIRED_TABLES = (
    "organizations", "organization_members", "organization_invitations",
    "organization_login_challenges", "customer_profiles", "customer_profile_update_receipts",
)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sql_only(source):
    stripped = re.sub(r"--[^\n]*", "", source)
    stripped = re.sub(r"\bON\s+DELETE\s+(RESTRICT|CASCADE)\b", "", stripped, flags=re.I)
    return re.sub(r"'(?:''|[^'])*'", "''", stripped)


def validate_sources(files, server):
    versions = []
    for name, source in files:
        parsed = VERSION_RE.fullmatch(name)
        require(parsed is not None, f"invalid migration filename {name}")
        version = int(parsed.group(1))
        versions.append(version)
        require(bool(source.strip()), f"migration {version} is empty")
        if version <= BASELINE_LAST:
            continue
        sql = sql_only(source)
        if version in REVIEWED_DROPS:
            allowed = set(REVIEWED_DROPS[version])
            statements = [s.strip() for s in sql.split(";") if s.strip()]
            for statement in statements:
                m = re.fullmatch(r"DROP TABLE IF EXISTS ([a-z_]+)", statement)
                require(m is not None, f"reviewed drop {version} may only DROP TABLE IF EXISTS: {statement[:60]}")
                require(m.group(1) in allowed, f"reviewed drop {version} drops unlisted table {m.group(1)}")
                require(m.group(1) not in KEPT_TABLES, f"reviewed drop {version} drops kept table {m.group(1)}")
            continue
        require("CREATE TABLE IF NOT EXISTS" in source
                or re.search(r"CREATE (UNIQUE )?INDEX IF NOT EXISTS", source) is not None,
                f"additive migration {version} must create tables or indexes safely")
        require(not re.search(r"\b(DROP|TRUNCATE|DELETE|UPDATE|GRANT|REVOKE)\b", sql, re.I),
                f"migration {version} performs unreviewed destructive or permission SQL")
    require(versions == sorted(versions) and len(versions) == len(set(versions)),
            "SQLx migration filenames must be unique and sorted")
    require("REQUIRED_SCHEMA_VERSIONS: [i64;" not in server,
            "readiness must not hand-maintain a migration list; derive it from sqlx::migrate!")
    require('sqlx::migrate!("./migrations")' in server and "fn required_schema_versions" in server,
            "readiness must derive required versions from the embedded migrations")
    query = server.split("async fn database_schema_state", 1)
    require(len(query) == 2, "server.rs must define database_schema_state")
    for table in REQUIRED_TABLES:
        require(f"to_regclass('{table}')" in query[1], f"backend readiness missing {table}")
    return len(versions)


def main():
    files = [(p.name, p.read_text()) for p in sorted((ROOT / "migrations").glob("*.sql"))]
    count = validate_sources(files, (ROOT / "src/server.rs").read_text())
    print(f"PASS: {count} SQLx migrations; readiness requires all of them; only reviewed drops are destructive")


if __name__ == "__main__":
    main()
