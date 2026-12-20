#!/usr/bin/env python3
"""Offline guard for the published OpenAPI: public routes are read-only GETs
(plus the reviewed read-only history JSON-RPC POST and the scrubbed client error report
POST), and fintech payment records, which need an API key.

Private payments are proven and submitted on the customer's device; the public
API documents no route that moves money: a payment record holds an id, a status
and a public transaction hash. Account routes are
authenticated BFF calls and are not part of this public document.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "api/openapi.yaml"
METHOD = re.compile(r"^    (get|post|put|patch|delete):\s*$")
ROUTE = re.compile(r"^  (/[^\s:]+):\s*$")
ALLOWED = {"/v1", "/v1/diagnostics", "/v1/diagnostics/features",
           "/health", "/ready", "/internal/metrics", "/v1/network",
           "/v1/wallet/recipient/{address}", "/v1/wallet/classic-recipient/{address}",
           "/v1/transactions/{hash}", "/v1/history/health", "/v1/history",
           "/v1/relay/private/status", "/v1/client-errors"}
# Reviewed exception: the SPP bootnode protocol is JSON-RPC over POST, but
# read-only (getEvents/getLatestLedger over archived public chain data).
READ_ONLY_RPC = {"/v1/history"}
# Reviewed exception: scrubbed client error reports (no addresses, keys,
# hashes, blobs, seed-like runs, URL queries or amounts are stored). It moves
# no value and returns no data.
SCRUBBED_REPORTS = {"/v1/client-errors"}
# Payment records for fintechs: API key, no recipient, no amount, moves no value.
PROVIDER = {"/v1/payments": ["get", "post"], "/v1/payments/{id}": ["get"],
            "/v1/payments/{id}/transaction": ["post"]}
DISCLOSURE = "never receives keys, notes, witnesses or proofs"


def verify(text: str) -> int:
    if not re.search(r"(?m)^openapi: 3\.1\.0\s*$", text):
        raise ValueError("OpenAPI 3.1.0 required")
    if text.count("\npaths:\n") != 1 or text.count("\ncomponents:\n") != 1:
        raise ValueError("OpenAPI must contain exactly one paths and components mapping")
    if DISCLOSURE not in " ".join(text.split()):
        raise ValueError("missing client-side proving disclosure")
    prefix, rest = text.split("\npaths:\n", 1)
    paths_text, schemas = rest.split("\ncomponents:\n", 1)
    if not prefix.startswith("openapi:") or "  schemas:\n" not in schemas:
        raise ValueError("missing API metadata or component schemas")
    routes = {}
    active = None
    for line in paths_text.splitlines():
        route = ROUTE.fullmatch(line)
        if route:
            active = route.group(1)
            if active in routes or active not in ALLOWED | set(PROVIDER):
                raise ValueError(f"unknown or duplicate route: {active}")
            routes[active] = []
        operation = METHOD.fullmatch(line)
        if operation:
            if active is None:
                raise ValueError("operation without route")
            routes[active].append(operation.group(1))
    if set(routes) != ALLOWED | set(PROVIDER):
        raise ValueError("documented routes do not match reviewed API inventory")
    for path, methods in routes.items():
        if methods != PROVIDER.get(path, ["post"] if path in READ_ONLY_RPC | SCRUBBED_REPORTS else ["get"]):
            raise ValueError(f"unexpected method on {path}: {methods}")
    if "payments: {type: string, const: disabled}" not in schemas:
        raise ValueError("readiness must state that the server executes no payments")
    if "schema-behind" not in schemas:
        raise ValueError("readiness must distinguish a database whose schema is behind")
    return len(routes)


def main() -> None:
    count = verify(PATH.read_text())
    print(f"PASS: {count} public routes: read-only, plus client error reports and API-key payment records")


if __name__ == "__main__":
    main()
