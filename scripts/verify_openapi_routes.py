#!/usr/bin/env python3
"""Offline guard: api/openapi.yaml lists exactly the public routes the server serves.

Served routes come from `router()` in src/server.rs and the history rewrites in
vercel.json. Each one is either documented or listed in INTERNAL with a reason.
Anything this parser does not understand fails instead of being skipped.
"""
from pathlib import Path
import json
import re

ROOT = Path(__file__).resolve().parents[1]
METHODS = {"get", "post", "put", "patch", "delete"}
IGNORED = {"layer", "options"}  # body limits and CORS preflight
BFF = "called by the StealthBridge app server only, HMAC-signed for one account"
INTERNAL = {
    ("get", "/"): "landing page for browsers, otherwise the same answer as /v1",
    ("get", "/v1/history"): "answers 405; the history JSON-RPC is POST",
    ("get", "/v1/history/archive"): "scheduled archive pass, needs the cron secret",
    ("post", "/v1/history/archive"): "scheduled archive pass, needs the cron secret",
    ("get", "/v1/jobs/webhook-retries"): "scheduled webhook retries, needs the cron secret",
    ("post", "/v1/jobs/webhook-retries"): "scheduled webhook retries, needs the cron secret",
    ("get", "/v1/relay/tokens/key"): "relay token key, read by the SDK",
    ("get", "/internal/organizations/reviews"): "operator review queue, needs a reviewer token",
    ("post", "/internal/organizations/reviews"): "operator decision, needs a reviewer token",
    ("post", "/v1/relay/private/top-up"): "scheduled Testnet top-up, needs a token",
    **{(m, p): BFF for p, methods in {
        "/v1/account/beneficiaries": "get put delete",
        "/v1/account/directory": "get",
        "/v1/account/organizations/{id}/team": "get post",
        "/v1/account/team-invites": "get post",
        "/v1/account/business-onboarding": "get post patch delete",
        "/v1/account/sessions": "get post",
        "/v1/account/profile": "get patch",
        "/v1/account/smart-accounts/oz/relay": "post",
        "/v1/relay/private/lease": "post",
        "/v1/relay/tokens/issue": "post",
        "/v1/relay/private/sign": "post",
        "/v1/relay/private/release": "post",
        "/v1/business/webhooks": "get put delete",
        "/v1/business/webhooks/test": "post",
        "/v1/business/webhooks/deliveries": "get",
        "/v1/business/webhooks/failed": "get post",
        "/v1/business/api-credentials": "get post delete",
        "/v1/business/payouts": "get post",
        "/v1/account/anchor-transfers": "get put",
    }.items() for m in methods.split()},
}


def arguments(text: str, start: int) -> tuple[list[str], int]:
    """Split the call arguments that begin after the `(` at start - 1."""
    parts, depth, begin, i = [], 0, start, start
    while i < len(text):
        c = text[i]
        if c == '"':
            i = text.index('"', i + 1)
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                parts.append(text[begin:i])
                return [p.strip() for p in parts if p.strip()], i
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(text[begin:i])
            begin = i + 1
        i += 1
    raise ValueError("unbalanced call in router()")


def calls(text: str) -> list[str]:
    """Names called at the top level of `get(a).post(b).layer(c)`."""
    names, i = [], 0
    while match := re.compile(r"(\w+)\(").search(text, i):
        names.append(match.group(1))
        i = arguments(text, match.end())[1] + 1
    return names


def axum_routes(server: str, module) -> set[tuple[str, str]]:
    found = re.search(r"pub fn router\(.*?\n}\n", server, re.S)
    if not found:
        raise ValueError("router() not found in src/server.rs")
    body = re.sub(r"(?m)^\s*//.*$", "", found.group(0))
    if unsupported := re.search(r"\.(nest|nest_service|merge|route_service|fallback\w*)\(", body):
        raise ValueError(f"router() uses .{unsupported.group(1)}(), which this check does not read")
    routes = set()
    for match in re.finditer(r"\.route\(", body):
        args, _ = arguments(body, match.end())
        if len(args) != 2:
            raise ValueError(f"unexpected .route() arguments: {args[:1]}")
        path = args[0]
        if path.startswith('"'):
            path = path.strip('"')
        else:
            constant = re.fullmatch(r"crate::(\w+)::([A-Z_]+)", path)
            value = constant and re.search(
                rf'(?m)^pub const {constant.group(2)}: &str =\s*"([^"]+)";', module(constant.group(1)))
            if not value:
                raise ValueError(f"cannot resolve route path {path}")
            path = value.group(1)
        for name in calls(args[1]):
            if name in IGNORED:
                continue
            if name not in METHODS:
                raise ValueError(f"unknown method call {name}() on {path}")
            if (name, path) in routes:
                raise ValueError(f"route registered twice: {name} {path}")
            routes.add((name, path))
    return routes


def function_routes(vercel: dict, source) -> set[tuple[str, str]]:
    """Public `/v1` paths that vercel.json sends to a Node function."""
    routes = set()
    for rewrite in vercel["rewrites"]:
        if not rewrite["source"].startswith("/v1/"):
            continue
        methods = re.findall(r"(?m)^export (?:const|async function|function) (GET|POST|PUT|PATCH|DELETE)\b",
                             source(rewrite["destination"].lstrip("/") + ".mjs"))
        if not methods:
            raise ValueError(f"no exported methods for {rewrite['source']}")
        routes |= {(m.lower(), rewrite["source"]) for m in methods}
    return routes


def documented(spec: str) -> set[tuple[str, str]]:
    paths = spec.split("\npaths:\n", 1)[1].split("\ncomponents:\n", 1)[0]
    routes, active = set(), None
    for line in paths.splitlines():
        if route := re.fullmatch(r"  (/[^\s:]*):\s*", line):
            active = route.group(1)
        elif (method := re.fullmatch(r"    (\w+):\s*", line)) and method.group(1) in METHODS:
            routes.add((method.group(1), active))
    return routes


def compare(served, spec_routes, internal) -> None:
    show = lambda rows: ", ".join(f"{m.upper()} {p}" for m, p in sorted(rows, key=lambda r: r[::-1]))
    problems = [f"{what}: {show(rows)}" for what, rows in (
        ("served but not documented (add to api/openapi.yaml, or to INTERNAL with a reason)",
         served - spec_routes - set(internal)),
        ("documented but not served", spec_routes - served),
        ("documented but listed as internal", spec_routes & set(internal)),
        ("listed as internal but not served", set(internal) - served),
    ) if rows]
    if problems:
        raise ValueError("; ".join(problems))


def check_version(spec: str, cargo: str) -> None:
    api = re.search(r"(?m)^  version: (\S+)$", spec).group(1)
    package = re.search(r'(?m)^version = "([^"]+)"$', cargo).group(1)
    if api != package:
        raise ValueError(f"info.version {api} does not match the package version {package}")


def main() -> None:
    read = lambda path: (ROOT / path).read_text()
    spec = read("api/openapi.yaml")
    served = axum_routes(read("src/server.rs"), lambda m: read(f"src/{m}.rs"))
    served |= function_routes(json.loads(read("vercel.json")), read)
    compare(served, documented(spec), INTERNAL)
    check_version(spec, read("Cargo.toml"))
    print(f"PASS: {len(served) - len(INTERNAL)} public operations documented, {len(INTERNAL)} internal")


if __name__ == "__main__":
    main()
