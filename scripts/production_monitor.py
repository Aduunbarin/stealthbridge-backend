#!/usr/bin/env python3
"""Production monitor (#61): checks the live backend and frontend and writes a
compact JSON summary. Exit code 1 when any check fails.

The backend endpoints are the source of truth; this script only reads them
(plus one bearer-protected call that tops up low relay channels first).

    CRON_SECRET=... python3 scripts/production_monitor.py --summary summary.json --failures failures.md
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

BACKEND = "https://stealthbridge-backend.vercel.app"
FRONTEND = "https://stealthbridge.vercel.app"
# About a day. GitHub often runs the hourly archive job only every 4 to 6 hours, and
# Stellar's own RPC serves about a week, so nobody misses history before this.
MAX_LAG_LEDGERS = 17_280


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def http(url, method="GET", headers=None, timeout=30):
    """(status, headers, body); never raises on an HTTP status."""
    opener = urllib.request.build_opener(NoRedirect)
    request = urllib.request.Request(url, method=method, headers=headers or {}, data=b"" if method == "POST" else None)
    try:
        with opener.open(request, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read(1_000_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read(1_000_000).decode("utf-8", "replace")


def fetch_with_retry(fetch, *args, attempts=2, pause=3, **kwargs):
    """A flaky network or a 5xx gets one more try; the last answer wins."""
    last = None
    for i in range(attempts):
        try:
            last = fetch(*args, **kwargs)
            if last[0] < 500:
                return last
        except Exception as e:  # noqa: BLE001 - any transport failure is a failed check
            last = (0, {}, f"{type(e).__name__}")
        if i < attempts - 1:
            time.sleep(pause)
    return last


def result(name, ok, detail):
    return {"name": name, "ok": bool(ok), "detail": detail}


def parse(body):
    try:
        value = json.loads(body)
        return value if isinstance(value, dict) else None
    except (TypeError, ValueError):
        return None


# ---- evaluators: pure, over (status, headers, body) -------------------------

def eval_ready(r):
    ok = r[0] == 200
    return result("backend /ready", ok, "200" if ok else f"HTTP {r[0]}")


def eval_features(r):
    body = parse(r[2]) if r[0] == 200 else None
    f = (body or {}).get("features", {})
    problems = []
    if body is None:
        problems.append(f"HTTP {r[0]}")
    else:
        if f.get("relay") != "configured":
            problems.append(f"relay is {f.get('relay')!r}")
        if f.get("private_payments") != "testnet":
            problems.append(f"private_payments is {f.get('private_payments')!r}")
    return result("backend /v1/diagnostics/features", not problems, "relay configured, private_payments testnet" if not problems else "; ".join(problems))


def eval_history(r, max_lag=MAX_LAG_LEDGERS):
    body = parse(r[2]) if r[0] == 200 else None
    if body is None:
        return result("history health", False, f"HTTP {r[0]}")
    lag = body.get("lagLedgers")
    problems = []
    if body.get("ready") is not True:
        problems.append("not ready")
    if not isinstance(lag, int) or isinstance(lag, bool):
        problems.append("lag unknown")
    elif lag >= max_lag:
        problems.append(f"lag {lag} ledgers (limit {max_lag})")
    return result("history health", not problems, f"ready, lag {lag} ledgers" if not problems else "; ".join(problems))


def eval_top_up(r):
    body = parse(r[2])
    if r[0] == 200 and body is not None:
        return result("relay top-up", True, f"topped up {body.get('toppedUp')}, already funded {body.get('alreadyFunded')}")
    if r[0] == 0 or r[0] >= 500 or body is None:
        return result("relay top-up", False, f"HTTP {r[0]}" + (f", failed {body.get('failed')}" if body and "failed" in body else ""))
    return result("relay top-up", False, f"HTTP {r[0]}")


def eval_relay(r):
    body = parse(r[2]) if r[0] == 200 else None
    if body is None:
        return result("relay status", False, f"HTTP {r[0]}")
    problems = []
    if body.get("configured") is not True:
        problems.append("relay not configured")
    below = body.get("channelsBelowThreshold")
    if below != 0:
        problems.append(f"{below} channel(s) below {body.get('lowBalanceThresholdXlm')} XLM")
    spent, budget = body.get("spentLast24hXlm"), body.get("dailyBudgetXlm")
    if not isinstance(spent, (int, float)) or not isinstance(budget, (int, float)) or spent >= budget:
        problems.append(f"spend {spent} XLM not under budget {budget} XLM")
    detail = f"{body.get('channels')} channels, lowest {body.get('lowestChannelBalanceXlm')} XLM, spent {spent} of {budget} XLM"
    return result("relay status", not problems, detail if not problems else "; ".join(problems))


def eval_page(name, r, allow_redirect=False):
    status = r[0]
    if status == 200:
        return result(name, True, "200")
    location = {k.lower(): v for k, v in r[1].items()}.get("location")
    if allow_redirect and status in (301, 302, 303, 307, 308) and location:
        return result(name, True, f"{status} to sign-in")
    return result(name, False, f"HTTP {status}")


# ---- run --------------------------------------------------------------------

def run(fetch, cron_secret, sleep=True):
    get = lambda url, **kw: fetch_with_retry(fetch, url, pause=3 if sleep else 0, **kw)  # noqa: E731
    checks = [
        eval_ready(get(f"{BACKEND}/ready")),
        eval_features(get(f"{BACKEND}/v1/diagnostics/features")),
        eval_history(get(f"{BACKEND}/v1/history/health")),
    ]
    if cron_secret:
        checks.append(eval_top_up(get(f"{BACKEND}/v1/relay/private/top-up", method="POST", headers={"authorization": f"Bearer {cron_secret}"})))
    else:
        checks.append(result("relay top-up", False, "CRON_SECRET is not set"))
    checks.append(eval_relay(get(f"{BACKEND}/v1/relay/private/status")))
    checks += [
        eval_page("frontend /", get(f"{FRONTEND}/")),
        eval_page("frontend /app", get(f"{FRONTEND}/app"), allow_redirect=True),
        eval_page("frontend /spp/js/index.js", get(f"{FRONTEND}/spp/js/index.js")),
        eval_page("frontend /spp/dist/circuits/circuits.json", get(f"{FRONTEND}/spp/dist/circuits/circuits.json")),
    ]
    return {
        "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ok": all(c["ok"] for c in checks),
        "checks": checks,
    }


def failures_markdown(summary):
    lines = [f"Checked at {summary['checkedAt']}.", "", "Failing checks:", ""]
    lines += [f"- **{c['name']}**: {c['detail']}" for c in summary["checks"] if not c["ok"]]
    lines += ["", "Passing: " + (", ".join(c["name"] for c in summary["checks"] if c["ok"]) or "none")]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--summary", default="summary.json")
    ap.add_argument("--failures", default="failures.md")
    args = ap.parse_args()
    summary = run(http, os.environ.get("CRON_SECRET", ""))
    with open(args.summary, "w") as f:
        json.dump(summary, f, indent=2)
    with open(args.failures, "w") as f:
        f.write(failures_markdown(summary))
    for c in summary["checks"]:
        print(("ok   " if c["ok"] else "FAIL ") + f"{c['name']}: {c['detail']}")
    sys.exit(0 if summary["ok"] else 1)


if __name__ == "__main__":
    main()
