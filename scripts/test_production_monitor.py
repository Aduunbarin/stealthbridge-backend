import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import production_monitor as m  # noqa: E402

J = lambda status, obj: (status, {}, json.dumps(obj))  # noqa: E731
RELAY_OK = {"configured": True, "network": "testnet", "channels": 4, "channelsBelowThreshold": 0, "lowBalanceThresholdXlm": 100.0,
            "lowestChannelBalanceXlm": 9876.5, "spentLast24hXlm": 12.5, "dailyBudgetXlm": 1000.0, "observedAtUnix": 1}
FEATURES_OK = {"schema_version": 2, "network": "testnet", "features": {"account_beneficiaries": "disabled", "relay": "configured", "private_payments": "testnet"}}
HISTORY_OK = {"ready": True, "archivedTip": 6242517, "rpcOldest": 6121734, "lagLedgers": 176}
TOP_UP_OK = {"channels": 4, "alreadyFunded": 4, "toppedUp": 0, "failed": 0}


def site(overrides=None):
    """A fetch over recorded responses; `overrides` maps a URL suffix to a response."""
    overrides = overrides or {}
    table = {
        "/ready": (200, {}, '{"status":"ready"}'),
        "/v1/diagnostics/features": J(200, FEATURES_OK),
        "/v1/history/health": J(200, HISTORY_OK),
        "/v1/relay/private/top-up": J(200, TOP_UP_OK),
        "/v1/relay/private/status": J(200, RELAY_OK),
        "https://stealthbridge.vercel.app/": (200, {}, "<html>"),
        "/app": (307, {"Location": "/login"}, ""),
        "/spp/js/index.js": (200, {}, "x"),
        "/spp/dist/circuits/circuits.json": (200, {}, "{}"),
    }
    table.update(overrides)

    def fetch(url, method="GET", headers=None):
        if url == "https://stealthbridge.vercel.app/" and url in table:
            return table[url]
        for suffix, response in table.items():
            if url.endswith(suffix) and suffix != "https://stealthbridge.vercel.app/":
                if isinstance(response, Exception):
                    raise response
                return response
        raise AssertionError(f"unexpected {url}")
    return fetch


def names(summary):
    return {c["name"] for c in summary["checks"] if not c["ok"]}


class MonitorTests(unittest.TestCase):
    def run_monitor(self, overrides=None, secret="s" * 40):
        return m.run(site(overrides), secret, sleep=False)

    def test_everything_healthy_passes(self):
        s = self.run_monitor()
        self.assertTrue(s["ok"], s)
        self.assertEqual(len(s["checks"]), 9)

    def test_ready_must_be_200(self):
        self.assertEqual(names(self.run_monitor({"/ready": (503, {}, "{}")})), {"backend /ready"})

    def test_relay_and_private_payments_must_be_on(self):
        bad = {**FEATURES_OK, "features": {**FEATURES_OK["features"], "relay": "not-configured", "private_payments": "unavailable"}}
        s = self.run_monitor({"/v1/diagnostics/features": J(200, bad)})
        self.assertEqual(names(s), {"backend /v1/diagnostics/features"})
        self.assertIn("relay", s["checks"][1]["detail"])

    def test_history_must_be_ready_and_within_the_lag_limit(self):
        for body in ({**HISTORY_OK, "ready": False}, {**HISTORY_OK, "lagLedgers": 17_280}, {**HISTORY_OK, "lagLedgers": None}):
            self.assertEqual(names(self.run_monitor({"/v1/history/health": J(200, body)})), {"history health"}, body)
        self.assertTrue(self.run_monitor({"/v1/history/health": J(200, {**HISTORY_OK, "lagLedgers": 17_279})})["ok"])

    def test_a_channel_below_threshold_or_spend_at_budget_fails(self):
        s = self.run_monitor({"/v1/relay/private/status": J(200, {**RELAY_OK, "channelsBelowThreshold": 2})})
        self.assertEqual(names(s), {"relay status"})
        self.assertIn("2 channel(s)", s["checks"][4]["detail"])
        self.assertEqual(names(self.run_monitor({"/v1/relay/private/status": J(200, {**RELAY_OK, "spentLast24hXlm": 1000.0})})), {"relay status"})
        self.assertEqual(names(self.run_monitor({"/v1/relay/private/status": J(200, {**RELAY_OK, "configured": False})})), {"relay status"})

    def test_top_up_failure_and_missing_secret_fail(self):
        self.assertEqual(names(self.run_monitor({"/v1/relay/private/top-up": J(502, {"channels": 4, "failed": 1})})), {"relay top-up"})
        s = self.run_monitor(secret="")
        self.assertEqual(names(s), {"relay top-up"})
        self.assertIn("CRON_SECRET", s["checks"][3]["detail"])

    def test_app_may_redirect_to_sign_in_but_not_error(self):
        self.assertTrue(self.run_monitor({"/app": (200, {}, "")})["ok"])
        self.assertEqual(names(self.run_monitor({"/app": (500, {}, "")})), {"frontend /app"})
        self.assertEqual(names(self.run_monitor({"/app": (307, {}, "")})), {"frontend /app"})

    def test_spp_assets_must_be_served(self):
        s = self.run_monitor({"/spp/js/index.js": (404, {}, ""), "/spp/dist/circuits/circuits.json": (404, {}, "")})
        self.assertEqual(names(s), {"frontend /spp/js/index.js", "frontend /spp/dist/circuits/circuits.json"})

    def test_a_network_failure_is_a_failed_check_not_a_crash(self):
        s = self.run_monitor({"/ready": ConnectionError("down")})
        self.assertEqual(names(s), {"backend /ready"})

    def test_failures_markdown_lists_only_failures_and_no_secret(self):
        secret = "s" * 40
        s = self.run_monitor({"/ready": (503, {}, "{}")}, secret=secret)
        md = m.failures_markdown(s)
        self.assertIn("**backend /ready**: HTTP 503", md)
        self.assertNotIn(secret, md + json.dumps(s))
        self.assertEqual(md.count("- **"), 1)


if __name__ == "__main__":
    unittest.main()
