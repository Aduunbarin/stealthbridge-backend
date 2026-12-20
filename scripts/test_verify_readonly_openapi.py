import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from verify_readonly_openapi import verify  # noqa: E402

SPEC = (ROOT / "api/openapi.yaml").read_text()


class ReadOnlyOpenApiTests(unittest.TestCase):
    def test_published_spec_is_read_only(self):
        self.assertEqual(verify(SPEC), 14)

    def test_a_write_method_is_rejected(self):
        bad = SPEC.replace("  /v1/network:\n    get:", "  /v1/network:\n    post:", 1)
        with self.assertRaisesRegex(ValueError, "unexpected method"):
            verify(bad)

    def test_only_the_history_rpc_may_post(self):
        bad = SPEC.replace("  /v1/history/health:\n    get:", "  /v1/history/health:\n    post:", 1)
        with self.assertRaisesRegex(ValueError, "unexpected method"):
            verify(bad)
        bad = SPEC.replace("  /v1/history:\n    post:", "  /v1/history:\n    get:", 1)
        with self.assertRaisesRegex(ValueError, "unexpected method"):
            verify(bad)

    def test_only_the_reviewed_error_report_may_post_besides_history(self):
        bad = SPEC.replace("  /v1/client-errors:\n    post:", "  /v1/client-errors:\n    get:", 1)
        with self.assertRaisesRegex(ValueError, "unexpected method"):
            verify(bad)
        bad = SPEC.replace("  /v1/relay/private/status:\n    get:", "  /v1/relay/private/status:\n    post:", 1)
        with self.assertRaisesRegex(ValueError, "unexpected method"):
            verify(bad)

    def test_an_unreviewed_route_is_rejected(self):
        bad = SPEC.replace("\ncomponents:\n", "\n  /v1/settlements:\n    get:\n      summary: x\ncomponents:\n", 1)
        with self.assertRaisesRegex(ValueError, "unknown or duplicate route"):
            verify(bad)

    def test_readiness_must_name_schema_behind_and_disabled_payments(self):
        with self.assertRaisesRegex(ValueError, "schema is behind"):
            verify(SPEC.replace("schema-behind, ", ""))
        with self.assertRaisesRegex(ValueError, "executes no payments"):
            verify(SPEC.replace("payments: {type: string, const: disabled}", "payments: {type: string}"))

    def test_disclosure_is_required(self):
        with self.assertRaisesRegex(ValueError, "disclosure"):
            verify(SPEC.replace("never receives keys", "receives keys"))


if __name__ == "__main__":
    unittest.main()
