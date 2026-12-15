"""Regression tests for the workflow pin drift check."""
import unittest
from check_action_pins import unpinned_uses


class ActionPinsTest(unittest.TestCase):
    def test_floating_refs_are_rejected(self):
        for ref in ("actions/checkout@v4", "owner/action@main",
                    "owner/action@123", "docker://alpine:latest", ""):
            with self.subTest(ref=ref):
                self.assertEqual(list(unpinned_uses(f"      - uses: {ref}")), [(1, ref)])

    def test_immutable_and_local_refs_are_allowed(self):
        sha = "a" * 40
        digest = "b" * 64
        source = f"""
      - uses: actions/checkout@{sha} # v4
      - uses: 'owner/action/subdir@{sha}'
      - uses: "./.github/actions/local"
      - uses: docker://alpine@sha256:{digest}
    uses: owner/repo/.github/workflows/reusable.yml@{sha}
"""
        self.assertEqual(list(unpinned_uses(source)), [])

    def test_comment_and_line_numbers(self):
        source = "# uses: owner/action@main\nsteps:\n  - uses: owner/action@v1 # old\n"
        self.assertEqual(list(unpinned_uses(source)), [(3, "owner/action@v1")])

    def test_quoted_floating_ref_is_rejected(self):
        self.assertEqual(list(unpinned_uses('  - "uses": "owner/action@v1" # old')),
                         [(1, "owner/action@v1")])


if __name__ == "__main__":
    unittest.main()
