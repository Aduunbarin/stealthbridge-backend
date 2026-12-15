#!/usr/bin/env python3
"""Check immutable refs in block-style GitHub Actions workflow YAML.

This dependency-free drift check covers the uses: entries used by this
repository. It is not a general YAML parser or a security boundary.
"""
from pathlib import Path
import re
import sys

USES = re.compile(r"""^\s*(?:-\s+)?(?:uses|'uses'|"uses")\s*:\s*(.*?)\s*$""")
SHA = re.compile(r"[0-9a-fA-F]{40}")
DIGEST = re.compile(r"sha256:[0-9a-fA-F]{64}")


def unpinned_uses(source):
    """Yield line number and scalar for refs that are not immutable."""
    for number, line in enumerate(source.splitlines(), 1):
        match = USES.match(line)
        if not match:
            continue
        ref = match.group(1).split(" #", 1)[0].strip()
        if len(ref) >= 2 and ref[0] == ref[-1] and ref[0] in "'\"":
            ref = ref[1:-1]
        if ref.startswith("./"):
            continue  # Checked-out local action or reusable workflow.
        target, separator, revision = ref.rpartition("@")
        if separator and target:
            if target.startswith("docker://") and DIGEST.fullmatch(revision):
                continue
            if not target.startswith("docker://") and SHA.fullmatch(revision):
                continue
        yield number, ref


def main():
    root = Path(__file__).resolve().parents[1]
    paths = sorted((root / ".github/workflows").glob("*.y*ml"))
    if not paths:
        print("No workflow YAML found", file=sys.stderr)
        return 1
    failures = []
    for path in paths:
        for line, ref in unpinned_uses(path.read_text(encoding="utf-8")):
            failures.append(f"{path.relative_to(root)}:{line}: unpinned uses: {ref}")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print(f"Checked immutable refs in {len(paths)} workflow(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
