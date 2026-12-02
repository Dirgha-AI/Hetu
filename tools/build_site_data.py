#!/usr/bin/env python3
"""Regenerate the landing page's data files from the repository itself.

The page must not display numbers nobody can reproduce, so both artifacts are
derived here rather than typed into the HTML:

* ``assets/conformance-report.json`` — the real pass table produced by
  ``conformance/run.py`` over ``conformance/vectors``.
* ``assets/epoch-head.json`` — an RFC 6962 root over those same verdict
  leaves, computed with ``ledger/merkle.py``. It is a root, not a signed
  head: it is published as an offline artifact and is not anchored.

Usage::

    python3 tools/build_site_data.py
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUBNET = ROOT / "hetu-subnet"
ASSETS = ROOT / "assets"

if str(SUBNET) not in sys.path:
    sys.path.insert(0, str(SUBNET))

from conformance.run import run_suite  # noqa: E402
from ledger.merkle import MerkleTree  # noqa: E402
from verifier.verify_witness import blake3_hex, canonicalise  # noqa: E402


def _timestamp() -> int:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        return int(epoch)
    return int(datetime.now(timezone.utc).timestamp())


def main() -> int:
    result = run_suite(SUBNET / "conformance" / "vectors")
    report = result.as_dict()

    # Commit the tree to the verdict rows exactly as the runner emits them, so
    # enriching the published report below cannot move the root.
    verdict_leaves = [canonicalise(row.as_dict()) for row in result.results]

    formats: dict[str, int] = {}
    for row in report["vectors"]:
        formats[row["format"]] = formats.get(row["format"], 0) + 1

    vectors_dir = SUBNET / "conformance" / "vectors"
    for row in report["vectors"]:
        vector_file = vectors_dir / (row["vector_id"] + ".json")
        try:
            expected = json.loads(vector_file.read_text(encoding="utf-8")).get("expected", {})
        except (OSError, ValueError):
            continue
        if expected.get("reason_contains"):
            row["expected_reason"] = expected["reason_contains"]

    report["generated_at"] = datetime.fromtimestamp(_timestamp(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report["formats"] = dict(sorted(formats.items()))
    report["command"] = "python3 conformance/run.py --vectors conformance/vectors --json"

    tree = MerkleTree.from_leaves(verdict_leaves)
    epoch = {
        "tree_size": tree.tree_size,
        "root_hex": tree.root_hex(),
        "leaves_digest": blake3_hex(canonicalise([row.as_dict() for row in result.results])),
        "source": "conformance/vectors/*.json",
        "note": "RFC 6962 root over the conformance verdict rows; computed offline, not anchored.",
    }

    ASSETS.mkdir(exist_ok=True)
    (ASSETS / "conformance-report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (ASSETS / "epoch-head.json").write_text(
        json.dumps(epoch, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    print(
        "%d/%d vectors pass · root %s…"
        % (report["passed"], report["total"], epoch["root_hex"][:16])
    )
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
