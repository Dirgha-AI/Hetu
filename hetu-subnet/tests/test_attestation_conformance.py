#!/usr/bin/env python3
"""Tests for the in-toto attestation conformance kit: counts, negatives, exit codes."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from conformance.run_attestations import run_suite  # noqa: E402

VECTORS = ROOT / "conformance" / "attestation_vectors"
CLI = ROOT / "conformance" / "run_attestations.py"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


class AttestationConformanceSuiteTest(unittest.TestCase):
    def test_suite_passes_and_counts_match_vectors(self):
        files = sorted(VECTORS.glob("*.json"))
        result = run_suite(VECTORS)
        self.assertTrue(result.ok)
        self.assertEqual(result.total, len(files))
        self.assertEqual(result.total, 47)
        self.assertEqual(result.passed, 47)
        self.assertEqual(result.failed, 0)

        vectors = [json.loads(path.read_text(encoding="utf-8")) for path in files]
        self.assertEqual(
            Counter(vector["kind"] for vector in vectors),
            {"envelope": 7, "statement": 7, "predicate": 14, "bundle": 2, "policy": 3, "layout": 7, "tuf": 4, "sigstore": 3},
        )
        self.assertEqual(
            Counter(vector["expected"]["status"] for vector in vectors),
            {"accept": 21, "refuse": 26},
        )

    def test_injected_bad_expectation_fails_the_suite(self):
        source = VECTORS / "intoto-valid-dsse-statement.json"
        with tempfile.TemporaryDirectory() as tmp:
            payload = json.loads(source.read_text(encoding="utf-8"))
            payload["expected"] = {"status": "refuse", "reason_contains": "bad_signature"}
            bad = Path(tmp) / "bad.json"
            bad.write_text(json.dumps(payload), encoding="utf-8")

            result = run_suite(tmp)
            self.assertFalse(result.ok)
            self.assertEqual(result.total, 1)
            self.assertEqual(result.passed, 0)
            self.assertEqual(result.failed, 1)
            self.assertIn("expected refuse, accepted", result.results[0].detail)

            completed = _run_cli("--vectors", tmp)
            self.assertEqual(completed.returncode, 1, completed.stderr)
            self.assertIn("FAIL", completed.stdout)

    def test_cli_exit_codes(self):
        passing = _run_cli("--vectors", str(VECTORS))
        self.assertEqual(passing.returncode, 0, passing.stderr)
        self.assertIn("47 vector(s): 47 passed, 0 failed", passing.stdout)

        missing = _run_cli("--vectors", str(VECTORS / "does-not-exist"))
        self.assertEqual(missing.returncode, 2)
        self.assertIn("vectors directory not found", missing.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            empty = _run_cli("--vectors", tmp)
            self.assertEqual(empty.returncode, 2)
            self.assertIn("no *.json vectors", empty.stderr)

    def test_cli_json_output_matches_library_result(self):
        completed = _run_cli("--vectors", str(VECTORS), "--json")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["total"], 47)
        self.assertEqual(payload["passed"], 47)
        self.assertEqual(payload["failed"], 0)
        self.assertEqual(len(payload["vectors"]), 47)
        self.assertEqual(payload, run_suite(VECTORS).as_dict())


if __name__ == "__main__":
    unittest.main()
