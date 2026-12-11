#!/usr/bin/env python3
"""Tests for the IR v0 conformance kit: suite counts, negatives and exit codes."""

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

from conformance.run import run_suite  # noqa: E402

VECTORS = ROOT / "conformance" / "vectors"
CLI = ROOT / "conformance" / "run.py"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


class ConformanceSuiteTest(unittest.TestCase):
    def test_suite_passes_and_counts_match_vectors(self):
        files = sorted(VECTORS.glob("*.json"))
        result = run_suite(VECTORS)
        self.assertTrue(result.ok)
        self.assertEqual(result.total, len(files))
        self.assertEqual(result.total, 16)
        self.assertEqual(result.passed, 16)
        self.assertEqual(result.failed, 0)

        vectors = [json.loads(path.read_text(encoding="utf-8")) for path in files]
        self.assertEqual(
            Counter(vector["format"] for vector in vectors),
            {"hetu": 4, "lokahi": 4, "tracekit": 4, "vaara": 4},
        )
        self.assertEqual(
            Counter(vector["expected"]["status"] for vector in vectors),
            {"accept": 12, "refuse": 4},
        )

    def test_injected_bad_expectation_fails_the_suite(self):
        source = VECTORS / "hetu-valid-native-signed.json"
        with tempfile.TemporaryDirectory() as tmp:
            payload = json.loads(source.read_text(encoding="utf-8"))
            payload["expected"]["digest"] = "0" * 64
            bad = Path(tmp) / "bad.json"
            bad.write_text(json.dumps(payload), encoding="utf-8")

            result = run_suite(tmp)
            self.assertFalse(result.ok)
            self.assertEqual(result.total, 1)
            self.assertEqual(result.passed, 0)
            self.assertEqual(result.failed, 1)
            self.assertIn("digest mismatch", result.results[0].detail)

            completed = _run_cli("--vectors", tmp)
            self.assertEqual(completed.returncode, 1, completed.stderr)
            self.assertIn("FAIL", completed.stdout)
            self.assertIn("digest mismatch", completed.stdout)

    def test_cli_exit_codes(self):
        passing = _run_cli("--vectors", str(VECTORS))
        self.assertEqual(passing.returncode, 0, passing.stderr)
        self.assertIn("16 vector(s): 16 passed, 0 failed", passing.stdout)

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
        self.assertEqual(payload["total"], 16)
        self.assertEqual(payload["passed"], 16)
        self.assertEqual(payload["failed"], 0)
        self.assertEqual(len(payload["vectors"]), 16)
        self.assertEqual(payload, run_suite(VECTORS).as_dict())


if __name__ == "__main__":
    unittest.main()
