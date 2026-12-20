#!/usr/bin/env python3
"""H1 verdict determinism tests: shared vectors + 1,000-case cross-impl gate."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from policy.bundle import Bundle, Rule  # noqa: E402
from policy.engine import evaluate as policy_evaluate  # noqa: E402
from verdict.check import (  # noqa: E402
    check_cases,
    compare_results,
    named_diff,
    run_independent_batch,
    run_reference_batch,
)
from verdict.generate import generate_cases, generate_document  # noqa: E402
from verdict.reference import (  # noqa: E402
    VERDICT_SPEC_VERSION,
    VerdictInputError,
    blake2b_hex,
    evaluate_request,
    parse_request_text,
)
from verifier.verify_witness import canonicalise  # noqa: E402

VECTORS = ROOT / "verdict" / "vectors" / "verdict-vectors.json"
CLI = ROOT / "verdict" / "cli.py"
INDEPENDENT_JS = ROOT / "verdict" / "independent.mjs"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def _load_vectors() -> list[dict]:
    return json.loads(VECTORS.read_text(encoding="utf-8"))["cases"]


class SharedVectorTests(unittest.TestCase):
    def test_shared_vectors_pin_both_implementations(self) -> None:
        cases = _load_vectors()
        self.assertGreaterEqual(len(cases), 20)
        reference = run_reference_batch(cases)
        independent = run_independent_batch(cases)
        for entry, left, right in zip(cases, reference, independent):
            case_id = entry["case_id"]
            with self.subTest(case=case_id):
                if "expect_error" in entry:
                    self.assertFalse(left["ok"], case_id)
                    self.assertFalse(right["ok"], case_id)
                    self.assertEqual(left["error"], entry["expect_error"])
                    self.assertEqual(right["error"], entry["expect_error"])
                    continue
                self.assertTrue(left["ok"], left)
                self.assertTrue(right["ok"], right)
                expected = entry["expect"]
                self.assertEqual(left["canonical"], expected["canonical"])
                self.assertEqual(right["canonical"], expected["canonical"])
                self.assertEqual(left["digest"], expected["digest"])
                self.assertEqual(right["digest"], expected["digest"])
                document = json.loads(left["canonical"])
                self.assertEqual(document["spec_version"], VERDICT_SPEC_VERSION)
                self.assertEqual(document["digest"], expected["digest"])
                body = {key: value for key, value in document.items() if key != "digest"}
                self.assertEqual(
                    blake2b_hex(canonicalise(body)),
                    document["digest"],
                    "digest must be BLAKE2b-256 over JCS(body minus digest)",
                )
                self.assertEqual(
                    canonicalise(document).decode("utf-8"), left["canonical"]
                )

    def test_rule_order_independence_vector_pair(self) -> None:
        cases = {entry["case_id"]: entry for entry in _load_vectors()}
        self.assertEqual(cases["rule-order-a"]["expect"], cases["rule-order-b"]["expect"])
        self.assertNotEqual(
            cases["rule-order-a"]["request"]["policy"]["rules"],
            cases["rule-order-b"]["request"]["policy"]["rules"],
        )

    def test_negative_vectors_reject_in_reference_parser(self) -> None:
        for entry in _load_vectors():
            if "request_json" not in entry:
                continue
            with self.subTest(case=entry["case_id"]):
                with self.assertRaises(VerdictInputError) as caught:
                    parse_request_text(entry["request_json"])
                self.assertEqual(caught.exception.code, entry["expect_error"])


class GeneratorTests(unittest.TestCase):
    def test_generator_is_deterministic_for_a_seed(self) -> None:
        first = generate_document(20261219, 25)
        second = generate_document(20261219, 25)
        self.assertEqual(first, second)
        self.assertEqual(first["count"], 25)
        self.assertEqual(len(first["cases"]), 25)
        other = generate_document(20261220, 25)
        self.assertNotEqual(first["cases"], other["cases"])

    def test_generator_default_is_1000_unique_cases(self) -> None:
        cases = generate_cases()
        self.assertEqual(len(cases), 1000)
        ids = [entry["case_id"] for entry in cases]
        self.assertEqual(len(set(ids)), 1000)
        self.assertEqual(ids[0], "seed-20261219-0000")
        self.assertEqual(ids[-1], "seed-20261219-0999")

    def test_generated_cases_are_valid_under_both_implementations(self) -> None:
        cases = generate_cases(7, 50)
        summary = check_cases(cases)
        self.assertTrue(summary["ok"], summary["mismatches"][:1])
        self.assertEqual(summary["identical"], 50)


class CrossImplementationGateTests(unittest.TestCase):
    def test_1000_randomized_cases_byte_identical(self) -> None:
        cases = generate_cases(20261219, 1000)
        summary = check_cases(cases)
        self.assertTrue(summary["ok"], summary["mismatches"][:3])
        self.assertEqual(summary["total"], 1000)
        self.assertEqual(summary["identical"], 1000)
        self.assertEqual(summary["mismatches"], [])

    def test_reference_matches_policy_engine_decision_fields(self) -> None:
        cases = generate_cases(20261219, 250)
        for entry in cases:
            request = entry["request"]
            policy = request["policy"]
            rules = tuple(
                Rule(
                    rule_id=rule["rule_id"],
                    effect=rule["effect"],
                    matcher=rule["matcher"],
                    on=rule.get("on", "action"),
                )
                for rule in policy["rules"]
            )
            bundle = Bundle("1", policy["policy_id"], rules, "0" * 64)
            expected = policy_evaluate(bundle, request["actions"])
            actual = evaluate_request(request).document
            with self.subTest(case=entry["case_id"]):
                self.assertEqual(actual["decision"], expected.decision)
                self.assertEqual(actual["reasons"], list(expected.reasons))
                self.assertEqual(actual["matched_forbids"], list(expected.matched_forbids))
                self.assertEqual(actual["matched_permits"], list(expected.matched_permits))
                self.assertEqual(actual["rule_coverage"], dict(expected.rule_coverage))

    def test_blake2b_256_matches_stdlib_across_block_boundaries(self) -> None:
        lengths = [0, 1, 127, 128, 129, 255, 256, 257, 1000]
        payloads = [bytes((i * 37 + j) % 256 for j in range(i)) for i in lengths]
        script = (
            "import { blake2b256 } from %s;\n"
            "let input = '';\n"
            "process.stdin.on('data', (c) => (input += c));\n"
            "process.stdin.on('end', () => {\n"
            "  const hexes = JSON.parse(input);\n"
            "  const out = hexes.map((h) => Buffer.from(blake2b256(Buffer.from(h, 'hex'))).toString('hex'));\n"
            "  process.stdout.write(JSON.stringify(out));\n"
            "});\n" % json.dumps(INDEPENDENT_JS.as_uri())
        )
        completed = subprocess.run(
            ["node", "--input-type=module", "-e", script],
            input=json.dumps([p.hex() for p in payloads]),
            capture_output=True,
            text=True,
            check=True,
        )
        actual = json.loads(completed.stdout)
        expected = [hashlib.blake2b(p, digest_size=32).hexdigest() for p in payloads]
        self.assertEqual(actual, expected)


class MismatchReportingTests(unittest.TestCase):
    def test_named_diff_reports_first_json_path(self) -> None:
        left = json.dumps({"a": 1, "decision": "PERMIT", "digest": "a" * 64}, sort_keys=True, separators=(",", ":"))
        right = json.dumps({"a": 1, "decision": "FORBID", "digest": "a" * 64}, sort_keys=True, separators=(",", ":"))
        self.assertIn("$.decision", named_diff(left, right))

    def test_compare_results_names_case_and_detail(self) -> None:
        cases = [{"case_id": "case-alpha", "request": {}}, {"case_id": "case-beta", "request": {}}]
        reference = [
            {"case_id": "case-alpha", "ok": True, "canonical": '{"decision":"PERMIT"}', "digest": "1" * 64},
            {"case_id": "case-beta", "ok": True, "canonical": '{"decision":"PERMIT"}', "digest": "2" * 64},
        ]
        independent = [
            {"case_id": "case-alpha", "ok": True, "canonical": '{"decision":"FORBID"}', "digest": "3" * 64},
            {"case_id": "case-beta", "ok": True, "canonical": '{"decision":"PERMIT"}', "digest": "2" * 64},
        ]
        summary = compare_results(cases, reference, independent)
        self.assertFalse(summary["ok"])
        self.assertEqual(summary["identical"], 1)
        self.assertEqual(len(summary["mismatches"]), 1)
        mismatch = summary["mismatches"][0]
        self.assertEqual(mismatch["case_id"], "case-alpha")
        self.assertIn("$.decision", mismatch["detail"])

    def test_cli_check_fails_with_named_diff(self) -> None:
        cases = generate_cases(11, 3)
        with tempfile.TemporaryDirectory() as tmp:
            cases_path = Path(tmp) / "cases.json"
            cases_path.write_text(
                json.dumps({"cases": cases}, ensure_ascii=False), encoding="utf-8"
            )
            fake_node = Path(tmp) / "fake_node.py"
            fake_node.write_text(
                "#!/usr/bin/env python3\n"
                "import json, subprocess, sys\n"
                "completed = subprocess.run(['node', *sys.argv[1:]], stdin=sys.stdin.buffer, capture_output=True, check=True)\n"
                "results = json.loads(completed.stdout.decode('utf-8'))\n"
                "for item in results:\n"
                "    if item.get('ok'):\n"
                "        item['canonical'] = item['canonical'].replace('\"spec_version\":\"hetu-verdict/1\"', '\"spec_version\":\"hetu-verdict/0\"', 1)\n"
                "        break\n"
                "sys.stdout.write(json.dumps(results) + '\\n')\n",
                encoding="utf-8",
            )
            os.chmod(fake_node, 0o755)
            completed = _run_cli("check", "--cases", str(cases_path), "--node", str(fake_node))
            self.assertEqual(completed.returncode, 1, completed.stderr)
            self.assertIn("FAIL " + cases[0]["case_id"], completed.stdout)
            self.assertIn("$.spec_version", completed.stdout)

    def test_cli_evaluate_matches_across_impls_and_exit_codes(self) -> None:
        entry = _load_vectors()[0]
        with tempfile.TemporaryDirectory() as tmp:
            request_path = Path(tmp) / "request.json"
            request_path.write_text(
                json.dumps(entry["request"], ensure_ascii=False), encoding="utf-8"
            )
            py = _run_cli("evaluate", "--input", str(request_path))
            js = _run_cli("evaluate", "--input", str(request_path), "--impl", "node")
            self.assertEqual(py.returncode, 0, py.stderr)
            self.assertEqual(js.returncode, 0, js.stderr)
            self.assertEqual(py.stdout, js.stdout)
            self.assertEqual(py.stdout.rstrip("\n"), entry["expect"]["canonical"])

            bad_path = Path(tmp) / "bad.json"
            bad_path.write_text('{"policy": {},}', encoding="utf-8")
            bad = _run_cli("evaluate", "--input", str(bad_path))
            self.assertEqual(bad.returncode, 2)
            self.assertEqual(json.loads(bad.stderr)["error"]["code"], "invalid_json")

    def test_cli_generate_and_check_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "cases.json"
            generated = _run_cli("generate", "--seed", "5", "--count", "4", "--out", str(out))
            self.assertEqual(generated.returncode, 0, generated.stderr)
            self.assertEqual(
                json.loads(out.read_text(encoding="utf-8")),
                generate_document(5, 4),
            )
            checked = _run_cli("check", "--cases", str(out), "--json")
            self.assertEqual(checked.returncode, 0, checked.stderr)
            payload = json.loads(checked.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["identical"], 4)


if __name__ == "__main__":
    unittest.main()
