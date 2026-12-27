#!/usr/bin/env python3
"""Tests for the unified ``dirgha-witness`` CLI: version, attest, inspect, conformance."""

# Comment-only change on branch sanc-323/forge-proof to verify the local forge
# gate end to end: local CI must pass before this commit reaches GitHub.

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import cli.main as cli  # noqa: E402
from attestation import (  # noqa: E402
    POLICY_SCHEMA,
    PREDICATE_DIRGHA_RECEIPT_V1,
    PREDICATE_DIRGHA_VERDICT_V1,
    PREDICATE_SLSA_PROVENANCE_V1,
    PREDICATE_SVR_V02,
    bundle_to_jsonl,
    keyid_for_pubkey,
    make_statement,
    parse_envelope,
    sign_envelope,
    timestamp_to_unix,
    validate_statement,
)
from ledger.receipts import sign_receipt  # noqa: E402
from verdict.reference import evaluate_request  # noqa: E402
from verifier.verify_witness import canonicalise, public_key_hex  # noqa: E402

KEY_A = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
PUB_A = public_key_hex(KEY_A)
KID_A = keyid_for_pubkey(PUB_A)
DIGEST = "a" * 64
NOW = timestamp_to_unix("2026-12-27T12:00:00Z")


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


def _receipt():
    unsigned = {
        "schema": "hetu-receipt/1",
        "receipt_id": "urn:uuid:11111111-2222-3333-4444-555555555555",
        "issuer": PUB_A,
        "issued_at": NOW,
        "body": {"decision": "ALLOW", "tool": "fs.read", "path": "/etc/hosts"},
    }
    return sign_receipt(unsigned, KEY_A)


def _verdict():
    request = {
        "policy": {
            "bundle_version": "1",
            "policy_id": "dirgha:policy/test-001",
            "rules": [
                {
                    "rule_id": "R-1",
                    "effect": "forbid",
                    "matcher": {"kind": "host_cidr", "tool": "http.request", "field": "url", "cidr": "203.0.113.0/24"},
                }
            ],
        },
        "actions": [{"step": 1, "tool": "fs.read", "args": {"path": "/etc/hosts"}}],
    }
    return evaluate_request(request).document


def _provenance():
    return {
        "buildDefinition": {
            "buildType": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
            "externalParameters": {"workflow": {"ref": "refs/tags/v1.0.0"}},
        },
        "runDetails": {
            "builder": {"id": "https://github.com/actions/runner/github-hosted"},
            "metadata": {"finishedOn": "2026-12-27T11:05:00Z"},
        },
    }


class VersionAndHelpTest(unittest.TestCase):
    def test_version_human_and_json(self):
        code, out, err = _run(["version"])
        self.assertEqual(code, 0, err)
        self.assertEqual(out.strip(), "dirgha-witness 0.1.0")
        code, out, err = _run(["version", "--json"])
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), {"name": "dirgha-witness", "version": "0.1.0"})

    def test_help_and_unknown_verb(self):
        code, out, err = _run(["--help"])
        self.assertEqual(code, 0)
        for verb in ("anchor", "attest", "verify", "inspect", "conformance", "version"):
            self.assertIn(verb, out)
        code, out, err = _run([])
        self.assertEqual(code, 2)
        code, out, err = _run(["frobnicate"])
        self.assertEqual(code, 2)
        self.assertIn("unknown verb", err)


class AttestCliTest(unittest.TestCase):
    def test_attest_receipt_and_inspect(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            receipt_path = tmp_path / "receipt.json"
            receipt_path.write_text(json.dumps(_receipt()), encoding="utf-8")
            out_path = tmp_path / "receipt.intoto.json"
            code, out, err = _run(
                ["attest", "receipt", "--receipt", str(receipt_path), "--key", KEY_A, "--out", str(out_path), "--json"]
            )
            self.assertEqual(code, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["predicate_type"], PREDICATE_DIRGHA_RECEIPT_V1)
            self.assertEqual(summary["keyid"], KID_A)
            envelope = json.loads(out_path.read_text(encoding="utf-8"))
            parsed = parse_envelope(envelope)
            self.assertEqual(parsed.signatures[0].keyid, KID_A)
            statement = validate_statement(parsed.payload_json())
            self.assertEqual(statement.predicate_type, PREDICATE_DIRGHA_RECEIPT_V1)

            code, out, err = _run(["inspect", str(out_path), "--key", PUB_A, "--json"])
            self.assertEqual(code, 0, err)
            inspected = json.loads(out)
            self.assertTrue(inspected["valid"])
            self.assertEqual(inspected["predicate"]["kind"], "dirgha_receipt")

            code, out, err = _run(["inspect", str(out_path), "--key", "0" * 64, "--json"])
            self.assertEqual(code, 0, err)
            self.assertFalse(json.loads(out)["valid"])

    def test_attest_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            verdict_path = tmp_path / "verdict.json"
            verdict_path.write_text(json.dumps(_verdict()), encoding="utf-8")
            code, out, err = _run(["attest", "verdict", "--verdict", str(verdict_path), "--key", KEY_A])
            self.assertEqual(code, 0, err)
            envelope = json.loads(out)
            statement = validate_statement(parse_envelope(envelope).payload_json())
            self.assertEqual(statement.predicate_type, PREDICATE_DIRGHA_VERDICT_V1)
            self.assertEqual(statement.predicate["decision"], "FORBID")

    def test_attest_statement_generic(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            predicate_path = tmp_path / "predicate.json"
            predicate_path.write_text(json.dumps({"note": "hello"}), encoding="utf-8")
            code, out, err = _run(
                [
                    "attest",
                    "statement",
                    "--predicate-type",
                    "https://example.test/predicate/v1",
                    "--predicate",
                    str(predicate_path),
                    "--subject",
                    "app.tar.gz=sha256:" + DIGEST,
                    "--key",
                    KEY_A,
                ]
            )
            self.assertEqual(code, 0, err)
            statement = validate_statement(parse_envelope(json.loads(out)).payload_json())
            self.assertEqual(statement.predicate_type, "https://example.test/predicate/v1")
            self.assertEqual(statement.subject[0].digest, {"sha256": DIGEST})

    def test_attest_refuses_bad_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad = tmp_path / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            code, out, err = _run(["attest", "receipt", "--receipt", str(bad), "--key", KEY_A])
            self.assertEqual(code, 2)
            self.assertIn("attest error", err)

            receipt_path = tmp_path / "receipt.json"
            receipt = _receipt()
            receipt["body"]["decision"] = "DENY"
            receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
            code, out, err = _run(["attest", "receipt", "--receipt", str(receipt_path), "--key", KEY_A])
            self.assertEqual(code, 1)
            self.assertIn("attest refused", err)

            code, out, err = _run(
                [
                    "attest",
                    "statement",
                    "--predicate-type",
                    "https://example.test/predicate/v1",
                    "--predicate",
                    str(bad),
                    "--subject",
                    "app=sha256:" + DIGEST,
                    "--key",
                    KEY_A,
                ]
            )
            self.assertEqual(code, 2)


class AttestSvrAndVerifyLoopTest(unittest.TestCase):
    def test_verify_then_svr_then_verify_svr(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            statement = make_statement(
                [{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}],
                PREDICATE_SLSA_PROVENANCE_V1,
                _provenance(),
            )
            envelope = sign_envelope("application/vnd.in-toto+json", canonicalise(statement), KEY_A)
            bundle = tmp_path / "bundle.intoto.jsonl"
            bundle.write_text(bundle_to_jsonl([envelope]), encoding="utf-8")
            policy = {
                "schema": POLICY_SCHEMA,
                "name": "release",
                "expires": NOW + 3600,
                "keys": {KID_A: {"pubkey": PUB_A, "label": "ci"}},
                "requirements": [
                    {
                        "id": "build",
                        "predicate_type": PREDICATE_SLSA_PROVENANCE_V1,
                        "signers": [KID_A],
                        "subjects": [{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}],
                        "constraints": {"builder_id": "https://github.com/actions/runner/github-hosted"},
                    }
                ],
            }
            policy_path = tmp_path / "policy.json"
            policy_path.write_text(json.dumps(policy), encoding="utf-8")
            result_path = tmp_path / "result.json"
            code, out, err = _run(
                [
                    "verify",
                    "--bundle",
                    str(bundle),
                    "--policy",
                    str(policy_path),
                    "--now",
                    str(NOW),
                    "--out",
                    str(result_path),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(out)["ok"])

            svr_path = tmp_path / "svr.intoto.json"
            code, out, err = _run(
                [
                    "attest",
                    "svr",
                    "--result",
                    str(result_path),
                    "--key",
                    KEY_A,
                    "--time-created",
                    "2026-12-27T12:00:00Z",
                    "--out",
                    str(svr_path),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["predicate_type"], PREDICATE_SVR_V02)
            svr_statement = validate_statement(parse_envelope(json.loads(svr_path.read_text())).payload_json())
            self.assertIn("DIRGHA_ATTESTATION_POLICY_PASSED", svr_statement.predicate["properties"])
            self.assertEqual(svr_statement.subject[0].digest, {"sha256": DIGEST})

            svr_policy = {
                "schema": POLICY_SCHEMA,
                "name": "svr-check",
                "expires": NOW + 3600,
                "keys": {KID_A: {"pubkey": PUB_A}},
                "requirements": [
                    {
                        "id": "svr",
                        "predicate_type": PREDICATE_SVR_V02,
                        "signers": [KID_A],
                        "constraints": {
                            "verifier_id": "https://dirgha.ai/witness/attestation-verifier/v1",
                            "properties_include": ["DIRGHA_ATTESTATION_POLICY_PASSED"],
                        },
                    }
                ],
            }
            svr_policy_path = tmp_path / "svr-policy.json"
            svr_policy_path.write_text(json.dumps(svr_policy), encoding="utf-8")
            code, out, err = _run(
                [
                    "verify",
                    "--bundle",
                    str(svr_path),
                    "--policy",
                    str(svr_policy_path),
                    "--now",
                    str(NOW),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(out)["ok"])


class InspectAndConformanceCliTest(unittest.TestCase):
    def test_inspect_bundle_with_keys_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            statement = make_statement(
                [{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}],
                PREDICATE_SLSA_PROVENANCE_V1,
                _provenance(),
            )
            envelope = sign_envelope("application/vnd.in-toto+json", canonicalise(statement), KEY_A)
            second = sign_envelope(
                "application/vnd.in-toto+json",
                canonicalise(
                    make_statement(
                        [{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}],
                        PREDICATE_SVR_V02,
                        {
                            "verifier": {"id": "https://dirgha.ai/witness/attestation-verifier/v1", "policies": []},
                            "timeCreated": "2026-12-27T11:15:00Z",
                            "properties": ["DIRGHA_ATTESTATION_POLICY_PASSED"],
                        },
                    )
                ),
                KEY_A,
            )
            bundle_path = tmp_path / "bundle.intoto.jsonl"
            bundle_path.write_text(bundle_to_jsonl([envelope, second]), encoding="utf-8")
            keys_path = tmp_path / "keys.json"
            keys_path.write_text(json.dumps({KID_A: PUB_A}), encoding="utf-8")
            code, out, err = _run(["inspect", str(bundle_path), "--keys", str(keys_path), "--json"])
            self.assertEqual(code, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["kind"], "bundle")
            self.assertTrue(summary["envelopes"][0]["valid"])
            self.assertEqual(summary["envelopes"][0]["predicate"]["kind"], "slsa_provenance")
            self.assertEqual(summary["envelopes"][1]["predicate"]["kind"], "svr")

            code, out, err = _run(["inspect", str(bundle_path), "--keys", str(keys_path)])
            self.assertEqual(code, 0, err)
            self.assertIn("bundle: 2 envelope(s)", out)
            self.assertIn("valid", out)

            code, out, err = _run(["inspect", str(tmp_path / "missing.json")])
            self.assertEqual(code, 2)

    def test_conformance_cli_runs_both_suites(self):
        code, out, err = _run(["conformance", "--json"])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["ir"]["total"], 16)
        self.assertEqual(payload["ir"]["passed"], 16)
        self.assertEqual(payload["attestation"]["total"], 47)
        self.assertEqual(payload["attestation"]["passed"], 47)

        code, out, err = _run(["conformance"])
        self.assertEqual(code, 0, err)
        self.assertIn("IR v0 conformance: 16/16 passed", out)
        self.assertIn("attestation conformance: 47/47 passed", out)

        code, out, err = _run(["conformance", "--vectors", "/nonexistent"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
