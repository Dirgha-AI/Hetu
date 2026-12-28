"""Offline verifier tests against the committed golden spine bundle.

The golden bundle under ``spine/tests/golden`` is one real spine run with the
private keys and logs removed. These tests need no Node, no arniko, no
abundance and no network: they exercise ``verify_spine.verify_run`` on the
bundle and on tampered copies of it. The full kill/restart/tamper suite is
``spine/chaos.py``.

Run from the Hetu repository root:

    python3 -m unittest discover -s spine/tests -v
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPINE = HERE.parent
GOLDEN = HERE / "golden"

if str(SPINE) not in sys.path:
    sys.path.insert(0, str(SPINE))

import verify_spine  # noqa: E402


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _dump(path: Path, payload) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _failed(report: verify_spine.Report) -> list[str]:
    return report.failed_names()


class GoldenBundleTest(unittest.TestCase):
    def test_golden_bundle_has_no_private_keys(self):
        self.assertFalse((GOLDEN / "keys" / "privkeys.json").exists())
        self.assertFalse((GOLDEN / "keys" / "pay-key.pem").exists())
        self.assertTrue((GOLDEN / "keys" / "pubkeys.json").exists())

    def test_golden_bundle_verifies(self):
        report = verify_spine.verify_run(GOLDEN)
        self.assertTrue(report.ok, report.render())
        self.assertEqual(report.failed_names(), [])
        self.assertEqual(len(report.checks), 19)
        self.assertIn("SPINE VERIFIED (19/19 checks)", report.render())

    def test_verifier_imports_no_network_or_subprocess(self):
        import ast

        tree = ast.parse((SPINE / "verify_spine.py").read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(
            sorted(imported & {"socket", "urllib", "http", "requests", "httpx", "aiohttp", "subprocess"}),
            [],
        )


class TamperTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="spine-golden-")
        self.run_dir = Path(self._tmp.name) / "run"
        shutil.copytree(GOLDEN, self.run_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def assert_fails(self, expected: str) -> None:
        report = verify_spine.verify_run(self.run_dir)
        self.assertFalse(report.ok)
        self.assertIn(expected, _failed(report), report.render())

    def test_scan_findings_tamper(self):
        path = self.run_dir / "01-scan" / "arniko-findings.json"
        doc = _load(path)
        doc["findings"][0]["severity"] = "low"
        _dump(path, doc)
        self.assert_fails("scan.digest")

    def test_guard_manifest_tamper(self):
        path = self.run_dir / "02-guard" / "manifest.json"
        doc = _load(path)
        doc["approval_window_seconds"] = 99999
        _dump(path, doc)
        self.assert_fails("guard.manifest_signature")

    def test_guard_ledger_tamper(self):
        path = self.run_dir / "02-guard" / "ledger.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        entry = json.loads(lines[1])
        entry["verdict"] = "compliant"
        lines[1] = json.dumps(entry, sort_keys=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assert_fails("guard.ledger_chain")

    def test_guard_ledger_truncation(self):
        path = self.run_dir / "02-guard" / "ledger.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
        self.assert_fails("guard.ledger_checkpoint")

    def test_evidence_pack_tamper(self):
        path = self.run_dir / "02-guard" / "evidence-forbidden.json"
        doc = _load(path)
        doc["decision"]["verdict"] = "compliant"
        _dump(path, doc)
        self.assert_fails("guard.evidence_pack")

    def test_dak_receipt_tamper(self):
        path = self.run_dir / "02-guard" / "dak-receipts.json"
        doc = _load(path)
        doc[0]["decision"] = "REFUSE"
        _dump(path, doc)
        self.assert_fails("guard.dak_chain")

    def test_scitt_statement_tamper(self):
        path = self.run_dir / "02-guard" / "scitt-statements.json"
        doc = _load(path)
        payload = doc[0]["payload"]
        doc[0]["payload"] = payload[:-4] + ("AAAA" if payload[-4:] != "AAAA" else "BBBB")
        _dump(path, doc)
        self.assert_fails("guard.scitt_statements")

    def test_witness_receipt_tamper(self):
        path = self.run_dir / "03-witness" / "spine-receipt.json"
        doc = _load(path)
        doc["body"]["guard"]["approved_amount_tusd8"] = 999
        _dump(path, doc)
        self.assert_fails("witness.receipt_signature")

    def test_attestation_tamper(self):
        path = self.run_dir / "03-witness" / "spine-receipt.intoto.json"
        doc = _load(path)
        signature = doc["signatures"][0]["sig"]
        doc["signatures"][0]["sig"] = ("A" if signature[0] != "A" else "B") + signature[1:]
        _dump(path, doc)
        self.assert_fails("witness.attestation")

    def test_inclusion_proof_tamper(self):
        path = self.run_dir / "03-witness" / "inclusion-proof.json"
        doc = _load(path)
        node = doc["proof"][0]
        doc["proof"][0] = ("00" if node[:2] != "00" else "ff") + node[2:]
        _dump(path, doc)
        self.assert_fails("witness.merkle_inclusion")

    def test_epoch_head_tamper(self):
        path = self.run_dir / "03-witness" / "epoch-head.json"
        doc = _load(path)
        doc["root_hex"] = ("00" if doc["root_hex"][:2] != "00" else "ff") + doc["root_hex"][2:]
        _dump(path, doc)
        self.assert_fails("witness.epoch_head")

    def test_checkpoint_quorum_tamper(self):
        path = self.run_dir / "03-witness" / "checkpoint.json"
        doc = _load(path)
        doc["witnesses"] = doc["witnesses"][:1]
        _dump(path, doc)
        self.assert_fails("witness.checkpoint")

    def test_pay_receipt_tamper(self):
        path = self.run_dir / "04-pay" / "spend-receipt.json"
        doc = _load(path)
        doc["payload"]["intents"][0]["amountMicro"] = 1
        _dump(path, doc)
        self.assert_fails("pay.receipt_signature")


class TestScanFixtures(unittest.TestCase):
    """The scan target must be tracked in git, not only present on a dev box."""

    def test_scan_target_files_exist(self):
        target = SPINE / "fixtures" / "target"
        for rel in ("Dockerfile", "deploy/deployment.yaml", "src/payments/charge.py"):
            path = target / rel
            self.assertTrue(path.is_file(), f"missing scan fixture {path}")
            self.assertGreater(path.stat().st_size, 0, f"empty scan fixture {path}")


if __name__ == "__main__":
    unittest.main()
