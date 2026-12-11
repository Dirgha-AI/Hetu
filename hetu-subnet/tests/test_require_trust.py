#!/usr/bin/env python3
"""Tests for TR-3: production profile requires an external trust file.

Design TR-3 (``/root/NATIVE-WITNESS-DESIGN-2026-12-11.md`` §4): the
production CLI/profile must *require* ``--trust`` -- ``trust=None`` must
not silently TOFU into a settlement-grade ALLOW. This is an explicit
opt-in (``require_trust=True`` / ``--require-trust``): when enabled,
``trust=None`` REFUSEs at ``trust_root`` with a named reason and score
0; when disabled (default) the legacy behaviour is preserved EXACTLY,
including the labelled TOFU path
``self-pinned trust block (TOFU: no external trust file supplied)``
and legacy manifests with no trust block at all.

Fixtures are reused: the mint-v1 round-trip (``tests/test_mint.py``,
which carries a trust block) and the verifier fixture
(``tests/test_verifier.py``, legacy manifest with no trust block).

    python3 tests/test_require_trust.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import tests.test_mint as MT  # noqa: E402
import tests.test_verifier as T  # noqa: E402
from subnet import service  # noqa: E402
from subnet.validator import EpochLedger, grade_witness  # noqa: E402
from verifier import verify_witness as vw  # noqa: E402

PRODUCTION_REASON = "production profile requires --trust (no silent TOFU)"
TOFU_DETAIL = "self-pinned trust block (TOFU: no external trust file supplied)"


class RequireTrustTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        T.WitnessTest.setUpClass()
        cls.policy, cls.witness, cls.trust_obj = MT.mint()
        cls.trust_arg = {"root_key": MT.ISSUER_PUB, "min_rotation": 0}
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)

    def _verify_mint(self, **kwargs):
        kwargs.setdefault("manifest", self.policy)
        kwargs.setdefault("prior", MT.PRIOR)
        kwargs.setdefault("run_replay", True)
        return vw.verify(self.witness, **kwargs)

    def _assert_production_refused(self, verdict):
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertEqual(verdict.score_ppm, 0)
        self.assertTrue(
            any(c.name == "trust_root" and not c.passed for c in verdict.checks),
            [(c.name, c.passed, c.detail) for c in verdict.checks],
        )
        self.assertTrue(
            any(
                r.startswith("trust_root: ") and PRODUCTION_REASON in r
                for r in verdict.reasons
            ),
            verdict.reasons,
        )

    # --- production profile x no trust -> REFUSE at trust_root -------------

    def test_production_no_trust_refused_at_trust_root(self):
        verdict = self._verify_mint(trust=None, require_trust=True)
        self._assert_production_refused(verdict)

    def test_verify_trust_root_production_no_trust_named(self):
        error = vw.verify_trust_root(
            self.policy, None, epoch=0, require_trust=True
        )
        self.assertIsNotNone(error)
        self.assertIn(PRODUCTION_REASON, error)

    def test_production_legacy_manifest_without_trust_block_refused(self):
        # Design TR-3/R5: a legacy no-trust-block manifest REFUSEs in
        # the production profile even before any trust-file pinning.
        verdict = vw.verify(
            T.WitnessTest.witness,
            manifest=T.WitnessTest.signed_manifest,
            prior=T.PRIOR,
            replay_ok=True,
            trust=None,
            require_trust=True,
        )
        self._assert_production_refused(verdict)
        error = vw.verify_trust_root(
            T.WitnessTest.signed_manifest, None, require_trust=True
        )
        self.assertIsNotNone(error)
        self.assertIn(PRODUCTION_REASON, error)

    # --- production profile x valid trust -> unchanged semantics ------------

    def test_production_valid_trust_allows_unchanged(self):
        verdict = self._verify_mint(trust=self.trust_arg, require_trust=True)
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        self.assertGreater(verdict.score_ppm, 0)
        self.assertTrue(
            any(
                c.name == "trust_root"
                and c.passed
                and "pinned key" in c.detail
                and "TOFU" not in c.detail
                for c in verdict.checks
            ),
            [(c.name, c.passed, c.detail) for c in verdict.checks],
        )

    def test_production_wrong_pinned_root_still_refused_unchanged(self):
        verdict = self._verify_mint(
            trust={"root_key": MT.WRONG_ROOT_PUB, "min_rotation": 0},
            require_trust=True,
        )
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertTrue(
            any(r.startswith("trust_root: ") and "pinned root key" in r for r in verdict.reasons),
            verdict.reasons,
        )

    # --- production profile x malformed trust -> existing fail-closed -------

    def test_production_malformed_trust_mapping_refused_as_before(self):
        verdict = self._verify_mint(
            trust={"root_key": "not-hex64", "min_rotation": 0},
            require_trust=True,
        )
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertEqual(verdict.score_ppm, 0)
        self.assertTrue(
            any(r.startswith("trust_root: ") and "trust file root_key" in r for r in verdict.reasons),
            verdict.reasons,
        )

    def test_production_trust_file_missing_floor_refused_as_before(self):
        verdict = self._verify_mint(
            trust={"root_key": MT.ISSUER_PUB}, require_trust=True
        )
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertTrue(
            any(r.startswith("trust_root: ") and "min_rotation" in r for r in verdict.reasons),
            verdict.reasons,
        )

    def test_production_unreadable_trust_path_refused_as_before(self):
        verdict = self._verify_mint(
            trust=self.root / "no-such-trust.json", require_trust=True
        )
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertTrue(
            any(r.startswith("trust_root: ") and "trust file cannot be read" in r for r in verdict.reasons),
            verdict.reasons,
        )

    # --- legacy default (no flag) x no trust -> TOFU ALLOW preserved --------

    def test_legacy_default_no_trust_tofu_allow_preserved(self):
        verdict = self._verify_mint(trust=None)
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        self.assertGreater(verdict.score_ppm, 0)
        self.assertTrue(
            any(c.name == "trust_root" and c.passed and c.detail == TOFU_DETAIL for c in verdict.checks),
            [(c.name, c.passed, c.detail) for c in verdict.checks],
        )
        self.assertIsNone(vw.verify_trust_root(self.policy, None, epoch=0))

    def test_legacy_require_trust_false_identical_to_default(self):
        default = self._verify_mint(trust=None)
        explicit = self._verify_mint(trust=None, require_trust=False)
        self.assertEqual(default.as_dict(), explicit.as_dict())

    def test_legacy_manifest_no_flag_unchanged(self):
        verdict = vw.verify(
            T.WitnessTest.witness,
            manifest=T.WitnessTest.signed_manifest,
            prior=T.PRIOR,
            replay_ok=True,
        )
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        self.assertFalse(any(c.name == "trust_root" for c in verdict.checks))

    # --- verifier CLI ---------------------------------------------------------

    def _write_cli_inputs(self):
        witness_path = self.root / "witness.json"
        manifest_path = self.root / "policy.json"
        prior_path = self.root / "prior.json"
        trust_path = self.root / "trust.json"
        witness_path.write_text(json.dumps(self.witness), encoding="utf-8")
        manifest_path.write_text(json.dumps(self.policy), encoding="utf-8")
        prior_path.write_text(json.dumps(MT.PRIOR), encoding="utf-8")
        trust_path.write_text(json.dumps(self.trust_arg), encoding="utf-8")
        return witness_path, manifest_path, prior_path, trust_path

    def _run_verifier_cli(self, extra_builder):
        witness_path, manifest_path, prior_path, trust_path = self._write_cli_inputs()
        return subprocess.run(
            [
                sys.executable, str(ROOT / "verifier" / "verify_witness.py"), "verify",
                "--witness", str(witness_path),
                "--manifest", str(manifest_path),
                "--prior", str(prior_path),
                "--replay-run", "--json",
                *extra_builder(trust_path),
            ],
            capture_output=True, text=True,
        )

    def test_cli_require_trust_without_trust_refuses_exit_1(self):
        result = self._run_verifier_cli(lambda trust: ["--require-trust"])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["decision"], "REFUSE")
        self.assertEqual(payload["score_ppm"], 0)
        self.assertTrue(
            any("trust_root" in r and PRODUCTION_REASON in r for r in payload["reasons"]),
            payload["reasons"],
        )

    def test_cli_require_trust_with_trust_allows_exit_0(self):
        result = self._run_verifier_cli(
            lambda trust: ["--require-trust", "--trust", str(trust)]
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["decision"], "ALLOW")

    def test_cli_legacy_no_flags_tofu_allows_exit_0(self):
        result = self._run_verifier_cli(lambda trust: [])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout)["decision"], "ALLOW")

    def test_cli_verify_help_advertises_require_trust(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "verifier" / "verify_witness.py"), "verify", "--help"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("--require-trust", result.stdout)
        self.assertIn("production profile", result.stdout)

    # --- subnet validator / service threading --------------------------------

    def test_grade_witness_production_no_trust_refused(self):
        verdict = grade_witness(
            self.witness,
            manifest=self.policy,
            replay_ok=False,
            prior=MT.PRIOR,
            run_replay=True,
            trust=None,
            require_trust=True,
        )
        self._assert_production_refused(verdict)

    def test_grade_witness_production_valid_trust_allows(self):
        verdict = grade_witness(
            self.witness,
            manifest=self.policy,
            replay_ok=False,
            prior=MT.PRIOR,
            run_replay=True,
            trust=self.trust_arg,
            require_trust=True,
        )
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)

    def test_grade_witness_legacy_default_tofu_allows(self):
        verdict = grade_witness(
            self.witness,
            manifest=self.policy,
            replay_ok=False,
            prior=MT.PRIOR,
            run_replay=True,
        )
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        self.assertTrue(
            any(c.name == "trust_root" and c.detail == TOFU_DETAIL for c in verdict.checks),
            [(c.name, c.detail) for c in verdict.checks],
        )

    def _service_response(self, **extra):
        now = time.time_ns()
        payload = {
            "netuid": 0,
            "epoch": 0,
            "policy_digest": service.manifest_digest(self.policy),
            "nonce_ns": now,
            "witness": self.witness,
        }
        return service.build_validator_response(
            payload,
            context=service.RequestContext(
                sender_hotkey=MT.MINER_HOTKEY, nonce_ns=now, received_ns=now
            ),
            manifest=self.policy,
            ledger=EpochLedger(netuid=0, epoch=0),
            replay_ok=False,
            prior=MT.PRIOR,
            run_replay=True,
            netuid=0,
            epoch=0,
            now_ns=now,
            **extra,
        )

    def test_service_production_no_trust_refuses_named(self):
        response = self._service_response(trust=None, require_trust=True)
        self.assertTrue(response["ok"], response)
        self.assertEqual(response["decision"], "REFUSE")
        self.assertEqual(response["score_ppm"], 0)
        self.assertIn("trust_root", response["reason"])
        self.assertIn(PRODUCTION_REASON, response["reason"])
        self.assertTrue(
            any(
                c.get("name") == "trust_root" and not c.get("passed", True)
                for c in response["checks"]
            ),
            response["checks"],
        )

    def test_service_production_valid_trust_allows(self):
        response = self._service_response(trust=self.trust_arg, require_trust=True)
        self.assertEqual(response["decision"], "ALLOW", response)

    def test_service_legacy_default_tofu_allows(self):
        response = self._service_response()
        self.assertEqual(response["decision"], "ALLOW", response)

    def test_validator_cli_help_and_grade_require_trust(self):
        help_result = subprocess.run(
            [sys.executable, str(ROOT / "subnet" / "validator.py"), "--help"],
            capture_output=True, text=True,
        )
        self.assertEqual(help_result.returncode, 0, help_result.stdout + help_result.stderr)
        self.assertIn("--require-trust", help_result.stdout)
        self.assertIn("production profile", help_result.stdout)

        witness_path, manifest_path, prior_path, trust_path = self._write_cli_inputs()

        def run_grade(*extra):
            return subprocess.run(
                [
                    sys.executable, str(ROOT / "subnet" / "validator.py"),
                    "--mode", "grade",
                    "--manifest", str(manifest_path),
                    "--witness", str(witness_path),
                    "--prior", str(prior_path),
                    "--replay-run",
                    *extra,
                ],
                capture_output=True, text=True,
            )

        refused = run_grade("--require-trust")
        self.assertEqual(refused.returncode, 1, refused.stdout + refused.stderr)
        payload = json.loads(refused.stdout)
        self.assertEqual(payload["decision"], "REFUSE")
        self.assertTrue(
            any("trust_root" in r and PRODUCTION_REASON in r for r in payload["reasons"]),
            payload["reasons"],
        )
        allowed = run_grade("--require-trust", "--trust", str(trust_path))
        self.assertEqual(allowed.returncode, 0, allowed.stdout + allowed.stderr)
        self.assertEqual(json.loads(allowed.stdout)["decision"], "ALLOW")
        legacy = run_grade()
        self.assertEqual(legacy.returncode, 0, legacy.stdout + legacy.stderr)
        self.assertEqual(json.loads(legacy.stdout)["decision"], "ALLOW")


if __name__ == "__main__":
    unittest.main(verbosity=2)
