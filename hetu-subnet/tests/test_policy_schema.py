#!/usr/bin/env python3
"""Tests for TR-8: the verifier schema-validates the held policy.

Design TR-8 (``/root/NATIVE-WITNESS-DESIGN-2026-12-11.md`` §4, gap D3):
``verify`` must validate the held ``hetu-policy/1`` against
``schemas/manifest.schema.json`` before any trust/signature/binding check
that depends on its fields, fail-closed as ``REFUSE`` at a check named
``policy_schema`` with score 0 -- never a crash -- while well-formed
policies (the ``test_verifier`` fixture and mint-v1 output) still ALLOW.

Malformed policies below are re-signed with the honest issuer key and the
witness is re-bound to the mutated policy digest where that is possible,
so a ``REFUSE`` here is attributable to the schema gate, not merely to a
digest/signature mismatch that would also fail.
"""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import tests.test_mint as MT  # noqa: E402
import tests.test_verifier as T  # noqa: E402
from verifier import verify_witness as vw  # noqa: E402


def _resigned(manifest: dict) -> dict:
    """Sign a (possibly malformed) manifest body with the honest key."""
    return T._sign_manifest(copy.deepcopy(manifest), T.KEYS.private_hex)


def _witness_for(manifest) -> dict:
    body = {
        key: value
        for key, value in json.loads(json.dumps(T.WitnessTest.witness)).items()
        if key != "signature"
    }
    body["manifest"]["policy_digest"] = vw.witness_digest(manifest).hex()
    epoch = manifest.get("epoch") if isinstance(manifest, dict) else None
    if isinstance(epoch, int) and not isinstance(epoch, bool):
        body["epoch"] = epoch
    return vw.sign_witness(body, T.KEYS.private_hex)


class PolicySchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        T.WitnessTest.setUpClass()

    def _verify_malformed(self, manifest, *, resign=True):
        held = _resigned(manifest) if resign else manifest
        witness = _witness_for(held)
        return vw.verify(
            witness, manifest=held, prior=T.PRIOR, replay_ok=True
        )

    def _assert_policy_schema_refused(self, verdict):
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertEqual(verdict.score_ppm, 0)
        self.assertTrue(
            any(c.name == "policy_schema" and not c.passed for c in verdict.checks),
            [(c.name, c.passed, c.detail) for c in verdict.checks],
        )
        self.assertTrue(
            any(r.startswith("policy_schema: ") for r in verdict.reasons),
            verdict.reasons,
        )

    def _assert_policy_schema_passed(self, verdict):
        self.assertTrue(
            any(c.name == "policy_schema" and c.passed for c in verdict.checks),
            [(c.name, c.passed, c.detail) for c in verdict.checks],
        )

    # (a) missing required fields
    def test_missing_required_field_refused_at_policy_schema(self):
        body = copy.deepcopy(T.WitnessTest.manifest)
        del body["issuer_hotkey"]
        self._assert_policy_schema_refused(self._verify_malformed(body))

    def test_missing_signature_refused_at_policy_schema(self):
        # Signature is a required property in manifest.schema.json, so an
        # unsigned held policy now refuses at the schema gate (before the
        # manifest_binding signature check that used to name it).
        self._assert_policy_schema_refused(
            self._verify_malformed(copy.deepcopy(T.WitnessTest.manifest), resign=False)
        )

    # (b) wrong types
    def test_wrong_type_epoch_refused_at_policy_schema(self):
        body = copy.deepcopy(T.WitnessTest.manifest)
        body["epoch"] = "0"  # string, schema requires integer
        self._assert_policy_schema_refused(self._verify_malformed(body))

    def test_wrong_type_nonce_refused_at_policy_schema(self):
        body = copy.deepcopy(T.WitnessTest.manifest)
        body["nonce"] = [7]  # schema requires string (>=8) or integer (>=0)
        self._assert_policy_schema_refused(self._verify_malformed(body))

    # (c) unknown matcher kind
    def test_unknown_matcher_kind_refused_at_policy_schema(self):
        body = copy.deepcopy(T.WitnessTest.manifest)
        body["rules"][0]["matcher"] = {
            "kind": "regex_match",
            "tool": "http.request",
            "pattern": ".*",
        }
        # Re-signed + re-bound, replay attested externally: without the
        # schema gate this would ALLOW (replay is not re-run here).
        self._assert_policy_schema_refused(self._verify_malformed(body))

    # (d) bad trust block shape
    def test_bad_trust_block_shape_refused_at_policy_schema(self):
        body = copy.deepcopy(T.WitnessTest.manifest)
        body["trust"] = {
            "root_key": "not-hex64",
            "valid_from_epoch": 0,
            "valid_until_epoch": 0,
            "previous_manifest_digest": None,
            "rotation_counter": "one",
        }
        self._assert_policy_schema_refused(self._verify_malformed(body))

    def test_non_object_policy_refused_without_crashing(self):
        verdict = vw.verify(
            T.WitnessTest.witness,
            manifest=["not", "a", "policy"],
            prior=T.PRIOR,
            replay_ok=True,
        )
        self._assert_policy_schema_refused(verdict)

    # (e) well-formed policies still ALLOW
    def test_honest_verifier_fixture_policy_still_allows(self):
        verdict = vw.verify(
            T.WitnessTest.witness,
            manifest=T.WitnessTest.signed_manifest,
            prior=T.PRIOR,
            replay_ok=True,
        )
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        self._assert_policy_schema_passed(verdict)

    def test_mint_v1_policy_still_allows(self):
        policy, witness, _trust = MT.mint()
        verdict = vw.verify(
            witness,
            manifest=policy,
            prior=MT.PRIOR,
            run_replay=True,
            trust={"root_key": MT.ISSUER_PUB, "min_rotation": 0},
        )
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        self.assertGreater(verdict.score_ppm, 0)
        self._assert_policy_schema_passed(verdict)


if __name__ == "__main__":
    unittest.main(verbosity=2)
