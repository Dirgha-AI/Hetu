#!/usr/bin/env python3
"""Tests for attestation policy verification: keys, thresholds, subjects, constraints."""

from __future__ import annotations

import copy
import io
import json
import subprocess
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
    AttestationError,
    PAYLOAD_TYPE_GENERIC,
    POLICY_SCHEMA,
    PREDICATE_SLSA_PROVENANCE_V1,
    PREDICATE_SVR_V02,
    PREDICATE_VSA_V1,
    bundle_to_jsonl,
    keyid_for_pubkey,
    load_policy,
    make_statement,
    policy_digest,
    sign_envelope,
    svr_from_verification,
    timestamp_to_unix,
    validate_policy,
    validate_statement,
    verify_attestations,
)
from verifier.verify_witness import canonicalise, public_key_hex  # noqa: E402

KEY_A = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
KEY_B = "4c0883a69102937d6231471b5dbb672475a02f4a1b1ad9c9b0b8e8f5a6b3c4d1"
KEY_C = "36a1c6c41e14f4b2c1a2b2f5e9d0c3a7f8e6d5c4b3a291807f6e5d4c3b2a1908"
KEY_P = "5c075529022d18b7c1a3f2b3c9c2cb22bb43440bd5f5a3ac0a1e0f7c0b1c9d63"
PUB = {name: public_key_hex(key) for name, key in (("A", KEY_A), ("B", KEY_B), ("C", KEY_C), ("P", KEY_P))}
KID = {name: keyid_for_pubkey(pub) for name, pub in PUB.items()}
DIGEST = "a" * 64
OTHER_DIGEST = "b" * 64
NOW = timestamp_to_unix("2026-12-27T12:00:00Z")
EXPIRES = timestamp_to_unix("2026-12-28T00:00:00Z")


def _provenance(**overrides):
    predicate = {
        "buildDefinition": {
            "buildType": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
            "externalParameters": {"workflow": {"ref": "refs/tags/v1.0.0"}},
        },
        "runDetails": {
            "builder": {"id": "https://github.com/actions/runner/github-hosted"},
            "metadata": {
                "invocationId": "https://github.com/Dirgha-AI/Hetu/actions/runs/1",
                "startedOn": "2026-12-27T11:00:00Z",
                "finishedOn": "2026-12-27T11:05:00Z",
            },
        },
    }
    predicate.update(overrides)
    return predicate


def _vsa(**overrides):
    predicate = {
        "verifier": {"id": "https://slsa.dev/verifier/v1"},
        "timeVerified": "2026-12-27T11:10:00Z",
        "verificationResult": "PASSED",
        "verifiedLevels": ["SLSA_BUILD_LEVEL_3"],
        "slsaVersion": "1.0",
    }
    predicate.update(overrides)
    return predicate


def _svr(**overrides):
    predicate = {
        "verifier": {"id": "https://dirgha.ai/witness/attestation-verifier/v1", "policies": []},
        "timeCreated": "2026-12-27T11:15:00Z",
        "properties": ["DIRGHA_ATTESTATION_POLICY_PASSED"],
    }
    predicate.update(overrides)
    return predicate


def _statement(predicate_type, predicate, digest=DIGEST, name="app.tar.gz"):
    return make_statement([{"name": name, "digest": {"sha256": digest}}], predicate_type, predicate)


def _envelope(statement, key=KEY_A):
    return sign_envelope(PAYLOAD_TYPE_GENERIC, canonicalise(statement), key)


def _keys(*names):
    return {KID[name]: {"pubkey": PUB[name], "label": name} for name in names}


def _policy(requirements, *, keys=None, expires=EXPIRES, name="release-policy"):
    return {
        "schema": POLICY_SCHEMA,
        "name": name,
        "expires": expires,
        "keys": keys if keys is not None else _keys("A"),
        "requirements": requirements,
    }


def _requirement(**overrides):
    requirement = {
        "id": "build",
        "predicate_type": PREDICATE_SLSA_PROVENANCE_V1,
        "signers": [KID["A"]],
        "threshold": 1,
    }
    requirement.update(overrides)
    return requirement


class PolicyValidationTest(unittest.TestCase):
    def test_valid_policy_normalises_defaults(self):
        policy = validate_policy(_policy([_requirement()]))
        self.assertEqual(policy["schema"], POLICY_SCHEMA)
        self.assertEqual(policy["requirements"][0]["threshold"], 1)
        self.assertEqual(policy["requirements"][0]["subjects"], [])
        self.assertEqual(policy["requirements"][0]["constraints"], {})
        self.assertEqual(policy["keys"][KID["A"]]["not_before"], 0)
        self.assertFalse(policy["keys"][KID["A"]]["revoked"])

    def test_policy_refusals(self):
        good = _policy([_requirement()])
        cases = []
        bad = copy.deepcopy(good)
        bad["extra"] = 1
        cases.append((bad, "unknown field"))
        bad = copy.deepcopy(good)
        bad["schema"] = "other/1"
        cases.append((bad, "schema"))
        bad = copy.deepcopy(good)
        bad["expires"] = "tomorrow"
        cases.append((bad, "expires"))
        bad = copy.deepcopy(good)
        bad["keys"][KID["A"]]["pubkey"] = PUB["B"]
        cases.append((bad, "sha256(pubkey)"))
        bad = copy.deepcopy(good)
        bad["keys"]["0" * 64] = {"pubkey": PUB["A"]}
        cases.append((bad, "sha256(pubkey)"))
        bad = copy.deepcopy(good)
        bad["requirements"][0]["threshold"] = 2
        cases.append((bad, "exceeds"))
        bad = copy.deepcopy(good)
        bad["requirements"][0]["signers"] = [KID["B"]]
        cases.append((bad, "not declared in keys"))
        bad = copy.deepcopy(good)
        bad["requirements"][0]["constraints"] = {"unknown": 1}
        cases.append((bad, "unknown constraint"))
        bad = copy.deepcopy(good)
        bad["requirements"].append(copy.deepcopy(bad["requirements"][0]))
        cases.append((bad, "duplicate requirement"))
        bad = copy.deepcopy(good)
        bad["requirements"][0]["subjects"] = [{"name": "no-digest"}]
        cases.append((bad, "digest"))
        bad = copy.deepcopy(good)
        bad["requirements"][0]["predicate_type"] = "not-a-uri"
        cases.append((bad, "URI"))
        for policy, fragment in cases:
            with self.subTest(fragment=fragment):
                with self.assertRaises(AttestationError) as caught:
                    validate_policy(policy)
                self.assertEqual(caught.exception.code, "invalid_policy")
                self.assertIn(fragment, str(caught.exception))

    def test_policy_digest_is_stable(self):
        policy = _policy([_requirement()])
        self.assertEqual(policy_digest(policy), policy_digest(copy.deepcopy(policy)))
        self.assertEqual(len(policy_digest(policy)), 64)


class VerifyAttestationsTest(unittest.TestCase):
    def _verify(self, envelopes, policy, now=NOW):
        return verify_attestations(envelopes, policy, now=now)

    def test_passes_with_matching_provenance(self):
        statement = _statement(PREDICATE_SLSA_PROVENANCE_V1, _provenance())
        policy = _policy(
            [
                _requirement(
                    subjects=[{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}],
                    constraints={
                        "builder_id": "https://github.com/actions/runner/github-hosted",
                        "build_type": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
                        "max_age_s": 3600,
                    },
                )
            ]
        )
        result = self._verify([_envelope(statement)], policy)
        self.assertTrue(result.ok)
        self.assertIsNone(result.error)
        self.assertEqual(result.requirements[0].reason, "satisfied")
        self.assertEqual(result.requirements[0].signers, (KID["A"],))
        self.assertEqual(result.matched_subjects[0]["digest"], {"sha256": DIGEST})
        self.assertEqual(len(result.result_digest), 64)
        self.assertEqual(result.as_dict()["result_digest"], result.result_digest)

    def test_subject_mismatch(self):
        statement = _statement(PREDICATE_SLSA_PROVENANCE_V1, _provenance(), digest=OTHER_DIGEST)
        policy = _policy([_requirement(subjects=[{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}])])
        result = self._verify([_envelope(statement)], policy)
        self.assertFalse(result.ok)
        self.assertEqual(result.requirements[0].reason, "subject_mismatch")

    def test_constraint_failed(self):
        statement = _statement(PREDICATE_SLSA_PROVENANCE_V1, _provenance())
        policy = _policy([_requirement(constraints={"builder_id": "https://evil.example/builder"})])
        result = self._verify([_envelope(statement)], policy)
        self.assertFalse(result.ok)
        self.assertEqual(result.requirements[0].reason, "constraint_failed")
        self.assertIn("builder_id", result.requirements[0].detail)

    def test_no_matching_attestation(self):
        statement = _statement(PREDICATE_SVR_V02, _svr())
        policy = _policy([_requirement()])
        result = self._verify([_envelope(statement)], policy)
        self.assertFalse(result.ok)
        self.assertEqual(result.requirements[0].reason, "no_matching_attestation")

    def test_threshold_two_requires_two_distinct_signers(self):
        statement = _statement(PREDICATE_SLSA_PROVENANCE_V1, _provenance())
        policy = _policy(
            [_requirement(signers=[KID["A"], KID["B"]], threshold=2)],
            keys=_keys("A", "B"),
        )
        one = self._verify([_envelope(statement, KEY_A)], policy)
        self.assertFalse(one.ok)
        self.assertEqual(one.requirements[0].reason, "insufficient_signers")
        self.assertEqual(one.requirements[0].signers, (KID["A"],))

        two = self._verify([_envelope(statement, KEY_A), _envelope(statement, KEY_B)], policy)
        self.assertTrue(two.ok)
        self.assertEqual(set(two.requirements[0].signers), {KID["A"], KID["B"]})

        duplicate = self._verify([_envelope(statement, KEY_A), _envelope(statement, KEY_A)], policy)
        self.assertFalse(duplicate.ok)

    def test_untrusted_envelope_is_ignored_not_fatal(self):
        good = _envelope(_statement(PREDICATE_SLSA_PROVENANCE_V1, _provenance()), KEY_A)
        rogue = _envelope(_statement(PREDICATE_SLSA_PROVENANCE_V1, _provenance()), KEY_C)
        policy = _policy([_requirement()])
        result = self._verify([rogue, good], policy)
        self.assertTrue(result.ok)
        self.assertFalse(result.envelopes[0].valid)
        self.assertEqual(result.envelopes[0].error, "bad_signature")
        self.assertTrue(result.envelopes[1].valid)

        only_rogue = self._verify([rogue], policy)
        self.assertFalse(only_rogue.ok)
        self.assertEqual(only_rogue.requirements[0].reason, "no_matching_attestation")

    def test_revoked_expired_and_not_yet_valid_keys(self):
        statement = _statement(PREDICATE_SLSA_PROVENANCE_V1, _provenance())
        envelope = _envelope(statement, KEY_A)
        for key_fields, expected in (
            ({"revoked": True}, "key_revoked"),
            ({"expires_at": NOW - 1}, "key_expired"),
            ({"not_before": NOW + 1}, "key_not_yet_valid"),
        ):
            keys = _keys("A")
            keys[KID["A"]].update(key_fields)
            policy = _policy([_requirement()], keys=keys)
            with self.subTest(expected=expected):
                result = self._verify([envelope], policy)
                self.assertFalse(result.ok)
                self.assertEqual(result.envelopes[0].error, expected)
                self.assertEqual(result.requirements[0].reason, "no_matching_attestation")

    def test_policy_expired(self):
        statement = _statement(PREDICATE_SLSA_PROVENANCE_V1, _provenance())
        policy = _policy([_requirement()], expires=NOW - 1)
        result = self._verify([_envelope(statement)], policy)
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "policy_expired")
        self.assertEqual(result.requirements, ())

    def test_vsa_constraints(self):
        statement = _statement(PREDICATE_VSA_V1, _vsa())
        policy = _policy(
            [
                _requirement(
                    id="vsa",
                    predicate_type=PREDICATE_VSA_V1,
                    constraints={
                        "verifier_id": "https://slsa.dev/verifier/v1",
                        "verification_result": "PASSED",
                        "verified_levels_include": ["SLSA_BUILD_LEVEL_3"],
                        "max_age_s": 3600,
                    },
                )
            ]
        )
        self.assertTrue(self._verify([_envelope(statement)], policy).ok)

        failed_vsa = _statement(PREDICATE_VSA_V1, _vsa(verificationResult="FAILED"))
        result = self._verify([_envelope(failed_vsa)], policy)
        self.assertFalse(result.ok)
        self.assertEqual(result.requirements[0].reason, "constraint_failed")

        low_level = _statement(PREDICATE_VSA_V1, _vsa(verifiedLevels=["SLSA_BUILD_LEVEL_1"]))
        result = self._verify([_envelope(low_level)], policy)
        self.assertEqual(result.requirements[0].reason, "constraint_failed")
        self.assertIn("verifiedLevels", result.requirements[0].detail)

    def test_svr_properties_constraint(self):
        statement = _statement(PREDICATE_SVR_V02, _svr())
        policy = _policy(
            [
                _requirement(
                    id="svr",
                    predicate_type=PREDICATE_SVR_V02,
                    constraints={
                        "verifier_id": "https://dirgha.ai/witness/attestation-verifier/v1",
                        "properties_include": ["DIRGHA_ATTESTATION_POLICY_PASSED"],
                    },
                )
            ]
        )
        self.assertTrue(self._verify([_envelope(statement)], policy).ok)
        missing = _statement(PREDICATE_SVR_V02, _svr(properties=["SOMETHING_ELSE"]))
        result = self._verify([_envelope(missing)], policy)
        self.assertFalse(result.ok)
        self.assertIn("properties missing", result.requirements[0].detail)

    def test_max_age_rejects_old_and_future_timestamps(self):
        old = _statement(PREDICATE_SVR_V02, _svr(timeCreated="2026-12-27T09:00:00Z"))
        future = _statement(PREDICATE_SVR_V02, _svr(timeCreated="2026-12-27T13:00:00Z"))
        policy = _policy(
            [
                _requirement(
                    id="svr",
                    predicate_type=PREDICATE_SVR_V02,
                    constraints={"max_age_s": 3600},
                )
            ]
        )
        old_result = self._verify([_envelope(old)], policy)
        self.assertFalse(old_result.ok)
        self.assertIn("older than", old_result.requirements[0].detail)
        future_result = self._verify([_envelope(future)], policy)
        self.assertFalse(future_result.ok)
        self.assertIn("future", future_result.requirements[0].detail)

    def test_invalid_predicate_envelope_is_not_valid(self):
        statement = _statement(PREDICATE_VSA_V1, _vsa(verificationResult="MAYBE"))
        policy = _policy([_requirement(id="vsa", predicate_type=PREDICATE_VSA_V1)])
        result = self._verify([_envelope(statement)], policy)
        self.assertFalse(result.ok)
        self.assertFalse(result.envelopes[0].valid)
        self.assertIn("invalid_predicate", result.envelopes[0].error)

    def test_result_digest_is_deterministic_and_time_sensitive(self):
        statement = _statement(PREDICATE_SLSA_PROVENANCE_V1, _provenance())
        policy = _policy([_requirement()])
        first = self._verify([_envelope(statement)], policy)
        second = self._verify([_envelope(statement)], policy)
        self.assertEqual(first.result_digest, second.result_digest)
        later = self._verify([_envelope(statement)], policy, now=NOW + 1)
        self.assertNotEqual(first.result_digest, later.result_digest)

    def test_signed_policy_envelope(self):
        policy = _policy([_requirement()])
        envelope = sign_envelope(
            "application/vnd.dirgha.attestation-policy+json", canonicalise(policy), KEY_P, require_intoto=False
        )
        loaded, info = load_policy(envelope, trusted_policy_keys=[PUB["P"]])
        self.assertEqual(loaded, validate_policy(policy))
        self.assertTrue(info["envelope"])
        self.assertEqual(info["signers"], [KID["P"]])

        with self.assertRaises(AttestationError) as caught:
            load_policy(envelope)
        self.assertEqual(caught.exception.code, "policy_key_required")
        with self.assertRaises(AttestationError) as caught:
            load_policy(envelope, trusted_policy_keys=[PUB["A"]])
        self.assertEqual(caught.exception.code, "bad_signature")

        tampered = copy.deepcopy(envelope)
        payload = json.loads(canonicalise(policy))
        payload["expires"] = EXPIRES + 1
        tampered["payload"] = __import__("base64").b64encode(canonicalise(payload)).decode("ascii")
        with self.assertRaises(AttestationError) as caught:
            load_policy(tampered, trusted_policy_keys=[PUB["P"]])
        self.assertEqual(caught.exception.code, "bad_signature")

    def test_svr_from_verification_closes_the_loop(self):
        statement = _statement(PREDICATE_SLSA_PROVENANCE_V1, _provenance())
        policy = _policy([_requirement()])
        result = self._verify([_envelope(statement)], policy)
        svr = svr_from_verification(
            result.as_dict(),
            verifier_id="https://dirgha.ai/witness/attestation-verifier/v1",
            time_created="2026-12-27T12:00:00Z",
        )
        validate_statement(svr)
        svr_policy = _policy(
            [
                _requirement(
                    id="svr",
                    predicate_type=PREDICATE_SVR_V02,
                    constraints={
                        "verifier_id": "https://dirgha.ai/witness/attestation-verifier/v1",
                        "properties_include": ["DIRGHA_ATTESTATION_POLICY_PASSED", "DIRGHA_REQUIREMENT_build_SATISFIED"],
                    },
                )
            ]
        )
        svr_result = self._verify([_envelope(svr, KEY_A)], svr_policy)
        self.assertTrue(svr_result.ok)


class VerifyCliTest(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def _write_fixture(self, tmp: Path, *, digest=DIGEST, key=KEY_A):
        statement = _statement(PREDICATE_SLSA_PROVENANCE_V1, _provenance(), digest=digest)
        bundle = tmp / "bundle.intoto.jsonl"
        bundle.write_text(bundle_to_jsonl([_envelope(statement, key)]), encoding="utf-8")
        policy = _policy(
            [
                _requirement(
                    subjects=[{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}],
                    constraints={"builder_id": "https://github.com/actions/runner/github-hosted"},
                )
            ]
        )
        policy_path = tmp / "policy.json"
        policy_path.write_text(json.dumps(policy), encoding="utf-8")
        return bundle, policy_path

    def test_cli_verify_pass_fail_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bundle, policy_path = self._write_fixture(tmp_path)
            code, out, err = self._run(
                ["verify", "--bundle", str(bundle), "--policy", str(policy_path), "--now", str(NOW), "--json"]
            )
            self.assertEqual(code, 0, err)
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["requirements"][0]["reason"], "satisfied")
            self.assertEqual(payload["evaluated_at"], NOW)
            self.assertFalse(payload["policy_envelope"]["envelope"])

            out_path = tmp_path / "result.json"
            code, out, err = self._run(
                [
                    "verify",
                    "--bundle",
                    str(bundle),
                    "--policy",
                    str(policy_path),
                    "--now",
                    str(NOW),
                    "--out",
                    str(out_path),
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertIn("verify: PASS", out)
            self.assertTrue(json.loads(out_path.read_text(encoding="utf-8"))["ok"])

            wrong_bundle, _ = self._write_fixture(tmp_path, digest=OTHER_DIGEST)
            code, out, err = self._run(
                ["verify", "--bundle", str(wrong_bundle), "--policy", str(policy_path), "--now", str(NOW)]
            )
            self.assertEqual(code, 1)
            self.assertIn("verify: FAIL", out)
            self.assertIn("subject_mismatch", out)

            expired = self._run(
                ["verify", "--bundle", str(bundle), "--policy", str(policy_path), "--now", str(EXPIRES + 1)]
            )
            self.assertEqual(expired[0], 1)
            self.assertIn("policy_expired", expired[1])

    def test_cli_verify_usage_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bundle, policy_path = self._write_fixture(tmp_path)
            missing = self._run(
                ["verify", "--bundle", str(tmp_path / "nope.jsonl"), "--policy", str(policy_path)]
            )
            self.assertEqual(missing[0], 2)
            self.assertIn("verify error", missing[2])

            bad_policy = tmp_path / "bad-policy.json"
            bad_policy.write_text('{"schema": "nope"}', encoding="utf-8")
            code, out, err = self._run(["verify", "--bundle", str(bundle), "--policy", str(bad_policy)])
            self.assertEqual(code, 2)
            self.assertIn("verify error", err)

    def test_cli_verify_signed_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bundle, policy_path = self._write_fixture(tmp_path)
            policy = json.loads(policy_path.read_text(encoding="utf-8"))
            envelope = sign_envelope(
                "application/vnd.dirgha.attestation-policy+json", canonicalise(policy), KEY_P, require_intoto=False
            )
            signed_path = tmp_path / "policy.envelope.json"
            signed_path.write_text(json.dumps(envelope), encoding="utf-8")
            code, out, err = self._run(
                [
                    "verify",
                    "--bundle",
                    str(bundle),
                    "--policy",
                    str(signed_path),
                    "--policy-key",
                    PUB["P"],
                    "--now",
                    str(NOW),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(out)["policy_envelope"]["envelope"])
            code, out, err = self._run(
                ["verify", "--bundle", str(bundle), "--policy", str(signed_path), "--now", str(NOW)]
            )
            self.assertEqual(code, 2)
            self.assertIn("policy_key_required", err)


if __name__ == "__main__":
    unittest.main()
