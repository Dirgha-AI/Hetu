#!/usr/bin/env python3
"""Tests for Rego policy evaluation through the OPA CLI."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from attestation import (  # noqa: E402
    AttestationError,
    PAYLOAD_TYPE_GENERIC,
    POLICY_SCHEMA,
    PREDICATE_SLSA_PROVENANCE_V1,
    evaluate_rego,
    keyid_for_pubkey,
    make_statement,
    opa_path,
    sign_envelope,
    timestamp_to_unix,
    validate_policy,
    verify_attestations,
)
from verifier.verify_witness import canonicalise, public_key_hex  # noqa: E402

KEY_A = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
PUB_A = public_key_hex(KEY_A)
KID_A = keyid_for_pubkey(PUB_A)
DIGEST = "a" * 64
NOW = timestamp_to_unix("2026-12-27T12:00:00Z")
EXPIRES = timestamp_to_unix("2026-12-28T00:00:00Z")
OPA = opa_path()

ALLOW_MODULE = """package dirgha

default allow := false

allow if {
	input.now > 0
	count(input.requirements) > 0
	every r in input.requirements { r.ok }
}
"""

DENY_MODULE = """package dirgha

deny contains msg if {
	some r in input.requirements
	not r.ok
	msg := sprintf("requirement %s failed: %s", [r.id, r.reason])
}
"""

BROKEN_MODULE = """package dirgha

allow if {
	this is not rego
"""


def _provenance():
    return {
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


def _envelope():
    statement = make_statement(
        [{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}],
        PREDICATE_SLSA_PROVENANCE_V1,
        _provenance(),
    )
    return sign_envelope(PAYLOAD_TYPE_GENERIC, canonicalise(statement), KEY_A)


def _policy(rego=None, *, signer=KID_A):
    policy = {
        "schema": POLICY_SCHEMA,
        "name": "rego-policy",
        "expires": EXPIRES,
        "keys": {signer: {"pubkey": PUB_A, "label": "ci"}},
        "requirements": [
            {
                "id": "build",
                "predicate_type": PREDICATE_SLSA_PROVENANCE_V1,
                "signers": [signer],
                "subjects": [{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}],
            }
        ],
    }
    if rego is not None:
        policy["rego"] = rego
    return policy


class RegoPolicyValidationTest(unittest.TestCase):
    def test_validate_policy_accepts_rego_block(self):
        validated = validate_policy(_policy({"policy": ALLOW_MODULE}))
        self.assertEqual(validated["rego"], {"policy": ALLOW_MODULE, "query": "data.dirgha.allow"})
        validated = validate_policy(_policy({"policy": DENY_MODULE, "query": "data.dirgha.deny"}))
        self.assertEqual(validated["rego"]["query"], "data.dirgha.deny")
        self.assertNotIn("rego", validate_policy(_policy()))

    def test_validate_policy_rejects_bad_rego_block(self):
        for rego in (
            "nope",
            {},
            {"policy": ""},
            {"policy": ALLOW_MODULE, "query": ""},
            {"policy": ALLOW_MODULE, "extra": 1},
        ):
            with self.subTest(rego=rego):
                with self.assertRaises(AttestationError) as ctx:
                    validate_policy(_policy(rego))
                self.assertEqual(ctx.exception.code, "invalid_policy")


class RegoEvaluationTest(unittest.TestCase):
    def test_unavailable_binary_is_reported(self):
        with self.assertRaises(AttestationError) as ctx:
            evaluate_rego(ALLOW_MODULE, "data.dirgha.allow", {"now": NOW}, opa="/nonexistent/opa")
        self.assertEqual(ctx.exception.code, "rego_unavailable")
        import os
        from unittest import mock

        with mock.patch.dict(os.environ, {"DIRGHA_WITNESS_OPA": "/nonexistent/opa"}):
            result = verify_attestations([_envelope()], _policy({"policy": ALLOW_MODULE}), now=NOW)
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "rego_unavailable")
        self.assertFalse(result.rego["allow"])

    def test_evaluate_rego_boolean_and_set_results(self):
        if OPA is None:
            with self.assertRaises(AttestationError) as ctx:
                evaluate_rego(ALLOW_MODULE, "data.dirgha.allow", {"now": NOW})
            self.assertEqual(ctx.exception.code, "rego_unavailable")
            return
        allowed = evaluate_rego(ALLOW_MODULE, "data.dirgha.allow", {"now": NOW, "requirements": [{"ok": True}]})
        self.assertTrue(allowed.allow)
        denied = evaluate_rego(ALLOW_MODULE, "data.dirgha.allow", {"now": NOW, "requirements": [{"ok": False}]})
        self.assertFalse(denied.allow)
        empty = evaluate_rego(DENY_MODULE, "data.dirgha.deny", {"requirements": [{"ok": True}]})
        self.assertTrue(empty.allow)
        self.assertEqual(empty.value, [])
        denied_set = evaluate_rego(
            DENY_MODULE, "data.dirgha.deny", {"requirements": [{"ok": False, "id": "build", "reason": "subject_mismatch"}]}
        )
        self.assertFalse(denied_set.allow)
        self.assertEqual(len(denied_set.value), 1)

    def test_evaluate_rego_errors(self):
        if OPA is None:
            with self.assertRaises(AttestationError) as ctx:
                evaluate_rego(ALLOW_MODULE, "data.dirgha.allow", {})
            self.assertEqual(ctx.exception.code, "rego_unavailable")
            return
        with self.assertRaises(AttestationError) as ctx:
            evaluate_rego(BROKEN_MODULE, "data.dirgha.allow", {})
        self.assertEqual(ctx.exception.code, "invalid_rego")
        with self.assertRaises(AttestationError) as ctx:
            evaluate_rego(ALLOW_MODULE, "data.dirgha.missing", {})
        self.assertEqual(ctx.exception.code, "rego_result")
        with self.assertRaises(AttestationError) as ctx:
            evaluate_rego(ALLOW_MODULE, "data.dirgha.allow", {}, opa="/nonexistent/opa")
        self.assertEqual(ctx.exception.code, "rego_unavailable")

    def test_policy_with_rego_allow_and_deny(self):
        if OPA is None:
            result = verify_attestations([_envelope()], _policy({"policy": ALLOW_MODULE}), now=NOW)
            self.assertFalse(result.ok)
            self.assertEqual(result.error, "rego_unavailable")
            return
        allowed = verify_attestations([_envelope()], _policy({"policy": ALLOW_MODULE}), now=NOW)
        self.assertTrue(allowed.ok, allowed.error)
        self.assertTrue(allowed.rego["allow"])
        self.assertEqual(allowed.rego["query"], "data.dirgha.allow")
        self.assertIn("rego", allowed.as_dict())
        again = verify_attestations([_envelope()], _policy({"policy": ALLOW_MODULE}), now=NOW)
        self.assertEqual(allowed.result_digest, again.result_digest)

        deny_clean = verify_attestations(
            [_envelope()],
            _policy({"policy": DENY_MODULE, "query": "data.dirgha.deny"}),
            now=NOW,
        )
        self.assertTrue(deny_clean.ok, deny_clean.error)
        self.assertTrue(deny_clean.rego["allow"])
        self.assertEqual(deny_clean.rego["value"], [])

        broken = verify_attestations([_envelope()], _policy({"policy": BROKEN_MODULE}), now=NOW)
        self.assertFalse(broken.ok)
        self.assertEqual(broken.error, "invalid_rego")

    def test_rego_sees_requirement_failures(self):
        if OPA is None:
            return
        policy = _policy({"policy": DENY_MODULE, "query": "data.dirgha.deny"})
        policy["requirements"][0]["subjects"] = [{"name": "app.tar.gz", "digest": {"sha256": "b" * 64}}]
        result = verify_attestations([_envelope()], policy, now=NOW)
        self.assertFalse(result.ok)
        self.assertEqual(result.requirements[0].reason, "subject_mismatch")
        self.assertEqual(result.error, "rego_denied")
        self.assertEqual(len(result.rego["value"]), 1)


if __name__ == "__main__":
    unittest.main()
