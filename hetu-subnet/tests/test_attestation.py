#!/usr/bin/env python3
"""Tests for the in-toto attestation layer: DSSE, Statement, predicates, bundles."""

from __future__ import annotations

import base64
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from attestation import (  # noqa: E402
    AttestationError,
    PAYLOAD_TYPE_GENERIC,
    PREDICATE_DIRGHA_RECEIPT_V1,
    PREDICATE_DIRGHA_VERDICT_V1,
    PREDICATE_SLSA_PROVENANCE_V1,
    PREDICATE_SVR_V02,
    PREDICATE_VSA_V1,
    STATEMENT_TYPE,
    bundle_to_jsonl,
    inspect_document,
    keyid_for_pubkey,
    make_statement,
    pae,
    parse_bundle,
    parse_envelope,
    receipt_statement,
    sign_envelope,
    statement_digest,
    svr_from_verification,
    svr_statement,
    timestamp_to_unix,
    unix_to_timestamp,
    validate_dirgha_receipt,
    validate_dirgha_verdict,
    validate_predicate,
    validate_slsa_provenance,
    validate_statement,
    validate_svr,
    validate_vsa,
    verdict_statement,
    verify_envelope,
    vsa_statement,
)
from ledger.receipts import sign_receipt  # noqa: E402
from verdict.reference import evaluate_request  # noqa: E402
from verifier.verify_witness import canonicalise, public_key_hex  # noqa: E402

KEY_A = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
KEY_B = "4c0883a69102937d6231471b5dbb672475a02f4a1b1ad9c9b0b8e8f5a6b3c4d1"
KEY_C = "36a1c6c41e14f4b2c1a2b2f5e9d0c3a7f8e6d5c4b3a291807f6e5d4c3b2a1908"
PUB = {name: public_key_hex(key) for name, key in (("A", KEY_A), ("B", KEY_B), ("C", KEY_C))}
KID = {name: keyid_for_pubkey(pub) for name, pub in PUB.items()}
DIGEST = "a" * 64


def _provenance(**overrides):
    predicate = {
        "buildDefinition": {
            "buildType": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
            "externalParameters": {"workflow": {"ref": "refs/tags/v1.0.0"}},
            "resolvedDependencies": [
                {"uri": "git+https://github.com/Dirgha-AI/Hetu@refs/heads/main", "digest": {"gitCommit": "b" * 40}}
            ],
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
        "verifier": {"id": "https://slsa.dev/verifier/v1", "version": {"dirgha-witness": "0.1.0"}},
        "timeVerified": "2026-12-27T11:10:00Z",
        "resourceUri": "pkg:generic/app@1.0.0",
        "policy": {"uri": "https://dirgha.ai/policies/release.json", "digest": {"sha256": DIGEST}},
        "inputAttestations": [{"uri": "https://example.test/provenance.json", "digest": {"sha256": DIGEST}}],
        "verificationResult": "PASSED",
        "verifiedLevels": ["SLSA_BUILD_LEVEL_3"],
        "dependencyLevels": {"SLSA_BUILD_LEVEL_2": 4},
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


def _envelope(statement, key=KEY_A, payload_type=PAYLOAD_TYPE_GENERIC):
    return sign_envelope(payload_type, canonicalise(statement), key)


def _receipt():
    unsigned = {
        "schema": "hetu-receipt/1",
        "receipt_id": "urn:uuid:11111111-2222-3333-4444-555555555555",
        "issuer": PUB["A"],
        "issued_at": 1798761600,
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


class DsseTest(unittest.TestCase):
    def test_pae_matches_spec(self):
        self.assertEqual(
            pae("application/vnd.in-toto+json", b"{}"),
            b"DSSEv1 28 application/vnd.in-toto+json 2 {}",
        )
        self.assertEqual(pae("x", b""), b"DSSEv1 1 x 0 ")
        self.assertEqual(pae("x", b"abc"), b"DSSEv1 1 x 3 abc")

    def test_sign_and_verify_round_trip(self):
        statement = _statement(PREDICATE_SVR_V02, _svr())
        envelope = _envelope(statement)
        parsed = parse_envelope(envelope)
        self.assertEqual(parsed.payload_type, PAYLOAD_TYPE_GENERIC)
        self.assertEqual(parsed.signatures[0].keyid, KID["A"])
        verification = verify_envelope(parsed, [PUB["A"]])
        self.assertTrue(verification.ok)
        self.assertEqual(verification.valid_signers, (KID["A"],))
        self.assertEqual(verification.invalid_signatures, 0)

    def test_verify_rejects_tampered_payload_and_payload_type(self):
        envelope = _envelope(_statement(PREDICATE_SVR_V02, _svr()))
        tampered = copy.deepcopy(envelope)
        raw = bytearray(base64.b64decode(tampered["payload"]))
        raw[-2] = ord(" ") if raw[-2] != ord(" ") else ord("\t")
        tampered["payload"] = base64.b64encode(bytes(raw)).decode("ascii")
        self.assertFalse(verify_envelope(tampered, [PUB["A"]]).ok)

        retyped = copy.deepcopy(envelope)
        retyped["payloadType"] = "application/vnd.in-toto.provenance+json"
        self.assertFalse(verify_envelope(retyped, [PUB["A"]]).ok)

    def test_verify_rejects_tampered_signature_and_wrong_key(self):
        envelope = _envelope(_statement(PREDICATE_SVR_V02, _svr()))
        tampered = copy.deepcopy(envelope)
        sig = bytearray(base64.b64decode(tampered["signatures"][0]["sig"]))
        sig[0] ^= 0x01
        tampered["signatures"][0]["sig"] = base64.b64encode(bytes(sig)).decode("ascii")
        self.assertFalse(verify_envelope(tampered, [PUB["A"]]).ok)
        self.assertFalse(verify_envelope(envelope, [PUB["B"]]).ok)
        self.assertFalse(verify_envelope(envelope, []).ok)

    def test_keyid_is_a_hint_not_a_trust_decision(self):
        envelope = _envelope(_statement(PREDICATE_SVR_V02, _svr()))
        spoofed = copy.deepcopy(envelope)
        spoofed["signatures"][0]["keyid"] = "0" * 64
        verification = verify_envelope(spoofed, [PUB["A"]])
        self.assertTrue(verification.ok)
        self.assertEqual(verification.valid_signers, (KID["A"],))
        self.assertEqual(verification.unknown_keyids, ("0" * 64,))

        wrong_hint = copy.deepcopy(envelope)
        wrong_hint["signatures"][0]["keyid"] = KID["B"]
        self.assertTrue(verify_envelope(wrong_hint, [PUB["A"], PUB["B"]]).ok)
        self.assertFalse(verify_envelope(wrong_hint, [PUB["B"]], require_keyid=True).ok)

    def test_multiple_signatures_any_valid(self):
        envelope = _envelope(_statement(PREDICATE_SVR_V02, _svr()))
        bad = copy.deepcopy(envelope["signatures"][0])
        bad["sig"] = base64.b64encode(b"\x00" * 64).decode("ascii")
        envelope["signatures"].append(bad)
        verification = verify_envelope(envelope, [PUB["A"]])
        self.assertTrue(verification.ok)
        self.assertEqual(verification.invalid_signatures, 1)

    def test_parse_envelope_accepts_predicate_media_type_and_urlsafe_base64(self):
        statement = _statement(PREDICATE_SLSA_PROVENANCE_V1, _provenance())
        envelope = sign_envelope(
            "application/vnd.in-toto.provenance+json", canonicalise(statement), KEY_A
        )
        parsed = parse_envelope(envelope)
        self.assertEqual(parsed.payload_type, "application/vnd.in-toto.provenance+json")
        self.assertTrue(verify_envelope(parsed, [PUB["A"]]).ok)

        unpadded = copy.deepcopy(envelope)
        unpadded["payload"] = base64.urlsafe_b64encode(parsed.payload).decode("ascii").rstrip("=")
        self.assertEqual(parse_envelope(unpadded).payload, parsed.payload)

    def test_parse_envelope_refuses_non_intoto_and_malformed(self):
        statement = _statement(PREDICATE_SVR_V02, _svr())
        good = _envelope(statement)
        non_intoto = copy.deepcopy(good)
        non_intoto["payloadType"] = "application/json"
        with self.assertRaises(AttestationError) as caught:
            parse_envelope(non_intoto)
        self.assertEqual(caught.exception.code, "invalid_envelope")
        self.assertIn("payloadType", caught.exception.path)

        for mutate, fragment in (
            (lambda e: e.pop("payload"), "payload"),
            (lambda e: e.__setitem__("signatures", []), "signatures"),
            (lambda e: e["signatures"][0].pop("sig"), "sig"),
            (lambda e: e.__setitem__("payload", "not base64!!"), "base64"),
            (lambda e: e.__setitem__("payloadType", "application/vnd.in-toto.+json"), "payloadType"),
        ):
            broken = copy.deepcopy(good)
            mutate(broken)
            with self.subTest(fragment=fragment):
                with self.assertRaises(AttestationError):
                    parse_envelope(broken)

    def test_sign_envelope_refuses_mismatched_keyid(self):
        with self.assertRaises(AttestationError) as caught:
            sign_envelope(PAYLOAD_TYPE_GENERIC, b"{}", KEY_A, keyid=KID["B"])
        self.assertEqual(caught.exception.code, "invalid_key")


class StatementTest(unittest.TestCase):
    def test_valid_statement_and_unknown_fields_ignored(self):
        document = _statement(PREDICATE_SVR_V02, _svr())
        document["extension"] = {"anything": [1, 2, 3]}
        document["subject"][0]["annotations"] = {"org.example.tier": "release"}
        document["subject"][0]["unknownField"] = "ignored"
        statement = validate_statement(document)
        self.assertEqual(statement.predicate_type, PREDICATE_SVR_V02)
        self.assertEqual(statement.subject[0].digest, {"sha256": DIGEST})
        self.assertEqual(statement.to_json()["_type"], STATEMENT_TYPE)

    def test_statement_refusals(self):
        good = _statement(PREDICATE_SVR_V02, _svr())
        cases = []
        bad = copy.deepcopy(good)
        bad["_type"] = "https://in-toto.io/Statement/v0.1"
        cases.append((bad, "_type"))
        bad = copy.deepcopy(good)
        bad["subject"] = []
        cases.append((bad, "subject"))
        bad = copy.deepcopy(good)
        del bad["subject"][0]["digest"]
        cases.append((bad, "digest"))
        bad = copy.deepcopy(good)
        bad["subject"][0]["digest"] = {"sha256": "A" * 64}
        cases.append((bad, "lowercase hex"))
        bad = copy.deepcopy(good)
        bad["subject"][0]["digest"] = {"sha256": "a" * 63}
        cases.append((bad, "64 hex"))
        bad = copy.deepcopy(good)
        bad["predicateType"] = "HTTPS://Example.test/predicate/v1"
        cases.append((bad, "lowercase"))
        bad = copy.deepcopy(good)
        bad["predicate"] = "not an object"
        cases.append((bad, "predicate"))
        for document, fragment in cases:
            with self.subTest(fragment=fragment):
                with self.assertRaises(AttestationError) as caught:
                    validate_statement(document)
                self.assertIn(caught.exception.code, ("invalid_statement", "invalid_digest"))
                self.assertIn(fragment, str(caught.exception))

    def test_resource_descriptor_requires_digest_uri_or_content(self):
        with self.assertRaises(AttestationError) as caught:
            validate_statement(
                {
                    "_type": STATEMENT_TYPE,
                    "subject": [{"name": "empty"}],
                    "predicateType": PREDICATE_SVR_V02,
                    "predicate": _svr(),
                }
            )
        self.assertIn("digest, uri or content", str(caught.exception))

    def test_digest_set_algorithms(self):
        statement = make_statement(
            [
                {
                    "name": "repo",
                    "digest": {"gitCommit": "c" * 40, "blake3": "d" * 64, "sha512": "e" * 128},
                }
            ],
            PREDICATE_SVR_V02,
            _svr(),
        )
        self.assertEqual(len(validate_statement(statement).subject[0].digest), 3)
        for digest in ({"sha256": "a" * 32}, {"custom": "abc"}, {"sha256": "g" * 64}):
            with self.subTest(digest=digest):
                with self.assertRaises(AttestationError):
                    validate_statement(
                        {
                            "_type": STATEMENT_TYPE,
                            "subject": [{"name": "x", "digest": digest}],
                            "predicateType": PREDICATE_SVR_V02,
                            "predicate": _svr(),
                        }
                    )

    def test_timestamps(self):
        self.assertEqual(timestamp_to_unix("2026-12-27T11:00:00Z"), 1798369200)
        self.assertEqual(unix_to_timestamp(1798369200), "2026-12-27T11:00:00Z")
        self.assertEqual(timestamp_to_unix("2026-12-27T11:00:00.52Z"), 1798369200)
        for bad in ("2026-12-27T11:00:00", "2026-12-27 11:00:00Z", "2026-13-40T11:00:00Z", 1798369200):
            with self.subTest(bad=bad):
                with self.assertRaises(AttestationError):
                    timestamp_to_unix(bad)

    def test_statement_digest_is_deterministic_and_key_order_independent(self):
        first = _statement(PREDICATE_SVR_V02, _svr())
        reordered = {key: first[key] for key in reversed(list(first))}
        self.assertEqual(statement_digest(first), statement_digest(reordered))
        self.assertEqual(len(statement_digest(first)), 64)


class PredicateTest(unittest.TestCase):
    def test_slsa_provenance_valid_and_summary(self):
        summary = validate_slsa_provenance(_provenance())
        self.assertEqual(summary.kind, "slsa_provenance")
        self.assertEqual(summary.builder_id, "https://github.com/actions/runner/github-hosted")
        self.assertEqual(summary.timestamp_unix(), timestamp_to_unix("2026-12-27T11:05:00Z"))
        self.assertEqual(len(summary.resolved_dependencies), 1)

    def test_slsa_provenance_refusals(self):
        cases = []
        bad = _provenance()
        del bad["runDetails"]["builder"]["id"]
        cases.append(bad)
        bad = _provenance()
        del bad["buildDefinition"]["externalParameters"]
        cases.append(bad)
        bad = _provenance()
        bad["runDetails"]["metadata"]["finishedOn"] = "2026-12-27T10:00:00Z"
        cases.append(bad)
        bad = _provenance()
        bad["buildDefinition"]["resolvedDependencies"] = [{"name": "no-digest-or-uri"}]
        cases.append(bad)
        for predicate in cases:
            with self.subTest(predicate=predicate):
                with self.assertRaises(AttestationError) as caught:
                    validate_slsa_provenance(predicate)
                self.assertEqual(caught.exception.code, "invalid_predicate")

    def test_vsa_valid_and_refusals(self):
        summary = validate_vsa(_vsa())
        self.assertEqual(summary.verification_result, "PASSED")
        self.assertEqual(summary.verified_levels, ("SLSA_BUILD_LEVEL_3",))
        self.assertEqual(summary.dependency_levels, {"SLSA_BUILD_LEVEL_2": 4})
        self.assertEqual(summary.timestamp_unix(), timestamp_to_unix("2026-12-27T11:10:00Z"))
        for mutate in (
            lambda p: p.__setitem__("verificationResult", "MAYBE"),
            lambda p: p.pop("verifiedLevels"),
            lambda p: p.__setitem__("slsaVersion", "v1"),
            lambda p: p.__setitem__("dependencyLevels", {"SLSA_BUILD_LEVEL_2": -1}),
            lambda p: p["verifier"].pop("id"),
        ):
            predicate = _vsa()
            mutate(predicate)
            with self.subTest(predicate=predicate):
                with self.assertRaises(AttestationError):
                    validate_vsa(predicate)

    def test_svr_valid_and_refusals(self):
        summary = validate_svr(_svr())
        self.assertEqual(summary.verifier_id, "https://dirgha.ai/witness/attestation-verifier/v1")
        self.assertEqual(summary.properties, ("DIRGHA_ATTESTATION_POLICY_PASSED",))
        self.assertEqual(summary.policies, ())
        bad = _svr()
        del bad["verifier"]["policies"]
        with self.assertRaises(AttestationError) as caught:
            validate_svr(bad)
        self.assertIn("policies", str(caught.exception))
        bad = _svr(properties=["ok", 7])
        with self.assertRaises(AttestationError):
            validate_svr(bad)

    def test_dirgha_receipt_predicate(self):
        receipt = _receipt()
        summary = validate_dirgha_receipt(receipt)
        self.assertEqual(summary.receipt_id, receipt["receipt_id"])
        self.assertEqual(summary.issued_at, 1798761600)
        tampered = copy.deepcopy(receipt)
        tampered["body"]["decision"] = "DENY"
        with self.assertRaises(AttestationError) as caught:
            validate_dirgha_receipt(tampered)
        self.assertEqual(caught.exception.code, "invalid_predicate")

    def test_dirgha_verdict_predicate(self):
        verdict = _verdict()
        summary = validate_dirgha_verdict(verdict)
        self.assertEqual(summary.decision, "FORBID")
        self.assertEqual(summary.policy_id, "dirgha:policy/test-001")
        tampered = copy.deepcopy(verdict)
        tampered["decision"] = "PERMIT"
        with self.assertRaises(AttestationError) as caught:
            validate_dirgha_verdict(tampered)
        self.assertIn("digest", str(caught.exception))

    def test_opaque_predicate_accepted(self):
        summary = validate_predicate("https://example.test/predicate/v1", {"anything": [1, 2]})
        self.assertEqual(summary.kind, "opaque")

    def test_receipt_and_verdict_statements_round_trip(self):
        receipt = _receipt()
        statement = receipt_statement(receipt)
        validated = validate_statement(statement)
        self.assertEqual(validated.predicate_type, PREDICATE_DIRGHA_RECEIPT_V1)
        subject = validated.subject[0]
        self.assertEqual(subject.name, receipt["receipt_id"])
        canonical = canonicalise(receipt)
        import hashlib

        self.assertEqual(subject.digest["sha256"], hashlib.sha256(canonical).hexdigest())
        self.assertEqual(validate_predicate(validated.predicate_type, validated.predicate).kind, "dirgha_receipt")

        verdict = _verdict()
        statement = verdict_statement(verdict)
        validated = validate_statement(statement)
        self.assertEqual(validated.predicate_type, PREDICATE_DIRGHA_VERDICT_V1)
        self.assertEqual(validated.subject[0].name, "verdict:dirgha:policy/test-001")
        self.assertEqual(validate_predicate(validated.predicate_type, validated.predicate).kind, "dirgha_verdict")

    def test_svr_and_vsa_builders(self):
        svr = svr_statement(
            [{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}],
            verifier_id="https://dirgha.ai/witness/attestation-verifier/v1",
            time_created="2026-12-27T11:15:00Z",
            properties=["DIRGHA_ATTESTATION_POLICY_PASSED"],
        )
        self.assertEqual(validate_statement(svr).predicate_type, PREDICATE_SVR_V02)
        vsa = vsa_statement(
            [{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}],
            verifier_id="https://slsa.dev/verifier/v1",
            time_verified="2026-12-27T11:10:00Z",
            verification_result="PASSED",
            verified_levels=["SLSA_BUILD_LEVEL_3"],
            slsa_version="1.0",
            policy={"uri": "https://dirgha.ai/policies/release.json", "digest": {"sha256": DIGEST}},
            input_attestations=[{"uri": "https://example.test/p.json", "digest": {"sha256": DIGEST}}],
        )
        self.assertEqual(validate_statement(vsa).predicate_type, PREDICATE_VSA_V1)
        with self.assertRaises(AttestationError):
            vsa_statement(
                [{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}],
                verifier_id="https://slsa.dev/verifier/v1",
                time_verified="2026-12-27T11:10:00Z",
                verification_result="MAYBE",
                verified_levels=[],
                slsa_version="1.0",
            )

    def test_svr_from_verification(self):
        result = {
            "ok": True,
            "requirements": [{"id": "build", "ok": True}, {"id": "scan", "ok": False}],
            "matched_subjects": [{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}],
        }
        statement = svr_from_verification(
            result,
            verifier_id="https://dirgha.ai/witness/attestation-verifier/v1",
            time_created="2026-12-27T11:15:00Z",
        )
        predicate = validate_statement(statement).predicate
        self.assertEqual(
            predicate["properties"],
            [
                "DIRGHA_ATTESTATION_POLICY_PASSED",
                "DIRGHA_REQUIREMENT_build_SATISFIED",
                "DIRGHA_REQUIREMENT_scan_FAILED",
            ],
        )
        with self.assertRaises(AttestationError):
            svr_from_verification(
                {"ok": True, "requirements": [], "matched_subjects": []},
                verifier_id="https://dirgha.ai/witness/attestation-verifier/v1",
                time_created="2026-12-27T11:15:00Z",
            )


class BundleAndInspectTest(unittest.TestCase):
    def test_bundle_round_trip_and_ignored_lines(self):
        first = _envelope(_statement(PREDICATE_SVR_V02, _svr()))
        second = _envelope(_statement(PREDICATE_SLSA_PROVENANCE_V1, _provenance()), key=KEY_B)
        text = bundle_to_jsonl([first, second])
        self.assertEqual(len(text.strip().splitlines()), 2)
        bundle = parse_bundle(text)
        self.assertEqual(len(bundle.envelopes), 2)
        self.assertEqual(bundle.ignored_lines, 0)
        self.assertEqual(bundle.envelopes[0].to_json(), parse_envelope(first).to_json())

        with_noise = "not json\n" + text + '{"foo": 1}\n\n'
        noisy = parse_bundle(with_noise)
        self.assertEqual(len(noisy.envelopes), 2)
        self.assertEqual(noisy.ignored_lines, 2)

    def test_bundle_refusals(self):
        with self.assertRaises(AttestationError):
            parse_bundle("")
        with self.assertRaises(AttestationError):
            parse_bundle("not json\n")
        with self.assertRaises(AttestationError):
            bundle_to_jsonl([])
        good = _envelope(_statement(PREDICATE_SVR_V02, _svr()))
        broken = copy.deepcopy(good)
        broken["payload"] = "!!!"
        with self.assertRaises(AttestationError) as caught:
            parse_bundle(json.dumps(broken) + "\n")
        self.assertIn("line 1", str(caught.exception))

    def test_inspect_envelope_statement_and_bundle(self):
        statement = _statement(PREDICATE_SLSA_PROVENANCE_V1, _provenance())
        envelope = _envelope(statement)
        summary = inspect_document(envelope, trusted_keys=[PUB["A"]])
        self.assertEqual(summary["kind"], "envelope")
        self.assertTrue(summary["valid"])
        self.assertEqual(summary["predicate_type"], PREDICATE_SLSA_PROVENANCE_V1)
        self.assertEqual(summary["predicate"]["builder_id"], "https://github.com/actions/runner/github-hosted")

        invalid = inspect_document(envelope, trusted_keys=[PUB["B"]])
        self.assertFalse(invalid["valid"])

        statement_summary = inspect_document(statement)
        self.assertEqual(statement_summary["kind"], "statement")
        self.assertEqual(statement_summary["subjects"][0]["digest"], {"sha256": DIGEST})

        second = _envelope(_statement(PREDICATE_SVR_V02, _svr()), key=KEY_B)
        bundle_summary = inspect_document(bundle_to_jsonl([envelope, second]), trusted_keys=[PUB["A"]])
        self.assertEqual(bundle_summary["kind"], "bundle")
        self.assertEqual(len(bundle_summary["envelopes"]), 2)
        self.assertTrue(bundle_summary["envelopes"][0]["valid"])
        self.assertFalse(bundle_summary["envelopes"][1]["valid"])

    def test_inspect_refuses_unknown_document(self):
        with self.assertRaises(AttestationError):
            inspect_document({"hello": "world"})
        with self.assertRaises(AttestationError):
            inspect_document("")


if __name__ == "__main__":
    unittest.main()
