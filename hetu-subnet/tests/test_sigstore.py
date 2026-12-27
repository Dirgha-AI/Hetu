#!/usr/bin/env python3
"""Tests for offline Sigstore bundle and PEP 740 provenance verification."""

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
    PEP740_PAYLOAD_TYPE,
    certificate_identity,
    parse_trusted_root,
    verify_pep740_provenance,
    verify_rekor_entry,
    verify_sigstore_bundle,
    verify_sigstore_document,
)

FIXTURES = ROOT / "tests" / "fixtures" / "sigstore"
IDENTITY = "https://github.com/pypa/pip/.github/workflows/release.yml@refs/tags/25.0"
ISSUER = "https://token.actions.githubusercontent.com"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _provenance() -> dict:
    return _load("pypi-pip-25.0-provenance.json")


def _trusted_root() -> dict:
    return _load("sigstore-trusted-root.json")


def _attestation(doc: dict) -> dict:
    return doc["attestation_bundles"][0]["attestations"][0]


def _entry(doc: dict) -> dict:
    return _attestation(doc)["verification_material"]["transparency_entries"][0]


class TrustedRootTest(unittest.TestCase):
    def test_parse_real_trusted_root(self):
        root = parse_trusted_root(_trusted_root())
        self.assertEqual(len(root.tlogs), 2)
        self.assertEqual(len(root.cas), 2)
        log_ids = set(root.tlogs)
        self.assertIn("wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0=", log_ids)
        tlog = root.tlogs["wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0="]
        self.assertEqual(tlog.base_url, "https://rekor.sigstore.dev")
        self.assertEqual(tlog.log_id_hex, base64.b64decode(tlog.log_id).hex())

    def test_parse_errors(self):
        bad = _trusted_root()
        bad["mediaType"] = "application/json"
        with self.assertRaises(AttestationError):
            parse_trusted_root(bad)
        bad = _trusted_root()
        bad["tlogs"][0]["logId"]["keyId"] = ""
        with self.assertRaises(AttestationError):
            parse_trusted_root(bad)
        bad = _trusted_root()
        bad["tlogs"][0]["publicKey"]["rawBytes"] = "!!!"
        with self.assertRaises(AttestationError):
            parse_trusted_root(bad)
        bad = _trusted_root()
        bad["certificateAuthorities"][0]["certChain"]["certificates"] = []
        with self.assertRaises(AttestationError):
            parse_trusted_root(bad)


class Pep740Test(unittest.TestCase):
    def test_real_pypi_provenance_verifies(self):
        root = parse_trusted_root(_trusted_root())
        results = verify_pep740_provenance(_provenance(), root)
        self.assertEqual(len(results), 1)
        result = results[0]
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.publisher["repository"], "pypa/pip")
        self.assertEqual(result.identity.issuer, ISSUER)
        self.assertEqual(result.identity.uris, (IDENTITY,))
        self.assertEqual(len(result.entries), 1)
        entry = result.entries[0]
        self.assertTrue(entry.set_verified)
        self.assertTrue(entry.inclusion_verified)
        self.assertTrue(entry.checkpoint_verified)
        self.assertEqual(entry.tree_size, 43757618)
        self.assertEqual(entry.checkpoint_origin.split(" ")[0], "rekor.sigstore.dev")
        self.assertEqual(result.statement["predicateType"], "https://docs.pypi.org/attestations/publish/v1")
        self.assertEqual(result.statement["subject"][0]["name"], "pip-25.0-py3-none-any.whl")
        payload = result.as_dict()
        self.assertTrue(json.loads(json.dumps(payload))["ok"])

    def test_identity_and_issuer_constraints(self):
        root = parse_trusted_root(_trusted_root())
        ok = verify_sigstore_document(_provenance(), root, identity=IDENTITY, issuer=ISSUER)
        self.assertTrue(ok[0].ok, ok[0].errors)
        wrong_identity = verify_sigstore_document(_provenance(), root, identity="https://github.com/other/repo")
        self.assertFalse(wrong_identity[0].ok)
        self.assertTrue(any("does not match the required identity" in error for error in wrong_identity[0].errors))
        wrong_issuer = verify_sigstore_document(_provenance(), root, issuer="https://accounts.google.com")
        self.assertFalse(wrong_issuer[0].ok)

    def test_tampered_statement_fails(self):
        doc = _provenance()
        attestation = _attestation(doc)
        statement = json.loads(base64.b64decode(attestation["envelope"]["statement"]))
        statement["subject"][0]["digest"]["sha256"] = "0" * 64
        attestation["envelope"]["statement"] = base64.b64encode(json.dumps(statement).encode()).decode()
        result = verify_sigstore_document(doc, parse_trusted_root(_trusted_root()))[0]
        self.assertFalse(result.ok)
        self.assertTrue(any("DSSE signature does not verify" in error for error in result.errors))
        self.assertTrue(any("payload hash does not match" in error for error in result.errors))

    def test_tampered_signature_fails(self):
        doc = _provenance()
        attestation = _attestation(doc)
        sig = bytearray(base64.b64decode(attestation["envelope"]["signature"]))
        sig[10] ^= 0x01
        attestation["envelope"]["signature"] = base64.b64encode(bytes(sig)).decode()
        result = verify_sigstore_document(doc, parse_trusted_root(_trusted_root()))[0]
        self.assertFalse(result.ok)
        self.assertTrue(any("DSSE signature does not verify" in error for error in result.errors))
        self.assertTrue(any("does not record the bundle signature" in error for error in result.errors))

    def test_tampered_rekor_entry_fails(self):
        root = parse_trusted_root(_trusted_root())

        doc = _provenance()
        entry = _entry(doc)
        body = json.loads(base64.b64decode(entry["canonicalizedBody"]))
        body["spec"]["payloadHash"]["value"] = "0" * 64
        entry["canonicalizedBody"] = base64.b64encode(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).decode()
        result = verify_sigstore_document(doc, root)[0]
        self.assertFalse(result.ok)
        self.assertTrue(any("payload hash does not match" in error for error in result.errors))

        doc = _provenance()
        entry = _entry(doc)
        entry["integratedTime"] = str(int(entry["integratedTime"]) + 1)
        result = verify_sigstore_document(doc, root)[0]
        self.assertFalse(result.ok)
        self.assertTrue(any("signed entry timestamp does not verify" in error for error in result.errors))

        doc = _provenance()
        entry = _entry(doc)
        entry["inclusionProof"]["hashes"][0] = base64.b64encode(b"\x00" * 32).decode()
        result = verify_sigstore_document(doc, root)[0]
        self.assertFalse(result.ok)
        self.assertTrue(any("inclusion proof does not match" in error for error in result.errors))

        doc = _provenance()
        entry = _entry(doc)
        entry["inclusionProof"]["checkpoint"]["envelope"] = entry["inclusionProof"]["checkpoint"]["envelope"].replace(
            "43757618", "43757619"
        )
        result = verify_sigstore_document(doc, root)[0]
        self.assertFalse(result.ok)
        self.assertTrue(any("checkpoint" in error for error in result.errors))

        doc = _provenance()
        entry = _entry(doc)
        entry["inclusionPromise"]["signedEntryTimestamp"] = base64.b64encode(b"\x30" * 70).decode()
        result = verify_sigstore_document(doc, root)[0]
        self.assertFalse(result.ok)
        self.assertTrue(any("signed entry timestamp does not verify" in error for error in result.errors))

    def test_missing_tlog_or_unknown_log_fails(self):
        root = parse_trusted_root(_trusted_root())
        doc = _provenance()
        _attestation(doc)["verification_material"]["transparency_entries"] = []
        result = verify_sigstore_document(doc, root)[0]
        self.assertFalse(result.ok)
        self.assertTrue(any("no transparency log entries" in error for error in result.errors))

        doc = _provenance()
        _entry(doc)["logId"]["keyId"] = base64.b64encode(b"\x01" * 32).decode()
        result = verify_sigstore_document(doc, root)[0]
        self.assertFalse(result.ok)
        self.assertTrue(any("is not in the trusted root" in error for error in result.errors))

    def test_untrusted_certificate_authority_fails(self):
        root_doc = _trusted_root()
        root_doc["certificateAuthorities"] = [root_doc["certificateAuthorities"][0]]
        result = verify_sigstore_document(_provenance(), parse_trusted_root(root_doc))[0]
        self.assertFalse(result.ok)
        self.assertTrue(any("does not chain" in error for error in result.errors))

    def test_rekor_entry_direct_checks(self):
        root = parse_trusted_root(_trusted_root())
        doc = _provenance()
        attestation = _attestation(doc)
        payload = base64.b64decode(attestation["envelope"]["statement"])
        signature = base64.b64decode(attestation["envelope"]["signature"])
        entry = verify_rekor_entry(_entry(doc), root, payload=payload, signature=signature)
        self.assertTrue(entry.set_verified and entry.inclusion_verified and entry.checkpoint_verified)
        with self.assertRaises(AttestationError) as ctx:
            verify_rekor_entry(_entry(doc), root, payload=b"other payload")
        self.assertEqual(ctx.exception.code, "sigstore_tlog")


class SigstoreBundleTest(unittest.TestCase):
    def _bundle(self) -> dict:
        doc = _provenance()
        attestation = _attestation(doc)
        material = attestation["verification_material"]
        return {
            "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.3",
            "verificationMaterial": {
                "certificate": {"rawBytes": material["certificate"]},
                "tlogEntries": material["transparency_entries"],
            },
            "dsseEnvelope": {
                "payloadType": PEP740_PAYLOAD_TYPE,
                "payload": attestation["envelope"]["statement"],
                "signatures": [{"sig": attestation["envelope"]["signature"]}],
            },
        }

    def test_sigstore_bundle_shape_verifies(self):
        root = parse_trusted_root(_trusted_root())
        result = verify_sigstore_bundle(self._bundle(), root, identity=IDENTITY, issuer=ISSUER)
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.statement["predicateType"], "https://docs.pypi.org/attestations/publish/v1")
        self.assertEqual(len(result.entries), 1)

    def test_bundle_shape_errors(self):
        root = parse_trusted_root(_trusted_root())
        bundle = self._bundle()
        bundle["dsseEnvelope"]["payloadType"] = "application/vnd.in-toto.provenance+json"
        result = verify_sigstore_bundle(bundle, root)
        self.assertFalse(result.ok)
        self.assertTrue(any("DSSE signature does not verify" in error for error in result.errors))

        bundle = self._bundle()
        del bundle["dsseEnvelope"]
        with self.assertRaises(AttestationError):
            verify_sigstore_bundle(bundle, root)
        bundle = self._bundle()
        bundle["verificationMaterial"] = {}
        with self.assertRaises(AttestationError):
            verify_sigstore_bundle(bundle, root)

    def test_certificate_identity_extraction(self):
        from cryptography import x509

        doc = _provenance()
        cert = x509.load_der_x509_certificate(
            base64.b64decode(_attestation(doc)["verification_material"]["certificate"])
        )
        identity = certificate_identity(cert)
        self.assertEqual(identity.issuer, ISSUER)
        self.assertEqual(identity.uris, (IDENTITY,))
        self.assertEqual(identity.emails, ())


if __name__ == "__main__":
    unittest.main()
