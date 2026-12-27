#!/usr/bin/env python3
"""Tests for ITE-7 X.509 signing and verification."""

from __future__ import annotations

import copy
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402

from attestation import (  # noqa: E402
    AttestationError,
    CertConstraints,
    LAYOUT_TYPE,
    LINK_TYPE,
    TrustBundle,
    certificate_keyid,
    certificate_matches_constraints,
    certificate_sha256,
    in_toto_key_object,
    in_toto_keyid,
    sign_metadata,
    sign_metadata_with_certificate,
    timestamp_to_unix,
    validate_cert_constraints,
    validate_layout,
    validate_trust_bundles,
    verify_layout,
    verify_metadata_signatures_x509,
)
from verifier.verify_witness import public_key_hex  # noqa: E402

KEY_A = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
KEY_B = "4c0883a69102937d6231471b5dbb672475a02f4a1b1ad9c9b0b8e8f5a6b3c4d1"
PUB = {name: public_key_hex(key) for name, key in (("A", KEY_A), ("B", KEY_B))}
KID = {name: in_toto_keyid(pub) for name, pub in PUB.items()}
NOW = timestamp_to_unix("2026-12-27T12:00:00Z")
NOT_BEFORE = datetime(2026, 1, 1, tzinfo=timezone.utc)
NOT_AFTER = datetime(2027, 1, 1, tzinfo=timezone.utc)


def _pem_key(key) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


def _pem_cert(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _make_cert(
    common_name: str,
    *,
    issuer_key=None,
    issuer_cert=None,
    is_ca: bool = False,
    dns_names=(),
    emails=(),
    uris=(),
    organization: str = "Example Corp",
    not_before: datetime = NOT_BEFORE,
    not_after: datetime = NOT_AFTER,
):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
        ]
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject if issuer_cert is not None else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if is_ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    else:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False
        )
        san_entries = []
        san_entries.extend(x509.DNSName(name) for name in dns_names)
        san_entries.extend(x509.RFC822Name(email) for email in emails)
        san_entries.extend(x509.UniformResourceIdentifier(uri) for uri in uris)
        if san_entries:
            builder = builder.add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
    cert = builder.sign(issuer_key if issuer_key is not None else key, hashes.SHA256())
    return key, cert


def _pki():
    root_key, root_cert = _make_cert("Example Root CA", is_ca=True)
    inter_key, inter_cert = _make_cert("Example Intermediate CA", issuer_key=root_key, issuer_cert=root_cert, is_ca=True)
    leaf_key, leaf_cert = _make_cert(
        "builder",
        issuer_key=inter_key,
        issuer_cert=inter_cert,
        dns_names=("builder.example.test",),
        emails=("bob@corp.example",),
        uris=("spiffe://example.test/builder",),
    )
    other_key, other_cert = _make_cert(
        "other",
        issuer_key=inter_key,
        issuer_cert=inter_cert,
        dns_names=("other.example.test",),
        emails=("eve@corp.example",),
        uris=("spiffe://example.test/other",),
    )
    return {
        "root_key": root_key,
        "root_cert": root_cert,
        "inter_key": inter_key,
        "inter_cert": inter_cert,
        "leaf_key": leaf_key,
        "leaf_cert": leaf_cert,
        "other_key": other_key,
        "other_cert": other_cert,
    }


def _bundle(pki) -> dict:
    return {
        "b1": {
            "bundleid": "b1",
            "roots": [_pem_cert(pki["root_cert"])],
            "intermediates": [_pem_cert(pki["inter_cert"])],
        }
    }


def _link_body(name="build"):
    return {
        "_type": LINK_TYPE,
        "name": name,
        "materials": {"src/main.c": {"sha256": "b" * 64}},
        "products": {"app.tar.gz": {"sha256": "a" * 64}},
        "command": ["make"],
        "byproducts": {},
        "environment": {},
    }


def _layout_body(pki, **overrides):
    body = {
        "_type": LAYOUT_TYPE,
        "expires": "2027-01-01T00:00:00Z",
        "readme": "x509 layout",
        "keys": {KID["A"]: in_toto_key_object(PUB["A"]), KID["B"]: in_toto_key_object(PUB["B"])},
        "trustBundles": _bundle(pki),
        "steps": [
            {
                "_type": "step",
                "name": "build",
                "threshold": 1,
                "pubkeys": [],
                "cert_constraints": [
                    {
                        "common_name": "builder",
                        "dns_names": ["builder.example.test"],
                        "emails": ["bob@corp.example"],
                        "organizations": ["Example Corp"],
                        "trustBundleIds": ["b1"],
                        "uris": ["spiffe://example.test/builder"],
                    }
                ],
                "expected_materials": [["ALLOW", "*"]],
                "expected_products": [["ALLOW", "*"]],
                "expected_command": ["make"],
            }
        ],
        "inspect": [],
    }
    body.update(overrides)
    return body


class TrustBundleAndConstraintTest(unittest.TestCase):
    def test_validate_trust_bundles(self):
        pki = _pki()
        bundles = validate_trust_bundles(_bundle(pki))
        self.assertEqual(bundles["b1"].bundle_id, "b1")
        self.assertEqual(len(bundles["b1"].roots), 1)
        self.assertEqual(validate_trust_bundles(None), {})
        bad = _bundle(pki)
        bad["b1"]["bundleid"] = "other"
        with self.assertRaises(AttestationError):
            validate_trust_bundles(bad)
        bad = _bundle(pki)
        bad["b1"]["roots"] = []
        with self.assertRaises(AttestationError):
            validate_trust_bundles(bad)
        bad = _bundle(pki)
        bad["b1"]["roots"] = ["not a certificate"]
        with self.assertRaises(AttestationError):
            validate_trust_bundles(bad)

    def test_validate_cert_constraints(self):
        constraints = validate_cert_constraints(
            [{"common_name": "*", "dns_names": ["*"], "trustBundleIds": ["b1"], "uris": []}]
        )
        self.assertEqual(constraints[0].common_name, "*")
        self.assertEqual(constraints[0].uris, ())
        self.assertEqual(validate_cert_constraints(None), ())
        with self.assertRaises(AttestationError):
            validate_cert_constraints([{"nope": "x"}])
        with self.assertRaises(AttestationError):
            validate_cert_constraints([{"dns_names": "x"}])
        with self.assertRaises(AttestationError):
            validate_cert_constraints("nope")

    def test_constraint_matching(self):
        pki = _pki()
        leaf_pem = _pem_cert(pki["leaf_cert"])
        exact = CertConstraints(
            common_name="builder",
            dns_names=("builder.example.test",),
            emails=("bob@corp.example",),
            organizations=("Example Corp",),
            trust_bundle_ids=("b1",),
            uris=("spiffe://example.test/builder",),
        )
        self.assertTrue(certificate_matches_constraints(leaf_pem, exact, "b1"))
        self.assertFalse(certificate_matches_constraints(leaf_pem, exact, "b2"))
        wildcard = CertConstraints(
            common_name="*",
            dns_names=("*",),
            emails=("*",),
            organizations=("*",),
            trust_bundle_ids=("*",),
            uris=("*",),
        )
        self.assertTrue(certificate_matches_constraints(leaf_pem, wildcard, "anything"))
        self.assertTrue(certificate_matches_constraints(leaf_pem, CertConstraints(), "b1"))
        self.assertFalse(certificate_matches_constraints(leaf_pem, CertConstraints(common_name="other"), "b1"))
        self.assertFalse(certificate_matches_constraints(leaf_pem, CertConstraints(emails=("eve@corp.example",)), "b1"))
        self.assertFalse(certificate_matches_constraints(leaf_pem, CertConstraints(dns_names=()), "b1"))
        self.assertFalse(certificate_matches_constraints(leaf_pem, CertConstraints(uris=()), "b1"))
        self.assertFalse(certificate_matches_constraints(leaf_pem, CertConstraints(trust_bundle_ids=("b2",)), "b1"))


class X509SignatureTest(unittest.TestCase):
    def test_sign_and_verify_with_chain(self):
        pki = _pki()
        metadata = sign_metadata_with_certificate(_link_body(), _pem_key(pki["leaf_key"]), _pem_cert(pki["leaf_cert"]))
        self.assertEqual(metadata["signatures"][0]["keyid"], certificate_keyid(_pem_cert(pki["leaf_cert"])))
        bundles = validate_trust_bundles(_bundle(pki))
        result = verify_metadata_signatures_x509(metadata, bundles, None, now=NOW)
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(len(result.signers), 1)
        signer = result.signers[0]
        self.assertEqual(signer.bundle_id, "b1")
        self.assertEqual(signer.certificate_sha256, certificate_sha256(_pem_cert(pki["leaf_cert"])))
        self.assertIn("CN=builder", signer.subject)
        self.assertIsNone(signer.constraint_index)

    def test_tampered_body_and_wrong_key_fail(self):
        pki = _pki()
        metadata = sign_metadata_with_certificate(_link_body(), _pem_key(pki["leaf_key"]), _pem_cert(pki["leaf_cert"]))
        bundles = validate_trust_bundles(_bundle(pki))
        tampered = copy.deepcopy(metadata)
        tampered["signed"]["command"] = ["make", "evil"]
        result = verify_metadata_signatures_x509(tampered, bundles, None, now=NOW)
        self.assertFalse(result.ok)
        self.assertTrue(any("does not verify" in error for error in result.errors))

        wrong = sign_metadata_with_certificate(_link_body(), _pem_key(pki["other_key"]), _pem_cert(pki["leaf_cert"]))
        result = verify_metadata_signatures_x509(wrong, bundles, None, now=NOW)
        self.assertFalse(result.ok)

    def test_expired_and_untrusted_certificates_fail(self):
        pki = _pki()
        metadata = sign_metadata_with_certificate(_link_body(), _pem_key(pki["leaf_key"]), _pem_cert(pki["leaf_cert"]))
        bundles = validate_trust_bundles(_bundle(pki))
        result = verify_metadata_signatures_x509(metadata, bundles, None, now=timestamp_to_unix("2027-02-01T00:00:00Z"))
        self.assertFalse(result.ok)
        self.assertTrue(any("not valid" in error for error in result.errors))

        rogue_key, rogue_cert = _make_cert("builder", dns_names=("builder.example.test",))
        rogue = sign_metadata_with_certificate(_link_body(), _pem_key(rogue_key), _pem_cert(rogue_cert))
        result = verify_metadata_signatures_x509(rogue, bundles, None, now=NOW)
        self.assertFalse(result.ok)
        self.assertTrue(any("does not chain" in error for error in result.errors))

    def test_ca_certificate_cannot_sign_as_leaf(self):
        pki = _pki()
        metadata = sign_metadata_with_certificate(_link_body(), _pem_key(pki["root_key"]), _pem_cert(pki["root_cert"]))
        bundles = validate_trust_bundles(_bundle(pki))
        result = verify_metadata_signatures_x509(metadata, bundles, None, now=NOW)
        self.assertFalse(result.ok)
        self.assertTrue(any("must not be a CA" in error for error in result.errors))

    def test_chain_never_crosses_trust_bundles(self):
        pki = _pki()
        _other_root_key, other_root_cert = _make_cert("Other Root CA", is_ca=True)
        metadata = sign_metadata_with_certificate(_link_body(), _pem_key(pki["leaf_key"]), _pem_cert(pki["leaf_cert"]))
        bundles = validate_trust_bundles(
            {
                "b1": {
                    "bundleid": "b1",
                    "roots": [_pem_cert(pki["root_cert"])],
                    "intermediates": [_pem_cert(pki["inter_cert"])],
                },
                "b2": {
                    "bundleid": "b2",
                    "roots": [_pem_cert(other_root_cert)],
                    "intermediates": [],
                },
            }
        )
        ok = verify_metadata_signatures_x509(metadata, bundles, [CertConstraints(trust_bundle_ids=("b1",))], now=NOW)
        self.assertTrue(ok.ok, ok.errors)
        self.assertEqual(ok.signers[0].bundle_id, "b1")

        crossed = validate_trust_bundles(
            {
                "b1": {
                    "bundleid": "b1",
                    "roots": [_pem_cert(other_root_cert)],
                    "intermediates": [_pem_cert(pki["inter_cert"])],
                },
                "b2": {
                    "bundleid": "b2",
                    "roots": [_pem_cert(pki["root_cert"])],
                    "intermediates": [],
                },
            }
        )
        refused = verify_metadata_signatures_x509(
            metadata, crossed, [CertConstraints(trust_bundle_ids=("b2",))], now=NOW
        )
        self.assertFalse(refused.ok)
        self.assertTrue(any("does not chain" in error for error in refused.errors))

    def test_constraints_are_applied(self):
        pki = _pki()
        metadata = sign_metadata_with_certificate(_link_body(), _pem_key(pki["leaf_key"]), _pem_cert(pki["leaf_cert"]))
        bundles = validate_trust_bundles(_bundle(pki))
        ok = verify_metadata_signatures_x509(
            metadata, bundles, [CertConstraints(common_name="builder", trust_bundle_ids=("b1",))], now=NOW
        )
        self.assertTrue(ok.ok)
        self.assertEqual(ok.signers[0].constraint_index, 0)
        bad = verify_metadata_signatures_x509(
            metadata, bundles, [CertConstraints(common_name="someone-else")], now=NOW
        )
        self.assertFalse(bad.ok)
        self.assertTrue(any("does not satisfy any cert constraint" in error for error in bad.errors))


class LayoutX509Test(unittest.TestCase):
    def test_layout_verifies_certificate_signed_link(self):
        pki = _pki()
        layout = sign_metadata(_layout_body(pki), KEY_A)
        link = sign_metadata_with_certificate(_link_body(), _pem_key(pki["leaf_key"]), _pem_cert(pki["leaf_cert"]))
        result = verify_layout(layout, [link], owner_keys=[PUB["A"]], now=NOW)
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(len(result.steps[0].signers), 1)
        self.assertTrue(result.steps[0].signers[0].startswith("x509:"))
        self.assertEqual(result.steps[0].signers[0], "x509:" + certificate_sha256(_pem_cert(pki["leaf_cert"])))

    def test_constraint_mismatch_and_untrusted_cert_fail(self):
        pki = _pki()
        body = _layout_body(pki)
        body["steps"][0]["cert_constraints"] = [{"common_name": "someone-else", "trustBundleIds": ["b1"]}]
        layout = sign_metadata(body, KEY_A)
        link = sign_metadata_with_certificate(_link_body(), _pem_key(pki["leaf_key"]), _pem_cert(pki["leaf_cert"]))
        result = verify_layout(layout, [link], owner_keys=[PUB["A"]], now=NOW)
        self.assertFalse(result.ok)
        self.assertIn("threshold", result.steps[0].detail)

        rogue_key, rogue_cert = _make_cert("builder", dns_names=("builder.example.test",))
        rogue = sign_metadata_with_certificate(_link_body(), _pem_key(rogue_key), _pem_cert(rogue_cert))
        layout = sign_metadata(_layout_body(pki), KEY_A)
        result = verify_layout(layout, [rogue], owner_keys=[PUB["A"]], now=NOW)
        self.assertFalse(result.ok)

    def test_threshold_counts_distinct_certificates(self):
        pki = _pki()
        body = _layout_body(pki)
        body["steps"][0]["threshold"] = 2
        body["steps"][0]["cert_constraints"] = [{"common_name": "*", "trustBundleIds": ["b1"]}]
        layout = sign_metadata(body, KEY_A)
        leaf = sign_metadata_with_certificate(_link_body(), _pem_key(pki["leaf_key"]), _pem_cert(pki["leaf_cert"]))
        other = sign_metadata_with_certificate(_link_body(), _pem_key(pki["other_key"]), _pem_cert(pki["other_cert"]))
        result = verify_layout(layout, [leaf, other], owner_keys=[PUB["A"]], now=NOW)
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(len(result.steps[0].signers), 2)
        result = verify_layout(layout, [leaf, copy.deepcopy(leaf)], owner_keys=[PUB["A"]], now=NOW)
        self.assertFalse(result.ok)
        self.assertIn("threshold is 2", result.steps[0].detail)

    def test_key_and_certificate_signers_mix(self):
        pki = _pki()
        body = _layout_body(pki)
        body["steps"][0]["pubkeys"] = [KID["B"]]
        body["steps"][0]["cert_constraints"] = [{"common_name": "builder", "trustBundleIds": ["b1"]}]
        layout = sign_metadata(body, KEY_A)
        key_link = sign_metadata(_link_body(), KEY_B)
        cert_link = sign_metadata_with_certificate(_link_body(), _pem_key(pki["leaf_key"]), _pem_cert(pki["leaf_cert"]))
        result = verify_layout(layout, [key_link], owner_keys=[PUB["A"]], now=NOW)
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.steps[0].signers, (KID["B"],))
        result = verify_layout(layout, [cert_link], owner_keys=[PUB["A"]], now=NOW)
        self.assertTrue(result.ok, result.errors)
        self.assertTrue(result.steps[0].signers[0].startswith("x509:"))

    def test_unknown_bundle_in_constraint_is_rejected(self):
        pki = _pki()
        body = _layout_body(pki)
        body["steps"][0]["cert_constraints"] = [{"common_name": "builder", "trustBundleIds": ["missing"]}]
        with self.assertRaises(AttestationError) as ctx:
            validate_layout(body)
        self.assertIn("missing", ctx.exception.detail)

    def test_step_without_pubkeys_or_constraints_is_rejected(self):
        pki = _pki()
        body = _layout_body(pki)
        body["steps"][0]["pubkeys"] = []
        body["steps"][0]["cert_constraints"] = []
        with self.assertRaises(AttestationError):
            validate_layout(body)


if __name__ == "__main__":
    unittest.main()
