#!/usr/bin/env python3
"""Tests for in-toto v1.0 layouts: metadata, artifact rules, verification."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from attestation import (  # noqa: E402
    AttestationError,
    LAYOUT_TYPE,
    LINK_TYPE,
    PREDICATE_LINK_V03,
    apply_artifact_rules,
    canonical_json_olpc,
    in_toto_key_object,
    in_toto_keyid,
    link_from_statement,
    make_statement,
    sign_metadata,
    timestamp_to_unix,
    unpack_rule,
    validate_layout,
    validate_link_metadata,
    verify_layout,
    verify_metadata_signatures,
)
from verifier.verify_witness import public_key_hex  # noqa: E402

KEY_A = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
KEY_B = "4c0883a69102937d6231471b5dbb672475a02f4a1b1ad9c9b0b8e8f5a6b3c4d1"
KEY_C = "36a1c6c41e14f4b2c1a2b2f5e9d0c3a7f8e6d5c4b3a291807f6e5d4c3b2a1908"
PUB = {name: public_key_hex(key) for name, key in (("A", KEY_A), ("B", KEY_B), ("C", KEY_C))}
KID = {name: in_toto_keyid(pub) for name, pub in PUB.items()}
DIGEST = "a" * 64
SRC_DIGEST = "b" * 64
SIG_DIGEST = "c" * 64
NOW = timestamp_to_unix("2026-12-27T12:00:00Z")


def _layout_body(**overrides):
    body = {
        "_type": LAYOUT_TYPE,
        "expires": "2027-01-01T00:00:00Z",
        "readme": "test layout",
        "keys": {
            KID["A"]: in_toto_key_object(PUB["A"]),
            KID["B"]: in_toto_key_object(PUB["B"]),
            KID["C"]: in_toto_key_object(PUB["C"]),
        },
        "steps": [
            {
                "_type": "step",
                "name": "build",
                "threshold": 1,
                "pubkeys": [KID["B"]],
                "expected_materials": [["ALLOW", "*"]],
                "expected_products": [["CREATE", "app.tar.gz"], ["DISALLOW", "*"]],
                "expected_command": ["make", "dist"],
            },
            {
                "_type": "step",
                "name": "package",
                "threshold": 1,
                "pubkeys": [KID["C"]],
                "expected_materials": [
                    ["MATCH", "app.tar.gz", "WITH", "PRODUCTS", "FROM", "build"],
                    ["DISALLOW", "*"],
                ],
                "expected_products": [["ALLOW", "*"]],
                "expected_command": [],
            },
        ],
        "inspect": [],
    }
    body.update(overrides)
    return body


def _build_link(**overrides):
    link = {
        "_type": LINK_TYPE,
        "name": "build",
        "materials": {"src/main.c": {"sha256": SRC_DIGEST}},
        "products": {"app.tar.gz": {"sha256": DIGEST}},
        "command": ["make", "dist"],
        "byproducts": {"stdout": ""},
        "environment": {},
    }
    link.update(overrides)
    return link


def _package_link(**overrides):
    link = {
        "_type": LINK_TYPE,
        "name": "package",
        "materials": {"app.tar.gz": {"sha256": DIGEST}},
        "products": {"app.tar.gz": {"sha256": DIGEST}, "app.tar.gz.sig": {"sha256": SIG_DIGEST}},
        "command": [],
        "byproducts": {},
        "environment": {},
    }
    link.update(overrides)
    return link


def _signed_layout(**overrides):
    return sign_metadata(_layout_body(**overrides), KEY_A)


def _links():
    return [sign_metadata(_build_link(), KEY_B), sign_metadata(_package_link(), KEY_C)]


class CanonicalJsonTest(unittest.TestCase):
    def test_olpc_canonical_json(self):
        self.assertEqual(canonical_json_olpc({"b": 1, "a": "x"}), b'{"a":"x","b":1}')
        self.assertEqual(canonical_json_olpc({"z": [True, False, None], "a": {"y": 2, "x": 1}}), b'{"a":{"x":1,"y":2},"z":[true,false,null]}')
        self.assertEqual(canonical_json_olpc("caf\u00e9"), '"caf\u00e9"'.encode("utf-8"))
        self.assertEqual(canonical_json_olpc("a\nb\"c\\d"), b'"a\\u000ab\\"c\\\\d"')
        self.assertEqual(canonical_json_olpc({}), b"{}")
        self.assertEqual(canonical_json_olpc([]), b"[]")

    def test_olpc_rejects_floats_and_non_string_keys(self):
        with self.assertRaises(AttestationError) as ctx:
            canonical_json_olpc({"a": 1.5})
        self.assertEqual(ctx.exception.code, "invalid_layout")
        with self.assertRaises(AttestationError):
            canonical_json_olpc({1: "a"})


class KeyIdTest(unittest.TestCase):
    def test_keyid_matches_reference_securesystemslib_vector(self):
        # compute_default_keyid("ed25519", "ed25519", {"public": <hex>}) in securesystemslib
        self.assertEqual(
            in_toto_keyid("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
            "4fa3aeabab4bca430665ce87f3ca4ab0e064311bcd553e63f02eef570db8bdf4",
        )

    def test_key_object_shape_and_validation(self):
        self.assertEqual(
            in_toto_key_object(PUB["A"]),
            {"keyid": KID["A"], "keytype": "ed25519", "scheme": "ed25519", "keyval": {"public": PUB["A"]}},
        )
        with self.assertRaises(AttestationError) as ctx:
            in_toto_key_object("not-hex")
        self.assertEqual(ctx.exception.code, "invalid_key")


class MetadataSignatureTest(unittest.TestCase):
    def test_sign_and_verify_round_trip(self):
        metadata = sign_metadata(_build_link(), KEY_B)
        self.assertEqual(metadata["signatures"][0]["keyid"], KID["B"])
        self.assertEqual(verify_metadata_signatures(metadata, {KID["B"]: PUB["B"]}), (KID["B"],))
        self.assertEqual(verify_metadata_signatures(metadata, [PUB["B"]]), (KID["B"],))
        self.assertEqual(verify_metadata_signatures(metadata, [PUB["A"], PUB["C"]]), ())

    def test_tampered_signed_body_fails(self):
        metadata = sign_metadata(_build_link(), KEY_B)
        metadata["signed"]["products"]["app.tar.gz"]["sha256"] = "d" * 64
        self.assertEqual(verify_metadata_signatures(metadata, [PUB["B"]]), ())

    def test_missing_signatures_raise(self):
        with self.assertRaises(AttestationError) as ctx:
            verify_metadata_signatures({"signed": _build_link()}, [PUB["B"]])
        self.assertEqual(ctx.exception.code, "bad_signature")
        with self.assertRaises(AttestationError):
            verify_metadata_signatures({"signed": _build_link(), "signatures": []}, [PUB["B"]])

    def test_sign_metadata_rejects_bad_key(self):
        with self.assertRaises(AttestationError) as ctx:
            sign_metadata(_build_link(), "zz")
        self.assertEqual(ctx.exception.code, "invalid_key")


class UnpackRuleTest(unittest.TestCase):
    def test_generic_rules(self):
        for rule_type in ("CREATE", "DELETE", "MODIFY", "ALLOW", "DISALLOW", "REQUIRE"):
            self.assertEqual(
                unpack_rule([rule_type, "*.tar.gz"]),
                {"rule_type": rule_type.lower(), "pattern": "*.tar.gz"},
            )

    def test_match_rule_forms(self):
        self.assertEqual(
            unpack_rule(["MATCH", "a", "IN", "src", "WITH", "PRODUCTS", "IN", "dst", "FROM", "build"]),
            {
                "rule_type": "match",
                "pattern": "a",
                "source_prefix": "src",
                "dest_prefix": "dst",
                "dest_type": "products",
                "dest_name": "build",
            },
        )
        self.assertEqual(
            unpack_rule(["MATCH", "a", "IN", "src", "WITH", "materials", "FROM", "build"]),
            {
                "rule_type": "match",
                "pattern": "a",
                "source_prefix": "src",
                "dest_prefix": "",
                "dest_type": "materials",
                "dest_name": "build",
            },
        )
        self.assertEqual(
            unpack_rule(["MATCH", "a", "WITH", "PRODUCTS", "IN", "dst", "FROM", "build"]),
            {
                "rule_type": "match",
                "pattern": "a",
                "source_prefix": "",
                "dest_prefix": "dst",
                "dest_type": "products",
                "dest_name": "build",
            },
        )
        self.assertEqual(
            unpack_rule(["MATCH", "a", "WITH", "MATERIALS", "FROM", "build"]),
            {
                "rule_type": "match",
                "pattern": "a",
                "source_prefix": "",
                "dest_prefix": "",
                "dest_type": "materials",
                "dest_name": "build",
            },
        )

    def test_invalid_rules_raise(self):
        for rule in (
            "ALLOW *",
            ["NOPE", "*"],
            ["ALLOW"],
            ["ALLOW", "*", "extra"],
            ["MATCH", "a"],
            ["MATCH", "a", "WITH", "NOPE", "FROM", "build"],
            ["MATCH", "a", "WITH", "PRODUCTS", "FROM", ""],
            ["MATCH", "a", "IN", "x", "WITH", "PRODUCTS", "FROM", "build", "extra"],
            ["ALLOW", 1],
        ):
            with self.subTest(rule=rule):
                with self.assertRaises(AttestationError) as ctx:
                    unpack_rule(rule)
                self.assertEqual(ctx.exception.code, "invalid_layout")


class ArtifactRulesTest(unittest.TestCase):
    def _links(self, **overrides):
        from attestation import Link

        links = {
            "build": Link(
                name="build",
                materials={"src/main.c": {"sha256": SRC_DIGEST}},
                products={"app.tar.gz": {"sha256": DIGEST}},
                command=("make", "dist"),
                byproducts={},
                environment={},
            ),
            "package": Link(
                name="package",
                materials={"app.tar.gz": {"sha256": DIGEST}},
                products={"app.tar.gz": {"sha256": DIGEST}, "app.tar.gz.sig": {"sha256": SIG_DIGEST}},
                command=(),
                byproducts={},
                environment={},
            ),
        }
        links.update(overrides)
        return links

    def test_create_then_disallow(self):
        links = self._links()
        apply_artifact_rules("build", "products", [["CREATE", "app.tar.gz"], ["DISALLOW", "*"]], links)
        with self.assertRaises(AttestationError) as ctx:
            apply_artifact_rules("build", "products", [["CREATE", "*.sig"], ["DISALLOW", "*"]], links)
        self.assertEqual(ctx.exception.code, "rule_failed")
        self.assertIn("app.tar.gz", ctx.exception.detail)

    def test_delete_and_modify(self):
        from attestation import Link

        links = self._links(
            clean=Link("clean", {"old.txt": {"sha256": "1" * 64}}, {}, (), {}, {}),
            changed=Link("changed", {"a.txt": {"sha256": "1" * 64}}, {"a.txt": {"sha256": "2" * 64}}, (), {}, {}),
            same=Link("same", {"a.txt": {"sha256": "1" * 64}}, {"a.txt": {"sha256": "1" * 64}}, (), {}, {}),
        )
        apply_artifact_rules("clean", "materials", [["DELETE", "old.txt"], ["DISALLOW", "*"]], links)
        apply_artifact_rules("changed", "products", [["MODIFY", "a.txt"], ["DISALLOW", "*"]], links)
        with self.assertRaises(AttestationError) as ctx:
            apply_artifact_rules("same", "products", [["MODIFY", "a.txt"], ["DISALLOW", "*"]], links)
        self.assertIn("DISALLOW", ctx.exception.detail)

    def test_allow_and_require(self):
        links = self._links()
        apply_artifact_rules("package", "products", [["ALLOW", "*"]], links)
        apply_artifact_rules("package", "materials", [["REQUIRE", "app.tar.gz"], ["ALLOW", "*"]], links)
        with self.assertRaises(AttestationError) as ctx:
            apply_artifact_rules("package", "materials", [["REQUIRE", "missing.txt"]], links)
        self.assertIn("REQUIRE", ctx.exception.detail)

    def test_match_consumes_matching_artifacts(self):
        links = self._links()
        apply_artifact_rules(
            "package",
            "materials",
            [["MATCH", "app.tar.gz", "WITH", "PRODUCTS", "FROM", "build"], ["DISALLOW", "*"]],
            links,
        )
        with self.assertRaises(AttestationError) as ctx:
            apply_artifact_rules(
                "package",
                "materials",
                [["MATCH", "app.tar.gz", "WITH", "MATERIALS", "FROM", "build"], ["DISALLOW", "*"]],
                links,
            )
        self.assertIn("app.tar.gz", ctx.exception.detail)

    def test_match_with_prefixes_and_mismatched_digest(self):
        from attestation import Link

        links = self._links(
            build=Link("build", {}, {"dist/app.tar.gz": {"sha256": DIGEST}}, (), {}, {}),
            package=Link("package", {"incoming/app.tar.gz": {"sha256": DIGEST}}, {}, (), {}, {}),
            tampered=Link("tampered", {"incoming/app.tar.gz": {"sha256": "e" * 64}}, {}, (), {}, {}),
        )
        rule = ["MATCH", "app.tar.gz", "IN", "incoming", "WITH", "PRODUCTS", "IN", "dist", "FROM", "build"]
        apply_artifact_rules("package", "materials", [rule, ["DISALLOW", "*"]], links)
        with self.assertRaises(AttestationError):
            apply_artifact_rules("tampered", "materials", [rule, ["DISALLOW", "*"]], links)

    def test_match_against_missing_step_consumes_nothing(self):
        links = self._links()
        with self.assertRaises(AttestationError):
            apply_artifact_rules(
                "package",
                "materials",
                [["MATCH", "app.tar.gz", "WITH", "PRODUCTS", "FROM", "ghost"], ["DISALLOW", "*"]],
                links,
            )


class LayoutValidationTest(unittest.TestCase):
    def test_valid_layout(self):
        layout = validate_layout(_layout_body())
        self.assertEqual(layout.expires, "2027-01-01T00:00:00Z")
        self.assertEqual([step.name for step in layout.steps], ["build", "package"])
        self.assertEqual(layout.keys[KID["B"]], PUB["B"])
        self.assertEqual(layout.steps[0].expected_command, ("make", "dist"))
        self.assertEqual(layout.steps[1].expected_materials[0][0], "MATCH")

    def test_layout_rejects_bad_shapes(self):
        cases = []
        body = _layout_body()
        body["_type"] = "link"
        cases.append(body)
        cases.append(_layout_body(expires="tomorrow"))
        cases.append(_layout_body(keys={}))
        cases.append(_layout_body(keys={"0" * 64: in_toto_key_object(PUB["A"])}))
        cases.append(_layout_body(keys={KID["A"]: {"keytype": "rsa", "scheme": "rsassa", "keyval": {"public": "x"}}}))
        cases.append(_layout_body(steps="nope"))
        cases.append(_layout_body(steps=[{"_type": "step", "name": "a", "threshold": 1, "pubkeys": ["f" * 64]}]))
        cases.append(
            _layout_body(
                steps=[
                    {"_type": "step", "name": "a", "threshold": 2, "pubkeys": [KID["B"]]},
                ]
            )
        )
        cases.append(
            _layout_body(
                steps=[
                    {"_type": "step", "name": "a", "threshold": 1, "pubkeys": [KID["B"]]},
                    {"_type": "step", "name": "a", "threshold": 1, "pubkeys": [KID["C"]]},
                ]
            )
        )
        cases.append(
            _layout_body(
                steps=[
                    {
                        "_type": "step",
                        "name": "a",
                        "threshold": 1,
                        "pubkeys": [KID["B"]],
                        "expected_products": [["BOGUS", "*"]],
                    }
                ]
            )
        )
        cases.append(_layout_body(inspect=[{"_type": "inspection", "name": "i", "run": []}]))
        cases.append(_layout_body(inspect=[{"_type": "inspection", "name": "build", "run": ["true"]}]))
        for index, body in enumerate(cases):
            with self.subTest(index=index):
                with self.assertRaises(AttestationError) as ctx:
                    validate_layout(body)
                self.assertIn(ctx.exception.code, ("invalid_layout", "invalid_timestamp"))

    def test_link_metadata_validation(self):
        link = validate_link_metadata(_build_link())
        self.assertEqual(link.name, "build")
        self.assertEqual(link.products["app.tar.gz"], {"sha256": DIGEST})
        with self.assertRaises(AttestationError):
            validate_link_metadata(_build_link(_type="layout"))
        with self.assertRaises(AttestationError):
            validate_link_metadata(_build_link(materials={"a": {}}))
        with self.assertRaises(AttestationError):
            validate_link_metadata(_build_link(command="make"))

    def test_link_from_statement(self):
        statement = make_statement(
            [{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}],
            PREDICATE_LINK_V03,
            {
                "name": "build",
                "command": ["make", "dist"],
                "materials": [{"name": "src/main.c", "digest": {"sha256": SRC_DIGEST}}],
                "byproducts": {"stdout": ""},
                "environment": {},
            },
        )
        link = link_from_statement(statement)
        self.assertEqual(link.name, "build")
        self.assertEqual(link.materials, {"src/main.c": {"sha256": SRC_DIGEST}})
        self.assertEqual(link.products, {"app.tar.gz": {"sha256": DIGEST}})
        self.assertEqual(link.command, ("make", "dist"))
        with self.assertRaises(AttestationError):
            link_from_statement(make_statement([{"name": "a", "digest": {"sha256": DIGEST}}], "https://example.test/p/v1", {}))


class VerifyLayoutTest(unittest.TestCase):
    def test_valid_layout_and_links(self):
        result = verify_layout(_signed_layout(), _links(), owner_keys=[PUB["A"]], now=NOW)
        self.assertTrue(result.ok, result.errors)
        self.assertEqual([step.name for step in result.steps], ["build", "package"])
        self.assertTrue(all(step.ok for step in result.steps))
        self.assertEqual(result.steps[0].signers, (KID["B"],))
        self.assertEqual(len(result.layout_digest), 64)
        payload = result.as_dict()
        self.assertTrue(json.loads(json.dumps(payload))["ok"])

    def test_layout_signature_must_verify_against_owner(self):
        with self.assertRaises(AttestationError) as ctx:
            verify_layout(_signed_layout(), _links(), owner_keys=[PUB["B"]], now=NOW)
        self.assertEqual(ctx.exception.code, "bad_signature")
        tampered = _signed_layout()
        tampered["signed"]["steps"][0]["threshold"] = 1
        tampered["signed"]["readme"] = "changed"
        with self.assertRaises(AttestationError):
            verify_layout(tampered, _links(), owner_keys=[PUB["A"]], now=NOW)

    def test_expired_layout_fails(self):
        result = verify_layout(
            _signed_layout(), _links(), owner_keys=[PUB["A"]], now=timestamp_to_unix("2027-01-02T00:00:00Z")
        )
        self.assertFalse(result.ok)
        self.assertIn("layout_expired", result.errors[0])

    def test_wrong_or_missing_signer_fails_threshold(self):
        links = [sign_metadata(_build_link(), KEY_C), sign_metadata(_package_link(), KEY_C)]
        result = verify_layout(_signed_layout(), links, owner_keys=[PUB["A"]], now=NOW)
        self.assertFalse(result.ok)
        self.assertFalse(result.steps[0].ok)
        self.assertIn("threshold", result.steps[0].detail)
        self.assertEqual(result.steps[1].signers, (KID["C"],))

        result = verify_layout(_signed_layout(), [sign_metadata(_package_link(), KEY_C)], owner_keys=[PUB["A"]], now=NOW)
        self.assertFalse(result.ok)
        self.assertIn("0 authorized signer", result.steps[0].detail)

    def test_tampered_link_fails(self):
        links = _links()
        links[0]["signed"]["products"]["app.tar.gz"]["sha256"] = "d" * 64
        result = verify_layout(_signed_layout(), links, owner_keys=[PUB["A"]], now=NOW)
        self.assertFalse(result.ok)
        self.assertFalse(result.steps[0].ok)

    def test_rule_violation_fails(self):
        links = [
            sign_metadata(_build_link(), KEY_B),
            sign_metadata(_package_link(materials={"app.tar.gz": {"sha256": DIGEST}, "extra.txt": {"sha256": "e" * 64}}), KEY_C),
        ]
        result = verify_layout(_signed_layout(), links, owner_keys=[PUB["A"]], now=NOW)
        self.assertFalse(result.ok)
        self.assertFalse(result.steps[1].ok)
        self.assertTrue(any("rule_failed" in error for error in result.errors))

    def test_threshold_two_requires_agreeing_signers(self):
        body = _layout_body()
        body["steps"][0]["threshold"] = 2
        body["steps"][0]["pubkeys"] = [KID["B"], KID["C"]]
        layout = sign_metadata(body, KEY_A)
        both = [sign_metadata(_build_link(), KEY_B), sign_metadata(_build_link(), KEY_C), sign_metadata(_package_link(), KEY_C)]
        result = verify_layout(layout, both, owner_keys=[PUB["A"]], now=NOW)
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(set(result.steps[0].signers), {KID["B"], KID["C"]})

        one = [sign_metadata(_build_link(), KEY_B), sign_metadata(_package_link(), KEY_C)]
        result = verify_layout(layout, one, owner_keys=[PUB["A"]], now=NOW)
        self.assertFalse(result.ok)
        self.assertIn("threshold is 2", result.steps[0].detail)

        disagree = [
            sign_metadata(_build_link(), KEY_B),
            sign_metadata(_build_link(products={"app.tar.gz": {"sha256": "d" * 64}}), KEY_C),
            sign_metadata(_package_link(), KEY_C),
        ]
        result = verify_layout(layout, disagree, owner_keys=[PUB["A"]], now=NOW)
        self.assertFalse(result.ok)
        self.assertIn("disagree", result.steps[0].detail)

    def test_link_v03_dsse_envelope_is_accepted(self):
        from attestation import PAYLOAD_TYPE_GENERIC, sign_envelope
        from verifier.verify_witness import canonicalise

        statement = make_statement(
            [{"name": "app.tar.gz", "digest": {"sha256": DIGEST}}],
            PREDICATE_LINK_V03,
            {
                "name": "build",
                "command": ["make", "dist"],
                "materials": [{"name": "src/main.c", "digest": {"sha256": SRC_DIGEST}}],
                "byproducts": {},
                "environment": {},
            },
        )
        envelope = sign_envelope(PAYLOAD_TYPE_GENERIC, canonicalise(statement), KEY_B)
        result = verify_layout(
            _signed_layout(),
            [envelope, sign_metadata(_package_link(), KEY_C)],
            owner_keys=[PUB["A"]],
            now=NOW,
        )
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.steps[0].signers, (KID["B"],))

    def test_unparseable_links_are_reported(self):
        result = verify_layout(_signed_layout(), [{"bogus": True}], owner_keys=[PUB["A"]], now=NOW)
        self.assertFalse(result.ok)
        self.assertTrue(any("link[0]" in error for error in result.errors))

    def test_inspections_are_opt_in(self):
        body = _layout_body(
            inspect=[
                {
                    "_type": "inspection",
                    "name": "check",
                    "run": [sys.executable, "-c", "import pathlib; pathlib.Path('checked.txt').write_text('ok')"],
                    "expected_materials": [["ALLOW", "*"]],
                    "expected_products": [["CREATE", "checked.txt"], ["ALLOW", "*"]],
                }
            ]
        )
        layout = sign_metadata(body, KEY_A)
        result = verify_layout(layout, _links(), owner_keys=[PUB["A"]], now=NOW)
        self.assertFalse(result.ok)
        self.assertFalse(result.inspections[0].ok)
        self.assertIn("run_inspections", result.inspections[0].detail)

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.tar.gz").write_bytes(b"artifact")
            (Path(tmp) / "app.tar.gz.sig").write_bytes(b"signature")
            result = verify_layout(
                layout, _links(), owner_keys=[PUB["A"]], now=NOW, run_inspections=True, artifact_dir=tmp
            )
            self.assertTrue(result.ok, result.errors)
            self.assertTrue(result.inspections[0].ok)

    def test_failing_inspection_fails_verification(self):
        body = _layout_body(
            inspect=[
                {
                    "_type": "inspection",
                    "name": "check",
                    "run": [sys.executable, "-c", "import sys; sys.exit(3)"],
                    "expected_materials": [["ALLOW", "*"]],
                    "expected_products": [["ALLOW", "*"]],
                }
            ]
        )
        layout = sign_metadata(body, KEY_A)
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.tar.gz").write_bytes(b"artifact")
            (Path(tmp) / "app.tar.gz.sig").write_bytes(b"signature")
            result = verify_layout(
                layout, _links(), owner_keys=[PUB["A"]], now=NOW, run_inspections=True, artifact_dir=tmp
            )
            self.assertFalse(result.ok)
            self.assertIn("exited 3", result.inspections[0].detail)

    def test_sublayout_summary_link(self):
        inner_body = {
            "_type": LAYOUT_TYPE,
            "expires": "2027-01-01T00:00:00Z",
            "readme": "inner",
            "keys": {KID["C"]: in_toto_key_object(PUB["C"])},
            "steps": [
                {
                    "_type": "step",
                    "name": "inner",
                    "threshold": 1,
                    "pubkeys": [KID["C"]],
                    "expected_materials": [["ALLOW", "*"]],
                    "expected_products": [["ALLOW", "*"]],
                    "expected_command": [],
                }
            ],
            "inspect": [],
        }
        sublayout = sign_metadata(inner_body, KEY_B)
        inner_link = sign_metadata(
            {
                "_type": LINK_TYPE,
                "name": "inner",
                "materials": {"src/main.c": {"sha256": SRC_DIGEST}},
                "products": {"app.tar.gz": {"sha256": DIGEST}},
                "command": [],
                "byproducts": {},
                "environment": {},
            },
            KEY_C,
        )
        outer_body = _layout_body(
            steps=[
                {
                    "_type": "step",
                    "name": "sub",
                    "threshold": 1,
                    "pubkeys": [KID["B"]],
                    "expected_materials": [["ALLOW", "*"]],
                    "expected_products": [["CREATE", "app.tar.gz"], ["DISALLOW", "*"]],
                    "expected_command": [],
                },
                {
                    "_type": "step",
                    "name": "package",
                    "threshold": 1,
                    "pubkeys": [KID["C"]],
                    "expected_materials": [
                        ["MATCH", "app.tar.gz", "WITH", "PRODUCTS", "FROM", "sub"],
                        ["DISALLOW", "*"],
                    ],
                    "expected_products": [["ALLOW", "*"]],
                    "expected_command": [],
                },
            ]
        )
        outer = sign_metadata(outer_body, KEY_A)
        result = verify_layout(
            outer,
            [inner_link, sign_metadata(_package_link(), KEY_C)],
            owner_keys=[PUB["A"]],
            now=NOW,
            sublayouts={"sub": [sublayout]},
        )
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.steps[0].signers, (KID["B"],))

        bad_sublayout = sign_metadata(inner_body, KEY_C)
        result = verify_layout(
            outer,
            [inner_link, sign_metadata(_package_link(), KEY_C)],
            owner_keys=[PUB["A"]],
            now=NOW,
            sublayouts={"sub": [bad_sublayout]},
        )
        self.assertFalse(result.ok)
        self.assertFalse(result.steps[0].ok)


if __name__ == "__main__":
    unittest.main()
