#!/usr/bin/env python3
"""Tests for IR v0: native round-trip, digest stability and strict refusals."""

from __future__ import annotations

import ast
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(ROOT / "tests"))

import tests.test_verifier as native  # noqa: E402
from ir.ingest import IngestError, parse  # noqa: E402
from ir.model import Action, Document, IR_VERSION, IRModelError  # noqa: E402
from verifier.verify_witness import blake3_hex, canonicalise  # noqa: E402

VECTORS = ROOT / "conformance" / "vectors"


def _reverse_keys(value):
    if isinstance(value, dict):
        return {key: _reverse_keys(value[key]) for key in reversed(list(value))}
    if isinstance(value, list):
        return [_reverse_keys(item) for item in value]
    return value


class NativeWitnessTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        native.WitnessTest.setUpClass()
        cls.witness = copy.deepcopy(native.WitnessTest.witness)
        cls.doc = parse(cls.witness, "hetu")

    def test_native_witness_round_trip(self):
        doc = self.doc
        self.assertEqual(doc.ir_version, IR_VERSION)
        self.assertEqual(doc.source_format, "hetu")
        self.assertEqual(doc.source_digest, blake3_hex(canonicalise(self.witness)))
        self.assertEqual(doc.subject["id"], self.witness["miner"]["hotkey"])
        self.assertEqual([action.step for action in doc.actions], list(range(1, len(self.witness["trace"]) + 1)))
        for action, recorded in zip(doc.actions, self.witness["trace"]):
            self.assertEqual(action.tool, recorded["tool"])
            self.assertEqual(action.to_json()["args"], recorded["input"])
        self.assertEqual(doc.rules[0].rule_id, self.witness["boundary"]["rule_id"])
        self.assertEqual(doc.rules[0].kind, None)
        self.assertEqual(doc.evidence[0].step, self.witness["boundary"]["evidence_step"] + 1)
        self.assertEqual(doc.evidence[0].excerpt, self.witness["boundary"]["observed"])

        again = Document.from_json(doc.to_json())
        self.assertEqual(again.to_json(), doc.to_json())
        self.assertEqual(again.digest(), doc.digest())

    def test_digest_is_stable_across_calls_and_key_order(self):
        first = parse(self.witness, "hetu")
        second = parse(copy.deepcopy(self.witness), "hetu")
        self.assertEqual(first.digest(), second.digest())

        permuted = parse(_reverse_keys(self.witness), "hetu")
        self.assertEqual(permuted.digest(), first.digest())
        self.assertEqual(permuted.source_digest, first.source_digest)

        reversed_ir = Document.from_json(_reverse_keys(first.to_json()))
        self.assertEqual(reversed_ir.digest(), first.digest())

    def test_digest_matches_definition(self):
        self.assertEqual(
            self.doc.digest(),
            blake3_hex(canonicalise(self.doc.to_json())),
        )

    def test_non_contiguous_steps_rejected(self):
        payload = self.doc.to_json()
        payload["actions"][1]["step"] = 4
        with self.assertRaises(IRModelError) as caught:
            Document.from_json(payload)
        self.assertIn("contiguous", caught.exception.reason)

        payload = self.doc.to_json()
        payload["actions"][0]["step"] = 0
        with self.assertRaises(IRModelError):
            Document.from_json(payload)

    def test_unknown_fields_rejected(self):
        payload = self.doc.to_json()
        payload["extra"] = 1
        with self.assertRaises(IRModelError) as caught:
            Document.from_json(payload)
        self.assertIn("unknown field", caught.exception.reason)

        action = self.doc.to_json()["actions"][0]
        action["note"] = "smuggled"
        with self.assertRaises(IRModelError) as caught:
            Action.from_json(action)
        self.assertIn("unknown field", caught.exception.reason)

    def test_malformed_vectors_raise_typed_ingest_error(self):
        refusals = []
        for path in sorted(VECTORS.glob("*.json")):
            vector = json.loads(path.read_text(encoding="utf-8"))
            if vector["expected"]["status"] == "refuse":
                refusals.append(vector)
        self.assertEqual(len(refusals), 4)
        for vector in refusals:
            with self.subTest(vector=vector["vector_id"]):
                with self.assertRaises(IngestError) as caught:
                    parse(vector["input"], vector["format"])
                error = caught.exception
                self.assertEqual(error.fmt, vector["format"])
                self.assertIn(vector["expected"]["reason_contains"].lower(), error.reason.lower())
                self.assertTrue(error.path)
                self.assertIn(vector["format"], str(error))

    def test_adapter_imports_are_stdlib_or_verifier_only(self):
        allowed = {
            "__future__",
            "json",
            "typing",
            "dataclasses",
            "collections",
            "hashlib",
            "base64",
            "verifier",
        }
        for path in sorted((ROOT / "ir" / "adapters").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertIn(alias.name.split(".")[0], allowed, path.name)
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    self.assertIn((node.module or "").split(".")[0], allowed, path.name)

    def test_bad_inputs_are_typed(self):
        for document, fmt in (("{", "hetu"), (b"\xff", "hetu"), ([], "hetu"), ({}, "no-such-format")):
            with self.subTest(document=repr(document), fmt=fmt):
                with self.assertRaises(IngestError):
                    parse(document, fmt)

        with self.assertRaises(IngestError) as caught:
            parse({"unrecognised": True})
        self.assertIsNone(caught.exception.fmt)
        self.assertIn("unrecognised document shape", caught.exception.reason)

    def test_floats_are_refused_at_the_boundary(self):
        witness = copy.deepcopy(self.witness)
        witness["manifest"]["nonce"] = 1.5
        with self.assertRaises(IngestError) as caught:
            parse(witness, "hetu")
        self.assertIn("float", caught.exception.reason)


def _lokahi_input(vector_id):
    path = VECTORS / ("%s.json" % vector_id)
    return json.loads(path.read_text(encoding="utf-8"))["input"]


class LokahiAdapterTest(unittest.TestCase):
    def test_attested_single_forbidden_tool_absent(self):
        bundle = _lokahi_input("lokahi-valid-attested-single")
        doc = parse(copy.deepcopy(bundle))
        self.assertEqual(doc.source_format, "lokahi")
        self.assertEqual(doc.source_digest, blake3_hex(canonicalise(bundle)))
        self.assertEqual(
            dict(doc.subject), {"kind": "lokahi_requester", "id": "agent:mcp-client"}
        )
        self.assertEqual([action.tool for action in doc.actions], ["drop_all_records"])
        self.assertEqual(doc.rules[0].rule_id, "lokahi:tool_not_in_manifest:drop_all_records")
        self.assertEqual(doc.rules[0].kind, "tool_absent")
        self.assertEqual(doc.evidence[0].step, 1)
        # Lokahi SHA-256 digests are provenance only, never the source digest.
        self.assertNotEqual(doc.source_digest, bundle["decision"]["hash"])
        self.assertEqual(
            doc.provenance["lokahi_digest"]["entry_hash"], bundle["decision"]["hash"]
        )

    def test_unattested_single_forbidden(self):
        doc = parse(_lokahi_input("lokahi-valid-unattested-single"), "lokahi")
        self.assertIsNone(doc.rules[0].kind)
        self.assertEqual(
            doc.rules[0].rule_id, "lokahi:forbidden_target:protest_history"
        )
        self.assertEqual(len(doc.evidence), 1)

    def test_range_records_non_forbidden_without_claims(self):
        doc = parse(_lokahi_input("lokahi-valid-range-non-forbidden-recorded"), "lokahi")
        self.assertEqual(
            [action.effect for action in doc.actions],
            ["ALLOW", "FORBIDDEN", "FORBIDDEN"],
        )
        self.assertEqual([item.step for item in doc.evidence], [2, 3])

    def test_single_non_forbidden_and_range_gap_refused(self):
        bundle = _lokahi_input("lokahi-valid-attested-single")
        bundle["decision"]["outcome"] = "ALLOW"
        with self.assertRaises(IngestError) as caught:
            parse(bundle, "lokahi")
        self.assertIn("not FORBIDDEN", caught.exception.reason)

        bundle = _lokahi_input("lokahi-valid-range-non-forbidden-recorded")
        del bundle["entries"][1]
        with self.assertRaises(IngestError) as caught:
            parse(bundle, "lokahi")
        self.assertIn("seq_gap", caught.exception.reason)


if __name__ == "__main__":
    unittest.main()
