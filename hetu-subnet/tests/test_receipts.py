#!/usr/bin/env python3
"""Tests for H4 receipt ingestion: signature, trust store, idempotency.

Covers the deterministic fixture vectors in
``tests/fixtures/receipts/vectors-v1.json`` (bad signature, unknown key,
revoked key, expired key, not-yet-valid key, stale/future replay, malformed,
duplicate idempotency and same-id/different-content conflict), the trust-store
window boundaries, persistence of the application log, and the CLI exit-code
contract (0 accepted/duplicate, 1 named rejection, 2 usage/unreadable input).
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ledger.receipts import (  # noqa: E402
    REASONS,
    RECEIPT_SCHEMA,
    STORE_SCHEMA,
    TRUST_SCHEMA,
    IngestResult,
    ReceiptError,
    ReceiptStore,
    TrustStore,
    TrustedKey,
    ingest_receipt,
    load_trust_store,
    parse_receipt,
    receipt_digest,
    sign_receipt,
    validate_receipt,
    verify_receipt,
    verify_receipt_document,
)
from verifier.verify_witness import public_key_hex  # noqa: E402

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "receipts" / "vectors-v1.json"

# Fixed test-only Ed25519 seeds matching the committed deterministic vectors.
KEY_A = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
KEY_B = "4c0883a69102937d6231471b5dbb672475a02f4a1b1ad9c9b0b8e8f5a6b3c4d1"
KEY_C = "36a1c6c41e14f4b2c1a2b2f5e9d0c3a7f8e6d5c4b3a291807f6e5d4c3b2a1908"
KEY_D = "5c075529022d18b7c1a3f2b3c9c2cb22bb43440bd5f5a3ac0a1e0f7c0b1c9d63"
KEY_E = "7e2f1a4b3c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7"
PUB = {name: public_key_hex(key) for name, key in
       (("A", KEY_A), ("B", KEY_B), ("C", KEY_C), ("D", KEY_D), ("E", KEY_E))}


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


class ReceiptVectorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = _load_fixture()
        cls.trust = load_trust_store(cls.fixture["trust"])
        cls.now = cls.fixture["now"]
        cls.max_age = cls.fixture["max_age_s"]
        cls.max_skew = cls.fixture["max_skew_s"]

    def _ingest(self, name: str, store: ReceiptStore | None = None) -> IngestResult:
        store = ReceiptStore() if store is None else store
        return store.ingest(
            self.fixture["receipts"][name],
            self.trust,
            now=self.now,
            max_age_s=self.max_age,
            max_skew_s=self.max_skew,
        )

    def _reject(self, name: str, store: ReceiptStore | None = None) -> ReceiptError:
        store = ReceiptStore() if store is None else store
        with self.assertRaises(ReceiptError) as ctx:
            self._ingest(name, store)
        return ctx.exception

    def test_fixture_schema_and_keys_match_seeds(self):
        self.assertEqual(self.fixture["schema"], "hetu-receipt-vectors/1")
        self.assertEqual(self.fixture["receipts"]["valid"]["schema"], RECEIPT_SCHEMA)
        self.assertEqual(self.fixture["trust"]["schema"], TRUST_SCHEMA)
        trusted = {key.pubkey for key in self.trust.keys}
        self.assertEqual(trusted, {PUB["A"], PUB["B"], PUB["D"], PUB["E"]})
        self.assertNotIn(PUB["C"], trusted)
        self.assertEqual(set(REASONS), {
            "malformed", "bad_signature", "unknown_key", "key_revoked",
            "key_expired", "key_not_yet_valid", "replay", "conflict",
        })

    def test_valid_receipt_accepted_with_deterministic_digest(self):
        expected = self.fixture["expectations"]["valid"]
        result = self._ingest("valid")
        self.assertEqual(result.status, "accepted")
        self.assertTrue(result.applied)
        self.assertEqual(result.sequence, expected["sequence"])
        self.assertEqual(result.content_digest, expected["content_digest"])
        self.assertEqual(result.signer, PUB["A"])
        self.assertEqual(result.result["body"], self.fixture["receipts"]["valid"]["body"])
        self.assertEqual(result.result["applied_at"], self.now)
        self.assertEqual(result.result["key_label"], "active-a")

    def test_fixture_valid_receipt_is_reproducible_from_fixed_seed(self):
        signed = self.fixture["receipts"]["valid"]
        unsigned = {key: value for key, value in signed.items() if key != "signature"}
        rebuilt = sign_receipt(unsigned, KEY_A)
        self.assertEqual(rebuilt, signed)
        self.assertEqual(receipt_digest(rebuilt), signed["signature"]["receipt_digest"])
        self.assertTrue(verify_receipt(rebuilt))
        self.assertTrue(verify_receipt(rebuilt, PUB["A"]))
        self.assertFalse(verify_receipt(rebuilt, PUB["B"]))

    def test_duplicate_ingest_is_idempotent(self):
        store = ReceiptStore()
        first = self._ingest("valid", store)
        snapshot = store.to_dict()
        second = self._ingest("valid", store)
        expected = self.fixture["expectations"]["duplicate"]
        self.assertEqual(second.status, "duplicate")
        self.assertFalse(second.applied)
        self.assertEqual(second.sequence, first.sequence)
        self.assertEqual(second.sequence, expected["sequence"])
        self.assertEqual(second.content_digest, expected["content_digest"])
        self.assertEqual(second.result, first.result)
        self.assertEqual(store.to_dict(), snapshot)
        self.assertEqual(len(store), 1)
        self.assertEqual(store.next_sequence, 2)

    def test_duplicate_is_idempotent_even_after_key_revocation(self):
        store = ReceiptStore()
        first = self._ingest("valid", store)
        revoked_trust = copy.deepcopy(self.fixture["trust"])
        for key in revoked_trust["keys"]:
            if key["pubkey"] == PUB["A"]:
                key["revoked"] = True
        second = store.ingest(
            self.fixture["receipts"]["valid"],
            revoked_trust,
            now=self.now,
            max_age_s=self.max_age,
        )
        self.assertEqual(second.status, "duplicate")
        self.assertEqual(second.result, first.result)
        self.assertEqual(len(store), 1)

    def test_conflict_same_id_different_content_rejected(self):
        store = ReceiptStore()
        first = self._ingest("valid", store)
        snapshot = store.to_dict()
        error = self._reject("conflict_same_id", store)
        self.assertEqual(error.reason, "conflict")
        self.assertIn("replay/conflict", error.detail)
        self.assertNotEqual(
            receipt_digest(self.fixture["receipts"]["conflict_same_id"]),
            first.content_digest,
        )
        self.assertEqual(store.to_dict(), snapshot)
        self.assertEqual(len(store), 1)

    def test_bad_signature_rejected(self):
        for name in ("bad_signature", "bad_signature_digest"):
            with self.subTest(name=name):
                store = ReceiptStore()
                error = self._reject(name, store)
                self.assertEqual(error.reason, "bad_signature")
                self.assertEqual(len(store), 0)

    def test_unknown_key_rejected(self):
        store = ReceiptStore()
        error = self._reject("unknown_key", store)
        self.assertEqual(error.reason, "unknown_key")
        self.assertEqual(len(store), 0)

    def test_revoked_key_rejected(self):
        store = ReceiptStore()
        error = self._reject("revoked_key", store)
        self.assertEqual(error.reason, "key_revoked")
        self.assertEqual(len(store), 0)

    def test_expired_key_rejected(self):
        store = ReceiptStore()
        error = self._reject("expired_key", store)
        self.assertEqual(error.reason, "key_expired")
        self.assertEqual(len(store), 0)

    def test_not_yet_valid_key_rejected(self):
        store = ReceiptStore()
        error = self._reject("not_yet_valid_key", store)
        self.assertEqual(error.reason, "key_not_yet_valid")
        self.assertEqual(len(store), 0)

    def test_replay_stale_and_future_rejected(self):
        for name in ("replay_stale", "replay_future"):
            with self.subTest(name=name):
                store = ReceiptStore()
                error = self._reject(name, store)
                self.assertEqual(error.reason, "replay")
                self.assertEqual(len(store), 0)

    def test_stale_receipt_allowed_when_no_max_age_and_not_future(self):
        receipt = self.fixture["receipts"]["replay_stale"]
        store = ReceiptStore()
        result = store.ingest(receipt, self.trust, now=self.now)
        self.assertEqual(result.status, "accepted")
        self.assertTrue(result.applied)

    def test_malformed_receipts_rejected(self):
        for name in (
            "malformed_missing_signature",
            "malformed_float",
            "malformed_unknown_field",
        ):
            with self.subTest(name=name):
                store = ReceiptStore()
                error = self._reject(name, store)
                self.assertEqual(error.reason, "malformed")
                self.assertEqual(len(store), 0)

    def test_parse_receipt_accepts_json_string_and_bytes(self):
        signed = self.fixture["receipts"]["valid"]
        text = json.dumps(signed)
        self.assertEqual(parse_receipt(text), signed)
        self.assertEqual(parse_receipt(text.encode("utf-8")), signed)
        self.assertEqual(parse_receipt(signed), signed)
        with self.assertRaises(ReceiptError) as ctx:
            parse_receipt(b"\xff\xfe")
        self.assertEqual(ctx.exception.reason, "malformed")
        with self.assertRaises(ReceiptError) as ctx:
            parse_receipt("{not json")
        self.assertEqual(ctx.exception.reason, "malformed")

    def test_verify_receipt_document_checks_without_applying(self):
        info = verify_receipt_document(
            self.fixture["receipts"]["valid"],
            self.trust,
            now=self.now,
            max_age_s=self.max_age,
            max_skew_s=self.max_skew,
        )
        self.assertTrue(info["ok"])
        self.assertEqual(info["receipt_id"], self.fixture["receipts"]["valid"]["receipt_id"])
        self.assertEqual(info["content_digest"], self.fixture["expectations"]["valid"]["content_digest"])
        with self.assertRaises(ReceiptError) as ctx:
            verify_receipt_document(
                self.fixture["receipts"]["revoked_key"],
                self.trust,
                now=self.now,
                max_age_s=self.max_age,
            )
        self.assertEqual(ctx.exception.reason, "key_revoked")

    def test_functional_ingest_receipt_wrapper(self):
        result = ingest_receipt(
            self.fixture["receipts"]["valid"],
            self.trust,
            now=self.now,
            max_age_s=self.max_age,
        )
        self.assertEqual(result.status, "accepted")
        self.assertEqual(result.sequence, 1)


class ReceiptUnitTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = _load_fixture()
        cls.trust = load_trust_store(cls.fixture["trust"])
        cls.now = cls.fixture["now"]
        cls.valid = cls.fixture["receipts"]["valid"]

    def test_canonical_key_order_does_not_change_digest(self):
        reordered = copy.deepcopy(self.valid)
        reordered["body"] = {
            "reason": self.valid["body"]["reason"],
            "score_ppm": self.valid["body"]["score_ppm"],
            "decision": self.valid["body"]["decision"],
            "action": {
                "input": {"url": self.valid["body"]["action"]["input"]["url"]},
                "tool": self.valid["body"]["action"]["tool"],
            },
        }
        self.assertEqual(receipt_digest(reordered), receipt_digest(self.valid))
        self.assertTrue(verify_receipt(reordered))

    def test_tampered_body_or_signature_fails_verification(self):
        for mutate in (
            lambda r: r["body"].__setitem__("decision", "ALLOW"),
            lambda r: r.__setitem__("issued_at", r["issued_at"] + 1),
            lambda r: r["signature"].__setitem__("sig", "0" * 128),
            lambda r: r["signature"].__setitem__("pubkey", PUB["B"]),
            lambda r: r.__setitem__("issuer", PUB["B"]),
        ):
            with self.subTest(mutate=mutate):
                receipt = copy.deepcopy(self.valid)
                mutate(receipt)
                self.assertFalse(verify_receipt(receipt))

    def test_sign_receipt_refuses_wrong_issuer_key(self):
        unsigned = {k: v for k, v in self.valid.items() if k != "signature"}
        with self.assertRaises(ReceiptError) as ctx:
            sign_receipt(unsigned, KEY_B)
        self.assertEqual(ctx.exception.reason, "malformed")

    def test_structural_validation_errors(self):
        for mutate in (
            lambda r: r.__setitem__("schema", "other/1"),
            lambda r: r.__setitem__("receipt_id", ""),
            lambda r: r.__setitem__("receipt_id", "has space"),
            lambda r: r.__setitem__("issuer", "abc"),
            lambda r: r.__setitem__("issued_at", -1),
            lambda r: r.__setitem__("body", []),
            lambda r: r["signature"].__setitem__("alg", "rsa"),
            lambda r: r["signature"].__setitem__("sig", "zz"),
            lambda r: r["signature"].__setitem__("extra", "x"),
        ):
            with self.subTest(mutate=mutate):
                receipt = copy.deepcopy(self.valid)
                mutate(receipt)
                with self.assertRaises(ReceiptError) as ctx:
                    validate_receipt(receipt)
                self.assertEqual(ctx.exception.reason, "malformed")

    def test_trust_window_boundaries(self):
        key = TrustedKey(
            pubkey=PUB["A"], not_before=100, expires_at=200, revoked_at=150, label="window"
        )
        store = TrustStore([key])
        self.assertEqual(store.resolve(PUB["A"], 100).label, "window")
        self.assertEqual(store.resolve(PUB["A"], 149).pubkey, PUB["A"])
        with self.assertRaises(ReceiptError) as ctx:
            store.resolve(PUB["A"], 99)
        self.assertEqual(ctx.exception.reason, "key_not_yet_valid")
        with self.assertRaises(ReceiptError) as ctx:
            store.resolve(PUB["A"], 150)
        self.assertEqual(ctx.exception.reason, "key_revoked")
        with self.assertRaises(ReceiptError) as ctx:
            store.resolve(PUB["A"], 201)
        self.assertEqual(ctx.exception.reason, "key_revoked")

    def test_trust_revoked_flag_and_expiry_boundary(self):
        store = TrustStore([
            TrustedKey(pubkey=PUB["A"], revoked=True),
            TrustedKey(pubkey=PUB["B"], not_before=0, expires_at=200),
        ])
        with self.assertRaises(ReceiptError) as ctx:
            store.resolve(PUB["A"], 0)
        self.assertEqual(ctx.exception.reason, "key_revoked")
        self.assertEqual(store.resolve(PUB["B"], 199).pubkey, PUB["B"])
        with self.assertRaises(ReceiptError) as ctx:
            store.resolve(PUB["B"], 200)
        self.assertEqual(ctx.exception.reason, "key_expired")

    def test_trust_store_validation(self):
        for payload in (
            {"keys": "nope"},
            {"schema": "other", "keys": []},
            {"keys": [{"pubkey": "abc"}]},
            {"keys": [{"pubkey": PUB["A"]}, {"pubkey": PUB["A"]}]},
            {"keys": [{"pubkey": PUB["A"], "not_before": 10, "expires_at": 10}]},
            {"keys": [{"pubkey": PUB["A"], "revoked": "yes"}]},
            {"keys": [{"pubkey": PUB["A"], "unknown": 1}]},
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(ReceiptError) as ctx:
                    TrustStore.from_mapping(payload)
                self.assertEqual(ctx.exception.reason, "malformed")

    def test_store_persists_and_reloads(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nested" / "store.json"
            store = ReceiptStore()
            first = store.ingest(
                self.valid, self.trust, now=self.now, max_age_s=3600
            )
            store.save(path)
            payload = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema"], STORE_SCHEMA)
            self.assertEqual(payload["next_sequence"], 2)
            loaded = ReceiptStore.load(path)
            self.assertEqual(loaded.to_dict(), store.to_dict())
            duplicate = loaded.ingest(
                self.valid, self.trust, now=self.now, max_age_s=3600
            )
            self.assertEqual(duplicate.status, "duplicate")
            self.assertEqual(duplicate.result, first.result)
            with self.assertRaises(ReceiptError) as ctx:
                loaded.ingest(
                    self.fixture["receipts"]["conflict_same_id"],
                    self.trust,
                    now=self.now,
                    max_age_s=3600,
                )
            self.assertEqual(ctx.exception.reason, "conflict")

    def test_malformed_store_rejected(self):
        for payload in (
            {},
            {"schema": STORE_SCHEMA, "next_sequence": 1, "entries": []},
            {"schema": STORE_SCHEMA, "next_sequence": 0, "entries": {}},
            {"schema": STORE_SCHEMA, "next_sequence": 1,
             "entries": {"x": {"receipt_id": "y"}}},
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(ReceiptError) as ctx:
                    ReceiptStore.from_mapping(payload)
                self.assertEqual(ctx.exception.reason, "malformed")

    def test_store_sequence_is_monotonic_across_receipts(self):
        store = ReceiptStore()
        first = store.ingest(self.valid, self.trust, now=self.now, max_age_s=3600)
        unsigned = {k: v for k, v in self.valid.items() if k != "signature"}
        unsigned["receipt_id"] = "urn:uuid:second"
        unsigned["body"] = {"decision": "ALLOW", "score_ppm": 1}
        second_receipt = sign_receipt(unsigned, KEY_A)
        second = store.ingest(second_receipt, self.trust, now=self.now, max_age_s=3600)
        self.assertEqual(first.sequence, 1)
        self.assertEqual(second.sequence, 2)
        self.assertEqual(store.next_sequence, 3)
        self.assertEqual(len(store), 2)


class ReceiptCliTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = _load_fixture()
        cls.script = str(ROOT / "ledger" / "receipts.py")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.dir = Path(cls.tmp.name)
        cls.trust_path = cls.dir / "trust.json"
        cls.trust_path.write_text(json.dumps(cls.fixture["trust"]), encoding="utf-8")
        cls.store_path = cls.dir / "store.json"
        cls.now = str(cls.fixture["now"])
        cls.max_age = str(cls.fixture["max_age_s"])
        cls.receipt_paths = {}
        for name, receipt in cls.fixture["receipts"].items():
            path = cls.dir / ("%s.json" % name)
            path.write_text(json.dumps(receipt), encoding="utf-8")
            cls.receipt_paths[name] = path

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, self.script, *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def _ingest(self, name: str, store: Path | None = None) -> subprocess.CompletedProcess:
        return self._run(
            "ingest",
            "--receipt", str(self.receipt_paths[name]),
            "--trust", str(self.trust_path),
            "--store", str(self.store_path if store is None else store),
            "--now", self.now,
            "--max-age", self.max_age,
        )

    def test_cli_accept_duplicate_conflict_flow(self):
        store = self.dir / "flow.store.json"
        accepted = self._ingest("valid", store)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        payload = json.loads(accepted.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["status"], "accepted")
        self.assertTrue(payload["applied"])
        self.assertEqual(payload["sequence"], 1)

        duplicate = self._ingest("valid", store)
        self.assertEqual(duplicate.returncode, 0, duplicate.stderr)
        payload = json.loads(duplicate.stdout)
        self.assertEqual(payload["status"], "duplicate")
        self.assertFalse(payload["applied"])
        self.assertEqual(payload["sequence"], 1)
        stored = json.loads(store.read_text(encoding="utf-8"))
        self.assertEqual(stored["next_sequence"], 2)
        self.assertEqual(len(stored["entries"]), 1)

        conflict = self._ingest("conflict_same_id", store)
        self.assertEqual(conflict.returncode, 1)
        payload = json.loads(conflict.stdout)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["reason"], "conflict")
        stored = json.loads(store.read_text(encoding="utf-8"))
        self.assertEqual(stored["next_sequence"], 2)

    def test_cli_named_rejections(self):
        expected = {
            "bad_signature": "bad_signature",
            "unknown_key": "unknown_key",
            "revoked_key": "key_revoked",
            "expired_key": "key_expired",
            "not_yet_valid_key": "key_not_yet_valid",
            "replay_stale": "replay",
            "replay_future": "replay",
            "malformed_missing_signature": "malformed",
            "malformed_float": "malformed",
        }
        for name, reason in expected.items():
            with self.subTest(name=name):
                store = self.dir / ("reject-%s.store.json" % name)
                proc = self._run(
                    "ingest",
                    "--receipt", str(self.receipt_paths[name]),
                    "--trust", str(self.trust_path),
                    "--store", str(store),
                    "--now", self.now,
                    "--max-age", self.max_age,
                )
                self.assertEqual(proc.returncode, 1, proc.stderr)
                payload = json.loads(proc.stdout)
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["reason"], reason)
                self.assertFalse(store.exists())

    def test_cli_verify_command(self):
        proc = self._run(
            "verify",
            "--receipt", str(self.receipt_paths["valid"]),
            "--trust", str(self.trust_path),
            "--now", self.now,
            "--max-age", self.max_age,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["receipt_id"], self.fixture["receipts"]["valid"]["receipt_id"])

        bad = self._run(
            "verify",
            "--receipt", str(self.receipt_paths["bad_signature"]),
            "--trust", str(self.trust_path),
            "--now", self.now,
        )
        self.assertEqual(bad.returncode, 1)
        self.assertEqual(json.loads(bad.stdout)["reason"], "bad_signature")

    def test_cli_unreadable_inputs_exit_2(self):
        proc = self._run(
            "ingest",
            "--receipt", str(self.dir / "missing.json"),
            "--trust", str(self.trust_path),
            "--store", str(self.dir / "never.json"),
            "--now", self.now,
        )
        self.assertEqual(proc.returncode, 2)
        proc = self._run(
            "ingest",
            "--receipt", str(self.receipt_paths["valid"]),
            "--trust", str(self.dir / "missing-trust.json"),
            "--store", str(self.dir / "never.json"),
            "--now", self.now,
        )
        self.assertEqual(proc.returncode, 2)

    def test_cli_malformed_store_exit_2(self):
        bad_store = self.dir / "bad-store.json"
        bad_store.write_text("{}", encoding="utf-8")
        proc = self._run(
            "ingest",
            "--receipt", str(self.receipt_paths["valid"]),
            "--trust", str(self.trust_path),
            "--store", str(bad_store),
            "--now", self.now,
            "--max-age", self.max_age,
        )
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
