#!/usr/bin/env python3
"""Tests for external anchoring: adapters, independent verification, lifecycle.

All transport is recorded offline fixtures under ``tests/fixtures/anchoring``
and replayed through ``ReplayTransport``; no test opens a socket.
"""

from __future__ import annotations

import copy
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from ledger.anchor import anchor_payload_bytes, build_anchor  # noqa: E402
from ledger.external import (  # noqa: E402
    AnchorLifecycleStore,
    AnchorPendingError,
    AnchorRejectedError,
    AnchorStoreError,
    AnchorTransportError,
    AnchorVerificationError,
    ExternalAnchorAdapter,
    ReplayTransport,
    TIMESTAMP_SCHEME,
    TRANSPARENCY_LOG_SCHEME,
    TimestampAnchorAdapter,
    TransparencyLogAnchorAdapter,
    anchor_hash,
    anchor_hash_for_head,
    anchor_record_id,
    build_adapter,
    main as external_main,
    timestamp_block_hash,
    verify_external_proof,
    verify_timestamp_proof,
    verify_transparency_log_proof,
)
from ledger.head import head_digest, sign_head, verdicts_digest  # noqa: E402
from ledger.merkle import MerkleTree  # noqa: E402
from verifier.verify_witness import canonicalise  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "anchoring"
TS_FIXTURE = FIXTURES / "timestamp_transcript.json"
TS_COMPLETE_FIXTURE = FIXTURES / "timestamp_check_complete.json"
TL_FIXTURE = FIXTURES / "transparency_log_transcript.json"
TS_ANCHOR = "ab" * 32
TS_ENDPOINT = "https://calendar.fixture.invalid"
TL_ANCHOR = "cd" * 32
TL_ENDPOINT = "https://log.fixture.invalid"
KEY = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"


def _load_fixture(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _proof_from_fixture(path: Path) -> dict:
    fixture = _load_fixture(path)
    for exchange in reversed(fixture["exchanges"]):
        response = exchange.get("response", {})
        if response.get("status") == "complete":
            return copy.deepcopy(response["proof"])
    raise AssertionError("fixture has no complete proof")


def _flip_hex(value: str) -> str:
    return ("0" if value[0] != "0" else "1") + value[1:]


class _Clock:
    def __init__(self, start: int = 1_700_000_000) -> None:
        self.value = start

    def __call__(self) -> int:
        self.value += 1
        return self.value


class _ScriptedAdapter(ExternalAnchorAdapter):
    """Small adapter double for lifecycle error/retry paths."""

    def __init__(
        self,
        scheme: str,
        *,
        submit_result: dict | None = None,
        submit_error: Exception | None = None,
        check_result: dict | None = None,
        check_error: Exception | None = None,
    ) -> None:
        self.scheme = scheme
        self._submit_result = submit_result
        self._submit_error = submit_error
        self._check_result = check_result
        self._check_error = check_error
        self.submit_calls = 0
        self.check_calls = 0

    def submit(self, anchor_hash_hex: str) -> dict:
        self.submit_calls += 1
        if self._submit_error is not None:
            raise self._submit_error
        return copy.deepcopy(self._submit_result)

    def check(self, ticket: dict) -> dict:
        self.check_calls += 1
        if self._check_error is not None:
            raise self._check_error
        return copy.deepcopy(self._check_result)


def _ticket(scheme: str, anchor: str) -> dict:
    return {
        "scheme": scheme,
        "ticket_id": "scripted-ticket",
        "anchor_hash": anchor,
        "calendar": "calendar.fixture.invalid",
        "log_id": "log.fixture.invalid",
        "submitted_at": 1_700_000_000,
        "status": "pending",
    }


class TestAnchorHashing(unittest.TestCase):
    def test_anchor_hash_for_head_commits_to_h1_payload(self):
        private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(KEY))
        pubkey = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()
        verdicts = [
            {
                "hotkey": "5Hotkey001",
                "decision": "ALLOW",
                "score_ppm": 250_000,
                "reason": "rule 0",
                "checks": [{"name": "signature", "passed": True, "detail": ""}],
            }
        ]
        tree = MerkleTree.from_leaves([canonicalise(entry) for entry in verdicts])
        body = {
            "netuid": 12,
            "epoch": 7,
            "tree_size": tree.tree_size,
            "root_hex": tree.root_hex(),
            "prev_head_digest": None,
            "verdicts_digest": verdicts_digest(verdicts),
            "issued_at": 1_700_000_007,
            "signer": pubkey,
        }
        head = sign_head(body, KEY)
        self.assertEqual(
            anchor_hash_for_head(head),
            anchor_hash(anchor_payload_bytes(build_anchor(head))),
        )
        self.assertNotEqual(anchor_hash_for_head(head), head_digest(head))

    def test_record_id_is_deterministic_and_scheme_scoped(self):
        first = anchor_record_id(TIMESTAMP_SCHEME, TS_ANCHOR)
        self.assertEqual(first, anchor_record_id(TIMESTAMP_SCHEME, TS_ANCHOR))
        self.assertNotEqual(first, anchor_record_id(TRANSPARENCY_LOG_SCHEME, TS_ANCHOR))
        with self.assertRaises(Exception):
            anchor_record_id(TIMESTAMP_SCHEME, "not-hex")


class TestIndependentVerification(unittest.TestCase):
    def test_timestamp_proof_verifies_independently(self):
        proof = _proof_from_fixture(TS_FIXTURE)
        verify_external_proof(proof, TS_ANCHOR)
        verify_timestamp_proof(proof, TS_ANCHOR)
        header = bytes.fromhex(proof["block_header"])
        self.assertEqual(len(header), 80)
        self.assertEqual(proof["block_hash"], timestamp_block_hash(header))

    def test_transparency_proof_verifies_independently(self):
        fixture = _load_fixture(TL_FIXTURE)
        proof = _proof_from_fixture(TL_FIXTURE)
        pubkey = fixture["trusted_log_keys"]["log.fixture.invalid"]
        verify_external_proof(proof, TL_ANCHOR)
        verify_external_proof(proof, TL_ANCHOR, log_pubkey=pubkey)
        verify_external_proof(
            proof,
            TL_ANCHOR,
            trusted_log_keys={proof["log_id"]: pubkey},
        )
        verify_transparency_log_proof(proof, TL_ANCHOR, log_pubkey=pubkey)

    def test_absence_and_unknown_scheme_fail_closed(self):
        for absent in (None, {}, {"scheme": "unknown"}, {"scheme": TIMESTAMP_SCHEME}):
            with self.subTest(absent=absent):
                with self.assertRaises(AnchorVerificationError):
                    verify_external_proof(absent, TS_ANCHOR)

    def test_timestamp_proof_rejects_hash_mismatch_and_tampering(self):
        proof = _proof_from_fixture(TS_FIXTURE)
        with self.assertRaises(AnchorVerificationError):
            verify_external_proof(proof, "ee" * 32)
        mutations = {
            "anchor_hash": lambda p: p.__setitem__("anchor_hash", "ee" * 32),
            "scheme": lambda p: p.__setitem__("scheme", "other"),
            "ticket_id": lambda p: p.__setitem__("ticket_id", "other-ticket"),
            "calendar": lambda p: p.__setitem__("calendar", "other-calendar"),
            "submitted_at": lambda p: p.__setitem__("submitted_at", p["submitted_at"] + 1),
            "confirmed_at": lambda p: p.__setitem__("confirmed_at", p["submitted_at"] - 1),
            "block_height": lambda p: p.__setitem__("block_height", p["block_height"] + 1),
            "batch_size": lambda p: p.__setitem__("batch_size", p["batch_size"] + 1),
            "leaf_index": lambda p: p.__setitem__("leaf_index", 0),
            "merkle_root": lambda p: p.__setitem__("merkle_root", _flip_hex(p["merkle_root"])),
            "merkle_path": lambda p: p["merkle_path"].__setitem__(
                0, _flip_hex(p["merkle_path"][0])
            ),
            "block_header": lambda p: p.__setitem__(
                "block_header", p["block_header"][:-2] + _flip_hex(p["block_header"][-2:])
            ),
            "block_hash": lambda p: p.__setitem__("block_hash", _flip_hex(p["block_hash"])),
        }
        for name, mutate in mutations.items():
            with self.subTest(field=name):
                tampered = copy.deepcopy(proof)
                mutate(tampered)
                with self.assertRaises(AnchorVerificationError):
                    verify_external_proof(tampered, TS_ANCHOR)
        for field in (
            "scheme",
            "anchor_hash",
            "ticket_id",
            "calendar",
            "submitted_at",
            "confirmed_at",
            "block_height",
            "batch_size",
            "leaf_index",
            "merkle_root",
            "merkle_path",
            "block_header",
            "block_hash",
        ):
            with self.subTest(missing=field):
                missing = copy.deepcopy(proof)
                del missing[field]
                with self.assertRaises(AnchorVerificationError):
                    verify_external_proof(missing, TS_ANCHOR)

    def test_transparency_proof_rejects_hash_mismatch_and_tampering(self):
        proof = _proof_from_fixture(TL_FIXTURE)
        with self.assertRaises(AnchorVerificationError):
            verify_external_proof(proof, "ee" * 32)
        mutations = {
            "anchor_hash": lambda p: p.__setitem__("anchor_hash", "ee" * 32),
            "scheme": lambda p: p.__setitem__("scheme", "other"),
            "ticket_id": lambda p: p.__setitem__("ticket_id", "other-ticket"),
            "log_id": lambda p: p.__setitem__("log_id", "other-log"),
            "submitted_at": lambda p: p.__setitem__("submitted_at", p["submitted_at"] + 1),
            "integrated_at": lambda p: p.__setitem__("integrated_at", p["integrated_at"] + 1),
            "log_index": lambda p: p.__setitem__("log_index", 0),
            "tree_size": lambda p: p.__setitem__("tree_size", p["tree_size"] + 1),
            "root_hash": lambda p: p.__setitem__("root_hash", _flip_hex(p["root_hash"])),
            "inclusion_path": lambda p: p["inclusion_path"].__setitem__(
                0, _flip_hex(p["inclusion_path"][0])
            ),
            "leaf_hash": lambda p: p.__setitem__("leaf_hash", _flip_hex(p["leaf_hash"])),
            "entry_anchor_hash": lambda p: p["entry"].__setitem__("anchor_hash", "ee" * 32),
            "entry_ticket": lambda p: p["entry"].__setitem__("ticket_id", "other-ticket"),
            "checkpoint_origin": lambda p: p["checkpoint"].__setitem__("origin", "other-log"),
            "checkpoint_tree_size": lambda p: p["checkpoint"].__setitem__(
                "tree_size", p["checkpoint"]["tree_size"] + 1
            ),
            "checkpoint_root": lambda p: p["checkpoint"].__setitem__(
                "root_hash", _flip_hex(p["checkpoint"]["root_hash"])
            ),
            "checkpoint_issued_at": lambda p: p["checkpoint"].__setitem__(
                "issued_at", p["checkpoint"]["issued_at"] + 1
            ),
            "checkpoint_digest": lambda p: p["checkpoint"]["signature"].__setitem__(
                "checkpoint_digest", _flip_hex(p["checkpoint"]["signature"]["checkpoint_digest"])
            ),
            "checkpoint_sig": lambda p: p["checkpoint"]["signature"].__setitem__(
                "sig", _flip_hex(p["checkpoint"]["signature"]["sig"])
            ),
            "checkpoint_pubkey": lambda p: p["checkpoint"]["signature"].__setitem__(
                "pubkey", _flip_hex(p["checkpoint"]["signature"]["pubkey"])
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(field=name):
                tampered = copy.deepcopy(proof)
                mutate(tampered)
                with self.assertRaises(AnchorVerificationError):
                    verify_external_proof(tampered, TL_ANCHOR)
        for field in (
            "scheme",
            "anchor_hash",
            "ticket_id",
            "log_id",
            "submitted_at",
            "integrated_at",
            "log_index",
            "tree_size",
            "entry",
            "root_hash",
            "inclusion_path",
            "checkpoint",
        ):
            with self.subTest(missing=field):
                missing = copy.deepcopy(proof)
                del missing[field]
                with self.assertRaises(AnchorVerificationError):
                    verify_external_proof(missing, TL_ANCHOR)

    def test_transparency_proof_pins_log_key_and_fails_closed(self):
        fixture = _load_fixture(TL_FIXTURE)
        proof = _proof_from_fixture(TL_FIXTURE)
        pubkey = fixture["trusted_log_keys"]["log.fixture.invalid"]
        other_private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("01" * 32))
        other_pubkey = other_private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()
        with self.assertRaises(AnchorVerificationError):
            verify_external_proof(proof, TL_ANCHOR, log_pubkey=other_pubkey)
        with self.assertRaises(AnchorVerificationError):
            verify_external_proof(
                proof,
                TL_ANCHOR,
                trusted_log_keys={proof["log_id"]: other_pubkey},
            )
        with self.assertRaises(AnchorVerificationError):
            verify_external_proof(
                proof,
                TL_ANCHOR,
                trusted_log_keys={"different.log": pubkey},
            )
        with self.assertRaises(AnchorVerificationError):
            verify_external_proof(proof, TL_ANCHOR, log_pubkey="not-a-key")


class TestAdaptersAndTransport(unittest.TestCase):
    def test_replay_transport_is_strict_and_offline(self):
        transport = ReplayTransport.from_file(TS_FIXTURE)
        response = transport.request(
            "POST",
            TS_ENDPOINT + "/v1/timestamps",
            {"anchor_hash": TS_ANCHOR, "scheme": TIMESTAMP_SCHEME},
        )
        self.assertEqual(response["status"], "pending")
        with self.assertRaises(AnchorTransportError):
            transport.request("POST", TS_ENDPOINT + "/v1/timestamps", {"wrong": "body"})
        with self.assertRaises(AnchorTransportError):
            ReplayTransport([]).request("GET", "https://unmatched.invalid/")

    def test_timestamp_adapter_submit_pending_complete(self):
        transport = ReplayTransport.from_file(TS_FIXTURE)
        adapter = TimestampAnchorAdapter(transport, TS_ENDPOINT)
        ticket = adapter.submit(TS_ANCHOR)
        self.assertEqual(ticket["scheme"], TIMESTAMP_SCHEME)
        self.assertEqual(ticket["ticket_id"], "ts-ticket-0001")
        self.assertEqual(ticket["anchor_hash"], TS_ANCHOR)
        self.assertEqual(ticket["status"], "pending")
        with self.assertRaises(AnchorPendingError):
            adapter.check(ticket)
        proof = adapter.check(ticket)
        verify_external_proof(proof, TS_ANCHOR)
        self.assertEqual(len(transport.calls), 3)

    def test_transparency_log_adapter_submit_and_complete(self):
        transport = ReplayTransport.from_file(TL_FIXTURE)
        adapter = TransparencyLogAnchorAdapter(transport, TL_ENDPOINT)
        ticket = adapter.submit(TL_ANCHOR)
        self.assertEqual(ticket["scheme"], TRANSPARENCY_LOG_SCHEME)
        self.assertEqual(ticket["log_id"], "log.fixture.invalid")
        proof = adapter.check(ticket)
        verify_external_proof(proof, TL_ANCHOR)
        self.assertEqual(len(transport.calls), 2)

    def test_adapter_rejections_and_unknown_scheme(self):
        transport = ReplayTransport(
            [
                {
                    "method": "POST",
                    "url": TS_ENDPOINT + "/v1/timestamps",
                    "request": {"anchor_hash": TS_ANCHOR, "scheme": TIMESTAMP_SCHEME},
                    "response": {
                        "status": "pending",
                        "ticket_id": "t1",
                        "calendar": "calendar.fixture.invalid",
                        "submitted_at": 1,
                    },
                },
                {
                    "method": "GET",
                    "url": TS_ENDPOINT + "/v1/timestamps/t1",
                    "response": {"status": "failed", "error": "calendar refused"},
                },
            ]
        )
        adapter = TimestampAnchorAdapter(transport, TS_ENDPOINT)
        ticket = adapter.submit(TS_ANCHOR)
        with self.assertRaises(AnchorRejectedError):
            adapter.check(ticket)
        with self.assertRaises(Exception):
            build_adapter("unknown-scheme", transport, TS_ENDPOINT)
        with self.assertRaises(Exception):
            adapter.submit("not-hex")


class TestLifecycleStore(unittest.TestCase):
    def test_pending_submitted_complete_lifecycle_is_persisted(self):
        expected_proof = _proof_from_fixture(TS_FIXTURE)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "anchors.json"
            clock = _Clock()
            transport = ReplayTransport.from_file(TS_FIXTURE)
            adapter = TimestampAnchorAdapter(transport, TS_ENDPOINT)
            store = AnchorLifecycleStore(path, max_attempts=5, clock=clock)

            created = store.submit(adapter, TS_ANCHOR)
            record_id = created["id"]
            self.assertEqual(created["state"], "submitted")
            self.assertEqual(created["attempts"], 1)
            self.assertEqual(created["ticket"]["ticket_id"], "ts-ticket-0001")
            self.assertIsNotNone(created["submitted_at"])
            self.assertIsNone(created["completed_at"])
            self.assertIsNone(created["failed_at"])
            self.assertEqual(
                [item["to"] for item in created["transitions"]],
                ["pending", "submitted"],
            )
            self.assertEqual(len(transport.calls), 1)

            pending = store.poll(record_id, adapter)
            self.assertEqual(pending["state"], "submitted")
            self.assertEqual(pending["attempts"], 2)
            self.assertIn("still pending", pending["last_error"])
            self.assertGreater(pending["updated_at"], created["updated_at"])

            complete = store.poll(record_id, adapter)
            self.assertEqual(complete["state"], "complete")
            self.assertEqual(complete["attempts"], 3)
            self.assertEqual(complete["proof"], expected_proof)
            self.assertIsNone(complete["last_error"])
            self.assertIsNotNone(complete["completed_at"])
            self.assertIsNone(complete["failed_at"])
            self.assertEqual(
                [item["to"] for item in complete["transitions"]],
                ["pending", "submitted", "complete"],
            )
            self.assertGreater(complete["completed_at"], complete["submitted_at"])
            verify_external_proof(complete["proof"], TS_ANCHOR)

            reloaded = AnchorLifecycleStore(path)
            self.assertEqual(reloaded.get(record_id), complete)
            self.assertEqual(len(reloaded.records()), 1)
            self.assertTrue(path.is_file())
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["schema"], "hetu-external-anchors/1")

    def test_transparency_lifecycle_completes_with_pinned_log_key(self):
        fixture = _load_fixture(TL_FIXTURE)
        trusted = fixture["trusted_log_keys"]
        with tempfile.TemporaryDirectory() as tmp:
            store = AnchorLifecycleStore(Path(tmp) / "anchors.json", clock=_Clock())
            adapter = TransparencyLogAnchorAdapter(
                ReplayTransport.from_file(TL_FIXTURE), TL_ENDPOINT
            )
            record = store.submit(adapter, TL_ANCHOR)
            self.assertEqual(record["state"], "submitted")
            complete = store.poll(record["id"], adapter, trusted_log_keys=trusted)
            self.assertEqual(complete["state"], "complete")
            self.assertEqual(complete["proof"]["scheme"], TRANSPARENCY_LOG_SCHEME)
            verify_external_proof(complete["proof"], TL_ANCHOR, trusted_log_keys=trusted)

    def test_duplicate_submit_is_idempotent_and_reload_safe(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "anchors.json"
            transport = ReplayTransport.from_file(TS_FIXTURE)
            adapter = TimestampAnchorAdapter(transport, TS_ENDPOINT)
            store = AnchorLifecycleStore(path, clock=_Clock())
            first = store.submit(adapter, TS_ANCHOR)
            second = store.submit(adapter, TS_ANCHOR)
            self.assertEqual(first, second)
            self.assertEqual(len(transport.calls), 1)
            self.assertEqual(len(store.records()), 1)

            reloaded = AnchorLifecycleStore(path, clock=_Clock())
            second_transport = ReplayTransport.from_file(TS_COMPLETE_FIXTURE)
            second_adapter = TimestampAnchorAdapter(second_transport, TS_ENDPOINT)
            third = reloaded.submit(second_adapter, TS_ANCHOR)
            self.assertEqual(third, first)
            self.assertEqual(second_transport.calls, [])

            complete = reloaded.poll(first["id"], second_adapter)
            self.assertEqual(complete["state"], "complete")
            calls_after_complete = len(second_transport.calls)
            fourth = reloaded.submit(second_adapter, TS_ANCHOR)
            self.assertEqual(fourth, complete)
            self.assertEqual(len(second_transport.calls), calls_after_complete)

    def test_bounded_retries_transition_to_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            adapter = _ScriptedAdapter(
                TIMESTAMP_SCHEME,
                submit_result=_ticket(TIMESTAMP_SCHEME, TS_ANCHOR),
                check_error=AnchorPendingError("not confirmed yet"),
            )
            store = AnchorLifecycleStore(Path(tmp) / "anchors.json", max_attempts=3, clock=_Clock())
            created = store.submit(adapter, TS_ANCHOR)
            self.assertEqual(created["state"], "submitted")
            first = store.poll(created["id"], adapter)
            self.assertEqual(first["state"], "submitted")
            self.assertEqual(first["attempts"], 2)
            second = store.poll(created["id"], adapter)
            self.assertEqual(second["state"], "failed")
            self.assertEqual(second["attempts"], 3)
            self.assertIsNotNone(second["failed_at"])
            self.assertIn("still pending after 3 attempts", second["last_error"])
            self.assertEqual(
                [item["to"] for item in second["transitions"]],
                ["pending", "submitted", "failed"],
            )
            check_calls = adapter.check_calls
            third = store.poll(created["id"], adapter)
            self.assertEqual(third["state"], "failed")
            self.assertEqual(adapter.check_calls, check_calls)
            self.assertEqual(adapter.submit_calls, 1)

    def test_submit_failure_retries_are_bounded_and_duplicate_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            adapter = _ScriptedAdapter(
                TRANSPARENCY_LOG_SCHEME,
                submit_error=AnchorTransportError("backend unavailable"),
            )
            store = AnchorLifecycleStore(Path(tmp) / "anchors.json", max_attempts=2, clock=_Clock())
            created = store.submit(adapter, TL_ANCHOR)
            self.assertEqual(created["state"], "pending")
            self.assertEqual(created["attempts"], 1)
            self.assertIn("backend unavailable", created["last_error"])
            duplicate = store.submit(adapter, TL_ANCHOR)
            self.assertEqual(duplicate, created)
            self.assertEqual(adapter.submit_calls, 1)
            failed = store.poll(created["id"], adapter)
            self.assertEqual(failed["state"], "failed")
            self.assertEqual(failed["attempts"], 2)
            self.assertEqual(adapter.submit_calls, 2)
            self.assertEqual(
                [item["to"] for item in failed["transitions"]],
                ["pending", "failed"],
            )

    def test_tampered_or_absent_proof_fails_closed_in_lifecycle(self):
        valid = _proof_from_fixture(TS_FIXTURE)
        tampered = copy.deepcopy(valid)
        tampered["merkle_root"] = _flip_hex(tampered["merkle_root"])
        with tempfile.TemporaryDirectory() as tmp:
            for name, proof in (("tampered", tampered), ("absent", {}), ("none", None)):
                with self.subTest(case=name):
                    adapter = _ScriptedAdapter(
                        TIMESTAMP_SCHEME,
                        submit_result=_ticket(TIMESTAMP_SCHEME, TS_ANCHOR),
                        check_result=proof,
                    )
                    store = AnchorLifecycleStore(
                        Path(tmp) / (name + ".json"), max_attempts=4, clock=_Clock()
                    )
                    created = store.submit(adapter, TS_ANCHOR)
                    failed = store.poll(created["id"], adapter)
                    self.assertEqual(failed["state"], "failed")
                    self.assertIsNone(failed["proof"])
                    self.assertIsNotNone(failed["failed_at"])
                    self.assertIn("anchor proof refused", failed["last_error"])
                    self.assertEqual(adapter.check_calls, 1)

    def test_backend_rejection_and_wrong_pinned_key_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            rejected_adapter = _ScriptedAdapter(
                TIMESTAMP_SCHEME,
                submit_result=_ticket(TIMESTAMP_SCHEME, TS_ANCHOR),
                check_error=AnchorRejectedError("calendar refused ticket"),
            )
            store = AnchorLifecycleStore(Path(tmp) / "rejected.json", clock=_Clock())
            created = store.submit(rejected_adapter, TS_ANCHOR)
            failed = store.poll(created["id"], rejected_adapter)
            self.assertEqual(failed["state"], "failed")
            self.assertIn("calendar refused ticket", failed["last_error"])

            wrong_key = "00" * 32
            adapter = TransparencyLogAnchorAdapter(
                ReplayTransport.from_file(TL_FIXTURE), TL_ENDPOINT
            )
            store2 = AnchorLifecycleStore(Path(tmp) / "wrong-key.json", clock=_Clock())
            created2 = store2.submit(adapter, TL_ANCHOR)
            failed2 = store2.poll(created2["id"], adapter, log_pubkey=wrong_key)
            self.assertEqual(failed2["state"], "failed")
            self.assertIsNone(failed2["proof"])
            self.assertIn("anchor proof refused", failed2["last_error"])

    def test_unknown_record_and_store_corruption_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "anchors.json"
            store = AnchorLifecycleStore(path, clock=_Clock())
            adapter = _ScriptedAdapter(TIMESTAMP_SCHEME)
            with self.assertRaises(AnchorStoreError):
                store.poll("missing", adapter)
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(AnchorStoreError):
                AnchorLifecycleStore(path)
            path.write_text(json.dumps({"schema": "wrong", "records": {}}), encoding="utf-8")
            with self.assertRaises(AnchorStoreError):
                AnchorLifecycleStore(path)


class TestExternalCli(unittest.TestCase):
    def test_submit_poll_verify_and_list_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            store_path = directory / "anchors.json"
            out = io.StringIO()
            with redirect_stdout(out):
                code = external_main(
                    [
                        "submit",
                        "--store", str(store_path),
                        "--scheme", TIMESTAMP_SCHEME,
                        "--endpoint", TS_ENDPOINT,
                        "--fixture", str(TS_FIXTURE),
                        "--anchor-hash", TS_ANCHOR,
                    ]
                )
            self.assertEqual(code, 0)
            record = json.loads(out.getvalue())
            self.assertEqual(record["state"], "submitted")
            record_id = record["id"]

            out = io.StringIO()
            with redirect_stdout(out):
                code = external_main(
                    [
                        "poll",
                        "--store", str(store_path),
                        "--record-id", record_id,
                        "--endpoint", TS_ENDPOINT,
                        "--fixture", str(TS_FIXTURE),
                    ]
                )
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.getvalue())["state"], "submitted")

            out = io.StringIO()
            with redirect_stdout(out):
                code = external_main(
                    [
                        "poll",
                        "--store", str(store_path),
                        "--record-id", record_id,
                        "--endpoint", TS_ENDPOINT,
                        "--fixture", str(TS_COMPLETE_FIXTURE),
                    ]
                )
            self.assertEqual(code, 0)
            complete = json.loads(out.getvalue())
            self.assertEqual(complete["state"], "complete")

            proof_path = directory / "proof.json"
            proof_path.write_text(json.dumps(complete["proof"]), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = external_main(
                    [
                        "verify",
                        "--proof", str(proof_path),
                        "--anchor-hash", TS_ANCHOR,
                    ]
                )
            self.assertEqual(code, 0)
            self.assertIn("verified: timestamp-v1", out.getvalue())

            tampered = copy.deepcopy(complete["proof"])
            tampered["anchor_hash"] = "ee" * 32
            proof_path.write_text(json.dumps(tampered), encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                code = external_main(
                    [
                        "verify",
                        "--proof", str(proof_path),
                        "--anchor-hash", TS_ANCHOR,
                    ]
                )
            self.assertEqual(code, 3)
            self.assertIn("anchor refused", err.getvalue())

            out = io.StringIO()
            with redirect_stdout(out):
                code = external_main(["list", "--store", str(store_path)])
            self.assertEqual(code, 0)
            listed = json.loads(out.getvalue())
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["state"], "complete")

    def test_cli_transparency_with_pinned_key_and_missing_input(self):
        fixture = _load_fixture(TL_FIXTURE)
        pubkey = fixture["trusted_log_keys"]["log.fixture.invalid"]
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            store_path = directory / "anchors.json"
            out = io.StringIO()
            with redirect_stdout(out):
                code = external_main(
                    [
                        "submit",
                        "--store", str(store_path),
                        "--scheme", TRANSPARENCY_LOG_SCHEME,
                        "--endpoint", TL_ENDPOINT,
                        "--fixture", str(TL_FIXTURE),
                        "--anchor-hash", TL_ANCHOR,
                    ]
                )
            self.assertEqual(code, 0)
            record = json.loads(out.getvalue())
            out = io.StringIO()
            with redirect_stdout(out):
                code = external_main(
                    [
                        "poll",
                        "--store", str(store_path),
                        "--record-id", record["id"],
                        "--endpoint", TL_ENDPOINT,
                        "--fixture", str(TL_FIXTURE),
                        "--log-pubkey", pubkey,
                    ]
                )
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.getvalue())["state"], "complete")

            err = io.StringIO()
            with redirect_stderr(err):
                code = external_main(
                    [
                        "verify",
                        "--proof", str(directory / "missing.json"),
                        "--anchor-hash", TL_ANCHOR,
                    ]
                )
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
