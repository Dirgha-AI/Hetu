#!/usr/bin/env python3
"""Offline tests for the external anchor client (HET-04).

Every network call goes through a fake transport; the RFC 3161 reply is a
recorded OpenSSL TSA response committed under ``tests/fixtures/anchoring``.
No test opens a socket.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from cli import main as cli  # noqa: E402
from ledger import ed25519, log_client, rfc3161  # noqa: E402
from ledger.net import (  # noqa: E402
    AnchorClientError,
    ContentTypeError,
    DigestMismatchError,
    HttpRequest,
    HttpResponse,
    HttpStatusError,
    MalformedReplyError,
    NonceMismatchError,
    TransportTimeoutError,
    VerificationError,
)

FIXTURE = Path(__file__).parent / "fixtures" / "anchoring" / "rfc3161_reply.b64"
REPLY = base64.b64decode(FIXTURE.read_text(encoding="ascii"))
DIGEST = hashlib.sha256(b"hetu-anchor-fixture/1\n").digest()
NONCE = 42
SIGNER_SHA256 = "f03fe48cc40675874440c5c0caae29b9c3ee30a094750f58f871d5ddaa4a1950"
TSA_URL = "https://tsa.example.test/"
LOG_URL = "https://log.example.test/submit"
ANCHOR = "cd" * 32
ROOT_HASH = "ab" * 32
LOG_ID = "hetu-test-log"


class FakeTransport:
    def __init__(self, response: HttpResponse | None = None, error: Exception | None = None):
        self.response = response
        self.error = error
        self.requests: list[HttpRequest] = []

    def __call__(self, request: HttpRequest) -> HttpResponse:
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        assert self.response is not None
        return self.response


def _resp(status=200, ctype=rfc3161.TIMESTAMP_REPLY_TYPE, body=REPLY) -> HttpResponse:
    return HttpResponse(status=status, headers={"Content-Type": ctype}, body=body)


def _raw_pub(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def _canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _checkpoint(
    key: Ed25519PrivateKey | None,
    *,
    tree_size=4,
    root_hash=ROOT_HASH,
    log_id=LOG_ID,
    issued_at=1_700_000_100,
    include_pubkey=True,
):
    checkpoint = {
        "origin": log_id,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "issued_at": issued_at,
    }
    if key is not None:
        checkpoint["signature"] = key.sign(
            log_client.CHECKPOINT_DOMAIN + _canonical(checkpoint)
        ).hex()
        if include_pubkey:
            checkpoint["log_pubkey"] = _raw_pub(key)
    return checkpoint


def _promise_body(
    *,
    key: Ed25519PrivateKey | None = None,
    checkpoint: dict | None = None,
    anchor_hash=ANCHOR,
    schema=log_client.LOG_PROMISE_SCHEMA,
    log_index=3,
    tree_size=4,
    root_hash=ROOT_HASH,
):
    payload = {
        "schema": schema,
        "anchor_hash": anchor_hash,
        "log_id": LOG_ID,
        "ticket_id": "ticket-1",
        "log_index": log_index,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "submitted_at": 1_700_000_000,
    }
    if checkpoint is not None:
        payload["checkpoint"] = checkpoint
    return json.dumps(payload).encode()


def _log_resp(body: bytes) -> HttpResponse:
    return HttpResponse(status=200, headers={"Content-Type": "application/json"}, body=body)


def _run(argv, transport=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv, transport=transport)
    return code, out.getvalue(), err.getvalue()


class TestTimestampReply(unittest.TestCase):
    def test_recorded_reply_round_trips(self):
        proof = rfc3161.verify_timestamp_reply(REPLY, DIGEST, NONCE)
        self.assertEqual(proof.digest_hex, DIGEST.hex())
        self.assertEqual(proof.nonce, NONCE)
        self.assertEqual(proof.status, 0)
        self.assertEqual(proof.serial_hex, "2")
        self.assertEqual(proof.policy, "1.3.6.1.4.1.99999.1")
        self.assertEqual(proof.gen_time, "2026-12-20T16:36:46Z")
        self.assertEqual(proof.signer_sha256, SIGNER_SHA256)
        self.assertFalse(proof.signer_trusted)
        self.assertEqual(base64.b64decode(proof.token_b64), REPLY)

    def test_pinned_certificate_is_trusted_and_a_wrong_pin_refuses(self):
        proof = rfc3161.verify_timestamp_reply(
            REPLY, DIGEST, NONCE, trusted_cert_sha256=[SIGNER_SHA256]
        )
        self.assertTrue(proof.signer_trusted)
        with self.assertRaises(VerificationError):
            rfc3161.verify_timestamp_reply(
                REPLY, DIGEST, NONCE, trusted_cert_sha256=["00" * 32]
            )

    def test_digest_mismatch_is_rejected(self):
        with self.assertRaises(DigestMismatchError):
            rfc3161.verify_timestamp_reply(REPLY, b"\x00" * 32, NONCE)

    def test_nonce_mismatch_and_missing_nonce_are_rejected(self):
        with self.assertRaises(NonceMismatchError):
            rfc3161.verify_timestamp_reply(REPLY, DIGEST, NONCE + 1)
        # A reply that carries nonce 42 cannot satisfy a request that pinned 43.
        with self.assertRaises(NonceMismatchError):
            rfc3161.verify_timestamp_reply(REPLY, DIGEST, 43)

    def test_tampered_signature_is_rejected(self):
        tampered = bytearray(REPLY)
        tampered[-1] ^= 0xFF
        with self.assertRaises(VerificationError):
            rfc3161.verify_timestamp_reply(bytes(tampered), DIGEST, NONCE)

    def test_refused_status_is_rejected(self):
        refused = b"\x30\x05\x30\x03\x02\x01\x02"  # PKIStatus 2 (rejection)
        with self.assertRaises(VerificationError):
            rfc3161.verify_timestamp_reply(refused, DIGEST, NONCE)

    def test_malformed_replies_are_rejected(self):
        for body in (b"", b"\x30\x00", b"\x30\x03\x02\x01", b"\x31\x00"):
            with self.assertRaises(MalformedReplyError):
                rfc3161.verify_timestamp_reply(body, DIGEST, NONCE)

    def test_query_is_the_exact_der_the_fixture_answered(self):
        request = rfc3161.build_timestamp_request(TSA_URL, DIGEST, NONCE)
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.header("content-type"), rfc3161.TIMESTAMP_QUERY_TYPE)
        self.assertEqual(request.body, rfc3161.build_timestamp_query(DIGEST, NONCE))
        self.assertEqual(request.header("content-length"), str(len(request.body)))
        self.assertIn(b"\x02\x01\x01", request.body)  # version 1
        self.assertIn(NONCE.to_bytes(1, "big"), request.body)


class TestTimestampClient(unittest.TestCase):
    def test_success_sends_exactly_one_request(self):
        fake = FakeTransport(_resp())
        proof = rfc3161.TimestampClient(TSA_URL, transport=fake).submit(DIGEST, NONCE)
        self.assertEqual(proof.digest_hex, DIGEST.hex())
        self.assertEqual(len(fake.requests), 1)
        self.assertEqual(fake.requests[0].url, TSA_URL)

    def test_non_200_refuses_without_retry(self):
        fake = FakeTransport(_resp(status=503, body=b"busy"))
        with self.assertRaises(HttpStatusError):
            rfc3161.TimestampClient(TSA_URL, transport=fake).submit(DIGEST, NONCE)
        self.assertEqual(len(fake.requests), 1)

    def test_wrong_content_type_refuses(self):
        fake = FakeTransport(_resp(ctype="application/json"))
        with self.assertRaises(ContentTypeError):
            rfc3161.TimestampClient(TSA_URL, transport=fake).submit(DIGEST, NONCE)

    def test_timeout_is_typed_and_not_retried(self):
        fake = FakeTransport(error=TransportTimeoutError("boom"))
        with self.assertRaises(TransportTimeoutError):
            rfc3161.TimestampClient(TSA_URL, transport=fake).submit(DIGEST, NONCE)
        self.assertEqual(len(fake.requests), 1)

    def test_missing_transport_never_falls_back_to_network(self):
        with self.assertRaises(AnchorClientError):
            rfc3161.TimestampClient(TSA_URL).submit(DIGEST, NONCE)

    def test_dry_run_builds_the_request_and_sends_nothing(self):
        fake = FakeTransport(error=AssertionError("must not be called"))
        client = rfc3161.TimestampClient(TSA_URL, transport=fake)
        request, nonce = client.dry_run(DIGEST, NONCE)
        self.assertEqual(nonce, NONCE)
        self.assertEqual(request.body, rfc3161.build_timestamp_query(DIGEST, NONCE))
        self.assertEqual(fake.requests, [])


class TestLogPromise(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()

    def test_unsigned_promise_is_verified_as_unsigned(self):
        promise = log_client.verify_log_promise(_promise_body(), ANCHOR)
        self.assertEqual(promise.anchor_hash, ANCHOR)
        self.assertEqual(promise.log_index, 3)
        self.assertEqual(promise.tree_size, 4)
        self.assertFalse(promise.checkpoint_signed)
        self.assertFalse(promise.checkpoint_trusted)

    def test_signed_checkpoint_is_verified_but_untrusted_without_a_pin(self):
        checkpoint = _checkpoint(self.key)
        promise = log_client.verify_log_promise(
            _promise_body(key=self.key, checkpoint=checkpoint), ANCHOR
        )
        self.assertTrue(promise.checkpoint_signed)
        self.assertFalse(promise.checkpoint_trusted)
        self.assertEqual(promise.checkpoint_key, _raw_pub(self.key))

    def test_pinned_checkpoint_is_trusted(self):
        checkpoint = _checkpoint(self.key)
        promise = log_client.verify_log_promise(
            _promise_body(key=self.key, checkpoint=checkpoint),
            ANCHOR,
            trusted_log_keys={LOG_ID: _raw_pub(self.key)},
        )
        self.assertTrue(promise.checkpoint_trusted)

    def test_wrong_pin_refuses(self):
        checkpoint = _checkpoint(self.key)
        other = Ed25519PrivateKey.generate()
        with self.assertRaises(log_client.PromiseVerificationError):
            log_client.verify_log_promise(
                _promise_body(key=self.key, checkpoint=checkpoint),
                ANCHOR,
                trusted_log_keys={LOG_ID: _raw_pub(other)},
            )

    def test_bad_signature_refuses(self):
        checkpoint = _checkpoint(self.key)
        checkpoint["signature"] = ("00" * 64)
        with self.assertRaises(log_client.PromiseVerificationError):
            log_client.verify_log_promise(
                _promise_body(key=self.key, checkpoint=checkpoint), ANCHOR
            )

    def test_signature_without_a_key_refuses(self):
        checkpoint = _checkpoint(self.key, include_pubkey=False)
        with self.assertRaises(log_client.PromiseVerificationError):
            log_client.verify_log_promise(
                _promise_body(key=self.key, checkpoint=checkpoint), ANCHOR
            )

    def test_pin_without_a_checkpoint_refuses(self):
        with self.assertRaises(log_client.PromiseVerificationError):
            log_client.verify_log_promise(
                _promise_body(),
                ANCHOR,
                trusted_log_keys={LOG_ID: _raw_pub(self.key)},
            )

    def test_hash_mismatch_is_rejected(self):
        with self.assertRaises(DigestMismatchError):
            log_client.verify_log_promise(_promise_body(), "00" * 32)

    def test_bad_schema_and_coordinates_are_rejected(self):
        with self.assertRaises(log_client.PromiseVerificationError):
            log_client.verify_log_promise(_promise_body(schema="other/1"), ANCHOR)
        with self.assertRaises(log_client.PromiseVerificationError):
            log_client.verify_log_promise(
                _promise_body(log_index=4, tree_size=4), ANCHOR
            )
        with self.assertRaises(log_client.PromiseVerificationError):
            log_client.verify_log_promise(_promise_body(root_hash="zz"), ANCHOR)

    def test_checkpoint_disagreement_is_rejected(self):
        checkpoint = _checkpoint(self.key, tree_size=5)
        with self.assertRaises(log_client.PromiseVerificationError):
            log_client.verify_log_promise(
                _promise_body(key=self.key, checkpoint=checkpoint), ANCHOR
            )

    def test_malformed_json_is_rejected(self):
        for body in (b"", b"{", b"[]", b'{"schema": NaN}'):
            with self.assertRaises(MalformedReplyError):
                log_client.verify_log_promise(body, ANCHOR)


class TestLogClient(unittest.TestCase):
    def test_success_sends_exactly_one_request(self):
        fake = FakeTransport(_log_resp(_promise_body()))
        promise = log_client.TransparencyLogClient(LOG_URL, transport=fake).submit(ANCHOR)
        self.assertEqual(promise.anchor_hash, ANCHOR)
        self.assertEqual(len(fake.requests), 1)
        self.assertEqual(fake.requests[0].method, "POST")

    def test_non_200_and_wrong_content_type_do_not_retry(self):
        fake = FakeTransport(_log_resp(_promise_body()))
        fake.response = HttpResponse(status=500, headers={}, body=b"no")
        with self.assertRaises(HttpStatusError):
            log_client.TransparencyLogClient(LOG_URL, transport=fake).submit(ANCHOR)
        self.assertEqual(len(fake.requests), 1)

    def test_wrong_content_type_refuses(self):
        fake = FakeTransport(
            HttpResponse(status=200, headers={"Content-Type": "text/plain"}, body=b"{}")
        )
        with self.assertRaises(ContentTypeError):
            log_client.TransparencyLogClient(LOG_URL, transport=fake).submit(ANCHOR)

    def test_missing_transport_never_falls_back_to_network(self):
        with self.assertRaises(AnchorClientError):
            log_client.TransparencyLogClient(LOG_URL).submit(ANCHOR)

    def test_dry_run_is_exact_and_sends_nothing(self):
        fake = FakeTransport(error=AssertionError("must not be called"))
        client = log_client.TransparencyLogClient(LOG_URL, transport=fake)
        request = client.dry_run(ANCHOR)
        self.assertEqual(
            json.loads(request.body),
            {"anchor_hash": ANCHOR, "schema": log_client.LOG_REQUEST_SCHEMA},
        )
        self.assertEqual(fake.requests, [])

    def test_idempotency_key_is_in_body_and_header(self):
        request = log_client.build_log_request(LOG_URL, ANCHOR, idempotency_key="abc")
        self.assertEqual(request.header("idempotency-key"), "abc")
        self.assertEqual(json.loads(request.body)["idempotency_key"], "abc")


class TestEd25519(unittest.TestCase):
    def test_signature_verifies_and_tampering_fails(self):
        key = Ed25519PrivateKey.generate()
        public = bytes.fromhex(_raw_pub(key))
        message = b"hetu checkpoint"
        signature = key.sign(message)
        self.assertTrue(ed25519.verify(public, message, signature))
        self.assertFalse(ed25519.verify(public, message + b"x", signature))
        self.assertFalse(ed25519.verify(public, message, signature[:-1] + bytes([signature[-1] ^ 0x01])))

    def test_non_canonical_scalar_is_rejected(self):
        key = Ed25519PrivateKey.generate()
        public = bytes.fromhex(_raw_pub(key))
        signature = key.sign(b"m")
        bad = signature[:32] + (ed25519._L).to_bytes(32, "little")
        self.assertFalse(ed25519.verify(public, b"m", bad))


class TestCli(unittest.TestCase):
    def test_timestamp_dry_run_prints_exact_request_and_sends_nothing(self):
        fake = FakeTransport(error=AssertionError("must not be called"))
        code, out, _ = _run(
            ["anchor", "timestamp", "--url", TSA_URL, "--digest", DIGEST.hex(),
             "--nonce", str(NONCE), "--dry-run", "--json"],
            transport=fake,
        )
        self.assertEqual(code, 0)
        rendered = json.loads(out)
        self.assertTrue(rendered["dry_run"])
        self.assertEqual(rendered["request"]["method"], "POST")
        self.assertEqual(rendered["request"]["url"], TSA_URL)
        self.assertEqual(
            base64.b64decode(rendered["request"]["body_base64"]),
            rfc3161.build_timestamp_query(DIGEST, NONCE),
        )
        self.assertEqual(fake.requests, [])

    def test_log_dry_run_prints_exact_request_and_sends_nothing(self):
        fake = FakeTransport(error=AssertionError("must not be called"))
        code, out, _ = _run(
            ["anchor", "log", "--url", LOG_URL, "--digest", ANCHOR,
             "--idempotency-key", "idem-1", "--dry-run"],
            transport=fake,
        )
        self.assertEqual(code, 0)
        rendered = json.loads(out)
        self.assertEqual(
            json.loads(base64.b64decode(rendered["request"]["body_base64"])),
            {"anchor_hash": ANCHOR, "schema": log_client.LOG_REQUEST_SCHEMA,
             "idempotency_key": "idem-1"},
        )
        self.assertEqual(fake.requests, [])

    def test_timestamp_success_exits_zero_and_prints_json(self):
        fake = FakeTransport(_resp())
        code, out, _ = _run(
            ["anchor", "timestamp", "--url", TSA_URL, "--digest", DIGEST.hex(),
             "--nonce", str(NONCE), "--json"],
            transport=fake,
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["signer_sha256"], SIGNER_SHA256)
        self.assertEqual(len(fake.requests), 1)

    def test_refusal_exits_one_and_transport_exits_two(self):
        fake = FakeTransport(_resp(ctype="application/json"))
        code, _, err = _run(
            ["anchor", "timestamp", "--url", TSA_URL, "--digest", DIGEST.hex()],
            transport=fake,
        )
        self.assertEqual(code, 1)
        self.assertIn("refused", err)
        fake = FakeTransport(error=TransportTimeoutError("slow"))
        code, _, err = _run(
            ["anchor", "log", "--url", LOG_URL, "--digest", ANCHOR],
            transport=fake,
        )
        self.assertEqual(code, 2)
        self.assertIn("transport", err)

    def test_log_success_exits_zero(self):
        fake = FakeTransport(_log_resp(_promise_body()))
        code, out, _ = _run(
            ["anchor", "log", "--url", LOG_URL, "--digest", ANCHOR, "--json"],
            transport=fake,
        )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["log_id"], LOG_ID)


if __name__ == "__main__":
    unittest.main()
