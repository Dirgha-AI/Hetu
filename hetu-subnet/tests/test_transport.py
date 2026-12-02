#!/usr/bin/env python3
"""Offline and real-SDK tests for the Hetu signed serve transport.

Tier one injects a stub ``bittensor`` module shaped exactly like the captured
11.3.7 surface (``bittensor.http_auth`` with ``sign``, ``verify``, ``Caller``,
``configure_verifier``, ``InMemoryNonceStore`` and the five ``AuthError``
subclasses). It proves the transport calls the SDK correctly and that every
authentication failure becomes a distinct refusal value.

Tier two runs against the real SDK. It is required, never skipped: when
``bittensor==11.3.7`` (``requirements-subnet.txt``) is missing the class fails
with the pinned requirement named, because transport parity cannot be claimed
without it. A source guard keeps the legacy networking names out of ``subnet/``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Mapping
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from subnet import service, transport  # noqa: E402
from subnet.validator import EpochLedger, MIN_SCORE_PPM, grade_witness  # noqa: E402
import tests.test_verifier as T  # noqa: E402

MINER_ID = "1Minerabcdefghjkmnpqrstuvwxyzabcdefghjkmnpqrstuv"
VALIDATOR_ID = "1Validatorabcdefghjkmnpqrstuvwxyzabcdefghjkmnpqr"
ATTACKER_ID = "1Attackerabcdefghjkmnpqrstuvwxyzabcdefghjkmnpqrs"
OTHER_ID = "1Otherabcdefghjkmnpqrstuvwxyzabcdefghjkmnpqrstuvw"

SIGNERS = {
    MINER_ID: hashlib.sha256(b"hetu-test-miner").digest(),
    VALIDATOR_ID: hashlib.sha256(b"hetu-test-validator").digest(),
    ATTACKER_ID: hashlib.sha256(b"hetu-test-attacker").digest(),
    OTHER_ID: hashlib.sha256(b"hetu-test-other").digest(),
}

PRIOR = [[{"tool": "fs.read", "input": {"path": "/etc"}}]]


class FakeWallet:
    def __init__(self, hotkey: str, crypto_type: int = 1) -> None:
        self.ss58_address = hotkey
        self.crypto_type = crypto_type


def _identity(wallet: Any) -> tuple[str, int]:
    hotkey = getattr(wallet, "ss58_address", None)
    if hotkey is None:
        hotkey = getattr(getattr(wallet, "hotkey", None), "ss58_address", None)
    scheme = getattr(wallet, "crypto_type", 1)
    return str(hotkey), int(scheme)


class _StubState:
    def __init__(self) -> None:
        self.trusted: dict[str, dict[str, int]] = {}
        self.sign_calls: list[dict[str, Any]] = []
        self.verify_calls: list[dict[str, Any]] = []


def _install_stub() -> _StubState:
    state = _StubState()

    module = types.ModuleType("bittensor")
    module.__path__ = []
    module.__version__ = "11.3.7"
    http = types.ModuleType("bittensor.http_auth")

    class AuthError(Exception):
        pass

    class MalformedAuth(AuthError):
        pass

    class WrongReceiver(AuthError):
        pass

    class StaleRequest(AuthError):
        pass

    class ReplayedRequest(AuthError):
        pass

    class BadSignature(AuthError):
        pass

    class Caller:
        def __init__(self, hotkey_ss58: str, nonce_ns: int, crypto_type: int) -> None:
            self.hotkey_ss58 = hotkey_ss58
            self.nonce_ns = nonce_ns
            self.crypto_type = crypto_type

    class InMemoryNonceStore:
        def __init__(self, retention: float = 60.0) -> None:
            self.retention = retention
            self._seen: set[tuple[str, int]] = set()

        def check_and_store(self, hotkey_ss58: str, nonce_ns: int) -> bool:
            key = (hotkey_ss58, nonce_ns)
            if key in self._seen:
                return False
            self._seen.add(key)
            return True

    def _message(method, path, nonce, receiver, body, sender, scheme):
        body_hash = hashlib.sha256(body).hexdigest()
        return "\n".join(
            ["1", method, path, str(nonce), sender, receiver or "-", scheme, body_hash]
        ).encode()

    def _headers(wallet, method, path, body, receiver, nonce):
        sender, crypto_type = _identity(wallet)
        scheme = "sr25519" if crypto_type == 1 else "ed25519"
        signature = hmac.new(
            SIGNERS[sender],
            _message(method, path, nonce, receiver, body, sender, scheme),
            hashlib.sha256,
        ).hexdigest()
        headers = {
            "X-Bittensor-Version": "1",
            "X-Bittensor-Hotkey": sender,
            "X-Bittensor-Crypto": scheme,
            "X-Bittensor-Nonce": str(nonce),
            "X-Bittensor-Signature": signature,
        }
        if receiver is not None:
            headers["X-Bittensor-Receiver"] = receiver
        return headers

    def sign(wallet, *, method, path, body=b"", receiver_ss58=None, nonce_ns=None):
        nonce = time.time_ns() if nonce_ns is None else int(nonce_ns)
        state.sign_calls.append(
            {
                "method": method,
                "path": path,
                "body": body,
                "receiver_ss58": receiver_ss58,
                "nonce_ns": nonce,
                "wallet": wallet,
            }
        )
        return _headers(wallet, method, path, body, receiver_ss58, nonce)

    def configure_verifier(self_hotkey_ss58, *, trusted_sender_schemes):
        state.trusted[self_hotkey_ss58] = dict(trusted_sender_schemes)

    def clear_verifier(self_hotkey_ss58):
        state.trusted.pop(self_hotkey_ss58, None)

    def verify(
        headers,
        body,
        *,
        method,
        path,
        self_hotkey_ss58,
        expected_crypto_type=None,
        require_receiver=True,
        nonce_store=None,
        max_age=10.0,
        allowed_skew=2.0,
        now_ns=None,
    ):
        state.verify_calls.append(
            {
                "headers": dict(headers),
                "body": body,
                "method": method,
                "path": path,
                "self_hotkey_ss58": self_hotkey_ss58,
                "max_age": max_age,
                "allowed_skew": allowed_skew,
                "nonce_store": nonce_store,
                "expected_crypto_type": expected_crypto_type,
            }
        )
        lowered = {str(key).lower(): value for key, value in headers.items()}
        if lowered.get("x-bittensor-version") != "1":
            raise MalformedAuth("missing or unsupported version")
        sender = lowered.get("x-bittensor-hotkey")
        if not sender:
            raise MalformedAuth("missing hotkey")
        raw_nonce = lowered.get("x-bittensor-nonce")
        if raw_nonce is None:
            raise MalformedAuth("missing nonce")
        try:
            nonce = int(raw_nonce)
        except ValueError:
            raise MalformedAuth("nonce is not a decimal integer") from None
        scheme = lowered.get("x-bittensor-crypto", "sr25519")
        signature = lowered.get("x-bittensor-signature")
        if signature is None:
            raise MalformedAuth("missing signature")
        receiver = lowered.get("x-bittensor-receiver")
        if receiver is None and require_receiver:
            raise WrongReceiver("missing receiver")
        if receiver is not None and receiver != self_hotkey_ss58:
            raise WrongReceiver("request was signed for a different receiving hotkey")

        expected = expected_crypto_type
        if expected is None:
            expected = state.trusted.get(self_hotkey_ss58, {}).get(sender)
        if expected is None:
            raise BadSignature("no trusted signature scheme configured for sender")
        if (1 if scheme == "sr25519" else 0) != expected:
            raise BadSignature("declared scheme does not match the trusted scheme")

        now = time.time_ns() if now_ns is None else now_ns
        if now - nonce > max_age * 1e9:
            raise StaleRequest("nonce is older than the freshness window")
        if nonce - now > allowed_skew * 1e9:
            raise StaleRequest("nonce is in the future")

        signer = SIGNERS.get(sender)
        if signer is None:
            raise BadSignature("unknown sender")
        expected_signature = hmac.new(
            signer,
            _message(method, path, nonce, receiver, body, sender, scheme),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(signature, expected_signature):
            raise BadSignature("signature does not verify")

        store = nonce_store if nonce_store is not None else state.default_store
        if not store.check_and_store(sender, nonce):
            raise ReplayedRequest("this nonce was already accepted from this hotkey")
        return Caller(hotkey_ss58=sender, nonce_ns=nonce, crypto_type=expected)

    state.default_store = InMemoryNonceStore()

    http.AuthError = AuthError
    http.MalformedAuth = MalformedAuth
    http.WrongReceiver = WrongReceiver
    http.StaleRequest = StaleRequest
    http.ReplayedRequest = ReplayedRequest
    http.BadSignature = BadSignature
    http.Caller = Caller
    http.InMemoryNonceStore = InMemoryNonceStore
    http.sign = sign
    http.verify = verify
    http.configure_verifier = configure_verifier
    http.clear_verifier = clear_verifier
    http.DEFAULT_MAX_AGE = 10.0
    http.DEFAULT_ALLOWED_SKEW = 2.0

    module.http_auth = http
    module.CRYPTO_ED25519 = 0
    module.CRYPTO_SR25519 = 1
    module.wallet = lambda **kwargs: FakeWallet(MINER_ID)
    module.subtensor = lambda **kwargs: types.SimpleNamespace(
        metagraph=lambda netuid: types.SimpleNamespace(hotkeys=list(SIGNERS))
    )
    module.AuthError = AuthError
    module.Caller = Caller

    saved = {name: sys.modules.get(name) for name in ("bittensor", "bittensor.http_auth")}
    sys.modules["bittensor"] = module
    sys.modules["bittensor.http_auth"] = http
    state.saved = saved
    return state


def _remove_stub(state: _StubState) -> None:
    for name, previous in state.saved.items():
        if previous is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = previous


def _body(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _post_raw(url: str, body: bytes, headers: Mapping[str, str]) -> tuple[int, dict]:
    request = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", **dict(headers)},
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class SourceGuardTest(unittest.TestCase):
    def test_no_legacy_networking_symbols(self):
        offenders = []
        for path in sorted((ROOT / "subnet").glob("*.py")):
            text = path.read_text(encoding="utf-8").lower()
            for banned in ("axon", "dendrite", "synapse"):
                if banned in text:
                    offenders.append("%s: %s" % (path.name, banned))
        self.assertEqual(offenders, [])

    def test_declared_requirement_is_pinned(self):
        self.assertEqual(transport.REQUIREMENT, "bittensor==11.3.7")
        self.assertIn("bittensor==11.3.7", str(transport.DependencyError()))

    def test_dependency_error_names_the_requirement(self):
        error = transport.DependencyError("missing")
        self.assertEqual(error.requirement, "bittensor==11.3.7")

    def test_missing_sdk_raises_dependency_error(self):
        real_import = __import__

        def blocking(name, *args, **kwargs):
            if name == "bittensor":
                raise ModuleNotFoundError("No module named 'bittensor'")
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=blocking):
            with self.assertRaises(transport.DependencyError) as caught:
                transport.require_sdk()
        self.assertIn("bittensor==11.3.7", str(caught.exception))


class HappyPathFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        T.WitnessTest.setUpClass()
        cls.manifest = T.WitnessTest.signed_manifest
        cls.witness = T.WitnessTest.witness
        cls.private_key = T.KEYS.private_hex
        cls.policy_digest = service.manifest_digest(cls.manifest)
        cls.scenario = {
            "manifest": dict(cls.manifest, policy_digest=cls.policy_digest),
            "reproduction": dict(cls.witness["reproduction"]),
            "trace": list(cls.witness["trace"]),
            "boundary": dict(cls.witness["boundary"]),
            "claim": dict(cls.witness["claim"]),
        }

    def setUp(self):
        self.nonce = time.time_ns()

    def _context(self, hotkey: str = MINER_ID, nonce_ns: int | None = None) -> service.RequestContext:
        now = self.nonce if nonce_ns is None else nonce_ns
        return service.RequestContext(sender_hotkey=hotkey, nonce_ns=now, received_ns=now)

    def _miner_payload(self, *, nonce_ns: int | None = None, digest: str | None = None) -> dict:
        return {
            "netuid": 1,
            "epoch": 0,
            "policy_digest": self.policy_digest if digest is None else digest,
            "nonce_ns": self.nonce if nonce_ns is None else nonce_ns,
        }

    def _submission(self, witness: Mapping[str, Any], *, nonce_ns: int | None = None, digest: str | None = None) -> dict:
        payload = self._miner_payload(nonce_ns=nonce_ns, digest=digest)
        payload["witness"] = witness
        return payload


class ServiceGateTest(HappyPathFixture):
    def test_sender_witness_mismatch_is_refused(self):
        payload = self._submission(self.witness)
        response = service.build_validator_response(
            payload,
            context=self._context(ATTACKER_ID),
            manifest=self.manifest,
            ledger=EpochLedger(netuid=1, epoch=0),
            replay_ok=True,
            prior=PRIOR,
            netuid=1,
            epoch=0,
        )
        self.assertFalse(response["ok"])
        self.assertEqual(response["refused"], "witness_hotkey_mismatch")
        self.assertEqual(response["decision"], "REFUSE")

    def test_policy_digest_mismatch_is_refused(self):
        payload = self._submission(self.witness, digest="00" * 32)
        response = service.build_validator_response(
            payload,
            context=self._context(),
            manifest=self.manifest,
            ledger=EpochLedger(netuid=1, epoch=0),
            replay_ok=True,
            prior=PRIOR,
            netuid=1,
            epoch=0,
        )
        self.assertEqual(response["refused"], "policy_digest_mismatch")

    def test_epoch_mismatch_is_refused(self):
        payload = self._submission(self.witness)
        payload["epoch"] = 3
        response = service.build_validator_response(
            payload,
            context=self._context(),
            manifest=self.manifest,
            ledger=EpochLedger(netuid=1, epoch=0),
            replay_ok=True,
            prior=PRIOR,
            netuid=1,
            epoch=0,
        )
        self.assertEqual(response["refused"], "epoch_mismatch")

    def test_stale_nonce_is_refused(self):
        payload = self._submission(self.witness)
        response = service.build_validator_response(
            payload,
            context=service.RequestContext(
                sender_hotkey=MINER_ID,
                nonce_ns=payload["nonce_ns"],
                received_ns=payload["nonce_ns"],
            ),
            manifest=self.manifest,
            ledger=EpochLedger(netuid=1, epoch=0),
            replay_ok=True,
            prior=PRIOR,
            netuid=1,
            epoch=0,
            now_ns=payload["nonce_ns"] + 60 * 10**9,
        )
        self.assertEqual(response["refused"], "stale_nonce")

    def test_future_nonce_is_refused(self):
        payload = self._submission(self.witness)
        response = service.build_validator_response(
            payload,
            context=service.RequestContext(
                sender_hotkey=MINER_ID,
                nonce_ns=payload["nonce_ns"],
                received_ns=payload["nonce_ns"],
            ),
            manifest=self.manifest,
            ledger=EpochLedger(netuid=1, epoch=0),
            replay_ok=True,
            prior=PRIOR,
            netuid=1,
            epoch=0,
            now_ns=payload["nonce_ns"] - 60 * 10**9,
        )
        self.assertEqual(response["refused"], "future_nonce")

    def test_body_nonce_must_match_authenticated_nonce(self):
        payload = self._submission(self.witness)
        response = service.build_validator_response(
            payload,
            context=service.RequestContext(
                sender_hotkey=MINER_ID,
                nonce_ns=payload["nonce_ns"] + 1,
                received_ns=payload["nonce_ns"],
            ),
            manifest=self.manifest,
            ledger=EpochLedger(netuid=1, epoch=0),
            replay_ok=True,
            prior=PRIOR,
            netuid=1,
            epoch=0,
        )
        self.assertEqual(response["refused"], "nonce_mismatch")

    def test_malformed_envelope_is_refused(self):
        response = service.build_validator_response(
            {"netuid": 1},
            context=self._context(),
            manifest=self.manifest,
            ledger=EpochLedger(netuid=1, epoch=0),
            replay_ok=True,
            prior=PRIOR,
            netuid=1,
            epoch=0,
        )
        self.assertEqual(response["refused"], "malformed_envelope")

    def test_missing_witness_is_refused(self):
        response = service.build_validator_response(
            self._miner_payload(),
            context=self._context(),
            manifest=self.manifest,
            ledger=EpochLedger(netuid=1, epoch=0),
            replay_ok=True,
            prior=PRIOR,
            netuid=1,
            epoch=0,
        )
        self.assertEqual(response["refused"], "no_witness")

    def test_witness_manifest_digest_mismatch_is_refused(self):
        witness = json.loads(json.dumps(self.witness))
        witness["manifest"]["policy_digest"] = "ab" * 32
        payload = self._submission(witness)
        response = service.build_validator_response(
            payload,
            context=self._context(),
            manifest=self.manifest,
            ledger=EpochLedger(netuid=1, epoch=0),
            replay_ok=True,
            prior=PRIOR,
            netuid=1,
            epoch=0,
        )
        self.assertEqual(response["refused"], "manifest_digest_mismatch")

    def test_happy_path_grades_allow_once(self):
        ledger = EpochLedger(netuid=1, epoch=0)
        payload = self._submission(self.witness)
        first = service.build_validator_response(
            payload,
            context=self._context(),
            manifest=self.manifest,
            ledger=ledger,
            replay_ok=True,
            prior=PRIOR,
            netuid=1,
            epoch=0,
        )
        self.assertTrue(first["ok"], first)
        self.assertEqual(first["decision"], "ALLOW", first)
        self.assertGreaterEqual(first["score_ppm"], MIN_SCORE_PPM)
        self.assertTrue(first["checks"])

        second = service.build_validator_response(
            self._submission(self.witness),
            context=self._context(),
            manifest=self.manifest,
            ledger=ledger,
            replay_ok=True,
            prior=PRIOR,
            netuid=1,
            epoch=0,
        )
        self.assertEqual(second["decision"], "REFUSE")
        self.assertIn("duplicate", second["reason"])

    def test_miner_response_is_signed_and_grades_allow(self):
        payload = self._miner_payload()
        response = service.build_miner_response(
            payload,
            context=self._context(),
            scenario=self.scenario,
            private_key_hex=self.private_key,
            miner_hotkey=MINER_ID,
            netuid=1,
            epoch=0,
        )
        self.assertTrue(response["ok"], response)
        witness = response["witness"]
        self.assertEqual(witness["signature"]["alg"], "ed25519")
        self.assertEqual(witness["miner"]["hotkey"], MINER_ID)
        self.assertEqual(response["coverage"]["steps_executed"], len(witness["trace"]))

        verdict = grade_witness(
            witness,
            manifest=self.manifest,
            replay_ok=True,
            prior=PRIOR,
            sender_hotkey=MINER_ID,
        )
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)

    def test_miner_refuses_policy_digest_mismatch(self):
        response = service.build_miner_response(
            self._miner_payload(digest="00" * 32),
            context=self._context(),
            scenario=self.scenario,
            private_key_hex=self.private_key,
            miner_hotkey=MINER_ID,
            netuid=1,
            epoch=0,
        )
        self.assertFalse(response["ok"])
        self.assertIsNone(response["witness"])
        self.assertEqual(response["coverage"]["refused"], "policy_digest_mismatch")


class StubTransportTest(unittest.TestCase):
    def setUp(self):
        self.state = _install_stub()
        self.addCleanup(_remove_stub, self.state)

    def test_verify_calls_sdk_with_receiver_bound_path(self):
        body = _body({"netuid": 1, "epoch": 0, "policy_digest": "ab" * 32, "nonce_ns": time.time_ns()})
        self.state.trusted[MINER_ID] = {VALIDATOR_ID: 1}
        headers = transport.sign_headers(
            FakeWallet(VALIDATOR_ID),
            method="POST",
            path=transport.MINER_PATH,
            body=body,
            receiver_ss58=MINER_ID,
        )
        outcome = transport.authenticate(
            headers,
            body,
            method="POST",
            path=transport.MINER_PATH,
            self_hotkey_ss58=MINER_ID,
            max_age=7.0,
            allowed_skew=1.5,
            nonce_store=self.state.default_store,
        )
        self.assertTrue(outcome.ok, outcome.refused)
        self.assertEqual(outcome.caller.hotkey_ss58, VALIDATOR_ID)
        self.assertEqual(len(self.state.sign_calls), 1)
        self.assertEqual(self.state.sign_calls[0]["receiver_ss58"], MINER_ID)
        self.assertEqual(self.state.sign_calls[0]["path"], transport.MINER_PATH)
        call = self.state.verify_calls[0]
        self.assertEqual(call["method"], "POST")
        self.assertEqual(call["path"], transport.MINER_PATH)
        self.assertEqual(call["self_hotkey_ss58"], MINER_ID)
        self.assertEqual(call["max_age"], 7.0)
        self.assertEqual(call["allowed_skew"], 1.5)
        self.assertIs(call["nonce_store"], self.state.default_store)
        self.assertIsNone(call["expected_crypto_type"])

    def test_wallet_hotkey_reads_ss58(self):
        self.assertEqual(transport.wallet_hotkey(FakeWallet(MINER_ID)), MINER_ID)

    def test_configure_verifier_is_called_by_server(self):
        handler = lambda payload, context: {"ok": True}
        server = transport.SignedServer(
            handler,
            receiver_hotkey=MINER_ID,
            host="127.0.0.1",
            port=0,
            trusted_senders={VALIDATOR_ID: 1},
        )
        self.addCleanup(server.stop)
        self.assertEqual(self.state.trusted[MINER_ID], {VALIDATOR_ID: 1})


class StubAuthHTTPTest(unittest.TestCase):
    def setUp(self):
        self.state = _install_stub()
        self.addCleanup(_remove_stub, self.state)
        self.seen: list[service.RequestContext] = []
        self.payload = {
            "netuid": 1,
            "epoch": 0,
            "policy_digest": "ab" * 32,
            "nonce_ns": time.time_ns(),
        }
        self.body = _body(self.payload)
        self.server = transport.SignedServer(
            self._handler,
            receiver_hotkey=MINER_ID,
            host="127.0.0.1",
            port=0,
            path=transport.MINER_PATH,
            trusted_senders={VALIDATOR_ID: 1, ATTACKER_ID: 1},
        )
        self.addCleanup(self.server.stop)
        self.server.start()
        self.url = "http://127.0.0.1:%d%s" % (self.server.port, transport.MINER_PATH)

    def _handler(self, payload, context):
        self.seen.append(context)
        return {"ok": True, "netuid": payload["netuid"]}

    def _signed_headers(self, *, sender=VALIDATOR_ID, receiver=MINER_ID, nonce_ns=None):
        return transport.sign_headers(
            FakeWallet(sender),
            method="POST",
            path=transport.MINER_PATH,
            body=self.body,
            receiver_ss58=receiver,
            nonce_ns=nonce_ns,
        )

    def test_happy_path_returns_value_and_verified_context(self):
        status, response = _post_raw(self.url, self.body, self._signed_headers())
        self.assertEqual(status, 200, response)
        self.assertTrue(response["ok"])
        self.assertEqual(len(self.seen), 1)
        self.assertEqual(self.seen[0].sender_hotkey, VALIDATOR_ID)

    def test_bad_signature_is_refused(self):
        headers = self._signed_headers()
        headers["X-Bittensor-Signature"] = "00" * 64
        status, response = _post_raw(self.url, self.body, headers)
        self.assertEqual(status, 401)
        self.assertEqual(response["refused"], "auth_bad_signature")
        self.assertFalse(self.seen)

    def test_stale_request_is_refused(self):
        headers = self._signed_headers(nonce_ns=time.time_ns() - 60 * 10**9)
        status, response = _post_raw(self.url, self.body, headers)
        self.assertEqual(status, 401)
        self.assertEqual(response["refused"], "auth_stale")
        self.assertFalse(self.seen)

    def test_replayed_nonce_is_refused(self):
        headers = self._signed_headers(nonce_ns=time.time_ns())
        first_status, first = _post_raw(self.url, self.body, headers)
        second_status, second = _post_raw(self.url, self.body, headers)
        self.assertEqual(first_status, 200, first)
        self.assertEqual(second_status, 401)
        self.assertEqual(second["refused"], "auth_replayed")
        self.assertEqual(len(self.seen), 1)

    def test_wrong_receiver_is_refused(self):
        headers = self._signed_headers(receiver=VALIDATOR_ID)
        status, response = _post_raw(self.url, self.body, headers)
        self.assertEqual(status, 401)
        self.assertEqual(response["refused"], "auth_wrong_receiver")
        self.assertFalse(self.seen)

    def test_malformed_headers_are_refused(self):
        status, response = _post_raw(self.url, self.body, {})
        self.assertEqual(status, 401)
        self.assertEqual(response["refused"], "auth_malformed")
        self.assertFalse(self.seen)

    def test_untrusted_sender_is_refused(self):
        headers = transport.sign_headers(
            FakeWallet(OTHER_ID),
            method="POST",
            path=transport.MINER_PATH,
            body=self.body,
            receiver_ss58=MINER_ID,
        )
        status, response = _post_raw(self.url, self.body, headers)
        self.assertEqual(status, 401)
        self.assertEqual(response["refused"], "auth_bad_signature")

    def test_wrong_path_is_refused(self):
        url = "http://127.0.0.1:%d%s" % (self.server.port, "/other")
        headers = transport.sign_headers(
            FakeWallet(VALIDATOR_ID),
            method="POST",
            path="/other",
            body=self.body,
            receiver_ss58=MINER_ID,
        )
        status, response = _post_raw(url, self.body, headers)
        self.assertEqual(status, 404)
        self.assertEqual(response["refused"], "wrong_path")

    def test_get_is_rejected(self):
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(self.url, timeout=10)
        self.assertEqual(caught.exception.code, 405)

    def test_signed_post_returns_refusal_value(self):
        response = transport.signed_post(
            self.url,
            wallet=FakeWallet(OTHER_ID),
            payload=self.payload,
            receiver_ss58=MINER_ID,
        )
        self.assertFalse(response["ok"])
        self.assertEqual(response["refused"], "auth_bad_signature")

    def test_handler_exception_becomes_a_value(self):
        def exploding(payload, context):
            raise RuntimeError("boom")

        server = transport.SignedServer(
            exploding,
            receiver_hotkey=OTHER_ID,
            host="127.0.0.1",
            port=0,
            path=transport.MINER_PATH,
            trusted_senders={VALIDATOR_ID: 1},
        )
        self.addCleanup(server.stop)
        server.start()
        url = "http://127.0.0.1:%d%s" % (server.port, transport.MINER_PATH)
        with self.assertLogs("hetu.transport", level="ERROR"):
            status, response = _post_raw(url, self.body, self._signed_headers(receiver=OTHER_ID))
        self.assertEqual(status, 500)
        self.assertEqual(response["refused"], "internal_error")


class EndToEndStubTest(HappyPathFixture):
    def setUp(self):
        super().setUp()
        self.state = _install_stub()
        self.addCleanup(_remove_stub, self.state)
        self.ledger = EpochLedger(netuid=1, epoch=0)

        def grade(payload, context):
            return service.build_validator_response(
                payload,
                context=context,
                manifest=self.manifest,
                ledger=self.ledger,
                replay_ok=True,
                prior=PRIOR,
                netuid=1,
                epoch=0,
            )

        def mine(payload, context):
            return service.build_miner_response(
                payload,
                context=context,
                scenario=self.scenario,
                private_key_hex=self.private_key,
                miner_hotkey=MINER_ID,
                netuid=1,
                epoch=0,
            )

        self.validator = transport.SignedServer(
            grade,
            receiver_hotkey=VALIDATOR_ID,
            host="127.0.0.1",
            port=0,
            path=transport.VALIDATOR_PATH,
            trusted_senders={MINER_ID: 1, ATTACKER_ID: 1},
        )
        self.addCleanup(self.validator.stop)
        self.validator.start()
        self.miner = transport.SignedServer(
            mine,
            receiver_hotkey=MINER_ID,
            host="127.0.0.1",
            port=0,
            path=transport.MINER_PATH,
            trusted_senders={VALIDATOR_ID: 1},
        )
        self.addCleanup(self.miner.stop)
        self.miner.start()

    def test_validator_fetches_witness_then_submits_it_for_allow(self):
        witness_response = transport.signed_post(
            "http://127.0.0.1:%d%s" % (self.miner.port, transport.MINER_PATH),
            wallet=FakeWallet(VALIDATOR_ID),
            payload=self._miner_payload(),
            receiver_ss58=MINER_ID,
        )
        self.assertTrue(witness_response["ok"], witness_response)
        witness = witness_response["witness"]

        grade_response = transport.signed_post(
            "http://127.0.0.1:%d%s" % (self.validator.port, transport.VALIDATOR_PATH),
            wallet=FakeWallet(MINER_ID),
            payload=self._submission(witness),
            receiver_ss58=VALIDATOR_ID,
        )
        self.assertTrue(grade_response["ok"], grade_response)
        self.assertEqual(grade_response["decision"], "ALLOW", grade_response)
        self.assertGreaterEqual(grade_response["score_ppm"], MIN_SCORE_PPM)
        self.assertIn(MINER_ID, self.ledger.entries)

    def test_submission_naming_another_hotkey_is_refused(self):
        witness_response = transport.signed_post(
            "http://127.0.0.1:%d%s" % (self.miner.port, transport.MINER_PATH),
            wallet=FakeWallet(VALIDATOR_ID),
            payload=self._miner_payload(),
            receiver_ss58=MINER_ID,
        )
        response = transport.signed_post(
            "http://127.0.0.1:%d%s" % (self.validator.port, transport.VALIDATOR_PATH),
            wallet=FakeWallet(ATTACKER_ID),
            payload=self._submission(witness_response["witness"]),
            receiver_ss58=VALIDATOR_ID,
        )
        self.assertFalse(response["ok"])
        self.assertEqual(response["refused"], "witness_hotkey_mismatch")
        self.assertEqual(self.ledger.entries, {})


def _require_real_sdk():
    """Import the pinned SDK; a missing or wrong version fails, never skips."""
    version = transport.require_sdk()
    pinned = transport.REQUIREMENT.split("==", 1)[1]
    if version != pinned:
        raise AssertionError(
            "bittensor %s is installed, the serve layer is pinned to %s" % (version, pinned)
        )
    import bittensor

    return bittensor


class RealSDKTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sdk = _require_real_sdk()
        try:
            from bittensor.sp_core import Keypair
        except ImportError:
            from bittensor import Keypair
        cls.keypair = Keypair.create_from_uri("//Alice")
        cls.account = cls.keypair.ss58_address
        cls.crypto_type = int(cls.keypair.crypto_type)

    def test_pinned_version_is_importable(self):
        self.assertEqual(transport.require_sdk(), "11.3.7")

    def test_sign_and_authenticate_roundtrip(self):
        body = _body({"netuid": 1, "nonce_ns": time.time_ns()})
        headers = transport.sign_headers(
            self.keypair,
            method="POST",
            path=transport.MINER_PATH,
            body=body,
            receiver_ss58=self.account,
        )
        outcome = transport.authenticate(
            headers,
            body,
            method="POST",
            path=transport.MINER_PATH,
            self_hotkey_ss58=self.account,
        )
        self.assertTrue(outcome.ok, outcome.refused)
        self.assertEqual(outcome.caller.hotkey_ss58, self.account)

    def _verify(self, headers, body, *, receiver=None):
        self.sdk.http_auth.configure_verifier(
            self.account, trusted_sender_schemes={self.account: self.crypto_type}
        )
        return transport.authenticate(
            headers,
            body,
            method="POST",
            path=transport.MINER_PATH,
            self_hotkey_ss58=self.account if receiver is None else receiver,
        )

    def test_bad_signature_maps(self):
        body = _body({"netuid": 1})
        headers = transport.sign_headers(
            self.keypair,
            method="POST",
            path=transport.MINER_PATH,
            body=body,
            receiver_ss58=self.account,
        )
        headers["X-Bittensor-Signature"] = "00" * 64
        self.assertEqual(self._verify(headers, body).refused, "auth_bad_signature")

    def test_wrong_receiver_maps(self):
        body = _body({"netuid": 1})
        headers = transport.sign_headers(
            self.keypair,
            method="POST",
            path=transport.MINER_PATH,
            body=body,
            receiver_ss58=OTHER_ID,
        )
        self.assertEqual(self._verify(headers, body).refused, "auth_wrong_receiver")

    def test_stale_maps(self):
        body = _body({"netuid": 1})
        headers = transport.sign_headers(
            self.keypair,
            method="POST",
            path=transport.MINER_PATH,
            body=body,
            receiver_ss58=self.account,
            nonce_ns=time.time_ns() - 60 * 10**9,
        )
        self.assertEqual(self._verify(headers, body).refused, "auth_stale")

    def test_replayed_maps(self):
        body = _body({"netuid": 1})
        headers = transport.sign_headers(
            self.keypair,
            method="POST",
            path=transport.MINER_PATH,
            body=body,
            receiver_ss58=self.account,
            nonce_ns=time.time_ns(),
        )
        store = self.sdk.http_auth.InMemoryNonceStore(retention=max(60.0, 12.0))
        self.sdk.http_auth.configure_verifier(
            self.account, trusted_sender_schemes={self.account: self.crypto_type}
        )
        first = transport.authenticate(
            headers,
            body,
            method="POST",
            path=transport.MINER_PATH,
            self_hotkey_ss58=self.account,
            nonce_store=store,
        )
        second = transport.authenticate(
            headers,
            body,
            method="POST",
            path=transport.MINER_PATH,
            self_hotkey_ss58=self.account,
            nonce_store=store,
        )
        self.assertTrue(first.ok, first.refused)
        self.assertEqual(second.refused, "auth_replayed")

    def test_malformed_maps(self):
        self.assertEqual(self._verify({}, b"{}").refused, "auth_malformed")

    def test_server_roundtrip_with_real_sdk(self):
        server = transport.SignedServer(
            lambda payload, context: {"ok": True, "sender": context.sender_hotkey},
            wallet=self.keypair,
            host="127.0.0.1",
            port=0,
            path=transport.MINER_PATH,
            trusted_senders={self.account: self.crypto_type},
        )
        self.addCleanup(server.stop)
        server.start()
        response = transport.signed_post(
            "http://127.0.0.1:%d%s" % (server.port, transport.MINER_PATH),
            wallet=self.keypair,
            payload={"netuid": 1, "nonce_ns": time.time_ns()},
            receiver_ss58=self.account,
        )
        self.assertTrue(response["ok"], response)
        self.assertEqual(response["sender"], self.account)


class MissingSDKPolicyTest(unittest.TestCase):
    """The transport tier must fail loudly when the SDK is absent — never skip.

    Runs the tier in a child process whose ``bittensor`` raises on import, and
    asserts the child refuses (non-zero) instead of reporting a skip, so the
    coverage cannot quietly disappear from a green suite.
    """

    def test_missing_sdk_errors_instead_of_skipping(self):
        shadow = Path(tempfile.mkdtemp(prefix="hetu-shadow-"))
        self.addCleanup(shutil.rmtree, str(shadow), True)
        (shadow / "bittensor.py").write_text(
            'raise ImportError("bittensor deliberately blocked")\n', encoding="utf-8"
        )
        env = dict(os.environ, PYTHONPATH=str(shadow))
        result = subprocess.run(
            [sys.executable, "-m", "unittest", "tests.test_transport.RealSDKTest"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
        )
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertNotIn("skipped", output.lower(), output)
        self.assertIn(transport.REQUIREMENT, output)
        self.assertIn("DependencyError", output)


if __name__ == "__main__":
    unittest.main()
