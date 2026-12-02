#!/usr/bin/env python3
"""Bittensor 11 HTTP auth transport for the Hetu serve layer.

This is the only module in ``subnet/`` that imports the SDK, and it does so
lazily so the witness and grade modes keep working with no SDK installed.

The wire protocol is ``btauth/1`` from ``bittensor.http_auth``: every request
carries a hotkey signature over method, path, body hash, nonce and receiving
hotkey. Authentication failures are mapped to distinct refusal values and are
never allowed to reach a handler.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from subnet.service import RequestContext

REQUIREMENT = "bittensor==11.3.7"
MINER_PATH = "/witness"
VALIDATOR_PATH = "/grade"
MAX_BODY_BYTES = 8 * 1024 * 1024

_LOG = logging.getLogger("hetu.transport")

AUTH_REASONS = (
    ("BadSignature", "auth_bad_signature"),
    ("WrongReceiver", "auth_wrong_receiver"),
    ("StaleRequest", "auth_stale"),
    ("ReplayedRequest", "auth_replayed"),
    ("MalformedAuth", "auth_malformed"),
)


class DependencyError(RuntimeError):
    """The pinned Bittensor 11 SDK is not importable."""

    requirement = REQUIREMENT

    def __init__(self, detail: str = "") -> None:
        message = 'the Hetu serve layer requires %s: pip install "%s"' % (REQUIREMENT, REQUIREMENT)
        super().__init__(message + (": " + detail if detail else ""))


def _sdk():
    try:
        import bittensor
        import bittensor.http_auth  # noqa: F401
    except ImportError as exc:
        raise DependencyError(str(exc)) from exc
    return bittensor


def require_sdk() -> str:
    """Return the imported SDK version, raising :class:`DependencyError`."""
    return str(getattr(_sdk(), "__version__", ""))


def wallet_hotkey(wallet: Any) -> str:
    hotkey = getattr(wallet, "hotkey", wallet)
    for attr in ("ss58_address", "ss58"):
        address = getattr(hotkey, attr, None)
        if isinstance(address, str) and address:
            return address
    raise ValueError("wallet has no ss58 hotkey address")


def load_wallet(name: str, hotkey: str):
    return _sdk().wallet(name=name, hotkey=hotkey)


def _crypto_code(value: Any) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        from bittensor.wallets import parse_crypto_type

        return parse_crypto_type(value)
    raise ValueError("crypto scheme must be a name or an integer")


def load_trusted_senders(path: str) -> dict[str, int]:
    payload = json.loads(open(path, encoding="utf-8").read())
    if not isinstance(payload, Mapping):
        raise ValueError("trusted senders file must hold a JSON object")
    return {str(hotkey): _crypto_code(scheme) for hotkey, scheme in payload.items()}


def registered_senders(network: str, netuid: int) -> dict[str, int]:
    """Trust every registered hotkey as sr25519; the subnet's normal scheme."""
    sdk = _sdk()
    metagraph = sdk.subtensor(network=network).metagraph(netuid=netuid)
    return {str(hotkey): int(sdk.CRYPTO_SR25519) for hotkey in metagraph.hotkeys}


def sign_headers(
    wallet: Any,
    *,
    method: str,
    path: str,
    body: bytes = b"",
    receiver_ss58: str | None = None,
    nonce_ns: int | None = None,
) -> dict[str, str]:
    return dict(
        _sdk().http_auth.sign(
            wallet,
            method=method,
            path=path,
            body=body,
            receiver_ss58=receiver_ss58,
            nonce_ns=nonce_ns,
        )
    )


def refusal_for(exc: BaseException) -> str:
    """Map an authentication exception to one distinct refusal value."""
    http_auth = _sdk().http_auth
    for name, refusal in AUTH_REASONS:
        cls = getattr(http_auth, name, None)
        if isinstance(cls, type) and isinstance(exc, cls):
            return refusal
    return "auth_rejected"


@dataclass(frozen=True)
class AuthOutcome:
    caller: Any | None = None
    refused: str | None = None
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.caller is not None


def authenticate(
    headers: Mapping[str, str],
    body: bytes,
    *,
    method: str,
    path: str,
    self_hotkey_ss58: str,
    max_age: float = 10.0,
    allowed_skew: float = 2.0,
    nonce_store: Any | None = None,
    now_ns: int | None = None,
) -> AuthOutcome:
    """Authenticate raw request bytes; a failure is a value, never an exception."""
    http_auth = _sdk().http_auth
    kwargs: dict[str, Any] = {
        "method": method,
        "path": path,
        "self_hotkey_ss58": self_hotkey_ss58,
        "max_age": max_age,
        "allowed_skew": allowed_skew,
    }
    if nonce_store is not None:
        kwargs["nonce_store"] = nonce_store
    if now_ns is not None:
        kwargs["now_ns"] = now_ns
    try:
        caller = http_auth.verify(headers, body, **kwargs)
    except Exception as exc:
        return AuthOutcome(refused=refusal_for(exc), detail=str(exc))
    return AuthOutcome(caller=caller)


class _SignedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, owner: "SignedServer") -> None:
        self.owner = owner
        super().__init__(address, _SignedHandler)


class _SignedHandler(BaseHTTPRequestHandler):
    server_version = "hetu-serve/1"

    def log_message(self, fmt: str, *args: Any) -> None:
        _LOG.debug("%s - " + fmt, self.address_string(), *args)

    def do_POST(self) -> None:
        owner: SignedServer = self.server.owner
        parts = urlsplit(self.path)
        if parts.query or parts.path != owner.path:
            self._reply(404, {"ok": False, "refused": "wrong_path", "detail": ""})
            return

        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            self._reply(411, {"ok": False, "refused": "missing_content_length", "detail": ""})
            return
        try:
            length = int(raw_length)
        except ValueError:
            self._reply(400, {"ok": False, "refused": "malformed_body", "detail": ""})
            return
        if length < 0 or length > owner.max_body_bytes:
            self._reply(413, {"ok": False, "refused": "body_too_large", "detail": ""})
            return
        body = self.rfile.read(length)
        if len(body) != length:
            self._reply(400, {"ok": False, "refused": "malformed_body", "detail": ""})
            return

        outcome = authenticate(
            self.headers,
            body,
            method="POST",
            path=parts.path,
            self_hotkey_ss58=owner.receiver_hotkey,
            max_age=owner.max_age,
            allowed_skew=owner.allowed_skew,
            nonce_store=owner.nonce_store,
        )
        if outcome.refused is not None:
            self._reply(401, {"ok": False, "refused": outcome.refused, "detail": outcome.detail})
            return

        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._reply(400, {"ok": False, "refused": "malformed_body", "detail": ""})
            return

        caller = outcome.caller
        context = RequestContext(
            sender_hotkey=caller.hotkey_ss58,
            nonce_ns=int(caller.nonce_ns),
            received_ns=time.time_ns(),
        )
        try:
            response = owner.handler(payload, context)
        except Exception:
            _LOG.exception("request handler failed")
            self._reply(500, {"ok": False, "refused": "internal_error", "detail": ""})
            return
        status = 200 if isinstance(response, Mapping) and response.get("ok") else 409
        self._reply(status, response)

    def do_GET(self) -> None:
        self._reply(405, {"ok": False, "refused": "method_not_allowed", "detail": ""})

    def _reply(self, status: int, payload: Any) -> None:
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True


class SignedServer:
    """A one-route HTTP server that authenticates before it parses."""

    def __init__(
        self,
        handler: Callable[[Any, RequestContext], Mapping[str, Any]],
        *,
        wallet: Any | None = None,
        receiver_hotkey: str | None = None,
        host: str = "0.0.0.0",
        port: int = 8091,
        path: str = MINER_PATH,
        max_age: float = 10.0,
        allowed_skew: float = 2.0,
        trusted_senders: Mapping[str, int] | None = None,
        max_body_bytes: int = MAX_BODY_BYTES,
    ) -> None:
        sdk = _sdk()
        receiver = receiver_hotkey or wallet_hotkey(wallet)
        if not isinstance(receiver, str) or not receiver:
            raise ValueError("receiver hotkey must be a nonempty ss58 string")
        if trusted_senders:
            sdk.http_auth.configure_verifier(receiver, trusted_sender_schemes=dict(trusted_senders))
        self.handler = handler
        self.receiver_hotkey = receiver
        self.path = path
        self.max_age = float(max_age)
        self.allowed_skew = float(allowed_skew)
        self.max_body_bytes = int(max_body_bytes)
        self.nonce_store = sdk.http_auth.InMemoryNonceStore(
            retention=max(60.0, self.max_age + self.allowed_skew + 1.0)
        )
        self._http = _SignedHTTPServer((host, port), self)
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self._http.server_address[1])

    @property
    def url(self) -> str:
        host, port = self._http.server_address[:2]
        return "http://%s:%d%s" % (host, port, self.path)

    def start(self) -> "SignedServer":
        self._thread = threading.Thread(target=self._http.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self._thread.start()
        return self

    def serve_forever(self) -> None:
        try:
            self._http.serve_forever(poll_interval=0.2)
        finally:
            self._http.server_close()

    def stop(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            self._http.shutdown()
        self._http.server_close()

    def __enter__(self) -> "SignedServer":
        return self.start()

    def __exit__(self, *exc_info: Any) -> None:
        self.stop()


def signed_post(
    url: str,
    *,
    wallet: Any,
    payload: Any,
    receiver_ss58: str | None = None,
    timeout: float = 30.0,
    nonce_ns: int | None = None,
) -> dict:
    """POST a signed JSON body; refusals come back as parsed values."""
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    path = urlsplit(url).path or "/"
    if nonce_ns is None and isinstance(payload, Mapping):
        declared = payload.get("nonce_ns", payload.get("timestamp_ns"))
        if isinstance(declared, int) and not isinstance(declared, bool):
            nonce_ns = declared
    headers = sign_headers(
        wallet,
        method="POST",
        path=path,
        body=body,
        receiver_ss58=receiver_ss58,
        nonce_ns=nonce_ns,
    )
    headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            return json.loads(exc.read().decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {"ok": False, "refused": "http_error", "detail": "status %d" % exc.code}
    except urllib.error.URLError as exc:
        return {"ok": False, "refused": "transport_error", "detail": str(exc.reason)}
