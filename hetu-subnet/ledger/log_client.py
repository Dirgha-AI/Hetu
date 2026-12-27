#!/usr/bin/env python3
"""Submit an anchor hash to a generic append-only transparency log.

The wire contract is deliberately small and documented in
``docs/external-anchor-client.md``:

    POST <url>  Content-Type: application/json
    {"anchor_hash": "<64 hex>", "schema": "hetu-log-submit/1"}

A 200 reply is an *inclusion promise*:

    {"schema": "hetu-log-promise/1", "anchor_hash": "...",
     "log_id": "...", "ticket_id": "...", "log_index": 0,
     "tree_size": 1, "root_hash": "<64 hex>", "submitted_at": 0,
     "checkpoint": { "origin": "...", "tree_size": 1,
                     "root_hash": "...", "issued_at": 0,
                     "signature": "<128 hex>", "log_pubkey": "<64 hex>" }}

The promise must echo the submitted hash and carry coherent tree
coordinates.  When a checkpoint signature is present it is verified with
Ed25519 over ``b"hetu-log-checkpoint/1\\n" + canonical_json(checkpoint body)``
(SHA-256, keys sorted, no spaces).  A signature with no available key, an
invalid signature, a checkpoint that disagrees with the promise, or a pinned
key that does not match all raise :class:`PromiseVerificationError`.  Without
a checkpoint the result is an unsigned promise (``checkpoint_signed: false``)
and is reported as such, never as a proof.

Submits are single-attempt.  An optional ``idempotency_key`` is sent in both
the body and the ``Idempotency-Key`` header so an operator can retry safely
by hand; the client itself never retries.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from ledger import ed25519
from ledger.net import (
    AnchorClientError,
    HttpRequest,
    HttpResponse,
    MalformedReplyError,
    Transport,
    VerificationError,
    DigestMismatchError,
    require_body,
    require_content_type,
    require_status,
)

LOG_REQUEST_SCHEMA = "hetu-log-submit/1"
LOG_PROMISE_SCHEMA = "hetu-log-promise/1"
LOG_CONTENT_TYPE = "application/json"
CHECKPOINT_DOMAIN = b"hetu-log-checkpoint/1\n"


class PromiseVerificationError(VerificationError):
    """The log's inclusion promise is malformed, unsigned when required, or unverifiable."""


def _reject_constant(name: str) -> Any:
    raise MalformedReplyError("non-finite JSON number %s is not accepted" % name)


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _hex64(value: Any, name: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise PromiseVerificationError("%s must be 64 hex digits" % name)
    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise PromiseVerificationError("%s is not hex" % name) from exc
    return value.lower()


def _integer(value: Any, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise PromiseVerificationError("%s must be a non-negative integer" % name)
    return value


def _text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise PromiseVerificationError("%s must be a non-empty string" % name)
    return value


def build_log_request(
    url: str, anchor_hash: str, *, idempotency_key: str | None = None
) -> HttpRequest:
    """Build the exact submit request without sending it."""
    anchor_hash = _hex64(anchor_hash, "anchor_hash")
    payload: dict[str, Any] = {"anchor_hash": anchor_hash, "schema": LOG_REQUEST_SCHEMA}
    headers = {
        "Content-Type": LOG_CONTENT_TYPE,
        "Accept": "application/json",
        "User-Agent": "dirgha-witness-anchor-client/1",
    }
    if idempotency_key is not None:
        if not isinstance(idempotency_key, str) or not idempotency_key:
            raise ValueError("idempotency key must be a non-empty string")
        payload["idempotency_key"] = idempotency_key
        headers["Idempotency-Key"] = idempotency_key
    body = _canonical(payload)
    headers["Content-Length"] = str(len(body))
    return HttpRequest(method="POST", url=url, headers=headers, body=body)


@dataclass(frozen=True)
class LogPromise:
    anchor_hash: str
    log_id: str
    ticket_id: str
    log_index: int
    tree_size: int
    root_hash: str
    submitted_at: int | None
    checkpoint_signed: bool
    checkpoint_trusted: bool
    checkpoint_key: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": "append-only-log",
            "anchor_hash": self.anchor_hash,
            "log_id": self.log_id,
            "ticket_id": self.ticket_id,
            "log_index": self.log_index,
            "tree_size": self.tree_size,
            "root_hash": self.root_hash,
            "submitted_at": self.submitted_at,
            "checkpoint_signed": self.checkpoint_signed,
            "checkpoint_trusted": self.checkpoint_trusted,
            "checkpoint_key": self.checkpoint_key,
        }


def _parse_checkpoint(
    promise: Mapping[str, Any],
    log_id: str,
    tree_size: int,
    root_hash: str,
    trusted_log_keys: Mapping[str, str],
) -> tuple[bool, bool, str | None]:
    checkpoint = promise.get("checkpoint")
    if checkpoint is None:
        if trusted_log_keys:
            raise PromiseVerificationError("a pinned log key requires a signed checkpoint")
        return False, False, None
    if not isinstance(checkpoint, Mapping):
        raise PromiseVerificationError("checkpoint must be an object")
    if _text(checkpoint.get("origin"), "checkpoint origin") != log_id:
        raise PromiseVerificationError("checkpoint origin does not match log_id")
    if _integer(checkpoint.get("tree_size"), "checkpoint tree_size") != tree_size:
        raise PromiseVerificationError("checkpoint tree_size does not match the promise")
    if _hex64(checkpoint.get("root_hash"), "checkpoint root_hash") != root_hash:
        raise PromiseVerificationError("checkpoint root_hash does not match the promise")
    issued_at = _integer(checkpoint.get("issued_at"), "checkpoint issued_at")
    signature_hex = checkpoint.get("signature")
    if signature_hex is None:
        if trusted_log_keys:
            raise PromiseVerificationError("a pinned log key requires a checkpoint signature")
        return False, False, None
    if not isinstance(signature_hex, str) or len(signature_hex) != 128:
        raise PromiseVerificationError("checkpoint signature must be 128 hex digits")
    try:
        signature = bytes.fromhex(signature_hex)
    except ValueError as exc:
        raise PromiseVerificationError("checkpoint signature is not hex") from exc
    embedded = checkpoint.get("log_pubkey")
    if embedded is not None:
        embedded = _hex64(embedded, "checkpoint log_pubkey")
    pinned = trusted_log_keys.get(log_id)
    if pinned is not None:
        pinned = _hex64(pinned, "pinned log key")
        if embedded is not None and embedded != pinned:
            raise PromiseVerificationError("checkpoint signer is not the pinned log key")
        key_hex = pinned
        trusted = True
    elif embedded is not None:
        key_hex = embedded
        trusted = False
    else:
        raise PromiseVerificationError("checkpoint signature has no verifiable public key")
    body = {
        "origin": log_id,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "issued_at": issued_at,
    }
    if not ed25519.verify(bytes.fromhex(key_hex), CHECKPOINT_DOMAIN + _canonical(body), signature):
        raise PromiseVerificationError("checkpoint Ed25519 signature does not verify")
    return True, trusted, key_hex


def verify_log_promise(
    body: bytes,
    expected_hash: str,
    *,
    trusted_log_keys: Mapping[str, str] | None = None,
) -> LogPromise:
    """Parse and verify an inclusion-promise body (fail closed)."""
    if not isinstance(body, (bytes, bytearray)) or not body:
        raise MalformedReplyError("log reply is empty")
    try:
        payload = json.loads(bytes(body).decode("utf-8"), parse_constant=_reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MalformedReplyError("log reply is not UTF-8 JSON: %s" % exc) from exc
    if not isinstance(payload, Mapping):
        raise MalformedReplyError("log reply must be a JSON object")
    if payload.get("schema") != LOG_PROMISE_SCHEMA:
        raise PromiseVerificationError(
            "unsupported log promise schema %r" % (payload.get("schema"),)
        )
    expected_hash = _hex64(expected_hash, "expected hash")
    echoed = _hex64(payload.get("anchor_hash"), "anchor_hash")
    if echoed != expected_hash:
        raise DigestMismatchError("log promise commits to a different anchor hash")
    log_id = _text(payload.get("log_id"), "log_id")
    ticket_id = _text(payload.get("ticket_id"), "ticket_id")
    log_index = _integer(payload.get("log_index"), "log_index")
    tree_size = _integer(payload.get("tree_size"), "tree_size")
    if tree_size < 1:
        raise PromiseVerificationError("tree_size must be at least 1")
    if log_index >= tree_size:
        raise PromiseVerificationError("log_index must be below tree_size")
    root_hash = _hex64(payload.get("root_hash"), "root_hash")
    submitted_at = payload.get("submitted_at")
    if submitted_at is not None:
        submitted_at = _integer(submitted_at, "submitted_at")
    if trusted_log_keys is not None and not isinstance(trusted_log_keys, Mapping):
        raise ValueError("trusted_log_keys must be a mapping")
    signed, trusted, key = _parse_checkpoint(
        payload, log_id, tree_size, root_hash, trusted_log_keys or {}
    )
    return LogPromise(
        anchor_hash=echoed,
        log_id=log_id,
        ticket_id=ticket_id,
        log_index=log_index,
        tree_size=tree_size,
        root_hash=root_hash,
        submitted_at=submitted_at,
        checkpoint_signed=signed,
        checkpoint_trusted=trusted,
        checkpoint_key=key,
    )


class TransparencyLogClient:
    """Single-attempt submit over an injected transport."""

    def __init__(
        self,
        url: str,
        *,
        transport: Transport | None = None,
        timeout: float = 15.0,
        trusted_log_keys: Mapping[str, str] | None = None,
    ) -> None:
        if not url.lower().startswith(("https://", "http://")):
            raise ValueError("log URL must be http(s)")
        self.url = url
        self.transport = transport
        self.timeout = timeout
        self.trusted_log_keys = dict(trusted_log_keys or {})

    def dry_run(
        self, anchor_hash: str, *, idempotency_key: str | None = None
    ) -> HttpRequest:
        return build_log_request(self.url, anchor_hash, idempotency_key=idempotency_key)

    def submit(self, anchor_hash: str, *, idempotency_key: str | None = None) -> LogPromise:
        request = build_log_request(self.url, anchor_hash, idempotency_key=idempotency_key)
        transport = self.transport
        if transport is None:
            raise AnchorClientError(
                "no transport configured; pass a Transport callable or use --dry-run"
            )
        response = transport(request)  # exactly one attempt: never retried
        if not isinstance(response, HttpResponse):
            raise AnchorClientError("transport returned %r, not HttpResponse" % type(response).__name__)
        require_status(response, self.url)
        require_content_type(response, LOG_CONTENT_TYPE)
        body = require_body(response)
        return verify_log_promise(
            body, anchor_hash, trusted_log_keys=self.trusted_log_keys or None
        )
