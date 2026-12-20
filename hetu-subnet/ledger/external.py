#!/usr/bin/env python3
"""External anchoring: pluggable adapters, independent verification and lifecycle.

Hetu's on-chain anchor is one external anchor target.  This module adds a
second, transport-agnostic path so an epoch commitment can be anchored into a
public timestamp calendar or a public transparency log and verified offline
from the returned proof.

The pieces are deliberately small and separable:

* ``TimestampAnchorAdapter`` speaks the ``timestamp-v1`` calendar protocol:
  ``submit(anchor_hash)`` returns a pending ticket and ``check(ticket)``
  returns either a pending error or a complete proof whose leaf commits to
  the anchor hash and is included in a compact 80-byte block commitment
  header.
* ``TransparencyLogAnchorAdapter`` speaks the ``transparency-log-v1`` log
  protocol: ``submit(anchor_hash)`` returns a pending ticket and
  ``check(ticket)`` returns an RFC 6962 inclusion proof plus a signed
  checkpoint over the log root.
* ``verify_external_proof`` is the independent verifier.  It recomputes the
  binding from the proof itself (Merkle inclusion, block commitment hash,
  checkpoint signature) and fails closed on absence, mismatch or tampering.
  It never consults an adapter or the network.
* ``AnchorLifecycleStore`` persists the ``pending -> submitted -> complete``
  (or ``failed``) lifecycle, timestamps every transition, bounds retries and
  makes duplicate submission for the same scheme and anchor hash idempotent.
* ``ReplayTransport`` replays recorded offline request/response transcripts;
  no network client is shipped or needed.

No third-party dependency is introduced: the module uses the existing
``blake3`` / ``cryptography`` closure through the verifier helpers and
``ledger.merkle`` for RFC 6962 inclusion proofs.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ledger.anchor import anchor_payload_bytes, build_anchor  # noqa: E402
from ledger.merkle import MerkleError, verify_inclusion  # noqa: E402
from verifier.verify_witness import _is_hex64, blake3_hex, canonicalise  # noqa: E402

ANCHOR_HASH_BYTES = 32
TIMESTAMP_SCHEME = "timestamp-v1"
TRANSPARENCY_LOG_SCHEME = "transparency-log-v1"
SCHEMES = (TIMESTAMP_SCHEME, TRANSPARENCY_LOG_SCHEME)

LIFECYCLE_SCHEMA = "hetu-external-anchors/1"
LIFECYCLE_STATES = ("pending", "submitted", "complete", "failed")
DEFAULT_MAX_ATTEMPTS = 5

# Compact block commitment header layout for timestamp-v1 (80 bytes):
#   offset 0  size 8   block height, unsigned big-endian u64
#   offset 8  size 32  Merkle root, raw bytes
#   offset 40 size 40  opaque nonce
TIMESTAMP_HEADER_BYTES = 80
TIMESTAMP_HEADER_HEIGHT_BYTES = 8
TIMESTAMP_HEADER_ROOT_OFFSET = 8
TIMESTAMP_HEADER_ROOT_BYTES = 32
TIMESTAMP_HEADER_NONCE_OFFSET = 40
TIMESTAMP_HEADER_NONCE_BYTES = 40
assert (
    TIMESTAMP_HEADER_HEIGHT_BYTES
    + TIMESTAMP_HEADER_ROOT_BYTES
    + TIMESTAMP_HEADER_NONCE_BYTES
    == TIMESTAMP_HEADER_BYTES
)


class AnchoringError(ValueError):
    """Base class for external-anchoring failures."""


class AnchorTransportError(AnchoringError):
    """The injected transport failed or returned an unusable response."""


class AnchorPendingError(AnchoringError):
    """The backend accepted the ticket but has not produced a complete proof."""


class AnchorRejectedError(AnchoringError):
    """The backend refused or failed the anchoring ticket."""


class AnchorVerificationError(AnchoringError):
    """A proof is absent, malformed, tampered or does not bind our hash."""


class AnchorStoreError(AnchoringError):
    """The lifecycle store is corrupt or a record cannot be found."""


# --------------------------------------------------------------------------- #
# Anchor hash helpers
# --------------------------------------------------------------------------- #


def _require_hex32(value: Any, name: str, error: type[AnchoringError] = AnchoringError) -> str:
    if not _is_hex64(value):
        raise error("%s must be 32 bytes lowercase hex, got %r" % (name, value))
    return value


def _require_hash(anchor_hash: Any) -> str:
    return _require_hex32(anchor_hash, "anchor_hash")


def anchor_hash(payload: bytes) -> str:
    """BLAKE3-256 hex digest of an anchor payload (the external anchor value)."""
    if not isinstance(payload, (bytes, bytearray)):
        raise AnchoringError("anchor payload must be bytes, got %s" % type(payload).__name__)
    return blake3_hex(bytes(payload))


def anchor_hash_for_head(head: Mapping[str, Any]) -> str:
    """External anchor hash for a signed epoch head's 76-byte ``H1`` payload."""
    return anchor_hash(anchor_payload_bytes(build_anchor(head)))


def anchor_record_id(scheme: str, anchor_hash_hex: str) -> str:
    """Deterministic record id: same scheme + anchor hash => same record."""
    if not isinstance(scheme, str) or not scheme:
        raise AnchoringError("scheme must be a non-empty string")
    digest = _require_hash(anchor_hash_hex)
    return blake3_hex(("%s:%s" % (scheme, digest)).encode("utf-8"))


# --------------------------------------------------------------------------- #
# Injectable transport and recorded replay
# --------------------------------------------------------------------------- #


class AnchorTransport(Protocol):
    """The single method every external anchor transport must provide."""

    def request(
        self,
        method: str,
        url: str,
        body: Mapping[str, Any] | None = None,
    ) -> Mapping[str, Any]:
        ...


def _validate_exchange(exchange: Any, index: int) -> dict:
    if not isinstance(exchange, Mapping):
        raise AnchorTransportError("fixture exchange %d is not an object" % index)
    method = exchange.get("method")
    url = exchange.get("url")
    response = exchange.get("response")
    if not isinstance(method, str) or not method:
        raise AnchorTransportError("fixture exchange %d has no method" % index)
    if not isinstance(url, str) or not url:
        raise AnchorTransportError("fixture exchange %d has no url" % index)
    if not isinstance(response, Mapping):
        raise AnchorTransportError("fixture exchange %d has no response object" % index)
    request_body = exchange.get("request")
    if request_body is not None and not isinstance(request_body, Mapping):
        raise AnchorTransportError("fixture exchange %d request must be an object" % index)
    return {
        "method": method.upper(),
        "url": url,
        "request": copy.deepcopy(dict(request_body)) if request_body is not None else None,
        "response": copy.deepcopy(dict(response)),
    }


class ReplayTransport:
    """Offline transport that replays recorded exchanges in fixture order.

    Exchanges are matched by method, URL and (when the fixture records a
    request body) canonical request body equality.  Each exchange is consumed
    once; an unmatched call raises ``AnchorTransportError`` instead of ever
    touching the network.
    """

    def __init__(self, exchanges: Sequence[Mapping[str, Any]]) -> None:
        if isinstance(exchanges, (str, bytes)) or not isinstance(exchanges, (list, tuple)):
            raise AnchorTransportError("exchanges must be a list of recorded exchanges")
        self._exchanges = [
            {**_validate_exchange(exchange, index), "used": False}
            for index, exchange in enumerate(exchanges)
        ]
        self.calls: list[dict] = []

    @classmethod
    def from_fixture(cls, fixture: Mapping[str, Any]) -> "ReplayTransport":
        if not isinstance(fixture, Mapping):
            raise AnchorTransportError("fixture must be a JSON object")
        exchanges = fixture.get("exchanges")
        if not isinstance(exchanges, list):
            raise AnchorTransportError("fixture has no exchanges list")
        return cls(exchanges)

    @classmethod
    def from_file(cls, path: Path | str) -> "ReplayTransport":
        try:
            fixture = json.loads(Path(path).read_text(encoding="utf-8"))
        except OSError as exc:
            raise AnchorTransportError("cannot read fixture %s: %s" % (path, exc)) from exc
        except json.JSONDecodeError as exc:
            raise AnchorTransportError("cannot parse fixture %s: %s" % (path, exc)) from exc
        return cls.from_fixture(fixture)

    def request(
        self,
        method: str,
        url: str,
        body: Mapping[str, Any] | None = None,
    ) -> Mapping[str, Any]:
        method_upper = str(method).upper()
        call = {
            "method": method_upper,
            "url": url,
            "body": copy.deepcopy(dict(body)) if body is not None else None,
        }
        self.calls.append(call)
        for exchange in self._exchanges:
            if exchange["used"]:
                continue
            if exchange["method"] != method_upper or exchange["url"] != url:
                continue
            recorded = exchange["request"]
            if recorded is not None:
                if body is None or canonicalise(recorded) != canonicalise(dict(body)):
                    continue
            elif body is not None:
                continue
            exchange["used"] = True
            return copy.deepcopy(exchange["response"])
        raise AnchorTransportError(
            "no recorded response for %s %s (offline fixture exhausted)" % (method_upper, url)
        )


# --------------------------------------------------------------------------- #
# Pluggable adapter interface
# --------------------------------------------------------------------------- #


class ExternalAnchorAdapter:
    """Pluggable adapter contract: ``submit`` -> ticket, ``check`` -> proof."""

    scheme = ""

    def submit(self, anchor_hash_hex: str) -> dict:
        raise NotImplementedError

    def check(self, ticket: Mapping[str, Any]) -> dict:
        raise NotImplementedError


def _request(
    transport: AnchorTransport,
    method: str,
    url: str,
    body: Mapping[str, Any] | None = None,
) -> Mapping[str, Any]:
    try:
        response = transport.request(method, url, body)
    except AnchoringError:
        raise
    except Exception as exc:  # noqa: BLE001 - fail closed across any transport fault
        raise AnchorTransportError("transport error for %s %s: %s" % (method, url, exc)) from exc
    if not isinstance(response, Mapping):
        raise AnchorTransportError("transport returned a non-object response for %s %s" % (method, url))
    return response


def _require_ticket_id(response: Mapping[str, Any]) -> str:
    ticket_id = response.get("ticket_id")
    if not isinstance(ticket_id, str) or not ticket_id:
        raise AnchorTransportError("backend response has no ticket_id")
    return ticket_id


def _require_timestamp(value: Any, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise AnchorTransportError("%s must be a non-negative integer timestamp" % name)
    return value


class TimestampAnchorAdapter(ExternalAnchorAdapter):
    """``timestamp-v1`` chain-committed timestamp calendar adapter."""

    scheme = TIMESTAMP_SCHEME

    def __init__(self, transport: AnchorTransport, endpoint: str) -> None:
        if not isinstance(endpoint, str) or not endpoint:
            raise AnchoringError("timestamp adapter needs a non-empty endpoint")
        self._transport = transport
        self._base = endpoint.rstrip("/")

    def submit(self, anchor_hash_hex: str) -> dict:
        digest = _require_hash(anchor_hash_hex)
        url = self._base + "/v1/timestamps"
        response = _request(
            self._transport,
            "POST",
            url,
            {"anchor_hash": digest, "scheme": self.scheme},
        )
        status = response.get("status")
        if status != "pending":
            raise AnchorTransportError(
                "timestamp submit expected status 'pending', got %r" % (status,)
            )
        ticket_id = _require_ticket_id(response)
        calendar = response.get("calendar")
        if not isinstance(calendar, str) or not calendar:
            raise AnchorTransportError("timestamp submit response has no calendar")
        submitted_at = _require_timestamp(response.get("submitted_at"), "submitted_at")
        return {
            "scheme": self.scheme,
            "ticket_id": ticket_id,
            "anchor_hash": digest,
            "calendar": calendar,
            "submitted_at": submitted_at,
            "status": "pending",
        }

    def check(self, ticket: Mapping[str, Any]) -> dict:
        _validate_ticket(ticket, self.scheme)
        url = self._base + "/v1/timestamps/" + quote(ticket["ticket_id"], safe="")
        response = _request(self._transport, "GET", url, None)
        status = response.get("status")
        if status == "pending":
            raise AnchorPendingError(
                "timestamp ticket %s is still pending" % ticket["ticket_id"]
            )
        if status == "failed":
            raise AnchorRejectedError(
                "timestamp ticket %s failed: %s"
                % (ticket["ticket_id"], response.get("error") or "backend refused")
            )
        if status != "complete":
            raise AnchorTransportError("timestamp check returned unknown status %r" % (status,))
        proof = response.get("proof")
        if not isinstance(proof, Mapping):
            raise AnchorTransportError("timestamp complete response has no proof object")
        return copy.deepcopy(dict(proof))


class TransparencyLogAnchorAdapter(ExternalAnchorAdapter):
    """``transparency-log-v1`` public log adapter (inclusion + checkpoint)."""

    scheme = TRANSPARENCY_LOG_SCHEME

    def __init__(self, transport: AnchorTransport, endpoint: str) -> None:
        if not isinstance(endpoint, str) or not endpoint:
            raise AnchoringError("transparency-log adapter needs a non-empty endpoint")
        self._transport = transport
        self._base = endpoint.rstrip("/")

    def submit(self, anchor_hash_hex: str) -> dict:
        digest = _require_hash(anchor_hash_hex)
        url = self._base + "/api/v1/entries"
        response = _request(
            self._transport,
            "POST",
            url,
            {"anchor_hash": digest, "scheme": self.scheme},
        )
        status = response.get("status")
        if status != "pending":
            raise AnchorTransportError(
                "transparency-log submit expected status 'pending', got %r" % (status,)
            )
        ticket_id = _require_ticket_id(response)
        log_id = response.get("log_id")
        if not isinstance(log_id, str) or not log_id:
            raise AnchorTransportError("transparency-log submit response has no log_id")
        submitted_at = _require_timestamp(response.get("submitted_at"), "submitted_at")
        return {
            "scheme": self.scheme,
            "ticket_id": ticket_id,
            "anchor_hash": digest,
            "log_id": log_id,
            "submitted_at": submitted_at,
            "status": "pending",
        }

    def check(self, ticket: Mapping[str, Any]) -> dict:
        _validate_ticket(ticket, self.scheme)
        url = self._base + "/api/v1/entries/" + quote(ticket["ticket_id"], safe="")
        response = _request(self._transport, "GET", url, None)
        status = response.get("status")
        if status == "pending":
            raise AnchorPendingError(
                "transparency-log ticket %s is still pending" % ticket["ticket_id"]
            )
        if status == "failed":
            raise AnchorRejectedError(
                "transparency-log ticket %s failed: %s"
                % (ticket["ticket_id"], response.get("error") or "log refused")
            )
        if status != "complete":
            raise AnchorTransportError(
                "transparency-log check returned unknown status %r" % (status,)
            )
        proof = response.get("proof")
        if not isinstance(proof, Mapping):
            raise AnchorTransportError("transparency-log complete response has no proof object")
        return copy.deepcopy(dict(proof))


def build_adapter(
    scheme: str,
    transport: AnchorTransport,
    endpoint: str,
) -> ExternalAnchorAdapter:
    """Construct the adapter for ``scheme`` over an injected transport."""
    if scheme == TIMESTAMP_SCHEME:
        return TimestampAnchorAdapter(transport, endpoint)
    if scheme == TRANSPARENCY_LOG_SCHEME:
        return TransparencyLogAnchorAdapter(transport, endpoint)
    raise AnchoringError("unsupported external anchor scheme %r" % (scheme,))


def _validate_ticket(ticket: Any, scheme: str) -> None:
    if not isinstance(ticket, Mapping):
        raise AnchoringError("anchor ticket must be an object")
    if ticket.get("scheme") != scheme:
        raise AnchoringError(
            "ticket scheme %r does not match adapter scheme %r"
            % (ticket.get("scheme"), scheme)
        )
    _require_hash(ticket.get("anchor_hash"))
    ticket_id = ticket.get("ticket_id")
    if not isinstance(ticket_id, str) or not ticket_id:
        raise AnchoringError("anchor ticket has no ticket_id")
    submitted_at = ticket.get("submitted_at")
    if not isinstance(submitted_at, int) or isinstance(submitted_at, bool) or submitted_at < 0:
        raise AnchoringError("anchor ticket submitted_at must be a non-negative integer")


# --------------------------------------------------------------------------- #
# Independent proof verification (no adapter, no transport)
# --------------------------------------------------------------------------- #


def _verify_hex32(value: Any, name: str) -> str:
    return _require_hex32(value, name, AnchorVerificationError)


def _verify_int(value: Any, name: str, minimum: int = 0) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise AnchorVerificationError(
            "%s must be an integer >= %d, got %r" % (name, minimum, value)
        )
    return value


def _verify_nonempty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise AnchorVerificationError("%s must be a non-empty string" % name)
    return value


def _verify_hex32_list(value: Any, name: str) -> list[bytes]:
    if not isinstance(value, list):
        raise AnchorVerificationError("%s must be a list of 32-byte hex hashes" % name)
    return [bytes.fromhex(_verify_hex32(item, "%s[%d]" % (name, index))) for index, item in enumerate(value)]


def timestamp_leaf_data(
    anchor_hash_hex: str,
    calendar: str,
    ticket_id: str,
    submitted_at: int,
) -> bytes:
    """Canonical leaf preimage committed by a ``timestamp-v1`` proof."""
    return canonicalise(
        {
            "anchor_hash": anchor_hash_hex,
            "calendar": calendar,
            "submitted_at": submitted_at,
            "ticket_id": ticket_id,
        }
    )


def timestamp_block_hash(header: bytes) -> str:
    """Double-SHA256 commitment hash over the 80-byte timestamp header."""
    if not isinstance(header, (bytes, bytearray)) or len(header) != TIMESTAMP_HEADER_BYTES:
        raise AnchorVerificationError(
            "timestamp block header must be %d bytes" % TIMESTAMP_HEADER_BYTES
        )
    return hashlib.sha256(hashlib.sha256(bytes(header)).digest()).hexdigest()


def verify_timestamp_proof(proof: Mapping[str, Any], anchor_hash_hex: str) -> None:
    """Independently verify a ``timestamp-v1`` proof binds ``anchor_hash_hex``.

    Raises ``AnchorVerificationError`` on absence, malformed fields, a hash
    mismatch, a broken Merkle path, or a header/root/hash mismatch.
    """
    if not isinstance(proof, Mapping):
        raise AnchorVerificationError("timestamp proof is absent or not an object")
    expected = _verify_hex32(anchor_hash_hex, "anchor_hash")
    if proof.get("scheme") != TIMESTAMP_SCHEME:
        raise AnchorVerificationError(
            "unsupported timestamp proof scheme %r" % (proof.get("scheme"),)
        )
    bound = _verify_hex32(proof.get("anchor_hash"), "proof.anchor_hash")
    if bound != expected:
        raise AnchorVerificationError(
            "timestamp proof binds %s, not our anchor hash %s" % (bound, expected)
        )
    ticket_id = _verify_nonempty_str(proof.get("ticket_id"), "proof.ticket_id")
    calendar = _verify_nonempty_str(proof.get("calendar"), "proof.calendar")
    submitted_at = _verify_int(proof.get("submitted_at"), "proof.submitted_at")
    confirmed_at = _verify_int(proof.get("confirmed_at"), "proof.confirmed_at")
    if confirmed_at < submitted_at:
        raise AnchorVerificationError(
            "timestamp confirmed_at %d precedes submitted_at %d" % (confirmed_at, submitted_at)
        )
    block_height = _verify_int(proof.get("block_height"), "proof.block_height")
    batch_size = _verify_int(proof.get("batch_size"), "proof.batch_size", minimum=1)
    leaf_index = _verify_int(proof.get("leaf_index"), "proof.leaf_index")
    if leaf_index >= batch_size:
        raise AnchorVerificationError(
            "timestamp leaf_index %d is outside batch_size %d" % (leaf_index, batch_size)
        )
    merkle_root = _verify_hex32(proof.get("merkle_root"), "proof.merkle_root")
    path = _verify_hex32_list(proof.get("merkle_path"), "proof.merkle_path")

    leaf = timestamp_leaf_data(expected, calendar, ticket_id, submitted_at)
    try:
        included = verify_inclusion(leaf, leaf_index, batch_size, path, merkle_root)
    except (MerkleError, ValueError) as exc:
        raise AnchorVerificationError("timestamp Merkle path is malformed: %s" % exc) from exc
    if not included:
        raise AnchorVerificationError(
            "timestamp proof does not include our anchor hash under root %s" % merkle_root
        )

    header_hex = proof.get("block_header")
    if (
        not isinstance(header_hex, str)
        or len(header_hex) != TIMESTAMP_HEADER_BYTES * 2
        or any(ch not in "0123456789abcdef" for ch in header_hex)
    ):
        raise AnchorVerificationError(
            "proof.block_header must be %d lowercase hex characters"
            % (TIMESTAMP_HEADER_BYTES * 2)
        )
    header = bytes.fromhex(header_hex)
    header_height = int.from_bytes(header[:TIMESTAMP_HEADER_HEIGHT_BYTES], "big")
    if header_height != block_height:
        raise AnchorVerificationError(
            "block header height %d does not match proof.block_height %d"
            % (header_height, block_height)
        )
    header_root = header[
        TIMESTAMP_HEADER_ROOT_OFFSET : TIMESTAMP_HEADER_ROOT_OFFSET + TIMESTAMP_HEADER_ROOT_BYTES
    ].hex()
    if header_root != merkle_root:
        raise AnchorVerificationError(
            "block header root %s does not match proof.merkle_root %s"
            % (header_root, merkle_root)
        )
    block_hash = _verify_hex32(proof.get("block_hash"), "proof.block_hash")
    if timestamp_block_hash(header) != block_hash:
        raise AnchorVerificationError(
            "proof.block_hash %s does not commit to proof.block_header" % block_hash
        )


def _verify_checkpoint_signature(
    checkpoint: Mapping[str, Any],
    log_id: str,
    tree_size: int,
    root_hash: str,
    *,
    log_pubkey: str | None,
    trusted_log_keys: Mapping[str, str] | None,
) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    body = {key: value for key, value in checkpoint.items() if key != "signature"}
    if set(body) != {"origin", "tree_size", "root_hash", "issued_at"}:
        raise AnchorVerificationError(
            "checkpoint body members are %s, expected origin/tree_size/root_hash/issued_at"
            % sorted(body)
        )
    if body.get("origin") != log_id:
        raise AnchorVerificationError(
            "checkpoint origin %r does not match proof.log_id %r" % (body.get("origin"), log_id)
        )
    if body.get("tree_size") != tree_size:
        raise AnchorVerificationError(
            "checkpoint tree_size %r does not match proof.tree_size %d"
            % (body.get("tree_size"), tree_size)
        )
    if body.get("root_hash") != root_hash:
        raise AnchorVerificationError(
            "checkpoint root_hash %r does not match proof.root_hash %s"
            % (body.get("root_hash"), root_hash)
        )
    _verify_int(body.get("issued_at"), "checkpoint.issued_at")
    signature = checkpoint.get("signature")
    if not isinstance(signature, Mapping):
        raise AnchorVerificationError("checkpoint has no signature object")
    if signature.get("alg") != "ed25519" or signature.get("hash") != "blake3":
        raise AnchorVerificationError(
            "unsupported checkpoint signature scheme %r/%r"
            % (signature.get("alg"), signature.get("hash"))
        )
    pubkey = _verify_hex32(signature.get("pubkey"), "checkpoint.signature.pubkey")
    if log_pubkey is not None:
        pinned = _verify_hex32(log_pubkey, "log_pubkey")
        if pubkey != pinned:
            raise AnchorVerificationError(
                "checkpoint was signed by %s, expected pinned log key %s" % (pubkey, pinned)
            )
    if trusted_log_keys is not None:
        if not isinstance(trusted_log_keys, Mapping):
            raise AnchorVerificationError("trusted_log_keys must be a mapping")
        if log_id not in trusted_log_keys:
            raise AnchorVerificationError("no trusted key pinned for log %r" % log_id)
        pinned = _verify_hex32(
            trusted_log_keys[log_id], "trusted_log_keys[%s]" % log_id
        )
        if pubkey != pinned:
            raise AnchorVerificationError(
                "checkpoint was signed by %s, expected trusted log key %s for %s"
                % (pubkey, pinned, log_id)
            )
    digest = blake3_hex(canonicalise(body))
    if signature.get("checkpoint_digest") != digest:
        raise AnchorVerificationError(
            "checkpoint digest %r does not match recomputed %s"
            % (signature.get("checkpoint_digest"), digest)
        )
    sig = signature.get("sig")
    if (
        not isinstance(sig, str)
        or len(sig) != 128
        or any(ch not in "0123456789abcdef" for ch in sig)
    ):
        raise AnchorVerificationError("checkpoint signature is not 64 bytes lowercase hex")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey)).verify(
            bytes.fromhex(sig), bytes.fromhex(digest)
        )
    except (InvalidSignature, ValueError) as exc:
        raise AnchorVerificationError("checkpoint signature does not verify") from exc


def verify_transparency_log_proof(
    proof: Mapping[str, Any],
    anchor_hash_hex: str,
    *,
    log_pubkey: str | None = None,
    trusted_log_keys: Mapping[str, str] | None = None,
) -> None:
    """Independently verify a ``transparency-log-v1`` proof binds our hash.

    Checks the canonical entry binding, RFC 6962 inclusion path, signed
    checkpoint body and Ed25519 signature.  ``log_pubkey`` or
    ``trusted_log_keys[log_id]`` optionally pin the log signer; a pinned but
    mismatched key fails closed.  Raises ``AnchorVerificationError``.
    """
    if not isinstance(proof, Mapping):
        raise AnchorVerificationError("transparency-log proof is absent or not an object")
    expected = _verify_hex32(anchor_hash_hex, "anchor_hash")
    if proof.get("scheme") != TRANSPARENCY_LOG_SCHEME:
        raise AnchorVerificationError(
            "unsupported transparency-log proof scheme %r" % (proof.get("scheme"),)
        )
    bound = _verify_hex32(proof.get("anchor_hash"), "proof.anchor_hash")
    if bound != expected:
        raise AnchorVerificationError(
            "transparency-log proof binds %s, not our anchor hash %s" % (bound, expected)
        )
    ticket_id = _verify_nonempty_str(proof.get("ticket_id"), "proof.ticket_id")
    log_id = _verify_nonempty_str(proof.get("log_id"), "proof.log_id")
    submitted_at = _verify_int(proof.get("submitted_at"), "proof.submitted_at")
    integrated_at = _verify_int(proof.get("integrated_at"), "proof.integrated_at")
    if integrated_at < submitted_at:
        raise AnchorVerificationError(
            "transparency-log integrated_at %d precedes submitted_at %d"
            % (integrated_at, submitted_at)
        )
    tree_size = _verify_int(proof.get("tree_size"), "proof.tree_size", minimum=1)
    log_index = _verify_int(proof.get("log_index"), "proof.log_index")
    if log_index >= tree_size:
        raise AnchorVerificationError(
            "transparency-log log_index %d is outside tree_size %d" % (log_index, tree_size)
        )
    entry = proof.get("entry")
    if not isinstance(entry, Mapping):
        raise AnchorVerificationError("transparency-log proof has no entry object")
    expected_entry = {
        "anchor_hash": expected,
        "integrated_at": integrated_at,
        "log_id": log_id,
        "submitted_at": submitted_at,
        "ticket_id": ticket_id,
    }
    if dict(entry) != expected_entry:
        raise AnchorVerificationError(
            "transparency-log entry does not bind the expected anchor hash and ticket fields"
        )
    leaf = canonicalise(expected_entry)
    root_hash = _verify_hex32(proof.get("root_hash"), "proof.root_hash")
    path = _verify_hex32_list(proof.get("inclusion_path"), "proof.inclusion_path")
    try:
        included = verify_inclusion(leaf, log_index, tree_size, path, root_hash)
    except (MerkleError, ValueError) as exc:
        raise AnchorVerificationError("transparency-log inclusion path is malformed: %s" % exc) from exc
    if not included:
        raise AnchorVerificationError(
            "transparency-log proof does not include our entry under root %s" % root_hash
        )
    leaf_hash = proof.get("leaf_hash")
    if leaf_hash is not None:
        computed = hashlib.sha256(b"\x00" + leaf).hexdigest()
        if _verify_hex32(leaf_hash, "proof.leaf_hash") != computed:
            raise AnchorVerificationError(
                "proof.leaf_hash %r does not match recomputed %s" % (leaf_hash, computed)
            )
    checkpoint = proof.get("checkpoint")
    if not isinstance(checkpoint, Mapping):
        raise AnchorVerificationError("transparency-log proof has no checkpoint object")
    _verify_checkpoint_signature(
        checkpoint,
        log_id,
        tree_size,
        root_hash,
        log_pubkey=log_pubkey,
        trusted_log_keys=trusted_log_keys,
    )


def verify_external_proof(
    proof: Mapping[str, Any] | None,
    anchor_hash_hex: str,
    *,
    log_pubkey: str | None = None,
    trusted_log_keys: Mapping[str, str] | None = None,
) -> None:
    """Verify an external anchor proof independently of its adapter.

    Absence, an unsupported scheme, a hash mismatch or any tampered field
    raises ``AnchorVerificationError`` (fail closed).
    """
    if not isinstance(proof, Mapping):
        raise AnchorVerificationError("anchor proof is absent or not an object")
    scheme = proof.get("scheme")
    if scheme == TIMESTAMP_SCHEME:
        verify_timestamp_proof(proof, anchor_hash_hex)
        return
    if scheme == TRANSPARENCY_LOG_SCHEME:
        verify_transparency_log_proof(
            proof,
            anchor_hash_hex,
            log_pubkey=log_pubkey,
            trusted_log_keys=trusted_log_keys,
        )
        return
    raise AnchorVerificationError("unsupported external anchor proof scheme %r" % (scheme,))


# --------------------------------------------------------------------------- #
# Persisted pending -> submitted -> complete/failed lifecycle store
# --------------------------------------------------------------------------- #


class AnchorLifecycleStore:
    """Persistent, idempotent lifecycle store for external anchor tickets.

    Each record is keyed deterministically by ``(scheme, anchor_hash)`` and
    stores ``pending`` (created, no ticket yet), ``submitted`` (ticket
    obtained, awaiting proof), ``complete`` (proof independently verified) or
    ``failed`` (terminal refusal or exhausted retry budget).  Every transition
    is timestamped by the injected ``clock`` and the whole store is written
    atomically after each change.  Retries are bounded by ``max_attempts``.
    """

    def __init__(
        self,
        path: Path | str,
        *,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        clock: Callable[[], int] | None = None,
    ) -> None:
        if not isinstance(max_attempts, int) or isinstance(max_attempts, bool) or max_attempts < 1:
            raise AnchorStoreError("max_attempts must be a positive integer")
        self.path = Path(path)
        self._max_attempts = max_attempts
        self._clock = clock or (lambda: int(time.time()))
        self._records: dict[str, dict] = {}
        if self.path.exists():
            self._load()

    def _now(self) -> int:
        value = self._clock()
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise AnchorStoreError("clock must return a non-negative integer timestamp")
        return value

    def _load(self) -> None:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise AnchorStoreError("cannot read anchor store %s: %s" % (self.path, exc)) from exc
        except json.JSONDecodeError as exc:
            raise AnchorStoreError("cannot parse anchor store %s: %s" % (self.path, exc)) from exc
        if not isinstance(raw, Mapping) or raw.get("schema") != LIFECYCLE_SCHEMA:
            raise AnchorStoreError("anchor store has an unsupported schema")
        records = raw.get("records")
        if not isinstance(records, Mapping):
            raise AnchorStoreError("anchor store has no records object")
        loaded: dict[str, dict] = {}
        for record_id, record in records.items():
            if not isinstance(record_id, str) or not isinstance(record, Mapping):
                raise AnchorStoreError("anchor store contains a malformed record")
            if record.get("id") != record_id:
                raise AnchorStoreError("anchor record id %r does not match its key" % (record.get("id"),))
            if record.get("state") not in LIFECYCLE_STATES:
                raise AnchorStoreError(
                    "anchor record %s has invalid state %r" % (record_id, record.get("state"))
                )
            _require_hex32(record.get("anchor_hash"), "record.anchor_hash", AnchorStoreError)
            if not isinstance(record.get("scheme"), str) or not record.get("scheme"):
                raise AnchorStoreError("anchor record %s has no scheme" % record_id)
            loaded[record_id] = copy.deepcopy(dict(record))
        self._records = loaded

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema": LIFECYCLE_SCHEMA,
            "records": self._records,
        }
        encoded = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        handle = tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=str(self.path.parent),
            prefix=self.path.name + ".",
            suffix=".tmp",
            delete=False,
        )
        tmp_name = handle.name
        try:
            with handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def _transition(self, record: dict, new_state: str, at: int) -> None:
        old_state = record["state"]
        if old_state == new_state:
            record["updated_at"] = at
            return
        record["transitions"].append({"from": old_state, "to": new_state, "at": at})
        record["state"] = new_state
        record["updated_at"] = at
        if new_state == "submitted" and record.get("submitted_at") is None:
            record["submitted_at"] = at
        if new_state == "complete" and record.get("completed_at") is None:
            record["completed_at"] = at
        if new_state == "failed" and record.get("failed_at") is None:
            record["failed_at"] = at

    def _attempt_submit(self, record: dict, adapter: ExternalAnchorAdapter, at: int) -> None:
        if record["attempts"] >= record["max_attempts"]:
            record["last_error"] = "retry budget exhausted before submit"
            self._transition(record, "failed", at)
            return
        record["attempts"] += 1
        record["updated_at"] = at
        try:
            ticket = adapter.submit(record["anchor_hash"])
            _validate_ticket(ticket, record["scheme"])
            if ticket.get("anchor_hash") != record["anchor_hash"]:
                raise AnchoringError("ticket anchor_hash does not match the record")
            if ticket.get("scheme") != record["scheme"]:
                raise AnchoringError("ticket scheme does not match the record")
        except AnchoringError as exc:
            record["last_error"] = str(exc)
            if record["attempts"] >= record["max_attempts"]:
                self._transition(record, "failed", at)
            return
        record["ticket"] = copy.deepcopy(dict(ticket))
        record["last_error"] = None
        self._transition(record, "submitted", at)

    def submit(self, adapter: ExternalAnchorAdapter, anchor_hash_hex: str) -> dict:
        """Create or return the record for ``(adapter.scheme, anchor_hash)``.

        Duplicate calls return the existing record without calling the
        adapter again (idempotent), including when the existing record is
        already submitted, complete or failed.
        """
        digest = _require_hash(anchor_hash_hex)
        scheme = adapter.scheme
        if not isinstance(scheme, str) or not scheme:
            raise AnchoringError("adapter has no scheme")
        record_id = anchor_record_id(scheme, digest)
        if record_id in self._records:
            return copy.deepcopy(self._records[record_id])
        now = self._now()
        record = {
            "id": record_id,
            "scheme": scheme,
            "anchor_hash": digest,
            "state": "pending",
            "created_at": now,
            "updated_at": now,
            "submitted_at": None,
            "completed_at": None,
            "failed_at": None,
            "attempts": 0,
            "max_attempts": self._max_attempts,
            "ticket": None,
            "proof": None,
            "last_error": None,
            "transitions": [{"from": None, "to": "pending", "at": now}],
        }
        self._records[record_id] = record
        self._attempt_submit(record, adapter, now)
        self._save()
        return copy.deepcopy(record)

    def poll(
        self,
        record_id: str,
        adapter: ExternalAnchorAdapter,
        *,
        log_pubkey: str | None = None,
        trusted_log_keys: Mapping[str, str] | None = None,
    ) -> dict:
        """Advance one record: retry pending submit, or check a submitted ticket.

        A completed proof is only persisted after ``verify_external_proof``
        accepts it.  Absence/tamper of the proof is terminal (``failed``).
        Pending responses and transport errors consume the bounded retry
        budget and mark the record ``failed`` once exhausted.
        """
        record = self._records.get(record_id)
        if record is None:
            raise AnchorStoreError("unknown anchor record %r" % (record_id,))
        if record["scheme"] != adapter.scheme:
            raise AnchorStoreError(
                "record scheme %r does not match adapter scheme %r"
                % (record["scheme"], adapter.scheme)
            )
        if record["state"] in ("complete", "failed"):
            return copy.deepcopy(record)
        now = self._now()
        if record["state"] == "pending":
            self._attempt_submit(record, adapter, now)
            self._save()
            return copy.deepcopy(record)
        if record["state"] != "submitted":
            raise AnchorStoreError("record %s has invalid state %r" % (record_id, record["state"]))
        if record["attempts"] >= record["max_attempts"]:
            record["last_error"] = "retry budget exhausted before check"
            self._transition(record, "failed", now)
            self._save()
            return copy.deepcopy(record)
        record["attempts"] += 1
        record["updated_at"] = now
        try:
            proof = adapter.check(record["ticket"])
        except AnchorPendingError as exc:
            record["last_error"] = str(exc)
            if record["attempts"] >= record["max_attempts"]:
                record["last_error"] = "still pending after %d attempts: %s" % (
                    record["attempts"],
                    exc,
                )
                self._transition(record, "failed", now)
            self._save()
            return copy.deepcopy(record)
        except AnchorRejectedError as exc:
            record["last_error"] = str(exc)
            self._transition(record, "failed", now)
            self._save()
            return copy.deepcopy(record)
        except AnchoringError as exc:
            record["last_error"] = str(exc)
            if record["attempts"] >= record["max_attempts"]:
                self._transition(record, "failed", now)
            self._save()
            return copy.deepcopy(record)
        try:
            verify_external_proof(
                proof,
                record["anchor_hash"],
                log_pubkey=log_pubkey,
                trusted_log_keys=trusted_log_keys,
            )
        except AnchorVerificationError as exc:
            record["last_error"] = "anchor proof refused: %s" % exc
            record["proof"] = None
            self._transition(record, "failed", now)
            self._save()
            return copy.deepcopy(record)
        record["proof"] = copy.deepcopy(dict(proof))
        record["last_error"] = None
        self._transition(record, "complete", now)
        self._save()
        return copy.deepcopy(record)

    def get(self, record_id: str) -> dict | None:
        record = self._records.get(record_id)
        return copy.deepcopy(record) if record is not None else None

    def records(self) -> list[dict]:
        return [
            copy.deepcopy(record)
            for record in sorted(
                self._records.values(),
                key=lambda item: (item.get("created_at", 0), item["id"]),
            )
        ]


# --------------------------------------------------------------------------- #
# CLI entrypoint
# --------------------------------------------------------------------------- #


def _hash_from_args(args: argparse.Namespace) -> str:
    if args.anchor_hash is not None and args.head is not None:
        raise AnchoringError("give either --anchor-hash or --head, not both")
    if args.anchor_hash is not None:
        return _require_hash(args.anchor_hash)
    if args.head is not None:
        try:
            head = json.loads(args.head.read_text(encoding="utf-8"))
        except OSError as exc:
            raise AnchoringError("cannot read head %s: %s" % (args.head, exc)) from exc
        except json.JSONDecodeError as exc:
            raise AnchoringError("cannot parse head %s: %s" % (args.head, exc)) from exc
        if not isinstance(head, Mapping):
            raise AnchoringError("head file is not a JSON object")
        return anchor_hash_for_head(head)
    raise AnchoringError("give --anchor-hash or --head")


def _build_cli_adapter(args: argparse.Namespace, scheme: str) -> ExternalAnchorAdapter:
    try:
        transport = ReplayTransport.from_file(args.fixture)
    except AnchorTransportError as exc:
        raise AnchoringError(str(exc)) from exc
    return build_adapter(scheme, transport, args.endpoint)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="external",
        description="Submit, poll and verify external anchors using recorded offline fixtures.",
        epilog=(
            "exit codes: 0 success, 2 usage/unreadable input, "
            "3 record failed or anchor refused"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    submit = sub.add_parser("submit", help="submit an anchor hash and persist a pending/submitted record")
    submit.add_argument("--store", required=True, type=Path, help="lifecycle store JSON path")
    submit.add_argument("--scheme", required=True, choices=SCHEMES, help="anchor adapter scheme")
    submit.add_argument("--endpoint", required=True, help="calendar or transparency-log base URL")
    submit.add_argument("--fixture", required=True, type=Path, help="recorded offline transport fixture")
    submit.add_argument("--anchor-hash", default=None, help="32-byte anchor hash hex")
    submit.add_argument("--head", default=None, type=Path, help="signed epoch head JSON (hash its H1 payload)")
    submit.add_argument("--max-attempts", type=int, default=DEFAULT_MAX_ATTEMPTS)
    submit.add_argument("--log-pubkey", default=None, help="optional pinned transparency-log Ed25519 pubkey hex")

    poll = sub.add_parser("poll", help="advance a persisted record (retry submit or check ticket)")
    poll.add_argument("--store", required=True, type=Path, help="lifecycle store JSON path")
    poll.add_argument("--record-id", required=True, help="record id returned by submit")
    poll.add_argument("--endpoint", required=True, help="calendar or transparency-log base URL")
    poll.add_argument("--fixture", required=True, type=Path, help="recorded offline transport fixture")
    poll.add_argument("--log-pubkey", default=None, help="optional pinned transparency-log Ed25519 pubkey hex")

    verify = sub.add_parser("verify", help="independently verify an external anchor proof offline")
    verify.add_argument("--proof", required=True, type=Path, help="anchor proof JSON file")
    verify.add_argument("--anchor-hash", default=None, help="32-byte anchor hash hex")
    verify.add_argument("--head", default=None, type=Path, help="signed epoch head JSON (hash its H1 payload)")
    verify.add_argument("--log-pubkey", default=None, help="optional pinned transparency-log Ed25519 pubkey hex")

    listing = sub.add_parser("list", help="print persisted anchor records")
    listing.add_argument("--store", required=True, type=Path, help="lifecycle store JSON path")

    args = parser.parse_args(argv)

    if args.command == "list":
        try:
            store = AnchorLifecycleStore(args.store)
            print(json.dumps(store.records(), indent=2, sort_keys=True))
        except (AnchorStoreError, AnchoringError, OSError) as exc:
            print("cannot list anchor store: %s" % exc, file=sys.stderr)
            return 2
        return 0

    if args.command == "verify":
        try:
            anchor_hex = _hash_from_args(args)
            proof = json.loads(args.proof.read_text(encoding="utf-8"))
        except (AnchoringError, OSError, json.JSONDecodeError) as exc:
            print("cannot verify anchor: %s" % exc, file=sys.stderr)
            return 2
        try:
            verify_external_proof(proof, anchor_hex, log_pubkey=args.log_pubkey)
        except AnchorVerificationError as exc:
            print("anchor refused: %s" % exc, file=sys.stderr)
            return 3
        print("verified: %s" % proof.get("scheme"))
        return 0

    if args.command == "submit":
        try:
            anchor_hex = _hash_from_args(args)
            store = AnchorLifecycleStore(args.store, max_attempts=args.max_attempts)
            adapter = _build_cli_adapter(args, args.scheme)
            record = store.submit(adapter, anchor_hex)
        except (AnchoringError, OSError) as exc:
            print("cannot submit anchor: %s" % exc, file=sys.stderr)
            return 2
        print(json.dumps(record, indent=2, sort_keys=True))
        return 3 if record["state"] == "failed" else 0

    if args.command == "poll":
        try:
            store = AnchorLifecycleStore(args.store)
            record = store.get(args.record_id)
            if record is None:
                raise AnchorStoreError("unknown anchor record %r" % (args.record_id,))
            adapter = _build_cli_adapter(args, record["scheme"])
            updated = store.poll(
                args.record_id,
                adapter,
                log_pubkey=args.log_pubkey,
            )
        except (AnchoringError, OSError) as exc:
            print("cannot poll anchor: %s" % exc, file=sys.stderr)
            return 2
        print(json.dumps(updated, indent=2, sort_keys=True))
        return 3 if updated["state"] == "failed" else 0

    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
