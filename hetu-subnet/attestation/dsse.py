"""DSSE v1.0.2 envelopes for in-toto attestations.

Implements the protocol and JSON envelope from the DSSE specification
(``dsse-lf/dsse``, protocol dated 2024-05-10, version 1.0.2):

    SIGNATURE = Sign(PAE(UTF8(PAYLOAD_TYPE), SERIALIZED_BODY))
    PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body

The envelope is the in-toto Attestation Framework's recommended envelope
layer: ``payloadType`` is ``application/vnd.in-toto+json`` or
``application/vnd.in-toto.<predicate>+json``, ``payload`` is the base64 of the
serialized Statement, and ``signatures`` is a non-empty array of
``{keyid?, sig}``.

``keyid`` is an unauthenticated hint (DSSE protocol, "KEYID ... MUST NOT be
used for security decisions"). Verification therefore tries the hinted key
first and then every other trusted key; a signature is accepted only when the
Ed25519 check over the PAE bytes succeeds against a trusted key.

Key identifiers follow the convention used across the in-toto ecosystem
(``in-toto/witness``): ``keyid = sha256(raw 32-byte Ed25519 public key)`` in
lowercase hex.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from verifier.verify_witness import _crypto, _is_hex64

from .errors import AttestationError

DSSE_VERSION = "DSSEv1"
PAYLOAD_TYPE_GENERIC = "application/vnd.in-toto+json"
PAYLOAD_TYPE_PREFIX = "application/vnd.in-toto."
PAYLOAD_TYPE_SUFFIX = "+json"
_PAYLOAD_TOKEN_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789._-")


def keyid_for_pubkey(pubkey_hex: str) -> str:
    """Return the in-toto keyid (sha256 hex) for a 32-byte Ed25519 public key."""
    if not _is_hex64(pubkey_hex):
        raise AttestationError("invalid_key", "pubkey", "must be 64 lowercase hex characters")
    return hashlib.sha256(bytes.fromhex(pubkey_hex)).hexdigest()


def pae(payload_type: str, payload: bytes) -> bytes:
    """Pre-Authentication Encoding: ``DSSEv1 <len(type)> <type> <len(body)> <body>``."""
    if not isinstance(payload_type, str) or not payload_type:
        raise AttestationError("invalid_envelope", "payloadType", "must be a non-empty string")
    if not isinstance(payload, (bytes, bytearray)):
        raise AttestationError("invalid_envelope", "payload", "must be bytes")
    type_bytes = payload_type.encode("utf-8")
    body = bytes(payload)
    return (
        b"DSSEv1 "
        + str(len(type_bytes)).encode("ascii")
        + b" "
        + type_bytes
        + b" "
        + str(len(body)).encode("ascii")
        + b" "
        + body
    )


def is_intoto_payload_type(payload_type: Any) -> bool:
    """True for ``application/vnd.in-toto+json`` or ``application/vnd.in-toto.<pred>+json``."""
    if not isinstance(payload_type, str) or not payload_type:
        return False
    if payload_type == PAYLOAD_TYPE_GENERIC:
        return True
    if not payload_type.startswith(PAYLOAD_TYPE_PREFIX) or not payload_type.endswith(PAYLOAD_TYPE_SUFFIX):
        return False
    token = payload_type[len(PAYLOAD_TYPE_PREFIX) : -len(PAYLOAD_TYPE_SUFFIX)]
    return bool(token) and token[0] in _PAYLOAD_TOKEN_CHARS and set(token) <= _PAYLOAD_TOKEN_CHARS


def _b64decode(value: Any, path: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise AttestationError("invalid_envelope", path, "must be a non-empty base64 string")
    text = value.strip()
    padded = text + "=" * (-len(text) % 4)
    for altchars in (None, b"-_"):
        try:
            return base64.b64decode(padded, altchars=altchars, validate=True)
        except (binascii.Error, ValueError):
            continue
    raise AttestationError("invalid_envelope", path, "is not valid base64")


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


@dataclass(frozen=True)
class Signature:
    keyid: str
    sig: bytes

    def to_json(self) -> dict[str, str]:
        return {"keyid": self.keyid, "sig": _b64encode(self.sig)}


@dataclass(frozen=True)
class Envelope:
    payload_type: str
    payload: bytes
    signatures: tuple[Signature, ...]

    def to_json(self) -> dict[str, Any]:
        return {
            "payloadType": self.payload_type,
            "payload": _b64encode(self.payload),
            "signatures": [signature.to_json() for signature in self.signatures],
        }

    def payload_json(self) -> Any:
        """Decode the payload as UTF-8 JSON; refuse anything else."""
        try:
            text = self.payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AttestationError("invalid_envelope", "payload", "is not valid UTF-8: %s" % exc) from None
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise AttestationError(
                "invalid_envelope",
                "payload",
                "is not valid JSON: %s at line %d column %d" % (exc.msg, exc.lineno, exc.colno),
            ) from None

    def digest_sha256(self) -> str:
        """SHA-256 of the canonical envelope JSON (for ``inputAttestations`` references)."""
        canonical = json.dumps(self.to_json(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def parse_envelope(document: Any, *, require_intoto: bool = True) -> Envelope:
    """Parse a DSSE JSON envelope from a mapping, JSON string or UTF-8 bytes."""
    raw = _load_object(document, "envelope")
    payload_type = raw.get("payloadType")
    if not isinstance(payload_type, str) or not payload_type:
        raise AttestationError("invalid_envelope", "payloadType", "is required and must be a non-empty string")
    if require_intoto and not is_intoto_payload_type(payload_type):
        raise AttestationError(
            "invalid_envelope",
            "payloadType",
            "must be application/vnd.in-toto+json or application/vnd.in-toto.<predicate>+json, got %r"
            % (payload_type,),
        )
    if "payload" not in raw:
        raise AttestationError("invalid_envelope", "payload", "is required")
    payload = _b64decode(raw["payload"], "payload")
    signatures_raw = raw.get("signatures")
    if not isinstance(signatures_raw, list) or not signatures_raw:
        raise AttestationError("invalid_envelope", "signatures", "must be a non-empty array")
    signatures: list[Signature] = []
    for index, item in enumerate(signatures_raw):
        path = "signatures[%d]" % index
        if not isinstance(item, Mapping):
            raise AttestationError("invalid_envelope", path, "must be a JSON object")
        if "sig" not in item:
            raise AttestationError("invalid_envelope", path + ".sig", "is required")
        sig = _b64decode(item["sig"], path + ".sig")
        keyid = item.get("keyid", "")
        if keyid is None:
            keyid = ""
        if not isinstance(keyid, str):
            raise AttestationError("invalid_envelope", path + ".keyid", "must be a string when present")
        signatures.append(Signature(keyid=keyid, sig=sig))
    return Envelope(payload_type=payload_type, payload=payload, signatures=tuple(signatures))


def _load_object(document: Any, what: str) -> Mapping[str, Any]:
    if isinstance(document, Mapping):
        return document
    if isinstance(document, bytes):
        try:
            document = document.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AttestationError("invalid_envelope", "$", "%s is not valid UTF-8: %s" % (what, exc)) from None
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except json.JSONDecodeError as exc:
            raise AttestationError(
                "invalid_envelope",
                "$",
                "%s is not valid JSON: %s at line %d column %d" % (what, exc.msg, exc.lineno, exc.colno),
            ) from None
    if not isinstance(document, Mapping):
        raise AttestationError("invalid_envelope", "$", "%s must be a JSON object" % what)
    return document


def sign_envelope(
    payload_type: str,
    payload: bytes,
    private_key_hex: str,
    *,
    keyid: str | None = None,
    require_intoto: bool = True,
) -> dict[str, Any]:
    """Sign ``payload`` with Ed25519 over the DSSE PAE; return the envelope JSON."""
    if require_intoto and not is_intoto_payload_type(payload_type):
        raise AttestationError(
            "invalid_envelope",
            "payloadType",
            "must be application/vnd.in-toto+json or application/vnd.in-toto.<predicate>+json, got %r"
            % (payload_type,),
        )
    if not isinstance(payload_type, str) or not payload_type:
        raise AttestationError("invalid_envelope", "payloadType", "must be a non-empty string")
    if not isinstance(payload, (bytes, bytearray)):
        raise AttestationError("invalid_envelope", "payload", "must be bytes")
    crypto = _crypto()
    try:
        private = crypto["Ed25519PrivateKey"].from_private_bytes(bytes.fromhex(private_key_hex.strip()))
    except (ValueError, TypeError) as exc:
        raise AttestationError("invalid_key", "key", "signing key is not 32-byte hex: %s" % exc) from None
    pubkey_hex = (
        private.public_key()
        .public_bytes(crypto["serialization"].Encoding.Raw, crypto["serialization"].PublicFormat.Raw)
        .hex()
    )
    derived_keyid = keyid_for_pubkey(pubkey_hex)
    if keyid is not None and keyid != derived_keyid:
        raise AttestationError(
            "invalid_key",
            "keyid",
            "keyid %r does not match sha256(pubkey) %s" % (keyid, derived_keyid),
        )
    signature = private.sign(pae(payload_type, bytes(payload)))
    return {
        "payloadType": payload_type,
        "payload": _b64encode(bytes(payload)),
        "signatures": [{"keyid": derived_keyid, "sig": _b64encode(signature)}],
    }


def sign_envelope_json(
    payload_type: str,
    payload: bytes,
    private_key_hex: str,
    *,
    keyid: str | None = None,
    require_intoto: bool = True,
) -> str:
    """Same as :func:`sign_envelope` but returns compact JSON text."""
    return json.dumps(
        sign_envelope(payload_type, payload, private_key_hex, keyid=keyid, require_intoto=require_intoto),
        sort_keys=True,
    )


@dataclass(frozen=True)
class EnvelopeVerification:
    """Result of checking an envelope's signatures against trusted keys."""

    valid_signers: tuple[str, ...]
    invalid_signatures: int
    unknown_keyids: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return bool(self.valid_signers)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "valid_signers": list(self.valid_signers),
            "invalid_signatures": self.invalid_signatures,
            "unknown_keyids": list(self.unknown_keyids),
        }


def _normalise_trusted(trusted_keys: Mapping[str, str] | Sequence[str] | None) -> dict[str, str]:
    if trusted_keys is None:
        return {}
    if isinstance(trusted_keys, Mapping):
        result: dict[str, str] = {}
        for keyid, pubkey in trusted_keys.items():
            if not isinstance(keyid, str) or not _is_hex64(pubkey):
                raise AttestationError("invalid_key", "trusted_keys", "entries must map keyid to 64-hex pubkey")
            result[keyid] = pubkey
        return result
    result = {}
    for pubkey in trusted_keys:
        if not _is_hex64(pubkey):
            raise AttestationError("invalid_key", "trusted_keys", "pubkeys must be 64 lowercase hex characters")
        result[keyid_for_pubkey(pubkey)] = pubkey
    return result


def verify_envelope(
    envelope: Envelope | Mapping[str, Any],
    trusted_keys: Mapping[str, str] | Sequence[str] | None,
    *,
    require_keyid: bool = False,
) -> EnvelopeVerification:
    """Verify at least one DSSE signature against the trusted Ed25519 keys.

    ``keyid`` is only a hint: when it names a trusted key that key is tried
    first, otherwise every trusted key is tried. ``require_keyid=True`` refuses
    signatures whose keyid is absent from ``trusted_keys`` (strict mode).
    """
    env = envelope if isinstance(envelope, Envelope) else parse_envelope(envelope)
    trusted = _normalise_trusted(trusted_keys)
    crypto = _crypto()
    message = pae(env.payload_type, env.payload)
    valid: list[str] = []
    invalid = 0
    unknown: list[str] = []
    for signature in env.signatures:
        if require_keyid and signature.keyid not in trusted:
            unknown.append(signature.keyid)
            invalid += 1
            continue
        candidates: list[tuple[str, str]] = []
        if signature.keyid in trusted:
            candidates.append((signature.keyid, trusted[signature.keyid]))
        elif signature.keyid:
            unknown.append(signature.keyid)
        candidates.extend((keyid, pubkey) for keyid, pubkey in trusted.items() if keyid != signature.keyid)
        matched = False
        for keyid, pubkey in candidates:
            try:
                public = crypto["Ed25519PublicKey"].from_public_bytes(bytes.fromhex(pubkey))
                public.verify(signature.sig, message)
            except Exception:
                continue
            matched = True
            if keyid not in valid:
                valid.append(keyid)
            break
        if not matched:
            invalid += 1
    return EnvelopeVerification(
        valid_signers=tuple(valid),
        invalid_signatures=invalid,
        unknown_keyids=tuple(dict.fromkeys(unknown)),
    )
