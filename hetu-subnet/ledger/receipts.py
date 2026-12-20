#!/usr/bin/env python3
"""Receipt ingestion: verify signed receipts against a revocable trust store.

A receipt is a canonical JSON envelope signed with the same recipe as the rest
of Hetu: RFC 8785 canonical JSON over the envelope minus ``signature``, a
BLAKE3-256 digest of those bytes, and an Ed25519 signature over the digest::

    {
      "schema": "hetu-receipt/1",
      "receipt_id": "urn:uuid:...",
      "issuer": "<64 lowercase hex Ed25519 public key>",
      "issued_at": 1700000000,
      "body": { ... canonical JSON, integers only, no floats ... },
      "signature": {
        "alg": "ed25519",
        "canonicalisation": "RFC8785",
        "hash": "blake3",
        "pubkey": "<must equal issuer>",
        "sig": "<128 lowercase hex>",
        "receipt_digest": "<BLAKE3 of the canonical envelope minus signature>"
      }
    }

Ingestion is fail-closed and names every rejection: ``malformed``,
``bad_signature``, ``unknown_key``, ``key_revoked``, ``key_expired``,
``key_not_yet_valid``, ``replay`` (outside the freshness window), and
``conflict`` (same receipt id, different content). A receipt id already
applied with identical content is an idempotent duplicate: the prior result is
returned, ``applied`` is false, and the store is not mutated.

The trust store is operator-held JSON; nothing here discovers keys over a
network or contacts a chain. Time is always an explicit integer ``now`` so
vectors and replays are deterministic.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from verifier.verify_witness import (  # noqa: E402
    CanonicalisationError,
    _is_hex64,
    blake3_hex,
    canonicalise,
)

RECEIPT_SCHEMA = "hetu-receipt/1"
TRUST_SCHEMA = "hetu-key-trust/1"
STORE_SCHEMA = "hetu-receipt-store/1"
VECTORS_SCHEMA = "hetu-receipt-vectors/1"

RECEIPT_FIELDS = ("schema", "receipt_id", "issuer", "issued_at", "body", "signature")
SIGNATURE_FIELDS = ("alg", "canonicalisation", "hash", "pubkey", "sig", "receipt_digest")
TRUST_KEY_FIELDS = ("pubkey", "label", "not_before", "expires_at", "revoked", "revoked_at")
STORE_ENTRY_FIELDS = (
    "receipt_id",
    "content_digest",
    "issuer",
    "issued_at",
    "sequence",
    "applied_at",
    "result",
)

REASONS = (
    "malformed",
    "bad_signature",
    "unknown_key",
    "key_revoked",
    "key_expired",
    "key_not_yet_valid",
    "replay",
    "conflict",
)

_HEX128 = set("0123456789abcdef")


class ReceiptError(ValueError):
    """A receipt, trust store or store file was rejected with a named reason."""

    def __init__(self, reason: str, detail: str) -> None:
        self.reason = reason
        self.detail = detail
        super().__init__("%s: %s" % (reason, detail))

    def as_dict(self) -> dict:
        return {"ok": False, "reason": self.reason, "detail": self.detail}


def _is_hex(value: Any, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and set(value) <= _HEX128
    )


def _is_time(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _require_time(value: Any, name: str) -> int:
    if not _is_time(value):
        raise ReceiptError("malformed", "%s must be a non-negative integer, got %r" % (name, value))
    return value


def _require_window(name: str, value: Any, *, allow_none: bool) -> int | None:
    if value is None and allow_none:
        return None
    if not _is_time(value):
        raise ReceiptError(
            "malformed",
            "%s must be %sa non-negative integer, got %r"
            % (name, "null or " if allow_none else "", value),
        )
    return value


def _canonical_bytes(value: Any, what: str) -> bytes:
    try:
        return canonicalise(value)
    except CanonicalisationError as exc:
        raise ReceiptError("malformed", "%s is not canonicalisable: %s" % (what, exc)) from None


def _validate_receipt_id(value: Any) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 256:
        raise ReceiptError("malformed", "receipt_id must be a non-empty string of at most 256 characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ReceiptError("malformed", "receipt_id must not contain whitespace or control characters")
    return value


def _validate_unsigned(receipt: Mapping[str, Any]) -> None:
    if not isinstance(receipt, Mapping):
        raise ReceiptError("malformed", "receipt must be an object, got %s" % type(receipt).__name__)
    if any(not isinstance(key, str) for key in receipt):
        raise ReceiptError("malformed", "receipt member names must be strings")
    expected = tuple(name for name in RECEIPT_FIELDS if name != "signature")
    missing = [name for name in expected if name not in receipt]
    if missing:
        raise ReceiptError("malformed", "receipt is missing members: %s" % ", ".join(missing))
    unknown = sorted(set(receipt) - set(expected))
    if unknown:
        raise ReceiptError("malformed", "receipt has unknown members: %s" % ", ".join(unknown))
    if receipt["schema"] != RECEIPT_SCHEMA:
        raise ReceiptError("malformed", "unsupported receipt schema %r" % (receipt["schema"],))
    _validate_receipt_id(receipt["receipt_id"])
    if not _is_hex64(receipt["issuer"]):
        raise ReceiptError("malformed", "issuer must be a 64-character lowercase hex Ed25519 public key")
    _require_time(receipt["issued_at"], "issued_at")
    if not isinstance(receipt["body"], Mapping):
        raise ReceiptError("malformed", "body must be an object, got %s" % type(receipt["body"]).__name__)
    _canonical_bytes(receipt["body"], "receipt body")


def validate_receipt(receipt: Mapping[str, Any]) -> None:
    """Validate receipt envelope structure; raise ``ReceiptError(malformed)``."""
    if not isinstance(receipt, Mapping):
        raise ReceiptError("malformed", "receipt must be an object, got %s" % type(receipt).__name__)
    _validate_unsigned({key: value for key, value in receipt.items() if key != "signature"})
    signature = receipt.get("signature")
    if not isinstance(signature, Mapping):
        raise ReceiptError("malformed", "receipt has no signature object")
    if any(not isinstance(key, str) for key in signature):
        raise ReceiptError("malformed", "signature member names must be strings")
    missing = [name for name in SIGNATURE_FIELDS if name not in signature]
    if missing:
        raise ReceiptError("malformed", "signature is missing members: %s" % ", ".join(missing))
    unknown = sorted(set(signature) - set(SIGNATURE_FIELDS))
    if unknown:
        raise ReceiptError("malformed", "signature has unknown members: %s" % ", ".join(unknown))
    if signature["alg"] != "ed25519" or signature["hash"] != "blake3" or signature["canonicalisation"] != "RFC8785":
        raise ReceiptError(
            "malformed",
            "unsupported signature scheme %r/%r/%r"
            % (signature["alg"], signature["canonicalisation"], signature["hash"]),
        )
    if not _is_hex64(signature["pubkey"]):
        raise ReceiptError("malformed", "signature pubkey must be 64 lowercase hex characters")
    if not _is_hex(signature["sig"], 128):
        raise ReceiptError("malformed", "signature sig must be 128 lowercase hex characters")
    if not _is_hex64(signature["receipt_digest"]):
        raise ReceiptError("malformed", "signature receipt_digest must be 64 lowercase hex characters")


def receipt_digest(receipt: Mapping[str, Any]) -> str:
    """BLAKE3 hex digest over the canonical receipt envelope minus ``signature``."""
    if not isinstance(receipt, Mapping):
        raise ReceiptError("malformed", "receipt must be an object, got %s" % type(receipt).__name__)
    body = {key: value for key, value in receipt.items() if key != "signature"}
    return blake3_hex(_canonical_bytes(body, "receipt envelope"))


def sign_receipt(receipt: Mapping[str, Any], private_key_hex: str) -> dict:
    """Return a copy of the unsigned receipt envelope with a valid signature."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if not isinstance(receipt, Mapping):
        raise ReceiptError("malformed", "receipt must be an object, got %s" % type(receipt).__name__)
    unsigned = {key: copy.deepcopy(value) for key, value in receipt.items() if key != "signature"}
    _validate_unsigned(unsigned)
    try:
        private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex.strip()))
    except (ValueError, TypeError) as exc:
        raise ReceiptError("malformed", "signing key is not 32-byte hex: %s" % exc) from None
    public_hex = (
        private.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    if unsigned["issuer"] != public_hex:
        raise ReceiptError(
            "malformed",
            "receipt issuer %s does not match the signing key %s" % (unsigned["issuer"], public_hex),
        )
    digest = receipt_digest(unsigned)
    signed = unsigned
    signed["signature"] = {
        "alg": "ed25519",
        "canonicalisation": "RFC8785",
        "hash": "blake3",
        "pubkey": public_hex,
        "sig": private.sign(bytes.fromhex(digest)).hex(),
        "receipt_digest": digest,
    }
    return signed


def parse_receipt(document: Any) -> dict:
    """Parse a receipt from a mapping, JSON string or UTF-8 bytes; validate shape."""
    if isinstance(document, Mapping):
        raw: Any = copy.deepcopy(dict(document))
    else:
        if isinstance(document, bytes):
            try:
                document = document.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ReceiptError("malformed", "receipt input is not valid UTF-8: %s" % exc) from None
        if isinstance(document, str):
            try:
                raw = json.loads(document)
            except json.JSONDecodeError as exc:
                raise ReceiptError(
                    "malformed",
                    "receipt input is not valid JSON: %s at line %d column %d"
                    % (exc.msg, exc.lineno, exc.colno),
                ) from None
        else:
            raise ReceiptError(
                "malformed",
                "receipt must be an object, JSON string or bytes, got %s" % type(document).__name__,
            )
    validate_receipt(raw)
    return raw


def verify_receipt(receipt: Mapping[str, Any], public_key_hex: str | None = None) -> bool:
    """Verify the receipt's Ed25519 signature over its canonical digest.

    Structural faults raise ``ReceiptError(malformed)``; a scheme mismatch,
    embedded/issuer key mismatch, digest mismatch or invalid signature returns
    ``False``. ``public_key_hex`` optionally pins the expected signer.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    validate_receipt(receipt)
    signature = receipt["signature"]
    if signature["pubkey"] != receipt["issuer"]:
        return False
    if public_key_hex is not None:
        if not isinstance(public_key_hex, str) or public_key_hex.lower() != signature["pubkey"]:
            return False
    digest = receipt_digest(receipt)
    if signature["receipt_digest"] != digest:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(signature["pubkey"])).verify(
            bytes.fromhex(signature["sig"]), bytes.fromhex(digest)
        )
    except (InvalidSignature, ValueError):
        return False
    return True


# --------------------------------------------------------------------------- #
# Trust store
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class TrustedKey:
    """One operator-trusted Ed25519 signer and its validity window."""

    pubkey: str
    not_before: int = 0
    expires_at: int | None = None
    revoked: bool = False
    revoked_at: int | None = None
    label: str | None = None

    def as_dict(self) -> dict:
        payload: dict[str, Any] = {"pubkey": self.pubkey}
        if self.label is not None:
            payload["label"] = self.label
        payload["not_before"] = self.not_before
        payload["expires_at"] = self.expires_at
        payload["revoked"] = self.revoked
        payload["revoked_at"] = self.revoked_at
        return payload


class TrustStore:
    """Operator-held key trust store with expiry and revocation."""

    def __init__(self, keys: Sequence[TrustedKey]) -> None:
        by_pubkey: dict[str, TrustedKey] = {}
        for key in keys:
            if not isinstance(key, TrustedKey):
                raise ReceiptError("malformed", "trust store keys must be TrustedKey values")
            if key.pubkey in by_pubkey:
                raise ReceiptError("malformed", "trust store contains duplicate pubkey %s" % key.pubkey)
            by_pubkey[key.pubkey] = key
        self._keys = by_pubkey

    @property
    def keys(self) -> tuple[TrustedKey, ...]:
        return tuple(self._keys.values())

    def __contains__(self, pubkey: object) -> bool:
        return pubkey in self._keys

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any]) -> "TrustStore":
        if not isinstance(payload, Mapping):
            raise ReceiptError("malformed", "trust store must be a JSON object")
        if any(not isinstance(key, str) for key in payload):
            raise ReceiptError("malformed", "trust store member names must be strings")
        unknown_top = sorted(set(payload) - {"schema", "keys"})
        if unknown_top:
            raise ReceiptError("malformed", "trust store has unknown members: %s" % ", ".join(unknown_top))
        schema = payload.get("schema")
        if schema is not None and schema != TRUST_SCHEMA:
            raise ReceiptError("malformed", "unsupported trust store schema %r" % (schema,))
        raw_keys = payload.get("keys")
        if not isinstance(raw_keys, list):
            raise ReceiptError("malformed", "trust store keys must be an array")
        keys: list[TrustedKey] = []
        for index, raw in enumerate(raw_keys):
            if not isinstance(raw, Mapping):
                raise ReceiptError("malformed", "trust store keys[%d] must be an object" % index)
            if any(not isinstance(key, str) for key in raw):
                raise ReceiptError("malformed", "trust store keys[%d] member names must be strings" % index)
            unknown = sorted(set(raw) - set(TRUST_KEY_FIELDS))
            if unknown:
                raise ReceiptError(
                    "malformed", "trust store keys[%d] has unknown members: %s" % (index, ", ".join(unknown))
                )
            pubkey = raw.get("pubkey")
            if not _is_hex64(pubkey):
                raise ReceiptError(
                    "malformed", "trust store keys[%d].pubkey must be 64 lowercase hex characters" % index
                )
            not_before = _require_window("trust store keys[%d].not_before" % index, raw.get("not_before", 0), allow_none=False)
            expires_at = _require_window(
                "trust store keys[%d].expires_at" % index, raw.get("expires_at"), allow_none=True
            )
            if expires_at is not None and expires_at <= not_before:
                raise ReceiptError(
                    "malformed",
                    "trust store keys[%d].expires_at must be greater than not_before" % index,
                )
            revoked = raw.get("revoked", False)
            if not isinstance(revoked, bool):
                raise ReceiptError("malformed", "trust store keys[%d].revoked must be a boolean" % index)
            revoked_at = _require_window(
                "trust store keys[%d].revoked_at" % index, raw.get("revoked_at"), allow_none=True
            )
            label = raw.get("label")
            if label is not None and not isinstance(label, str):
                raise ReceiptError("malformed", "trust store keys[%d].label must be a string" % index)
            keys.append(
                TrustedKey(
                    pubkey=pubkey,
                    not_before=not_before,
                    expires_at=expires_at,
                    revoked=revoked,
                    revoked_at=revoked_at,
                    label=label,
                )
            )
        return cls(keys)

    def to_dict(self) -> dict:
        return {
            "schema": TRUST_SCHEMA,
            "keys": [key.as_dict() for key in self._keys.values()],
        }

    def resolve(self, pubkey: str, now: int) -> TrustedKey:
        """Resolve ``pubkey`` at ``now`` or raise a named ``ReceiptError``."""
        _require_time(now, "now")
        key = self._keys.get(pubkey)
        if key is None:
            raise ReceiptError("unknown_key", "signer %s is not in the trust store" % pubkey)
        if key.revoked:
            raise ReceiptError("key_revoked", "signer %s is revoked in the trust store" % pubkey)
        if key.revoked_at is not None and now >= key.revoked_at:
            raise ReceiptError(
                "key_revoked",
                "signer %s was revoked at %d (now %d)" % (pubkey, key.revoked_at, now),
            )
        if now < key.not_before:
            raise ReceiptError(
                "key_not_yet_valid",
                "signer %s is not valid before %d (now %d)" % (pubkey, key.not_before, now),
            )
        if key.expires_at is not None and now >= key.expires_at:
            raise ReceiptError(
                "key_expired",
                "signer %s expired at %d (now %d)" % (pubkey, key.expires_at, now),
            )
        return key


def load_trust_store(source: "TrustStore | Mapping[str, Any] | str | Path") -> TrustStore:
    """Load a trust store from a mapping, JSON file path or existing store."""
    if isinstance(source, TrustStore):
        return source
    if isinstance(source, Mapping):
        return TrustStore.from_mapping(source)
    try:
        payload = json.loads(Path(source).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReceiptError("malformed", "trust store cannot be read: %s" % exc) from None
    return TrustStore.from_mapping(payload)


# --------------------------------------------------------------------------- #
# Receipt store: idempotent application and conflict detection
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class IngestResult:
    """Outcome of one ingestion call; ``duplicate`` carries the prior result."""

    status: str
    applied: bool
    receipt_id: str
    content_digest: str
    signer: str
    sequence: int
    result: dict

    def as_dict(self) -> dict:
        return {
            "ok": True,
            "status": self.status,
            "applied": self.applied,
            "receipt_id": self.receipt_id,
            "content_digest": self.content_digest,
            "signer": self.signer,
            "sequence": self.sequence,
            "result": copy.deepcopy(self.result),
        }


def _check_freshness(
    receipt: Mapping[str, Any],
    *,
    now: int,
    max_age_s: int | None,
    max_skew_s: int,
) -> None:
    issued_at = receipt["issued_at"]
    if max_age_s is not None and now - issued_at > max_age_s:
        raise ReceiptError(
            "replay",
            "receipt %s is stale: issued_at %d, now %d, max_age_s %d"
            % (receipt["receipt_id"], issued_at, now, max_age_s),
        )
    if issued_at > now + max_skew_s:
        raise ReceiptError(
            "replay",
            "receipt %s is dated in the future: issued_at %d, now %d, max_skew_s %d"
            % (receipt["receipt_id"], issued_at, now, max_skew_s),
        )


def _validate_store_entry(receipt_id: str, entry: Any) -> dict:
    if not isinstance(entry, Mapping):
        raise ReceiptError("malformed", "store entry %r must be an object" % (receipt_id,))
    if any(not isinstance(key, str) for key in entry):
        raise ReceiptError("malformed", "store entry %r member names must be strings" % (receipt_id,))
    unknown = sorted(set(entry) - set(STORE_ENTRY_FIELDS))
    if unknown:
        raise ReceiptError("malformed", "store entry %r has unknown members: %s" % (receipt_id, ", ".join(unknown)))
    missing = [name for name in STORE_ENTRY_FIELDS if name not in entry]
    if missing:
        raise ReceiptError("malformed", "store entry %r is missing members: %s" % (receipt_id, ", ".join(missing)))
    if entry["receipt_id"] != receipt_id:
        raise ReceiptError("malformed", "store entry key %r does not match receipt_id %r" % (receipt_id, entry["receipt_id"]))
    _validate_receipt_id(entry["receipt_id"])
    if not _is_hex64(entry["content_digest"]):
        raise ReceiptError("malformed", "store entry %r content_digest is not 64 lowercase hex" % (receipt_id,))
    if not _is_hex64(entry["issuer"]):
        raise ReceiptError("malformed", "store entry %r issuer is not 64 lowercase hex" % (receipt_id,))
    _require_time(entry["issued_at"], "store entry %r issued_at" % (receipt_id,))
    _require_time(entry["sequence"], "store entry %r sequence" % (receipt_id,))
    if entry["sequence"] < 1:
        raise ReceiptError("malformed", "store entry %r sequence must be >= 1" % (receipt_id,))
    _require_time(entry["applied_at"], "store entry %r applied_at" % (receipt_id,))
    if not isinstance(entry["result"], Mapping):
        raise ReceiptError("malformed", "store entry %r result must be an object" % (receipt_id,))
    return copy.deepcopy(dict(entry))


class ReceiptStore:
    """Deterministic receipt application log keyed by ``receipt_id``."""

    def __init__(self, entries: Mapping[str, Mapping[str, Any]] | None = None, next_sequence: int = 1) -> None:
        _require_time(next_sequence, "next_sequence")
        if next_sequence < 1:
            raise ReceiptError("malformed", "next_sequence must be >= 1")
        self._entries: dict[str, dict] = {}
        if entries is not None:
            if not isinstance(entries, Mapping):
                raise ReceiptError("malformed", "receipt store entries must be an object")
            for receipt_id, entry in entries.items():
                if not isinstance(receipt_id, str):
                    raise ReceiptError("malformed", "receipt store entry keys must be strings")
                self._entries[receipt_id] = _validate_store_entry(receipt_id, entry)
        sequences = [entry["sequence"] for entry in self._entries.values()]
        if len(set(sequences)) != len(sequences):
            raise ReceiptError("malformed", "receipt store contains duplicate sequence numbers")
        if sequences and next_sequence <= max(sequences):
            raise ReceiptError("malformed", "receipt store next_sequence must exceed every stored sequence")
        self._next_sequence = next_sequence

    @property
    def next_sequence(self) -> int:
        return self._next_sequence

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, receipt_id: object) -> bool:
        return receipt_id in self._entries

    def get(self, receipt_id: str) -> dict | None:
        entry = self._entries.get(receipt_id)
        return copy.deepcopy(entry) if entry is not None else None

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any]) -> "ReceiptStore":
        if not isinstance(payload, Mapping):
            raise ReceiptError("malformed", "receipt store must be a JSON object")
        if any(not isinstance(key, str) for key in payload):
            raise ReceiptError("malformed", "receipt store member names must be strings")
        unknown = sorted(set(payload) - {"schema", "next_sequence", "entries"})
        if unknown:
            raise ReceiptError("malformed", "receipt store has unknown members: %s" % ", ".join(unknown))
        if payload.get("schema") != STORE_SCHEMA:
            raise ReceiptError("malformed", "unsupported receipt store schema %r" % (payload.get("schema"),))
        next_sequence = payload.get("next_sequence")
        entries = payload.get("entries")
        if not isinstance(entries, Mapping):
            raise ReceiptError("malformed", "receipt store entries must be an object")
        return cls(entries=entries, next_sequence=next_sequence)

    @classmethod
    def load(cls, source: "ReceiptStore | Mapping[str, Any] | str | Path") -> "ReceiptStore":
        if isinstance(source, ReceiptStore):
            return source
        if isinstance(source, Mapping):
            return cls.from_mapping(source)
        try:
            payload = json.loads(Path(source).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ReceiptError("malformed", "receipt store cannot be read: %s" % exc) from None
        return cls.from_mapping(payload)

    def to_dict(self) -> dict:
        return {
            "schema": STORE_SCHEMA,
            "next_sequence": self._next_sequence,
            "entries": copy.deepcopy(self._entries),
        }

    def save(self, path: str | Path) -> None:
        """Write the store atomically as deterministic JSON."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"
        handle = tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=str(target.parent), prefix=target.name + ".", suffix=".tmp", delete=False
        )
        try:
            with handle:
                handle.write(text)
            os.replace(handle.name, target)
        except OSError:
            try:
                os.unlink(handle.name)
            except OSError:
                pass
            raise

    def ingest(
        self,
        receipt: "Mapping[str, Any] | str | bytes",
        trust: "TrustStore | Mapping[str, Any] | str | Path",
        *,
        now: int,
        max_age_s: int | None = None,
        max_skew_s: int = 0,
    ) -> IngestResult:
        """Verify and apply one receipt, or return the prior result idempotently."""
        _require_time(now, "now")
        max_age = _require_window("max_age_s", max_age_s, allow_none=True)
        skew = _require_window("max_skew_s", max_skew_s, allow_none=False)
        trust_store = load_trust_store(trust)

        parsed = parse_receipt(receipt)
        if not verify_receipt(parsed):
            raise ReceiptError("bad_signature", "receipt %s signature does not verify" % parsed["receipt_id"])
        digest = receipt_digest(parsed)
        receipt_id = parsed["receipt_id"]

        existing = self._entries.get(receipt_id)
        if existing is not None:
            if existing["content_digest"] == digest:
                return IngestResult(
                    status="duplicate",
                    applied=False,
                    receipt_id=receipt_id,
                    content_digest=digest,
                    signer=existing["issuer"],
                    sequence=existing["sequence"],
                    result=copy.deepcopy(existing["result"]),
                )
            raise ReceiptError(
                "conflict",
                "receipt %s was already ingested with content digest %s; refusing different content %s (replay/conflict)"
                % (receipt_id, existing["content_digest"], digest),
            )

        _check_freshness(parsed, now=now, max_age_s=max_age, max_skew_s=skew)
        key = trust_store.resolve(parsed["issuer"], now)
        sequence = self._next_sequence
        result = {
            "receipt_id": receipt_id,
            "content_digest": digest,
            "issuer": parsed["issuer"],
            "issued_at": parsed["issued_at"],
            "sequence": sequence,
            "applied_at": now,
            "body": copy.deepcopy(parsed["body"]),
        }
        if key.label is not None:
            result["key_label"] = key.label
        entry = {
            "receipt_id": receipt_id,
            "content_digest": digest,
            "issuer": parsed["issuer"],
            "issued_at": parsed["issued_at"],
            "sequence": sequence,
            "applied_at": now,
            "result": copy.deepcopy(result),
        }
        self._entries[receipt_id] = entry
        self._next_sequence = sequence + 1
        return IngestResult(
            status="accepted",
            applied=True,
            receipt_id=receipt_id,
            content_digest=digest,
            signer=parsed["issuer"],
            sequence=sequence,
            result=copy.deepcopy(result),
        )


def ingest_receipt(
    receipt: "Mapping[str, Any] | str | bytes",
    trust: "TrustStore | Mapping[str, Any] | str | Path",
    *,
    now: int,
    store: "ReceiptStore | Mapping[str, Any] | str | Path | None" = None,
    max_age_s: int | None = None,
    max_skew_s: int = 0,
) -> IngestResult:
    """Functional wrapper around :meth:`ReceiptStore.ingest`."""
    if store is None:
        receipt_store = ReceiptStore()
    elif isinstance(store, ReceiptStore):
        receipt_store = store
    else:
        receipt_store = ReceiptStore.load(store)
    return receipt_store.ingest(
        receipt,
        trust,
        now=now,
        max_age_s=max_age_s,
        max_skew_s=max_skew_s,
    )


def verify_receipt_document(
    receipt: "Mapping[str, Any] | str | bytes",
    trust: "TrustStore | Mapping[str, Any] | str | Path",
    *,
    now: int,
    max_age_s: int | None = None,
    max_skew_s: int = 0,
) -> dict:
    """Verify signature, freshness and signer trust without applying anything."""
    _require_time(now, "now")
    max_age = _require_window("max_age_s", max_age_s, allow_none=True)
    skew = _require_window("max_skew_s", max_skew_s, allow_none=False)
    trust_store = load_trust_store(trust)
    parsed = parse_receipt(receipt)
    if not verify_receipt(parsed):
        raise ReceiptError("bad_signature", "receipt %s signature does not verify" % parsed["receipt_id"])
    _check_freshness(parsed, now=now, max_age_s=max_age, max_skew_s=skew)
    key = trust_store.resolve(parsed["issuer"], now)
    info: dict[str, Any] = {
        "ok": True,
        "receipt_id": parsed["receipt_id"],
        "content_digest": receipt_digest(parsed),
        "issuer": parsed["issuer"],
        "issued_at": parsed["issued_at"],
    }
    if key.label is not None:
        info["key_label"] = key.label
    return info


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def _read_receipt_file(path: Path) -> Any:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReceiptError("malformed", "receipt file cannot be read: %s" % exc) from None


def _cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="receipts",
        description="Verify and idempotently ingest signed Hetu receipts.",
        epilog=(
            "exit codes: 0 accepted or idempotent duplicate, 1 receipt rejected "
            "(JSON error with named reason), 2 usage or unreadable input/store"
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name in ("ingest", "verify"):
        sub = subparsers.add_parser(name, help="%s a signed receipt" % name)
        sub.add_argument("--receipt", required=True, type=Path, help="signed receipt JSON file")
        sub.add_argument("--trust", required=True, type=Path, help="trust store JSON file")
        sub.add_argument("--now", type=int, default=None, help="evaluation time in Unix seconds (default: current time)")
        sub.add_argument("--max-age", type=int, default=None, help="reject receipts older than this many seconds as replay")
        sub.add_argument("--max-skew", type=int, default=0, help="seconds of forward clock skew tolerated (default: 0)")
        if name == "ingest":
            sub.add_argument("--store", required=True, type=Path, help="receipt store JSON file (created if absent)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _cli_parser()
    args = parser.parse_args(argv)
    if args.max_age is not None and args.max_age < 0:
        parser.error("--max-age must be non-negative")
    if args.max_skew < 0:
        parser.error("--max-skew must be non-negative")
    now = int(time.time()) if args.now is None else args.now
    if now < 0:
        parser.error("--now must be non-negative")

    try:
        trust = load_trust_store(args.trust)
    except ReceiptError as exc:
        print("cannot load trust store: %s" % exc, file=sys.stderr)
        return 2
    try:
        raw_receipt = _read_receipt_file(args.receipt)
    except ReceiptError as exc:
        print("cannot read receipt: %s" % exc, file=sys.stderr)
        return 2

    if args.command == "verify":
        try:
            info = verify_receipt_document(
                raw_receipt,
                trust,
                now=now,
                max_age_s=args.max_age,
                max_skew_s=args.max_skew,
            )
        except ReceiptError as exc:
            print(json.dumps(exc.as_dict(), indent=2, sort_keys=True))
            return 1
        print(json.dumps(info, indent=2, sort_keys=True))
        return 0

    store: ReceiptStore
    if args.store.exists():
        try:
            store = ReceiptStore.load(args.store)
        except ReceiptError as exc:
            print("cannot load receipt store: %s" % exc, file=sys.stderr)
            return 2
    else:
        store = ReceiptStore()
    try:
        result = store.ingest(
            raw_receipt,
            trust,
            now=now,
            max_age_s=args.max_age,
            max_skew_s=args.max_skew,
        )
    except ReceiptError as exc:
        print(json.dumps(exc.as_dict(), indent=2, sort_keys=True))
        return 1
    if result.applied:
        try:
            store.save(args.store)
        except OSError as exc:
            print("cannot write receipt store: %s" % exc, file=sys.stderr)
            return 2
    print(json.dumps(result.as_dict(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
