#!/usr/bin/env python3
"""Signed epoch heads and the hash-chained sequence of them.

An epoch head commits to every verdict in one epoch:

    {
      "netuid": int,
      "epoch": int,
      "tree_size": int,
      "root_hex": <RFC 6962 root over the verdict leaves>,
      "prev_head_digest": <BLAKE3 of the previous head, or null>,
      "verdicts_digest": <BLAKE3 of the canonical verdicts array>,
      "issued_at": <integer Unix seconds>,
      "signer": <Ed25519 public key hex>,
      "signature": { "alg", "hash", "canonicalisation", "pubkey", "sig", "head_digest" }
    }

The body is canonicalised with the verifier's RFC 8785 encoder and signed
with Ed25519 over its BLAKE3 digest, so two validators that hold the same
epoch produce byte-identical heads and every later reader can re-derive the
digest instead of trusting a stored copy. ``prev_head_digest`` turns the
epochs into a chain: editing any historical verdict changes that head's
digest and breaks every successor, which is what makes the published
transparency page self-auditing.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from verifier.verify_witness import blake3_hex, canonicalise  # noqa: E402

HEAD_FIELDS = (
    "netuid",
    "epoch",
    "tree_size",
    "root_hex",
    "prev_head_digest",
    "verdicts_digest",
    "issued_at",
    "signer",
)
HEX_LENGTH = 64


class HeadError(ValueError):
    """A head is malformed or its signature does not verify."""


class ChainError(HeadError):
    """The head sequence is not a valid chain; ``index`` names the bad head."""

    def __init__(self, index: int, detail: str) -> None:
        self.index = index
        self.epoch: Any = None
        super().__init__("head %d: %s" % (index, detail))


def _is_hex(value: Any, length: int = HEX_LENGTH) -> bool:
    if not isinstance(value, str) or len(value) != length:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def head_body(head: Mapping[str, Any]) -> dict:
    """The signed part of ``head``: every member except ``signature``."""
    return {key: value for key, value in head.items() if key != "signature"}


def head_digest(head: Mapping[str, Any]) -> str:
    """BLAKE3 hex digest over the canonical head body."""
    return blake3_hex(canonicalise(head_body(head)))


def verdicts_digest(verdicts: Sequence[Mapping[str, Any]]) -> str:
    """BLAKE3 hex digest over the canonical ordered verdicts array."""
    return blake3_hex(canonicalise(list(verdicts)))


def validate_head(head: Mapping[str, Any]) -> None:
    """Structural validation of a head body, independent of its signature."""
    if not isinstance(head, Mapping):
        raise HeadError("head must be a mapping, got %s" % type(head).__name__)
    missing = [name for name in HEAD_FIELDS if name not in head]
    if missing:
        raise HeadError("head is missing members: %s" % ", ".join(missing))
    for name, value in (("netuid", head["netuid"]), ("tree_size", head["tree_size"]), ("issued_at", head["issued_at"])):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise HeadError("%s must be a non-negative integer, got %r" % (name, value))
    if not isinstance(head["epoch"], int) or isinstance(head["epoch"], bool) or head["epoch"] < 0:
        raise HeadError("epoch must be a non-negative integer, got %r" % (head["epoch"],))
    if not _is_hex(head["root_hex"]):
        raise HeadError("root_hex must be 32 bytes hex, got %r" % (head["root_hex"],))
    if not _is_hex(head["verdicts_digest"]):
        raise HeadError("verdicts_digest must be 32 bytes hex")
    if not _is_hex(head["signer"]):
        raise HeadError("signer must be a 32-byte Ed25519 public key in hex")
    if head["prev_head_digest"] is not None and not _is_hex(head["prev_head_digest"]):
        raise HeadError("prev_head_digest must be null or 32 bytes hex")


def sign_head(head: Mapping[str, Any], private_key_hex: str) -> dict:
    """Return a copy of ``head`` with a valid Ed25519 ``signature`` attached."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    validate_head(head)
    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex.strip()))
    public_hex = (
        private.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    if head["signer"].lower() != public_hex:
        raise HeadError("head signer %s does not match the signing key %s" % (head["signer"], public_hex))
    digest = head_digest(head)
    signed = dict(head_body(head))
    signed["signature"] = {
        "alg": "ed25519",
        "canonicalisation": "RFC8785",
        "hash": "blake3",
        "pubkey": public_hex,
        "sig": private.sign(bytes.fromhex(digest)).hex(),
        "head_digest": digest,
    }
    return signed


def verify_head(head: Mapping[str, Any], public_key_hex: str | None = None) -> bool:
    """Verify the head's signature. Structural faults raise ``HeadError``.

    ``public_key_hex`` pins the expected signer; when omitted the key embedded
    in the signature is used, and it must still equal ``head["signer"]``.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    validate_head(head)
    signature = head.get("signature")
    if not isinstance(signature, Mapping):
        raise HeadError("head has no signature member")
    for name in ("alg", "hash", "pubkey", "sig", "head_digest"):
        if name not in signature:
            raise HeadError("signature is missing %s" % name)
    if signature["alg"] != "ed25519" or signature["hash"] != "blake3":
        raise HeadError("unsupported signature scheme %r/%r" % (signature["alg"], signature["hash"]))
    pubkey = signature["pubkey"]
    if not _is_hex(pubkey):
        raise HeadError("signature pubkey is not 32 bytes hex")
    if pubkey != head["signer"]:
        raise HeadError("signature pubkey does not match head signer")
    if public_key_hex is not None and pubkey != public_key_hex.lower():
        raise HeadError("head was signed by %s, expected %s" % (pubkey, public_key_hex))
    digest = head_digest(head)
    if signature["head_digest"] != digest:
        return False
    if not _is_hex(signature["sig"], 128):
        raise HeadError("signature value is not 64 bytes hex")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubkey)).verify(
            bytes.fromhex(signature["sig"]), bytes.fromhex(digest)
        )
    except InvalidSignature:
        return False
    return True


def chain_heads(
    heads: Sequence[Mapping[str, Any]],
    public_key_hex: str | None = None,
) -> list[str]:
    """Validate an ordered head sequence; return each head's digest.

    Enforced: epoch ``N+1`` is exactly epoch ``N`` plus one, tree size never
    shrinks, and ``prev_head_digest`` equals the BLAKE3 digest of the previous
    head's canonical body (its signed members, signature excluded). Every
    signature is verified as well. A break raises ``ChainError`` naming the
    head index and epoch.
    """
    heads = list(heads)
    digests: list[str] = []
    previous: Mapping[str, Any] | None = None

    def fail(index: int, detail: str) -> None:
        epoch = heads[index].get("epoch") if isinstance(heads[index], Mapping) else None
        error = ChainError(index, detail)
        error.epoch = epoch
        raise error

    for index, head in enumerate(heads):
        try:
            validate_head(head)
        except HeadError as exc:
            fail(index, "epoch %r: %s" % (head.get("epoch") if isinstance(head, Mapping) else None, exc))
        if not verify_head(head, public_key_hex):
            fail(index, "epoch %r: signature does not verify" % (head["epoch"],))
        if previous is not None:
            if head["epoch"] != previous["epoch"] + 1:
                fail(
                    index,
                    "epoch %d does not follow epoch %d" % (head["epoch"], previous["epoch"]),
                )
            if head["tree_size"] < previous["tree_size"]:
                fail(
                    index,
                    "tree_size shrank from %d to %d at epoch %d"
                    % (previous["tree_size"], head["tree_size"], head["epoch"]),
                )
            if head["prev_head_digest"] != digests[-1]:
                fail(
                    index,
                    "prev_head_digest does not match the previous head at epoch %d"
                    % (head["epoch"],),
                )
        digests.append(head_digest(head))
        previous = head
    return digests
