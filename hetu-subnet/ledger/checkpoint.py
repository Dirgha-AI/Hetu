#!/usr/bin/env python3
"""Signed epoch checkpoints and threshold witness policy.

A checkpoint is a signed statement over one epoch head. It binds the head's
canonical body (netuid, epoch, tree size, Merkle root, previous head digest,
verdicts digest, issued time and signer) together with the head digest, and
is signed with Ed25519 over its BLAKE3 digest using the same RFC 8785
canonicalisation recipe as the head itself. Witnesses cosign the checkpoint
digest under a domain-separated message so a cosignature can never be
replayed as an origin signature.

Publishing is gated by a threshold witness policy: at least ``threshold``
distinct witnesses from the policy era active at the checkpoint's epoch must
cosign. A checkpoint with a forged origin or witness signature, an unknown
witness, a duplicate witness entry, or fewer distinct cosignatures than the
threshold is refused.

Witness policy eras rotate explicitly. Each era after genesis carries the
digest of the previous era and a quorum of Ed25519 rotation signatures from
the previous era's witnesses over the new era digest. ``validate_policy``
re-verifies the whole chain, and ``active_era`` selects the era covering an
epoch (the latest era whose ``from_epoch`` is at or below that epoch).

The module is pure offline: no network, no chain access. The CLI verifies a
checkpoint, policy and optional head from JSON files and exits 0 on a valid
quorum, 3 on refusal, 2 on unreadable input.

    python3 ledger/checkpoint.py verify \\
        --checkpoint checkpoint.json --policy witness-policy.json \\
        --head head.json [--head-key <64-hex>]
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ledger.head import (  # noqa: E402
    HEAD_FIELDS,
    HeadError,
    head_digest,
    validate_head,
    verify_head,
)
from verifier.verify_witness import blake3_hex, canonicalise, public_key_hex  # noqa: E402

CHECKPOINT_SCHEMA = "hetu-checkpoint/1"
POLICY_SCHEMA = "hetu-witness-policy/1"
WITNESS_DOMAIN = b"hetu-checkpoint-witness/1\n"
ROTATION_DOMAIN = b"hetu-witness-policy-rotation/1\n"

_HEX64 = set("0123456789abcdef")
_HEX128 = set("0123456789abcdef")

BODY_FIELDS = ("schema",) + tuple(HEAD_FIELDS) + ("head_digest",)
_CHECKPOINT_KEYS = set(BODY_FIELDS) | {"signature", "witnesses"}
_SIGNATURE_KEYS = {"alg", "hash", "pubkey", "sig", "checkpoint_digest"}
_WITNESS_KEYS = {"alg", "pubkey", "sig"}
_POLICY_KEYS = {"schema", "eras"}
_ERA_KEYS = {
    "from_epoch",
    "threshold",
    "witnesses",
    "previous_policy_digest",
    "rotation_signatures",
}
_ROTATION_KEYS = {"pubkey", "sig"}


class CheckpointError(ValueError):
    """A checkpoint is malformed, forged, or names an untrusted witness."""


class QuorumError(CheckpointError):
    """Fewer distinct valid witness cosignatures than the policy requires."""


class WitnessPolicyError(ValueError):
    """A witness policy is malformed or its rotation chain does not verify."""


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HEX64


def _is_hex128(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 128 and set(value) <= _HEX128


def _is_uint(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _sign_ed25519(private_key_hex: str, message: bytes) -> tuple[str, str]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    try:
        private = Ed25519PrivateKey.from_private_bytes(
            bytes.fromhex(private_key_hex.strip())
        )
    except (ValueError, TypeError) as exc:
        raise CheckpointError("invalid Ed25519 private key: %s" % exc) from exc
    public_hex = (
        private.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    return public_hex, private.sign(message).hex()


def _verify_ed25519(public_hex: str, signature_hex: str, message: bytes, label: str) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
    except ValueError as exc:
        raise CheckpointError("%s: invalid Ed25519 public key %s" % (label, public_hex)) from exc
    try:
        public.verify(bytes.fromhex(signature_hex), message)
    except InvalidSignature as exc:
        raise CheckpointError("%s signature does not verify for %s" % (label, public_hex)) from exc


# --------------------------------------------------------------------------- #
# Checkpoint body, signing, cosigning
# --------------------------------------------------------------------------- #


def checkpoint_body(checkpoint: Mapping[str, Any]) -> dict:
    """The signed part of a checkpoint: body fields without signature/witnesses."""
    return {name: checkpoint[name] for name in BODY_FIELDS}


def checkpoint_body_from_head(head: Mapping[str, Any]) -> dict:
    """Derive the checkpoint body that commits to ``head``."""
    validate_head(head)
    body = {"schema": CHECKPOINT_SCHEMA}
    for name in HEAD_FIELDS:
        body[name] = head[name]
    body["head_digest"] = head_digest(head)
    return body


def checkpoint_digest(checkpoint: Mapping[str, Any]) -> str:
    """BLAKE3 hex digest over the canonical checkpoint body."""
    return blake3_digest(checkpoint_body(checkpoint))


def blake3_digest(value: Mapping[str, Any]) -> str:
    return blake3_hex(canonicalise(value))


def sign_checkpoint(head: Mapping[str, Any], private_key_hex: str) -> dict:
    """Sign a checkpoint over ``head`` with the head's Ed25519 key.

    The head signature is verified first and the signing key must match
    ``head["signer"]``. The returned checkpoint has an empty ``witnesses``
    list; cosignatures are added with :func:`cosign_checkpoint`.
    """
    try:
        validate_head(head)
    except HeadError as exc:
        raise CheckpointError("cannot sign checkpoint: %s" % exc) from exc
    try:
        public_hex = public_key_hex(private_key_hex)
    except (ValueError, TypeError) as exc:
        raise CheckpointError("invalid Ed25519 private key: %s" % exc) from exc
    if public_hex != head["signer"]:
        raise CheckpointError(
            "checkpoint signing key %s does not match head signer %s"
            % (public_hex, head["signer"])
        )
    try:
        head_ok = verify_head(head, public_hex)
    except HeadError as exc:
        raise CheckpointError("head is not signable: %s" % exc) from exc
    if not head_ok:
        raise CheckpointError("head signature does not verify under %s" % public_hex)
    body = checkpoint_body_from_head(head)
    digest = blake3_hex(canonicalise(body))
    _public, signature = _sign_ed25519(private_key_hex, bytes.fromhex(digest))
    signed = dict(body)
    signed["signature"] = {
        "alg": "ed25519",
        "hash": "blake3",
        "pubkey": public_hex,
        "sig": signature,
        "checkpoint_digest": digest,
    }
    signed["witnesses"] = []
    return signed


def _validate_checkpoint_structure(checkpoint: Mapping[str, Any]) -> None:
    if not isinstance(checkpoint, Mapping):
        raise CheckpointError(
            "checkpoint must be a mapping, got %s" % type(checkpoint).__name__
        )
    missing = [name for name in sorted(_CHECKPOINT_KEYS) if name not in checkpoint]
    if missing:
        raise CheckpointError("checkpoint is missing members: %s" % ", ".join(missing))
    unknown = [name for name in checkpoint if name not in _CHECKPOINT_KEYS]
    if unknown:
        raise CheckpointError(
            "checkpoint has unknown members: %s" % ", ".join(sorted(map(str, unknown)))
        )
    if checkpoint["schema"] != CHECKPOINT_SCHEMA:
        raise CheckpointError("unsupported checkpoint schema %r" % (checkpoint["schema"],))
    head_like = {name: checkpoint[name] for name in HEAD_FIELDS}
    try:
        validate_head(head_like)
    except HeadError as exc:
        raise CheckpointError("malformed checkpoint body: %s" % exc) from exc
    if not _is_hex64(checkpoint["head_digest"]):
        raise CheckpointError("head_digest must be 32 bytes lowercase hex")
    signature = checkpoint["signature"]
    if not isinstance(signature, Mapping):
        raise CheckpointError("checkpoint signature must be a mapping")
    if set(signature) != _SIGNATURE_KEYS:
        raise CheckpointError(
            "checkpoint signature members must be exactly %s" % sorted(_SIGNATURE_KEYS)
        )
    if signature["alg"] != "ed25519" or signature["hash"] != "blake3":
        raise CheckpointError(
            "unsupported checkpoint signature scheme %r/%r"
            % (signature["alg"], signature["hash"])
        )
    if not _is_hex64(signature["pubkey"]):
        raise CheckpointError("signature pubkey must be 32 bytes lowercase hex")
    if signature["pubkey"] != checkpoint["signer"]:
        raise CheckpointError("signature pubkey does not match checkpoint signer")
    if not _is_hex128(signature["sig"]):
        raise CheckpointError("checkpoint signature value must be 64 bytes lowercase hex")
    if not _is_hex64(signature["checkpoint_digest"]):
        raise CheckpointError("signature checkpoint_digest must be 32 bytes lowercase hex")
    witnesses = checkpoint["witnesses"]
    if not isinstance(witnesses, list):
        raise CheckpointError("checkpoint witnesses must be a list")
    for index, entry in enumerate(witnesses):
        if not isinstance(entry, Mapping):
            raise CheckpointError("witness entry %d must be a mapping" % index)
        if set(entry) != _WITNESS_KEYS:
            raise CheckpointError(
                "witness entry %d members must be exactly %s"
                % (index, sorted(_WITNESS_KEYS))
            )
        if entry["alg"] != "ed25519":
            raise CheckpointError("witness entry %d has unsupported alg %r" % (index, entry["alg"]))
        if not _is_hex64(entry["pubkey"]):
            raise CheckpointError("witness entry %d pubkey must be 32 bytes lowercase hex" % index)
        if not _is_hex128(entry["sig"]):
            raise CheckpointError("witness entry %d sig must be 64 bytes lowercase hex" % index)


def _verify_origin(checkpoint: Mapping[str, Any], head_key: str | None = None) -> str:
    _validate_checkpoint_structure(checkpoint)
    digest = checkpoint_digest(checkpoint)
    signature = checkpoint["signature"]
    if signature["checkpoint_digest"] != digest:
        raise CheckpointError(
            "checkpoint_digest %s does not match recomputed %s"
            % (signature["checkpoint_digest"], digest)
        )
    signer = checkpoint["signer"]
    if head_key is not None:
        if not _is_hex64(head_key):
            raise CheckpointError("pinned head key must be 64 lowercase hex digits, got %r" % (head_key,))
        if signer != head_key:
            raise CheckpointError(
                "checkpoint signer %s does not match pinned head key %s"
                % (signer, head_key)
            )
    _verify_ed25519(signer, signature["sig"], bytes.fromhex(digest), "checkpoint")
    return digest


def cosign_checkpoint(checkpoint: Mapping[str, Any], private_key_hex: str) -> dict:
    """Return a copy of ``checkpoint`` with one more witness cosignature."""
    digest = _verify_origin(checkpoint)
    try:
        public_hex = public_key_hex(private_key_hex)
    except (ValueError, TypeError) as exc:
        raise CheckpointError("invalid Ed25519 private key: %s" % exc) from exc
    existing = {entry["pubkey"] for entry in checkpoint["witnesses"]}
    if public_hex in existing:
        raise CheckpointError("witness %s already cosigned this checkpoint" % public_hex)
    message = WITNESS_DOMAIN + bytes.fromhex(digest)
    _public, signature = _sign_ed25519(private_key_hex, message)
    signed = copy.deepcopy(dict(checkpoint))
    signed["witnesses"].append(
        {"alg": "ed25519", "pubkey": public_hex, "sig": signature}
    )
    return signed


# --------------------------------------------------------------------------- #
# Witness policy eras and rotation
# --------------------------------------------------------------------------- #


def _validate_witness_set(witnesses: Any, label: str) -> list[str]:
    if not isinstance(witnesses, list) or not witnesses:
        raise WitnessPolicyError("%s witnesses must be a non-empty list" % label)
    seen: set[str] = set()
    out: list[str] = []
    for index, witness in enumerate(witnesses):
        if not _is_hex64(witness):
            raise WitnessPolicyError(
                "%s witness %d must be 32 bytes lowercase hex, got %r"
                % (label, index, witness)
            )
        if witness in seen:
            raise WitnessPolicyError("%s lists duplicate witness %s" % (label, witness))
        seen.add(witness)
        out.append(witness)
    return out


def _validate_era_shape(era: Any, index: int) -> dict:
    if not isinstance(era, Mapping):
        raise WitnessPolicyError("policy era %d must be a mapping" % index)
    unknown = [key for key in era if key not in _ERA_KEYS]
    if unknown:
        raise WitnessPolicyError(
            "policy era %d has unknown members: %s"
            % (index, ", ".join(sorted(map(str, unknown))))
        )
    for required in ("from_epoch", "threshold", "witnesses"):
        if required not in era:
            raise WitnessPolicyError("policy era %d is missing %s" % (index, required))
    if not _is_uint(era["from_epoch"]):
        raise WitnessPolicyError(
            "policy era %d from_epoch must be a non-negative integer" % index
        )
    threshold = era["threshold"]
    if not _is_uint(threshold) or threshold < 1:
        raise WitnessPolicyError("policy era %d threshold must be an integer >= 1" % index)
    witnesses = _validate_witness_set(era["witnesses"], "policy era %d" % index)
    if threshold > len(witnesses):
        raise WitnessPolicyError(
            "policy era %d threshold %d exceeds %d witnesses"
            % (index, threshold, len(witnesses))
        )
    return era


def _era_body(era: Mapping[str, Any]) -> dict:
    return {
        "from_epoch": era["from_epoch"],
        "threshold": era["threshold"],
        "witnesses": sorted(era["witnesses"]),
        "previous_policy_digest": era.get("previous_policy_digest"),
    }


def era_digest(era: Mapping[str, Any]) -> str:
    """BLAKE3 digest of an era's canonical body (rotation signatures excluded)."""
    _validate_era_shape(era, 0)
    return blake3_digest(_era_body(era))


def policy_digest(policy: Mapping[str, Any]) -> str:
    """BLAKE3 digest of the canonical, validated witness policy document."""
    validate_policy(policy)
    return blake3_digest(policy)


def _verify_rotation_signatures(
    new_era: Mapping[str, Any],
    previous_era: Mapping[str, Any],
    index: int,
) -> list[str]:
    signatures = new_era.get("rotation_signatures")
    if not isinstance(signatures, list) or not signatures:
        raise WitnessPolicyError(
            "policy era %d requires rotation_signatures from the previous era" % index
        )
    previous_witnesses = set(previous_era["witnesses"])
    digest = era_digest(new_era)
    message = ROTATION_DOMAIN + bytes.fromhex(digest)
    seen: set[str] = set()
    for position, entry in enumerate(signatures):
        if not isinstance(entry, Mapping):
            raise WitnessPolicyError(
                "policy era %d rotation signature %d must be a mapping" % (index, position)
            )
        if set(entry) != _ROTATION_KEYS:
            raise WitnessPolicyError(
                "policy era %d rotation signature %d members must be exactly %s"
                % (index, position, sorted(_ROTATION_KEYS))
            )
        if not _is_hex64(entry["pubkey"]):
            raise WitnessPolicyError(
                "policy era %d rotation signature %d pubkey must be 32 bytes lowercase hex"
                % (index, position)
            )
        if not _is_hex128(entry["sig"]):
            raise WitnessPolicyError(
                "policy era %d rotation signature %d sig must be 64 bytes lowercase hex"
                % (index, position)
            )
        pubkey = entry["pubkey"]
        if pubkey not in previous_witnesses:
            raise WitnessPolicyError(
                "policy era %d rotation signer %s is not a witness in era %d"
                % (index, pubkey, index - 1)
            )
        if pubkey in seen:
            raise WitnessPolicyError(
                "policy era %d has duplicate rotation signer %s" % (index, pubkey)
            )
        try:
            _verify_ed25519(pubkey, entry["sig"], message, "policy rotation")
        except CheckpointError as exc:
            raise WitnessPolicyError(str(exc)) from exc
        seen.add(pubkey)
    required = previous_era["threshold"]
    if len(seen) < required:
        raise QuorumError(
            "policy era %d rotation requires %d distinct previous-era witnesses, got %d"
            % (index, required, len(seen))
        )
    return sorted(seen)


def validate_policy(policy: Mapping[str, Any]) -> None:
    """Validate a witness policy and its full rotation chain; raise on any fault."""
    if not isinstance(policy, Mapping):
        raise WitnessPolicyError(
            "witness policy must be a mapping, got %s" % type(policy).__name__
        )
    if set(policy) != _POLICY_KEYS:
        raise WitnessPolicyError(
            "witness policy members must be exactly %s" % sorted(_POLICY_KEYS)
        )
    if policy["schema"] != POLICY_SCHEMA:
        raise WitnessPolicyError("unsupported witness policy schema %r" % (policy["schema"],))
    eras = policy["eras"]
    if not isinstance(eras, list) or not eras:
        raise WitnessPolicyError("witness policy eras must be a non-empty list")
    previous: Mapping[str, Any] | None = None
    previous_digest: str | None = None
    for index, era in enumerate(eras):
        _validate_era_shape(era, index)
        if previous is None:
            if era["from_epoch"] != 0:
                raise WitnessPolicyError("the first policy era must start at epoch 0")
            if era.get("previous_policy_digest") is not None:
                raise WitnessPolicyError(
                    "the first policy era cannot carry previous_policy_digest"
                )
            rotation = era.get("rotation_signatures")
            if rotation not in (None, []):
                raise WitnessPolicyError(
                    "the first policy era cannot carry rotation_signatures"
                )
        else:
            if era["from_epoch"] <= previous["from_epoch"]:
                raise WitnessPolicyError(
                    "policy era %d from_epoch %d must exceed era %d from_epoch %d"
                    % (index, era["from_epoch"], index - 1, previous["from_epoch"])
                )
            if era.get("previous_policy_digest") != previous_digest:
                raise WitnessPolicyError(
                    "policy era %d previous_policy_digest does not match era %d digest"
                    % (index, index - 1)
                )
            _verify_rotation_signatures(era, previous, index)
        previous = era
        previous_digest = era_digest(era)


def active_era(policy: Mapping[str, Any], epoch: int) -> dict:
    """Return the policy era active at ``epoch`` (latest from_epoch <= epoch)."""
    validate_policy(policy)
    if not _is_uint(epoch):
        raise WitnessPolicyError("epoch must be a non-negative integer, got %r" % (epoch,))
    selected = None
    for era in policy["eras"]:
        if era["from_epoch"] <= epoch:
            selected = era
        else:
            break
    if selected is None:
        raise WitnessPolicyError("no witness policy era covers epoch %d" % epoch)
    return selected


def rotate_policy(
    policy: Mapping[str, Any],
    *,
    threshold: int,
    witnesses: Sequence[str],
    from_epoch: int,
    private_keys: Sequence[str],
) -> dict:
    """Append a new witness era authorized by a quorum of the previous era."""
    validate_policy(policy)
    previous = policy["eras"][-1]
    new_era: dict[str, Any] = {
        "from_epoch": from_epoch,
        "threshold": threshold,
        "witnesses": list(witnesses),
        "previous_policy_digest": era_digest(previous),
    }
    _validate_era_shape(new_era, len(policy["eras"]))
    if from_epoch <= previous["from_epoch"]:
        raise WitnessPolicyError(
            "new era from_epoch %d must exceed previous era from_epoch %d"
            % (from_epoch, previous["from_epoch"])
        )
    digest = era_digest(new_era)
    message = ROTATION_DOMAIN + bytes.fromhex(digest)
    previous_witnesses = set(previous["witnesses"])
    signatures: dict[str, str] = {}
    for key in private_keys:
        try:
            public_hex = public_key_hex(key)
        except (ValueError, TypeError) as exc:
            raise WitnessPolicyError("invalid Ed25519 private key: %s" % exc) from exc
        if public_hex not in previous_witnesses:
            raise WitnessPolicyError(
                "rotation signer %s is not a witness in the previous era" % public_hex
            )
        if public_hex in signatures:
            continue
        _public, signature = _sign_ed25519(key, message)
        signatures[public_hex] = signature
    required = previous["threshold"]
    if len(signatures) < required:
        raise QuorumError(
            "policy rotation requires %d distinct previous-era witnesses, got %d"
            % (required, len(signatures))
        )
    new_era["rotation_signatures"] = [
        {"pubkey": pubkey, "sig": signatures[pubkey]} for pubkey in sorted(signatures)
    ]
    rotated = {
        "schema": POLICY_SCHEMA,
        "eras": [copy.deepcopy(dict(era)) for era in policy["eras"]] + [new_era],
    }
    validate_policy(rotated)
    return rotated


# --------------------------------------------------------------------------- #
# Offline verification and publish gate
# --------------------------------------------------------------------------- #


def _bind_head(checkpoint: Mapping[str, Any], head: Mapping[str, Any]) -> None:
    try:
        expected = checkpoint_body_from_head(head)
    except HeadError as exc:
        raise CheckpointError("head is malformed: %s" % exc) from exc
    for name in BODY_FIELDS:
        if checkpoint[name] != expected[name]:
            raise CheckpointError(
                "checkpoint %s does not bind this head: %r != %r"
                % (name, checkpoint[name], expected[name])
            )
    try:
        head_ok = verify_head(head, checkpoint["signer"])
    except HeadError as exc:
        raise CheckpointError("head signature is malformed: %s" % exc) from exc
    if not head_ok:
        raise CheckpointError(
            "head signature does not verify under checkpoint signer %s"
            % checkpoint["signer"]
        )


def verify_checkpoint(
    checkpoint: Mapping[str, Any],
    policy: Mapping[str, Any],
    *,
    head: Mapping[str, Any] | None = None,
    head_key: str | None = None,
) -> dict:
    """Verify a checkpoint offline against a witness policy (and optional head).

    Raises :class:`CheckpointError` (including :class:`QuorumError`) or
    :class:`WitnessPolicyError` on any failure; returns a summary dict on
    success. Enforced: origin signature, optional head binding and signature,
    active policy era, every witness is a known era witness, every witness
    signature verifies, no duplicate witness, and at least ``threshold``
    distinct valid witnesses.
    """
    validate_policy(policy)
    digest = _verify_origin(checkpoint, head_key)
    if head is not None:
        _bind_head(checkpoint, head)
    era = active_era(policy, checkpoint["epoch"])
    known = set(era["witnesses"])
    message = WITNESS_DOMAIN + bytes.fromhex(digest)
    seen: set[str] = set()
    for entry in checkpoint["witnesses"]:
        pubkey = entry["pubkey"]
        if pubkey not in known:
            raise CheckpointError(
                "unknown witness %s for epoch %d" % (pubkey, checkpoint["epoch"])
            )
        if pubkey in seen:
            raise CheckpointError("duplicate witness %s" % pubkey)
        _verify_ed25519(pubkey, entry["sig"], message, "witness")
        seen.add(pubkey)
    threshold = era["threshold"]
    if len(seen) < threshold:
        raise QuorumError(
            "insufficient witness quorum for epoch %d: %d distinct of %d required"
            % (checkpoint["epoch"], len(seen), threshold)
        )
    return {
        "ok": True,
        "checkpoint_digest": digest,
        "head_digest": checkpoint["head_digest"],
        "epoch": checkpoint["epoch"],
        "threshold": threshold,
        "witness_count": len(seen),
        "witnesses": sorted(seen),
        "era_digest": era_digest(era),
        "era_from_epoch": era["from_epoch"],
    }


def publish_checkpoint(
    checkpoint: Mapping[str, Any],
    policy: Mapping[str, Any],
    *,
    head: Mapping[str, Any] | None = None,
    head_key: str | None = None,
) -> dict:
    """Publish gate: return a copy only if the checkpoint satisfies the policy."""
    verify_checkpoint(checkpoint, policy, head=head, head_key=head_key)
    return copy.deepcopy(dict(checkpoint))


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def _load_json(path: Path, label: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise OSError("cannot read %s %s: %s" % (label, path, exc)) from exc
    except json.JSONDecodeError as exc:
        raise ValueError("cannot parse %s %s: %s" % (label, path, exc)) from exc


def _read_key(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise OSError("cannot read key file %s: %s" % (path, exc)) from exc


def _emit(document: Mapping[str, Any], out: Path | None) -> None:
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    if out is None:
        sys.stdout.write(text)
    else:
        out.write_text(text, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="checkpoint",
        description="Sign, cosign, rotate witnesses and verify epoch checkpoints offline.",
        epilog=(
            "exit codes: 0 verified or written, 2 usage or unreadable input, "
            "3 checkpoint or policy refused"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_sign = sub.add_parser("sign", help="sign a checkpoint over a signed epoch head")
    p_sign.add_argument("--head", required=True, type=Path)
    p_sign.add_argument("--key", required=True, type=Path, help="Ed25519 private key hex file")
    p_sign.add_argument("--out", type=Path, default=None)

    p_cosign = sub.add_parser("cosign", help="add a witness cosignature to a checkpoint")
    p_cosign.add_argument("--checkpoint", required=True, type=Path)
    p_cosign.add_argument("--key", required=True, type=Path, help="Ed25519 private key hex file")
    p_cosign.add_argument("--out", type=Path, default=None)

    for name in ("verify", "publish"):
        p = sub.add_parser(
            name,
            help=(
                "verify a checkpoint offline against a witness policy"
                if name == "verify"
                else "verify and emit a checkpoint only when the witness quorum is met"
            ),
        )
        p.add_argument("--checkpoint", required=True, type=Path)
        p.add_argument("--policy", required=True, type=Path)
        p.add_argument("--head", type=Path, default=None)
        p.add_argument("--head-key", default=None, help="pin the checkpoint signer key (64 hex)")
        if name == "publish":
            p.add_argument("--out", type=Path, default=None)

    p_rotate = sub.add_parser(
        "rotate-policy", help="append a witness era authorized by the previous era"
    )
    p_rotate.add_argument("--policy", required=True, type=Path)
    p_rotate.add_argument("--threshold", required=True, type=int)
    p_rotate.add_argument("--witnesses", required=True, nargs="+", help="new witness pubkeys (hex)")
    p_rotate.add_argument("--from-epoch", required=True, type=int)
    p_rotate.add_argument(
        "--keys", required=True, nargs="+", type=Path,
        help="private key hex files of previous-era witnesses (at least the old threshold)",
    )
    p_rotate.add_argument("--out", type=Path, default=None)

    p_digest = sub.add_parser("policy-digest", help="validate a policy and print its digest")
    p_digest.add_argument("--policy", required=True, type=Path)

    args = parser.parse_args(argv)

    try:
        if args.command == "sign":
            head = _load_json(args.head, "head")
            checkpoint = sign_checkpoint(head, _read_key(args.key))
            _emit(checkpoint, args.out)
            return 0
        if args.command == "cosign":
            checkpoint = _load_json(args.checkpoint, "checkpoint")
            signed = cosign_checkpoint(checkpoint, _read_key(args.key))
            _emit(signed, args.out)
            return 0
        if args.command in ("verify", "publish"):
            checkpoint = _load_json(args.checkpoint, "checkpoint")
            policy = _load_json(args.policy, "witness policy")
            head = _load_json(args.head, "head") if args.head is not None else None
            if args.command == "verify":
                summary = verify_checkpoint(
                    checkpoint, policy, head=head, head_key=args.head_key
                )
                sys.stdout.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
                return 0
            published = publish_checkpoint(
                checkpoint, policy, head=head, head_key=args.head_key
            )
            _emit(published, args.out)
            return 0
        if args.command == "rotate-policy":
            policy = _load_json(args.policy, "witness policy")
            rotated = rotate_policy(
                policy,
                threshold=args.threshold,
                witnesses=args.witnesses,
                from_epoch=args.from_epoch,
                private_keys=[_read_key(path) for path in args.keys],
            )
            _emit(rotated, args.out)
            return 0
        if args.command == "policy-digest":
            policy = _load_json(args.policy, "witness policy")
            sys.stdout.write(policy_digest(policy) + "\n")
            return 0
    except QuorumError as exc:
        print("checkpoint refused: %s" % exc, file=sys.stderr)
        return 3
    except (CheckpointError, WitnessPolicyError, HeadError) as exc:
        print("checkpoint refused: %s" % exc, file=sys.stderr)
        return 3
    except (OSError, ValueError) as exc:
        print("cannot process input: %s" % exc, file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
