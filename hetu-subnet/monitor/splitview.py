#!/usr/bin/env python3
"""Split-view detection across independent mirrors and witnesses.

A transparency log can show two different signed histories to two
different readers -- a *split view*. No single reader can see it alone:
the evidence is the pair of signed heads. This module compares the latest
head each mirror serves and classifies every pair:

* identical head digest -- agreement;
* same epoch or same tree size, different signed root -- split;
* different tree sizes -- verify an RFC 6962 consistency proof from the
  smaller tree's signed root to the larger tree's signed root; a failed
  proof is a split (the log rewrote history), a missing proof is degraded
  (cannot rule a split out).

Witness cosignatures use the checkpoint witness scheme: an Ed25519
signature by a witness key over ``DOMAIN + head_digest``. Agreement is
only reported as ``ok`` when the views agree *and* the configured
cosignature quorum is met; an unmet quorum is degraded, never silently
"no split".

Everything is offline and pure: views are supplied by the caller.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from verifier.verify_witness import canonicalise  # noqa: E402

from ledger.head import HeadError, head_digest, validate_head, verify_head  # noqa: E402
from ledger.merkle import MerkleTree, ProofError, verify_consistency, verify_inclusion  # noqa: E402
from monitor.view import Finding, View, head_summary, worst_state  # noqa: E402

COSIGNATURE_DOMAIN = b"hetu-checkpoint-witness/1\n"
COSIGNATURE_ALG = "ed25519"


class SplitViewError(ValueError):
    """A cosignature or view is malformed."""


@dataclass
class SplitReport:
    """Cross-mirror agreement result."""

    state: str = "ok"
    split: bool = False
    agreed_head_digest: str | None = None
    agreed_epoch: int | None = None
    agreed_tree_size: int | None = None
    agreed_root_hex: str | None = None
    mirrors: dict[str, str | None] = field(default_factory=dict)
    cosignatures: list[dict] = field(default_factory=list)
    witnesses: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    evidence: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "state": self.state,
            "split": self.split,
            "agreed_head_digest": self.agreed_head_digest,
            "agreed_epoch": self.agreed_epoch,
            "agreed_tree_size": self.agreed_tree_size,
            "agreed_root_hex": self.agreed_root_hex,
            "mirrors": dict(self.mirrors),
            "cosignatures": list(self.cosignatures),
            "witnesses": list(self.witnesses),
            "findings": [finding.to_dict() for finding in self.findings],
            "evidence": list(self.evidence),
        }


def cosignature_message(head_digest_hex: str) -> bytes:
    """The domain-separated message a witness signs for one head."""
    try:
        digest = bytes.fromhex(head_digest_hex)
    except (TypeError, ValueError) as exc:
        raise SplitViewError("head_digest must be 32 bytes hex: %r" % (head_digest_hex,)) from exc
    if len(digest) != 32:
        raise SplitViewError("head_digest must be 32 bytes hex: %r" % (head_digest_hex,))
    return COSIGNATURE_DOMAIN + digest


def sign_cosignature(head: Mapping[str, Any], witness_private_key_hex: str) -> dict:
    """Produce a witness cosignature record over ``head``'s digest."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    digest = head_digest(head)
    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(witness_private_key_hex.strip()))
    public_hex = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()
    return {
        "alg": COSIGNATURE_ALG,
        "pubkey": public_hex,
        "head_digest": digest,
        "tree_size": head["tree_size"],
        "sig": private.sign(cosignature_message(digest)).hex(),
    }


def verify_cosignature(
    cosignature: Mapping[str, Any],
    *,
    head_digest_hex: str | None = None,
    witness_key: str | None = None,
) -> bool:
    """Verify one witness cosignature; malformed records raise.

    Returns ``False`` for a well-formed record with a bad signature (or a
    digest/witness that does not match the expected values).
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not isinstance(cosignature, Mapping):
        raise SplitViewError("cosignature must be an object")
    if cosignature.get("alg") != COSIGNATURE_ALG:
        raise SplitViewError("unsupported cosignature algorithm %r" % (cosignature.get("alg"),))
    digest = cosignature.get("head_digest")
    public_hex = cosignature.get("pubkey")
    signature = cosignature.get("sig")
    for name, value, length in (("head_digest", digest, 64), ("pubkey", public_hex, 64), ("sig", signature, 128)):
        if not isinstance(value, str) or len(value) != length:
            raise SplitViewError("cosignature %s must be %d hex characters" % (name, length))
        try:
            bytes.fromhex(value)
        except ValueError as exc:
            raise SplitViewError("cosignature %s is not hex" % name) from exc
    if head_digest_hex is not None and digest != head_digest_hex:
        return False
    if witness_key is not None and public_hex != witness_key.lower():
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(
            bytes.fromhex(signature), cosignature_message(digest)
        )
    except InvalidSignature:
        return False
    return True


def _first_difference(left: Sequence[bytes], right: Sequence[bytes]) -> int | None:
    for index in range(min(len(left), len(right))):
        if left[index] != right[index]:
            return index
    return None


def _leaf_fragments(
    left: View, left_head: Mapping[str, Any], right: View, right_head: Mapping[str, Any]
) -> dict | None:
    """Two inclusion proofs for the first leaf the mirrors disagree on."""
    left_verdicts = left.verdicts_for(left_head["epoch"])
    right_verdicts = right.verdicts_for(right_head["epoch"])
    if left_verdicts is None or right_verdicts is None:
        return None
    left_leaves = [canonicalise(entry) for entry in left_verdicts]
    right_leaves = [canonicalise(entry) for entry in right_verdicts]
    index = _first_difference(left_leaves, right_leaves)
    if index is None:
        return None
    fragments = []
    for view, head, leaves in ((left, left_head, left_leaves), (right, right_head, right_leaves)):
        tree = MerkleTree.from_leaves(leaves)
        proof = tree.inclusion_proof(index)
        fragments.append(
            {
                "mirror": view.name,
                "index": index,
                "leaf_hex": leaves[index].hex(),
                "proof": [element.hex() for element in proof],
                "signed_root_hex": head["root_hex"],
                "inclusion_ok": verify_inclusion(leaves[index], index, len(leaves), proof, head["root_hex"]),
            }
        )
    return {"index": index, "left": fragments[0], "right": fragments[1]}


def _compare(left: View, left_head: Mapping[str, Any], right: View, right_head: Mapping[str, Any]) -> list[Finding]:
    left_digest = head_digest(left_head)
    right_digest = head_digest(right_head)
    if left_digest == right_digest:
        return []
    base_evidence = {
        "left": head_summary(left_head, left.name),
        "right": head_summary(right_head, right.name),
    }
    if left_head["epoch"] == right_head["epoch"]:
        if left_head["tree_size"] != right_head["tree_size"]:
            return [
                Finding(
                    "SAME_EPOCH_DIFFERENT_SIZE",
                    "split",
                    "epoch %d: %s commits to %d leaves, %s to %d"
                    % (right_head["epoch"], left.name, left_head["tree_size"], right.name, right_head["tree_size"]),
                    right_head["epoch"],
                    base_evidence,
                )
            ]
        if left_head["root_hex"] != right_head["root_hex"]:
            fragments = _leaf_fragments(left, left_head, right, right_head)
            return [
                Finding(
                    "SAME_SIZE_DIFFERENT_ROOT",
                    "split",
                    "epoch %d: %s and %s sign different roots at tree size %d"
                    % (right_head["epoch"], left.name, right.name, right_head["tree_size"]),
                    right_head["epoch"],
                    {**base_evidence, "proof": fragments},
                )
            ]
        return [
            Finding(
                "SAME_EPOCH_DIFFERENT_HEAD",
                "split",
                "epoch %d: %s and %s sign different head bodies"
                % (right_head["epoch"], left.name, right.name),
                right_head["epoch"],
                base_evidence,
            )
        ]

    if left_head["tree_size"] == right_head["tree_size"]:
        if left_head["root_hex"] != right_head["root_hex"]:
            fragments = _leaf_fragments(left, left_head, right, right_head)
            return [
                Finding(
                    "SAME_SIZE_DIFFERENT_ROOT",
                    "split",
                    "tree size %d: %s (epoch %d) and %s (epoch %d) sign different roots"
                    % (
                        right_head["tree_size"],
                        left.name,
                        left_head["epoch"],
                        right.name,
                        right_head["epoch"],
                    ),
                    max(left_head["epoch"], right_head["epoch"]),
                    {**base_evidence, "proof": fragments},
                )
            ]
        return [
            Finding(
                "SAME_SIZE_DIFFERENT_HEAD",
                "split",
                "tree size %d: %s (epoch %d) and %s (epoch %d) sign different head bodies"
                % (
                    right_head["tree_size"],
                    left.name,
                    left_head["epoch"],
                    right.name,
                    right_head["epoch"],
                ),
                max(left_head["epoch"], right_head["epoch"]),
                base_evidence,
            )
        ]

    # Epochs and tree sizes must move in the same direction in an
    # append-only log: a later epoch can never commit to fewer leaves.
    if (left_head["epoch"] < right_head["epoch"]) != (left_head["tree_size"] < right_head["tree_size"]):
        return [
            Finding(
                "EPOCH_SIZE_ORDER",
                "split",
                "epoch and tree size disagree: %s is epoch %d/size %d, %s is epoch %d/size %d"
                % (
                    left.name,
                    left_head["epoch"],
                    left_head["tree_size"],
                    right.name,
                    right_head["epoch"],
                    right_head["tree_size"],
                ),
                max(left_head["epoch"], right_head["epoch"]),
                base_evidence,
            )
        ]

    older, older_view, newer, newer_view = (
        (left_head, left, right_head, right)
        if left_head["tree_size"] < right_head["tree_size"]
        else (right_head, right, left_head, left)
    )
    m, n = older["tree_size"], newer["tree_size"]
    verdicts = newer_view.verdicts_for(newer["epoch"])
    if verdicts is None:
        return [
            Finding(
                "CONSISTENCY_UNCHECKED",
                "degraded",
                "%s (size %d) -> %s (size %d): no published verdicts for the newer head"
                % (older_view.name, m, newer_view.name, n),
                newer["epoch"],
                base_evidence,
            )
        ]
    tree = MerkleTree.from_leaves([canonicalise(entry) for entry in verdicts])
    if tree.tree_size != n:
        return [
            Finding(
                "CONSISTENCY_UNCHECKED",
                "degraded",
                "%s (size %d) -> %s (size %d): published verdicts do not match the newer head"
                % (older_view.name, m, newer_view.name, n),
                newer["epoch"],
                base_evidence,
            )
        ]
    if m == 0:
        return []
    try:
        proof = tree.consistency_proof(m)
        ok = verify_consistency(m, n, proof, older["root_hex"], newer["root_hex"])
    except ProofError as exc:
        return [
            Finding(
                "CONSISTENCY_MALFORMED",
                "degraded",
                "%s (size %d) -> %s (size %d): %s" % (older_view.name, m, newer_view.name, n, exc),
                newer["epoch"],
                base_evidence,
            )
        ]
    if ok:
        return []
    return [
        Finding(
            "INCONSISTENT_HISTORY",
            "split",
            "%s (size %d) -> %s (size %d): consistency proof fails, the log is not append-only"
            % (older_view.name, m, newer_view.name, n),
            newer["epoch"],
            {
                **base_evidence,
                "from_size": m,
                "to_size": n,
                "from_root_hex": older["root_hex"],
                "to_root_hex": newer["root_hex"],
                "proof": [element.hex() for element in proof],
            },
        )
    ]


def detect_split_view(
    views: Sequence[View],
    *,
    expected_signer: str | None = None,
    witness_keys: Sequence[str] = (),
    min_cosignatures: int = 0,
) -> SplitReport:
    """Compare the latest head of every view and classify the result."""
    report = SplitReport()
    trustworthy: list[tuple[View, Mapping[str, Any]]] = []
    witnesses_pinned = {key.lower() for key in witness_keys}

    for view in views:
        head = view.latest_head()
        if head is None:
            report.mirrors[view.name] = None
            report.findings.append(
                Finding("MIRROR_EMPTY", "degraded", "%s serves no heads" % view.name)
            )
            continue
        try:
            validate_head(head)
        except HeadError as exc:
            report.mirrors[view.name] = None
            report.findings.append(
                Finding("MIRROR_HEAD_MALFORMED", "degraded", "%s: %s" % (view.name, exc), head.get("epoch"))
            )
            continue
        try:
            signature_ok = verify_head(head)
        except HeadError as exc:
            report.mirrors[view.name] = None
            report.findings.append(
                Finding("MIRROR_HEAD_INVALID", "degraded", "%s: %s" % (view.name, exc), head["epoch"])
            )
            continue
        report.mirrors[view.name] = head_digest(head)
        if not signature_ok:
            report.findings.append(
                Finding(
                    "MIRROR_HEAD_INVALID",
                    "degraded",
                    "%s: epoch %d signature does not verify" % (view.name, head["epoch"]),
                    head["epoch"],
                )
            )
            continue
        if expected_signer is not None and head["signer"].lower() != expected_signer.lower():
            report.findings.append(
                Finding(
                    "MIRROR_SIGNER_MISMATCH",
                    "degraded",
                    "%s: epoch %d signed by %s, pinned %s"
                    % (view.name, head["epoch"], head["signer"], expected_signer),
                    head["epoch"],
                )
            )
            continue
        trustworthy.append((view, head))

    for index, (left, left_head) in enumerate(trustworthy):
        for right, right_head in trustworthy[index + 1 :]:
            report.findings.extend(_compare(left, left_head, right, right_head))

    if len(trustworthy) < 2:
        report.findings.append(
            Finding(
                "INSUFFICIENT_MIRRORS",
                "degraded",
                "%d trustworthy mirror(s): split detection needs at least two" % len(trustworthy),
            )
        )

    if not any(finding.severity == "split" for finding in report.findings) and trustworthy:
        tip = max(trustworthy, key=lambda entry: (entry[1]["tree_size"], entry[1]["epoch"]))[1]
        digest = head_digest(tip)
        report.agreed_head_digest = digest
        report.agreed_epoch = tip["epoch"]
        report.agreed_tree_size = tip["tree_size"]
        report.agreed_root_hex = tip["root_hex"]
        valid: dict[str, dict] = {}
        for view in views:
            for cosignature in view.cosignatures:
                if not isinstance(cosignature, Mapping):
                    report.findings.append(
                        Finding("COSIGNATURE_MALFORMED", "degraded", "%s: cosignature is not an object" % view.name)
                    )
                    continue
                if cosignature.get("head_digest") != digest:
                    report.findings.append(
                        Finding(
                            "COSIGNATURE_MISMATCH",
                            "degraded",
                            "%s: cosignature names head %r, agreed head is %s"
                            % (view.name, cosignature.get("head_digest"), digest),
                            tip["epoch"],
                        )
                    )
                    continue
                try:
                    ok = verify_cosignature(cosignature)
                except SplitViewError as exc:
                    report.findings.append(
                        Finding("COSIGNATURE_MALFORMED", "degraded", "%s: %s" % (view.name, exc), tip["epoch"])
                    )
                    continue
                if not ok:
                    report.findings.append(
                        Finding(
                            "COSIGNATURE_INVALID",
                            "degraded",
                            "%s: cosignature by %r does not verify" % (view.name, cosignature.get("pubkey")),
                            tip["epoch"],
                        )
                    )
                    continue
                public_hex = cosignature["pubkey"].lower()
                if witnesses_pinned and public_hex not in witnesses_pinned:
                    report.findings.append(
                        Finding(
                            "COSIGNATURE_UNKNOWN_WITNESS",
                            "degraded",
                            "%s: cosignature by unpinned witness %s" % (view.name, public_hex),
                            tip["epoch"],
                        )
                    )
                    continue
                valid[public_hex] = dict(cosignature)
        report.cosignatures = [valid[key] for key in sorted(valid)]
        report.witnesses = sorted(valid)
        if len(valid) < min_cosignatures:
            report.findings.append(
                Finding(
                    "COSIGNATURE_QUORUM",
                    "degraded",
                    "agreed head %s has %d distinct witness cosignature(s), %d required"
                    % (digest, len(valid), min_cosignatures),
                    tip["epoch"],
                    {"head_digest": digest, "witnesses": sorted(valid), "required": min_cosignatures},
                )
            )

    report.split = any(finding.severity == "split" for finding in report.findings)
    report.evidence = [
        dict(finding.evidence) for finding in report.findings if finding.severity == "split" and finding.evidence
    ]
    report.state = worst_state(finding.severity for finding in report.findings)
    if report.split:
        report.agreed_head_digest = None
        report.agreed_epoch = None
        report.agreed_tree_size = None
        report.agreed_root_hex = None
    return report
