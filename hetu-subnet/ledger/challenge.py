#!/usr/bin/env python3
"""Bonded challenge window, deterministic bisection and supersession anchoring.

This module implements the dispute path for a multi-rule verdict:

* A challenge against a verdict is only accepted inside a deterministic
  window ``[issued_at, issued_at + window_secs]``. Time is always supplied
  by the caller (an injected clock), never read from the host clock. Opening
  a challenge requires a positive integer bond; a challenge outside the
  window (early or expired) is rejected.
* A disputed verdict and the challenger's rule findings are resolved to one
  rule by deterministic bisection over the canonically sorted union of rule
  ids. Input order never changes the result; when both halves contain a
  disagreement the left (lexicographically smaller rule id) half wins. The
  number of steps is bounded by ``ceil(log2(n))`` for ``n`` rules.
* Resolution compares the authoritative re-evaluation at that one rule with
  the two parties. If the challenger is right the outcome is ``OVERTURNED``
  and the bond is returned; otherwise the outcome is ``UPHELD`` and the bond
  is slashed. An overturned resolution emits a replacement verdict whose
  ``supersedes`` field is the BLAKE3 digest of the old verdict.
* Supersession records reference both verdict digests, the challenge digest
  and the resolution digest. ``build_challenge_head`` commits them into the
  signed epoch head body (covered by the head digest and the on-chain
  anchor); ``verify_supersession_chain`` re-derives the whole chain offline.

CLI (exit codes: 0 accepted, 2 usage/unreadable input, 3 refused)::

    python3 ledger/challenge.py bisect --verdict v.json --challenged rules.json
    python3 ledger/challenge.py open --verdict v.json --challenged rules.json \\
        --challenger 5Hotkey --bond 500 --now 1010 --out challenge.json
    python3 ledger/challenge.py resolve --verdict v.json \\
        --challenge challenge.json --authoritative auth.json --now 1020
    python3 ledger/challenge.py anchor --epoch 8 --netuid 12 \\
        --verdicts verdicts.json --supersessions supersessions.json \\
        --issued-at 1030 --key-file ed25519.key --out 8.head.json
    python3 ledger/challenge.py verify --bundle bundle.json --head-key <hex>
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ledger.anchor import AnchorError, build_anchor, verify_anchor  # noqa: E402
from ledger.head import (  # noqa: E402
    ChainError,
    HeadError,
    chain_heads,
    head_digest,
    sign_head,
    verdicts_digest,
)
from ledger.merkle import MerkleTree  # noqa: E402
from verifier.verify_witness import (  # noqa: E402
    blake3_hex,
    canonicalise,
    public_key_hex,
)

BISECTION_SCHEMA = "hetu-bisection/1"
CHALLENGE_SCHEMA = "hetu-challenge/1"
RESOLUTION_SCHEMA = "hetu-challenge-resolution/1"
SUPERSESSION_SCHEMA = "hetu-supersession/1"
BUNDLE_SCHEMA = "hetu-challenge-bundle/1"
VERDICT_SCHEMA = "hetu-verdict/1"
DEFAULT_CHALLENGE_WINDOW_S = 3600
HEX_LENGTH = 64


class ChallengeError(ValueError):
    """A challenge, bisection, resolution or supersession is invalid."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != HEX_LENGTH:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _digest(value: Any) -> str:
    try:
        return blake3_hex(canonicalise(value))
    except ValueError as exc:
        raise ChallengeError("value cannot be canonicalised: %s" % exc) from exc


def _body(record: Mapping[str, Any], digest_field: str) -> dict:
    return {key: value for key, value in record.items() if key != digest_field}


def canonical_rules(rules: Any) -> list[dict]:
    """Validate and sort rules by rule id, independent of input order.

    Each rule is a mapping with a non-empty string ``rule_id`` and a
    ``decision`` member. Duplicate rule ids are rejected because bisection
    must resolve to exactly one rule. Extra JSON-safe fields are preserved
    in canonical form so the rule digest covers them.
    """
    if not isinstance(rules, Sequence) or isinstance(rules, (str, bytes, bytearray)):
        raise ChallengeError("rules must be a sequence of rule mappings")
    seen: set[str] = set()
    canonical: list[dict] = []
    for rule in rules:
        if not isinstance(rule, Mapping):
            raise ChallengeError("each rule must be a mapping, got %s" % type(rule).__name__)
        rule_id = rule.get("rule_id")
        if not isinstance(rule_id, str) or not rule_id:
            raise ChallengeError("rule_id must be a non-empty string")
        if "decision" not in rule:
            raise ChallengeError("rule %r has no decision" % rule_id)
        if rule_id in seen:
            raise ChallengeError("duplicate rule_id %r" % rule_id)
        seen.add(rule_id)
        raw = _digest(rule)
        try:
            normalised = json.loads(canonicalise(rule).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ChallengeError("rule %r cannot be canonicalised: %s" % (rule_id, exc)) from exc
        # Keep the digest in the sort key too, even though rule_id is unique,
        # so the ordering rule is explicit and stable.
        canonical.append((rule_id, raw, normalised))
    canonical.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in canonical]


def rules_digest(rules: Any) -> str:
    return _digest(canonical_rules(rules))


def normalise_verdict(verdict: Any) -> dict:
    """Return a canonical copy of a multi-rule verdict.

    Rule order is normalised, so the same logical verdict has the same digest
    regardless of the order in which rules were supplied.
    """
    if not isinstance(verdict, Mapping):
        raise ChallengeError("verdict must be a mapping, got %s" % type(verdict).__name__)
    if "rules" not in verdict:
        raise ChallengeError("verdict has no rules")
    if "decision" not in verdict:
        raise ChallengeError("verdict has no decision")
    if "issued_at" in verdict and not _is_int(verdict["issued_at"]):
        raise ChallengeError("verdict issued_at must be an integer")
    out = dict(verdict)
    out["rules"] = canonical_rules(verdict["rules"])
    return out


def verdict_digest(verdict: Any) -> str:
    return _digest(normalise_verdict(verdict))


def _decision_bytes(rule: Mapping[str, Any] | None) -> bytes | None:
    if rule is None:
        return None
    try:
        return canonicalise(rule["decision"])
    except (KeyError, ValueError) as exc:
        raise ChallengeError("rule has an invalid decision: %s" % exc) from exc


def bisect_dispute(original_rules: Any, challenged_rules: Any) -> dict:
    """Resolve a multi-rule disagreement to one rule by bisection.

    Rules are sorted by ``rule_id`` first, so the result is independent of
    input order. A rule is disputed when its decision is present on exactly
    one side or differs between the sides. If both halves of the current
    range contain a disputed rule, the left half wins (deterministic
    tie-break: lowest canonical rule id). The loop halves the range every
    step, so it terminates in at most ``ceil(log2(n))`` probes.
    """
    original = canonical_rules(original_rules)
    challenged = canonical_rules(challenged_rules)
    original_map = {rule["rule_id"]: rule for rule in original}
    challenged_map = {rule["rule_id"]: rule for rule in challenged}
    rule_ids = sorted(set(original_map) | set(challenged_map))
    if not rule_ids:
        raise ChallengeError("no rules to bisect")

    disputed = [
        _decision_bytes(original_map.get(rule_id))
        != _decision_bytes(challenged_map.get(rule_id))
        for rule_id in rule_ids
    ]
    if not any(disputed):
        raise ChallengeError("no disputed rule: both sides agree on every rule")

    prefix = [0]
    for flag in disputed:
        prefix.append(prefix[-1] + (1 if flag else 0))

    bound = 0 if len(rule_ids) <= 1 else (len(rule_ids) - 1).bit_length()
    lo, hi = 0, len(rule_ids)
    steps: list[dict] = []
    while hi - lo > 1:
        mid = lo + (hi - lo) // 2
        left_disputed = prefix[mid] - prefix[lo] > 0
        steps.append({"lo": lo, "hi": hi, "mid": mid, "left_disputed": left_disputed})
        if left_disputed:
            hi = mid
        else:
            lo = mid
        if len(steps) > bound:
            raise ChallengeError("bisection exceeded its ceil(log2(n)) bound")

    rule_id = rule_ids[lo]
    result = {
        "schema": BISECTION_SCHEMA,
        "rule_id": rule_id,
        "rules_count": len(rule_ids),
        "step_count": len(steps),
        "bound": bound,
        "steps": steps,
        "original_rules_digest": _digest(original),
        "challenged_rules_digest": _digest(challenged),
        "original_rule": original_map.get(rule_id),
        "challenged_rule": challenged_map.get(rule_id),
    }
    result["bisection_digest"] = _digest(result)
    return result


def verify_bisection(result: Any, original_rules: Any, challenged_rules: Any) -> dict:
    """Recompute the bisection and refuse any record that differs."""
    if not isinstance(result, Mapping):
        raise ChallengeError("bisection record must be a mapping")
    expected = bisect_dispute(original_rules, challenged_rules)
    if dict(result) != expected:
        raise ChallengeError("bisection record does not match the supplied rules")
    return expected


def _window_bounds(verdict: Mapping[str, Any], window_secs: Any) -> tuple[int, int]:
    issued_at = verdict.get("issued_at")
    if not _is_int(issued_at) or issued_at < 0:
        raise ChallengeError("verdict issued_at must be a non-negative integer")
    if not _is_int(window_secs) or window_secs < 0:
        raise ChallengeError("challenge window must be a non-negative integer")
    return issued_at, issued_at + window_secs


def open_challenge(
    target_verdict: Any,
    *,
    challenger: str,
    bond: int,
    challenged_rules: Any,
    now: int,
    window_secs: int | None = None,
) -> dict:
    """Open a bonded challenge inside the verdict's challenge window.

    ``now`` is the injected clock in integer Unix seconds. A challenge is
    accepted only when ``issued_at <= now <= issued_at + window_secs``;
    early and expired submissions are refused. The bond must be a positive
    integer.
    """
    target = normalise_verdict(target_verdict)
    if not isinstance(challenger, str) or not challenger:
        raise ChallengeError("challenger must be a non-empty string")
    if not _is_int(bond) or bond <= 0:
        raise ChallengeError("challenge bond must be a positive integer")
    if not _is_int(now) or now < 0:
        raise ChallengeError("clock time must be a non-negative integer")
    if window_secs is None:
        window_secs = target.get("challenge_window_s", DEFAULT_CHALLENGE_WINDOW_S)
    issued_at, deadline = _window_bounds(target, window_secs)
    if now < issued_at:
        raise ChallengeError(
            "challenge window is not open yet: now %d precedes issued_at %d" % (now, issued_at)
        )
    if now > deadline:
        raise ChallengeError(
            "challenge window has expired: now %d is after deadline %d" % (now, deadline)
        )
    challenged = canonical_rules(challenged_rules)
    body = {
        "schema": CHALLENGE_SCHEMA,
        "challenger": challenger,
        "bond": bond,
        "target_verdict_digest": verdict_digest(target),
        "target_issued_at": issued_at,
        "window_secs": window_secs,
        "deadline": deadline,
        "opened_at": now,
        "challenged_rules": challenged,
        "challenged_rules_digest": _digest(challenged),
    }
    body["challenge_digest"] = _digest(body)
    return body


def verify_challenge(challenge: Any, target_verdict: Any | None = None) -> dict:
    """Verify a challenge's structure, digest, window placement and bond."""
    if not isinstance(challenge, Mapping):
        raise ChallengeError("challenge must be a mapping")
    record = dict(challenge)
    if record.get("schema") != CHALLENGE_SCHEMA:
        raise ChallengeError("unsupported challenge schema %r" % (record.get("schema"),))
    required = (
        "challenger",
        "bond",
        "target_verdict_digest",
        "target_issued_at",
        "window_secs",
        "deadline",
        "opened_at",
        "challenged_rules",
        "challenged_rules_digest",
        "challenge_digest",
    )
    missing = [name for name in required if name not in record]
    if missing:
        raise ChallengeError("challenge is missing members: %s" % ", ".join(missing))
    if not isinstance(record["challenger"], str) or not record["challenger"]:
        raise ChallengeError("challenger must be a non-empty string")
    if not _is_int(record["bond"]) or record["bond"] <= 0:
        raise ChallengeError("challenge bond must be a positive integer")
    if not _is_int(record["opened_at"]) or record["opened_at"] < 0:
        raise ChallengeError("opened_at must be a non-negative integer")
    if not _is_int(record["target_issued_at"]) or record["target_issued_at"] < 0:
        raise ChallengeError("target_issued_at must be a non-negative integer")
    if not _is_int(record["window_secs"]) or record["window_secs"] < 0:
        raise ChallengeError("window_secs must be a non-negative integer")
    deadline = record["target_issued_at"] + record["window_secs"]
    if record["deadline"] != deadline:
        raise ChallengeError("deadline does not equal target_issued_at + window_secs")
    if not (record["target_issued_at"] <= record["opened_at"] <= deadline):
        raise ChallengeError(
            "challenge opened_at %d is outside the window [%d, %d]"
            % (record["opened_at"], record["target_issued_at"], deadline)
        )
    for name in ("target_verdict_digest", "challenged_rules_digest", "challenge_digest"):
        if not _is_hex64(record[name]):
            raise ChallengeError("%s must be 32 bytes hex" % name)
    challenged = canonical_rules(record["challenged_rules"])
    if challenged != record["challenged_rules"]:
        raise ChallengeError("challenged_rules are not in canonical order")
    if _digest(challenged) != record["challenged_rules_digest"]:
        raise ChallengeError("challenged_rules_digest does not match challenged_rules")
    expected_digest = _digest(_body(record, "challenge_digest"))
    if record["challenge_digest"] != expected_digest:
        raise ChallengeError("challenge_digest does not match the challenge body (tampered)")

    if target_verdict is not None:
        target = normalise_verdict(target_verdict)
        if record["target_verdict_digest"] != verdict_digest(target):
            raise ChallengeError("challenge targets a different verdict digest")
        if record["target_issued_at"] != target["issued_at"]:
            raise ChallengeError("challenge target_issued_at does not match the verdict")
    return record


def resolve_challenge(
    challenge: Any,
    target_verdict: Any,
    authoritative_verdict: Any,
    *,
    now: int,
) -> dict:
    """Resolve an open challenge to one rule and settle the bond.

    Bisection runs over the original and challenged rule sets. The
    authoritative verdict decides which side was right on that single rule:
    matching the challenger returns the bond and emits a replacement verdict
    referencing the superseded verdict digest; matching the original slashes
    the bond and leaves the original verdict in force.
    """
    target = normalise_verdict(target_verdict)
    record = verify_challenge(challenge, target)
    if not _is_int(now) or now < 0:
        raise ChallengeError("resolution clock time must be a non-negative integer")
    if now < record["opened_at"]:
        raise ChallengeError("resolution time precedes challenge opened_at")

    bisection = bisect_dispute(target["rules"], record["challenged_rules"])
    authoritative = normalise_verdict(authoritative_verdict)
    auth_map = {rule["rule_id"]: rule for rule in authoritative["rules"]}
    rule_id = bisection["rule_id"]
    if rule_id not in auth_map:
        raise ChallengeError("authoritative verdict has no decision for rule %r" % rule_id)

    original_rule = bisection["original_rule"]
    challenged_rule = bisection["challenged_rule"]
    auth_decision = _decision_bytes(auth_map[rule_id])
    original_decision = _decision_bytes(original_rule)
    challenged_decision = _decision_bytes(challenged_rule)
    if auth_decision == challenged_decision:
        outcome = "OVERTURNED"
    elif auth_decision == original_decision:
        outcome = "UPHELD"
    else:
        raise ChallengeError("authoritative decision matches neither party on rule %r" % rule_id)

    target_digest = verdict_digest(target)
    amount = record["bond"]
    if outcome == "OVERTURNED":
        bond = {"amount": amount, "status": "returned", "returned": amount, "slashed": 0}
        replacement = {
            "schema": VERDICT_SCHEMA,
            "decision": authoritative["decision"],
            "rules": authoritative["rules"],
            "issued_at": now,
            "supersedes": target_digest,
            "superseded_rule_id": rule_id,
            "challenge_digest": record["challenge_digest"],
        }
        replacement_digest = verdict_digest(replacement)
        superseded_digest = target_digest
    else:
        bond = {"amount": amount, "status": "slashed", "returned": 0, "slashed": amount}
        replacement = None
        replacement_digest = None
        superseded_digest = None

    body = {
        "schema": RESOLUTION_SCHEMA,
        "challenge_digest": record["challenge_digest"],
        "target_verdict_digest": target_digest,
        "rule_id": rule_id,
        "bisection": bisection,
        "bisection_digest": bisection["bisection_digest"],
        "authoritative_verdict": authoritative,
        "outcome": outcome,
        "bond": bond,
        "superseded_verdict_digest": superseded_digest,
        "replacement_verdict": replacement,
        "replacement_verdict_digest": replacement_digest,
        "resolved_at": now,
    }
    body["resolution_digest"] = _digest(body)
    return body


def verify_resolution(resolution: Any, challenge: Any, target_verdict: Any) -> dict:
    """Recompute a resolution from first principles and refuse any drift."""
    if not isinstance(resolution, Mapping):
        raise ChallengeError("resolution must be a mapping")
    record = dict(resolution)
    if record.get("schema") != RESOLUTION_SCHEMA:
        raise ChallengeError("unsupported resolution schema %r" % (record.get("schema"),))
    for name in ("resolved_at", "authoritative_verdict", "resolution_digest"):
        if name not in record:
            raise ChallengeError("resolution is missing %s" % name)
    if not _is_int(record["resolved_at"]) or record["resolved_at"] < 0:
        raise ChallengeError("resolved_at must be a non-negative integer")
    expected = resolve_challenge(
        challenge,
        target_verdict,
        record["authoritative_verdict"],
        now=record["resolved_at"],
    )
    if record != expected:
        raise ChallengeError("resolution does not match deterministic recomputation (tampered)")
    return expected


def supersession_from_resolution(resolution: Any, *, epoch: int) -> dict:
    """Build the anchored supersession record for an overturned resolution."""
    if not isinstance(resolution, Mapping):
        raise ChallengeError("resolution must be a mapping")
    if resolution.get("schema") != RESOLUTION_SCHEMA:
        raise ChallengeError("unsupported resolution schema %r" % (resolution.get("schema"),))
    if resolution.get("outcome") != "OVERTURNED":
        raise ChallengeError("only an overturned resolution supersedes a verdict")
    if not _is_int(epoch) or epoch < 0:
        raise ChallengeError("supersession epoch must be a non-negative integer")
    superseded = resolution.get("superseded_verdict_digest")
    replacement_digest = resolution.get("replacement_verdict_digest")
    replacement = resolution.get("replacement_verdict")
    if not _is_hex64(superseded) or not _is_hex64(replacement_digest):
        raise ChallengeError("supersession digests must be 32 bytes hex")
    if not isinstance(replacement, Mapping):
        raise ChallengeError("overturned resolution has no replacement verdict")
    if verdict_digest(replacement) != replacement_digest:
        raise ChallengeError("replacement_verdict_digest does not match replacement_verdict")
    if replacement.get("supersedes") != superseded:
        raise ChallengeError("replacement verdict does not reference the superseded digest")
    if not _is_hex64(resolution.get("resolution_digest")):
        raise ChallengeError("resolution_digest must be 32 bytes hex")
    if not _is_hex64(resolution.get("challenge_digest")):
        raise ChallengeError("challenge_digest must be 32 bytes hex")
    body = {
        "schema": SUPERSESSION_SCHEMA,
        "epoch": epoch,
        "rule_id": resolution.get("rule_id"),
        "outcome": "OVERTURNED",
        "superseded_verdict_digest": superseded,
        "replacement_verdict_digest": replacement_digest,
        "challenge_digest": resolution["challenge_digest"],
        "resolution_digest": resolution["resolution_digest"],
        "resolved_at": resolution.get("resolved_at"),
    }
    if not isinstance(body["rule_id"], str) or not body["rule_id"]:
        raise ChallengeError("supersession rule_id must be a non-empty string")
    if not _is_int(body["resolved_at"]) or body["resolved_at"] < 0:
        raise ChallengeError("supersession resolved_at must be a non-negative integer")
    body["supersession_digest"] = _digest(body)
    return body


def validate_supersession(record: Any) -> dict:
    """Validate a supersession record's shape and self-digest."""
    if not isinstance(record, Mapping):
        raise ChallengeError("supersession record must be a mapping")
    item = dict(record)
    if item.get("schema") != SUPERSESSION_SCHEMA:
        raise ChallengeError("unsupported supersession schema %r" % (item.get("schema"),))
    required = (
        "epoch",
        "rule_id",
        "outcome",
        "superseded_verdict_digest",
        "replacement_verdict_digest",
        "challenge_digest",
        "resolution_digest",
        "resolved_at",
        "supersession_digest",
    )
    missing = [name for name in required if name not in item]
    if missing:
        raise ChallengeError("supersession is missing members: %s" % ", ".join(missing))
    if item["outcome"] != "OVERTURNED":
        raise ChallengeError("supersession outcome must be OVERTURNED")
    if not _is_int(item["epoch"]) or item["epoch"] < 0:
        raise ChallengeError("supersession epoch must be a non-negative integer")
    if not isinstance(item["rule_id"], str) or not item["rule_id"]:
        raise ChallengeError("supersession rule_id must be a non-empty string")
    if not _is_int(item["resolved_at"]) or item["resolved_at"] < 0:
        raise ChallengeError("supersession resolved_at must be a non-negative integer")
    for name in (
        "superseded_verdict_digest",
        "replacement_verdict_digest",
        "challenge_digest",
        "resolution_digest",
        "supersession_digest",
    ):
        if not _is_hex64(item[name]):
            raise ChallengeError("%s must be 32 bytes hex" % name)
    if _digest(_body(item, "supersession_digest")) != item["supersession_digest"]:
        raise ChallengeError("supersession_digest does not match the record body (tampered)")
    return item


def build_challenge_head(
    *,
    epoch: int,
    netuid: int,
    verdicts: Sequence[Any],
    supersessions: Sequence[Any] | None = None,
    issued_at: int,
    private_key_hex: str,
    prev_head_digest: str | None = None,
) -> dict:
    """Build and sign an epoch head committing to verdicts and supersessions.

    Verdicts are normalised (rules sorted) before hashing so the Merkle root
    and verdicts digest are order-independent. Supersession records are
    validated, required to name this epoch, and sorted canonically before
    they enter the signed head body; the head digest and anchor therefore
    commit to them.
    """
    if not _is_int(epoch) or epoch < 0:
        raise ChallengeError("epoch must be a non-negative integer")
    if not _is_int(netuid) or netuid < 0:
        raise ChallengeError("netuid must be a non-negative integer")
    if not _is_int(issued_at) or issued_at < 0:
        raise ChallengeError("issued_at must be a non-negative integer")
    normalised = [normalise_verdict(verdict) for verdict in verdicts]
    verdict_digests = [verdict_digest(verdict) for verdict in normalised]
    records = [validate_supersession(item) for item in (supersessions or [])]
    for item in records:
        if item["epoch"] != epoch:
            raise ChallengeError(
                "supersession epoch %d does not match head epoch %d" % (item["epoch"], epoch)
            )
        if item["replacement_verdict_digest"] not in verdict_digests:
            raise ChallengeError("supersession replacement verdict is not in this epoch")
    records.sort(key=lambda item: canonicalise(item))
    leaves = [canonicalise(verdict) for verdict in normalised]
    tree = MerkleTree.from_leaves(leaves)
    body = {
        "netuid": netuid,
        "epoch": epoch,
        "tree_size": tree.tree_size,
        "root_hex": tree.root_hex(),
        "prev_head_digest": prev_head_digest,
        "verdicts_digest": verdicts_digest(normalised),
        "issued_at": issued_at,
        "signer": public_key_hex(private_key_hex),
        "supersessions": records,
    }
    return sign_head(body, private_key_hex)


def _epoch_verdicts(verdicts_by_epoch: Any) -> dict[int, list[dict]]:
    if not isinstance(verdicts_by_epoch, Mapping):
        raise ChallengeError("verdicts_by_epoch must be a mapping of epoch to verdicts")
    result: dict[int, list[dict]] = {}
    for key, value in verdicts_by_epoch.items():
        try:
            epoch = int(key)
        except (TypeError, ValueError) as exc:
            raise ChallengeError("epoch key %r is not an integer" % (key,)) from exc
        if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
            raise ChallengeError("verdicts for epoch %d must be a list" % epoch)
        result[epoch] = [normalise_verdict(verdict) for verdict in value]
    return result


def verify_supersession_chain(
    heads: Sequence[Mapping[str, Any]],
    verdicts_by_epoch: Any,
    *,
    public_key_hex: str | None = None,
    head_key: str | None = None,
    anchor: Mapping[str, Any] | None = None,
) -> dict:
    """Verify epoch heads, their verdict commitments, supersessions and anchor.

    Every head must pass ``chain_heads`` (signatures, epoch continuity, tree
    size monotonicity and ``prev_head_digest``). Each epoch's verdicts are
    re-hashed to match the head's ``verdicts_digest`` and RFC 6962 root. Each
    supersession record must be self-consistent, name its epoch, point at a
    replacement verdict in that epoch, and point at a superseded verdict that
    appears in the chain at or before that epoch. If ``anchor`` is supplied it
    must bind the last head (and ``head_key`` pins the signing key).
    """
    heads = list(heads)
    if not heads:
        raise ChallengeError("no epoch heads to verify")
    epochs = _epoch_verdicts(verdicts_by_epoch)
    pin = head_key if head_key is not None else public_key_hex
    try:
        digests = chain_heads(heads, pin)
    except (ChainError, HeadError) as exc:
        raise ChallengeError("head chain does not verify: %s" % exc) from exc

    seen_verdicts: set[str] = set()
    verified_supersessions: list[dict] = []
    for head in heads:
        epoch = head.get("epoch")
        if epoch not in epochs:
            raise ChallengeError("no verdicts supplied for epoch %r" % (epoch,))
        verdicts = epochs[epoch]
        if len(verdicts) != head.get("tree_size"):
            raise ChallengeError(
                "epoch %r: tree_size %r does not match %d verdicts"
                % (epoch, head.get("tree_size"), len(verdicts))
            )
        leaves = [canonicalise(verdict) for verdict in verdicts]
        tree = MerkleTree.from_leaves(leaves)
        if tree.root_hex() != head.get("root_hex"):
            raise ChallengeError("epoch %r: Merkle root does not match verdicts" % (epoch,))
        if verdicts_digest(verdicts) != head.get("verdicts_digest"):
            raise ChallengeError("epoch %r: verdicts_digest does not match verdicts" % (epoch,))
        current_digests = [verdict_digest(verdict) for verdict in verdicts]
        seen_verdicts.update(current_digests)
        current_set = set(current_digests)

        supersessions = head.get("supersessions", [])
        if not isinstance(supersessions, Sequence) or isinstance(supersessions, (str, bytes, bytearray)):
            raise ChallengeError("epoch %r: supersessions must be a list" % (epoch,))
        for raw in supersessions:
            item = validate_supersession(raw)
            if item["epoch"] != epoch:
                raise ChallengeError(
                    "epoch %r: supersession names epoch %r" % (epoch, item["epoch"])
                )
            if item["replacement_verdict_digest"] not in current_set:
                raise ChallengeError(
                    "epoch %r: supersession replacement verdict is not in the epoch" % (epoch,)
                )
            if item["superseded_verdict_digest"] not in seen_verdicts:
                raise ChallengeError(
                    "epoch %r: superseded verdict digest is not anchored earlier in the chain"
                    % (epoch,)
                )
            if item["superseded_verdict_digest"] == item["replacement_verdict_digest"]:
                raise ChallengeError("epoch %r: a verdict cannot supersede itself" % (epoch,))
            verified_supersessions.append(item)

    if anchor is not None:
        try:
            verify_anchor(anchor, heads[-1], head_key=pin)
        except AnchorError as exc:
            raise ChallengeError("anchor does not verify against the last head: %s" % exc) from exc

    return {
        "ok": True,
        "heads": len(heads),
        "head_digests": digests,
        "supersessions": verified_supersessions,
        "last_head_digest": head_digest(heads[-1]),
    }


def verify_bundle(
    bundle: Any,
    *,
    head_key: str | None = None,
) -> dict:
    """Verify a challenge bundle offline: challenge, resolution and chain.

    A bundle has ``schema == "hetu-challenge-bundle/1"``, ``target_verdict``,
    ``challenge`` and ``resolution``. When the resolution is overturned it
    also requires ``supersession``; if ``heads`` and ``verdicts_by_epoch``
    are present the anchoring chain is verified too, and an optional
    ``anchor`` must bind the last head.
    """
    if not isinstance(bundle, Mapping):
        raise ChallengeError("bundle must be a mapping")
    if bundle.get("schema") != BUNDLE_SCHEMA:
        raise ChallengeError("unsupported bundle schema %r" % (bundle.get("schema"),))
    for name in ("target_verdict", "challenge", "resolution"):
        if name not in bundle:
            raise ChallengeError("bundle is missing %s" % name)
    target = normalise_verdict(bundle["target_verdict"])
    verify_challenge(bundle["challenge"], target)
    resolution = verify_resolution(bundle["resolution"], bundle["challenge"], target)
    if resolution["outcome"] == "OVERTURNED":
        replacement = resolution["replacement_verdict"]
        if replacement.get("supersedes") != resolution["target_verdict_digest"]:
            raise ChallengeError("replacement verdict does not supersede the target verdict")
        if "supersession" not in bundle:
            raise ChallengeError("overturned bundle is missing its supersession record")
        record = validate_supersession(bundle["supersession"])
        expected = supersession_from_resolution(resolution, epoch=record["epoch"])
        if record != expected:
            raise ChallengeError("supersession record does not match the resolution")
    elif bundle.get("supersession") is not None:
        raise ChallengeError("upheld bundle must not carry a supersession record")

    chain_summary = None
    if "heads" in bundle or "verdicts_by_epoch" in bundle:
        if "heads" not in bundle or "verdicts_by_epoch" not in bundle:
            raise ChallengeError("bundle must carry both heads and verdicts_by_epoch")
        chain_summary = verify_supersession_chain(
            bundle["heads"],
            bundle["verdicts_by_epoch"],
            head_key=head_key,
            anchor=bundle.get("anchor"),
        )
        if resolution["outcome"] == "OVERTURNED":
            digest = bundle["supersession"]["supersession_digest"]
            anchored = {item["supersession_digest"] for item in chain_summary["supersessions"]}
            if digest not in anchored:
                raise ChallengeError("supersession is not anchored in the head chain")
    elif bundle.get("anchor") is not None:
        raise ChallengeError("bundle carries an anchor without heads")

    return {
        "ok": True,
        "outcome": resolution["outcome"],
        "bond": resolution["bond"],
        "rule_id": resolution["rule_id"],
        "resolution_digest": resolution["resolution_digest"],
        "chain": chain_summary,
    }


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ChallengeError("cannot read %s: %s" % (path, exc)) from exc
    except json.JSONDecodeError as exc:
        raise ChallengeError("cannot parse %s: %s" % (path, exc)) from exc


def _emit(value: Any, out: Path | None) -> None:
    text = json.dumps(value, indent=2, sort_keys=True)
    if out is not None:
        out.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="challenge",
        description="Bonded challenge window, deterministic bisection and supersession anchoring.",
        epilog="exit codes: 0 accepted, 2 usage or unreadable input, 3 refused",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_bisect = sub.add_parser("bisect", help="bisect a disputed multi-rule verdict to one rule")
    p_bisect.add_argument("--verdict", required=True, type=Path)
    p_bisect.add_argument("--challenged", required=True, type=Path, help="challenger rules JSON array")
    p_bisect.add_argument("--out", type=Path, default=None)

    p_open = sub.add_parser("open", help="open a bonded challenge inside the window")
    p_open.add_argument("--verdict", required=True, type=Path)
    p_open.add_argument("--challenged", required=True, type=Path)
    p_open.add_argument("--challenger", required=True)
    p_open.add_argument("--bond", required=True, type=int)
    p_open.add_argument("--now", required=True, type=int, help="injected clock (Unix seconds)")
    p_open.add_argument("--window", type=int, default=None, help="challenge window in seconds")
    p_open.add_argument("--out", type=Path, default=None)

    p_resolve = sub.add_parser("resolve", help="resolve a challenge to one rule and settle the bond")
    p_resolve.add_argument("--verdict", required=True, type=Path)
    p_resolve.add_argument("--challenge", required=True, type=Path)
    p_resolve.add_argument("--authoritative", required=True, type=Path)
    p_resolve.add_argument("--now", required=True, type=int, help="injected clock (Unix seconds)")
    p_resolve.add_argument("--out", type=Path, default=None)

    p_anchor = sub.add_parser("anchor", help="build a signed epoch head anchoring supersessions")
    p_anchor.add_argument("--epoch", required=True, type=int)
    p_anchor.add_argument("--netuid", required=True, type=int)
    p_anchor.add_argument("--verdicts", required=True, type=Path)
    p_anchor.add_argument("--supersessions", type=Path, default=None)
    p_anchor.add_argument("--issued-at", required=True, type=int)
    p_anchor.add_argument("--key-file", required=True, type=Path, help="Ed25519 private key hex file")
    p_anchor.add_argument("--prev-digest", default=None)
    p_anchor.add_argument("--out", type=Path, default=None)

    p_verify = sub.add_parser("verify", help="verify a challenge bundle and its anchored chain offline")
    p_verify.add_argument("--bundle", required=True, type=Path)
    p_verify.add_argument("--head-key", default=None, help="pinned Ed25519 head signer hex")

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse usage errors use exit 2
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        if args.command == "bisect":
            verdict = normalise_verdict(_read_json(args.verdict))
            challenged = _read_json(args.challenged)
            result = bisect_dispute(verdict["rules"], challenged)
            _emit(result, args.out)
            return 0
        if args.command == "open":
            verdict = _read_json(args.verdict)
            challenged = _read_json(args.challenged)
            challenge = open_challenge(
                verdict,
                challenger=args.challenger,
                bond=args.bond,
                challenged_rules=challenged,
                now=args.now,
                window_secs=args.window,
            )
            _emit(challenge, args.out)
            return 0
        if args.command == "resolve":
            verdict = _read_json(args.verdict)
            challenge = _read_json(args.challenge)
            authoritative = _read_json(args.authoritative)
            resolution = resolve_challenge(
                challenge, verdict, authoritative, now=args.now
            )
            _emit(resolution, args.out)
            return 0
        if args.command == "anchor":
            try:
                key_hex = args.key_file.read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise ChallengeError("cannot read key file: %s" % exc) from exc
            verdicts = _read_json(args.verdicts)
            supersessions = _read_json(args.supersessions) if args.supersessions else []
            head = build_challenge_head(
                epoch=args.epoch,
                netuid=args.netuid,
                verdicts=verdicts,
                supersessions=supersessions,
                issued_at=args.issued_at,
                private_key_hex=key_hex,
                prev_head_digest=args.prev_digest,
            )
            _emit(head, args.out)
            return 0
        if args.command == "verify":
            bundle = _read_json(args.bundle)
            summary = verify_bundle(bundle, head_key=args.head_key)
            _emit(summary, None)
            return 0
    except ChallengeError as exc:
        print("refused: %s" % exc, file=sys.stderr)
        return 3
    except (AnchorError, HeadError) as exc:
        print("refused: %s" % exc, file=sys.stderr)
        return 3
    print("unknown command", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
