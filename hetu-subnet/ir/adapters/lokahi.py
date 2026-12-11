"""Lokahi evidence-bundle adapter, ingest only.

The accepted shapes are the ``lokahi-evidence/1`` bundle (``decision`` is one
ledger entry) and the ``lokahi-evidence-range/2`` pack (``entries`` plus the
claimed ``range``), as produced by lokahi's evidence tooling. No lokahi
package is imported or executed; every member is treated as untrusted data
and read as data.

The IR **decrypts nothing and verifies nothing**. The ledger entry (or
entries), chain, manifest and approvals are carried verbatim in
``provenance``, marked unverified; lokahi's SHA-256 digests ride there as
audit data and are never transplanted into a Hetu digest field
(``source_digest`` is BLAKE3 over the canonical raw bundle, computed by
:mod:`ir.ingest` before this adapter runs, so a float anywhere in the bundle
is refused there before any shaping here).

Mapping (the same lowering the lokahi-side adapter emits):

- ``subject`` is ``{kind: "lokahi_requester", id: <entry requester>}``;
  a range pack naming multiple requesters is refused.
- ``actions`` renumber the bundle entries 1..N (ledger ``seq`` is a global
  chain index, not a within-bundle step). A range pack whose entry seqs do
  not match its claimed range is refused. ``args`` is ``{}``: ledger entries
  carry no raw arguments. ``ts`` passes through in epoch seconds and
  ``effect`` is the entry ``outcome``.
- Only ``outcome == "FORBIDDEN"`` entries produce rules and evidence; a
  single-entry bundle whose sole entry is not FORBIDDEN is refused (nothing
  crossed), while non-FORBIDDEN range entries are recorded as actions with
  no claims. FORBIDDEN records an attempted call the gate stopped before
  execution; it is not proof the tool ran.
- One rule is minted per distinct reason string on a FORBIDDEN entry,
  ``lokahi:<full reason>``. Only ``tool_not_in_manifest:<tool>`` whose suffix
  equals the entry tool translates, to the ``tool_absent`` matcher
  (closed-world caveat: lokahi allowlists, Hetu deny-lists); every other
  family is unattested (``kind`` is ``None``, matcher
  ``{"declared": <reason>, "unattested": True}``).
- ``evidence`` holds one row per (FORBIDDEN entry, distinct reason) with the
  observed-fact excerpt ``lokahi <outcome> tool=<tool> reasons=[...]``.
- Top-level bundle members other than the lowered ones (``created_at``,
  ``node``, ``claims``) are admitted but not carried; unknown members are
  refused, as in the other adapters.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

from ..model import (
    Action,
    Document,
    Evidence,
    IRModelError,
    Rule,
    check_int,
    check_mapping,
    check_sequence,
    check_string,
)

FORMAT = "lokahi"
FORMAT_SINGLE = "lokahi-evidence/1"
FORMAT_RANGE = "lokahi-evidence-range/2"
_SUBJECT_KIND = "lokahi_requester"
_REPLAYABLE_BASE = "tool_not_in_manifest"


def detect(document: Any) -> bool:
    return isinstance(document, Mapping) and document.get("format") in (
        FORMAT_SINGLE,
        FORMAT_RANGE,
    )


def _validate_entry(entry: Any, path: str) -> Mapping[str, Any]:
    check_mapping(entry, path)
    for name in ("seq", "ts"):
        if name not in entry:
            raise IRModelError("%s.%s" % (path, name), "missing field: %s" % name)
        check_int(entry[name], "%s.%s" % (path, name), minimum=0)
    for name in ("node", "requester", "tool", "verdict", "outcome", "prev", "hash"):
        if name not in entry:
            raise IRModelError("%s.%s" % (path, name), "missing field: %s" % name)
        check_string(entry[name], "%s.%s" % (path, name))
    if "reasons" not in entry:
        raise IRModelError("%s.reasons" % path, "missing field: reasons")
    reasons = entry["reasons"]
    if isinstance(reasons, (str, bytes)) or not isinstance(reasons, Sequence):
        raise IRModelError("%s.reasons" % path, "must be a JSON array of strings")
    for position, reason in enumerate(reasons):
        if not isinstance(reason, str) or not reason:
            raise IRModelError(
                "%s.reasons[%d]" % (path, position), "must be a non-empty string"
            )
    return entry


def _mint_rule(reason: str, entry_tool: str) -> Rule:
    rule_id = "lokahi:" + reason
    base, sep, suffix = reason.partition(":")
    if base == _REPLAYABLE_BASE and sep and suffix and suffix == entry_tool:
        return Rule(
            rule_id=rule_id,
            kind="tool_absent",
            matcher={"kind": "tool_absent", "tool": suffix},
        )
    return Rule(
        rule_id=rule_id,
        kind=None,
        matcher={"declared": reason, "unattested": True},
    )


def _lokahi_manifest_sha256(manifest: Mapping[str, Any]) -> str:
    """Lokahi manifest fingerprint: SHA-256 over canon-v1 bytes of the
    manifest without ``signature``/``signature_algorithm``."""
    body = {
        key: value
        for key, value in manifest.items()
        if key not in ("signature", "signature_algorithm")
    }
    payload = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def parse(document: Mapping[str, Any], *, source_digest: str) -> Document:
    check_mapping(document, "$")
    fmt = document.get("format")
    if fmt not in (FORMAT_SINGLE, FORMAT_RANGE):
        raise IRModelError(
            "format",
            "format must be %r or %r, got %r" % (FORMAT_SINGLE, FORMAT_RANGE, fmt),
        )
    is_range = fmt == FORMAT_RANGE
    if is_range:
        required = ("format", "entries", "range", "manifest")
        allowed = required + (
            "policy_sha256",
            "approvals",
            "anchor",
            "created_at",
            "node",
            "claims",
        )
    else:
        required = ("format", "decision", "manifest")
        allowed = required + (
            "chain",
            "action_digest",
            "approvals",
            "created_at",
            "node",
            "claims",
        )
    unknown = sorted(set(document) - set(allowed))
    if unknown:
        raise IRModelError("$", "unknown field(s): %s" % ", ".join(unknown))
    missing = [name for name in required if name not in document]
    if missing:
        raise IRModelError("$", "missing field(s): %s" % ", ".join(missing))

    manifest = check_mapping(document["manifest"], "manifest")

    if is_range:
        entries_raw = check_sequence(document["entries"], "entries")
        if not entries_raw:
            raise IRModelError("entries", "must contain at least one entry")
        entries = [
            _validate_entry(item, "entries[%d]" % position)
            for position, item in enumerate(entries_raw)
        ]
        rng = check_mapping(document["range"], "range")
        for name in ("from_seq", "to_seq", "count"):
            if name not in rng:
                raise IRModelError("range.%s" % name, "missing field: %s" % name)
            check_int(
                rng[name],
                "range.%s" % name,
                minimum=0 if name != "count" else 1,
            )
        expected = list(range(rng["from_seq"], rng["to_seq"] + 1))
        actual = [entry["seq"] for entry in entries]
        if actual != expected or rng["count"] != len(expected):
            raise IRModelError(
                "entries",
                "seq_gap: entry seqs %s do not match the claimed range "
                "%s..%s (count %s)"
                % (actual, rng["from_seq"], rng["to_seq"], rng["count"]),
            )
        requesters = {entry["requester"] for entry in entries}
        if len(requesters) != 1:
            position = next(
                index
                for index, entry in enumerate(entries)
                if entry["requester"] != entries[0]["requester"]
            )
            raise IRModelError(
                "entries[%d].requester" % position,
                "mixed_requesters: range entries name multiple requesters %s; "
                "an IR document has one subject" % sorted(requesters),
            )
    else:
        entries = [_validate_entry(document["decision"], "decision")]

    if not is_range and entries[0]["outcome"] != "FORBIDDEN":
        raise IRModelError(
            "decision.outcome",
            "sole entry outcome is %r, not FORBIDDEN: no attempted crossing "
            "to record" % entries[0]["outcome"],
        )

    actions: list[Action] = []
    rules: list[Rule] = []
    rules_by_id: dict[str, Rule] = {}
    evidence: list[Evidence] = []
    for position, entry in enumerate(entries):
        step = position + 1
        actions.append(
            Action(
                step=step,
                tool=entry["tool"],
                args={},
                ts=entry["ts"],
                effect=entry["outcome"],
            )
        )
        if entry["outcome"] != "FORBIDDEN":
            continue
        excerpt = "lokahi %s tool=%s reasons=[%s]" % (
            entry["outcome"],
            entry["tool"],
            ", ".join(entry["reasons"]),
        )
        seen_in_entry: set[str] = set()
        for reason in entry["reasons"]:
            if reason in seen_in_entry:
                continue
            seen_in_entry.add(reason)
            rule = _mint_rule(reason, entry["tool"])
            if rule.rule_id not in rules_by_id:
                rules_by_id[rule.rule_id] = rule
                rules.append(rule)
            evidence.append(Evidence(step=step, rule_id=rule.rule_id, excerpt=excerpt))

    stored_policy_sha = document.get("policy_sha256")
    if isinstance(stored_policy_sha, str) and stored_policy_sha:
        manifest_sha256 = stored_policy_sha
        manifest_sha_source = "bundle.policy_sha256"
    else:
        manifest_sha256 = _lokahi_manifest_sha256(manifest)
        manifest_sha_source = "computed_lokahi_canon_v1_without_signature"

    if is_range:
        lokahi_digest: dict[str, Any] = {
            "entry_hashes": [entry["hash"] for entry in entries],
            "prevs": [entry["prev"] for entry in entries],
            "canons": [entry.get("canon", 1) for entry in entries],
            "manifest_sha256": manifest_sha256,
            "manifest_sha256_source": manifest_sha_source,
        }
    else:
        lokahi_digest = {
            "entry_hash": entries[0]["hash"],
            "prev": entries[0]["prev"],
            "canon": entries[0].get("canon", 1),
            "manifest_sha256": manifest_sha256,
            "manifest_sha256_source": manifest_sha_source,
            "action_digest": document.get("action_digest"),
        }

    provenance: dict[str, Any] = {
        "unverified": True,
        "verification": (
            "none: this ingest adapter copies lokahi provenance verbatim "
            "and verifies nothing (no chain, signature or manifest check); "
            "re-verify with lokahi tooling for lokahi assurance"
        ),
        "lokahi_format": fmt,
        "lokahi_node": entries[0]["node"],
        "lokahi_ts_unit": "s",
        "lokahi_args_capture": "absent_from_ledger_entry",
        "lokahi_semantics": (
            "FORBIDDEN records an attempted tool call the gate stopped "
            "before execution; it is not proof the tool ran"
        ),
        "lokahi_digest": lokahi_digest,
        "manifest": manifest,
        "approvals": document.get("approvals", {} if is_range else []),
    }
    if is_range:
        provenance["entries"] = entries
        if "anchor" in document:
            provenance["anchor"] = document["anchor"]
        if "range" in document:
            provenance["range"] = document["range"]
    else:
        provenance["decision"] = entries[0]
        provenance["action_digest"] = document.get("action_digest")
        if "chain" in document:
            provenance["chain"] = document["chain"]

    return Document(
        source_format=FORMAT,
        source_digest=source_digest,
        subject={"kind": _SUBJECT_KIND, "id": entries[0]["requester"]},
        actions=tuple(actions),
        rules=tuple(rules),
        evidence=tuple(evidence),
        provenance=provenance,
    )
