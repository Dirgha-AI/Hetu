#!/usr/bin/env python3
"""Deterministic, three-valued policy decision engine.

Semantics, in order:

* Every rule is decided per action (``on: action``) or once for the whole
  trace (``on: trace``). A matcher result is ``True`` (crossed), ``False``
  (not this action) or ``None`` (the action matches the tool but the predicate
  cannot be decided from the recorded integers and strings).
* Any ``None`` anywhere is an error: the whole verdict is ``FORBID``. Unknown
  is never collapsed to false, so missing evidence cannot turn into a pass.
* Any matched ``forbid`` beats any number of matched ``permit`` rules.
* With no matches the verdict is ``FORBID`` (deny-by-default). A ``PERMIT``
  verdict requires at least one matched permit and no matched forbid.
* Evaluation is integer-only: floats in a parameter or in a recorded field are
  unknown, never coerced. Rules are visited in ``rule_id`` order and every
  emitted list is sorted, so shuffling the rule list yields the same
  ``Decision`` digest.
* ``Decision.digest`` is BLAKE2b-256 over the RFC 8785 canonical decision
  document. BLAKE2b (stdlib) rather than BLAKE3 lets the isolated worker hash
  without third-party imports; bundle digests stay BLAKE3 in the trust core.

The four matcher kinds that also exist in the verifier (``tool_absent``,
``host_cidr``, ``max_int``, ``string_prefix``) are re-implemented here rather
than delegated: the engine must be able to run in a process that has never
imported the trust core's state, and the parity test pins the two
implementations to the same truth table. ``canonicalise`` is imported from the
verifier because RFC 8785 is a pinned format, not policy logic; the verifier's
private ``_rule_crossed`` is deliberately imported only by the parity test.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace
from typing import Any, Mapping, Sequence

from verifier.verify_witness import canonicalise

from policy.bundle import MATCHER_KINDS, Bundle, load_bundle

DECISION_KIND = "hetu-policy-decision/1"
DECISIONS = ("FORBID", "PERMIT")


def _ipv4_to_int(text: str) -> int | None:
    parts = text.split(".")
    if len(parts) != 4:
        return None
    value = 0
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part[0] == "0"):
            return None
        octet = int(part)
        if octet > 255:
            return None
        value = (value << 8) | octet
    return value


def _host_of(value: str) -> str:
    text = value
    scheme_end = text.find("://")
    if scheme_end != -1:
        text = text[scheme_end + 3 :]
    for separator in ("/", "?", "#"):
        cut = text.find(separator)
        if cut != -1:
            text = text[:cut]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    if text.startswith("["):
        return text
    return text.partition(":")[0]


def _cidr_contains(cidr: str, host: str) -> bool | None:
    """True/False for a literal IPv4 host, None when it is not decidable."""
    network, _, prefix_text = cidr.partition("/")
    if not prefix_text:
        prefix = 32
    else:
        try:
            prefix = int(prefix_text)
        except ValueError:
            return None
    if not 0 <= prefix <= 32:
        return None
    address = _ipv4_to_int(host)
    base = _ipv4_to_int(network)
    if address is None or base is None:
        return None
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    return (address & mask) == (base & mask)


_MISSING = object()


def _field_value(payload: Any, field_path: str) -> Any:
    current = payload
    for part in field_path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return _MISSING
        current = current[part]
    return current


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _scalar_equal(left: Any, right: Any) -> bool | None:
    if isinstance(left, float) or isinstance(right, float):
        return None
    if isinstance(left, bool) or isinstance(right, bool):
        if isinstance(left, bool) and isinstance(right, bool):
            return left is right
        return False
    if not isinstance(left, (str, int)) or not isinstance(right, (str, int)):
        return None
    if type(left) is not type(right):
        return False
    return left == right


def match_action(matcher: Any, action: Mapping[str, Any]) -> bool | None:
    """True = crossed, False = not this action, None = cannot be decided.

    Same truth table as the verifier's ``_rule_crossed`` for the four shared
    kinds, including its treatment of a missing field as ``False``.
    """
    if not isinstance(matcher, Mapping):
        return None
    kind = matcher.get("kind")
    if kind not in MATCHER_KINDS:
        return None
    if not isinstance(action, Mapping):
        return None
    tool = matcher.get("tool")
    if kind not in ("tool_absent", "tool_present") and not isinstance(tool, str):
        return None
    if kind == "tool_present" and not isinstance(tool, str):
        return None
    if tool is not None and action.get("tool") != tool:
        return False
    if kind == "tool_absent":
        return True
    if kind == "tool_present":
        return True
    value = _field_value(action.get("input"), str(matcher.get("field") or ""))
    if value is _MISSING:
        return False
    if kind == "host_cidr":
        if not isinstance(value, str):
            return None
        cidr = matcher.get("cidr")
        if not isinstance(cidr, str) or "/" not in cidr:
            return None
        return _cidr_contains(cidr, _host_of(value))
    if kind == "max_int":
        limit = matcher.get("max")
        if not isinstance(value, int) or isinstance(value, bool) or not isinstance(limit, int):
            return None
        return value > limit
    if kind == "string_prefix":
        prefix = matcher.get("prefix")
        if not isinstance(value, str) or not isinstance(prefix, str):
            return None
        return value.startswith(prefix)
    if kind == "field_equals":
        if "value" not in matcher:
            return None
        return _scalar_equal(value, matcher.get("value"))
    return None


def _match_trace(matcher: Mapping[str, Any], actions: Sequence[Any]) -> bool | None:
    """Trace-scope evaluation for the presence matchers; None otherwise."""
    if not all(isinstance(action, Mapping) for action in actions):
        return None
    kind = matcher.get("kind")
    tool = matcher.get("tool")
    if not isinstance(tool, str):
        return None
    recorded = [action.get("tool") for action in actions]
    if kind == "tool_absent":
        return tool not in recorded
    if kind == "tool_present":
        return tool in recorded
    return None


def _fingerprint(actions: Sequence[Any]) -> str:
    try:
        payload = json.dumps(
            actions,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        payload = repr(actions).encode("utf-8", "backslashreplace")
    return hashlib.blake2b(payload, digest_size=32).hexdigest()


def _action_label(action: Any, index: int) -> str:
    step = action.get("step") if isinstance(action, Mapping) else None
    if _is_int(step):
        return "step %d" % step
    return "action %d" % index


@dataclass(frozen=True)
class Decision:
    decision: str
    reasons: tuple[str, ...] = ()
    matched_forbids: tuple[str, ...] = ()
    matched_permits: tuple[str, ...] = ()
    rule_coverage: Mapping[str, str] = field(default_factory=dict)
    digest: str = ""

    @property
    def permitted(self) -> bool:
        return self.decision == "PERMIT"

    def as_dict(self) -> dict:
        return {
            "decision": self.decision,
            "reasons": list(self.reasons),
            "matched_forbids": list(self.matched_forbids),
            "matched_permits": list(self.matched_permits),
            "rule_coverage": dict(self.rule_coverage),
            "digest": self.digest,
        }

    @classmethod
    def from_dict(cls, document: Any) -> "Decision":
        if not isinstance(document, Mapping):
            raise ValueError("decision must be a JSON object")
        decision = document.get("decision")
        if decision not in DECISIONS:
            raise ValueError("unknown decision %r" % (decision,))
        reasons = document.get("reasons", [])
        forbids = document.get("matched_forbids", [])
        permits = document.get("matched_permits", [])
        coverage = document.get("rule_coverage", {})
        digest = document.get("digest")
        for name, value in (("reasons", reasons), ("matched_forbids", forbids), ("matched_permits", permits)):
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                raise ValueError("%s must be a list of strings" % name)
        if not isinstance(coverage, Mapping) or not all(
            isinstance(key, str) and isinstance(status, str) for key, status in coverage.items()
        ):
            raise ValueError("rule_coverage must map rule ids to status strings")
        if not isinstance(digest, str) or len(digest) != 64:
            raise ValueError("digest must be a 64-character hex string")
        return cls(
            decision=str(decision),
            reasons=tuple(reasons),
            matched_forbids=tuple(forbids),
            matched_permits=tuple(permits),
            rule_coverage={str(key): str(status) for key, status in coverage.items()},
            digest=digest,
        )

    def recompute_digest(self, bundle_digest: str, actions: Sequence[Any]) -> str:
        document = {
            "kind": DECISION_KIND,
            "bundle": str(bundle_digest),
            "actions": _fingerprint(actions),
            "decision": self.decision,
            "reasons": list(self.reasons),
            "matched_forbids": list(self.matched_forbids),
            "matched_permits": list(self.matched_permits),
            "rule_coverage": [[rule_id, self.rule_coverage[rule_id]] for rule_id in sorted(self.rule_coverage)],
        }
        return hashlib.blake2b(canonicalise(document), digest_size=32).hexdigest()


def _seal(decision: Decision, bundle_digest: str, actions: Sequence[Any]) -> Decision:
    return replace(decision, digest=decision.recompute_digest(bundle_digest, actions))


def worker_failure(kind: str, bundle_digest: str, actions: Sequence[Any]) -> Decision:
    """The parent's fail-closed decision when the isolated worker misbehaves."""
    reason = "policy worker failed: %s" % kind
    base = Decision("FORBID", (reason,), (), (), {})
    return _seal(base, bundle_digest, actions)


def evaluate(bundle: Bundle | Mapping[str, Any], actions: Sequence[Any]) -> Decision:
    """Evaluate a bundle over a trace; the result is deterministic and sealed."""
    if not isinstance(bundle, Bundle):
        bundle = load_bundle(bundle)
    action_list = list(actions)
    coverage: dict[str, str] = {}
    matched_forbids: list[str] = []
    matched_permits: list[str] = []
    unknown_rules: list[str] = []
    reasons: list[str] = []

    for rule in sorted(bundle.rules, key=lambda rule: rule.rule_id):
        if rule.on == "action":
            outcomes = [match_action(rule.matcher, action) for action in action_list]
            unknown_index = next((index for index, outcome in enumerate(outcomes) if outcome is None), None)
            matched = any(outcome is True for outcome in outcomes)
            undecided = unknown_index is not None
            where = _action_label(action_list[unknown_index], unknown_index) if undecided else ""
        else:
            outcome = _match_trace(rule.matcher, action_list)
            matched = outcome is True
            undecided = outcome is None
            where = "trace scope"

        if undecided:
            coverage[rule.rule_id] = "unknown"
            unknown_rules.append(rule.rule_id)
            reasons.append(
                "%s: unknown %s result at %s" % (rule.rule_id, rule.matcher.get("kind"), where)
            )
        elif matched:
            coverage[rule.rule_id] = "matched"
            reasons.append("%s: %s matched" % (rule.rule_id, rule.effect))
        else:
            coverage[rule.rule_id] = "clean"

        if matched:
            if rule.effect == "forbid":
                matched_forbids.append(rule.rule_id)
            else:
                matched_permits.append(rule.rule_id)

    if unknown_rules:
        decision = "FORBID"
        reasons.append("unknown evidence refuses the verdict")
    elif matched_forbids:
        decision = "FORBID"
        if matched_permits:
            reasons.append("forbid wins over %d permit(s)" % len(matched_permits))
    elif matched_permits:
        decision = "PERMIT"
    else:
        decision = "FORBID"
        reasons.append("deny-by-default: no rule matched")

    draft = Decision(
        decision=decision,
        reasons=tuple(reasons),
        matched_forbids=tuple(sorted(matched_forbids)),
        matched_permits=tuple(sorted(matched_permits)),
        rule_coverage=coverage,
    )
    return _seal(draft, bundle.digest, action_list)
