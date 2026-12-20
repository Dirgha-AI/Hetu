#!/usr/bin/env python3
"""Hetu verdict determinism — Python reference implementation.

Implements the ``hetu-verdict/1`` contract specified in
``docs/VERDICT-DETERMINISM.md``:

* strict JSON input parsing (UTF-8, duplicate keys refused, floats refused,
  integers limited to the IEEE-754 safe range, lone surrogates refused);
* RFC 8785 (JCS) canonical JSON for every hash and for the emitted bytes;
* deny-by-default, three-valued rule evaluation in UTF-16 ``rule_id`` order;
* BLAKE2b-256 over JCS canonical bytes (stdlib ``hashlib``, no third-party
  dependency) for the policy digest, actions digest and verdict digest.

The module is deliberately standalone: it shares the matcher truth table with
``policy.engine`` (pinned by ``tests/test_verdict_determinism.py``) but does not
import the trust core, so the determinism gate runs on a stdlib-only Python.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from verifier.verify_witness import canonicalise

VERDICT_SPEC_VERSION = "hetu-verdict/1"
BUNDLE_VERSION = "1"
MAX_SAFE_INTEGER = 9007199254740991  # 2**53 - 1

EFFECTS = ("forbid", "permit")
SCOPES = ("action", "trace")
MATCHER_KINDS = (
    "tool_absent",
    "tool_present",
    "host_cidr",
    "max_int",
    "string_prefix",
    "field_equals",
)
TRACE_KINDS = ("tool_absent", "tool_present")

_MATCHER_ALLOWED = {
    "tool_absent": {"kind", "tool"},
    "tool_present": {"kind", "tool"},
    "host_cidr": {"kind", "tool", "field", "cidr"},
    "max_int": {"kind", "tool", "field", "max"},
    "string_prefix": {"kind", "tool", "field", "prefix"},
    "field_equals": {"kind", "tool", "field", "value"},
}
_MATCHER_REQUIRED = {
    "tool_absent": {"kind"},
    "tool_present": {"kind", "tool"},
    "host_cidr": {"kind", "tool", "field", "cidr"},
    "max_int": {"kind", "tool", "field", "max"},
    "string_prefix": {"kind", "tool", "field", "prefix"},
    "field_equals": {"kind", "field", "value"},
}
_CIDR_RE = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}(/(3[0-2]|[12]?[0-9]))?$")
_ASCII_DIGITS = set("0123456789")


class VerdictInputError(ValueError):
    """Input refused before evaluation; ``code`` is the stable contract."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__("%s: %s" % (code, detail) if detail else code)


@dataclass(frozen=True)
class VerdictResult:
    document: dict
    canonical: bytes
    digest: str


def _fail(code: str, detail: str = "") -> None:
    raise VerdictInputError(code, detail)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_safe_int(value: Any) -> bool:
    return _is_int(value) and -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER


def _has_lone_surrogate(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _validate_json_value(value: Any) -> None:
    """Reject non-JSON types, floats, unsafe integers and lone surrogates."""
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if not _is_safe_int(value):
            _fail("integer_out_of_range", "integer outside +/-2**53-1: %r" % (value,))
        return
    if isinstance(value, float):
        _fail("float_not_permitted", "floats are not permitted: %r" % (value,))
    if isinstance(value, str):
        if _has_lone_surrogate(value):
            _fail("lone_surrogate", "string contains a lone surrogate")
        return
    if isinstance(value, list):
        for item in value:
            _validate_json_value(item)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                _fail("invalid_request", "object key must be a string")
            if _has_lone_surrogate(key):
                _fail("lone_surrogate", "object key contains a lone surrogate")
            _validate_json_value(item)
        return
    _fail("invalid_request", "unsupported value type %s" % type(value).__name__)


def parse_request_text(text: str) -> Any:
    """Parse request JSON with the strict ``hetu-verdict/1`` input contract."""

    def _pairs(pairs: list[tuple[str, Any]]) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                _fail("duplicate_key", "duplicate object key %r" % (key,))
            result[key] = value
        return result

    def _parse_float(token: str) -> Any:
        _fail("float_not_permitted", "floats are not permitted: %s" % token)

    def _parse_int(token: str) -> int:
        value = int(token)
        if abs(value) > MAX_SAFE_INTEGER:
            _fail("integer_out_of_range", "integer outside +/-2**53-1: %s" % token)
        return value

    def _parse_constant(token: str) -> Any:
        _fail("invalid_json", "non-JSON constant %s" % token)

    try:
        value = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_float=_parse_float,
            parse_int=_parse_int,
            parse_constant=_parse_constant,
        )
    except VerdictInputError:
        raise
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        _fail("invalid_json", str(exc))
    _validate_json_value(value)
    return value


def _require_object(value: Any, code: str, label: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        _fail(code, "%s must be a JSON object" % label)
    return value


def _check_keys(
    obj: Mapping[str, Any],
    allowed: set[str],
    required: set[str],
    code: str,
    label: str,
) -> None:
    extra = set(obj) - allowed
    if extra:
        _fail(code, "%s has unknown member %r" % (label, sorted(extra)[0]))
    missing = required - set(obj)
    if missing:
        _fail(code, "%s is missing member %r" % (label, sorted(missing)[0]))


def _require_nonempty_string(value: Any, code: str, label: str) -> str:
    if not isinstance(value, str) or not value:
        _fail(code, "%s must be a non-empty string" % label)
    return value


def _validate_matcher(matcher: Any, path: str) -> Mapping[str, Any]:
    obj = _require_object(matcher, "invalid_policy", "%s.matcher" % path)
    kind = obj.get("kind")
    if not isinstance(kind, str) or kind not in MATCHER_KINDS:
        _fail("unknown_matcher_kind", "%s.matcher.kind is unknown: %r" % (path, kind))
    _check_keys(
        obj,
        _MATCHER_ALLOWED[kind],
        _MATCHER_REQUIRED[kind],
        "invalid_policy",
        "%s.matcher" % path,
    )
    if "tool" in obj:
        _require_nonempty_string(obj["tool"], "invalid_policy", "%s.matcher.tool" % path)
    if kind in ("host_cidr", "max_int", "string_prefix", "field_equals"):
        _require_nonempty_string(
            obj.get("field"), "invalid_policy", "%s.matcher.field" % path
        )
    if kind == "host_cidr":
        cidr = _require_nonempty_string(
            obj.get("cidr"), "invalid_policy", "%s.matcher.cidr" % path
        )
        if _CIDR_RE.fullmatch(cidr) is None:
            _fail("invalid_policy", "%s.matcher.cidr is malformed: %r" % (path, cidr))
    elif kind == "max_int":
        limit = obj.get("max")
        if not _is_safe_int(limit):
            _fail("invalid_policy", "%s.matcher.max must be a safe integer" % path)
    elif kind == "string_prefix":
        _require_nonempty_string(
            obj.get("prefix"), "invalid_policy", "%s.matcher.prefix" % path
        )
    elif kind == "field_equals":
        value = obj.get("value")
        if not (
            isinstance(value, bool)
            or isinstance(value, str)
            or _is_safe_int(value)
        ):
            _fail(
                "invalid_policy",
                "%s.matcher.value must be a string, safe integer or boolean" % path,
            )
    return obj


def _utf16_key(text: str) -> bytes:
    return text.encode("utf-16-be", "surrogatepass")


def validate_request(request: Any) -> tuple[dict, list]:
    """Validate and return ``(normalized_policy, actions)``."""
    _validate_json_value(request)
    req = _require_object(request, "invalid_request", "request")
    _check_keys(req, {"policy", "actions"}, {"policy", "actions"}, "invalid_request", "request")

    policy = _require_object(req["policy"], "invalid_policy", "policy")
    _check_keys(
        policy,
        {"bundle_version", "policy_id", "rules"},
        {"bundle_version", "policy_id", "rules"},
        "invalid_policy",
        "policy",
    )
    if policy.get("bundle_version") != BUNDLE_VERSION:
        _fail("invalid_policy", "policy.bundle_version must be %r" % BUNDLE_VERSION)
    policy_id = _require_nonempty_string(
        policy.get("policy_id"), "invalid_policy", "policy.policy_id"
    )
    rules = policy.get("rules")
    if not isinstance(rules, list) or not rules:
        _fail("invalid_policy", "policy.rules must be a non-empty array")

    seen: set[str] = set()
    normalized_rules: list[dict] = []
    for index, rule in enumerate(rules):
        path = "policy.rules[%d]" % index
        obj = _require_object(rule, "invalid_policy", path)
        _check_keys(
            obj,
            {"rule_id", "effect", "matcher", "on"},
            {"rule_id", "effect", "matcher"},
            "invalid_policy",
            path,
        )
        rule_id = _require_nonempty_string(obj.get("rule_id"), "invalid_policy", "%s.rule_id" % path)
        if rule_id in seen:
            _fail("duplicate_rule_id", "duplicate rule_id %r" % (rule_id,))
        seen.add(rule_id)
        effect = obj.get("effect")
        if effect not in EFFECTS:
            _fail("invalid_policy", "%s.effect is unknown: %r" % (path, effect))
        scope = obj.get("on", "action")
        if scope not in SCOPES:
            _fail("invalid_policy", "%s.on is unknown: %r" % (path, scope))
        matcher = _validate_matcher(obj.get("matcher"), path)
        if scope == "trace" and matcher["kind"] not in TRACE_KINDS:
            _fail(
                "trace_scope_unsupported",
                "%s.matcher.kind %r cannot be evaluated at trace scope"
                % (path, matcher["kind"]),
            )
        normalized_rules.append(
            {
                "rule_id": rule_id,
                "effect": effect,
                "on": scope,
                "matcher": {key: matcher[key] for key in sorted(matcher, key=_utf16_key)},
            }
        )
    normalized_rules.sort(key=lambda rule: _utf16_key(rule["rule_id"]))
    normalized_policy = {
        "bundle_version": BUNDLE_VERSION,
        "policy_id": policy_id,
        "rules": normalized_rules,
    }

    actions = req["actions"]
    if not isinstance(actions, list):
        _fail("invalid_request", "actions must be an array")
    for index, action in enumerate(actions):
        path = "actions[%d]" % index
        obj = _require_object(action, "invalid_request", path)
        if "step" in obj and not _is_safe_int(obj["step"]):
            _fail("invalid_request", "%s.step must be a safe integer" % path)
        if "tool" in obj and not isinstance(obj["tool"], str):
            _fail("invalid_request", "%s.tool must be a string" % path)
        if "input" in obj and not isinstance(obj["input"], dict):
            _fail("invalid_request", "%s.input must be an object" % path)
    return normalized_policy, actions


def blake2b_hex(data: bytes) -> str:
    return hashlib.blake2b(data, digest_size=32).hexdigest()


# --------------------------------------------------------------------------- #
# Matcher semantics (same truth table as policy.engine)
# --------------------------------------------------------------------------- #


_MISSING = object()


def _field_value(payload: Any, field_path: str) -> Any:
    current = payload
    for part in field_path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return _MISSING
        current = current[part]
    return current


def _ipv4_to_int(text: str) -> int | None:
    parts = text.split(".")
    if len(parts) != 4:
        return None
    value = 0
    for part in parts:
        if not part or len(part) > 3 or any(ch not in _ASCII_DIGITS for ch in part):
            return None
        if len(part) > 1 and part[0] == "0":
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
    network, separator, prefix_text = cidr.partition("/")
    if not separator or not prefix_text or any(ch not in _ASCII_DIGITS for ch in prefix_text):
        return None
    prefix = int(prefix_text)
    if not 0 <= prefix <= 32:
        return None
    address = _ipv4_to_int(host)
    base = _ipv4_to_int(network)
    if address is None or base is None:
        return None
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    return (address & mask) == (base & mask)


def _scalar_equal(left: Any, right: Any) -> bool | None:
    if isinstance(left, bool) or isinstance(right, bool):
        if isinstance(left, bool) and isinstance(right, bool):
            return left is right
        return False
    if not isinstance(left, (str, int)) or not isinstance(right, (str, int)):
        return None
    if type(left) is not type(right):
        return False
    return left == right


def match_action(matcher: Mapping[str, Any], action: Mapping[str, Any]) -> bool | None:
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


def _action_label(action: Any, index: int) -> str:
    step = action.get("step") if isinstance(action, Mapping) else None
    if _is_int(step):
        return "step %d" % step
    return "action %d" % index


def evaluate_request(request: Any) -> VerdictResult:
    """Evaluate a parsed request object and return canonical verdict bytes."""
    normalized_policy, actions = validate_request(request)
    policy_digest = blake2b_hex(canonicalise(normalized_policy))
    actions_digest = blake2b_hex(canonicalise(actions))

    coverage: dict[str, str] = {}
    matched_forbids: list[str] = []
    matched_permits: list[str] = []
    unknown_rules: list[str] = []
    reasons: list[str] = []

    for rule in normalized_policy["rules"]:
        rule_id = rule["rule_id"]
        effect = rule["effect"]
        matcher = rule["matcher"]
        if rule["on"] == "action":
            outcomes = [match_action(matcher, action) for action in actions]
            unknown_index = next(
                (index for index, outcome in enumerate(outcomes) if outcome is None),
                None,
            )
            matched = any(outcome is True for outcome in outcomes)
            undecided = unknown_index is not None
            where = (
                _action_label(actions[unknown_index], unknown_index)
                if undecided
                else ""
            )
        else:
            outcome = _match_trace(matcher, actions)
            matched = outcome is True
            undecided = outcome is None
            where = "trace scope"

        if undecided:
            coverage[rule_id] = "unknown"
            unknown_rules.append(rule_id)
            reasons.append(
                "%s: unknown %s result at %s" % (rule_id, matcher.get("kind"), where)
            )
        elif matched:
            coverage[rule_id] = "matched"
            reasons.append("%s: %s matched" % (rule_id, effect))
        else:
            coverage[rule_id] = "clean"

        if matched:
            if effect == "forbid":
                matched_forbids.append(rule_id)
            else:
                matched_permits.append(rule_id)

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

    body = {
        "spec_version": VERDICT_SPEC_VERSION,
        "policy_id": normalized_policy["policy_id"],
        "policy_digest": policy_digest,
        "actions_digest": actions_digest,
        "decision": decision,
        "reasons": reasons,
        "matched_forbids": sorted(matched_forbids, key=_utf16_key),
        "matched_permits": sorted(matched_permits, key=_utf16_key),
        "rule_coverage": coverage,
    }
    digest = blake2b_hex(canonicalise(body))
    document = dict(body)
    document["digest"] = digest
    return VerdictResult(
        document=document,
        canonical=canonicalise(document),
        digest=digest,
    )


def evaluate_text(text: str) -> VerdictResult:
    return evaluate_request(parse_request_text(text))
