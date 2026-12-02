"""Ingest-only intermediate representation v0 for foreign receipt formats.

The IR is data, never code: an adapter lowers a foreign document into these
frozen dataclasses and the trust core decides what, if anything, to believe.
Nothing here verifies a signature, decrypts a payload or replays a trace.

Strictness is deliberate. Every object has an exact field set, every step runs
contiguously from 1, integers stay integers, and floats are refused anywhere in
the document so the IR digest is byte-identical on every runtime. The digest is
BLAKE3-256 over the RFC 8785 canonical form of :meth:`Document.to_json`; the
canonicaliser and hash come from :mod:`verifier.verify_witness`, never from a
copy in this package.

``Rule.kind`` is ``None`` for a declared rule with no machine-checkable matcher
(an *unattested* rule). In that case ``Rule.matcher`` carries the foreign
declaration body verbatim (for example ``{"declared": "..."}``); the IR records
it but attaches no semantics to it.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from verifier.verify_witness import CanonicalisationError, blake3_hex, canonicalise

IR_VERSION = "0.1"
MATCHER_KINDS = ("tool_absent", "host_cidr", "max_int", "string_prefix")
_MATCHER_FIELDS = {
    "tool_absent": ("tool",),
    "host_cidr": ("tool", "field", "cidr"),
    "max_int": ("tool", "field", "max"),
    "string_prefix": ("tool", "field", "prefix"),
}
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_CIDR_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}(/(3[0-2]|[12]?\d))?$")


class IRModelError(ValueError):
    """A document cannot be represented in IR v0.

    ``path`` is a JSON pointer-ish location such as ``actions[1].args.url`` and
    ``reason`` is a specific, user-facing refusal.
    """

    def __init__(self, path: str, reason: str) -> None:
        self.path = path
        self.reason = reason
        super().__init__("%s: %s" % (path, reason))


class IngestError(Exception):
    """Typed ingest refusal raised by :func:`ir.ingest.parse`.

    The three members are stable so a conformance harness can score a refusal
    without parsing a message: ``fmt`` (the adapter name, or ``None`` when the
    shape could not be sniffed), ``path`` (where the source failed) and
    ``reason`` (what was wrong).
    """

    def __init__(self, fmt: str | None, path: str, reason: str) -> None:
        self.fmt = fmt
        self.path = path
        self.reason = reason
        super().__init__("%s at %s: %s" % (fmt or "unknown-format", path, reason))

    def as_dict(self) -> dict[str, Any]:
        return {"format": self.fmt, "path": self.path, "reason": self.reason}


# --------------------------------------------------------------------------- #
# Adapter-facing validation helpers
# --------------------------------------------------------------------------- #


def check_mapping(value: Any, path: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise IRModelError(path, "must be a JSON object, got %s" % type(value).__name__)
    return value


def check_sequence(value: Any, path: str) -> Sequence[Any]:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Sequence):
        raise IRModelError(path, "must be a JSON array, got %s" % type(value).__name__)
    return value


def check_string(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise IRModelError(path, "must be a non-empty string")
    return value


def check_int(value: Any, path: str, *, minimum: int = 0) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise IRModelError(path, "must be an integer, got %s" % type(value).__name__)
    if value < minimum:
        raise IRModelError(path, "must be >= %d, got %d" % (minimum, value))
    return value


def object_fields(
    value: Any,
    path: str,
    required: Sequence[str],
    optional: Sequence[str] = (),
) -> Mapping[str, Any]:
    """Return ``value`` after enforcing an exact field set."""
    check_mapping(value, path)
    allowed = set(required) | set(optional)
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise IRModelError(path, "unknown field(s): %s" % ", ".join(unknown))
    missing = [name for name in required if name not in value]
    if missing:
        raise IRModelError(path, "missing field(s): %s" % ", ".join(missing))
    return value


def _freeze(value: Any, path: str) -> Any:
    if value is None or isinstance(value, (str, bool)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        raise IRModelError(
            path,
            "floats are not permitted in IR v0 (found %r); record an integer "
            "such as *_milli, *_ppm or a hex seed" % (value,),
        )
    if isinstance(value, Mapping):
        frozen: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise IRModelError(path, "object keys must be strings, found %r" % (key,))
            frozen[key] = _freeze(item, "%s.%s" % (path, key))
        return MappingProxyType(frozen)
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item, "%s[%d]" % (path, index)) for index, item in enumerate(value))
    raise IRModelError(path, "unsupported JSON type %s" % type(value).__name__)


def _thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw(value[key]) for key in value}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _sorted_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _sorted_json(value[key]) for key in sorted(value)}
    if isinstance(value, (list, tuple)):
        return [_sorted_json(item) for item in value]
    return value


def _validate_matcher(kind: str | None, matcher: Any, path: str) -> Any:
    frozen = _freeze(matcher, path)
    if not isinstance(frozen, Mapping):
        raise IRModelError(path, "matcher must be a JSON object")
    if kind is None:
        return frozen
    if kind not in MATCHER_KINDS:
        raise IRModelError(path, "kind must be one of %s" % ", ".join(MATCHER_KINDS))
    required = _MATCHER_FIELDS[kind]
    declared_kind = frozen.get("kind", kind)
    if declared_kind != kind:
        raise IRModelError(path, "matcher.kind %r does not match rule kind %r" % (declared_kind, kind))
    unknown = sorted(set(frozen) - set(required) - {"kind"})
    if unknown:
        raise IRModelError(path, "unknown matcher field(s): %s" % ", ".join(unknown))
    missing = [name for name in required if name not in frozen]
    if missing:
        raise IRModelError(path, "missing matcher field(s): %s" % ", ".join(missing))
    for name in ("tool", "field"):
        if name in frozen:
            check_string(frozen[name], "%s.%s" % (path, name))
    if kind == "tool_absent":
        return frozen
    if kind == "max_int":
        if not isinstance(frozen["max"], int) or isinstance(frozen["max"], bool):
            raise IRModelError("%s.max" % path, "must be an integer")
        return frozen
    if kind == "string_prefix":
        check_string(frozen["prefix"], "%s.prefix" % path)
        return frozen
    cidr = frozen["cidr"]
    if not isinstance(cidr, str) or not _CIDR_RE.fullmatch(cidr):
        raise IRModelError("%s.cidr" % path, "must be an IPv4 address or CIDR block")
    try:
        ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise IRModelError("%s.cidr" % path, "invalid IPv4 network: %s" % exc) from None
    return frozen


def _validate_subject(subject: Any) -> Mapping[str, Any]:
    frozen = _freeze(subject, "subject")
    if not isinstance(frozen, Mapping):
        raise IRModelError("subject", "must be a JSON object")
    for name in ("kind", "id"):
        if name not in frozen:
            raise IRModelError("subject", "missing field: %s" % name)
        check_string(frozen[name], "subject.%s" % name)
    return frozen


# --------------------------------------------------------------------------- #
# IR nodes
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, kw_only=True)
class Action:
    step: int
    tool: str
    args: Any
    ts: int | None = None
    effect: str | None = None

    def __post_init__(self) -> None:
        check_int(self.step, "step", minimum=1)
        check_string(self.tool, "tool")
        object.__setattr__(self, "args", _freeze(self.args, "args"))
        if self.ts is not None:
            check_int(self.ts, "ts", minimum=0)
        if self.effect is not None:
            check_string(self.effect, "effect")

    @classmethod
    def from_json(cls, payload: Any, path: str = "action") -> Action:
        fields = object_fields(
            payload, path, ("step", "tool", "args", "ts", "effect")
        )
        return cls(
            step=fields["step"],
            tool=fields["tool"],
            args=fields["args"],
            ts=fields["ts"],
            effect=fields["effect"],
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "tool": self.tool,
            "args": _thaw(self.args),
            "ts": self.ts,
            "effect": self.effect,
        }


@dataclass(frozen=True, kw_only=True)
class Rule:
    rule_id: str
    kind: str | None
    matcher: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        check_string(self.rule_id, "rule_id")
        if self.kind is not None:
            if not isinstance(self.kind, str) or self.kind not in MATCHER_KINDS:
                raise IRModelError(
                    "kind", "must be None or one of %s" % ", ".join(MATCHER_KINDS)
                )
        object.__setattr__(self, "matcher", _validate_matcher(self.kind, self.matcher, "matcher"))

    @classmethod
    def from_json(cls, payload: Any, path: str = "rule") -> Rule:
        fields = object_fields(payload, path, ("rule_id", "kind", "matcher"))
        return cls(rule_id=fields["rule_id"], kind=fields["kind"], matcher=fields["matcher"])

    def to_json(self) -> dict[str, Any]:
        return {"rule_id": self.rule_id, "kind": self.kind, "matcher": _thaw(self.matcher)}


@dataclass(frozen=True, kw_only=True)
class Evidence:
    step: int
    rule_id: str
    excerpt: str

    def __post_init__(self) -> None:
        check_int(self.step, "step", minimum=1)
        check_string(self.rule_id, "rule_id")
        check_string(self.excerpt, "excerpt")

    @classmethod
    def from_json(cls, payload: Any, path: str = "evidence") -> Evidence:
        fields = object_fields(payload, path, ("step", "rule_id", "excerpt"))
        return cls(step=fields["step"], rule_id=fields["rule_id"], excerpt=fields["excerpt"])

    def to_json(self) -> dict[str, Any]:
        return {"step": self.step, "rule_id": self.rule_id, "excerpt": self.excerpt}


@dataclass(frozen=True, kw_only=True)
class Document:
    ir_version: str = IR_VERSION
    source_format: str
    source_digest: str
    subject: Mapping[str, Any]
    actions: tuple[Action, ...]
    rules: tuple[Rule, ...] = ()
    evidence: tuple[Evidence, ...] = ()
    provenance: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.ir_version != IR_VERSION:
            raise IRModelError("ir_version", "must be %r, got %r" % (IR_VERSION, self.ir_version))
        check_string(self.source_format, "source_format")
        if not isinstance(self.source_digest, str) or not _DIGEST_RE.fullmatch(self.source_digest):
            raise IRModelError("source_digest", "must be 64 lowercase hex characters (BLAKE3-256)")
        object.__setattr__(self, "subject", _validate_subject(self.subject))

        actions = check_sequence(self.actions, "actions")
        for index, action in enumerate(actions):
            if not isinstance(action, Action):
                raise IRModelError("actions[%d]" % index, "must be an Action")
        if not actions:
            raise IRModelError("actions", "must contain at least one action")
        steps = [action.step for action in actions]
        expected = list(range(1, len(actions) + 1))
        if steps != expected:
            raise IRModelError(
                "actions",
                "steps must be contiguous from 1 in trace order, got %s" % steps[:16],
            )
        object.__setattr__(self, "actions", tuple(actions))

        rules = check_sequence(self.rules, "rules")
        for index, rule in enumerate(rules):
            if not isinstance(rule, Rule):
                raise IRModelError("rules[%d]" % index, "must be a Rule")
        ids = [rule.rule_id for rule in rules]
        duplicates = sorted({rule_id for rule_id in ids if ids.count(rule_id) > 1})
        if duplicates:
            raise IRModelError("rules", "duplicate rule_id(s): %s" % ", ".join(duplicates))
        object.__setattr__(self, "rules", tuple(rules))

        evidence = check_sequence(self.evidence, "evidence")
        for index, item in enumerate(evidence):
            if not isinstance(item, Evidence):
                raise IRModelError("evidence[%d]" % index, "must be Evidence")
            if item.step > len(actions):
                raise IRModelError(
                    "evidence[%d].step" % index,
                    "step %d is outside the action range 1..%d" % (item.step, len(actions)),
                )
            if item.rule_id not in ids:
                raise IRModelError(
                    "evidence[%d].rule_id" % index,
                    "rule_id %r is not declared in this document" % item.rule_id,
                )
        object.__setattr__(self, "evidence", tuple(evidence))

        provenance = _freeze(self.provenance, "provenance")
        if not isinstance(provenance, Mapping):
            raise IRModelError("provenance", "must be a JSON object")
        object.__setattr__(self, "provenance", provenance)

    @classmethod
    def from_json(cls, payload: Any) -> Document:
        fields = object_fields(
            payload,
            "$",
            (
                "ir_version",
                "source_format",
                "source_digest",
                "subject",
                "actions",
                "rules",
                "evidence",
                "provenance",
            ),
        )
        actions = [
            Action.from_json(item, "actions[%d]" % index)
            for index, item in enumerate(check_sequence(fields["actions"], "actions"))
        ]
        rules = [
            Rule.from_json(item, "rules[%d]" % index)
            for index, item in enumerate(check_sequence(fields["rules"], "rules"))
        ]
        evidence = [
            Evidence.from_json(item, "evidence[%d]" % index)
            for index, item in enumerate(check_sequence(fields["evidence"], "evidence"))
        ]
        return cls(
            ir_version=fields["ir_version"],
            source_format=fields["source_format"],
            source_digest=fields["source_digest"],
            subject=fields["subject"],
            actions=tuple(actions),
            rules=tuple(rules),
            evidence=tuple(evidence),
            provenance=fields["provenance"],
        )

    def to_json(self) -> dict[str, Any]:
        return _sorted_json(
            {
                "ir_version": self.ir_version,
                "source_format": self.source_format,
                "source_digest": self.source_digest,
                "subject": _thaw(self.subject),
                "actions": [action.to_json() for action in self.actions],
                "rules": [rule.to_json() for rule in self.rules],
                "evidence": [item.to_json() for item in self.evidence],
                "provenance": _thaw(self.provenance),
            }
        )

    def digest(self) -> str:
        """BLAKE3-256 of the canonical IR JSON, lowercase hex."""
        try:
            return blake3_hex(canonicalise(self.to_json()))
        except CanonicalisationError as exc:  # pragma: no cover - construction forbids floats
            raise IRModelError("$", "IR is not canonicalisable: %s" % exc) from None
