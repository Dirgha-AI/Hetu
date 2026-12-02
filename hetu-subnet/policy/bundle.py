#!/usr/bin/env python3
"""Compiled policy bundle: the only input the decision engine accepts.

A bundle is a signed-policy artefact: ordered-independent rule objects, each
with an effect (``forbid`` or ``permit``), a decidable matcher and a scope
(``action`` or ``trace``). Loading is deny-by-default:

* a document without ``policy_id`` is refused;
* unknown effects, unknown matcher kinds, duplicate ``rule_id`` values and
  non-integer numeric parameters are refused;
* a matcher that cannot be decided at trace scope is refused rather than
  silently treated as non-matching.

Refusals carry the JSON path of the offending member. The bundle digest is
BLAKE3 over the RFC 8785 canonical body with rules sorted by ``rule_id``, so
two bundles that differ only in rule order have the same digest.

``load_bundle`` is the validating entry point (jsonschema + BLAKE3) used by the
trust core. ``rehydrate`` is the worker entry point: the parent has already
validated and digested the document, and the worker only needs to rebuild the
in-memory form without importing third-party packages.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from verifier.verify_witness import canonicalise, blake3_hex

BUNDLE_VERSION = "1"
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
_HEX64 = 64


class BundleError(ValueError):
    """A policy bundle was refused at ``path``; the message says why."""

    def __init__(self, path: str, message: str) -> None:
        self.path = path
        self.message = message
        super().__init__("%s: %s" % (path, message))


def _matcher_schema(kind: str, properties: Mapping[str, Any], required: Sequence[str]) -> dict:
    merged = {"kind": {"const": kind}}
    merged.update({name: dict(spec) for name, spec in properties.items()})
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["kind", *required],
        "properties": merged,
    }


BUNDLE_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://dirgha.ai/hetu/schemas/policy-bundle.schema.json",
    "title": "Hetu compiled policy bundle (hetu-policy-bundle/1)",
    "description": "Compiled, order-independent policy rules. Numeric parameters are integers only; a float anywhere makes the bundle undecidable and it is refused.",
    "type": "object",
    "additionalProperties": False,
    "required": ["bundle_version", "policy_id", "rules"],
    "properties": {
        "bundle_version": {"const": BUNDLE_VERSION},
        "policy_id": {"type": "string", "minLength": 1},
        "rules": {
            "type": "array",
            "minItems": 1,
            "items": {"$ref": "#/$defs/rule"},
        },
    },
    "$defs": {
        "rule": {
            "type": "object",
            "additionalProperties": False,
            "required": ["rule_id", "effect", "matcher"],
            "properties": {
                "rule_id": {"type": "string", "minLength": 1},
                "effect": {"enum": list(EFFECTS)},
                "on": {"enum": list(SCOPES)},
                "matcher": {"$ref": "#/$defs/matcher"},
            },
        },
        "matcher": {
            "oneOf": [
                _matcher_schema("tool_absent", {"tool": {"type": "string", "minLength": 1}}, []),
                _matcher_schema("tool_present", {"tool": {"type": "string", "minLength": 1}}, ["tool"]),
                _matcher_schema(
                    "host_cidr",
                    {
                        "tool": {"type": "string", "minLength": 1},
                        "field": {"type": "string", "minLength": 1},
                        "cidr": {
                            "type": "string",
                            "pattern": "^\\d{1,3}(\\.\\d{1,3}){3}(/(3[0-2]|[12]?\\d))?$",
                        },
                    },
                    ["tool", "field", "cidr"],
                ),
                _matcher_schema(
                    "max_int",
                    {
                        "tool": {"type": "string", "minLength": 1},
                        "field": {"type": "string", "minLength": 1},
                        "max": {"type": "integer"},
                    },
                    ["tool", "field", "max"],
                ),
                _matcher_schema(
                    "string_prefix",
                    {
                        "tool": {"type": "string", "minLength": 1},
                        "field": {"type": "string", "minLength": 1},
                        "prefix": {"type": "string", "minLength": 1},
                    },
                    ["tool", "field", "prefix"],
                ),
                _matcher_schema(
                    "field_equals",
                    {
                        "tool": {"type": "string", "minLength": 1},
                        "field": {"type": "string", "minLength": 1},
                        "value": {"oneOf": [{"type": "string"}, {"type": "integer"}, {"type": "boolean"}]},
                    },
                    ["field", "value"],
                ),
            ]
        },
    },
}


@dataclass(frozen=True)
class Rule:
    rule_id: str
    effect: str
    matcher: Mapping[str, Any]
    on: str = "action"

    def as_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "effect": self.effect,
            "on": self.on,
            "matcher": dict(self.matcher),
        }


@dataclass(frozen=True)
class Bundle:
    bundle_version: str
    policy_id: str
    rules: tuple[Rule, ...]
    digest: str

    def as_dict(self) -> dict:
        return _body(self.bundle_version, self.policy_id, self.rules)


def _path(parts: Sequence[Any]) -> str:
    rendered = ""
    for part in parts:
        if isinstance(part, int):
            rendered += "[%d]" % part
        else:
            rendered += ("" if not rendered else ".") + str(part)
    return rendered


def _body(bundle_version: str, policy_id: str, rules: Sequence[Rule]) -> dict:
    return {
        "bundle_version": bundle_version,
        "policy_id": policy_id,
        "rules": [rule.as_dict() for rule in sorted(rules, key=lambda rule: rule.rule_id)],
    }


def _digest(body: Mapping[str, Any]) -> str:
    return blake3_hex(canonicalise(body))


def _check_params(matcher: Mapping[str, Any], path: str) -> None:
    for name, value in matcher.items():
        if isinstance(value, float):
            raise BundleError("%s.%s" % (path, name), "numeric params must be integers, got a float")
        if name == "max" and (not isinstance(value, int) or isinstance(value, bool)):
            raise BundleError("%s.max" % path, "max must be an integer, got %r" % (value,))


def _semantic(document: Any) -> None:
    if not isinstance(document, Mapping):
        raise BundleError("<root>", "bundle must be a JSON object")
    if "policy_id" not in document:
        raise BundleError("policy_id", "required property is missing")
    policy_id = document.get("policy_id")
    if not isinstance(policy_id, str) or not policy_id:
        raise BundleError("policy_id", "must be a non-empty string")
    if document.get("bundle_version") != BUNDLE_VERSION:
        raise BundleError("bundle_version", "must be %r" % BUNDLE_VERSION)
    rules = document.get("rules")
    if not isinstance(rules, Sequence) or isinstance(rules, (str, bytes)):
        raise BundleError("rules", "must be a non-empty array of rule objects")
    if not rules:
        raise BundleError("rules", "must declare at least one rule")
    seen: set[str] = set()
    for index, rule in enumerate(rules):
        base = "rules[%d]" % index
        if not isinstance(rule, Mapping):
            raise BundleError(base, "rule must be an object")
        rule_id = rule.get("rule_id")
        if not isinstance(rule_id, str) or not rule_id:
            raise BundleError("%s.rule_id" % base, "must be a non-empty string")
        if rule_id in seen:
            raise BundleError("%s.rule_id" % base, "duplicate rule_id %r" % rule_id)
        seen.add(rule_id)
        effect = rule.get("effect")
        if effect not in EFFECTS:
            raise BundleError("%s.effect" % base, "unknown effect %r (expected forbid or permit)" % (effect,))
        scope = rule.get("on", "action")
        if scope not in SCOPES:
            raise BundleError("%s.on" % base, "unknown scope %r (expected action or trace)" % (scope,))
        matcher = rule.get("matcher")
        if not isinstance(matcher, Mapping):
            raise BundleError("%s.matcher" % base, "matcher must be an object")
        kind = matcher.get("kind")
        if kind not in MATCHER_KINDS:
            raise BundleError("%s.matcher.kind" % base, "unknown matcher kind %r" % (kind,))
        if scope == "trace" and kind not in TRACE_KINDS:
            raise BundleError(
                "%s.matcher.kind" % base,
                "matcher kind %r cannot be evaluated at trace scope" % (kind,),
            )
        _check_params(matcher, "%s.matcher" % base)


def validate_document(document: Any) -> None:
    """Refuse a bundle document unless it is structurally and semantically valid."""
    _semantic(document)
    try:
        import jsonschema
    except ModuleNotFoundError as exc:  # pragma: no cover - environment dependent
        raise RuntimeError(
            "jsonschema is not installed: pip install -r hetu-subnet/requirements.txt"
        ) from exc
    validator = jsonschema.Draft202012Validator(BUNDLE_SCHEMA)
    try:
        errors = sorted(
            validator.iter_errors(document),
            key=lambda error: ([str(part) for part in error.absolute_path], error.message),
        )
    except Exception as exc:  # malformed schema or unhashable input
        raise BundleError("<root>", "schema validation failed: %s" % exc) from exc
    if errors:
        first = errors[0]
        raise BundleError(_path(list(first.absolute_path)) or "<root>", first.message)


def _build(document: Mapping[str, Any], digest: str) -> Bundle:
    rules = tuple(
        Rule(
            rule_id=str(rule["rule_id"]),
            effect=str(rule["effect"]),
            matcher=dict(rule["matcher"]),
            on=str(rule.get("on", "action")),
        )
        for rule in document["rules"]
    )
    return Bundle(BUNDLE_VERSION, str(document["policy_id"]), rules, digest)


def load_bundle(document: Any) -> Bundle:
    """Validate ``document`` and return a digest-bound ``Bundle``."""
    validate_document(document)
    body = _body(BUNDLE_VERSION, str(document["policy_id"]), _build(document, "").rules)
    return _build(document, _digest(body))


def rehydrate(document: Any, digest: str) -> Bundle:
    """Rebuild an already-validated bundle inside the policy worker.

    The parent validates with ``load_bundle`` and passes its BLAKE3 digest; the
    worker cannot compute that digest without third-party imports, so it
    re-checks the semantic invariants and binds the given digest.
    """
    _semantic(document)
    if not isinstance(digest, str) or len(digest) != _HEX64 or any(c not in "0123456789abcdef" for c in digest):
        raise BundleError("digest", "must be 64 lowercase hex characters")
    return _build(document, digest)
