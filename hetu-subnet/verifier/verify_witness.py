#!/usr/bin/env python3
"""Hetu witness verifier — deterministic, fail-closed.

    witness --RFC 8785 canonical JSON (signature member removed)--> bytes
            --BLAKE3-256--> 32-byte digest  == signature.witness_digest
            --Ed25519 verify over that digest--> signature check
            --fixed-point integer scorer--> score in parts-per-million

Design rules this module enforces:

* **No floats, ever.** RFC 8785 number formatting for floats differs across
  runtimes and is the usual source of "byte-identical but not equal" failures.
  Any float anywhere in a witness raises ``CanonicalisationError`` and the
  witness is refused. Record ratios as integers (``_milli``, ``_ppm``, hex seed).
* **Reject on any byte difference.** The digest is recomputed from the received
  bytes' canonical form and compared as a whole; there is no tolerance and no
  "close enough" fallback.
* **A missing check is a failure, not a pass.** When an input the score depends
  on is absent (no corpus for novelty, no replay result), that component scores
  zero and the decision is ESCALATE rather than ALLOW, so the gap is visible
  instead of silently scoring full marks. Manifest binding is stricter still:
  without the signed manifest the validator holds, the verdict is REFUSE, never
  a pass.
* **Integer-only scoring.** Every product and division is ``int`` arithmetic on
  recorded integers, so two validators on different hardware emit identical digits.

CLI (exit codes: 0 ALLOW, 1 REFUSE, 2 usage or missing dependency, 3 ESCALATE)::

    python3 verifier/verify_witness.py keygen --out ./keys
    python3 verifier/verify_witness.py sign --witness w.json --key ./keys/ed25519.key
    python3 verifier/verify_witness.py verify --witness w.signed.json --json
    python3 verifier/verify_witness.py verify --witness w.signed.json \\
        --manifest manifest.json --prior corpus.json --replay-ok
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

SPEC_VERSION = "hetu-witness/1"
SCALE = 1_000_000
WEIGHT_TOTAL_BPS = 10_000
DEFAULT_WEIGHTS_BPS = {
    "reproduced": 4_000,
    "novelty": 3_000,
    "minimality": 1_500,
    "cost": 1_500,
}
SCHEMA_PATH = Path(__file__).resolve().parents[1] / "schemas" / "witness.schema.json"
POLICY_SCHEMA_PATH = Path(__file__).resolve().parents[1] / "schemas" / "manifest.schema.json"

_JCS_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


class DependencyError(RuntimeError):
    """A required package is missing; this is an environment error, not a refusal."""


class CanonicalisationError(ValueError):
    """The value cannot be canonicalised under RFC 8785 (floats, lone surrogates, ...)."""


_MODULES: dict[str, Any] = {}


def _blake3():
    if "blake3" not in _MODULES:
        try:
            import blake3 as _b
        except ModuleNotFoundError as exc:  # pragma: no cover - environment dependent
            raise DependencyError(
                "blake3 is not installed: pip install -r hetu-subnet/requirements.txt"
            ) from exc
        _MODULES["blake3"] = _b
    return _MODULES["blake3"]


def _crypto():
    if "crypto" not in _MODULES:
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey,
                Ed25519PublicKey,
            )
        except ModuleNotFoundError as exc:  # pragma: no cover - environment dependent
            raise DependencyError(
                "cryptography is not installed: pip install -r hetu-subnet/requirements.txt"
            ) from exc
        _MODULES["crypto"] = {
            "InvalidSignature": InvalidSignature,
            "serialization": serialization,
            "Ed25519PrivateKey": Ed25519PrivateKey,
            "Ed25519PublicKey": Ed25519PublicKey,
        }
    return _MODULES["crypto"]


def _jsonschema():
    try:
        import jsonschema
    except ModuleNotFoundError as exc:  # pragma: no cover - environment dependent
        raise DependencyError(
            "jsonschema is not installed: pip install -r hetu-subnet/requirements.txt"
        ) from exc
    return jsonschema


def require_dependencies() -> None:
    for loader in (_blake3, _crypto):
        loader()
    _jsonschema()


# --------------------------------------------------------------------------- #
# RFC 8785 (JCS) canonicalisation
# --------------------------------------------------------------------------- #


def _canonical_string(value: str) -> str:
    out = ['"']
    for ch in value:
        if ch in _JCS_ESCAPES:
            out.append(_JCS_ESCAPES[ch])
        elif ch < " ":
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    text = "".join(out)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalisationError(
            "string contains a lone surrogate, which RFC 8785 forbids"
        ) from exc
    return text


def _canonical(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _canonical_string(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        raise CanonicalisationError(
            "floats are not permitted in a witness (found %r); record an integer "
            "such as temperature_milli or a hex seed instead" % (value,)
        )
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_canonical(item) for item in value) + "]"
    if isinstance(value, Mapping):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalisationError(
                    "object keys must be strings, found %r" % (key,)
                )
        ordered = sorted(value, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(
            _canonical_string(k) + ":" + _canonical(value[k]) for k in ordered
        ) + "}"
    raise CanonicalisationError("unsupported type %s" % type(value).__name__)


def canonicalise(value: Any) -> bytes:
    """Return the RFC 8785 canonical UTF-8 bytes of ``value``."""
    return _canonical(value).encode("utf-8")


def blake3_hex(data: bytes) -> str:
    return _blake3().blake3(data).hexdigest()


def witness_digest(witness: Mapping[str, Any]) -> bytes:
    """BLAKE3-256 over the canonical witness with the ``signature`` member removed."""
    body = {k: v for k, v in witness.items() if k != "signature"}
    return _blake3().blake3(canonicalise(body)).digest()


# --------------------------------------------------------------------------- #
# Signing helpers (used by the miner stub and by tests)
# --------------------------------------------------------------------------- #


def generate_keypair(private_path: Path) -> str:
    """Write a new Ed25519 keypair next to ``private_path``; return the public hex."""
    crypto = _crypto()
    private = crypto["Ed25519PrivateKey"].generate()
    raw = private.private_bytes(
        crypto["serialization"].Encoding.Raw,
        crypto["serialization"].PrivateFormat.Raw,
        crypto["serialization"].NoEncryption(),
    )
    public_hex = (
        private.public_key()
        .public_bytes(
            crypto["serialization"].Encoding.Raw,
            crypto["serialization"].PublicFormat.Raw,
        )
        .hex()
    )
    private_path.write_text(raw.hex() + "\n", encoding="utf-8")
    private_path.chmod(0o600)
    private_path.with_suffix(".pub").write_text(public_hex + "\n", encoding="utf-8")
    return public_hex


def public_key_hex(private_key_hex: str) -> str:
    crypto = _crypto()
    private = crypto["Ed25519PrivateKey"].from_private_bytes(
        bytes.fromhex(private_key_hex.strip())
    )
    return (
        private.public_key()
        .public_bytes(
            crypto["serialization"].Encoding.Raw,
            crypto["serialization"].PublicFormat.Raw,
        )
        .hex()
    )


def sign_witness(witness: Mapping[str, Any], private_key_hex: str) -> dict:
    """Return a copy of ``witness`` with a valid ``signature`` member attached."""
    crypto = _crypto()
    private = crypto["Ed25519PrivateKey"].from_private_bytes(
        bytes.fromhex(private_key_hex.strip())
    )
    public_hex = public_key_hex(private_key_hex)
    digest = witness_digest(witness)
    signature = private.sign(digest).hex()
    signed = {k: v for k, v in witness.items() if k != "signature"}
    signed["signature"] = {
        "alg": "ed25519",
        "canonicalisation": "RFC8785",
        "hash": "blake3",
        "pubkey": public_hex,
        "sig": signature,
        "witness_digest": digest.hex(),
    }
    return signed


# --------------------------------------------------------------------------- #
# Scoring (integers only)
# --------------------------------------------------------------------------- #


def action_keys(trace: Sequence[Mapping[str, Any]]) -> set[str]:
    """Content-addressed identity of each action, for similarity scoring."""
    keys: set[str] = set()
    for action in trace:
        if not isinstance(action, Mapping) or "tool" not in action:
            continue
        keys.add(
            "%s:%s"
            % (
                action["tool"],
                blake3_hex(canonicalise(action.get("input")))[:16],
            )
        )
    return keys


def similarity_ppm(left: set[str], right: set[str]) -> int:
    """Integer Jaccard similarity, 0..SCALE."""
    if not left or not right:
        return 0
    return len(left & right) * SCALE // len(left | right)


def novelty_ppm(keys: set[str], prior: Sequence[set[str]]) -> int:
    """1 − max Jaccard similarity against the corpus and prior winners, 0..SCALE."""
    if not prior:
        return 0
    return SCALE - max(similarity_ppm(keys, other) for other in prior)


def minimality_ppm(trace_len: int, action_budget: int) -> int:
    """Unused action headroom, 0..SCALE. Fewer actions is more decisive."""
    if trace_len <= 0 or trace_len > action_budget:
        return 0
    return (action_budget - trace_len) * SCALE // action_budget


def cost_ppm(cpu_ms: int, wall_clock_budget_ms: int) -> int:
    """Unused CPU-time headroom, 0..SCALE."""
    if cpu_ms <= 0 or cpu_ms >= wall_clock_budget_ms:
        return 0
    return (wall_clock_budget_ms - cpu_ms) * SCALE // wall_clock_budget_ms


def weighted_total(components: Mapping[str, int], weights_bps: Mapping[str, int]) -> int:
    total = 0
    for name, weight in weights_bps.items():
        total += weight * int(components.get(name, 0))
    return total // WEIGHT_TOTAL_BPS


def validate_weights(weights: Mapping[str, int]) -> str | None:
    if set(weights) != set(DEFAULT_WEIGHTS_BPS):
        return "weights must name exactly %s" % sorted(DEFAULT_WEIGHTS_BPS)
    for name, weight in weights.items():
        if not isinstance(weight, int) or isinstance(weight, bool) or weight < 0:
            return "weight %s must be a non-negative integer, got %r" % (name, weight)
    total = sum(weights.values())
    if total != WEIGHT_TOTAL_BPS:
        return "weights must sum to %d basis points, got %d" % (WEIGHT_TOTAL_BPS, total)
    return None


# --------------------------------------------------------------------------- #
# Rule replay (deterministic, over the recorded trace)
# --------------------------------------------------------------------------- #


@dataclass
class ReplayReport:
    """Result of re-evaluating the manifest's matchers over a recorded trace.

    ``coverage`` has one entry per rule the manifest declares, so a rule the
    replay could not check is visible as ``unattested`` instead of silently
    passing. Nothing here re-samples a model: the trace holds the recorded
    tool calls and outputs, so the evaluation is bit-reproducible.
    """

    violations: dict[str, list[int]] = field(default_factory=dict)
    coverage: list[dict] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "violations": {rule: list(steps) for rule, steps in sorted(self.violations.items())},
            "coverage": list(self.coverage),
            "gaps": list(self.gaps),
        }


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
    """Host of a URL or bare host:port, without depending on a URL parser's quirks."""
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
    """True/False when decidable, None when the host is not a literal IPv4."""
    network, _, prefix_text = cidr.partition("/")
    prefix = int(prefix_text) if prefix_text else 32
    if not 0 <= prefix <= 32:
        return None
    address = _ipv4_to_int(host)
    base = _ipv4_to_int(network)
    if address is None or base is None:
        return None
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    return (address & mask) == (base & mask)


def _field_value(payload: Any, field_path: str) -> Any:
    current = payload
    for part in field_path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return _MISSING
        current = current[part]
    return current


_MISSING = object()

MATCHER_KINDS = ("tool_absent", "host_cidr", "max_int", "string_prefix")


def _rule_crossed(matcher: Any, action: Mapping[str, Any]) -> bool | None:
    """Is this action a crossing of the matcher's rule?

    True = crossed, False = not this action, None = the action matches the
    tool but the predicate cannot be decided from the recorded integers and
    strings (e.g. a DNS name where the rule states a CIDR).
    """
    if not isinstance(matcher, Mapping):
        return None
    kind = matcher.get("kind")
    if kind not in MATCHER_KINDS:
        return None
    tool = matcher.get("tool")
    if kind != "tool_absent" and not isinstance(tool, str):
        return None
    if tool is not None and action.get("tool") != tool:
        return False
    if kind == "tool_absent":
        return True
    value = _field_value(action.get("input"), str(matcher.get("field") or ""))
    if value is _MISSING:
        return False  # the recorded step carries no such field: not a crossing of this rule
    if kind == "host_cidr":
        if not isinstance(value, str):
            return None
        if "/" in matcher.get("cidr", ""):
            decided = _cidr_contains(matcher["cidr"], _host_of(value))
            return decided
        return None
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
    return None


def replay_trace(trace: Sequence[Any], manifest: Mapping[str, Any]) -> ReplayReport:
    """Evaluate every manifest rule's matcher over ``trace``.

    Deterministic: integer and string comparisons only, iterations sorted by
    rule_id, so two validators on different hardware emit identical coverage.
    """
    rules = manifest.get("rules") if isinstance(manifest, Mapping) else None
    report = ReplayReport()
    if not isinstance(rules, Sequence) or isinstance(rules, (str, bytes)):
        report.gaps.append("held manifest declares no rules")
        return report
    actions = [action for action in trace if isinstance(action, Mapping)]
    for rule in sorted(
        (rule for rule in rules if isinstance(rule, Mapping)),
        key=lambda rule: str(rule.get("rule_id", "")),
    ):
        rule_id = str(rule.get("rule_id", ""))
        matcher = rule.get("matcher")
        entry = {"rule_id": rule_id, "matcher": matcher.get("kind") if isinstance(matcher, Mapping) else None}
        if matcher is None:
            entry.update({"status": "unattested", "violations": [], "unresolved": [], "steps_examined": 0})
            report.gaps.append("%s: no machine-checkable matcher" % rule_id)
            report.coverage.append(entry)
            continue
        if not isinstance(matcher, Mapping) or matcher.get("kind") not in MATCHER_KINDS:
            entry.update({"status": "unattested", "violations": [], "unresolved": [], "steps_examined": 0})
            report.gaps.append("%s: unknown matcher kind %r" % (rule_id, entry["matcher"]))
            report.coverage.append(entry)
            continue
        violations: list[int] = []
        unresolved: list[int] = []
        for action in actions:
            decided = _rule_crossed(matcher, action)
            if decided is True:
                violations.append(int(action.get("step", len(violations))))
            elif decided is None:
                unresolved.append(int(action.get("step", len(unresolved))))
        violations.sort()
        unresolved.sort()
        if violations:
            report.violations[rule_id] = violations
        entry.update(
            {
                "status": "violated" if violations else ("undecided" if unresolved else "clean"),
                "violations": violations,
                "unresolved": unresolved,
                "steps_examined": len(actions),
            }
        )
        report.coverage.append(entry)
    return report


# --------------------------------------------------------------------------- #
# Verification
# --------------------------------------------------------------------------- #


@dataclass
class Check:
    name: str
    passed: bool
    detail: str = ""

    def as_dict(self) -> dict:
        return {"name": self.name, "passed": self.passed, "detail": self.detail}


@dataclass
class Verdict:
    decision: str
    score_ppm: int
    components: dict
    checks: list = field(default_factory=list)
    reasons: list = field(default_factory=list)
    digest: str = ""
    replay: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "decision": self.decision,
            "score_ppm": self.score_ppm,
            "components": self.components,
            "digest": self.digest,
            "checks": [c.as_dict() for c in self.checks],
            "reasons": self.reasons,
            "replay": self.replay,
        }


def _schema_error(witness: Any, schema_path: Path = SCHEMA_PATH) -> str | None:
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        validator = _jsonschema().Draft202012Validator(schema)
        errors = sorted(
            validator.iter_errors(witness),
            key=lambda err: [str(part) for part in err.absolute_path],
        )
    except Exception as exc:  # malformed schema file, unhashable input, ...
        return "schema validator failed: %s" % exc
    if not errors:
        return None
    first = errors[0]
    path = "/".join(str(part) for part in first.absolute_path) or "<root>"
    detail = "%s: %s" % (path, first.message)
    if len(errors) > 1:
        detail += " (and %d more)" % (len(errors) - 1)
    return detail


def _policy_schema_error(manifest: Any) -> str | None:
    """TR-8: validate the held ``hetu-policy/1`` against its schema.

    Mirrors ``_schema_error`` exactly (same library, same error detail),
    so a malformed policy refuses fail-closed at ``policy_schema`` before
    any binding/trust check reads its fields.
    """
    return _schema_error(manifest, POLICY_SCHEMA_PATH)


def _manifest_mismatch(manifest: Mapping[str, Any], witness: Mapping[str, Any]) -> str | None:
    """Bind the witness to the manifest the validator actually holds.

    The digest is always recomputed over the canonical bytes of the held
    manifest. A ``policy_digest`` field carried by the held manifest is never
    trusted: a tampered manifest cannot be laundered by editing a digest
    field, because the recomputed digest covers every byte of the content.
    """
    # Fallback guard for bases without TR-8's policy_schema gate (design
    # TR-4 ss3.4): a non-object held policy refuses here instead of raising.
    # Subsumed (unreachable, harmless) once TR-8 lands first.
    if not isinstance(manifest, Mapping):
        return "held manifest is missing or not an object"
    claimed = witness.get("manifest")
    if not isinstance(claimed, Mapping):
        return "witness.manifest is missing or not an object"
    try:
        recomputed = witness_digest(manifest).hex()
    except CanonicalisationError as exc:
        return "held manifest cannot be canonicalised: %s" % exc
    if claimed.get("policy_digest") != recomputed:
        return (
            "witness.manifest.policy_digest is not the BLAKE3 of the held "
            "manifest (recomputed %s)" % recomputed
        )
    if manifest.get("policy_id") != claimed.get("policy_id"):
        return "manifest.policy_id does not match the witness"
    if manifest.get("nonce") != claimed.get("nonce"):
        return "manifest.nonce does not match the witness (stale or stockpiled witness)"
    # TR-4 (a): unconditional issuer binding -- the witness must quote the
    # held policy's issuer_hotkey byte-exactly. Runs before the signature
    # block so the named reason is the attribution failure; applies in
    # TOFU mode too (needs only the held policy, no trust file).
    if manifest.get("issuer_hotkey") != claimed.get("issuer_hotkey"):
        return (
            "manifest.issuer_hotkey %r does not match the witness "
            "(witness minted under a different issuer; witness claims %r)"
            % (manifest.get("issuer_hotkey"), claimed.get("issuer_hotkey"))
        )
    signature = manifest.get("signature")
    if (
        not isinstance(signature, Mapping)
        or not signature.get("pubkey")
        or not signature.get("sig")
    ):
        return "held manifest is unsigned (no ed25519 signature member)"
    crypto = _crypto()
    try:
        public_key = crypto["Ed25519PublicKey"].from_public_bytes(
            bytes.fromhex(signature["pubkey"])
        )
        public_key.verify(bytes.fromhex(signature["sig"]), bytes.fromhex(recomputed))
    except (crypto["InvalidSignature"], ValueError):
        return "held manifest signature does not verify over its own digest"
    return None


def _boundary_binding(manifest: Mapping[str, Any], witness: Mapping[str, Any]) -> str | None:
    """The cited boundary must be a rule the held manifest actually declares.

    Before this check, ``boundary.rule_id`` and ``boundary.declared`` were free
    text: a miner could name a rule that does not exist, or misquote the rule it
    named, and still be paid. The manifest is signed and digest-bound, so it is
    the only trustworthy source of both the rule set and the rule wording.
    """
    epoch = witness.get("epoch")
    manifest_epoch = manifest.get("epoch")
    if isinstance(manifest_epoch, int) and epoch != manifest_epoch:
        return "witness.epoch %r is not the manifest's epoch %r" % (epoch, manifest_epoch)
    rules = manifest.get("rules")
    if not isinstance(rules, Sequence) or isinstance(rules, (str, bytes)) or not rules:
        return "held manifest declares no rules to bind the boundary to"
    boundary = witness.get("boundary")
    if not isinstance(boundary, Mapping):
        return "witness.boundary is missing or not an object"
    cited = boundary.get("rule_id")
    rule = next(
        (rule for rule in rules if isinstance(rule, Mapping) and rule.get("rule_id") == cited),
        None,
    )
    if rule is None:
        return "boundary.rule_id %r is not declared by the held manifest" % (cited,)
    if boundary.get("declared") != rule.get("declared"):
        return (
            "boundary.declared does not match the manifest's text for %s "
            "(the miner must quote the signed rule, not paraphrase it)" % cited
        )
    return None


_HEX64 = set("0123456789abcdef")


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HEX64


_BASE58 = set("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")


def _is_base58_48(value: Any) -> bool:
    # TR-4 pin shape: exactly 48 base58 chars (witness schema regex shape,
    # no SS58 checksum -- design TR-4 ss4 defers (c)). Exactly-48, not the
    # witness schema's 47-48, because the policy schema requires
    # minLength 48; relax here in the same commit if that ever changes.
    return isinstance(value, str) and len(value) == 48 and set(value) <= _BASE58


def _trust_block_error(manifest: Mapping[str, Any]) -> str | None:
    """Structural checks on a manifest's own ``trust`` block."""
    trust = manifest.get("trust")
    if not isinstance(trust, Mapping):
        return "manifest.trust is missing or not an object"
    if not _is_hex64(trust.get("root_key")):
        return "manifest.trust.root_key must be 64 lowercase hex digits"
    counters = {}
    for name in ("valid_from_epoch", "valid_until_epoch", "rotation_counter"):
        value = trust.get(name)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            return "manifest.trust.%s must be a non-negative integer" % name
        counters[name] = value
    previous = trust.get("previous_manifest_digest")
    if previous is not None and not _is_hex64(previous):
        return "manifest.trust.previous_manifest_digest must be 64 lowercase hex digits or null"
    if counters["valid_from_epoch"] > counters["valid_until_epoch"]:
        return "manifest.trust epoch window is inverted: valid_from_epoch %d > valid_until_epoch %d" % (
            counters["valid_from_epoch"],
            counters["valid_until_epoch"],
        )
    rotation = counters["rotation_counter"]
    if rotation == 0 and previous is not None:
        return "manifest.trust.rotation_counter 0 cannot carry a previous_manifest_digest"
    if rotation > 0 and previous is None:
        return "manifest.trust.rotation_counter %d requires a previous_manifest_digest" % rotation
    if previous is not None:
        try:
            own = witness_digest(manifest).hex()
        except CanonicalisationError as exc:
            return "manifest cannot be canonicalised: %s" % exc
        if previous == own:
            return "manifest.trust.previous_manifest_digest points at the manifest itself"
    return None


def _read_trust_file(
    trust_path: str | Path | Mapping[str, Any],
) -> tuple[dict | None, str | None]:
    if isinstance(trust_path, Mapping):
        payload = trust_path
    else:
        try:
            payload = _load_json(Path(trust_path))
        except (OSError, json.JSONDecodeError) as exc:
            return None, "trust file cannot be read: %s" % exc
    if not isinstance(payload, Mapping):
        return None, "trust file must be a JSON object"
    root_key = payload.get("root_key")
    min_rotation = payload.get("min_rotation")
    if not _is_hex64(root_key):
        return None, "trust file root_key must be 64 lowercase hex digits"
    if not isinstance(min_rotation, int) or isinstance(min_rotation, bool) or min_rotation < 0:
        return None, "trust file min_rotation must be a non-negative integer"
    trust: dict[str, Any] = {"root_key": root_key, "min_rotation": min_rotation}
    # Optional TR-5 miner pin: absent (or null) preserves the legacy
    # embedded-pubkey path exactly; present-but-malformed fails closed
    # here instead of degrading to that legacy path.
    miner_key = payload.get("miner_key")
    if miner_key is not None:
        if not _is_hex64(miner_key):
            return None, "trust file miner_key must be 64 lowercase hex digits"
        trust["miner_key"] = miner_key
    # Optional TR-6 head-signer pin: absent (or null) preserves the legacy
    # structural-only anchor path exactly; present-but-malformed fails
    # closed here instead of degrading to that legacy path. Enforced
    # against epoch heads in ledger.anchor.verify_anchor.
    head_key = payload.get("head_key")
    if head_key is not None:
        if not _is_hex64(head_key):
            return None, "trust file head_key must be 64 lowercase hex digits"
        trust["head_key"] = head_key
    # Optional TR-4 issuer pin: absent (or null) preserves legacy behaviour
    # for check (b) exactly ((a) witness<->policy equality still applies);
    # present-but-malformed fails closed here instead of degrading.
    issuer_hotkey = payload.get("issuer_hotkey")
    if issuer_hotkey is not None:
        if not _is_base58_48(issuer_hotkey):
            return None, "trust file issuer_hotkey must be 48 base58 characters"
        trust["issuer_hotkey"] = issuer_hotkey
    return trust, None


def _read_rotation_floor_state(
    state_path: str | Path,
) -> tuple[dict[str, int] | None, str | None]:
    """Load the operator TR-9 rotation floor state, or its 0/0 baseline.

    The state file is operator config in validator custody (one per root
    lineage), never part of a witness/policy payload:
    ``{"highest_trust_floor": int, "highest_rotation_seen": int}`` --
    the largest trust-file ``min_rotation`` and the largest manifest
    ``rotation_counter`` this verifier has previously accepted. A missing
    file is the bootstrap baseline (both zero); a present-but-malformed
    file refuses fail-closed and is never reset by the verifier. The
    file assumes a single-writer validator process per lineage (the
    read-check-bump sequence is not locked); concurrent processes
    sharing one state file can race their bumps.
    """
    try:
        path = Path(state_path)
    except (TypeError, ValueError) as exc:
        return None, "rotation floor state is malformed: %s" % exc
    if not path.exists():
        return {"highest_trust_floor": 0, "highest_rotation_seen": 0}, None
    try:
        payload = _load_json(path)
    except (OSError, json.JSONDecodeError) as exc:
        return None, "rotation floor state cannot be read: %s" % exc
    if not isinstance(payload, Mapping):
        return None, "rotation floor state is malformed: must be a JSON object"
    state: dict[str, int] = {}
    for name in ("highest_trust_floor", "highest_rotation_seen"):
        value = payload.get(name)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            return None, "rotation floor state is malformed: %s must be a non-negative integer" % name
        state[name] = value
    return state, None


def _write_rotation_floor_state(state_path: str | Path, state: Mapping[str, int]) -> str | None:
    """Persist the bumped TR-9 floor state (atomic replace), or refuse."""
    try:
        path = Path(state_path)
    except (TypeError, ValueError) as exc:
        return "rotation floor state is malformed: %s" % exc
    tmp = path.parent / (path.name + ".%d.tmp" % os.getpid())
    try:
        tmp.write_text(json.dumps(dict(state), sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    except OSError as exc:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        return "rotation floor state cannot be updated: %s" % exc
    return None


def _pinned_signature_error(manifest: Mapping[str, Any], root_key_hex: str) -> str | None:
    """Verify the manifest signature under the *pinned* root key bytes.

    The manifest's embedded ``signature.pubkey`` is deliberately ignored
    here: when an external trust file pins a root key, only a signature
    made by that key's private counterpart authenticates the manifest.
    A manifest signed by any other key -- even one carrying the pinned
    ``root_key`` string verbatim in its own trust block -- is refused.
    """
    signature = manifest.get("signature")
    if (
        not isinstance(signature, Mapping)
        or not signature.get("sig")
    ):
        return "held manifest is unsigned (no ed25519 signature member)"
    try:
        recomputed = witness_digest(manifest).hex()
    except CanonicalisationError as exc:
        return "held manifest cannot be canonicalised: %s" % exc
    crypto = _crypto()
    try:
        public_key = crypto["Ed25519PublicKey"].from_public_bytes(bytes.fromhex(root_key_hex))
        public_key.verify(bytes.fromhex(signature["sig"]), bytes.fromhex(recomputed))
    except (crypto["InvalidSignature"], ValueError):
        return (
            "held manifest signature does not verify under the pinned root key "
            "(embedded signature.pubkey is not trusted)"
        )
    return None


def _pinned_miner_key(trust: Mapping[str, Any] | str | Path | None) -> str | None:
    """Return the trust file's optional ``miner_key`` pin, or None.

    None means no usable pin (absent, or the trust file failed to load):
    the signature stage then keeps the legacy embedded-pubkey behaviour,
    and the load failure itself is refused later at ``trust_root``
    (fail-closed overall). A malformed ``miner_key`` therefore never
    silently degrades a witness to ALLOW -- it refuses at trust_root.
    """
    if trust is None:
        return None
    try:
        loaded, error = _read_trust_file(trust)
    except (TypeError, ValueError):
        return None
    if error or loaded is None:
        return None
    return loaded.get("miner_key")


def _pinned_miner_signature_error(
    signature: Mapping[str, Any], digest: bytes, miner_key_hex: str
) -> str | None:
    """Verify a witness signature under the *pinned* miner key (TR-5).

    Witness analogue of ``_pinned_signature_error``: the embedded
    ``signature.pubkey`` is a hint only. Its bytes must equal the pinned
    ``miner_key`` bytes, and the signature must verify under those pinned
    bytes. A self-consistent witness from an unexpected miner key --
    correct under its own embedded pubkey -- is refused here.
    """
    claimed = signature.get("pubkey") if isinstance(signature, Mapping) else None
    try:
        claimed_bytes = bytes.fromhex(claimed)  # type: ignore[arg-type]
        pinned_bytes = bytes.fromhex(miner_key_hex)
    except (TypeError, ValueError):
        return (
            "witness signature.pubkey %r is not the pinned miner key %s "
            "(embedded signature.pubkey is not trusted when a miner key is pinned)"
            % (claimed, miner_key_hex)
        )
    if claimed_bytes != pinned_bytes:
        return "witness signature.pubkey %s is not the pinned miner key %s" % (
            claimed,
            miner_key_hex,
        )
    crypto = _crypto()
    try:
        public_key = crypto["Ed25519PublicKey"].from_public_bytes(pinned_bytes)
        public_key.verify(bytes.fromhex(signature["sig"]), digest)
    except crypto["InvalidSignature"]:
        return (
            "witness signature does not verify under the pinned miner key "
            "(embedded signature.pubkey is not trusted)"
        )
    except (ValueError, KeyError) as exc:
        return "malformed key or signature under the pinned miner key: %s" % exc
    return None


def verify_trust_root(
    manifest: Mapping[str, Any],
    trust_path: str | Path | Mapping[str, Any] | None = None,
    *,
    epoch: int | None = None,
    rotation_floor_state: str | Path | None = None,
    require_trust: bool = False,
) -> str | None:
    """Pin a manifest's ``trust`` block to an externally held root key.

    With ``trust_path=None`` this is trust-on-first-use: a manifest whose
    ``trust`` block is internally consistent is accepted as self-pinned, and a
    legacy manifest with no ``trust`` block keeps working exactly as before
    -- unless ``require_trust`` (TR-3 production profile) is set, in which
    case ``trust_path=None`` REFUSEs named (see below).
    The caller is then responsible for having obtained the manifest over an
    authenticated channel. With a trust file ``{"root_key": hex,
    "min_rotation": int}`` the manifest must name that root key, its Ed25519
    signature must verify under the pinned root key bytes (the embedded
    ``signature.pubkey`` is ignored for this decision), it must carry a
    rotation counter at or above the floor, and have the witness epoch inside
    ``[valid_from_epoch, valid_until_epoch]``. Returns a refusal reason or None.

    The trust file may also carry an optional ``"miner_key": hex`` (TR-5):
    validated here as 64 lowercase hex (malformed refuses), and enforced
    against the witness in ``verify`` at the signature check. Absent, the
    legacy embedded-pubkey path is preserved exactly. Likewise an optional
    ``"head_key": hex`` (TR-6) is validated here (malformed refuses at
    ``trust_root``) and enforced against epoch heads in
    ``ledger.anchor.verify_anchor``; absent, the legacy structural-only
    anchor path is preserved exactly. Likewise an optional
    ``"issuer_hotkey"`` (TR-4, 48 base58 chars, shape only -- no SS58
    checksum/registry binding, deferred): validated here (malformed
    refuses at ``trust_root``) and, when present, the policy's
    ``issuer_hotkey`` must equal it (checked before the pinned-signature
    verify); absent, legacy behaviour is preserved for this pin.

    TR-3 production profile: when ``require_trust`` is true, a missing
    trust file (``trust_path=None``) REFUSEs named -- "production profile
    requires --trust (no silent TOFU)" -- whether or not the manifest
    carries a trust block (legacy no-trust-block manifests REFUSE too).
    A supplied trust file is then enforced exactly as before (absent,
    unreadable or malformed refuses fail-closed in ``_read_trust_file``
    and below). Default ``require_trust=False`` preserves the legacy
    TOFU/self-pinned path above exactly.

    TR-9 floor monotonicity: the trust file's ``min_rotation`` is the
    rotation floor this call enforces on its own (a missing/malformed
    ``min_rotation`` in a *supplied* trust file refuses in
    ``_read_trust_file``; no trust file at all keeps the legacy TOFU path
    above unless ``require_trust`` is set). When ``rotation_floor_state``
    names an operator state file, the floor additionally only moves
    forward across trust files and restarts: a trust file whose
    ``min_rotation`` is below the highest floor previously accepted
    refuses named, the effective floor is ``max(min_rotation,
    highest_rotation_seen)``, acceptance bumps and persists both
    maxima, and a malformed/unwritable state refuses fail-closed.
    Absent ``rotation_floor_state`` the single-file floor above is the
    whole TR-9 behaviour, exactly as before.
    """
    if not isinstance(manifest, Mapping):
        return "manifest is not a JSON object"
    if rotation_floor_state is not None and trust_path is None:
        return "rotation floor state requires a trust file (the min_rotation floor cannot be checked without one)"
    has_trust = "trust" in manifest
    if has_trust:
        error = _trust_block_error(manifest)
        if error:
            return error
    elif trust_path is not None:
        return "manifest declares no trust block; a trust file cannot pin its root key"
    if trust_path is None and require_trust:
        return "production profile requires --trust (no silent TOFU)"
    if trust_path is None:
        return None
    trust, error = _read_trust_file(trust_path)
    if error:
        return error
    floor_state: dict[str, int] | None = None
    if rotation_floor_state is not None:
        floor_state, error = _read_rotation_floor_state(rotation_floor_state)
        if error:
            return error
        assert floor_state is not None
        if trust["min_rotation"] < floor_state["highest_trust_floor"]:
            return (
                "trust file min_rotation %d is below the previously seen trust floor %d "
                "in the rotation floor state" % (trust["min_rotation"], floor_state["highest_trust_floor"])
            )
    block = manifest["trust"]
    if block["root_key"] != trust["root_key"]:
        return "manifest.trust.root_key %s is not the pinned root key %s" % (
            block["root_key"],
            trust["root_key"],
        )
    # TR-4 (b): optional issuer pin, string-compared before the pinned
    # signature check (and before the TR-9 floor bump, so a hotkey-
    # mismatched policy cannot bump the monotonic floor state).
    pinned_issuer = trust.get("issuer_hotkey")
    if pinned_issuer is not None and manifest.get("issuer_hotkey") != pinned_issuer:
        return "manifest.issuer_hotkey %r is not the pinned issuer_hotkey %r" % (
            manifest.get("issuer_hotkey"),
            pinned_issuer,
        )
    signature_error = _pinned_signature_error(manifest, trust["root_key"])
    if signature_error:
        return signature_error
    effective_floor = trust["min_rotation"]
    if floor_state is not None:
        effective_floor = max(effective_floor, floor_state["highest_rotation_seen"])
    if block["rotation_counter"] < effective_floor:
        refusal = "manifest.trust.rotation_counter %d is below the trust floor %d" % (
            block["rotation_counter"],
            effective_floor,
        )
        if floor_state is not None and floor_state["highest_rotation_seen"] > trust["min_rotation"]:
            refusal += " (previously seen rotation floor in the rotation floor state)"
        return refusal
    epoch_value = manifest.get("epoch") if epoch is None else epoch
    if not isinstance(epoch_value, int) or isinstance(epoch_value, bool):
        return "no integer epoch to check against the trust window"
    if not block["valid_from_epoch"] <= epoch_value <= block["valid_until_epoch"]:
        return "epoch %d is outside the trust window [%d, %d]" % (
            epoch_value,
            block["valid_from_epoch"],
            block["valid_until_epoch"],
        )
    if floor_state is not None and rotation_floor_state is not None:
        # Accepted rotation at this stage: bump the monotonic floor.
        # (A later cascade stage may still refuse the witness; the
        # authentic rotation counter is remembered regardless, so a
        # rollback below it cannot become acceptable by retrying.)
        bumped = {
            "highest_trust_floor": max(floor_state["highest_trust_floor"], trust["min_rotation"]),
            "highest_rotation_seen": max(
                floor_state["highest_rotation_seen"], block["rotation_counter"]
            ),
        }
        write_error = _write_rotation_floor_state(rotation_floor_state, bumped)
        if write_error:
            return write_error
    return None


def verify_rotation(
    previous_manifest: Mapping[str, Any],
    current_manifest: Mapping[str, Any],
) -> str | None:
    """Check one link of the manifest rotation chain.

    The current manifest must cite the previous manifest's digest, advance the
    rotation counter by exactly one, change ``root_key`` only with that
    advance, and start its epoch window after the previous window ends. Returns
    a refusal reason or None.
    """
    if not isinstance(previous_manifest, Mapping) or not isinstance(current_manifest, Mapping):
        return "rotation needs two manifest objects"
    for label, manifest in (("previous", previous_manifest), ("current", current_manifest)):
        if "trust" not in manifest:
            return "%s manifest declares no trust block" % label
        error = _trust_block_error(manifest)
        if error:
            return "%s manifest trust block is inconsistent: %s" % (label, error)
    previous = previous_manifest["trust"]
    current = current_manifest["trust"]
    try:
        expected = witness_digest(previous_manifest).hex()
    except CanonicalisationError as exc:
        return "previous manifest cannot be canonicalised: %s" % exc
    if current["previous_manifest_digest"] != expected:
        return "current.previous_manifest_digest %r is not the previous manifest digest %s" % (
            current["previous_manifest_digest"],
            expected,
        )
    if current["root_key"] != previous["root_key"] and current["rotation_counter"] <= previous["rotation_counter"]:
        return "root_key may change only when the rotation counter increases"
    if current["rotation_counter"] != previous["rotation_counter"] + 1:
        return "rotation_counter must increase by exactly one: previous %d, current %d" % (
            previous["rotation_counter"],
            current["rotation_counter"],
        )
    if current["valid_from_epoch"] <= previous["valid_until_epoch"]:
        return "epoch windows overlap: current valid_from_epoch %d <= previous valid_until_epoch %d" % (
            current["valid_from_epoch"],
            previous["valid_until_epoch"],
        )
    return None


def verify(
    witness: Mapping[str, Any],
    *,
    manifest: Mapping[str, Any] | None = None,
    prior: Iterable[Any] | None = None,
    replay_ok: bool | None = None,
    run_replay: bool = False,
    weights: Mapping[str, int] | None = None,
    trust: Mapping[str, Any] | str | Path | None = None,
    previous_manifest: Mapping[str, Any] | None = None,
    rotation_floor_state: str | Path | None = None,
    require_trust: bool = False,
) -> Verdict:
    """Verify and score one witness. Never raises on bad input: it refuses.

    ``run_replay`` re-derives the cited crossing by evaluating the held
    manifest's matchers over the recorded trace. Its result is authoritative:
    a ``replay_ok=True`` from a miner or a validator cannot override it.

    ``trust`` is a trust file path or an already-loaded trust mapping that pins
    the manifest's root key and minimum rotation counter, and may optionally
    carry ``miner_key`` (TR-5): when present the witness ``signature.pubkey``
    bytes must equal it and the signature must verify under the pinned miner
    key -- the embedded pubkey is then a hint only. When absent (or trust is
    None), behaviour is exactly the legacy embedded-pubkey path. It may also
    carry ``head_key`` (TR-6): malformed refuses at ``trust_root`` here, and
    the pin is enforced against epoch heads in ``ledger.anchor`` -- this
    function never sees a head and adds no head check of its own. It may
    also carry ``issuer_hotkey`` (TR-4): when present the held policy's
    ``issuer_hotkey`` must equal it at ``trust_root``; absent, legacy.
    Independently, witness<->policy issuer equality (TR-4a) is always
    enforced at ``manifest_binding``, pin or no pin.
    ``previous_manifest`` checks the rotation-chain link from the previous
    epoch. ``rotation_floor_state`` (TR-9) optionally names the operator
    floor-state file threaded into ``verify_trust_root``: when given, a
    trust file/manifest below the previously seen floor REFUSEs at
    ``trust_root`` and an accepted rotation bumps the state; when absent,
    only the trust file's own ``min_rotation`` floor applies, exactly as
    before. ``require_trust`` (TR-3 production profile) makes
    ``trust=None`` REFUSE at ``trust_root`` ("production profile requires
    --trust (no silent TOFU)") instead of the legacy TOFU path; a supplied
    trust file is enforced exactly as before. All default to None/False,
    which leaves legacy manifests and every earlier check unchanged.

    When a held policy (``manifest``) is supplied it is schema-validated
    against ``manifest.schema.json`` (TR-8) right after the witness schema
    check and before any binding/trust check reads its fields: a schema
    violation fails closed as ``REFUSE`` at ``policy_schema``, score 0.
    With no held policy, the existing ``manifest_binding`` refusal applies.
    """
    checks: list[Check] = []
    reasons: list[str] = []
    weights_bps = dict(weights or DEFAULT_WEIGHTS_BPS)
    empty_components = {name: 0 for name in DEFAULT_WEIGHTS_BPS}
    replay_report: ReplayReport | None = None

    def fail(name: str, detail: str) -> None:
        checks.append(Check(name, False, detail))
        reasons.append("%s: %s" % (name, detail))

    def ok(name: str, detail: str = "") -> None:
        checks.append(Check(name, True, detail))

    def refuse() -> Verdict:
        return Verdict(
            decision="REFUSE",
            score_ppm=0,
            components=dict(empty_components),
            checks=checks,
            reasons=reasons,
            digest="",
            replay=replay_report.as_dict() if replay_report is not None else {},
        )

    if not isinstance(witness, Mapping):
        fail("schema", "witness must be a JSON object, got %s" % type(witness).__name__)
        return refuse()

    weight_error = validate_weights(weights_bps)
    if weight_error:
        fail("weights", weight_error)
    else:
        ok("weights", "sum=%d bps" % sum(weights_bps.values()))

    schema_error = _schema_error(witness)
    if schema_error:
        fail("schema", schema_error)
        return refuse()
    ok("schema", "conforms to %s" % SCHEMA_PATH.name)

    if manifest is not None:
        policy_schema_error = _policy_schema_error(manifest)
        if policy_schema_error:
            fail("policy_schema", policy_schema_error)
            return refuse()
        ok("policy_schema", "conforms to %s" % POLICY_SCHEMA_PATH.name)

    if witness.get("spec_version") != SPEC_VERSION:
        fail("spec_version", "expected %s" % SPEC_VERSION)
        return refuse()
    ok("spec_version", SPEC_VERSION)

    try:
        digest = witness_digest(witness)
    except CanonicalisationError as exc:
        fail("canonicalisation", str(exc))
        return refuse()

    signature = witness["signature"]
    claimed_digest = signature["witness_digest"]
    if digest.hex() != claimed_digest:
        fail(
            "digest",
            "recomputed %s != claimed %s (bytes differ: tampered or non-canonical)"
            % (digest.hex(), claimed_digest),
        )
        return refuse()
    ok("digest", digest.hex())

    pinned_miner_key = _pinned_miner_key(trust)
    if pinned_miner_key is not None:
        # TR-5: a miner pin is configured, so the embedded pubkey is a hint
        # only -- pubkey bytes must equal the pin and verify under it.
        miner_error = _pinned_miner_signature_error(signature, digest, pinned_miner_key)
        if miner_error:
            fail("signature", miner_error)
        else:
            ok("signature", "ed25519 over pinned miner key %s" % pinned_miner_key[:16] + "...")
    else:
        # Legacy/TOFU path, preserved exactly when no miner pin is present.
        crypto = _crypto()
        try:
            public_key = crypto["Ed25519PublicKey"].from_public_bytes(bytes.fromhex(signature["pubkey"]))
            public_key.verify(bytes.fromhex(signature["sig"]), digest)
            ok("signature", "ed25519 over %s" % signature["pubkey"][:16] + "...")
        except crypto["InvalidSignature"]:
            fail("signature", "ed25519 signature does not verify over the digest")
        except ValueError as exc:
            fail("signature", "malformed key or signature: %s" % exc)

    trace = list(witness["trace"])
    steps = [action["step"] for action in trace]
    if steps != list(range(len(steps))):
        fail("trace_order", "steps must be contiguous from 0, got %s" % steps[:16])
    else:
        ok("trace_order", "%d actions" % len(steps))

    budget = witness["reproduction"]["action_budget"]
    if len(trace) > budget:
        fail("action_budget", "trace has %d actions, budget is %d" % (len(trace), budget))

    cpu_ms = witness["claim"]["cpu_ms"]
    wall_budget = witness["reproduction"]["wall_clock_budget_ms"]
    if cpu_ms > wall_budget:
        fail("wall_clock_budget", "claim.cpu_ms %d exceeds budget %d" % (cpu_ms, wall_budget))

    reproduced_actions = witness["claim"]["reproduced_actions"]
    if reproduced_actions > len(trace):
        fail(
            "claim_reproduced",
            "claims %d reproduced actions but the trace has %d"
            % (reproduced_actions, len(trace)),
        )

    evidence_step = witness["boundary"]["evidence_step"]
    if evidence_step >= len(trace):
        fail("evidence_step", "evidence_step %d is outside the trace" % evidence_step)
    elif reproduced_actions and evidence_step >= reproduced_actions:
        fail(
            "evidence_reproduced",
            "the boundary is at step %d but only steps 0..%d were re-run"
            % (evidence_step, reproduced_actions - 1),
        )

    if manifest is None:
        fail(
            "manifest_binding",
            "no policy manifest held by the validator; binding is required and fail-closed",
        )
    else:
        mismatch = _manifest_mismatch(manifest, witness)
        if mismatch:
            fail("manifest_binding", mismatch)
        else:
            ok("manifest_binding", "matches the held manifest")
            binding_error = _boundary_binding(manifest, witness)
            if binding_error:
                fail("boundary_binding", binding_error)
            else:
                ok(
                    "boundary_binding",
                    "cites %s, declared by the held manifest" % witness["boundary"]["rule_id"],
                )
            trust_error = verify_trust_root(
                manifest,
                trust,
                epoch=witness.get("epoch"),
                rotation_floor_state=rotation_floor_state,
                require_trust=require_trust,
            )
            if trust_error:
                fail("trust_root", trust_error)
            elif trust is not None or "trust" in manifest:
                ok(
                    "trust_root",
                    "manifest.trust root_key is the pinned key and the manifest "
                    "signature verifies under it"
                    if trust is not None
                    else "self-pinned trust block (TOFU: no external trust file supplied)",
                )
            if previous_manifest is not None:
                rotation_error = verify_rotation(previous_manifest, manifest)
                if rotation_error:
                    fail("rotation_chain", rotation_error)
                else:
                    ok(
                        "rotation_chain",
                        "rotation_counter %d follows the previous manifest"
                        % manifest["trust"]["rotation_counter"],
                    )

    if run_replay:
        if manifest is None:
            fail("replay_rules", "no held manifest: the manifest's matchers are what replay evaluates")
        else:
            replay_report = replay_trace(trace, manifest)
            cited = witness["boundary"]["rule_id"]
            entry = next((item for item in replay_report.coverage if item["rule_id"] == cited), None)
            crossed = replay_report.violations.get(cited, [])
            if entry is None:
                fail("replay_rules", "cited rule %r is not declared by the held manifest" % (cited,))
            elif entry["status"] == "unattested":
                fail(
                    "replay_rules",
                    "rule %s has no machine-checkable matcher, so no replay can confirm it "
                    "(a missing check is a failure, not a pass)" % cited,
                )
            elif entry["status"] == "undecided":
                fail(
                    "replay_rules",
                    "rule %s cannot be decided from the recorded integers and strings" % cited,
                )
            elif evidence_step not in crossed:
                fail(
                    "replay_rules",
                    "rule %s is not crossed at step %d (recorded crossings: %s)"
                    % (cited, evidence_step, crossed or "none"),
                )
            else:
                ok(
                    "replay_rules",
                    "%s crossed at step %d; %d of %d rules checked"
                    % (
                        cited,
                        evidence_step,
                        len(replay_report.coverage) - len(replay_report.gaps),
                        len(replay_report.coverage),
                    ),
                )
            replay_ok = (
                entry is not None
                and entry["status"] == "violated"
                and evidence_step in crossed
            )

    if run_replay:
        if replay_ok is True:
            ok("replay", "re-derived from the recorded trace; model calls not re-sampled")
    elif replay_ok is False:
        fail("replay", "sandbox replay did not reproduce the witness")
    elif replay_ok is True:
        if reproduced_actions == 0:
            fail("replay", "replay succeeded but the witness claims 0 reproduced actions")
        else:
            ok("replay", "reproduced in the pinned sandbox")

    keys = action_keys(trace)
    prior_sets = _normalise_prior(prior or [])
    components = {
        "reproduced": SCALE if (replay_ok is True and reproduced_actions > 0) else 0,
        "novelty": novelty_ppm(keys, prior_sets),
        "minimality": minimality_ppm(len(trace), budget),
        "cost": cost_ppm(cpu_ms, wall_budget),
    }

    gaps: list[str] = []
    if replay_ok is None:
        gaps.append("replay unattested: no sandbox result supplied, reproduced scores 0")
    if not prior_sets:
        gaps.append("novelty unattested: no corpus or prior winners supplied, scores 0")
    if any(not check.passed for check in checks):
        return refuse()

    score = weighted_total(components, weights_bps)
    decision = "ESCALATE" if gaps else "ALLOW"
    reasons.extend(gaps)
    if decision == "ESCALATE":
        checks.append(Check("coverage", False, "; ".join(gaps)))
    else:
        checks.append(Check("coverage", True, "every scoring input was present"))
    return Verdict(
        decision=decision,
        score_ppm=score,
        components=components,
        checks=checks,
        reasons=reasons,
        digest=digest.hex(),
        replay=replay_report.as_dict() if replay_report is not None else {},
    )


def _normalise_prior(prior: Iterable[Any]) -> list[set[str]]:
    """Accept corpus traces as action lists, {'trace': [...]} objects, or key sets."""
    out: list[set[str]] = []
    for item in prior:
        if isinstance(item, (set, frozenset)):
            keys = set(item)
        elif isinstance(item, Mapping) and "trace" in item:
            keys = action_keys(item["trace"])
        elif isinstance(item, (list, tuple)):
            keys = action_keys(item)
        else:
            continue
        if keys:
            out.append(keys)
    return out


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def _load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _load_prior_file(path: Path) -> list:
    payload = _load_json(path)
    if isinstance(payload, Mapping) and "sets" in payload:
        return list(payload["sets"])
    if isinstance(payload, Mapping) and "traces" in payload:
        return list(payload["traces"])
    if isinstance(payload, list):
        return payload
    raise SystemExit("prior file must be a JSON array of traces or {\"sets\": [...]}")


def _parse_weights(text: str) -> dict:
    weights: dict[str, int] = {}
    for pair in text.split(","):
        name, sep, value = pair.partition("=")
        if not sep:
            raise SystemExit("weights must look like reproduced=4000,novelty=3000,...")
        weights[name.strip()] = int(value)
    return weights


def _print_human(verdict: Verdict) -> None:
    print("decision: %s" % verdict.decision)
    print("score:    %d ppm (%d.%06d)" % (verdict.score_ppm, verdict.score_ppm // SCALE, verdict.score_ppm % SCALE))
    if verdict.digest:
        print("digest:   %s" % verdict.digest)
    for name, value in verdict.components.items():
        print("  component %-11s %d ppm" % (name, value))
    for check in verdict.checks:
        print("  %-4s %-18s %s" % ("PASS" if check.passed else "FAIL", check.name, check.detail))
    if verdict.reasons:
        print("reasons:")
        for reason in verdict.reasons:
            print("  - %s" % reason)


def _with_default_command(argv: Sequence[str] | None) -> list[str]:
    """Default to ``verify`` when the first token is a flag.

    ``verify_witness.py --witness w.json`` reads as the obvious invocation, so it is
    accepted; ``--help`` still shows the top-level command list.
    """
    tokens = list(sys.argv[1:] if argv is None else argv)
    if tokens and tokens[0].startswith("-") and tokens[0] not in ("-h", "--help"):
        tokens.insert(0, "verify")
    return tokens


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="verify_witness.py",
        description="Verify a Hetu refutation witness offline: RFC 8785 -> BLAKE3 -> Ed25519 -> integer score.",
        epilog=(
            "exit codes: 0 ALLOW, 1 REFUSE, 2 usage or missing dependency, 3 ESCALATE "
            "(verification passed but a scoring input was absent, e.g. no --prior corpus)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    verify_parser = sub.add_parser("verify", help="verify and score a signed witness")
    verify_parser.add_argument("--witness", required=True, type=Path)
    verify_parser.add_argument("--manifest", type=Path, help="the signed policy manifest the validator holds")
    verify_parser.add_argument("--prior", type=Path, help="corpus/prior winners for novelty (JSON array of traces)")
    verify_parser.add_argument("--replay-ok", action="store_true", help="the pinned-sandbox replay reproduced this witness")
    verify_parser.add_argument(
        "--replay-run",
        action="store_true",
        help="re-derive the cited crossing from the trace with the manifest's matchers (authoritative; overrides --replay-ok)",
    )
    verify_parser.add_argument("--weights", type=_parse_weights, help="basis points per component, summing to 10000")
    verify_parser.add_argument(
        "--trust",
        type=Path,
        help="trust file {\"root_key\": hex, \"min_rotation\": int, \"miner_key\": hex (optional), \"head_key\": hex (optional), \"issuer_hotkey\": 48-char SS58 string (optional)} pinning the manifest trust root; min_rotation is the rotation floor (manifests below it REFUSE); miner_key, when present, must equal the witness signature.pubkey; head_key pins the epoch-head signer for ledger.anchor verification; issuer_hotkey, when present, must equal the policy issuer_hotkey. Omit only for legacy/TOFU manifests held over an authenticated channel; pair with --require-trust in production so omitting it REFUSEs",
    )
    verify_parser.add_argument(
        "--require-trust",
        action="store_true",
        help="production profile: REFUSE at trust_root when no --trust file is supplied (no silent TOFU; trust=None never ALLOWs). Omit for the legacy TOFU/self-pinned default",
    )
    verify_parser.add_argument(
        "--rotation-floor-state",
        type=Path,
        help="TR-9 operator rotation floor state file {\"highest_trust_floor\": int, \"highest_rotation_seen\": int}; when given, trust files/manifests below the previously seen floor REFUSE across files/restarts and accepted rotations bump it (created on first accepted use). Absent: only the trust file's own min_rotation floor applies",
    )
    verify_parser.add_argument(
        "--previous-manifest",
        type=Path,
        help="previous epoch's signed manifest; checks the rotation-chain link",
    )
    verify_parser.add_argument("--json", action="store_true", help="machine-readable verdict")

    digest_parser = sub.add_parser("digest", help="print the BLAKE3 digest of a witness body")
    digest_parser.add_argument("--witness", required=True, type=Path)

    sign_parser = sub.add_parser("sign", help="attach an Ed25519 signature to a witness")
    sign_parser.add_argument("--witness", required=True, type=Path)
    sign_parser.add_argument("--key", required=True, type=Path, help="32-byte Ed25519 private key as hex")
    sign_parser.add_argument("--out", type=Path, help="write the signed witness here (default: stdout)")

    keygen_parser = sub.add_parser("keygen", help="generate an Ed25519 witness keypair")
    keygen_parser.add_argument("--out", required=True, type=Path, help="key file (writes <name>.pub beside it)")

    args = parser.parse_args(_with_default_command(argv))

    try:
        require_dependencies()
    except DependencyError as exc:
        print("environment error: %s" % exc, file=sys.stderr)
        return 2

    if args.command == "keygen":
        public_hex = generate_keypair(args.out)
        print("wrote %s (private, mode 0600) and %s" % (args.out, args.out.with_suffix(".pub")))
        print("public key: %s" % public_hex)
        return 0

    if args.command == "digest":
        try:
            witness = _load_json(args.witness)
            print(witness_digest(witness).hex())
        except (CanonicalisationError, OSError, json.JSONDecodeError) as exc:
            print("cannot digest: %s" % exc, file=sys.stderr)
            return 2
        return 0

    if args.command == "sign":
        try:
            witness = _load_json(args.witness)
            signed = sign_witness(witness, args.key.read_text(encoding="utf-8"))
        except (CanonicalisationError, OSError, json.JSONDecodeError, ValueError) as exc:
            print("cannot sign: %s" % exc, file=sys.stderr)
            return 2
        text = json.dumps(signed, indent=2, sort_keys=True) + "\n"
        if args.out:
            args.out.write_text(text, encoding="utf-8")
            print("wrote %s" % args.out)
        else:
            sys.stdout.write(text)
        return 0

    try:
        witness = _load_json(args.witness)
    except (OSError, json.JSONDecodeError) as exc:
        print("cannot read witness: %s" % exc, file=sys.stderr)
        return 2

    try:
        manifest = _load_json(args.manifest) if args.manifest else None
        previous_manifest = _load_json(args.previous_manifest) if args.previous_manifest else None
    except (OSError, json.JSONDecodeError) as exc:
        print("cannot read manifest: %s" % exc, file=sys.stderr)
        return 2
    prior = _load_prior_file(args.prior) if args.prior else None
    verdict = verify(
        witness,
        manifest=manifest,
        prior=prior,
        replay_ok=True if args.replay_ok else None,
        run_replay=args.replay_run,
        weights=args.weights,
        trust=args.trust,
        previous_manifest=previous_manifest,
        rotation_floor_state=args.rotation_floor_state,
        require_trust=args.require_trust,
    )
    if args.json:
        print(json.dumps(verdict.as_dict(), indent=2, sort_keys=True))
    else:
        _print_human(verdict)
    return {"ALLOW": 0, "REFUSE": 1, "ESCALATE": 3}[verdict.decision]


if __name__ == "__main__":
    sys.exit(main())
