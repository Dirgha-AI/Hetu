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
# TR-7 rotation ceremony records (design ss1-ss2)
# --------------------------------------------------------------------------- #
#
# Salik decision defaults implemented here (design ss8; Salik may override):
# * Q1(b): a single standby recovery root (``recovery_root_key`` pin),
#   second-steward custody -- not FROST in v1.
# * Q2(a): head-signer co-signature is mandatory whenever ``head_key``
#   is pinned (genesis excepted: no sealed head may exist yet);
#   otherwise head-witness signatures are optional audit data.
# * Q4(a): legacy single-root deployments stay labelled
#   "not authenticated" until the Tier-A genesis pin is adopted; no
#   deadline is enforced in code in v1.

CEREMONY_SPEC_VERSION = "hetu-rotation-ceremony/1"
CEREMONY_KINDS = ("genesis", "rotation", "recovery")
CEREMONY_REASONS = (
    "genesis",
    "scheduled-rotation",
    "operator-change",
    "key-compromise-suspected",
    "key-compromise-confirmed",
    "key-loss",
)
CEREMONY_RECOVERY_REASONS = (
    "key-compromise-suspected",
    "key-compromise-confirmed",
    "key-loss",
)
CEREMONY_ROLES = (
    "old_root",
    "new_root",
    "recovery_root",
    "head_witness",
    "steward_witness",
)


def ceremony_digest(record: Mapping[str, Any]) -> bytes:
    """BLAKE3-256 over the canonical ceremony body with ``signatures`` removed.

    Mirrors ``witness_digest`` (:194-197) generalised to a multi-signature
    member: every signer signs the same 32 digest bytes regardless of
    signing order (design ss1.2).
    """
    body = {k: v for k, v in record.items() if k != "signatures"}
    return _blake3().blake3(canonicalise(body)).digest()


def sign_ceremony(
    record: Mapping[str, Any],
    signers: Iterable[tuple[str, str]],
) -> dict:
    """Return a copy of ``record`` with a ``signatures`` array attached.

    ``signers`` is an iterable of ``(role, private_key_hex)`` pairs with
    ``role`` in ``CEREMONY_ROLES``. Each signature signs the same
    ``ceremony_digest`` bytes, mirroring ``sign_witness`` (:250-251).
    This is the small mint-side builder the design calls for (ss3.2/ss6);
    ceremony *verification* below does not trust anything the builder
    emits -- it recomputes the digest and verifies every signature
    under pinned or chain-derived bytes.
    """
    crypto = _crypto()
    body = {k: v for k, v in record.items() if k != "signatures"}
    digest = ceremony_digest(body)
    signatures = []
    for role, private_key_hex in signers:
        if role not in CEREMONY_ROLES:
            raise ValueError("unknown ceremony signature role %r" % (role,))
        private = crypto["Ed25519PrivateKey"].from_private_bytes(
            bytes.fromhex(private_key_hex.strip())
        )
        public_hex = (
            private.public_key()
            .public_bytes(
                crypto["serialization"].Encoding.Raw,
                crypto["serialization"].PublicFormat.Raw,
            )
            .hex()
        )
        signatures.append(
            {
                "role": role,
                "pubkey": public_hex,
                "alg": "ed25519",
                "hash": "blake3",
                "canonicalisation": "RFC8785",
                "sig": private.sign(digest).hex(),
                "ceremony_digest": digest.hex(),
            }
        )
    signed = dict(body)
    signed["signatures"] = signatures
    return signed


def genesis_ceremony_record(
    manifest: Mapping[str, Any],
    *,
    genesis_private_hex: str,
    steward_private_hexes: Iterable[str] = (),
    issued_at: int,
    reason_detail: str | None = None,
    head_private_hex: str | None = None,
    witnessed_head_digest: str | None = None,
) -> dict:
    """Build and sign the genesis ceremony record for a counter-0 manifest.

    Minimal mint-side helper (design ss4): binds the genesis manifest
    digest, root key and trust window; signed by the genesis root
    (``new_root``) plus each steward (``steward_witness``), and by the
    head-signer only when ``head_private_hex`` is given (which then
    requires ``witnessed_head_digest``). Production genesis runs remain
    an operator ceremony -- per-operator self-keygen, out-of-band
    fingerprint exchange (design ss4.1-ss4.2) -- this helper only
    constructs and signs the record bytes.
    """
    trust_block = manifest.get("trust") if isinstance(manifest, Mapping) else None
    if not isinstance(trust_block, Mapping):
        raise ValueError("genesis ceremony needs a manifest with a trust block")
    if trust_block.get("rotation_counter") != 0 or trust_block.get("previous_manifest_digest") is not None:
        raise ValueError("genesis ceremony needs a counter-0 manifest with no previous digest")
    if public_key_hex(genesis_private_hex) != trust_block.get("root_key"):
        raise ValueError("genesis private key does not derive the manifest root_key")
    if (head_private_hex is None) != (witnessed_head_digest is None):
        raise ValueError(
            "head-witness signature and witnessed_head_digest must be given together")
    signers: list[tuple[str, str]] = [("new_root", genesis_private_hex)]
    signers.extend(("steward_witness", key) for key in steward_private_hexes)
    if head_private_hex is not None:
        signers.append(("head_witness", head_private_hex))
    body: dict[str, Any] = {
        "spec_version": CEREMONY_SPEC_VERSION,
        "kind": "genesis",
        "policy_id": manifest["policy_id"],
        "manifest_rotation_counter": 0,
        "previous_record_digest": None,
        "previous_manifest_digest": None,
        "current_manifest_digest": witness_digest(manifest).hex(),
        "old_root_key": None,
        "new_root_key": trust_block["root_key"],
        "valid_from_epoch": trust_block["valid_from_epoch"],
        "valid_until_epoch": trust_block["valid_until_epoch"],
        "effective_epoch": trust_block["valid_from_epoch"],
        "issued_at": issued_at,
        "reason": "genesis",
    }
    if reason_detail is not None:
        body["reason_detail"] = reason_detail
    if witnessed_head_digest is not None:
        body["witnessed_head_digest"] = witnessed_head_digest
    return sign_ceremony(body, signers)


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
    # Optional TR-7 v2 ceremony pins (design ss3.1): absent (or null)
    # preserves the legacy behaviour exactly; present-but-malformed
    # fails closed here instead of degrading to that legacy path.
    # ``genesis_root_key`` present puts the deployment in Tier A
    # (authenticated rotation required); absent is the legacy tier.
    trust_version = payload.get("trust_version")
    if trust_version is not None:
        if (
            not isinstance(trust_version, int)
            or isinstance(trust_version, bool)
            or trust_version not in (1, 2)
        ):
            return None, "trust file trust_version must be 1 or 2"
        trust["trust_version"] = trust_version
    for name in (
        "genesis_root_key",
        "genesis_ceremony_digest",
        "recovery_root_key",
        "ceremony_tip_digest",
    ):
        value = payload.get(name)
        if value is not None:
            if not _is_hex64(value):
                return None, "trust file %s must be 64 lowercase hex digits" % name
            trust[name] = value
    steward_keys = payload.get("steward_keys")
    if steward_keys is not None:
        if not isinstance(steward_keys, list) or any(
            not _is_hex64(key) for key in steward_keys
        ):
            return None, "trust file steward_keys must be an array of 64 lowercase hex keys"
        if len(set(steward_keys)) != len(steward_keys):
            return None, "trust file steward_keys must not contain duplicates"
        trust["steward_keys"] = list(steward_keys)
    recovery = trust.get("recovery_root_key")
    if recovery is not None:
        # Q1(b) default: a standby equal to the current root (or to the
        # genesis root) is a confused deputy, not a recovery path.
        if recovery == root_key:
            return None, "trust file recovery_root_key must differ from root_key"
        if recovery == trust.get("genesis_root_key"):
            return None, "trust file recovery_root_key must differ from genesis_root_key"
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


def _bumped_floor_state(
    floor_state: Mapping[str, int], trust: Mapping[str, Any], rotation_counter: int
) -> dict[str, int]:
    return {
        "highest_trust_floor": max(floor_state["highest_trust_floor"], trust["min_rotation"]),
        "highest_rotation_seen": max(
            floor_state["highest_rotation_seen"], rotation_counter
        ),
    }


def _persist_deferred_floor_bump(
    manifest: Mapping[str, Any],
    trust: Mapping[str, Any],
    rotation_floor_state: str | Path,
) -> str | None:
    """Persist the TR-9 bump deferred by ``verify`` for TR-7 (design ss2.1.5).

    Re-reads the state file rather than trusting the copy loaded during
    ``verify_trust_root``, so a state that became malformed in between
    refuses fail-closed instead of being overwritten.
    """
    floor_state, error = _read_rotation_floor_state(rotation_floor_state)
    if error:
        return error
    assert floor_state is not None
    block = manifest.get("trust") if isinstance(manifest, Mapping) else None
    if not isinstance(block, Mapping):
        return "rotation floor state cannot be updated: manifest declares no trust block"
    bumped = _bumped_floor_state(floor_state, trust, block["rotation_counter"])
    return _write_rotation_floor_state(rotation_floor_state, bumped)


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
    defer_floor_bump: bool = False,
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

    TR-7 v2 pins (all optional, additive): ``genesis_root_key`` puts the
    deployment in Tier A -- ``verify`` then requires the validator-held
    rotation-ceremony chain (see ``verify_rotation_ceremony``);
    ``genesis_ceremony_digest`` / ``ceremony_tip_digest`` pin record
    digests; ``recovery_root_key`` pins the Q1(b) single standby
    recovery root (must differ from ``root_key``/``genesis_root_key``;
    absent means recovery records refuse); ``steward_keys`` pins
    genesis steward witnesses; ``trust_version`` must be 1 or 2 when
    present. Present-but-malformed refuses here, fail-closed; absent
    preserves the legacy behaviour exactly.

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
    if (
        floor_state is not None
        and rotation_floor_state is not None
        and not defer_floor_bump
    ):
        # Accepted rotation at this stage: bump the monotonic floor.
        # (A later cascade stage may still refuse the witness; the
        # authentic rotation counter is remembered regardless, so a
        # rollback below it cannot become acceptable by retrying.)
        # ``defer_floor_bump`` (TR-7, design ss2.1.5) suppresses this
        # write when a rotation ceremony is required: ``verify`` then
        # persists the bump only after ``rotation_ceremony`` passes,
        # so a forged-ceremony presentation cannot DoS the lineage by
        # permanently bumping ``highest_rotation_seen``.
        bumped = _bumped_floor_state(floor_state, trust, block["rotation_counter"])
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


# --------------------------------------------------------------------------- #
# TR-7 rotation ceremony verification (design ss1-ss3)
# --------------------------------------------------------------------------- #
#
# Tiers (design ss2.4): A genesis-pinned (``genesis_root_key`` in the
# trust file) requires the full walk below; B link-local verifies a
# single root-change link against the presented previous manifest when
# ceremonies are presented; legacy (no genesis pin, no root change
# asserted) runs no ceremony check and is labelled "not authenticated"
# exactly as in ss2.4/ss3.3; TOFU (no trust file) can run no walk.

_CEREMONY_REQUIRED_FIELDS = {
    "spec_version",
    "kind",
    "policy_id",
    "manifest_rotation_counter",
    "previous_record_digest",
    "previous_manifest_digest",
    "current_manifest_digest",
    "old_root_key",
    "new_root_key",
    "valid_from_epoch",
    "valid_until_epoch",
    "effective_epoch",
    "issued_at",
    "reason",
    "signatures",
}
_CEREMONY_OPTIONAL_FIELDS = {"reason_detail", "witnessed_head_digest"}
_CEREMONY_SIG_FIELDS = {
    "role",
    "pubkey",
    "alg",
    "hash",
    "canonicalisation",
    "sig",
    "ceremony_digest",
}
_CEREMONY_SINGLETON_ROLES = ("old_root", "new_root", "recovery_root", "head_witness")
LEGACY_CEREMONY_DETAIL = "legacy single-root (no genesis pin; rotation not authenticated)"
TOFU_CEREMONY_DETAIL = "TOFU (no external trust file supplied; rotation not authenticated)"


def _is_hex128(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 128 and set(value) <= _HEX64


def _normalise_rotation_ceremonies(
    ceremonies: Any,
) -> tuple[list[Mapping[str, Any]] | None, str | None]:
    """Normalise the ``rotation_ceremonies`` argument to a record list.

    Accepts a sequence of records, a single record mapping, or a path
    to a JSON array file (the CLI loads the file itself so a missing
    file is a usage error there; here an unreadable path refuses).
    ``None`` means absent, which Tier A treats as required-but-missing.
    """
    if ceremonies is None:
        return None, None
    if isinstance(ceremonies, Mapping):
        return [ceremonies], None
    if isinstance(ceremonies, (str, Path)):
        try:
            payload = _load_json(Path(ceremonies))
        except (OSError, json.JSONDecodeError) as exc:
            return None, "ceremony file cannot be read: %s" % exc
        if not isinstance(payload, list):
            return None, "ceremony file must be a JSON array of records"
        return list(payload), None
    if isinstance(ceremonies, (list, tuple)):
        return list(ceremonies), None
    return None, "rotation ceremonies must be a list of records or a file path"


def _ceremony_record_error(record: Any, index: int) -> str | None:
    """Closed-shape validation of one ceremony record (design ss1.1/ss2.2)."""
    prefix = "record %d" % index
    if not isinstance(record, Mapping):
        return "%s: ceremony record must be a JSON object" % prefix
    keys = set(record.keys())
    unknown = keys - _CEREMONY_REQUIRED_FIELDS - _CEREMONY_OPTIONAL_FIELDS
    if unknown:
        return "%s: unknown field(s) %s (ceremony records are closed)" % (
            prefix, ", ".join(sorted(str(k) for k in unknown)))
    missing = _CEREMONY_REQUIRED_FIELDS - keys
    if missing:
        return "%s: missing field(s) %s" % (prefix, ", ".join(sorted(missing)))
    if record.get("spec_version") != CEREMONY_SPEC_VERSION:
        return "%s: spec_version must be %s" % (prefix, CEREMONY_SPEC_VERSION)
    if record.get("kind") not in CEREMONY_KINDS:
        return "%s: kind %r is not one of %s" % (prefix, record.get("kind"), CEREMONY_KINDS)
    if record.get("reason") not in CEREMONY_REASONS:
        return "%s: reason %r is not a recognised ceremony reason" % (
            prefix, record.get("reason"))
    policy_id = record.get("policy_id")
    if not isinstance(policy_id, str) or not 1 <= len(policy_id) <= 128:
        return "%s: policy_id must be a string of 1-128 characters" % prefix
    ints: dict[str, int] = {}
    for name in (
        "manifest_rotation_counter",
        "valid_from_epoch",
        "valid_until_epoch",
        "effective_epoch",
        "issued_at",
    ):
        value = record.get(name)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            return "%s: %s must be a non-negative integer" % (prefix, name)
        ints[name] = value
    if ints["valid_from_epoch"] > ints["valid_until_epoch"]:
        return "%s: epoch window is inverted: valid_from_epoch %d > valid_until_epoch %d" % (
            prefix, ints["valid_from_epoch"], ints["valid_until_epoch"])
    if ints["effective_epoch"] != ints["valid_from_epoch"]:
        return "%s: effective_epoch must equal valid_from_epoch" % prefix
    if "reason_detail" in record:
        detail = record.get("reason_detail")
        if not isinstance(detail, str) or len(detail) > 512:
            return "%s: reason_detail must be a string of at most 512 characters" % prefix
    witnessed = record.get("witnessed_head_digest")
    if witnessed is not None and not _is_hex64(witnessed):
        return "%s: witnessed_head_digest must be 64 lowercase hex digits or null" % prefix
    for name in ("previous_record_digest", "previous_manifest_digest", "old_root_key"):
        value = record.get(name)
        if value is not None and not _is_hex64(value):
            return "%s: %s must be 64 lowercase hex digits or null" % (prefix, name)
    if not _is_hex64(record.get("current_manifest_digest")):
        return "%s: current_manifest_digest must be 64 lowercase hex digits" % prefix
    if not _is_hex64(record.get("new_root_key")):
        return "%s: new_root_key must be 64 lowercase hex digits" % prefix
    signatures = record.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        return "%s: signatures must be a non-empty array" % prefix
    seen: set[tuple[Any, Any]] = set()
    role_counts: dict[str, int] = {}
    for sig in signatures:
        if not isinstance(sig, Mapping) or set(sig.keys()) != _CEREMONY_SIG_FIELDS:
            return (
                "%s: each signature must be an object with exactly %s"
                % (prefix, ", ".join(sorted(_CEREMONY_SIG_FIELDS)))
            )
        if sig.get("role") not in CEREMONY_ROLES:
            return "%s: signature role %r is not recognised" % (prefix, sig.get("role"))
        if not _is_hex64(sig.get("pubkey")):
            return "%s: %s signature.pubkey must be 64 lowercase hex digits" % (
                prefix, sig.get("role"))
        if sig.get("alg") != "ed25519" or sig.get("hash") != "blake3" \
                or sig.get("canonicalisation") != "RFC8785":
            return "%s: %s signature must use ed25519/blake3/RFC8785" % (
                prefix, sig.get("role"))
        if not _is_hex128(sig.get("sig")):
            return "%s: %s signature.sig must be 128 lowercase hex digits" % (
                prefix, sig.get("role"))
        if not _is_hex64(sig.get("ceremony_digest")):
            return "%s: %s signature.ceremony_digest must be 64 lowercase hex digits" % (
                prefix, sig.get("role"))
        pair = (sig.get("role"), sig.get("pubkey"))
        if pair in seen:
            return "%s: duplicate %s signature for pubkey %s" % (
                prefix, sig.get("role"), sig.get("pubkey"))
        seen.add(pair)
        role_counts[sig.get("role")] = role_counts.get(sig.get("role"), 0) + 1
    for role in _CEREMONY_SINGLETON_ROLES:
        if role_counts.get(role, 0) > 1:
            return "%s: duplicate %s signatures (role is a singleton)" % (prefix, role)
    try:
        ceremony_digest(record)
    except CanonicalisationError as exc:
        return "%s: record cannot be canonicalised: %s" % (prefix, exc)
    return None


def _ceremony_sigs(record: Mapping[str, Any], role: str) -> list[Mapping[str, Any]]:
    return [
        sig for sig in record.get("signatures", [])
        if isinstance(sig, Mapping) and sig.get("role") == role
    ]


def _ceremony_signature_error(
    record: Mapping[str, Any],
    index: int,
    role: str,
    sig: Mapping[str, Any],
    expected_pubkey: str,
    expected_label: str,
) -> str | None:
    """Verify one signature under pinned/chain-derived bytes; hint must match."""
    prefix = "record %d: %s signature" % (index, role)
    if sig.get("pubkey") != expected_pubkey:
        return (
            "%s.pubkey %s is not the expected %s %s "
            "(embedded hint is not trusted)"
            % (prefix, sig.get("pubkey"), expected_label, expected_pubkey)
        )
    try:
        digest = ceremony_digest(record)
    except CanonicalisationError as exc:
        return "%s cannot be canonicalised: %s" % (prefix, exc)
    if sig.get("ceremony_digest") != digest.hex():
        return (
            "%s.ceremony_digest %s != recomputed %s (record bytes differ: tampered)"
            % (prefix, sig.get("ceremony_digest"), digest.hex())
        )
    crypto = _crypto()
    try:
        public_key = crypto["Ed25519PublicKey"].from_public_bytes(
            bytes.fromhex(expected_pubkey))
        public_key.verify(bytes.fromhex(sig["sig"]), digest)
    except crypto["InvalidSignature"]:
        return "%s does not verify under the %s bytes" % (prefix, expected_label)
    except (ValueError, KeyError) as exc:
        return "%s is malformed under the %s bytes: %s" % (prefix, expected_label, exc)
    return None


def _required_role_signature(
    record: Mapping[str, Any], index: int, role: str, expected_pubkey: str,
    expected_label: str,
) -> str | None:
    sigs = _ceremony_sigs(record, role)
    if not sigs:
        return "record %d: %s signature is required but absent" % (index, role)
    return _ceremony_signature_error(record, index, role, sigs[0], expected_pubkey, expected_label)


def _steward_signature_error(
    record: Mapping[str, Any], index: int, trust: Mapping[str, Any], *, required: bool
) -> str | None:
    """Steward witnesses (design ss2.2 step 1, ss8 Q2 posture).

    Pinned set present: every steward sig must name a pinned key and
    verify under it. Pin absent: steward sigs are audit-only -- they
    must still verify under their own hint (possession proof), and the
    pass detail in ``verify`` says "unpinned steward" so witnessed
    genesis is never silently claimed.
    """
    sigs = _ceremony_sigs(record, "steward_witness")
    if required and not sigs:
        return "record %d: steward_witness signature is required but absent" % index
    pinned = trust.get("steward_keys") if "steward_keys" in trust else None
    for sig in sigs:
        if pinned is not None and sig.get("pubkey") not in pinned:
            return (
                "record %d: steward_witness signature.pubkey %s is not a pinned "
                "steward key (embedded hint is not trusted)"
                % (index, sig.get("pubkey"))
            )
        error = _ceremony_signature_error(
            record, index, "steward_witness", sig, sig["pubkey"],
            "pinned steward key" if pinned is not None else "steward key (hint)",
        )
        if error:
            return error
    return None


def _head_witness_error(
    record: Mapping[str, Any], index: int, trust: Mapping[str, Any], *, required: bool
) -> str | None:
    """Head-witness co-signature (Q2(a) default: mandatory when pinned).

    ``required`` is set by the caller for non-genesis records when the
    trust file pins ``head_key``. A present head signature must verify
    under the pin bytes (hint must equal the pin); unpinned, it
    verifies under its hint as audit data. ``witnessed_head_digest``
    is required exactly when a head signature is present (ss1.1).
    """
    sigs = _ceremony_sigs(record, "head_witness")
    witnessed = record.get("witnessed_head_digest")
    if required and not sigs:
        return (
            "record %d: head_witness signature is required when head_key is pinned "
            "but absent" % index
        )
    if sigs:
        pinned = trust.get("head_key")
        expected = pinned if pinned is not None else sigs[0]["pubkey"]
        label = "pinned head key" if pinned is not None else "head-witness key (hint)"
        error = _ceremony_signature_error(
            record, index, "head_witness", sigs[0], expected, label)
        if error:
            return error
        if not _is_hex64(witnessed):
            return (
                "record %d: witnessed_head_digest must be a hex64 digest when a "
                "head_witness signature is present" % index
            )
    elif _is_hex64(witnessed):
        return (
            "record %d: witnessed_head_digest is present without a head_witness "
            "signature" % index
        )
    return None


def _ceremony_kind_signature_error(
    record: Mapping[str, Any],
    index: int,
    trust: Mapping[str, Any],
    *,
    old_root_expected: str | None,
    is_genesis: bool,
) -> str | None:
    """Per-kind required/absent roles and signature checks (design ss1.3)."""
    kind = record["kind"]
    prefix = "record %d" % index
    head_required = (not is_genesis) and "head_key" in trust
    if is_genesis:
        if record.get("reason") != "genesis":
            return "%s: genesis record reason must be 'genesis'" % prefix
        if _ceremony_sigs(record, "old_root"):
            return "%s: old_root signature must be absent on the genesis record" % prefix
        if _ceremony_sigs(record, "recovery_root"):
            return "%s: recovery_root signature must be absent on the genesis record" % prefix
        return _required_role_signature(
            record, index, "new_root", record["new_root_key"], "new root key")
    # Non-genesis kinds share linkage-side null checks here; the caller
    # has already checked old==previous new_root_key.
    if record.get("old_root_key") is None:
        return "%s: old_root_key must name the previous root outside genesis" % prefix
    if record.get("previous_manifest_digest") is None:
        return "%s: previous_manifest_digest must not be null outside genesis" % prefix
    if record.get("new_root_key") == record.get("old_root_key"):
        return "%s: new_root_key must differ from old_root_key on a root change" % prefix
    if kind == "rotation":
        if record.get("reason") == "genesis":
            return "%s: rotation record reason must not be 'genesis'" % prefix
        if _ceremony_sigs(record, "recovery_root"):
            return (
                "%s: recovery_root signature must be absent on a rotation record "
                "(use kind recovery for the standby path)" % prefix
            )
        assert old_root_expected is not None
        error = _required_role_signature(
            record, index, "old_root", old_root_expected, "previous root key")
        if error:
            return error
        error = _required_role_signature(
            record, index, "new_root", record["new_root_key"], "new root key")
        if error:
            return error
    elif kind == "recovery":
        if record.get("reason") not in CEREMONY_RECOVERY_REASONS:
            return (
                "%s: recovery record reason must be one of %s"
                % (prefix, ", ".join(CEREMONY_RECOVERY_REASONS))
            )
        if _ceremony_sigs(record, "old_root"):
            return (
                "%s: old_root signature must be absent on a recovery record "
                "(ambiguous authority: recovery needs no old-root signature)" % prefix
            )
        recovery_pin = trust.get("recovery_root_key")
        if recovery_pin is None:
            return (
                "%s: recovery record refuses categorically: no recovery_root_key "
                "pin in the trust file (pre-pinned standby required, design ss5.2)" % prefix
            )
        if recovery_pin == record.get("old_root_key"):
            return "%s: recovery_root_key pin must differ from old_root_key" % prefix
        if recovery_pin == record.get("new_root_key"):
            return "%s: recovery_root_key pin must differ from new_root_key" % prefix
        error = _required_role_signature(
            record, index, "recovery_root", recovery_pin, "pinned recovery root key")
        if error:
            return error
        error = _required_role_signature(
            record, index, "new_root", record["new_root_key"], "new root key")
        if error:
            return error
    else:  # pragma: no cover - structural check already restricts kinds
        return "%s: kind %r is not valid here" % (prefix, kind)
    error = _steward_signature_error(record, index, trust, required=False)
    if error:
        return error
    return _head_witness_error(record, index, trust, required=head_required)


def _ceremony_chain_error(
    manifest: Mapping[str, Any],
    records: Sequence[Mapping[str, Any]],
    trust: Mapping[str, Any],
    effective_floor: int,
) -> str | None:
    """Tier-A walk, genesis -> current (design ss2.2 steps 1-6).

    Signatures are verified under pinned/chain-derived bytes at every
    step; the floor is re-checked only after signatures (step 4), so a
    correctly-signed but below-floor presentation refuses naming the
    floor while a forged one refuses naming the signature first.
    """
    if not isinstance(manifest, Mapping) or "trust" not in manifest:
        return "manifest declares no trust block; cannot bind a ceremony chain to it"
    block_error = _trust_block_error(manifest)
    if block_error:
        return "manifest trust block is inconsistent: %s" % block_error
    block = manifest["trust"]
    if trust.get("genesis_root_key") is None:
        return (
            "ceremony chain verification requires a genesis_root_key pin "
            "(legacy tier: rotation not authenticated)"
        )
    if not records:
        return (
            "genesis-pinned trust file: ceremony records are required but none "
            "were presented (rotation_ceremony)"
        )
    for index, record in enumerate(records):
        error = _ceremony_record_error(record, index)
        if error:
            return error
    genesis = records[0]
    if genesis["kind"] != "genesis":
        return "record 0: first ceremony record must be genesis, got %r" % genesis["kind"]
    if genesis["manifest_rotation_counter"] != 0:
        return "record 0: genesis manifest_rotation_counter must be 0"
    if genesis["previous_record_digest"] is not None:
        return "record 0: genesis previous_record_digest must be null"
    if genesis["previous_manifest_digest"] is not None:
        return "record 0: genesis previous_manifest_digest must be null"
    if genesis["old_root_key"] is not None:
        return "record 0: genesis old_root_key must be null"
    if genesis["new_root_key"] != trust["genesis_root_key"]:
        return (
            "record 0: new_root_key %s is not the genesis_root_key pin %s"
            % (genesis["new_root_key"], trust["genesis_root_key"])
        )
    try:
        genesis_digest = ceremony_digest(genesis).hex()
    except CanonicalisationError as exc:
        return "record 0: cannot be canonicalised: %s" % exc
    pinned_genesis_digest = trust.get("genesis_ceremony_digest")
    if pinned_genesis_digest is not None and genesis_digest != pinned_genesis_digest:
        return (
            "record 0: genesis ceremony digest %s is not the pinned "
            "genesis_ceremony_digest %s" % (genesis_digest, pinned_genesis_digest)
        )
    error = _ceremony_kind_signature_error(genesis, 0, trust, old_root_expected=None, is_genesis=True)
    if error:
        return error
    error = _steward_signature_error(genesis, 0, trust, required=True)
    if error:
        return error
    error = _head_witness_error(genesis, 0, trust, required=False)
    if error:
        return error
    for index in range(1, len(records)):
        record = records[index]
        previous = records[index - 1]
        prefix = "record %d" % index
        if record["kind"] == "genesis":
            return "%s: genesis record is only valid as record 0" % prefix
        try:
            previous_digest = ceremony_digest(previous).hex()
        except CanonicalisationError as exc:
            return "%s: previous record cannot be canonicalised: %s" % (prefix, exc)
        if record["previous_record_digest"] != previous_digest:
            return (
                "%s: previous_record_digest %r does not match the previous record "
                "digest %s (skipped generation or reordered chain)"
                % (prefix, record["previous_record_digest"], previous_digest)
            )
        if record["old_root_key"] != previous["new_root_key"]:
            return (
                "%s: old_root_key %s does not match the previous record new_root_key %s"
                % (prefix, record["old_root_key"], previous["new_root_key"])
            )
        if record["policy_id"] != previous["policy_id"]:
            return "%s: policy_id must stay constant along the ceremony chain" % prefix
        if record["manifest_rotation_counter"] <= previous["manifest_rotation_counter"]:
            return (
                "%s: manifest_rotation_counter must strictly increase along the "
                "chain (previous %d, this %d)"
                % (prefix, previous["manifest_rotation_counter"],
                   record["manifest_rotation_counter"])
            )
        if record["valid_from_epoch"] <= previous["valid_until_epoch"]:
            return (
                "%s: epoch windows overlap / window not disjoint: valid_from_epoch "
                "%d <= previous valid_until_epoch %d"
                % (prefix, record["valid_from_epoch"], previous["valid_until_epoch"])
            )
        if record["issued_at"] < previous["issued_at"]:
            return "%s: issued_at goes backwards along the chain" % prefix
        error = _ceremony_kind_signature_error(
            record, index, trust,
            old_root_expected=previous["new_root_key"], is_genesis=False)
        if error:
            return error
    last = records[-1]
    # Step 4: floor, after signatures.
    if block["rotation_counter"] < effective_floor:
        return (
            "manifest.trust.rotation_counter %d is below the trust floor %d "
            "(below-floor ceremony refuses even when correctly signed)"
            % (block["rotation_counter"], effective_floor)
        )
    if last["manifest_rotation_counter"] > block["rotation_counter"]:
        return (
            "record %d: manifest_rotation_counter %d is ahead of the held manifest "
            "rotation_counter %d (a ceremony from the future cannot authorise a "
            "past manifest)"
            % (len(records) - 1, last["manifest_rotation_counter"], block["rotation_counter"])
        )
    # Step 5: final binding.
    if last["new_root_key"] != block["root_key"]:
        return (
            "record %d: new_root_key %s is not the held manifest trust root_key %s "
            "(chain does not terminate at the pinned current root)"
            % (len(records) - 1, last["new_root_key"], block["root_key"])
        )
    if last["new_root_key"] != trust["root_key"]:
        return (
            "record %d: new_root_key %s is not the trust-file pinned root_key %s"
            % (len(records) - 1, last["new_root_key"], trust["root_key"])
        )
    if last["policy_id"] != manifest.get("policy_id"):
        return (
            "record %d: policy_id %r does not match the held manifest policy_id %r"
            % (len(records) - 1, last["policy_id"], manifest.get("policy_id"))
        )
    if last["manifest_rotation_counter"] == block["rotation_counter"]:
        try:
            held_digest = witness_digest(manifest).hex()
        except CanonicalisationError as exc:
            return "held manifest cannot be canonicalised: %s" % exc
        if last["current_manifest_digest"] != held_digest:
            return (
                "record %d: current_manifest_digest %s is not the held manifest "
                "digest %s (transplanted ceremony)"
                % (len(records) - 1, last["current_manifest_digest"], held_digest)
            )
        if last["previous_manifest_digest"] != block["previous_manifest_digest"]:
            return (
                "record %d: previous_manifest_digest does not match the held "
                "manifest trust block" % (len(records) - 1,)
            )
        if (
            last["valid_from_epoch"] != block["valid_from_epoch"]
            or last["valid_until_epoch"] != block["valid_until_epoch"]
        ):
            return (
                "record %d: validity window does not match the held manifest "
                "trust window" % (len(records) - 1,)
            )
    # Step 6: optional tip pin.
    tip_pin = trust.get("ceremony_tip_digest")
    if tip_pin is not None:
        try:
            tip_digest = ceremony_digest(last).hex()
        except CanonicalisationError as exc:
            return "record %d: cannot be canonicalised: %s" % (len(records) - 1, exc)
        if tip_digest != tip_pin:
            return (
                "record %d: ceremony digest %s is not the pinned ceremony_tip_digest %s"
                % (len(records) - 1, tip_digest, tip_pin)
            )
    return None


def _link_local_ceremony_error(
    manifest: Mapping[str, Any],
    previous_manifest: Mapping[str, Any],
    records: Sequence[Mapping[str, Any]],
    trust: Mapping[str, Any],
    effective_floor: int,
) -> str | None:
    """Tier B: one ceremony record for the presented prev->current link.

    Continuity between the two presented manifests only -- the terminus
    is unpinned, so the pass detail must say so (design ss2.4).
    """
    for label, item in (("previous", previous_manifest), ("held", manifest)):
        if not isinstance(item, Mapping) or "trust" not in item:
            return "link-local ceremony needs a trust block on the %s manifest" % label
        error = _trust_block_error(item)
        if error:
            return "%s manifest trust block is inconsistent: %s" % (label, error)
    if len(records) != 1:
        return (
            "link-local ceremony requires exactly one record for the single "
            "root-change link, got %d (genesis unpinned)" % len(records)
        )
    record = records[0]
    error = _ceremony_record_error(record, 0)
    if error:
        return error
    if record["kind"] not in ("rotation", "recovery"):
        return "record 0: link-local ceremony kind must be rotation or recovery"
    block = manifest["trust"]
    previous_block = previous_manifest["trust"]
    try:
        previous_digest = witness_digest(previous_manifest).hex()
        held_digest = witness_digest(manifest).hex()
    except CanonicalisationError as exc:
        return "manifest cannot be canonicalised: %s" % exc
    if record["policy_id"] != manifest.get("policy_id"):
        return "record 0: policy_id does not match the held manifest"
    if record["old_root_key"] != previous_block["root_key"]:
        return (
            "record 0: old_root_key %s does not match the previous manifest "
            "root_key %s"
            % (record["old_root_key"], previous_block["root_key"])
        )
    if record["new_root_key"] != block["root_key"]:
        return "record 0: new_root_key does not match the held manifest root_key"
    if record["previous_manifest_digest"] != previous_digest:
        return (
            "record 0: previous_manifest_digest %r is not the previous manifest "
            "digest %s" % (record["previous_manifest_digest"], previous_digest)
        )
    if record["current_manifest_digest"] != held_digest:
        return (
            "record 0: current_manifest_digest %s is not the held manifest digest "
            "%s (transplanted ceremony)" % (record["current_manifest_digest"], held_digest)
        )
    if record["manifest_rotation_counter"] != block["rotation_counter"]:
        return (
            "record 0: manifest_rotation_counter %d is not the held manifest "
            "rotation_counter %d"
            % (record["manifest_rotation_counter"], block["rotation_counter"])
        )
    if (
        record["valid_from_epoch"] != block["valid_from_epoch"]
        or record["valid_until_epoch"] != block["valid_until_epoch"]
    ):
        return "record 0: validity window does not match the held manifest trust window"
    if record["previous_record_digest"] is None:
        return "record 0: previous_record_digest must not be null outside genesis"
    error = _ceremony_kind_signature_error(
        record, 0, trust,
        old_root_expected=previous_block["root_key"], is_genesis=False)
    if error:
        return error
    if block["rotation_counter"] < effective_floor:
        return (
            "manifest.trust.rotation_counter %d is below the trust floor %d"
            % (block["rotation_counter"], effective_floor)
        )
    return None


def verify_rotation_ceremony(
    manifest: Mapping[str, Any],
    records: Any,
    trust: Mapping[str, Any] | str | Path | None = None,
    *,
    effective_floor: int | None = None,
) -> str | None:
    """Tier-A rotation-ceremony walk: genesis -> held manifest (TR-7).

    ``trust`` is a trust mapping/path that must carry ``genesis_root_key``
    (without it this returns a legacy-labelled refusal -- Tier B and
    legacy handling live in ``verify``). ``records`` is the presented
    ceremony chain (list, single mapping, or path to a JSON array).
    Returns a refusal reason or None. The floor is checked only after
    every signature verifies (design ss2.2 step 4).
    """
    if trust is None:
        return (
            "rotation ceremony verification requires a trust file with a "
            "genesis_root_key pin (TOFU: rotation not authenticated)"
        )
    try:
        loaded, error = _read_trust_file(trust)
    except (TypeError, ValueError) as exc:
        return "trust file cannot be read: %s" % exc
    if error or loaded is None:
        return error or "trust file cannot be read"
    if "genesis_root_key" not in loaded:
        return (
            "rotation ceremony verification requires a genesis_root_key pin in "
            "the trust file (legacy tier: rotation not authenticated)"
        )
    normalised, norm_error = _normalise_rotation_ceremonies(records)
    if norm_error:
        return norm_error
    floor = loaded["min_rotation"] if effective_floor is None else effective_floor
    return _ceremony_chain_error(manifest, normalised or [], loaded, floor)


def _effective_rotation_floor(
    trust_loaded: Mapping[str, Any], rotation_floor_state: str | Path | None
) -> int:
    floor = trust_loaded["min_rotation"]
    if rotation_floor_state is not None:
        state, error = _read_rotation_floor_state(rotation_floor_state)
        if not error and state is not None:
            floor = max(floor, state["highest_rotation_seen"])
    return floor


def _manifest_root_key(manifest: Any) -> str | None:
    if isinstance(manifest, Mapping):
        block = manifest.get("trust")
        if isinstance(block, Mapping) and isinstance(block.get("root_key"), str):
            return block["root_key"]
    return None


def _rotation_ceremony_check(
    manifest: Mapping[str, Any],
    trust_arg: Any,
    trust_loaded: Mapping[str, Any] | None,
    *,
    records_arg: Any,
    previous_manifest: Mapping[str, Any] | None,
    effective_floor: int,
    trust_root_failed: bool,
) -> tuple[str | None, str]:
    """Return ``(refusal_reason_or_None, pass_detail)`` for the cascade."""
    if trust_root_failed:
        return (
            "not run: trust_root failed, so the ceremony walk has no pinned "
            "anchor to authenticate against",
            "",
        )
    if trust_arg is None:
        return None, TOFU_CEREMONY_DETAIL
    if trust_loaded is None:
        return "trust file could not be loaded; ceremony cannot be authenticated", ""
    normalised, norm_error = _normalise_rotation_ceremonies(records_arg)
    if "genesis_root_key" in trust_loaded:
        if norm_error:
            return norm_error, ""
        error = _ceremony_chain_error(
            manifest, normalised or [], trust_loaded, effective_floor)
        if error:
            return error, ""
        assert normalised
        last = normalised[-1]
        detail = (
            "authenticated rotation chain: genesis-pinned, length %d, tip "
            "rotation_counter %d"
            % (len(normalised), last["manifest_rotation_counter"])
        )
        if "steward_keys" in trust_loaded:
            detail += "; steward witnessed (pinned steward_keys)"
        else:
            detail += "; unpinned steward (audit only)"
        if "head_key" in trust_loaded:
            if any(_ceremony_sigs(record, "head_witness") for record in normalised[1:]):
                detail += "; head-witness verified under pinned head_key"
            else:
                detail += "; head-witness optional at genesis (no sealed head yet)"
        else:
            detail += "; head-witness unpinned"
        return None, detail
    # Tier B: a root change is asserted by the presented previous
    # manifest and ceremony evidence was presented at all (ss2.4).
    held_root = _manifest_root_key(manifest)
    previous_root = _manifest_root_key(previous_manifest) if previous_manifest else None
    if (
        previous_manifest is not None
        and records_arg is not None
        and held_root is not None
        and previous_root is not None
        and held_root != previous_root
    ):
        if norm_error:
            return norm_error, ""
        assert normalised is not None and previous_manifest is not None
        error = _link_local_ceremony_error(
            manifest, previous_manifest, normalised, trust_loaded, effective_floor)
        if error:
            return error, ""
        return (
            None,
            "chain-internal only; genesis unpinned: single-link ceremony "
            "verified for the presented root change (rotation not "
            "authenticated to genesis)",
        )
    return None, LEGACY_CEREMONY_DETAIL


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
    rotation_ceremonies: Any = None,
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
    trust file is enforced exactly as before.

    ``rotation_ceremonies`` (TR-7) is the validator-held ceremony chain
    (list of ``hetu-rotation-ceremony/1`` records, a single record, or a
    path to a JSON array such as ``rotation-ceremonies.json`` beside the
    trust file -- never miner-supplied). Salik defaults (design ss8):
    Q1(b) single standby ``recovery_root_key``; Q2(a) head-witness
    mandatory whenever ``head_key`` is pinned. The new
    ``rotation_ceremony`` check runs after ``trust_root`` and before the
    structural ``rotation_chain`` (design ss2.1). With a
    ``genesis_root_key`` pin (Tier A) the full genesis->current walk is
    required and the TR-9 floor bump is deferred until it passes;
    without a genesis pin the check is the labelled legacy/link-local
    tier of ss2.4 -- never a silent authentication claim. All default
    to None/False, which leaves legacy manifests and every earlier
    check unchanged apart from the added labelled check line.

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
            # TR-7 placement (design ss2.1): rotation_ceremony runs
            # AFTER trust_root (it needs the operator-pinned anchors
            # trust_root establishes) and BEFORE the structural
            # rotation_chain below (which it complements, not replaces).
            # When a ceremony is required (Tier A genesis pin, or Tier B
            # root-change link with ceremonies presented), defer the
            # TR-9 floor bump inside verify_trust_root until the
            # ceremony passes (ss2.1.5).
            peek_trust: dict | None = None
            peek_error: str | None = None
            if trust is not None:
                try:
                    peek_trust, peek_error = _read_trust_file(trust)
                except (TypeError, ValueError) as exc:
                    peek_error = "trust file cannot be read: %s" % exc
            genesis_pinned = bool(peek_trust and "genesis_root_key" in peek_trust)
            held_root_peek = _manifest_root_key(manifest)
            previous_root_peek = (
                _manifest_root_key(previous_manifest)
                if previous_manifest is not None else None
            )
            tier_b_trigger = (
                not genesis_pinned
                and previous_manifest is not None
                and rotation_ceremonies is not None
                and held_root_peek is not None
                and previous_root_peek is not None
                and held_root_peek != previous_root_peek
            )
            ceremony_required = genesis_pinned or tier_b_trigger
            trust_error = verify_trust_root(
                manifest,
                trust,
                epoch=witness.get("epoch"),
                rotation_floor_state=rotation_floor_state,
                require_trust=require_trust,
                defer_floor_bump=ceremony_required,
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
            ceremony_error, ceremony_detail = _rotation_ceremony_check(
                manifest,
                trust,
                peek_trust if not peek_error else None,
                records_arg=rotation_ceremonies,
                previous_manifest=previous_manifest,
                effective_floor=(
                    _effective_rotation_floor(peek_trust, rotation_floor_state)
                    if peek_trust is not None else 0
                ),
                trust_root_failed=trust_error is not None,
            )
            if ceremony_error:
                fail("rotation_ceremony", ceremony_error)
            elif ceremony_required and rotation_floor_state is not None and peek_trust is not None:
                bump_error = _persist_deferred_floor_bump(
                    manifest, peek_trust, rotation_floor_state)
                if bump_error:
                    fail("rotation_ceremony", bump_error)
                else:
                    ok("rotation_ceremony", ceremony_detail)
            else:
                ok("rotation_ceremony", ceremony_detail)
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
    verify_parser.add_argument(
        "--ceremonies",
        type=Path,
        help="TR-7 validator-held rotation ceremony records: JSON array of hetu-rotation-ceremony/1 records (e.g. rotation-ceremonies.json beside the trust file, never miner-supplied). Required when the trust file pins genesis_root_key (Tier A: full genesis->current walk after trust_root, before rotation_chain; TR-9 floor bump deferred until it passes); head-witness mandatory when head_key is pinned (Q2(a) default) and recovery records need the pinned recovery_root_key standby (Q1(b) default), absent pin recovery REFUSEs",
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
        ceremonies = _load_json(args.ceremonies) if args.ceremonies else None
        if ceremonies is not None and not isinstance(ceremonies, list):
            raise ValueError("ceremonies file must be a JSON array of records")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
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
        rotation_ceremonies=ceremonies,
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
