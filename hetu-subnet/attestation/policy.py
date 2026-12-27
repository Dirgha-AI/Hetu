"""Attestation policy verification: trusted signers, predicates, subjects, constraints.

A policy is a JSON document (schema ``dirgha-attestation-policy/1``) that names
the trusted Ed25519 keys, an expiry, and the requirements an attestation bundle
must satisfy. It may be supplied as plain JSON or wrapped in a DSSE envelope
signed by a pinned policy key.

Verification is deterministic and fail-closed:

1. The policy must be valid, unexpired at ``now``, and every keyid must equal
   ``sha256(raw Ed25519 public key)``.
2. Each envelope is verified against the policy keys. ``keyid`` is a hint only;
   a signature counts only when Ed25519 over the DSSE PAE bytes succeeds against
   a trusted key that is not revoked and is inside its validity window.
3. A valid envelope's Statement and predicate must pass the in-toto validators.
4. Each requirement must be satisfied by at least ``threshold`` distinct trusted
   signers among envelopes whose predicateType matches, whose subject digests
   contain every required subject digest, and whose predicate satisfies every
   constraint.

Envelopes that fail verification are ignored, never fatal (monotonic
principle: ignoring an attestation cannot turn a DENY into an ALLOW). The
result carries a BLAKE3 ``result_digest`` over its canonical JSON so it can be
anchored or wrapped in an SVR attestation.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from verifier.verify_witness import CanonicalisationError, _crypto, _is_hex64, blake3_hex, canonicalise

from .dsse import Envelope, keyid_for_pubkey, pae, parse_envelope, verify_envelope
from .errors import AttestationError
from .rego import DEFAULT_QUERY, evaluate_rego
from .predicates import (
    OpaqueSummary,
    PredicateSummary,
    ProvenanceSummary,
    SvrSummary,
    VsaSummary,
    validate_predicate,
)
from .statement import (
    ResourceDescriptor,
    Statement,
    validate_resource_descriptor,
    validate_statement,
    validate_type_uri,
)

POLICY_SCHEMA = "dirgha-attestation-policy/1"
POLICY_PAYLOAD_TYPE = "application/vnd.dirgha.attestation-policy+json"
CONSTRAINT_KEYS = (
    "builder_id",
    "build_type",
    "verifier_id",
    "verification_result",
    "verified_levels_include",
    "properties_include",
    "max_age_s",
)
_KEY_FIELDS = ("pubkey", "label", "not_before", "expires_at", "revoked", "revoked_at")
_REQUIREMENT_FIELDS = ("id", "predicate_type", "signers", "threshold", "subjects", "constraints")


def _fail(code: str, path: str, detail: str) -> AttestationError:
    return AttestationError(code, path, detail)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_int(value: Any, path: str, *, minimum: int = 0) -> int:
    if not _is_int(value) or value < minimum:
        raise _fail("invalid_policy", path, "must be an integer >= %d, got %r" % (minimum, value))
    return value


def _require_str(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise _fail("invalid_policy", path, "must be a non-empty string")
    return value


def _validate_key(keyid: Any, value: Any) -> dict[str, Any]:
    path = "keys.%s" % keyid
    if not isinstance(keyid, str) or not _is_hex64(keyid):
        raise _fail("invalid_policy", "keys", "keyid %r must be 64 lowercase hex characters" % (keyid,))
    if not isinstance(value, Mapping):
        raise _fail("invalid_policy", path, "must be a JSON object")
    unknown = sorted(set(value) - set(_KEY_FIELDS))
    if unknown:
        raise _fail("invalid_policy", path, "unknown field(s): %s" % ", ".join(unknown))
    pubkey = value.get("pubkey")
    if not _is_hex64(pubkey):
        raise _fail("invalid_policy", path + ".pubkey", "must be 64 lowercase hex characters")
    expected = keyid_for_pubkey(pubkey)
    if keyid != expected:
        raise _fail(
            "invalid_policy",
            path,
            "keyid does not equal sha256(pubkey) (%s)" % expected,
        )
    label = value.get("label")
    if label is not None and (not isinstance(label, str) or not label):
        raise _fail("invalid_policy", path + ".label", "must be a non-empty string when present")
    not_before = _require_int(value.get("not_before", 0), path + ".not_before")
    expires_at = value.get("expires_at")
    if expires_at is not None:
        expires_at = _require_int(expires_at, path + ".expires_at")
    revoked = value.get("revoked", False)
    if not isinstance(revoked, bool):
        raise _fail("invalid_policy", path + ".revoked", "must be a boolean")
    revoked_at = value.get("revoked_at")
    if revoked_at is not None:
        revoked_at = _require_int(revoked_at, path + ".revoked_at")
    return {
        "pubkey": pubkey,
        "label": label,
        "not_before": not_before,
        "expires_at": expires_at,
        "revoked": revoked,
        "revoked_at": revoked_at,
    }


def _validate_constraints(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise _fail("invalid_policy", path, "must be a JSON object")
    unknown = sorted(set(value) - set(CONSTRAINT_KEYS))
    if unknown:
        raise _fail("invalid_policy", path, "unknown constraint(s): %s" % ", ".join(unknown))
    result: dict[str, Any] = {}
    for name in ("builder_id", "build_type", "verifier_id"):
        if name in value:
            result[name] = _require_str(value[name], "%s.%s" % (path, name))
    if "verification_result" in value:
        if value["verification_result"] not in ("PASSED", "FAILED"):
            raise _fail("invalid_policy", path + ".verification_result", "must be PASSED or FAILED")
        result["verification_result"] = value["verification_result"]
    for name in ("verified_levels_include", "properties_include"):
        if name in value:
            items = value[name]
            if not isinstance(items, list) or not items or not all(isinstance(item, str) and item for item in items):
                raise _fail("invalid_policy", "%s.%s" % (path, name), "must be a non-empty array of strings")
            result[name] = list(items)
    if "max_age_s" in value:
        result["max_age_s"] = _require_int(value["max_age_s"], path + ".max_age_s")
    return result


def _validate_requirement(value: Any, index: int, keys: Mapping[str, Any], seen: set[str]) -> dict[str, Any]:
    path = "requirements[%d]" % index
    if not isinstance(value, Mapping):
        raise _fail("invalid_policy", path, "must be a JSON object")
    unknown = sorted(set(value) - set(_REQUIREMENT_FIELDS))
    if unknown:
        raise _fail("invalid_policy", path, "unknown field(s): %s" % ", ".join(unknown))
    requirement_id = _require_str(value.get("id"), path + ".id")
    if requirement_id in seen:
        raise _fail("invalid_policy", path + ".id", "duplicate requirement id %r" % requirement_id)
    seen.add(requirement_id)
    try:
        predicate_type = validate_type_uri(value.get("predicate_type"), path + ".predicate_type")
    except AttestationError as exc:
        raise _fail("invalid_policy", exc.path, exc.detail) from None
    signers = value.get("signers")
    if not isinstance(signers, list) or not signers:
        raise _fail("invalid_policy", path + ".signers", "must be a non-empty array of keyids")
    for position, signer in enumerate(signers):
        if not isinstance(signer, str) or signer not in keys:
            raise _fail(
                "invalid_policy",
                "%s.signers[%d]" % (path, position),
                "signer %r is not declared in keys" % (signer,),
            )
    if len(set(signers)) != len(signers):
        raise _fail("invalid_policy", path + ".signers", "duplicate signer keyid")
    threshold = value.get("threshold", 1)
    threshold = _require_int(threshold, path + ".threshold", minimum=1)
    if threshold > len(signers):
        raise _fail(
            "invalid_policy",
            path + ".threshold",
            "threshold %d exceeds the %d declared signer(s)" % (threshold, len(signers)),
        )
    subjects: list[dict[str, Any]] = []
    if "subjects" in value and value["subjects"] is not None:
        raw_subjects = value["subjects"]
        if not isinstance(raw_subjects, list):
            raise _fail("invalid_policy", path + ".subjects", "must be an array when present")
        for position, item in enumerate(raw_subjects):
            subject_path = "%s.subjects[%d]" % (path, position)
            try:
                descriptor = validate_resource_descriptor(item, subject_path)
            except AttestationError as exc:
                raise _fail("invalid_policy", exc.path, exc.detail) from None
            if not descriptor.digest:
                raise _fail("invalid_policy", subject_path + ".digest", "policy subjects must carry a digest")
            subjects.append(descriptor.to_json())
    constraints: dict[str, Any] = {}
    if "constraints" in value and value["constraints"] is not None:
        constraints = _validate_constraints(value["constraints"], path + ".constraints")
    return {
        "id": requirement_id,
        "predicate_type": predicate_type,
        "signers": list(signers),
        "threshold": threshold,
        "subjects": subjects,
        "constraints": constraints,
    }


def validate_policy(document: Any) -> dict[str, Any]:
    """Validate a ``dirgha-attestation-policy/1`` document; return a clean copy."""
    raw = _load_json_object(document, "policy")
    unknown = sorted(set(raw) - {"schema", "name", "expires", "keys", "requirements", "rego"})
    if unknown:
        raise _fail("invalid_policy", "$", "unknown field(s): %s" % ", ".join(unknown))
    if raw.get("schema") != POLICY_SCHEMA:
        raise _fail("invalid_policy", "schema", "must be %r, got %r" % (POLICY_SCHEMA, raw.get("schema")))
    name = raw.get("name")
    if name is not None and (not isinstance(name, str) or not name):
        raise _fail("invalid_policy", "name", "must be a non-empty string when present")
    expires = _require_int(raw.get("expires"), "expires")
    keys_raw = raw.get("keys")
    if not isinstance(keys_raw, Mapping) or not keys_raw:
        raise _fail("invalid_policy", "keys", "must be a non-empty object of keyid -> key")
    keys = {keyid: _validate_key(keyid, value) for keyid, value in keys_raw.items()}
    requirements_raw = raw.get("requirements")
    if not isinstance(requirements_raw, list) or not requirements_raw:
        raise _fail("invalid_policy", "requirements", "must be a non-empty array")
    seen: set[str] = set()
    requirements = [
        _validate_requirement(item, index, keys, seen) for index, item in enumerate(requirements_raw)
    ]
    rego = None
    rego_raw = raw.get("rego")
    if rego_raw is not None:
        if not isinstance(rego_raw, Mapping):
            raise _fail("invalid_policy", "rego", "must be an object with policy and optional query")
        unknown_rego = sorted(set(rego_raw) - {"policy", "query"})
        if unknown_rego:
            raise _fail("invalid_policy", "rego", "unknown field(s): %s" % ", ".join(unknown_rego))
        policy_source = rego_raw.get("policy")
        if not isinstance(policy_source, str) or not policy_source.strip():
            raise _fail("invalid_policy", "rego.policy", "must be a non-empty Rego module")
        query = rego_raw.get("query", DEFAULT_QUERY)
        if not isinstance(query, str) or not query.strip():
            raise _fail("invalid_policy", "rego.query", "must be a non-empty query")
        rego = {"policy": policy_source, "query": query}
    validated = {
        "schema": POLICY_SCHEMA,
        "name": name,
        "expires": expires,
        "keys": keys,
        "requirements": requirements,
    }
    if rego is not None:
        validated["rego"] = rego
    return validated


def _load_json_object(document: Any, what: str) -> Mapping[str, Any]:
    if isinstance(document, Mapping):
        return document
    if isinstance(document, bytes):
        try:
            document = document.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise _fail("invalid_policy", "$", "%s is not valid UTF-8: %s" % (what, exc)) from None
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except json.JSONDecodeError as exc:
            raise _fail(
                "invalid_policy",
                "$",
                "%s is not valid JSON: %s at line %d column %d" % (what, exc.msg, exc.lineno, exc.colno),
            ) from None
    if not isinstance(document, Mapping):
        raise _fail("invalid_policy", "$", "%s must be a JSON object" % what)
    return document


def policy_digest(policy: Mapping[str, Any]) -> str:
    """BLAKE3-256 over the RFC 8785 canonical policy JSON."""
    validated = validate_policy(policy)
    try:
        return blake3_hex(canonicalise(validated))
    except CanonicalisationError as exc:
        raise _fail("invalid_policy", "$", "policy is not canonicalisable: %s" % exc) from None


def load_policy(
    document: Any,
    *,
    trusted_policy_keys: Mapping[str, str] | Sequence[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load a policy from plain JSON or a DSSE-signed policy envelope.

    Returns ``(policy, envelope_info)``. A DSSE envelope requires at least one
    trusted policy key and a valid signature; otherwise ``policy_key_required``
    or ``bad_signature`` is raised.
    """
    raw = _load_json_object(document, "policy")
    if {"payloadType", "payload", "signatures"} <= set(raw):
        envelope = parse_envelope(raw, require_intoto=False)
        if not trusted_policy_keys:
            raise _fail(
                "policy_key_required",
                "policy",
                "a signed policy envelope requires --policy-key (trusted policy key)",
            )
        verification = verify_envelope(envelope, trusted_policy_keys)
        if not verification.ok:
            raise _fail("bad_signature", "policy", "policy envelope signature did not verify against a trusted key")
        payload = envelope.payload_json()
        policy = validate_policy(payload)
        return policy, {
            "envelope": True,
            "payload_type": envelope.payload_type,
            "signers": list(verification.valid_signers),
        }
    return validate_policy(raw), {"envelope": False, "payload_type": None, "signers": []}


def load_policy_file(
    path: str | Path,
    *,
    trusted_policy_keys: Mapping[str, str] | Sequence[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise _fail("invalid_policy", str(path), "cannot read policy: %s" % exc) from None
    return load_policy(text, trusted_policy_keys=trusted_policy_keys)


# --------------------------------------------------------------------------- #
# Verification
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class EnvelopeResult:
    index: int
    payload_type: str | None
    predicate_type: str | None
    valid: bool
    signers: tuple[str, ...]
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "payload_type": self.payload_type,
            "predicate_type": self.predicate_type,
            "valid": self.valid,
            "signers": list(self.signers),
            "error": self.error,
        }


@dataclass(frozen=True)
class RequirementResult:
    requirement_id: str
    ok: bool
    reason: str
    matched_envelopes: tuple[int, ...]
    signers: tuple[str, ...]
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.requirement_id,
            "ok": self.ok,
            "reason": self.reason,
            "matched_envelopes": list(self.matched_envelopes),
            "signers": list(self.signers),
            "detail": self.detail,
        }


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    policy_name: str | None
    policy_digest: str
    evaluated_at: int
    requirements: tuple[RequirementResult, ...]
    envelopes: tuple[EnvelopeResult, ...]
    matched_subjects: tuple[dict[str, Any], ...]
    result_digest: str
    error: str | None = None
    rego: Mapping[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        payload = {
            "ok": self.ok,
            "error": self.error,
            "policy_name": self.policy_name,
            "policy_digest": self.policy_digest,
            "evaluated_at": self.evaluated_at,
            "requirements": [item.as_dict() for item in self.requirements],
            "envelopes": [item.as_dict() for item in self.envelopes],
            "matched_subjects": [copy.deepcopy(dict(item)) for item in self.matched_subjects],
            "result_digest": self.result_digest,
        }
        if self.rego is not None:
            payload["rego"] = copy.deepcopy(dict(self.rego))
        return payload


def _key_state(key: Mapping[str, Any], now: int) -> str:
    if key["revoked"]:
        return "key_revoked"
    if now < key["not_before"]:
        return "key_not_yet_valid"
    if key["expires_at"] is not None and now > key["expires_at"]:
        return "key_expired"
    return "valid"


def _cryptographic_signers(envelope: Envelope, keys: Mapping[str, Mapping[str, Any]]) -> tuple[str, ...]:
    """Keyids in ``keys`` whose Ed25519 key verifies any signature on ``envelope``."""
    crypto = _crypto()
    message = pae(envelope.payload_type, envelope.payload)
    found: list[str] = []
    for signature in envelope.signatures:
        for keyid, key in keys.items():
            try:
                public = crypto["Ed25519PublicKey"].from_public_bytes(bytes.fromhex(key["pubkey"]))
                public.verify(signature.sig, message)
            except Exception:
                continue
            if keyid not in found:
                found.append(keyid)
    return tuple(found)


def _subject_matches(statement: Statement, required: Sequence[Mapping[str, Any]]) -> bool:
    if not required:
        return True
    for requirement in required:
        wanted = requirement.get("digest") or {}
        matched = False
        for subject in statement.subject:
            digest = subject.digest or {}
            if all(digest.get(algorithm) == value for algorithm, value in wanted.items()):
                matched = True
                break
        if not matched:
            return False
    return True


def _check_constraints(summary: PredicateSummary, constraints: Mapping[str, Any], now: int) -> tuple[bool, str]:
    if not constraints:
        return True, ""
    if "builder_id" in constraints:
        if not isinstance(summary, ProvenanceSummary):
            return False, "builder_id constraint requires SLSA provenance"
        if summary.builder_id != constraints["builder_id"]:
            return False, "builder_id %r != %r" % (summary.builder_id, constraints["builder_id"])
    if "build_type" in constraints:
        if not isinstance(summary, ProvenanceSummary):
            return False, "build_type constraint requires SLSA provenance"
        if summary.build_type != constraints["build_type"]:
            return False, "build_type %r != %r" % (summary.build_type, constraints["build_type"])
    if "verifier_id" in constraints:
        if not isinstance(summary, (VsaSummary, SvrSummary)):
            return False, "verifier_id constraint requires a VSA or SVR predicate"
        if summary.verifier_id != constraints["verifier_id"]:
            return False, "verifier_id %r != %r" % (summary.verifier_id, constraints["verifier_id"])
    if "verification_result" in constraints:
        if not isinstance(summary, VsaSummary):
            return False, "verification_result constraint requires a VSA predicate"
        if summary.verification_result != constraints["verification_result"]:
            return False, "verification_result %r != %r" % (
                summary.verification_result,
                constraints["verification_result"],
            )
    if "verified_levels_include" in constraints:
        if not isinstance(summary, VsaSummary):
            return False, "verified_levels_include constraint requires a VSA predicate"
        missing = [level for level in constraints["verified_levels_include"] if level not in summary.verified_levels]
        if missing:
            return False, "verifiedLevels missing %s" % ", ".join(missing)
    if "properties_include" in constraints:
        if not isinstance(summary, SvrSummary):
            return False, "properties_include constraint requires an SVR predicate"
        missing = [prop for prop in constraints["properties_include"] if prop not in summary.properties]
        if missing:
            return False, "properties missing %s" % ", ".join(missing)
    if "max_age_s" in constraints:
        stamp = summary.timestamp_unix()
        if stamp is None:
            return False, "max_age_s constraint requires a predicate timestamp"
        if stamp > now:
            return False, "predicate timestamp %d is in the future (now %d)" % (stamp, now)
        if now - stamp > constraints["max_age_s"]:
            return False, "predicate timestamp %d is older than max_age_s %d" % (stamp, constraints["max_age_s"])
    return True, ""


def _result_digest(payload: Mapping[str, Any]) -> str:
    try:
        return blake3_hex(canonicalise(payload))
    except CanonicalisationError as exc:  # pragma: no cover - result is built from validated data
        raise _fail("invalid_policy", "$", "verification result is not canonicalisable: %s" % exc) from None


def verify_attestations(
    envelopes: Sequence[Envelope | Mapping[str, Any]],
    policy: Mapping[str, Any],
    *,
    now: int,
) -> VerificationResult:
    """Verify a sequence of DSSE envelopes against a validated policy at ``now``."""
    validated = validate_policy(policy)
    if not _is_int(now) or now < 0:
        raise _fail("invalid_policy", "now", "must be a non-negative integer Unix timestamp")
    digest = policy_digest(validated)
    keys: Mapping[str, Mapping[str, Any]] = validated["keys"]

    if now > validated["expires"]:
        result = VerificationResult(
            ok=False,
            policy_name=validated["name"],
            policy_digest=digest,
            evaluated_at=now,
            requirements=(),
            envelopes=(),
            matched_subjects=(),
            result_digest="",
            error="policy_expired",
        )
        return _with_digest(result)

    envelope_results: list[EnvelopeResult] = []
    valid_statements: dict[int, tuple[Statement, PredicateSummary, tuple[str, ...]]] = {}
    for index, item in enumerate(envelopes):
        try:
            envelope = item if isinstance(item, Envelope) else parse_envelope(item)
        except AttestationError as exc:
            envelope_results.append(
                EnvelopeResult(index=index, payload_type=None, predicate_type=None, valid=False, signers=(), error=str(exc))
            )
            continue
        signers = _cryptographic_signers(envelope, keys)
        if not signers:
            envelope_results.append(
                EnvelopeResult(
                    index=index,
                    payload_type=envelope.payload_type,
                    predicate_type=None,
                    valid=False,
                    signers=(),
                    error="bad_signature",
                )
            )
            continue
        states = {keyid: _key_state(keys[keyid], now) for keyid in signers}
        valid_signers = tuple(keyid for keyid in signers if states[keyid] == "valid")
        if not valid_signers:
            reason = next(iter(states.values()))
            envelope_results.append(
                EnvelopeResult(
                    index=index,
                    payload_type=envelope.payload_type,
                    predicate_type=None,
                    valid=False,
                    signers=(),
                    error=reason,
                )
            )
            continue
        try:
            statement = validate_statement(envelope.payload_json())
            summary = validate_predicate(
                statement.predicate_type,
                statement.predicate,
                subjects=[item.to_json() for item in statement.subject],
            )
        except AttestationError as exc:
            envelope_results.append(
                EnvelopeResult(
                    index=index,
                    payload_type=envelope.payload_type,
                    predicate_type=None,
                    valid=False,
                    signers=(),
                    error=str(exc),
                )
            )
            continue
        valid_statements[index] = (statement, summary, valid_signers)
        envelope_results.append(
            EnvelopeResult(
                index=index,
                payload_type=envelope.payload_type,
                predicate_type=statement.predicate_type,
                valid=True,
                signers=valid_signers,
            )
        )

    requirement_results: list[RequirementResult] = []
    matched_subject_keys: dict[str, dict[str, Any]] = {}
    for requirement in validated["requirements"]:
        signer_set = set(requirement["signers"])
        candidates = [
            (index, statement, summary, signers)
            for index, (statement, summary, signers) in valid_statements.items()
            if statement.predicate_type == requirement["predicate_type"] and signer_set & set(signers)
        ]
        if not candidates:
            requirement_results.append(
                RequirementResult(
                    requirement_id=requirement["id"],
                    ok=False,
                    reason="no_matching_attestation",
                    matched_envelopes=(),
                    signers=(),
                    detail="no valid attestation with predicateType %s signed by a declared signer"
                    % requirement["predicate_type"],
                )
            )
            continue
        subject_ok = [
            item for item in candidates if _subject_matches(item[1], requirement["subjects"])
        ]
        if not subject_ok:
            requirement_results.append(
                RequirementResult(
                    requirement_id=requirement["id"],
                    ok=False,
                    reason="subject_mismatch",
                    matched_envelopes=(),
                    signers=(),
                    detail="no candidate attestation carries every required subject digest",
                )
            )
            continue
        constraint_ok: list[tuple[int, Statement, PredicateSummary, tuple[str, ...]]] = []
        constraint_detail = ""
        for item in subject_ok:
            passed, detail = _check_constraints(item[2], requirement["constraints"], now)
            if passed:
                constraint_ok.append(item)
            elif not constraint_detail:
                constraint_detail = detail
        if not constraint_ok:
            requirement_results.append(
                RequirementResult(
                    requirement_id=requirement["id"],
                    ok=False,
                    reason="constraint_failed",
                    matched_envelopes=(),
                    signers=(),
                    detail=constraint_detail or "constraint failed",
                )
            )
            continue
        matched_signers: list[str] = []
        matched_indexes: list[int] = []
        for index, statement, _summary, signers in constraint_ok:
            matched_indexes.append(index)
            for signer in signers:
                if signer in signer_set and signer not in matched_signers:
                    matched_signers.append(signer)
            for subject in statement.subject:
                key = json.dumps(subject.to_json(), sort_keys=True, separators=(",", ":"))
                matched_subject_keys.setdefault(key, subject.to_json())
        threshold = requirement["threshold"]
        if len(matched_signers) < threshold:
            requirement_results.append(
                RequirementResult(
                    requirement_id=requirement["id"],
                    ok=False,
                    reason="insufficient_signers",
                    matched_envelopes=tuple(matched_indexes),
                    signers=tuple(matched_signers),
                    detail="%d distinct trusted signer(s), threshold is %d" % (len(matched_signers), threshold),
                )
            )
            continue
        requirement_results.append(
            RequirementResult(
                requirement_id=requirement["id"],
                ok=True,
                reason="satisfied",
                matched_envelopes=tuple(matched_indexes),
                signers=tuple(matched_signers),
            )
        )

    rego_summary: dict[str, Any] | None = None
    rego_error: str | None = None
    rego_ok = True
    if validated.get("rego"):
        input_document = {
            "policy": {"name": validated["name"], "digest": digest},
            "now": now,
            "requirements": [item.as_dict() for item in requirement_results],
            "envelopes": [item.as_dict() for item in envelope_results],
            "matched_subjects": [copy.deepcopy(dict(matched_subject_keys[key])) for key in sorted(matched_subject_keys)],
            "statements": [valid_statements[index][0].to_json() for index in sorted(valid_statements)],
        }
        try:
            evaluation = evaluate_rego(validated["rego"]["policy"], validated["rego"]["query"], input_document)
            rego_summary = evaluation.as_dict()
            rego_ok = evaluation.allow
            if not rego_ok:
                rego_error = "rego_denied"
        except AttestationError as exc:
            rego_summary = {"allow": False, "query": validated["rego"]["query"], "error": str(exc)}
            rego_ok = False
            rego_error = exc.code
    ok = all(item.ok for item in requirement_results) and rego_ok
    result = VerificationResult(
        ok=ok,
        policy_name=validated["name"],
        policy_digest=digest,
        evaluated_at=now,
        requirements=tuple(requirement_results),
        envelopes=tuple(envelope_results),
        matched_subjects=tuple(matched_subject_keys[key] for key in sorted(matched_subject_keys)),
        result_digest="",
        error=rego_error if not ok else None,
        rego=rego_summary,
    )
    return _with_digest(result)


def _with_digest(result: VerificationResult) -> VerificationResult:
    payload = result.as_dict()
    payload.pop("result_digest", None)
    digest = _result_digest(payload)
    return VerificationResult(
        ok=result.ok,
        policy_name=result.policy_name,
        policy_digest=result.policy_digest,
        evaluated_at=result.evaluated_at,
        requirements=result.requirements,
        envelopes=result.envelopes,
        matched_subjects=result.matched_subjects,
        result_digest=digest,
        error=result.error,
        rego=result.rego,
    )
