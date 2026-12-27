"""Vetted in-toto predicate types: validation and emission.

Validates the predicate bodies that enterprise consumers expect from an
attestation framework:

* SLSA build provenance v1 (``https://slsa.dev/provenance/v1``, SLSA v1.2),
* SLSA Verification Summary Attestation (``https://slsa.dev/verification_summary/v1``),
* Simple Verification Result v0.2 (``https://in-toto.io/attestation/svr/v0.2``),
* Dirgha receipt (``https://dirgha.ai/attestation/receipt/v1``) — the predicate
  is a ``hetu-receipt/1`` envelope,
* Dirgha verdict (``https://dirgha.ai/attestation/verdict/v1``) — the predicate
  is a ``hetu-verdict/1`` document.

Unknown predicate types are accepted as opaque data (the Attestation Framework
allows arbitrary predicates); policy can still require them by type, signer
and subject digest.

Emitters build Statements that pass the same validators. They never invent a
SLSA level: :func:`vsa_statement` takes ``verified_levels`` from the caller.
"""

from __future__ import annotations

import copy
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ledger.receipts import ReceiptError, receipt_digest, validate_receipt, verify_receipt
from verifier.verify_witness import CanonicalisationError, blake3_hex, canonicalise

from .errors import AttestationError
from .statement import (
    PREDICATE_DIRGHA_RECEIPT_V1,
    PREDICATE_DIRGHA_VERDICT_V1,
    PREDICATE_SLSA_PROVENANCE_V1,
    PREDICATE_SVR_V02,
    PREDICATE_VSA_V1,
    Statement,
    make_statement,
    timestamp_to_unix,
    validate_digest_set,
    validate_resource_descriptor,
    validate_timestamp,
    validate_type_uri,
)

VERDICT_SPEC_VERSION = "hetu-verdict/1"
VERDICT_DECISIONS = ("PERMIT", "FORBID")
VERDICT_COVERAGE = ("matched", "clean", "unknown")
VSA_RESULTS = ("PASSED", "FAILED")
_SLSA_VERSION_RE = re.compile(r"^\d+\.\d+$")
_HEX64 = set("0123456789abcdef")


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HEX64


def _require_mapping(value: Any, path: str, code: str = "invalid_predicate") -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise AttestationError(code, path, "must be a JSON object, got %s" % type(value).__name__)
    return value


def _require_string(value: Any, path: str, code: str = "invalid_predicate") -> str:
    if not isinstance(value, str) or not value:
        raise AttestationError(code, path, "must be a non-empty string")
    return value


def _require_string_list(value: Any, path: str, code: str = "invalid_predicate") -> list[str]:
    if not isinstance(value, list):
        raise AttestationError(code, path, "must be a JSON array of strings")
    result: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item:
            raise AttestationError(code, "%s[%d]" % (path, index), "must be a non-empty string")
        result.append(item)
    return result


def _require_descriptor_list(value: Any, path: str, code: str = "invalid_predicate") -> list[Mapping[str, Any]]:
    if not isinstance(value, list):
        raise AttestationError(code, path, "must be a JSON array of ResourceDescriptor objects")
    result: list[Mapping[str, Any]] = []
    for index, item in enumerate(value):
        try:
            validate_resource_descriptor(item, "%s[%d]" % (path, index))
        except AttestationError as exc:
            raise AttestationError(code, exc.path, exc.detail) from None
        result.append(copy.deepcopy(dict(item)))
    return result


# --------------------------------------------------------------------------- #
# SLSA build provenance v1
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ProvenanceSummary:
    builder_id: str
    build_type: str
    invocation_id: str | None
    started_on: str | None
    finished_on: str | None
    resolved_dependencies: tuple[Mapping[str, Any], ...]
    external_parameters: Mapping[str, Any]

    kind = "slsa_provenance"

    def timestamp_unix(self) -> int | None:
        stamp = self.finished_on or self.started_on
        return timestamp_to_unix(stamp, "runDetails.metadata") if stamp else None

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "builder_id": self.builder_id,
            "build_type": self.build_type,
            "invocation_id": self.invocation_id,
            "started_on": self.started_on,
            "finished_on": self.finished_on,
            "resolved_dependencies": [copy.deepcopy(dict(item)) for item in self.resolved_dependencies],
        }


def validate_slsa_provenance(predicate: Any) -> ProvenanceSummary:
    """Validate a SLSA build provenance v1 predicate (SLSA v1.2 schema)."""
    body = _require_mapping(predicate, "predicate")
    build_definition = _require_mapping(body.get("buildDefinition"), "predicate.buildDefinition")
    build_type = _require_string(build_definition.get("buildType"), "predicate.buildDefinition.buildType")
    external_parameters = _require_mapping(
        build_definition.get("externalParameters"), "predicate.buildDefinition.externalParameters"
    )
    if "internalParameters" in build_definition and build_definition["internalParameters"] is not None:
        _require_mapping(build_definition["internalParameters"], "predicate.buildDefinition.internalParameters")
    resolved: list[Mapping[str, Any]] = []
    if "resolvedDependencies" in build_definition and build_definition["resolvedDependencies"] is not None:
        resolved = _require_descriptor_list(
            build_definition["resolvedDependencies"], "predicate.buildDefinition.resolvedDependencies"
        )

    run_details = _require_mapping(body.get("runDetails"), "predicate.runDetails")
    builder = _require_mapping(run_details.get("builder"), "predicate.runDetails.builder")
    builder_id = _require_string(builder.get("id"), "predicate.runDetails.builder.id")
    if "version" in builder and builder["version"] is not None:
        version = _require_mapping(builder["version"], "predicate.runDetails.builder.version")
        for key, item in version.items():
            if not isinstance(key, str) or not isinstance(item, str):
                raise AttestationError(
                    "invalid_predicate", "predicate.runDetails.builder.version", "must map strings to strings"
                )
    if "builderDependencies" in builder and builder["builderDependencies"] is not None:
        _require_descriptor_list(builder["builderDependencies"], "predicate.runDetails.builder.builderDependencies")

    invocation_id: str | None = None
    started_on: str | None = None
    finished_on: str | None = None
    if "metadata" in run_details and run_details["metadata"] is not None:
        metadata = _require_mapping(run_details["metadata"], "predicate.runDetails.metadata")
        if "invocationId" in metadata and metadata["invocationId"] is not None:
            invocation_id = _require_string(metadata["invocationId"], "predicate.runDetails.metadata.invocationId")
        if "startedOn" in metadata and metadata["startedOn"] is not None:
            started_on = validate_timestamp(metadata["startedOn"], "predicate.runDetails.metadata.startedOn")
        if "finishedOn" in metadata and metadata["finishedOn"] is not None:
            finished_on = validate_timestamp(metadata["finishedOn"], "predicate.runDetails.metadata.finishedOn")
        if started_on and finished_on and timestamp_to_unix(finished_on) < timestamp_to_unix(started_on):
            raise AttestationError(
                "invalid_predicate",
                "predicate.runDetails.metadata",
                "finishedOn must not precede startedOn",
            )
    if "byproducts" in run_details and run_details["byproducts"] is not None:
        _require_descriptor_list(run_details["byproducts"], "predicate.runDetails.byproducts")

    return ProvenanceSummary(
        builder_id=builder_id,
        build_type=build_type,
        invocation_id=invocation_id,
        started_on=started_on,
        finished_on=finished_on,
        resolved_dependencies=tuple(resolved),
        external_parameters=copy.deepcopy(dict(external_parameters)),
    )


# --------------------------------------------------------------------------- #
# SLSA Verification Summary Attestation (VSA)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class VsaSummary:
    verifier_id: str
    verifier_version: Mapping[str, str] | None
    time_verified: str
    resource_uri: str | None
    policy_uri: str | None
    policy_digest: Mapping[str, str] | None
    input_attestations: tuple[Mapping[str, Any], ...]
    verification_result: str
    verified_levels: tuple[str, ...]
    dependency_levels: Mapping[str, int]
    slsa_version: str

    kind = "vsa"

    def timestamp_unix(self) -> int:
        return timestamp_to_unix(self.time_verified, "predicate.timeVerified")

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "verifier_id": self.verifier_id,
            "time_verified": self.time_verified,
            "verification_result": self.verification_result,
            "verified_levels": list(self.verified_levels),
            "slsa_version": self.slsa_version,
        }


def validate_vsa(predicate: Any) -> VsaSummary:
    """Validate a SLSA Verification Summary Attestation predicate."""
    body = _require_mapping(predicate, "predicate")
    verifier = _require_mapping(body.get("verifier"), "predicate.verifier")
    verifier_id = validate_type_uri(verifier.get("id"), "predicate.verifier.id")
    verifier_version: Mapping[str, str] | None = None
    if "version" in verifier and verifier["version"] is not None:
        version = _require_mapping(verifier["version"], "predicate.verifier.version")
        for key, item in version.items():
            if not isinstance(key, str) or not isinstance(item, str):
                raise AttestationError(
                    "invalid_predicate", "predicate.verifier.version", "must map strings to strings"
                )
        verifier_version = copy.deepcopy(dict(version))
    time_verified = validate_timestamp(body.get("timeVerified"), "predicate.timeVerified")
    resource_uri: str | None = None
    if "resourceUri" in body and body["resourceUri"] is not None:
        resource_uri = _require_string(body["resourceUri"], "predicate.resourceUri")
    policy_uri: str | None = None
    policy_digest: Mapping[str, str] | None = None
    if "policy" in body and body["policy"] is not None:
        policy = _require_mapping(body["policy"], "predicate.policy")
        policy_uri = _require_string(policy.get("uri"), "predicate.policy.uri")
        if "digest" in policy and policy["digest"] is not None:
            policy_digest = validate_digest_set(policy["digest"], "predicate.policy.digest")
    input_attestations: list[Mapping[str, Any]] = []
    if "inputAttestations" in body and body["inputAttestations"] is not None:
        input_attestations = _require_descriptor_list(body["inputAttestations"], "predicate.inputAttestations")
    result = body.get("verificationResult")
    if result not in VSA_RESULTS:
        raise AttestationError(
            "invalid_predicate",
            "predicate.verificationResult",
            "must be one of %s, got %r" % (", ".join(VSA_RESULTS), result),
        )
    verified_levels = _require_string_list(body.get("verifiedLevels"), "predicate.verifiedLevels")
    dependency_levels: dict[str, int] = {}
    if "dependencyLevels" in body and body["dependencyLevels"] is not None:
        raw_levels = _require_mapping(body["dependencyLevels"], "predicate.dependencyLevels")
        for key, item in raw_levels.items():
            if not isinstance(key, str) or not isinstance(item, int) or isinstance(item, bool) or item < 0:
                raise AttestationError(
                    "invalid_predicate",
                    "predicate.dependencyLevels",
                    "must map SlsaResult strings to non-negative integers",
                )
            dependency_levels[key] = item
    slsa_version = body.get("slsaVersion")
    if not isinstance(slsa_version, str) or not _SLSA_VERSION_RE.fullmatch(slsa_version):
        raise AttestationError(
            "invalid_predicate", "predicate.slsaVersion", "must be a MAJOR.MINOR string, got %r" % (slsa_version,)
        )
    return VsaSummary(
        verifier_id=verifier_id,
        verifier_version=verifier_version,
        time_verified=time_verified,
        resource_uri=resource_uri,
        policy_uri=policy_uri,
        policy_digest=policy_digest,
        input_attestations=tuple(input_attestations),
        verification_result=result,
        verified_levels=tuple(verified_levels),
        dependency_levels=dependency_levels,
        slsa_version=slsa_version,
    )


# --------------------------------------------------------------------------- #
# Simple Verification Result (SVR) v0.2
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class SvrSummary:
    verifier_id: str
    policies: tuple[Mapping[str, Any], ...]
    time_created: str
    properties: tuple[str, ...]

    kind = "svr"

    def timestamp_unix(self) -> int:
        return timestamp_to_unix(self.time_created, "predicate.timeCreated")

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "verifier_id": self.verifier_id,
            "time_created": self.time_created,
            "properties": list(self.properties),
            "policies": [copy.deepcopy(dict(item)) for item in self.policies],
        }


def validate_svr(predicate: Any) -> SvrSummary:
    """Validate a Simple Verification Result v0.2 predicate."""
    body = _require_mapping(predicate, "predicate")
    verifier = _require_mapping(body.get("verifier"), "predicate.verifier")
    verifier_id = validate_type_uri(verifier.get("id"), "predicate.verifier.id")
    if "policies" not in verifier:
        raise AttestationError("invalid_predicate", "predicate.verifier.policies", "is required (may be empty)")
    policies = _require_descriptor_list(verifier["policies"], "predicate.verifier.policies")
    time_created = validate_timestamp(body.get("timeCreated"), "predicate.timeCreated")
    properties = _require_string_list(body.get("properties"), "predicate.properties")
    return SvrSummary(
        verifier_id=verifier_id,
        policies=tuple(policies),
        time_created=time_created,
        properties=tuple(properties),
    )


# --------------------------------------------------------------------------- #
# Dirgha receipt and verdict predicates
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ReceiptSummary:
    receipt_id: str
    issuer: str
    issued_at: int
    receipt_digest: str

    kind = "dirgha_receipt"

    def timestamp_unix(self) -> int:
        return self.issued_at

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "receipt_id": self.receipt_id,
            "issuer": self.issuer,
            "issued_at": self.issued_at,
            "receipt_digest": self.receipt_digest,
        }


def validate_dirgha_receipt(predicate: Any) -> ReceiptSummary:
    """Validate a Dirgha receipt predicate (a ``hetu-receipt/1`` envelope).

    Both the envelope structure and the receipt's own Ed25519 signature are
    checked: a structurally valid receipt with a bad signature is refused.
    """
    try:
        validate_receipt(predicate)
        if not verify_receipt(predicate):
            raise AttestationError(
                "invalid_predicate",
                "predicate.signature",
                "receipt signature did not verify against its issuer key",
            )
    except ReceiptError as exc:
        raise AttestationError("invalid_predicate", "predicate", "receipt refused: %s" % exc) from None
    return ReceiptSummary(
        receipt_id=predicate["receipt_id"],
        issuer=predicate["issuer"],
        issued_at=predicate["issued_at"],
        receipt_digest=receipt_digest(predicate),
    )


@dataclass(frozen=True)
class VerdictSummary:
    policy_id: str
    policy_digest: str
    actions_digest: str
    decision: str
    digest: str

    kind = "dirgha_verdict"

    def timestamp_unix(self) -> int | None:
        return None

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "policy_id": self.policy_id,
            "policy_digest": self.policy_digest,
            "actions_digest": self.actions_digest,
            "decision": self.decision,
            "digest": self.digest,
        }


def validate_dirgha_verdict(predicate: Any) -> VerdictSummary:
    """Validate a Dirgha verdict predicate (a ``hetu-verdict/1`` document)."""
    body = _require_mapping(predicate, "predicate")
    if body.get("spec_version") != VERDICT_SPEC_VERSION:
        raise AttestationError(
            "invalid_predicate",
            "predicate.spec_version",
            "must be %r, got %r" % (VERDICT_SPEC_VERSION, body.get("spec_version")),
        )
    policy_id = _require_string(body.get("policy_id"), "predicate.policy_id")
    for name in ("policy_digest", "actions_digest", "digest"):
        if not _is_hex64(body.get(name)):
            raise AttestationError(
                "invalid_predicate", "predicate.%s" % name, "must be 64 lowercase hex characters"
            )
    decision = body.get("decision")
    if decision not in VERDICT_DECISIONS:
        raise AttestationError(
            "invalid_predicate",
            "predicate.decision",
            "must be one of %s, got %r" % (", ".join(VERDICT_DECISIONS), decision),
        )
    _require_string_list(body.get("reasons"), "predicate.reasons")
    _require_string_list(body.get("matched_forbids"), "predicate.matched_forbids")
    _require_string_list(body.get("matched_permits"), "predicate.matched_permits")
    coverage = _require_mapping(body.get("rule_coverage"), "predicate.rule_coverage")
    for rule_id, state in coverage.items():
        if not isinstance(rule_id, str) or state not in VERDICT_COVERAGE:
            raise AttestationError(
                "invalid_predicate",
                "predicate.rule_coverage",
                "must map rule ids to one of %s" % ", ".join(VERDICT_COVERAGE),
            )
    unsigned = {key: value for key, value in body.items() if key != "digest"}
    try:
        expected = hashlib.blake2b(canonicalise(unsigned), digest_size=32).hexdigest()
    except CanonicalisationError as exc:
        raise AttestationError("invalid_predicate", "predicate", "verdict is not canonicalisable: %s" % exc) from None
    if body["digest"] != expected:
        raise AttestationError(
            "invalid_predicate",
            "predicate.digest",
            "does not match the canonical verdict body (expected %s)" % expected,
        )
    return VerdictSummary(
        policy_id=policy_id,
        policy_digest=body["policy_digest"],
        actions_digest=body["actions_digest"],
        decision=decision,
        digest=body["digest"],
    )


@dataclass(frozen=True)
class OpaqueSummary:
    predicate_type: str

    kind = "opaque"

    def timestamp_unix(self) -> int | None:
        return None

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "predicate_type": self.predicate_type}


PredicateSummary = (
    ProvenanceSummary | VsaSummary | SvrSummary | ReceiptSummary | VerdictSummary | OpaqueSummary
)


def validate_predicate(predicate_type: str, predicate: Any) -> PredicateSummary:
    """Validate a predicate body according to its predicateType."""
    if predicate_type == PREDICATE_SLSA_PROVENANCE_V1:
        return validate_slsa_provenance(predicate)
    if predicate_type == PREDICATE_VSA_V1:
        return validate_vsa(predicate)
    if predicate_type == PREDICATE_SVR_V02:
        return validate_svr(predicate)
    if predicate_type == PREDICATE_DIRGHA_RECEIPT_V1:
        return validate_dirgha_receipt(predicate)
    if predicate_type == PREDICATE_DIRGHA_VERDICT_V1:
        return validate_dirgha_verdict(predicate)
    if not isinstance(predicate, Mapping):
        raise AttestationError("invalid_predicate", "predicate", "must be a JSON object")
    return OpaqueSummary(predicate_type=predicate_type)


def summarize_statement(statement: Statement) -> dict[str, Any]:
    """Return a JSON-safe summary of a validated Statement and its predicate."""
    summary = validate_predicate(statement.predicate_type, statement.predicate)
    return {
        "predicate_type": statement.predicate_type,
        "subjects": [
            {"name": item.name, "digest": dict(item.digest or {})} for item in statement.subject
        ],
        "predicate": summary.as_dict(),
    }


# --------------------------------------------------------------------------- #
# Emitters
# --------------------------------------------------------------------------- #


def _canonical_bytes(value: Mapping[str, Any], what: str) -> bytes:
    try:
        return canonicalise(value)
    except CanonicalisationError as exc:
        raise AttestationError("invalid_predicate", "$", "%s is not canonicalisable: %s" % (what, exc)) from None


def _artifact_subject(name: str, canonical: bytes) -> dict[str, Any]:
    return {
        "name": name,
        "digest": {
            "sha256": hashlib.sha256(canonical).hexdigest(),
            "blake3": blake3_hex(canonical),
        },
    }


def receipt_statement(receipt: Mapping[str, Any]) -> dict[str, Any]:
    """Wrap a ``hetu-receipt/1`` envelope as an in-toto Statement."""
    validate_dirgha_receipt(receipt)
    canonical = _canonical_bytes(receipt, "receipt")
    subject = _artifact_subject(receipt["receipt_id"], canonical)
    return make_statement([subject], PREDICATE_DIRGHA_RECEIPT_V1, receipt)


def verdict_statement(verdict: Mapping[str, Any]) -> dict[str, Any]:
    """Wrap a ``hetu-verdict/1`` document as an in-toto Statement."""
    validate_dirgha_verdict(verdict)
    canonical = _canonical_bytes(verdict, "verdict")
    subject = _artifact_subject("verdict:" + verdict["policy_id"], canonical)
    return make_statement([subject], PREDICATE_DIRGHA_VERDICT_V1, verdict)


def svr_statement(
    subjects: Sequence[Mapping[str, Any]],
    *,
    verifier_id: str,
    time_created: str,
    properties: Sequence[str],
    policies: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Build a Simple Verification Result v0.2 Statement."""
    predicate = {
        "verifier": {
            "id": verifier_id,
            "policies": [copy.deepcopy(dict(item)) for item in policies],
        },
        "timeCreated": time_created,
        "properties": list(properties),
    }
    validate_svr(predicate)
    return make_statement(subjects, PREDICATE_SVR_V02, predicate)


def vsa_statement(
    subjects: Sequence[Mapping[str, Any]],
    *,
    verifier_id: str,
    time_verified: str,
    verification_result: str,
    verified_levels: Sequence[str],
    slsa_version: str,
    verifier_version: Mapping[str, str] | None = None,
    resource_uri: str | None = None,
    policy: Mapping[str, Any] | None = None,
    input_attestations: Sequence[Mapping[str, Any]] = (),
    dependency_levels: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    """Build a SLSA Verification Summary Attestation Statement.

    ``verified_levels`` is caller-supplied on purpose: this module never
    invents a SLSA level.
    """
    verifier: dict[str, Any] = {"id": verifier_id}
    if verifier_version is not None:
        verifier["version"] = dict(verifier_version)
    predicate: dict[str, Any] = {
        "verifier": verifier,
        "timeVerified": time_verified,
        "verificationResult": verification_result,
        "verifiedLevels": list(verified_levels),
        "slsaVersion": slsa_version,
    }
    if resource_uri is not None:
        predicate["resourceUri"] = resource_uri
    if policy is not None:
        predicate["policy"] = copy.deepcopy(dict(policy))
    if input_attestations:
        predicate["inputAttestations"] = [copy.deepcopy(dict(item)) for item in input_attestations]
    if dependency_levels is not None:
        predicate["dependencyLevels"] = dict(dependency_levels)
    validate_vsa(predicate)
    return make_statement(subjects, PREDICATE_VSA_V1, predicate)


def svr_from_verification(
    result: Mapping[str, Any],
    *,
    verifier_id: str,
    time_created: str,
    policy_descriptor: Mapping[str, Any] | None = None,
    subjects: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build an SVR Statement from a ``verify_attestations`` result dict.

    Properties are deterministic: ``DIRGHA_ATTESTATION_POLICY_PASSED`` or
    ``DIRGHA_ATTESTATION_POLICY_FAILED`` followed by one
    ``DIRGHA_REQUIREMENT_<id>_SATISFIED|FAILED`` per requirement in policy order.
    """
    if not isinstance(result, Mapping):
        raise AttestationError("invalid_predicate", "result", "must be a verification result object")
    ok = result.get("ok")
    if not isinstance(ok, bool):
        raise AttestationError("invalid_predicate", "result.ok", "must be a boolean")
    requirements = result.get("requirements")
    if not isinstance(requirements, list):
        raise AttestationError("invalid_predicate", "result.requirements", "must be an array")
    properties = ["DIRGHA_ATTESTATION_POLICY_%s" % ("PASSED" if ok else "FAILED")]
    for item in requirements:
        if not isinstance(item, Mapping) or not isinstance(item.get("id"), str) or not isinstance(item.get("ok"), bool):
            raise AttestationError("invalid_predicate", "result.requirements", "malformed requirement entry")
        properties.append(
            "DIRGHA_REQUIREMENT_%s_%s" % (item["id"], "SATISFIED" if item["ok"] else "FAILED")
        )
    chosen = list(subjects) if subjects is not None else list(result.get("matched_subjects") or [])
    if not chosen:
        raise AttestationError(
            "invalid_predicate",
            "subjects",
            "no subjects supplied and the verification result matched none",
        )
    policies = [copy.deepcopy(dict(policy_descriptor))] if policy_descriptor is not None else []
    return svr_statement(
        chosen,
        verifier_id=verifier_id,
        time_created=time_created,
        properties=properties,
        policies=policies,
    )
