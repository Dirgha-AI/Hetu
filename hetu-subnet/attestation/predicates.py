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
    PREDICATE_CYCLONEDX_V1,
    PREDICATE_DIRGHA_RECEIPT_V1,
    PREDICATE_DIRGHA_VERDICT_V1,
    PREDICATE_LINK_V03,
    PREDICATE_RELEASE_V01,
    PREDICATE_RUNTIME_TRACE_V02,
    PREDICATE_SCAI_V03,
    PREDICATE_SLSA_PROVENANCE_V1,
    PREDICATE_SPDX_LEGACY,
    PREDICATE_SPDX_V23,
    PREDICATE_SPDX_V3,
    PREDICATE_SVR_V02,
    PREDICATE_TEST_RESULT_V01,
    PREDICATE_VSA_V1,
    PREDICATE_VULNS_V01,
    PREDICATE_VULNS_V02,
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


# --------------------------------------------------------------------------- #
# Link, Test Result, Runtime Trace, SCAI, Release, Vulns, SPDX, CycloneDX
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class LinkSummary:
    name: str
    command: tuple[str, ...]
    materials: tuple[Mapping[str, Any], ...]
    byproducts: Mapping[str, Any]
    environment: Mapping[str, Any]

    kind = "link"

    def timestamp_unix(self) -> int | None:
        return None

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "name": self.name,
            "command": list(self.command),
            "materials": [copy.deepcopy(dict(item)) for item in self.materials],
        }


def validate_link(predicate: Any, *, subjects: Sequence[Mapping[str, Any]] | None = None) -> LinkSummary:
    """Validate an in-toto Link v0.3 predicate."""
    body = _require_mapping(predicate, "predicate")
    name = _require_string(body.get("name"), "predicate.name")
    command = _require_string_list(body.get("command"), "predicate.command")
    materials: list[Mapping[str, Any]] = []
    if "materials" in body and body["materials"] is not None:
        raw_materials = body["materials"]
        if not isinstance(raw_materials, list):
            raise AttestationError("invalid_predicate", "predicate.materials", "must be a JSON array")
        names: set[str] = set()
        for index, item in enumerate(raw_materials):
            path = "predicate.materials[%d]" % index
            try:
                descriptor = validate_resource_descriptor(item, path)
            except AttestationError as exc:
                raise AttestationError("invalid_predicate", exc.path, exc.detail) from None
            if not descriptor.name or not descriptor.digest:
                raise AttestationError("invalid_predicate", path, "link materials MUST set name and digest")
            if descriptor.name in names:
                raise AttestationError("invalid_predicate", path + ".name", "duplicate material name %r" % descriptor.name)
            names.add(descriptor.name)
            materials.append(copy.deepcopy(dict(item)))
    byproducts = body.get("byproducts", {})
    if byproducts is None:
        byproducts = {}
    _require_mapping(byproducts, "predicate.byproducts")
    environment = body.get("environment", {})
    if environment is None:
        environment = {}
    _require_mapping(environment, "predicate.environment")
    if subjects is not None:
        subject_names = [item.get("name") for item in subjects if isinstance(item, Mapping)]
        named = [item for item in subject_names if isinstance(item, str) and item]
        if len(named) != len(set(named)):
            raise AttestationError("invalid_predicate", "subject", "link subject names MUST be unique")
    return LinkSummary(
        name=name,
        command=tuple(command),
        materials=tuple(materials),
        byproducts=copy.deepcopy(dict(byproducts)),
        environment=copy.deepcopy(dict(environment)),
    )


@dataclass(frozen=True)
class TestResultSummary:
    result: str
    configuration: tuple[Mapping[str, Any], ...]
    url: str | None
    passed_tests: tuple[str, ...]
    warned_tests: tuple[str, ...]
    failed_tests: tuple[str, ...]

    kind = "test_result"

    def timestamp_unix(self) -> int | None:
        return None

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "result": self.result,
            "passed_tests": list(self.passed_tests),
            "warned_tests": list(self.warned_tests),
            "failed_tests": list(self.failed_tests),
        }


def validate_test_result(predicate: Any) -> TestResultSummary:
    """Validate an in-toto Test Result v0.1 predicate."""
    body = _require_mapping(predicate, "predicate")
    result = body.get("result")
    if result not in ("PASSED", "WARNED", "FAILED"):
        raise AttestationError(
            "invalid_predicate", "predicate.result", "must be PASSED, WARNED or FAILED, got %r" % (result,)
        )
    if "configuration" not in body:
        raise AttestationError("invalid_predicate", "predicate.configuration", "is required")
    configuration = _require_descriptor_list(body["configuration"], "predicate.configuration")
    url: str | None = None
    if "url" in body and body["url"] is not None:
        url = _require_string(body["url"], "predicate.url")
    lists: dict[str, list[str]] = {}
    for name in ("passedTests", "warnedTests", "failedTests"):
        if name in body and body[name] is not None:
            lists[name] = _require_string_list(body[name], "predicate.%s" % name)
        else:
            lists[name] = []
    return TestResultSummary(
        result=result,
        configuration=tuple(configuration),
        url=url,
        passed_tests=tuple(lists["passedTests"]),
        warned_tests=tuple(lists["warnedTests"]),
        failed_tests=tuple(lists["failedTests"]),
    )


@dataclass(frozen=True)
class RuntimeTraceSummary:
    monitor_type: str
    host_id: str
    process_type: str
    event: str
    process_count: int
    network_count: int
    file_access_count: int

    kind = "runtime_trace"

    def timestamp_unix(self) -> int | None:
        return None

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "monitor_type": self.monitor_type,
            "host_id": self.host_id,
            "event": self.event,
            "process_count": self.process_count,
            "network_count": self.network_count,
            "file_access_count": self.file_access_count,
        }


def validate_runtime_trace(predicate: Any) -> RuntimeTraceSummary:
    """Validate an in-toto Runtime Trace v0.2 predicate."""
    body = _require_mapping(predicate, "predicate")
    monitor = _require_mapping(body.get("monitor"), "predicate.monitor")
    try:
        monitor_type = validate_type_uri(monitor.get("type"), "predicate.monitor.type")
    except AttestationError as exc:
        raise AttestationError("invalid_predicate", exc.path, exc.detail) from None
    if "configSource" in monitor and monitor["configSource"] is not None:
        try:
            validate_resource_descriptor(monitor["configSource"], "predicate.monitor.configSource")
        except AttestationError as exc:
            raise AttestationError("invalid_predicate", exc.path, exc.detail) from None
    if "tracePolicy" in monitor and monitor["tracePolicy"] is not None:
        _require_mapping(monitor["tracePolicy"], "predicate.monitor.tracePolicy")
    process = _require_mapping(body.get("monitoredProcess"), "predicate.monitoredProcess")
    host_id = _require_string(process.get("hostID"), "predicate.monitoredProcess.hostID")
    try:
        process_type = validate_type_uri(process.get("type"), "predicate.monitoredProcess.type")
    except AttestationError as exc:
        raise AttestationError("invalid_predicate", exc.path, exc.detail) from None
    event = _require_string(process.get("event"), "predicate.monitoredProcess.event")
    log = _require_mapping(body.get("monitorLog"), "predicate.monitorLog")
    for name in ("process", "network"):
        if name in log and log[name] is not None:
            items = log[name]
            if not isinstance(items, list) or not all(isinstance(item, Mapping) for item in items):
                raise AttestationError("invalid_predicate", "predicate.monitorLog.%s" % name, "must be an array of objects")
    file_access: list[Any] = []
    if "fileAccess" in log and log["fileAccess"] is not None:
        file_access = _require_descriptor_list(log["fileAccess"], "predicate.monitorLog.fileAccess")
    if "metadata" in body and body["metadata"] is not None:
        metadata = _require_mapping(body["metadata"], "predicate.metadata")
        for name in ("buildStartedOn", "buildFinishedOn"):
            if name in metadata and metadata[name] is not None:
                validate_timestamp(metadata[name], "predicate.metadata.%s" % name)
    return RuntimeTraceSummary(
        monitor_type=monitor_type,
        host_id=host_id,
        process_type=process_type,
        event=event,
        process_count=len(log.get("process") or []),
        network_count=len(log.get("network") or []),
        file_access_count=len(file_access),
    )


@dataclass(frozen=True)
class ScaiSummary:
    attributes: tuple[str, ...]
    producer: Mapping[str, Any] | None

    kind = "scai"

    def timestamp_unix(self) -> int | None:
        return None

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "attributes": list(self.attributes)}


def validate_scai(predicate: Any) -> ScaiSummary:
    """Validate an in-toto SCAI Attribute Report v0.3 predicate."""
    body = _require_mapping(predicate, "predicate")
    raw_attributes = body.get("attributes")
    if not isinstance(raw_attributes, list) or not raw_attributes:
        raise AttestationError("invalid_predicate", "predicate.attributes", "must be a non-empty array")
    attributes: list[str] = []
    for index, item in enumerate(raw_attributes):
        path = "predicate.attributes[%d]" % index
        entry = _require_mapping(item, path)
        attributes.append(_require_string(entry.get("attribute"), path + ".attribute"))
        for name in ("target", "evidence"):
            if name in entry and entry[name] is not None:
                try:
                    validate_resource_descriptor(entry[name], "%s.%s" % (path, name))
                except AttestationError as exc:
                    raise AttestationError("invalid_predicate", exc.path, exc.detail) from None
        if "conditions" in entry and entry["conditions"] is not None:
            _require_mapping(entry["conditions"], path + ".conditions")
    producer: Mapping[str, Any] | None = None
    if "producer" in body and body["producer"] is not None:
        try:
            validate_resource_descriptor(body["producer"], "predicate.producer")
        except AttestationError as exc:
            raise AttestationError("invalid_predicate", exc.path, exc.detail) from None
        producer = copy.deepcopy(dict(body["producer"]))
    return ScaiSummary(attributes=tuple(attributes), producer=producer)


@dataclass(frozen=True)
class ReleaseSummary:
    purl: str
    package_id: str | None

    kind = "release"

    def timestamp_unix(self) -> int | None:
        return None

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "purl": self.purl, "package_id": self.package_id}


def validate_release(predicate: Any) -> ReleaseSummary:
    """Validate an in-toto Release v0.1 predicate."""
    body = _require_mapping(predicate, "predicate")
    purl = _require_string(body.get("purl"), "predicate.purl")
    if not purl.startswith("pkg:") or "@" not in purl:
        raise AttestationError(
            "invalid_predicate", "predicate.purl", "must be a purl with a version (pkg:type/name@version)"
        )
    package_type, _, rest = purl[4:].partition("/")
    name, _, version = rest.partition("@")
    if not package_type or not name or not version or version.startswith("?"):
        raise AttestationError(
            "invalid_predicate", "predicate.purl", "must be a purl with a version (pkg:type/name@version)"
        )
    package_id: str | None = None
    if "packageId" in body and body["packageId"] is not None:
        package_id = _require_string(body["packageId"], "predicate.packageId")
    return ReleaseSummary(purl=purl, package_id=package_id)


@dataclass(frozen=True)
class VulnsSummary:
    scanner_uri: str
    db_last_update: str
    vulnerability_ids: tuple[str, ...]

    kind = "vulns"

    def timestamp_unix(self) -> int | None:
        return None

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "scanner_uri": self.scanner_uri,
            "db_last_update": self.db_last_update,
            "vulnerability_ids": list(self.vulnerability_ids),
        }


def validate_vulns(predicate: Any) -> VulnsSummary:
    """Validate an in-toto Vulnerabilities v0.1/v0.2 predicate."""
    body = _require_mapping(predicate, "predicate")
    scanner = _require_mapping(body.get("scanner"), "predicate.scanner")
    scanner_uri = _require_string(scanner.get("uri"), "predicate.scanner.uri")
    db = _require_mapping(scanner.get("db"), "predicate.scanner.db")
    last_update = validate_timestamp(db.get("lastUpdate"), "predicate.scanner.db.lastUpdate")
    results = scanner.get("result")
    if not isinstance(results, list):
        raise AttestationError("invalid_predicate", "predicate.scanner.result", "must be a JSON array")
    ids: list[str] = []
    for index, item in enumerate(results):
        path = "predicate.scanner.result[%d]" % index
        entry = _require_mapping(item, path)
        if "id" in entry:
            ids.append(_require_string(entry["id"], path + ".id"))
        elif "vulnerability" in entry:
            vulnerability = _require_mapping(entry["vulnerability"], path + ".vulnerability")
            ids.append(_require_string(vulnerability.get("id"), path + ".vulnerability.id"))
        else:
            raise AttestationError("invalid_predicate", path, "must carry id or vulnerability.id")
    return VulnsSummary(scanner_uri=scanner_uri, db_last_update=last_update, vulnerability_ids=tuple(ids))


@dataclass(frozen=True)
class SpdxSummary:
    version: str
    name: str | None
    package_count: int

    kind = "spdx"

    def timestamp_unix(self) -> int | None:
        return None

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "version": self.version, "name": self.name, "package_count": self.package_count}


def validate_spdx(predicate: Any, *, version: str) -> SpdxSummary:
    """Validate an SPDX 2.3 or SPDX 3 document predicate."""
    body = _require_mapping(predicate, "predicate")
    if version == "3":
        context = body.get("@context")
        if not isinstance(context, str) or not context:
            raise AttestationError("invalid_predicate", "predicate.@context", "is required for SPDX 3 documents")
        graph = body.get("@graph")
        if not isinstance(graph, list) or not graph:
            raise AttestationError("invalid_predicate", "predicate.@graph", "must be a non-empty array")
        return SpdxSummary(version="3", name=None, package_count=len(graph))
    spdx_version = body.get("spdxVersion")
    if not isinstance(spdx_version, str) or not spdx_version.startswith("SPDX-2"):
        raise AttestationError("invalid_predicate", "predicate.spdxVersion", "must be an SPDX-2.x version string")
    for name in ("SPDXID", "dataLicense", "documentNamespace", "name"):
        _require_string(body.get(name), "predicate.%s" % name)
    creation = _require_mapping(body.get("creationInfo"), "predicate.creationInfo")
    _require_string(creation.get("created"), "predicate.creationInfo.created")
    _require_string_list(creation.get("creators"), "predicate.creationInfo.creators")
    packages = body.get("packages")
    if packages is not None and not isinstance(packages, list):
        raise AttestationError("invalid_predicate", "predicate.packages", "must be a JSON array")
    return SpdxSummary(version=spdx_version, name=body["name"], package_count=len(packages or []))


_CYCLONEDX_HASH_ALGORITHMS = {
    "MD5": "md5",
    "SHA-1": "sha1",
    "SHA-256": "sha256",
    "SHA-384": "sha384",
    "SHA-512": "sha512",
    "SHA3-256": "sha3_256",
    "SHA3-384": "sha3_384",
    "SHA3-512": "sha3_512",
    "BLAKE2b-256": "blake2s",
    "BLAKE2b-384": "blake2b",
    "BLAKE2b-512": "blake2b",
    "BLAKE3": "blake3",
}


@dataclass(frozen=True)
class CycloneDxSummary:
    spec_version: str
    version: int
    component_count: int

    kind = "cyclonedx"

    def timestamp_unix(self) -> int | None:
        return None

    def as_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "spec_version": self.spec_version, "version": self.version, "component_count": self.component_count}


def validate_cyclonedx(predicate: Any, *, subjects: Sequence[Mapping[str, Any]] | None = None) -> CycloneDxSummary:
    """Validate a CycloneDX 1.x BOM predicate and its subject hash association."""
    body = _require_mapping(predicate, "predicate")
    if body.get("bomFormat") != "CycloneDX":
        raise AttestationError("invalid_predicate", "predicate.bomFormat", "must be 'CycloneDX'")
    spec_version = body.get("specVersion")
    if not isinstance(spec_version, str) or not re.fullmatch(r"1\.\d+", spec_version):
        raise AttestationError("invalid_predicate", "predicate.specVersion", "must identify a CycloneDX 1.x schema")
    version = body.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise AttestationError("invalid_predicate", "predicate.version", "must be a positive integer")
    components = body.get("components")
    if components is not None and not isinstance(components, list):
        raise AttestationError("invalid_predicate", "predicate.components", "must be a JSON array")
    metadata = body.get("metadata")
    if metadata is not None:
        metadata = _require_mapping(metadata, "predicate.metadata")
        component = metadata.get("component")
        if component is not None:
            component = _require_mapping(component, "predicate.metadata.component")
            hashes = component.get("hashes")
            if hashes is not None and subjects is not None:
                if not isinstance(hashes, list):
                    raise AttestationError("invalid_predicate", "predicate.metadata.component.hashes", "must be an array")
                subject_digests: dict[str, set[str]] = {}
                for subject in subjects:
                    digest = subject.get("digest") if isinstance(subject, Mapping) else None
                    if isinstance(digest, Mapping):
                        for algorithm, value in digest.items():
                            subject_digests.setdefault(algorithm, set()).add(value)
                matched = False
                for item in hashes:
                    if not isinstance(item, Mapping):
                        raise AttestationError(
                            "invalid_predicate", "predicate.metadata.component.hashes", "entries must be objects"
                        )
                    algorithm = _CYCLONEDX_HASH_ALGORITHMS.get(item.get("alg"))
                    content = item.get("content")
                    if algorithm and isinstance(content, str) and content.lower() in subject_digests.get(algorithm, set()):
                        matched = True
                        break
                if not matched:
                    raise AttestationError(
                        "invalid_predicate",
                        "predicate.metadata.component.hashes",
                        "at least one BOM hash MUST match a subject digest by algorithm and value",
                    )
    return CycloneDxSummary(spec_version=spec_version, version=version, component_count=len(components or []))


PredicateSummary = (
    ProvenanceSummary
    | VsaSummary
    | SvrSummary
    | LinkSummary
    | TestResultSummary
    | RuntimeTraceSummary
    | ScaiSummary
    | ReleaseSummary
    | VulnsSummary
    | SpdxSummary
    | CycloneDxSummary
    | ReceiptSummary
    | VerdictSummary
    | OpaqueSummary
)


def validate_predicate(
    predicate_type: str,
    predicate: Any,
    *,
    subjects: Sequence[Mapping[str, Any]] | None = None,
) -> PredicateSummary:
    """Validate a predicate body according to its predicateType.

    ``subjects`` (the Statement subject list) enables the cross-checks the
    predicate specs define: unique subject names for Link and the CycloneDX
    hash association.
    """
    if predicate_type == PREDICATE_SLSA_PROVENANCE_V1:
        return validate_slsa_provenance(predicate)
    if predicate_type == PREDICATE_VSA_V1:
        return validate_vsa(predicate)
    if predicate_type == PREDICATE_SVR_V02:
        return validate_svr(predicate)
    if predicate_type == PREDICATE_LINK_V03:
        return validate_link(predicate, subjects=subjects)
    if predicate_type == PREDICATE_TEST_RESULT_V01:
        return validate_test_result(predicate)
    if predicate_type == PREDICATE_RUNTIME_TRACE_V02:
        return validate_runtime_trace(predicate)
    if predicate_type == PREDICATE_SCAI_V03:
        return validate_scai(predicate)
    if predicate_type == PREDICATE_RELEASE_V01:
        return validate_release(predicate)
    if predicate_type in (PREDICATE_VULNS_V02, PREDICATE_VULNS_V01):
        return validate_vulns(predicate)
    if predicate_type in (PREDICATE_SPDX_V23, PREDICATE_SPDX_LEGACY):
        return validate_spdx(predicate, version="2")
    if predicate_type == PREDICATE_SPDX_V3:
        return validate_spdx(predicate, version="3")
    if predicate_type == PREDICATE_CYCLONEDX_V1:
        return validate_cyclonedx(predicate, subjects=subjects)
    if predicate_type == PREDICATE_DIRGHA_RECEIPT_V1:
        return validate_dirgha_receipt(predicate)
    if predicate_type == PREDICATE_DIRGHA_VERDICT_V1:
        return validate_dirgha_verdict(predicate)
    if not isinstance(predicate, Mapping):
        raise AttestationError("invalid_predicate", "predicate", "must be a JSON object")
    return OpaqueSummary(predicate_type=predicate_type)


def summarize_statement(statement: Statement) -> dict[str, Any]:
    """Return a JSON-safe summary of a validated Statement and its predicate."""
    subjects = [item.to_json() for item in statement.subject]
    summary = validate_predicate(statement.predicate_type, statement.predicate, subjects=subjects)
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
