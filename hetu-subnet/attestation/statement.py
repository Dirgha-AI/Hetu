"""in-toto Statement v1 and the common attestation field types.

Implements the Statement layer of the in-toto Attestation Framework v1.2
(``in-toto/attestation`` ``spec/v1/statement.md``, ``resource_descriptor.md``,
``digest_set.md``, ``field_types.md`` and the parsing rules in
``spec/v1/README.md``):

    {
      "_type": "https://in-toto.io/Statement/v1",
      "subject": [{"name": "...", "digest": {"sha256": "<hex>"}}],
      "predicateType": "<TypeURI>",
      "predicate": { ... }
    }

Parsing follows the framework's rules: unrecognized fields are ignored (they
are extension fields), ``subject`` must be non-empty and every subject MUST
carry a ``digest``, digest values are lowercase hex, and timestamps are
RFC 3339 UTC strings ending in ``Z``.

The module is pure data validation: it verifies no signature. Signature
verification lives in :mod:`attestation.dsse`.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from verifier.verify_witness import CanonicalisationError, blake3_hex, canonicalise

from .errors import AttestationError

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"

PREDICATE_SLSA_PROVENANCE_V1 = "https://slsa.dev/provenance/v1"
PREDICATE_VSA_V1 = "https://slsa.dev/verification_summary/v1"
PREDICATE_SVR_V02 = "https://in-toto.io/attestation/svr/v0.2"
PREDICATE_LINK_V03 = "https://in-toto.io/attestation/link/v0.3"
PREDICATE_TEST_RESULT_V01 = "https://in-toto.io/attestation/test-result/v0.1"
PREDICATE_RUNTIME_TRACE_V02 = "https://in-toto.io/attestation/runtime-trace/v0.2"
PREDICATE_SCAI_V03 = "https://in-toto.io/attestation/scai/v0.3"
PREDICATE_RELEASE_V01 = "https://in-toto.io/attestation/release/v0.1"
PREDICATE_VULNS_V02 = "https://in-toto.io/attestation/vulns/v0.2"
PREDICATE_VULNS_V01 = "https://in-toto.io/attestation/vulns/v0.1"
PREDICATE_SPDX_V23 = "https://spdx.dev/Document/v2.3"
PREDICATE_SPDX_LEGACY = "https://spdx.dev/Document"
PREDICATE_SPDX_V3 = "https://spdx.dev/Document/v3"
PREDICATE_CYCLONEDX_V1 = "https://cyclonedx.org/bom/v1"
PREDICATE_DIRGHA_RECEIPT_V1 = "https://dirgha.ai/attestation/receipt/v1"
PREDICATE_DIRGHA_VERDICT_V1 = "https://dirgha.ai/attestation/verdict/v1"

KNOWN_PREDICATE_TYPES = (
    PREDICATE_SLSA_PROVENANCE_V1,
    PREDICATE_VSA_V1,
    PREDICATE_SVR_V02,
    PREDICATE_LINK_V03,
    PREDICATE_TEST_RESULT_V01,
    PREDICATE_RUNTIME_TRACE_V02,
    PREDICATE_SCAI_V03,
    PREDICATE_RELEASE_V01,
    PREDICATE_VULNS_V02,
    PREDICATE_VULNS_V01,
    PREDICATE_SPDX_V23,
    PREDICATE_SPDX_LEGACY,
    PREDICATE_SPDX_V3,
    PREDICATE_CYCLONEDX_V1,
    PREDICATE_DIRGHA_RECEIPT_V1,
    PREDICATE_DIRGHA_VERDICT_V1,
)

# Digest lengths (hex characters) for the algorithms named in the DigestSet
# specification. Unknown algorithms are accepted only as lowercase hex of at
# least 32 characters so a typo cannot silently weaken a subject binding.
_DIGEST_LENGTHS = {
    "sha256": 64,
    "sha224": 56,
    "sha384": 96,
    "sha512": 128,
    "sha512_224": 56,
    "sha512_256": 64,
    "sha3_224": 56,
    "sha3_256": 64,
    "sha3_384": 96,
    "sha3_512": 128,
    "shake128": 64,
    "shake256": 128,
    "blake2b": 128,
    "blake2s": 64,
    "blake3": 64,
    "ripemd160": 40,
    "sm3": 64,
    "gost": 64,
    "sha1": 40,
    "md5": 32,
}
_GIT_DIGEST_LENGTHS = {"gitCommit": (40, 64), "gitTree": (40, 64), "gitBlob": (40, 64), "gitTag": (40, 64)}
_HEX = set("0123456789abcdef")
_ALG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_URI_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:[^\s]+$")
_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")
_TYPE_URI_RE = re.compile(r"^[a-z][a-z0-9+.-]*:[^\s]+$")


def _is_lower_hex(value: Any, length: int | None = None) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if length is not None and len(value) != length:
        return False
    return set(value) <= _HEX


def validate_digest_set(value: Any, path: str = "digest") -> dict[str, str]:
    """Validate a DigestSet: non-empty mapping of algorithm -> lowercase hex."""
    if not isinstance(value, Mapping) or not value:
        raise AttestationError("invalid_digest", path, "must be a non-empty object of algorithm -> hex digest")
    result: dict[str, str] = {}
    for algorithm, digest in value.items():
        if not isinstance(algorithm, str) or not _ALG_RE.fullmatch(algorithm):
            raise AttestationError("invalid_digest", path, "algorithm name %r is not valid" % (algorithm,))
        if not isinstance(digest, str) or not digest:
            raise AttestationError("invalid_digest", "%s.%s" % (path, algorithm), "digest must be a non-empty string")
        if not _is_lower_hex(digest):
            raise AttestationError(
                "invalid_digest",
                "%s.%s" % (path, algorithm),
                "digest must be lowercase hex, got %r" % (digest,),
            )
        if algorithm in _DIGEST_LENGTHS:
            expected = _DIGEST_LENGTHS[algorithm]
            if len(digest) != expected:
                raise AttestationError(
                    "invalid_digest",
                    "%s.%s" % (path, algorithm),
                    "%s digest must be %d hex characters, got %d" % (algorithm, expected, len(digest)),
                )
        elif algorithm in _GIT_DIGEST_LENGTHS:
            if len(digest) not in _GIT_DIGEST_LENGTHS[algorithm]:
                raise AttestationError(
                    "invalid_digest",
                    "%s.%s" % (path, algorithm),
                    "%s digest must be 40 or 64 hex characters, got %d" % (algorithm, len(digest)),
                )
        elif len(digest) < 32 or len(digest) % 2:
            raise AttestationError(
                "invalid_digest",
                "%s.%s" % (path, algorithm),
                "unknown algorithm digest must be lowercase hex of at least 32 characters",
            )
        result[algorithm] = digest
    return result


def validate_type_uri(value: Any, path: str = "predicateType") -> str:
    """Validate a TypeURI: absolute URI with lowercase scheme and authority."""
    if not isinstance(value, str) or not value:
        raise AttestationError("invalid_statement", path, "must be a non-empty URI string")
    if not _TYPE_URI_RE.fullmatch(value):
        raise AttestationError("invalid_statement", path, "must be an absolute URI with a lowercase scheme")
    if "://" in value:
        authority = value.split("://", 1)[1].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if authority != authority.lower():
            raise AttestationError("invalid_statement", path, "URI authority must be lowercase")
    return value


def validate_timestamp(value: Any, path: str = "timestamp") -> str:
    """Validate an RFC 3339 UTC timestamp ending in ``Z``."""
    if not isinstance(value, str) or not _TIMESTAMP_RE.fullmatch(value):
        raise AttestationError("invalid_timestamp", path, "must be an RFC 3339 UTC timestamp ending in Z")
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise AttestationError("invalid_timestamp", path, "is not a valid date-time: %s" % exc) from None
    return value


def timestamp_to_unix(value: str, path: str = "timestamp") -> int:
    """Convert a validated RFC 3339 UTC timestamp to integer Unix seconds."""
    validate_timestamp(value, path)
    parsed = datetime.fromisoformat(value[:-1] + "+00:00").astimezone(timezone.utc)
    return int(parsed.timestamp())


def unix_to_timestamp(seconds: int) -> str:
    """Format integer Unix seconds as an RFC 3339 UTC timestamp."""
    if not isinstance(seconds, int) or isinstance(seconds, bool) or seconds < 0:
        raise AttestationError("invalid_timestamp", "seconds", "must be a non-negative integer")
    return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_uri(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value or not _URI_RE.fullmatch(value):
        raise AttestationError("invalid_statement", path, "must be a non-empty URI string")
    return value


def _validate_b64(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise AttestationError("invalid_statement", path, "must be a non-empty base64 string")
    padded = value + "=" * (-len(value) % 4)
    try:
        base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise AttestationError("invalid_statement", path, "is not valid base64: %s" % exc) from None
    return value


@dataclass(frozen=True)
class ResourceDescriptor:
    """One in-toto ResourceDescriptor (``spec/v1/resource_descriptor.md``)."""

    name: str | None
    uri: str | None
    digest: Mapping[str, str] | None
    content: str | None
    download_location: str | None
    media_type: str | None
    annotations: Mapping[str, Any] | None

    def to_json(self) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if self.name is not None:
            payload["name"] = self.name
        if self.uri is not None:
            payload["uri"] = self.uri
        if self.digest is not None:
            payload["digest"] = dict(self.digest)
        if self.content is not None:
            payload["content"] = self.content
        if self.download_location is not None:
            payload["downloadLocation"] = self.download_location
        if self.media_type is not None:
            payload["mediaType"] = self.media_type
        if self.annotations is not None:
            payload["annotations"] = copy.deepcopy(dict(self.annotations))
        return payload


def validate_resource_descriptor(value: Any, path: str = "subject") -> ResourceDescriptor:
    """Validate a ResourceDescriptor; ignore unrecognized (extension) fields."""
    if not isinstance(value, Mapping):
        raise AttestationError("invalid_statement", path, "must be a JSON object")
    name = value.get("name")
    if name is not None and (not isinstance(name, str) or not name):
        raise AttestationError("invalid_statement", path + ".name", "must be a non-empty string when present")
    uri = value.get("uri")
    if uri is not None:
        _validate_uri(uri, path + ".uri")
    digest = value.get("digest")
    if digest is not None:
        digest = validate_digest_set(digest, path + ".digest")
    content = value.get("content")
    if content is not None:
        _validate_b64(content, path + ".content")
    download_location = value.get("downloadLocation")
    if download_location is not None:
        _validate_uri(download_location, path + ".downloadLocation")
    media_type = value.get("mediaType")
    if media_type is not None and (not isinstance(media_type, str) or not media_type):
        raise AttestationError("invalid_statement", path + ".mediaType", "must be a non-empty string when present")
    annotations = value.get("annotations")
    if annotations is not None and not isinstance(annotations, Mapping):
        raise AttestationError("invalid_statement", path + ".annotations", "must be a JSON object when present")
    if digest is None and uri is None and content is None:
        raise AttestationError(
            "invalid_statement",
            path,
            "must set at least one of digest, uri or content",
        )
    return ResourceDescriptor(
        name=name,
        uri=uri,
        digest=digest,
        content=content,
        download_location=download_location,
        media_type=media_type,
        annotations=annotations,
    )


@dataclass(frozen=True)
class Statement:
    """A validated in-toto Statement v1."""

    subject: tuple[ResourceDescriptor, ...]
    predicate_type: str
    predicate: Mapping[str, Any]
    raw: Mapping[str, Any]

    def to_json(self) -> dict[str, Any]:
        return {
            "_type": STATEMENT_TYPE,
            "subject": [item.to_json() for item in self.subject],
            "predicateType": self.predicate_type,
            "predicate": copy.deepcopy(dict(self.predicate)),
        }

    def subject_digests(self) -> tuple[dict[str, str], ...]:
        return tuple(dict(item.digest or {}) for item in self.subject)


def validate_statement(document: Any) -> Statement:
    """Validate an in-toto Statement v1 from a mapping, JSON string or bytes."""
    raw = _load_object(document)
    statement_type = raw.get("_type")
    if statement_type != STATEMENT_TYPE:
        raise AttestationError(
            "invalid_statement",
            "_type",
            "must be %r, got %r" % (STATEMENT_TYPE, statement_type),
        )
    subjects_raw = raw.get("subject")
    if not isinstance(subjects_raw, list) or not subjects_raw:
        raise AttestationError("invalid_statement", "subject", "must be a non-empty array")
    subjects: list[ResourceDescriptor] = []
    for index, item in enumerate(subjects_raw):
        path = "subject[%d]" % index
        descriptor = validate_resource_descriptor(item, path)
        if not descriptor.digest:
            raise AttestationError("invalid_statement", path + ".digest", "each subject MUST have digest set")
        subjects.append(descriptor)
    predicate_type = validate_type_uri(raw.get("predicateType"), "predicateType")
    predicate = raw.get("predicate", {})
    if predicate is None:
        predicate = {}
    if not isinstance(predicate, Mapping):
        raise AttestationError("invalid_statement", "predicate", "must be a JSON object when present")
    return Statement(
        subject=tuple(subjects),
        predicate_type=predicate_type,
        predicate=copy.deepcopy(dict(predicate)),
        raw=copy.deepcopy(dict(raw)),
    )


def _load_object(document: Any) -> Mapping[str, Any]:
    if isinstance(document, Mapping):
        return document
    if isinstance(document, bytes):
        try:
            document = document.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AttestationError("invalid_statement", "$", "statement is not valid UTF-8: %s" % exc) from None
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except json.JSONDecodeError as exc:
            raise AttestationError(
                "invalid_statement",
                "$",
                "statement is not valid JSON: %s at line %d column %d" % (exc.msg, exc.lineno, exc.colno),
            ) from None
    if not isinstance(document, Mapping):
        raise AttestationError("invalid_statement", "$", "statement must be a JSON object")
    return document


def statement_digest(statement: Statement | Mapping[str, Any]) -> str:
    """BLAKE3-256 over the RFC 8785 canonical Statement JSON (floats refused)."""
    payload = statement.to_json() if isinstance(statement, Statement) else validate_statement(statement).to_json()
    try:
        return blake3_hex(canonicalise(payload))
    except CanonicalisationError as exc:
        raise AttestationError("invalid_statement", "$", "statement is not canonicalisable: %s" % exc) from None


def payload_sha256(payload: bytes) -> str:
    """SHA-256 hex of raw Statement payload bytes (the digest of record for DSSE payloads)."""
    return hashlib.sha256(payload).hexdigest()


def make_statement(
    subjects: Sequence[Mapping[str, Any]],
    predicate_type: str,
    predicate: Mapping[str, Any],
) -> dict[str, Any]:
    """Build and validate a Statement dict from subjects, predicateType and predicate."""
    if not isinstance(subjects, Sequence) or isinstance(subjects, (str, bytes)) or not subjects:
        raise AttestationError("invalid_statement", "subject", "must be a non-empty array")
    if not isinstance(predicate, Mapping):
        raise AttestationError("invalid_statement", "predicate", "must be a JSON object")
    document = {
        "_type": STATEMENT_TYPE,
        "subject": [copy.deepcopy(dict(item)) for item in subjects],
        "predicateType": predicate_type,
        "predicate": copy.deepcopy(dict(predicate)),
    }
    validate_statement(document)
    return document
