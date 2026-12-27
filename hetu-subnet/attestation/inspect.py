"""Read-only summaries of envelopes, statements and bundles for ``inspect``."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

from .bundle import parse_bundle
from .dsse import Envelope, parse_envelope, verify_envelope
from .errors import AttestationError
from .predicates import summarize_statement
from .statement import STATEMENT_TYPE, Statement, validate_statement


def summarize_envelope(
    envelope: Envelope | Mapping[str, Any],
    *,
    trusted_keys: Mapping[str, str] | Sequence[str] | None = None,
) -> dict[str, Any]:
    """Summarize one DSSE envelope: payload type, statement, predicate, signers."""
    env = envelope if isinstance(envelope, Envelope) else parse_envelope(envelope)
    summary: dict[str, Any] = {
        "kind": "envelope",
        "payload_type": env.payload_type,
        "signature_count": len(env.signatures),
        "keyids": [signature.keyid for signature in env.signatures],
        "envelope_sha256": env.digest_sha256(),
    }
    if trusted_keys is not None:
        verification = verify_envelope(env, trusted_keys)
        summary["valid"] = verification.ok
        summary["valid_signers"] = list(verification.valid_signers)
    else:
        summary["valid"] = None
        summary["valid_signers"] = []
    try:
        statement = validate_statement(env.payload_json())
    except AttestationError as exc:
        summary["statement_error"] = str(exc)
        return summary
    summary.update(_statement_fields(statement))
    return summary


def _statement_fields(statement: Statement) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "statement_type": STATEMENT_TYPE,
        "predicate_type": statement.predicate_type,
        "subjects": [
            {"name": item.name, "digest": dict(item.digest or {})} for item in statement.subject
        ],
    }
    try:
        fields["predicate"] = summarize_statement(statement)["predicate"]
    except AttestationError as exc:
        fields["predicate_error"] = str(exc)
    return fields


def summarize_statement_document(document: Any) -> dict[str, Any]:
    statement = validate_statement(document)
    summary: dict[str, Any] = {"kind": "statement"}
    summary.update(_statement_fields(statement))
    return summary


def inspect_document(
    document: Any,
    *,
    trusted_keys: Mapping[str, str] | Sequence[str] | None = None,
) -> dict[str, Any]:
    """Inspect a Statement, a DSSE envelope, a JSON array of envelopes or a bundle."""
    if isinstance(document, bytes):
        try:
            document = document.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AttestationError("invalid_bundle", "$", "input is not valid UTF-8: %s" % exc) from None
    if isinstance(document, str):
        stripped = document.strip()
        if not stripped:
            raise AttestationError("invalid_bundle", "$", "input is empty")
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            bundle = parse_bundle(document)
            return {
                "kind": "bundle",
                "ignored_lines": bundle.ignored_lines,
                "envelopes": [summarize_envelope(item, trusted_keys=trusted_keys) for item in bundle.envelopes],
            }
        document = parsed
    if isinstance(document, Mapping):
        if document.get("_type") == STATEMENT_TYPE:
            return summarize_statement_document(document)
        if {"payloadType", "payload", "signatures"} <= set(document):
            return summarize_envelope(document, trusted_keys=trusted_keys)
        raise AttestationError(
            "invalid_bundle",
            "$",
            "document is neither an in-toto Statement nor a DSSE envelope",
        )
    if isinstance(document, list):
        if not document:
            raise AttestationError("invalid_bundle", "$", "envelope array is empty")
        return {
            "kind": "bundle",
            "ignored_lines": 0,
            "envelopes": [summarize_envelope(item, trusted_keys=trusted_keys) for item in document],
        }
    raise AttestationError("invalid_bundle", "$", "unsupported input type %s" % type(document).__name__)
