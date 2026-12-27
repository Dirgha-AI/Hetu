#!/usr/bin/env python3
"""Run the in-toto attestation conformance vectors and print a pass table.

Usage::

    python3 conformance/run_attestations.py --vectors conformance/attestation_vectors
    python3 conformance/run_attestations.py --vectors conformance/attestation_vectors --json

Each vector is static JSON data::

    {
      "vector_id": "intoto/valid-dsse-statement",
      "kind": "envelope" | "statement" | "predicate" | "bundle" | "policy" | "layout" | "tuf" | "sigstore",
      "description": "...",
      "input": { ... },
      "trusted_keys": {"<keyid>": "<64 hex pubkey>"},   // optional
      "expected": {"status": "accept"} | {"status": "refuse", "reason_contains": "..."}
    }

The harness imports no fixture modules and executes nothing from the vector
beyond the attestation validators under test.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from attestation import (  # noqa: E402
    AttestationError,
    parse_bundle,
    parse_envelope,
    validate_policy,
    validate_predicate,
    validate_statement,
    verify_attestations,
    verify_envelope,
    verify_layout,
    verify_sigstore_document,
    verify_tuf_chain,
)

EXIT_OK = 0
EXIT_MISMATCH = 1
EXIT_USAGE = 2
KINDS = ("envelope", "statement", "predicate", "bundle", "policy", "layout", "tuf", "sigstore")


@dataclass(frozen=True)
class CaseResult:
    vector_id: str
    kind: str
    expected: str
    actual: str
    ok: bool
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "vector_id": self.vector_id,
            "kind": self.kind,
            "expected": self.expected,
            "actual": self.actual,
            "ok": self.ok,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class Result:
    results: tuple[CaseResult, ...]

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def passed(self) -> int:
        return sum(1 for row in self.results if row.ok)

    @property
    def failed(self) -> int:
        return self.total - self.passed

    @property
    def ok(self) -> bool:
        return self.total > 0 and self.failed == 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "total": self.total,
            "passed": self.passed,
            "failed": self.failed,
            "vectors": [row.as_dict() for row in self.results],
        }


def run_suite(vectors_dir: str | Path) -> Result:
    directory = Path(vectors_dir)
    if not directory.is_dir():
        raise NotADirectoryError("not a vectors directory: %s" % directory)
    files = sorted(directory.glob("*.json"))
    return Result(results=tuple(_run_vector(path) for path in files))


def _run_vector(path: Path) -> CaseResult:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return CaseResult(path.stem, "?", "valid vector", "unreadable", False, "%s: %s" % (type(exc).__name__, exc))
    if not isinstance(payload, Mapping):
        return CaseResult(path.stem, "?", "valid vector", "invalid vector", False, "vector must be a JSON object")
    vector_id = payload.get("vector_id")
    kind = payload.get("kind")
    if not isinstance(vector_id, str) or not vector_id:
        return CaseResult(path.stem, str(kind or "?"), "valid vector", "invalid vector", False, "vector_id required")
    if kind not in KINDS:
        return CaseResult(vector_id, str(kind), "valid vector", "invalid vector", False, "unknown kind %r" % (kind,))
    if "input" not in payload:
        return CaseResult(vector_id, kind, "valid vector", "invalid vector", False, "input is required")
    expected = payload.get("expected")
    if not isinstance(expected, Mapping) or expected.get("status") not in ("accept", "refuse"):
        return CaseResult(
            vector_id, kind, "valid vector", "invalid vector", False, "expected.status must be accept or refuse"
        )
    trusted_keys = payload.get("trusted_keys")
    status = expected["status"]
    try:
        _evaluate(kind, payload["input"], trusted_keys)
    except AttestationError as exc:
        if status == "refuse":
            fragment = expected.get("reason_contains")
            if not isinstance(fragment, str) or not fragment:
                return CaseResult(
                    vector_id, kind, "refuse", "invalid vector", False, "expected.reason_contains required"
                )
            matched = fragment.lower() in str(exc).lower()
            return CaseResult(
                vector_id,
                kind,
                "refuse",
                "refuse",
                matched,
                "" if matched else "reason did not contain %r: %s" % (fragment, exc),
            )
        return CaseResult(vector_id, kind, "accept", "refuse", False, "expected accept, refused: %s" % exc)
    except Exception as exc:  # pragma: no cover - validator contract violation
        return CaseResult(vector_id, kind, status, "error", False, "%s: %s" % (type(exc).__name__, exc))
    if status == "accept":
        return CaseResult(vector_id, kind, "accept", "accept", True)
    return CaseResult(vector_id, kind, "refuse", "accept", False, "expected refuse, accepted")


def _evaluate(kind: str, document: Any, trusted_keys: Any) -> None:
    if kind == "predicate":
        if not isinstance(document, Mapping):
            raise AttestationError("invalid_predicate", "$", "predicate vector input must be an object")
        validate_predicate(
            document.get("predicateType"),
            document.get("predicate"),
            subjects=document.get("subjects"),
        )
        return
    if kind == "statement":
        statement = validate_statement(document)
        validate_predicate(
            statement.predicate_type,
            statement.predicate,
            subjects=[item.to_json() for item in statement.subject],
        )
        return
    if kind == "envelope":
        envelope = parse_envelope(document)
        if trusted_keys is not None:
            verification = verify_envelope(envelope, trusted_keys)
            if not verification.ok:
                raise AttestationError("bad_signature", "signatures", "no signature verified against a trusted key")
        statement = validate_statement(envelope.payload_json())
        validate_predicate(
            statement.predicate_type,
            statement.predicate,
            subjects=[item.to_json() for item in statement.subject],
        )
        return
    if kind == "bundle":
        if not isinstance(document, str):
            raise AttestationError("invalid_bundle", "$", "bundle vector input must be JSON Lines text")
        bundle = parse_bundle(document)
        for envelope in bundle.envelopes:
            if trusted_keys is not None:
                verification = verify_envelope(envelope, trusted_keys)
                if not verification.ok:
                    raise AttestationError("bad_signature", "signatures", "no signature verified against a trusted key")
            statement = validate_statement(envelope.payload_json())
            validate_predicate(
                statement.predicate_type,
                statement.predicate,
                subjects=[item.to_json() for item in statement.subject],
            )
        return
    if kind == "policy":
        if not isinstance(document, Mapping):
            raise AttestationError("invalid_policy", "$", "policy vector input must be an object")
        policy = validate_policy(document.get("policy"))
        now = document.get("now")
        if not isinstance(now, int) or isinstance(now, bool):
            raise AttestationError("invalid_policy", "now", "policy vector requires integer now")
        result = verify_attestations(document.get("envelopes") or [], policy, now=now)
        if not result.ok:
            reason = result.error or next(
                (item.reason for item in result.requirements if not item.ok), "policy_failed"
            )
            raise AttestationError(reason, "policy", "policy verification failed: %s" % reason)
        return
    if kind == "layout":
        if not isinstance(document, Mapping):
            raise AttestationError("invalid_layout", "$", "layout vector input must be an object")
        now = document.get("now")
        if not isinstance(now, int) or isinstance(now, bool):
            raise AttestationError("invalid_layout", "now", "layout vector requires integer now")
        owner_keys = document.get("owner_keys")
        if not isinstance(owner_keys, list) or not all(isinstance(item, str) for item in owner_keys):
            raise AttestationError("invalid_layout", "owner_keys", "layout vector requires owner_keys")
        links = document.get("links")
        if not isinstance(links, list):
            raise AttestationError("invalid_layout", "links", "layout vector requires links")
        result = verify_layout(
            document.get("layout"),
            links,
            owner_keys=owner_keys,
            now=now,
            run_inspections=bool(document.get("run_inspections", False)),
            artifact_dir=document.get("artifact_dir"),
            sublayouts=document.get("sublayouts"),
        )
        if not result.ok:
            reason = result.errors[0] if result.errors else "layout verification failed"
            raise AttestationError("layout_failed", "layout", "layout verification failed: %s" % reason)
        return
    if kind == "tuf":
        if not isinstance(document, Mapping):
            raise AttestationError("invalid_tuf", "$", "tuf vector input must be an object")
        now = document.get("now")
        if not isinstance(now, int) or isinstance(now, bool):
            raise AttestationError("invalid_tuf", "now", "tuf vector requires integer now")
        result = verify_tuf_chain(
            document.get("root"),
            trusted_root=document.get("trusted_root"),
            targets=document.get("targets"),
            snapshot=document.get("snapshot"),
            timestamp=document.get("timestamp"),
            now=now,
            trusted_versions=document.get("trusted_versions"),
        )
        if not result.ok:
            raise AttestationError("tuf_rollback", "tuf", "tuf verification failed: %s" % "; ".join(result.errors))
        return
    if kind == "sigstore":
        if not isinstance(document, Mapping):
            raise AttestationError("invalid_sigstore", "$", "sigstore vector input must be an object")
        results = verify_sigstore_document(
            document.get("document"),
            document.get("trusted_root"),
            identity=document.get("identity"),
            issuer=document.get("issuer"),
            now=document.get("now"),
        )
        if not results or not all(item.ok for item in results):
            detail = results[0].errors[0] if results and results[0].errors else "sigstore verification failed"
            raise AttestationError("sigstore_failed", "sigstore", "sigstore verification failed: %s" % detail)
        return
    raise AttestationError("invalid_bundle", "kind", "unknown vector kind %r" % (kind,))


def _print_table(result: Result) -> None:
    for row in result.results:
        suffix = "  " + row.detail if row.detail else ""
        print(
            "%-4s  %-46s %-10s %-8s %-8s%s"
            % ("PASS" if row.ok else "FAIL", row.vector_id, row.kind, row.expected, row.actual, suffix)
        )
    print()
    print("%d vector(s): %d passed, %d failed" % (result.total, result.passed, result.failed))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_attestations.py",
        description="Run in-toto attestation conformance vectors.",
        epilog="exit codes: 0 every vector matched, 1 at least one mismatch, 2 usage error",
    )
    parser.add_argument(
        "--vectors",
        default=str(Path(__file__).resolve().parent / "attestation_vectors"),
        metavar="DIR",
        help="directory of *.json vectors (default: conformance/attestation_vectors)",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="emit JSON instead of a pass table")
    args = parser.parse_args(argv)
    directory = Path(args.vectors)
    if not directory.is_dir():
        parser.print_usage(sys.stderr)
        print("error: vectors directory not found: %s" % directory, file=sys.stderr)
        return EXIT_USAGE
    result = run_suite(directory)
    if result.total == 0:
        parser.print_usage(sys.stderr)
        print("error: no *.json vectors found in %s" % directory, file=sys.stderr)
        return EXIT_USAGE
    if args.as_json:
        print(json.dumps(result.as_dict(), indent=2, sort_keys=True))
    else:
        _print_table(result)
    return EXIT_OK if result.ok else EXIT_MISMATCH


if __name__ == "__main__":
    raise SystemExit(main())
