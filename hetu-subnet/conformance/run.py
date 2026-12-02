#!/usr/bin/env python3
"""Run the IR v0 conformance vectors and print a per-vector pass table.

Usage::

    python3 conformance/run.py --vectors conformance/vectors
    python3 conformance/run.py --vectors conformance/vectors --json

Library form::

    from conformance.run import run_suite
    result = run_suite("conformance/vectors")
    assert result.ok

Each vector is data, never code: the harness imports no fixture modules and
executes nothing from the vector beyond the adapter under test.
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

from ir.ingest import IngestError, parse  # noqa: E402

EXIT_OK = 0
EXIT_MISMATCH = 1
EXIT_USAGE = 2

_DIGEST_LENGTH = 64


@dataclass(frozen=True)
class CaseResult:
    vector_id: str
    fmt: str
    expected: str
    actual: str
    ok: bool
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "vector_id": self.vector_id,
            "format": self.fmt,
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
    """Score every ``*.json`` vector in ``vectors_dir``.

    A malformed vector file scores as a failed row, not an exception: the kit
    must be usable as a gate even when a third party ships a broken vector.
    """
    directory = Path(vectors_dir)
    if not directory.is_dir():
        raise NotADirectoryError("not a vectors directory: %s" % directory)
    files = sorted(directory.glob("*.json"))
    return Result(results=tuple(_run_vector(path) for path in files))


def _run_vector(path: Path) -> CaseResult:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return CaseResult(
            vector_id=path.stem,
            fmt="?",
            expected="valid vector",
            actual="unreadable",
            ok=False,
            detail="%s: %s" % (type(exc).__name__, exc),
        )
    if not isinstance(payload, Mapping):
        return _bad_vector(path, "vector file must contain a JSON object")
    vector_id = payload.get("vector_id")
    fmt = payload.get("format")
    if not isinstance(vector_id, str) or not vector_id:
        return _bad_vector(path, "vector_id must be a non-empty string")
    if not isinstance(fmt, str) or not fmt:
        return _bad_vector(path, "format must be a non-empty string", vector_id=vector_id)
    if "input" not in payload:
        return _bad_vector(path, "input is required", vector_id=vector_id, fmt=fmt)

    expected = payload.get("expected")
    if not isinstance(expected, Mapping):
        return _bad_vector(path, "expected must be an object", vector_id=vector_id, fmt=fmt)
    status = expected.get("status")
    if status == "accept":
        return _expect_accept(vector_id, fmt, payload["input"], expected)
    if status == "refuse":
        return _expect_refuse(vector_id, fmt, payload["input"], expected)
    return _bad_vector(
        path,
        "expected.status must be 'accept' or 'refuse'",
        vector_id=vector_id,
        fmt=fmt,
    )


def _expect_accept(vector_id: str, fmt: str, document: Any, expected: Mapping[str, Any]) -> CaseResult:
    digest = expected.get("digest")
    if (
        not isinstance(digest, str)
        or len(digest) != _DIGEST_LENGTH
        or any(character not in "0123456789abcdef" for character in digest)
    ):
        return CaseResult(
            vector_id=vector_id,
            fmt=fmt,
            expected="accept",
            actual="invalid vector",
            ok=False,
            detail="expected.digest must be 64 lowercase hex characters",
        )
    try:
        parsed = parse(document, fmt)
    except IngestError as exc:
        return CaseResult(
            vector_id=vector_id,
            fmt=fmt,
            expected="accept",
            actual="refuse",
            ok=False,
            detail="expected accept, refused: %s" % exc,
        )
    except Exception as exc:  # pragma: no cover - adapter contract violation
        return CaseResult(
            vector_id=vector_id,
            fmt=fmt,
            expected="accept",
            actual="error",
            ok=False,
            detail="%s: %s" % (type(exc).__name__, exc),
        )
    actual = parsed.digest()
    return CaseResult(
        vector_id=vector_id,
        fmt=fmt,
        expected="accept",
        actual=actual,
        ok=actual == digest,
        detail="" if actual == digest else "digest mismatch",
    )


def _expect_refuse(vector_id: str, fmt: str, document: Any, expected: Mapping[str, Any]) -> CaseResult:
    fragment = expected.get("reason_contains")
    if not isinstance(fragment, str) or not fragment:
        return CaseResult(
            vector_id=vector_id,
            fmt=fmt,
            expected="refuse",
            actual="invalid vector",
            ok=False,
            detail="expected.reason_contains must be a non-empty string",
        )
    try:
        parsed = parse(document, fmt)
    except IngestError as exc:
        matched = fragment.lower() in exc.reason.lower()
        return CaseResult(
            vector_id=vector_id,
            fmt=fmt,
            expected="refuse",
            actual="refuse",
            ok=matched,
            detail="" if matched else "reason did not contain %r: %s" % (fragment, exc.reason),
        )
    except Exception as exc:  # pragma: no cover - adapter contract violation
        return CaseResult(
            vector_id=vector_id,
            fmt=fmt,
            expected="refuse",
            actual="error",
            ok=False,
            detail="%s: %s" % (type(exc).__name__, exc),
        )
    return CaseResult(
        vector_id=vector_id,
        fmt=fmt,
        expected="refuse",
        actual="accept",
        ok=False,
        detail="expected refuse, accepted with digest %s" % parsed.digest(),
    )


def _bad_vector(
    path: Path,
    detail: str,
    *,
    vector_id: str | None = None,
    fmt: str = "?",
) -> CaseResult:
    return CaseResult(
        vector_id=vector_id or path.stem,
        fmt=fmt,
        expected="valid vector",
        actual="invalid vector",
        ok=False,
        detail=detail,
    )


def _print_table(result: Result) -> None:
    for row in result.results:
        actual = row.actual if len(row.actual) <= 16 else row.actual[:16] + "..."
        suffix = "  " + row.detail if row.detail else ""
        print(
            "%-4s  %-46s %-8s %-20s%s"
            % ("PASS" if row.ok else "FAIL", row.vector_id, row.expected, actual, suffix)
        )
    print()
    print("%d vector(s): %d passed, %d failed" % (result.total, result.passed, result.failed))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run.py",
        description="Run IR v0 conformance vectors against the adapters.",
        epilog=(
            "exit codes: 0 every vector matched, 1 at least one mismatch, "
            "2 usage error (missing or empty --vectors directory)"
        ),
    )
    parser.add_argument(
        "--vectors",
        default=str(Path(__file__).resolve().parent / "vectors"),
        metavar="DIR",
        help="directory of *.json vectors (default: conformance/vectors)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="emit the result as JSON instead of a pass table",
    )
    args = parser.parse_args(argv)
    directory = Path(args.vectors)
    if not directory.is_dir():
        parser.print_usage(sys.stderr)
        print("error: vectors directory not found: %s" % directory, file=sys.stderr)
        return EXIT_USAGE
    try:
        result = run_suite(directory)
    except NotADirectoryError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return EXIT_USAGE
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
