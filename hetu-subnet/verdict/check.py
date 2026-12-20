#!/usr/bin/env python3
"""Cross-implementation comparison harness for ``hetu-verdict/1``.

Runs the Python reference and the independent Node.js implementation over a
case list and reports the first named difference for any mismatch. Used by
``verdict/cli.py check`` and the determinism test.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from verdict.reference import VerdictInputError, evaluate_request, parse_request_text

INDEPENDENT_JS = Path(__file__).with_name("independent.mjs")


def run_reference_batch(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for index, entry in enumerate(cases):
        case_id = entry.get("case_id") if isinstance(entry, dict) else None
        if not isinstance(case_id, str):
            case_id = "case-%d" % index
        try:
            if isinstance(entry, dict) and "request_json" in entry:
                request = parse_request_text(entry["request_json"])
            elif isinstance(entry, dict) and "request" in entry:
                request = entry["request"]
            else:
                raise VerdictInputError("invalid_request", "case has no request")
            result = evaluate_request(request)
            results.append(
                {
                    "case_id": case_id,
                    "ok": True,
                    "canonical": result.canonical.decode("utf-8"),
                    "digest": result.digest,
                }
            )
        except VerdictInputError as exc:
            results.append({"case_id": case_id, "ok": False, "error": exc.code})
    return results


def run_independent_batch(
    cases: list[dict[str, Any]],
    *,
    node: str = "node",
    timeout_s: float = 120.0,
) -> list[dict[str, Any]]:
    wire_cases = []
    for index, entry in enumerate(cases):
        case_id = entry.get("case_id") if isinstance(entry, dict) else None
        if not isinstance(case_id, str):
            case_id = "case-%d" % index
        if isinstance(entry, dict) and "request_json" in entry:
            request_json = entry["request_json"]
        elif isinstance(entry, dict) and "request" in entry:
            request_json = json.dumps(entry["request"], ensure_ascii=False, separators=(",", ":"))
        else:
            request_json = "null"
        wire_cases.append({"case_id": case_id, "request_json": request_json})
    payload = json.dumps({"cases": wire_cases}, ensure_ascii=False).encode("utf-8")
    completed = subprocess.run(
        [node, str(INDEPENDENT_JS), "batch"],
        input=payload,
        capture_output=True,
        timeout=timeout_s,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            "independent implementation failed (exit %d): %s"
            % (completed.returncode, completed.stderr.decode("utf-8", "replace").strip())
        )
    try:
        results = json.loads(completed.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("independent implementation emitted invalid JSON: %s" % exc) from exc
    if not isinstance(results, list) or len(results) != len(cases):
        raise RuntimeError(
            "independent implementation returned %d results for %d cases"
            % (len(results) if isinstance(results, list) else -1, len(cases))
        )
    return results


def _first_json_diff(expected: Any, actual: Any, path: str = "$") -> str | None:
    if type(expected) is not type(actual):
        return "%s: type %s != %s" % (path, type(expected).__name__, type(actual).__name__)
    if isinstance(expected, dict):
        expected_keys = sorted(expected)
        actual_keys = sorted(actual)
        if expected_keys != actual_keys:
            missing = [key for key in expected_keys if key not in actual]
            extra = [key for key in actual_keys if key not in expected]
            return "%s: keys differ (missing=%r extra=%r)" % (path, missing, extra)
        for key in expected_keys:
            diff = _first_json_diff(expected[key], actual[key], "%s.%s" % (path, key))
            if diff is not None:
                return diff
        return None
    if isinstance(expected, list):
        if len(expected) != len(actual):
            return "%s: length %d != %d" % (path, len(expected), len(actual))
        for index, (left, right) in enumerate(zip(expected, actual)):
            diff = _first_json_diff(left, right, "%s[%d]" % (path, index))
            if diff is not None:
                return diff
        return None
    if expected != actual:
        return "%s: %r != %r" % (path, expected, actual)
    return None


def named_diff(expected: str, actual: str) -> str:
    """Return a human-readable named diff between two canonical documents."""
    if expected == actual:
        return ""
    expected_bytes = expected.encode("utf-8")
    actual_bytes = actual.encode("utf-8")
    try:
        expected_json = json.loads(expected)
        actual_json = json.loads(actual)
    except json.JSONDecodeError:
        expected_json = None
        actual_json = None
    if expected_json is not None and actual_json is not None:
        detail = _first_json_diff(expected_json, actual_json)
        if detail:
            return detail
    limit = min(len(expected_bytes), len(actual_bytes))
    offset = next((i for i in range(limit) if expected_bytes[i] != actual_bytes[i]), limit)
    return "byte offset %d: expected %r actual %r" % (
        offset,
        expected_bytes[offset : offset + 24],
        actual_bytes[offset : offset + 24],
    )


def compare_results(
    cases: list[dict[str, Any]],
    reference: list[dict[str, Any]],
    independent: list[dict[str, Any]],
) -> dict[str, Any]:
    mismatches: list[dict[str, str]] = []
    identical = 0
    for index, entry in enumerate(cases):
        case_id = entry.get("case_id") if isinstance(entry, dict) else None
        if not isinstance(case_id, str):
            case_id = "case-%d" % index
        left = reference[index]
        right = independent[index]
        if left.get("ok") and right.get("ok"):
            expected = left.get("canonical", "")
            actual = right.get("canonical", "")
            if expected == actual:
                identical += 1
                continue
            mismatches.append(
                {
                    "case_id": case_id,
                    "detail": named_diff(expected, actual),
                    "reference_digest": str(left.get("digest", "")),
                    "independent_digest": str(right.get("digest", "")),
                }
            )
        elif not left.get("ok") and not right.get("ok"):
            if left.get("error") == right.get("error"):
                identical += 1
                continue
            mismatches.append(
                {
                    "case_id": case_id,
                    "detail": "error code mismatch: reference=%r independent=%r"
                    % (left.get("error"), right.get("error")),
                }
            )
        else:
            mismatches.append(
                {
                    "case_id": case_id,
                    "detail": "outcome mismatch: reference=%r independent=%r"
                    % (
                        "ok" if left.get("ok") else "error:%s" % left.get("error"),
                        "ok" if right.get("ok") else "error:%s" % right.get("error"),
                    ),
                }
            )
    return {
        "ok": not mismatches,
        "total": len(cases),
        "identical": identical,
        "mismatches": mismatches,
    }


def check_cases(
    cases: list[dict[str, Any]],
    *,
    node: str = "node",
    timeout_s: float = 120.0,
) -> dict[str, Any]:
    reference = run_reference_batch(cases)
    independent = run_independent_batch(cases, node=node, timeout_s=timeout_s)
    return compare_results(cases, reference, independent)
