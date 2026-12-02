#!/usr/bin/env python3
"""Isolated policy evaluator: a length-prefixed JSON request/response worker.

The trust core never runs policy code in its own interpreter. The parent
validates and digests the bundle, then spawns ``sys.executable -S`` with a
minimal import path (the project root only, no site-packages), a minimal
environment, ``RLIMIT_AS``, ``RLIMIT_CPU``, ``RLIMIT_NOFILE`` and a
``signal.alarm`` deadline. The child receives one frame on stdin and writes
one frame on stdout; it has no network, no inherited file descriptors beyond
the pipes and no share of the verifier's process state.

Protocol: a 4-byte big-endian unsigned length followed by that many bytes of
UTF-8 JSON. A response is ``{"protocol": 1, "decision": <Decision>}`` or
``{"protocol": 1, "error": "timeout"}``.

Every parent-side failure mode - spawn error, crash, timeout, a truncated
frame, a non-JSON frame, a digest mismatch or a decision the bundle cannot
justify - becomes a ``FORBID`` decision whose reason starts with
``"policy worker failed: "``. A policy bug therefore cannot become a verdict.
"""

from __future__ import annotations

import json
import math
import signal
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from policy.bundle import Bundle, load_bundle, rehydrate  # noqa: E402
from policy.engine import Decision, evaluate, worker_failure  # noqa: E402

PROTOCOL_VERSION = 1
MAX_FRAME_BYTES = 8 << 20
ADDRESS_SPACE_LIMIT = 256 << 20
CHILD_GRACE_S = 0.4
_HEADER = struct.Struct(">I")
_WORKER_SCRIPT = Path(__file__).resolve()
_EXIT_WORKER_ERROR = 3


def _encode_frame(document: Any) -> bytes:
    payload = json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(payload) > MAX_FRAME_BYTES:
        raise ValueError("frame exceeds %d bytes" % MAX_FRAME_BYTES)
    return _HEADER.pack(len(payload)) + payload


def _read_bounded(stream: Any) -> tuple[bytes | None, str | None]:
    header = stream.read(_HEADER.size)
    if len(header) != _HEADER.size:
        return None, "truncated frame"
    (length,) = _HEADER.unpack(header)
    if length > MAX_FRAME_BYTES:
        return None, "oversize_frame"
    payload = stream.read(length)
    if len(payload) != length:
        return None, "truncated frame"
    return payload, None


def _parse_frame(raw: bytes) -> tuple[Any, str | None]:
    if len(raw) < _HEADER.size:
        return None, "truncated frame"
    (length,) = _HEADER.unpack_from(raw, 0)
    if length > MAX_FRAME_BYTES:
        return None, "oversize_frame"
    if len(raw) != _HEADER.size + length:
        return None, "truncated frame"
    try:
        document = json.loads(raw[_HEADER.size :].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, "non-json frame"
    if not isinstance(document, Mapping) or document.get("protocol") != PROTOCOL_VERSION:
        return None, "non-json frame"
    return document, None


def _child_argv(timeout_s: float) -> list[str]:
    return [sys.executable, "-S", str(_WORKER_SCRIPT), repr(float(timeout_s))]


def _child_env() -> dict[str, str]:
    return {
        "PYTHONPATH": str(ROOT),
        "PYTHONHASHSEED": "0",
        "LC_ALL": "C",
    }


def _decision_is_justified(bundle: Bundle, decision: Decision) -> bool:
    if set(decision.rule_coverage) != {rule.rule_id for rule in bundle.rules}:
        return False
    statuses = set(decision.rule_coverage.values())
    if not statuses <= {"matched", "clean", "unknown"}:
        return False
    effects = {rule.rule_id: rule.effect for rule in bundle.rules}
    if any(effects.get(rule_id) != "forbid" for rule_id in decision.matched_forbids):
        return False
    if any(effects.get(rule_id) != "permit" for rule_id in decision.matched_permits):
        return False
    if decision.decision == "PERMIT":
        if decision.matched_forbids or not decision.matched_permits:
            return False
        if "unknown" in statuses:
            return False
    else:
        if not (decision.matched_forbids or "unknown" in statuses or not decision.matched_permits):
            return False
    return True


def _load_frame_request(body: Any) -> tuple[Bundle, Sequence[Any]]:
    if not isinstance(body, Mapping):
        raise ValueError("request must be a JSON object")
    if body.get("protocol") != PROTOCOL_VERSION:
        raise ValueError("unsupported protocol %r" % (body.get("protocol"),))
    bundle = rehydrate(body["bundle"], str(body["digest"]))
    actions = body["actions"]
    if not isinstance(actions, list):
        raise ValueError("actions must be a list")
    return bundle, actions


def _apply_limits(timeout_s: float) -> None:
    try:
        import resource
    except ModuleNotFoundError:  # pragma: no cover - non-POSIX
        return
    cpu_seconds = max(1, int(math.ceil(timeout_s)))
    for name, soft, hard in (
        ("RLIMIT_AS", ADDRESS_SPACE_LIMIT, ADDRESS_SPACE_LIMIT),
        ("RLIMIT_CPU", cpu_seconds, cpu_seconds + 1),
        ("RLIMIT_NOFILE", 4, 4),
    ):
        limit = getattr(resource, name, None)
        if limit is None:
            continue
        try:
            resource.setrlimit(limit, (soft, hard))
        except (ValueError, OSError):  # pragma: no cover - platform dependent
            continue


def _child_main(argv: Sequence[str]) -> int:
    timeout_s = float(argv[1]) if len(argv) > 1 else 1.0
    payload, frame_error = _read_bounded(sys.stdin.buffer)
    if frame_error is not None:
        sys.stdout.buffer.write(_encode_frame({"protocol": PROTOCOL_VERSION, "error": frame_error}))
        sys.stdout.buffer.flush()
        return 5

    _apply_limits(timeout_s)

    def _on_alarm(signum: int, frame: Any) -> None:
        raise TimeoutError("policy evaluation exceeded %.3fs" % timeout_s)

    signal.signal(signal.SIGALRM, _on_alarm)
    signal.alarm(max(1, int(math.ceil(timeout_s))))

    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return 2
    try:
        bundle, actions = _load_frame_request(document)
        decision = evaluate(bundle, actions)
    except TimeoutError:
        sys.stdout.buffer.write(_encode_frame({"protocol": PROTOCOL_VERSION, "error": "timeout"}))
        sys.stdout.buffer.flush()
        return 4
    except Exception:
        return _EXIT_WORKER_ERROR

    sys.stdout.buffer.write(_encode_frame({"protocol": PROTOCOL_VERSION, "decision": decision.as_dict()}))
    sys.stdout.buffer.flush()
    return 0


def evaluate_isolated(
    bundle: Bundle | Mapping[str, Any],
    actions: Sequence[Any],
    timeout_s: float = 1.0,
) -> Decision:
    """Evaluate in a fresh, resource-limited child; fail closed on any fault."""
    if not isinstance(bundle, Bundle):
        bundle = load_bundle(bundle)
    timeout = max(float(timeout_s), 0.01)
    try:
        wire_actions = json.loads(json.dumps(list(actions), allow_nan=False))
        request = {
            "protocol": PROTOCOL_VERSION,
            "bundle": bundle.as_dict(),
            "digest": bundle.digest,
            "actions": wire_actions,
        }
        payload = _encode_frame(request)
    except (TypeError, ValueError):
        return worker_failure("unserialisable request", bundle.digest, list(actions))

    try:
        child = subprocess.Popen(
            _child_argv(timeout),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=_child_env(),
            close_fds=True,
        )
    except OSError:
        return worker_failure("spawn error", bundle.digest, wire_actions)

    try:
        raw, _ = child.communicate(payload, timeout=timeout + CHILD_GRACE_S)
    except subprocess.TimeoutExpired:
        child.kill()
        try:
            child.communicate(timeout=1.0)
        except subprocess.TimeoutExpired:  # pragma: no cover - SIGKILL is final
            pass
        return worker_failure("timeout", bundle.digest, wire_actions)

    if child.returncode != 0:
        return worker_failure("crash", bundle.digest, wire_actions)

    document, error = _parse_frame(raw)
    if error is not None:
        return worker_failure(error, bundle.digest, wire_actions)
    reported = document.get("error")
    if reported is not None:
        if not isinstance(reported, str) or not reported:
            return worker_failure("non-json frame", bundle.digest, wire_actions)
        return worker_failure(reported, bundle.digest, wire_actions)

    try:
        decision = Decision.from_dict(document["decision"])
    except (KeyError, TypeError, ValueError):
        return worker_failure("non-json frame", bundle.digest, wire_actions)

    if decision.recompute_digest(bundle.digest, wire_actions) != decision.digest:
        return worker_failure("digest mismatch", bundle.digest, wire_actions)
    if not _decision_is_justified(bundle, decision):
        return worker_failure("inconsistent decision", bundle.digest, wire_actions)
    return decision


if __name__ == "__main__":
    sys.exit(_child_main(sys.argv))
