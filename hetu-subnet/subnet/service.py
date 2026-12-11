#!/usr/bin/env python3
"""Hetu request/response core — wire shapes and policy gates, no SDK imports.

This module is the whole serve-layer contract:

* :class:`RequestEnvelope` is the JSON body a caller signs.
* :func:`verify_request_context` applies every request-side gate and returns a
  refusal string or ``None``; it never raises on hostile input.
* :func:`build_miner_response` answers a validator's witness request with a
  signed witness plus coverage, or with a refusal value.
* :func:`build_validator_response` grades a submitted witness through
  :func:`subnet.validator.grade_witness` and :class:`subnet.validator.EpochLedger`,
  returning the decision, integer score, reason and checks.

Sender identity is *not* part of the envelope: callers pass the
:class:`RequestContext` produced by the authenticated transport, and every
hotkey comparison uses that value.
"""

from __future__ import annotations

import hmac
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from verifier.verify_witness import (
    SPEC_VERSION,
    sign_witness,
    witness_digest,
)

DEFAULT_MAX_AGE_S = 10.0
DEFAULT_MAX_CLOCK_SKEW_S = 2.0

SCENARIO_KEYS = ("manifest", "reproduction", "trace", "boundary", "claim")

REFUSALS = (
    "unauthenticated_sender",
    "malformed_envelope",
    "netuid_mismatch",
    "epoch_mismatch",
    "policy_digest_mismatch",
    "manifest_digest_mismatch",
    "nonce_mismatch",
    "stale_nonce",
    "future_nonce",
    "no_witness",
    "witness_hotkey_mismatch",
    "witness_netuid_mismatch",
    "witness_epoch_mismatch",
)


class ScenarioError(ValueError):
    """The scenario file cannot be turned into a witness."""


@dataclass(frozen=True)
class RequestContext:
    """The authenticated caller of one request.

    ``sender_hotkey`` and ``nonce_ns`` come from the verified transport; the
    request body cannot override either of them.
    """

    sender_hotkey: str
    nonce_ns: int
    received_ns: int


@dataclass(frozen=True)
class RequestEnvelope:
    netuid: int
    epoch: int
    policy_digest: str
    nonce_ns: int
    witness: Mapping[str, Any] | None = None


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def envelope_from(payload: Any) -> RequestEnvelope | None:
    """Parse a request body, or return ``None`` when it is not well formed."""
    if not isinstance(payload, Mapping):
        return None
    netuid = payload.get("netuid")
    epoch = payload.get("epoch")
    policy_digest = payload.get("policy_digest")
    if not _is_int(netuid) or not _is_int(epoch):
        return None
    if not isinstance(policy_digest, str) or not policy_digest:
        return None

    has_nonce = "nonce_ns" in payload
    has_timestamp = "timestamp_ns" in payload
    if not has_nonce and not has_timestamp:
        return None
    nonce = payload.get("nonce_ns") if has_nonce else payload.get("timestamp_ns")
    if not _is_int(nonce):
        return None
    if has_nonce and has_timestamp and payload.get("nonce_ns") != payload.get("timestamp_ns"):
        return None

    witness = payload.get("witness")
    if witness is not None and not isinstance(witness, Mapping):
        return None
    return RequestEnvelope(
        netuid=netuid,
        epoch=epoch,
        policy_digest=policy_digest,
        nonce_ns=nonce,
        witness=witness,
    )


def verify_request_context(
    payload: Mapping[str, Any] | RequestEnvelope | None,
    *,
    sender_hotkey: str,
    expected_netuid: int,
    expected_epoch: int,
    expected_policy_digest: str,
    now_ns: int,
    max_age_s: float = DEFAULT_MAX_AGE_S,
    allowed_skew_s: float = DEFAULT_MAX_CLOCK_SKEW_S,
    auth_nonce_ns: int | None = None,
    require_witness: bool = False,
) -> str | None:
    """Refuse the request context with a code, or return ``None`` to proceed."""
    if not isinstance(sender_hotkey, str) or not sender_hotkey:
        return "unauthenticated_sender"
    envelope = payload if isinstance(payload, RequestEnvelope) else envelope_from(payload)
    if envelope is None:
        return "malformed_envelope"
    if envelope.netuid != expected_netuid:
        return "netuid_mismatch"
    if envelope.epoch != expected_epoch:
        return "epoch_mismatch"
    if not isinstance(expected_policy_digest, str) or not expected_policy_digest:
        return "policy_digest_mismatch"
    if not hmac.compare_digest(envelope.policy_digest, expected_policy_digest):
        return "policy_digest_mismatch"
    if auth_nonce_ns is not None and envelope.nonce_ns != int(auth_nonce_ns):
        return "nonce_mismatch"
    age_ns = int(now_ns) - envelope.nonce_ns
    if age_ns > max_age_s * 1e9:
        return "stale_nonce"
    if -age_ns > allowed_skew_s * 1e9:
        return "future_nonce"

    if envelope.witness is None:
        return "no_witness" if require_witness else None

    declared = envelope.witness.get("miner")
    declared_hotkey = declared.get("hotkey") if isinstance(declared, Mapping) else None
    if declared_hotkey != sender_hotkey:
        return "witness_hotkey_mismatch"
    binding = envelope.witness.get("manifest")
    binding_digest = binding.get("policy_digest") if isinstance(binding, Mapping) else None
    if binding is not None and binding_digest != expected_policy_digest:
        return "manifest_digest_mismatch"
    if envelope.witness.get("netuid") != expected_netuid:
        return "witness_netuid_mismatch"
    if envelope.witness.get("epoch") != expected_epoch:
        return "witness_epoch_mismatch"
    return None


def _miner_refusal(refusal: str, detail: str, *, netuid: int, epoch: int) -> dict:
    return {
        "ok": False,
        "refused": refusal,
        "detail": detail,
        "netuid": netuid,
        "epoch": epoch,
        "witness": None,
        "coverage": {"refused": refusal},
    }


def _validator_refusal(refusal: str, detail: str, *, netuid: int, epoch: int) -> dict:
    return {
        "ok": False,
        "refused": refusal,
        "detail": detail,
        "netuid": netuid,
        "epoch": epoch,
        "decision": "REFUSE",
        "score_ppm": 0,
        "reason": refusal,
        "checks": [],
    }


def build_miner_response(
    payload: Mapping[str, Any] | RequestEnvelope | None,
    *,
    context: RequestContext,
    scenario: Mapping[str, Any],
    private_key_hex: str,
    miner_hotkey: str,
    netuid: int,
    epoch: int,
    max_age_s: float = DEFAULT_MAX_AGE_S,
    allowed_skew_s: float = DEFAULT_MAX_CLOCK_SKEW_S,
    now_ns: int | None = None,
) -> dict:
    """Answer one validator request with a signed witness or a refusal value.

    The witness names ``miner_hotkey`` — the hotkey this miner serves under —
    not the requesting validator, whose identity only gates the request.
    """
    if not isinstance(miner_hotkey, str) or not miner_hotkey:
        return _miner_refusal("miner_unconfigured", "no miner hotkey", netuid=netuid, epoch=epoch)
    manifest = scenario.get("manifest") if isinstance(scenario, Mapping) else None
    expected_digest = manifest.get("policy_digest") if isinstance(manifest, Mapping) else None
    if not isinstance(expected_digest, str) or not expected_digest:
        return _miner_refusal("scenario_unusable", "manifest.policy_digest is missing", netuid=netuid, epoch=epoch)

    refusal = verify_request_context(
        payload,
        sender_hotkey=context.sender_hotkey,
        expected_netuid=netuid,
        expected_epoch=epoch,
        expected_policy_digest=expected_digest,
        now_ns=time.time_ns() if now_ns is None else now_ns,
        max_age_s=max_age_s,
        allowed_skew_s=allowed_skew_s,
        auth_nonce_ns=context.nonce_ns,
    )
    if refusal is not None:
        return _miner_refusal(refusal, "", netuid=netuid, epoch=epoch)

    try:
        body = build_witness(scenario, netuid=netuid, epoch=epoch, hotkey=miner_hotkey)
        signed = sign_witness(body, private_key_hex)
    except (ScenarioError, TypeError, ValueError) as exc:
        return _miner_refusal("signing_failed", str(exc), netuid=netuid, epoch=epoch)

    return {
        "ok": True,
        "netuid": netuid,
        "epoch": epoch,
        "witness": signed,
        "coverage": {
            "steps_executed": len(signed["trace"]),
            "replay_engine": "local",
            "witness_digest": witness_digest(signed).hex(),
        },
    }


def build_validator_response(
    payload: Mapping[str, Any] | RequestEnvelope | None,
    *,
    context: RequestContext,
    manifest: Mapping[str, Any],
    ledger: Any,
    replay_ok: bool,
    prior: list | None = None,
    weights: Mapping[str, int] | None = None,
    run_replay: bool = False,
    trust: Any = None,
    rotation_floor_state: Any = None,
    require_trust: bool = False,
    rotation_ceremonies: Any = None,
    netuid: int,
    epoch: int,
    max_age_s: float = DEFAULT_MAX_AGE_S,
    allowed_skew_s: float = DEFAULT_MAX_CLOCK_SKEW_S,
    now_ns: int | None = None,
) -> dict:
    """Grade one miner submission, returning the decision as data."""
    from subnet.validator import grade_witness

    try:
        expected_digest = manifest_digest(manifest)
    except (TypeError, ValueError, AttributeError) as exc:
        return _validator_refusal("manifest_unusable", str(exc), netuid=netuid, epoch=epoch)

    refusal = verify_request_context(
        payload,
        sender_hotkey=context.sender_hotkey,
        expected_netuid=netuid,
        expected_epoch=epoch,
        expected_policy_digest=expected_digest,
        now_ns=time.time_ns() if now_ns is None else now_ns,
        max_age_s=max_age_s,
        allowed_skew_s=allowed_skew_s,
        auth_nonce_ns=context.nonce_ns,
        require_witness=True,
    )
    if refusal is not None:
        return _validator_refusal(refusal, "", netuid=netuid, epoch=epoch)

    envelope = payload if isinstance(payload, RequestEnvelope) else envelope_from(payload)
    if envelope is None or envelope.witness is None:
        return _validator_refusal("malformed_envelope", "", netuid=netuid, epoch=epoch)
    try:
        verdict = grade_witness(
            envelope.witness,
            manifest=manifest,
            replay_ok=replay_ok,
            prior=prior,
            sender_hotkey=context.sender_hotkey,
            weights=weights,
            run_replay=run_replay,
            trust=trust,
            rotation_floor_state=rotation_floor_state,
            require_trust=require_trust,
            rotation_ceremonies=rotation_ceremonies,
        )
    except (TypeError, ValueError, AttributeError) as exc:
        return _validator_refusal("grading_failed", str(exc), netuid=netuid, epoch=epoch)

    entry = ledger.record(context.sender_hotkey, verdict)
    return {
        "ok": True,
        "netuid": netuid,
        "epoch": epoch,
        "decision": entry["decision"],
        "score_ppm": entry["score_ppm"],
        "reason": entry.get("reason", ""),
        "checks": [check.as_dict() for check in verdict.checks],
        "digest": entry.get("digest", verdict.digest),
        "sender_hotkey": context.sender_hotkey,
    }


def manifest_digest(manifest: Mapping[str, Any]) -> str:
    """BLAKE3 of the canonical manifest (``signature`` member excluded)."""
    return witness_digest(manifest).hex()


def load_scenario(path: Path) -> dict:
    import json

    payload = json.loads(path.read_text(encoding="utf-8"))
    missing = [key for key in SCENARIO_KEYS if key not in payload]
    if missing:
        raise ScenarioError("%s is missing %s" % (path, ", ".join(missing)))
    return payload


def build_witness(
    scenario: Mapping[str, Any],
    *,
    netuid: int,
    epoch: int,
    hotkey: str,
) -> dict:
    """Assemble the unsigned witness body; the miner signs it afterwards."""
    manifest = dict(scenario["manifest"])
    if "policy_digest" not in manifest:
        raise ScenarioError(
            "manifest.policy_digest is required: the witness must bind to exactly "
            "one signed manifest, and the validator will recompute it"
        )
    manifest_binding = {
        key: manifest[key]
        for key in ("policy_id", "policy_digest", "issuer_hotkey", "nonce")
        if key in manifest
    }
    return {
        "spec_version": SPEC_VERSION,
        "netuid": int(netuid),
        "epoch": int(epoch),
        "manifest": manifest_binding,
        "reproduction": dict(scenario["reproduction"]),
        "trace": list(scenario["trace"]),
        "boundary": dict(scenario["boundary"]),
        "claim": dict(scenario["claim"]),
        "miner": {"hotkey": hotkey},
    }
