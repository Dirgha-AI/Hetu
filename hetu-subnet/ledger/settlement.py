#!/usr/bin/env python3
"""Deterministic settlement state machine with an auditable receipt chain.

A settlement job moves through a small, explicit state graph:

    created ──fund──▶ funded ──deliver──▶ delivered ──settle──▶ settled
       │                │                   │  │
       │ cancel         │ expire/refund     │  └─dispute─▶ disputed ─resolve─▶ resolved
       ▼                ▼                   │                  │
   cancelled        expired ◀──────────────┘                  │
                       │                                       │
                       └─────────refund─────────▶ refunded ◀───┘ (expire/refund)

Every transition is a pure function of the persisted job document, the
command, and an explicit integer timestamp ``at`` (no wall clock is read).
The table in ``TRANSITIONS`` is the single source of truth for which action
is structurally possible from which state; guards add the time, escrow and
payload checks, and role authorization binds the actor identity to the job's
``client`` / ``provider`` / ``evaluator``.

Two properties are load-bearing:

* **Idempotency.** Every command carries a non-empty ``idempotency_key``. A
  retry with the same key and the same action/actor/payload returns the
  original receipt with ``replayed=True`` and does not mutate the job. The
  same key with a different request, or a fresh key for a transition that has
  already happened, is rejected. A second ``settle`` can therefore never
  release escrow twice.
* **Unblockable expiry refund.** At or after ``expires_at`` no ordinary
  transition is accepted (``settle``, ``resolve``, ``dispute``, ``deliver``,
  ``fund`` and ``cancel`` all fail their time guard). ``expire`` and
  ``refund`` are permissionless: any actor, including the counterparty or an
  observer, can call them. Any state that still holds escrow at expiry can be
  moved directly to ``refunded`` by anyone, and ``expire`` keeps the escrow
  refundable. A counterparty cannot strand funds by withholding a signature
  or an evaluation.

The persisted document is canonical JSON (RFC 8785) with a hash-chained list
of receipts: each receipt stores ``prev_receipt_digest`` and its own
``receipt_digest`` (BLAKE3 over the canonical receipt body). ``verify_job``
re-derives the chain and the idempotency table, so editing a past transition
or the current state is detected offline.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from verifier.verify_witness import (  # noqa: E402
    CanonicalisationError,
    _is_hex64,
    blake3_hex,
    canonicalise,
)

JOB_SCHEMA = "hetu-settlement-job/1"
RECEIPT_SCHEMA = "hetu-settlement-receipt/1"

# States
CREATED = "created"
FUNDED = "funded"
DELIVERED = "delivered"
SETTLED = "settled"
DISPUTED = "disputed"
RESOLVED = "resolved"
EXPIRED = "expired"
REFUNDED = "refunded"
CANCELLED = "cancelled"
STATES = (
    CREATED,
    FUNDED,
    DELIVERED,
    SETTLED,
    DISPUTED,
    RESOLVED,
    EXPIRED,
    REFUNDED,
    CANCELLED,
)
TERMINAL_STATES = frozenset((SETTLED, RESOLVED, REFUNDED, CANCELLED))

# Roles
ROLE_CLIENT = "client"
ROLE_PROVIDER = "provider"
ROLE_EVALUATOR = "evaluator"
ROLE_OBSERVER = "observer"
ROLES = (ROLE_CLIENT, ROLE_PROVIDER, ROLE_EVALUATOR, ROLE_OBSERVER)
ANY_ROLES = ROLES

# Actions
FUND = "fund"
DELIVER = "deliver"
SETTLE = "settle"
DISPUTE = "dispute"
RESOLVE = "resolve"
EXPIRE = "expire"
REFUND = "refund"
CANCEL = "cancel"
ACTIONS = (FUND, DELIVER, SETTLE, DISPUTE, RESOLVE, EXPIRE, REFUND, CANCEL)
PERMISSIONLESS_ACTIONS = frozenset((EXPIRE, REFUND))

# (state, action) -> (to_state, allowed_roles). Guards are applied separately.
TRANSITIONS: dict[str, dict[str, tuple[str, tuple[str, ...]]]] = {
    CREATED: {
        FUND: (FUNDED, (ROLE_CLIENT,)),
        CANCEL: (CANCELLED, (ROLE_CLIENT,)),
        EXPIRE: (EXPIRED, ANY_ROLES),
    },
    FUNDED: {
        DELIVER: (DELIVERED, (ROLE_PROVIDER,)),
        EXPIRE: (EXPIRED, ANY_ROLES),
        REFUND: (REFUNDED, ANY_ROLES),
    },
    DELIVERED: {
        SETTLE: (SETTLED, (ROLE_EVALUATOR,)),
        DISPUTE: (DISPUTED, (ROLE_CLIENT, ROLE_EVALUATOR)),
        EXPIRE: (EXPIRED, ANY_ROLES),
        REFUND: (REFUNDED, ANY_ROLES),
    },
    DISPUTED: {
        RESOLVE: (RESOLVED, (ROLE_EVALUATOR,)),
        EXPIRE: (EXPIRED, ANY_ROLES),
        REFUND: (REFUNDED, ANY_ROLES),
    },
    EXPIRED: {
        REFUND: (REFUNDED, ANY_ROLES),
    },
    SETTLED: {},
    RESOLVED: {},
    REFUNDED: {},
    CANCELLED: {},
}

RESOLUTION_OUTCOMES = ("provider", "client")


class SettlementError(ValueError):
    """A job or command is malformed, unauthorized, or not allowed now."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__("%s: %s" % (code, message))


def _fail(code: str, message: str) -> None:
    raise SettlementError(code, message)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value)


def _require_int(name: str, value: Any, *, minimum: int = 0, code: str = "INVALID_JOB") -> int:
    if not _is_int(value) or value < minimum:
        _fail(code, "%s must be an integer >= %d, got %r" % (name, minimum, value))
    return value


def _require_nonempty(name: str, value: Any, *, code: str = "INVALID_JOB") -> str:
    if not _is_nonempty_str(value):
        _fail(code, "%s must be a non-empty string, got %r" % (name, value))
    return value


def _canonical_bytes(value: Any, *, code: str, what: str) -> bytes:
    try:
        return canonicalise(value)
    except CanonicalisationError as exc:
        _fail(code, "%s is not canonical JSON: %s" % (what, exc))
    raise AssertionError("unreachable")


def _digest(value: Any, *, code: str = "CORRUPT_STORE", what: str = "value") -> str:
    return blake3_hex(_canonical_bytes(value, code=code, what=what))


def _receipt_digest(receipt: Mapping[str, Any]) -> str:
    body = {key: value for key, value in receipt.items() if key != "receipt_digest"}
    return _digest(body, what="receipt body")


def _fingerprint(job_id: str, action: str, actor: Mapping[str, Any], payload: Mapping[str, Any]) -> str:
    return _digest(
        {"job_id": job_id, "action": action, "actor": dict(actor), "payload": dict(payload)},
        what="command fingerprint",
    )


def new_job(
    *,
    job_id: str,
    client: str,
    provider: str,
    evaluator: str,
    amount: int,
    expires_at: int,
    dispute_window_secs: int,
    at: int,
) -> dict:
    """Create and validate the initial ``created`` job document."""
    _require_nonempty("job_id", job_id)
    _require_nonempty("client", client)
    _require_nonempty("provider", provider)
    _require_nonempty("evaluator", evaluator)
    _require_int("amount", amount, minimum=1)
    _require_int("expires_at", expires_at, minimum=0)
    _require_int("dispute_window_secs", dispute_window_secs, minimum=0)
    _require_int("created_at", at, minimum=0)
    if at >= expires_at:
        _fail("INVALID_JOB", "job must be created before expires_at (created_at=%d, expires_at=%d)" % (at, expires_at))
    job = {
        "schema": JOB_SCHEMA,
        "job_id": job_id,
        "client": client,
        "provider": provider,
        "evaluator": evaluator,
        "amount": amount,
        "expires_at": expires_at,
        "dispute_window_secs": dispute_window_secs,
        "created_at": at,
        "state": CREATED,
        "escrow": 0,
        "delivered_at": None,
        "delivered_digest": None,
        "dispute_opened_at": None,
        "resolution": None,
        "expired_at": None,
        "refunded_at": None,
        "receipts": [],
        "idempotency": {},
    }
    verify_job(job)
    return job


def _validate_command(command: Mapping[str, Any]) -> tuple[str, dict, int, str, dict]:
    if not isinstance(command, Mapping):
        _fail("INVALID_COMMAND", "command must be a mapping")
    action = command.get("action")
    if action not in ACTIONS:
        _fail("INVALID_COMMAND", "unknown action %r" % (action,))
    actor = command.get("actor")
    if not isinstance(actor, Mapping):
        _fail("INVALID_COMMAND", "actor must be a mapping with id and role")
    actor_id = _require_nonempty("actor.id", actor.get("id"), code="INVALID_COMMAND")
    role = actor.get("role")
    if role not in ROLES:
        _fail("INVALID_COMMAND", "actor.role must be one of %s, got %r" % (", ".join(ROLES), role))
    at = _require_int("at", command.get("at"), code="INVALID_COMMAND")
    key = _require_nonempty("idempotency_key", command.get("idempotency_key"), code="INVALID_COMMAND")
    payload = command.get("payload", {})
    if not isinstance(payload, Mapping):
        _fail("INVALID_COMMAND", "payload must be a mapping")
    # Reject floats and other non-canonical values up front, and normalise to
    # plain JSON containers so a Mapping subclass cannot change after the fact.
    payload_copy = json.loads(
        _canonical_bytes(dict(payload), code="INVALID_PAYLOAD", what="payload").decode("utf-8")
    )
    if not isinstance(payload_copy, dict):
        _fail("INVALID_PAYLOAD", "payload must be a JSON object")
    return action, {"id": actor_id, "role": role}, at, key, payload_copy


def _validate_payload(action: str, payload: Mapping[str, Any]) -> None:
    if action == DELIVER:
        digest = payload.get("deliverable_digest")
        if not _is_hex64(digest):
            _fail("INVALID_PAYLOAD", "deliver requires deliverable_digest as 64 lowercase hex digits")
    elif action in (SETTLE, RESOLVE):
        digest = payload.get("attestation_digest")
        if not _is_hex64(digest):
            _fail("INVALID_PAYLOAD", "%s requires attestation_digest as 64 lowercase hex digits" % action)
        if action == RESOLVE and payload.get("outcome") not in RESOLUTION_OUTCOMES:
            _fail("INVALID_PAYLOAD", "resolve requires outcome in %s" % (RESOLUTION_OUTCOMES,))
    elif action == DISPUTE:
        reason = payload.get("reason")
        if not _is_nonempty_str(reason):
            _fail("INVALID_PAYLOAD", "dispute requires a non-empty reason")
        if "evidence_digest" in payload and not _is_hex64(payload.get("evidence_digest")):
            _fail("INVALID_PAYLOAD", "evidence_digest must be 64 lowercase hex digits when present")


def _authorize(job: Mapping[str, Any], action: str, actor: Mapping[str, Any], allowed_roles: tuple[str, ...]) -> None:
    if action in PERMISSIONLESS_ACTIONS:
        # Any valid actor (client, provider, evaluator or observer) may expire
        # or refund; this is what makes the expiry refund unblockable.
        return
    role = actor["role"]
    if role not in allowed_roles:
        _fail(
            "UNAUTHORIZED",
            "role %s cannot %s a job in state %s" % (role, action, job["state"]),
        )
    if actor["id"] != job.get(role):
        _fail(
            "UNAUTHORIZED",
            "actor %r is not the job %s (%r)" % (actor["id"], role, job.get(role)),
        )


def _check_guards(job: Mapping[str, Any], action: str, at: int) -> None:
    expires_at = job["expires_at"]
    if action in (FUND, CANCEL, DELIVER, SETTLE, DISPUTE, RESOLVE):
        if at >= expires_at:
            _fail(
                "GUARD_FAILED",
                "%s is not allowed at or after expires_at (%d >= %d)" % (action, at, expires_at),
            )
    if action == SETTLE:
        ready_at = job["delivered_at"] + job["dispute_window_secs"]
        if at < ready_at:
            _fail(
                "GUARD_FAILED",
                "settle is not allowed during the dispute window (%d < %d)" % (at, ready_at),
            )
    if action == DISPUTE:
        close_at = job["delivered_at"] + job["dispute_window_secs"]
        if at >= close_at:
            _fail(
                "GUARD_FAILED",
                "dispute window is closed (%d >= %d)" % (at, close_at),
            )
    if action == EXPIRE:
        if at < expires_at:
            _fail(
                "GUARD_FAILED",
                "expire is not allowed before expires_at (%d < %d)" % (at, expires_at),
            )
    if action == REFUND:
        if at < expires_at:
            _fail(
                "GUARD_FAILED",
                "refund is not allowed before expires_at (%d < %d)" % (at, expires_at),
            )
        if job["escrow"] <= 0:
            _fail("GUARD_FAILED", "refund is not allowed because no funds are escrowed")


def _apply_action(
    job: dict, action: str, at: int, payload: Mapping[str, Any], to_state: str
) -> None:
    if action == FUND:
        job["escrow"] = job["amount"]
    elif action == DELIVER:
        job["delivered_at"] = at
        job["delivered_digest"] = payload["deliverable_digest"]
    elif action == SETTLE:
        job["escrow"] = 0
        job["resolution"] = "provider"
    elif action == DISPUTE:
        job["dispute_opened_at"] = at
    elif action == RESOLVE:
        job["escrow"] = 0
        job["resolution"] = payload["outcome"]
    elif action == EXPIRE:
        job["expired_at"] = at
    elif action == REFUND:
        job["escrow"] = 0
        job["resolution"] = "client"
        job["refunded_at"] = at
    elif action == CANCEL:
        job["escrow"] = 0
    job["state"] = to_state


def step(job: Mapping[str, Any], command: Mapping[str, Any]) -> dict:
    """Apply one command to ``job`` without mutating the input.

    Returns ``{"job": updated_job, "receipt": receipt, "replayed": bool}``.
    A successful transition appends one hash-chained receipt and records the
    idempotency key; an exact retry returns the original receipt unchanged.
    """
    verify_job(job)
    action, actor, at, key, payload = _validate_command(command)
    fingerprint = _fingerprint(job["job_id"], action, actor, payload)

    existing = job["idempotency"].get(key)
    if existing is not None:
        if existing["fingerprint"] != fingerprint:
            _fail(
                "IDEMPOTENCY_CONFLICT",
                "idempotency_key %r was already used for a different command" % key,
            )
        seq = existing["seq"]
        receipt = copy.deepcopy(job["receipts"][seq])
        return {"job": copy.deepcopy(dict(job)), "receipt": receipt, "replayed": True}

    state = job["state"]
    transition = TRANSITIONS.get(state, {}).get(action)
    if transition is None:
        _fail("INVALID_TRANSITION", "action %s is not allowed from state %s" % (action, state))
    to_state, allowed_roles = transition
    _authorize(job, action, actor, allowed_roles)
    _check_guards(job, action, at)
    _validate_payload(action, payload)

    updated = copy.deepcopy(dict(job))
    escrow_before = updated["escrow"]
    _apply_action(updated, action, at, payload, to_state)
    seq = len(updated["receipts"])
    prev_digest = updated["receipts"][-1]["receipt_digest"] if updated["receipts"] else None
    receipt_body = {
        "schema": RECEIPT_SCHEMA,
        "job_id": updated["job_id"],
        "seq": seq,
        "action": action,
        "actor": actor,
        "from_state": state,
        "to_state": to_state,
        "at": at,
        "idempotency_key": key,
        "payload": payload,
        "escrow_before": escrow_before,
        "escrow_after": updated["escrow"],
        "prev_receipt_digest": prev_digest,
    }
    receipt = dict(receipt_body)
    receipt["receipt_digest"] = _digest(receipt_body, what="receipt body")
    updated["receipts"].append(receipt)
    updated["idempotency"][key] = {
        "fingerprint": fingerprint,
        "seq": seq,
        "receipt_digest": receipt["receipt_digest"],
    }
    verify_job(updated)
    return {"job": updated, "receipt": copy.deepcopy(receipt), "replayed": False}


def verify_job(job: Mapping[str, Any]) -> dict:
    """Re-derive the receipt chain and state; raise ``SettlementError`` on drift."""
    if not isinstance(job, Mapping):
        _fail("CORRUPT_STORE", "job document must be an object")
    if job.get("schema") != JOB_SCHEMA:
        _fail("CORRUPT_STORE", "unsupported job schema %r" % (job.get("schema"),))
    for field in ("job_id", "client", "provider", "evaluator"):
        if not _is_nonempty_str(job.get(field)):
            _fail("CORRUPT_STORE", "job %s must be a non-empty string" % field)
    for field, minimum in (("amount", 1), ("expires_at", 0), ("dispute_window_secs", 0), ("created_at", 0)):
        value = job.get(field)
        if not _is_int(value) or value < minimum:
            _fail("CORRUPT_STORE", "job %s must be an integer >= %d" % (field, minimum))
    if job["created_at"] >= job["expires_at"]:
        _fail("CORRUPT_STORE", "job created_at must be before expires_at")
    state = job.get("state")
    if state not in STATES:
        _fail("CORRUPT_STORE", "unknown job state %r" % (state,))
    escrow = job.get("escrow")
    if not _is_int(escrow) or not 0 <= escrow <= job["amount"]:
        _fail("CORRUPT_STORE", "job escrow must be an integer between 0 and amount")
    for field in ("delivered_at", "dispute_opened_at", "expired_at", "refunded_at"):
        value = job.get(field)
        if value is not None and (not _is_int(value) or value < 0):
            _fail("CORRUPT_STORE", "job %s must be null or a non-negative integer" % field)
    if job.get("delivered_digest") is not None and not _is_hex64(job.get("delivered_digest")):
        _fail("CORRUPT_STORE", "job delivered_digest must be null or 64 lowercase hex digits")
    if job.get("resolution") is not None and job.get("resolution") not in RESOLUTION_OUTCOMES:
        _fail("CORRUPT_STORE", "job resolution must be null, provider or client")
    receipts = job.get("receipts")
    if not isinstance(receipts, list):
        _fail("CORRUPT_STORE", "job receipts must be a list")
    idempotency = job.get("idempotency")
    if not isinstance(idempotency, Mapping):
        _fail("CORRUPT_STORE", "job idempotency must be an object")

    expected_from = CREATED
    expected_escrow = 0
    previous_digest: str | None = None
    seen_keys: set[str] = set()
    shadow = {
        "job_id": job["job_id"],
        "client": job["client"],
        "provider": job["provider"],
        "evaluator": job["evaluator"],
        "amount": job["amount"],
        "expires_at": job["expires_at"],
        "dispute_window_secs": job["dispute_window_secs"],
        "state": CREATED,
        "escrow": 0,
        "delivered_at": None,
        "delivered_digest": None,
        "dispute_opened_at": None,
        "resolution": None,
        "expired_at": None,
        "refunded_at": None,
    }
    for index, receipt in enumerate(receipts):
        if not isinstance(receipt, Mapping):
            _fail("CORRUPT_STORE", "receipt %d is not an object" % index)
        if receipt.get("schema") != RECEIPT_SCHEMA:
            _fail("CORRUPT_STORE", "receipt %d has unsupported schema" % index)
        if receipt.get("job_id") != job["job_id"]:
            _fail("CORRUPT_STORE", "receipt %d belongs to another job" % index)
        if receipt.get("seq") != index:
            _fail("CORRUPT_STORE", "receipt %d has seq %r" % (index, receipt.get("seq")))
        if receipt.get("from_state") != expected_from:
            _fail("CORRUPT_STORE", "receipt %d from_state %r does not continue the chain" % (index, receipt.get("from_state")))
        action = receipt.get("action")
        transition = TRANSITIONS.get(expected_from, {}).get(action)
        if transition is None or transition[0] != receipt.get("to_state"):
            _fail("CORRUPT_STORE", "receipt %d is not a legal transition" % index)
        if receipt.get("escrow_before") != expected_escrow:
            _fail("CORRUPT_STORE", "receipt %d escrow_before does not match" % index)
        if not _is_int(receipt.get("escrow_after")) or not 0 <= receipt["escrow_after"] <= job["amount"]:
            _fail("CORRUPT_STORE", "receipt %d escrow_after is invalid" % index)
        if receipt.get("prev_receipt_digest") != previous_digest:
            _fail("CORRUPT_STORE", "receipt %d prev_receipt_digest does not match" % index)
        if receipt.get("receipt_digest") != _receipt_digest(receipt):
            _fail("CORRUPT_STORE", "receipt %d receipt_digest does not match its body" % index)
        key = receipt.get("idempotency_key")
        if not _is_nonempty_str(key) or key in seen_keys:
            _fail("CORRUPT_STORE", "receipt %d has an invalid or duplicate idempotency_key" % index)
        seen_keys.add(key)
        actor = receipt.get("actor")
        if not isinstance(actor, Mapping) or not _is_nonempty_str(actor.get("id")) or actor.get("role") not in ROLES:
            _fail("CORRUPT_STORE", "receipt %d has an invalid actor" % index)
        payload = receipt.get("payload")
        if not isinstance(payload, Mapping):
            _fail("CORRUPT_STORE", "receipt %d has an invalid payload" % index)
        if not _is_int(receipt.get("at")) or receipt["at"] < 0:
            _fail("CORRUPT_STORE", "receipt %d has an invalid timestamp" % index)
        expected_fp = _fingerprint(job["job_id"], action, actor, payload)
        entry = idempotency.get(key)
        if not isinstance(entry, Mapping):
            _fail("CORRUPT_STORE", "idempotency entry for %r is missing" % key)
        if entry.get("fingerprint") != expected_fp:
            _fail("CORRUPT_STORE", "idempotency fingerprint for %r does not match" % key)
        if entry.get("seq") != index or entry.get("receipt_digest") != receipt["receipt_digest"]:
            _fail("CORRUPT_STORE", "idempotency entry for %r points at the wrong receipt" % key)
        # Replay the transition against the shadow job so a re-hashed but
        # illegal receipt (wrong role, guard, or payload) is still refused.
        try:
            _authorize(shadow, action, actor, transition[1])
            _check_guards(shadow, action, receipt["at"])
            _validate_payload(action, payload)
        except SettlementError as exc:
            _fail("CORRUPT_STORE", "receipt %d violates its transition rules: %s" % (index, exc))
        _apply_action(shadow, action, receipt["at"], payload, transition[0])
        if shadow["escrow"] != receipt["escrow_after"]:
            _fail("CORRUPT_STORE", "receipt %d escrow_after does not follow from the transition" % index)
        expected_from = receipt["to_state"]
        expected_escrow = receipt["escrow_after"]
        previous_digest = receipt["receipt_digest"]

    if len(idempotency) != len(seen_keys):
        _fail("CORRUPT_STORE", "idempotency table has entries with no receipt")
    if state != expected_from:
        _fail("CORRUPT_STORE", "job state %r does not match the receipt chain (%r)" % (state, expected_from))
    if escrow != expected_escrow:
        _fail("CORRUPT_STORE", "job escrow %r does not match the receipt chain (%r)" % (escrow, expected_escrow))
    for field in (
        "delivered_at",
        "delivered_digest",
        "dispute_opened_at",
        "resolution",
        "expired_at",
        "refunded_at",
    ):
        if job.get(field) != shadow[field]:
            _fail("CORRUPT_STORE", "job %s does not match the receipt chain" % field)
    return {
        "ok": True,
        "job_id": job["job_id"],
        "state": state,
        "escrow": escrow,
        "receipts": len(receipts),
        "head_digest": previous_digest,
    }


class SettlementStore:
    """One job document persisted as a canonical JSON file with atomic writes."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)

    def create(
        self,
        *,
        job_id: str,
        client: str,
        provider: str,
        evaluator: str,
        amount: int,
        expires_at: int,
        dispute_window_secs: int,
        at: int,
    ) -> dict:
        if self.path.exists():
            _fail("JOB_EXISTS", "settlement file already exists: %s" % self.path)
        job = new_job(
            job_id=job_id,
            client=client,
            provider=provider,
            evaluator=evaluator,
            amount=amount,
            expires_at=expires_at,
            dispute_window_secs=dispute_window_secs,
            at=at,
        )
        self._write(job)
        return job

    def load(self) -> dict:
        if not self.path.is_file():
            _fail("JOB_NOT_FOUND", "settlement file does not exist: %s" % self.path)
        try:
            document = json.loads(self.path.read_text(encoding="utf-8"))
        except OSError as exc:
            _fail("CORRUPT_STORE", "cannot read %s: %s" % (self.path, exc))
        except json.JSONDecodeError as exc:
            _fail("CORRUPT_STORE", "cannot parse %s: %s" % (self.path, exc))
        if not isinstance(document, dict):
            _fail("CORRUPT_STORE", "job document must be a JSON object")
        verify_job(document)
        return document

    def apply(self, command: Mapping[str, Any]) -> dict:
        job = self.load()
        result = step(job, command)
        if not result["replayed"]:
            self._write(result["job"])
        return result

    def verify(self) -> dict:
        return verify_job(self.load())

    def _write(self, job: Mapping[str, Any]) -> None:
        verify_job(job)
        text = json.dumps(job, indent=2, sort_keys=True) + "\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(self.path.parent),
            prefix=".%s." % self.path.name,
            suffix=".tmp",
            delete=False,
        )
        temp_path = Path(handle.name)
        try:
            with handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(str(temp_path), str(self.path))
        except BaseException:
            try:
                temp_path.unlink()
            except OSError:
                pass
            raise


def _payload_from_text(text: str | None) -> dict:
    if text is None:
        return {}
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("--payload is not valid JSON: %s" % exc) from exc
    if not isinstance(value, dict):
        raise ValueError("--payload must be a JSON object")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="settlement",
        description="Deterministic settlement state machine over a persisted job file.",
        epilog=(
            "exit codes: 0 success, 2 unusable input (file/JSON), "
            "3 refused (invalid job, authorization, guard, idempotency or corrupt store)"
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_parser = subparsers.add_parser("create", help="create a new job in state created")
    create_parser.add_argument("--file", required=True, type=Path)
    create_parser.add_argument("--job-id", required=True)
    create_parser.add_argument("--client", required=True)
    create_parser.add_argument("--provider", required=True)
    create_parser.add_argument("--evaluator", required=True)
    create_parser.add_argument("--amount", required=True, type=int)
    create_parser.add_argument("--expires-at", required=True, type=int)
    create_parser.add_argument("--dispute-window", required=True, type=int)
    create_parser.add_argument("--at", required=True, type=int)

    apply_parser = subparsers.add_parser("apply", help="apply one command and print the result")
    apply_parser.add_argument("--file", required=True, type=Path)
    apply_parser.add_argument("--action", required=True, choices=ACTIONS)
    apply_parser.add_argument("--actor-id", required=True)
    apply_parser.add_argument("--role", required=True, choices=ROLES)
    apply_parser.add_argument("--idempotency-key", required=True)
    apply_parser.add_argument("--at", required=True, type=int)
    apply_parser.add_argument("--payload", default=None, help="JSON object with action-specific fields")

    show_parser = subparsers.add_parser("show", help="print the persisted job document")
    show_parser.add_argument("--file", required=True, type=Path)

    verify_parser = subparsers.add_parser("verify", help="verify the receipt chain and state")
    verify_parser.add_argument("--file", required=True, type=Path)

    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            store = SettlementStore(args.file)
            job = store.create(
                job_id=args.job_id,
                client=args.client,
                provider=args.provider,
                evaluator=args.evaluator,
                amount=args.amount,
                expires_at=args.expires_at,
                dispute_window_secs=args.dispute_window,
                at=args.at,
            )
            print(json.dumps(job, indent=2, sort_keys=True))
            return 0
        if args.command == "apply":
            store = SettlementStore(args.file)
            command = {
                "action": args.action,
                "actor": {"id": args.actor_id, "role": args.role},
                "at": args.at,
                "idempotency_key": args.idempotency_key,
                "payload": _payload_from_text(args.payload),
            }
            result = store.apply(command)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0
        if args.command == "show":
            store = SettlementStore(args.file)
            print(json.dumps(store.load(), indent=2, sort_keys=True))
            return 0
        if args.command == "verify":
            store = SettlementStore(args.file)
            print(json.dumps(store.verify(), indent=2, sort_keys=True))
            return 0
    except SettlementError as exc:
        print("settlement refused: %s" % exc, file=sys.stderr)
        return 3
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print("cannot read or write settlement file: %s" % exc, file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
