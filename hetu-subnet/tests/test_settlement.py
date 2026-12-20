#!/usr/bin/env python3
"""Property-style tests for the deterministic settlement state machine.

The matrix tests enumerate every ``(state, action)`` pair and every role /
actor identity, the property tests assert that an expiry refund is reachable
by any actor from every escrowed state at or after ``expires_at`` and that no
other action can be accepted at that point, and the replay tests assert that
idempotency keys and the terminal states prevent double settlement.
"""

from __future__ import annotations

import copy
import io
import json
import random
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from verifier.verify_witness import blake3_hex, canonicalise  # noqa: E402

from ledger import settlement as settlement_mod  # noqa: E402
from ledger.settlement import (  # noqa: E402
    ACTIONS,
    CANCELLED,
    CREATED,
    DELIVERED,
    DISPUTED,
    EXPIRED,
    FUNDED,
    REFUNDED,
    RESOLVED,
    ROLES,
    SETTLED,
    STATES,
    SettlementError,
    SettlementStore,
    TRANSITIONS,
    new_job,
    step,
    verify_job,
)

CLIENT = "client-1"
PROVIDER = "provider-1"
EVALUATOR = "evaluator-1"
OBSERVER = "observer-1"
D1 = "a" * 64
D2 = "b" * 64

# Defaults used by the job builders: created at 100, expires at 1000,
# dispute window 50s, delivered at 200 -> dispute until 250, settle from 250.
CREATE_AT = 100
EXPIRES_AT = 1000
WINDOW = 50
FUND_AT = 110
DELIVER_AT = 200
DISPUTE_AT = 210
RESOLVE_AT = 220
SETTLE_AT = 300


def _cmd(action: str, role: str, actor_id: str, key: str, at: int, payload=None) -> dict:
    command = {
        "action": action,
        "actor": {"id": actor_id, "role": role},
        "at": at,
        "idempotency_key": key,
    }
    if payload is not None:
        command["payload"] = payload
    return command


def _payload(action: str, *, outcome: str = "provider") -> dict:
    if action == "deliver":
        return {"deliverable_digest": D1}
    if action == "settle":
        return {"attestation_digest": D2}
    if action == "resolve":
        return {"attestation_digest": D2, "outcome": outcome}
    if action == "dispute":
        return {"reason": "delivered output does not match the manifest"}
    return {}


def _base_job(job_id: str = "job-1") -> dict:
    return new_job(
        job_id=job_id,
        client=CLIENT,
        provider=PROVIDER,
        evaluator=EVALUATOR,
        amount=10_000,
        expires_at=EXPIRES_AT,
        dispute_window_secs=WINDOW,
        at=CREATE_AT,
    )


def _run(job: dict, action: str, role: str, actor_id: str, key: str, at: int, payload=None) -> dict:
    return step(job, _cmd(action, role, actor_id, key, at, payload))


def _job_in_state(state: str, job_id: str = "job-1") -> dict:
    job = _base_job(job_id)
    if state == CREATED:
        return job
    if state == CANCELLED:
        return _run(job, "cancel", "client", CLIENT, "b-cancel", FUND_AT)["job"]
    job = _run(job, "fund", "client", CLIENT, "b-fund", FUND_AT)["job"]
    if state == FUNDED:
        return job
    if state == EXPIRED:
        return _run(job, "expire", "observer", OBSERVER, "b-expire", EXPIRES_AT)["job"]
    job = _run(job, "deliver", "provider", PROVIDER, "b-deliver", DELIVER_AT, _payload("deliver"))["job"]
    if state == DELIVERED:
        return job
    if state == SETTLED:
        return _run(job, "settle", "evaluator", EVALUATOR, "b-settle", SETTLE_AT, _payload("settle"))["job"]
    if state == REFUNDED:
        job = _run(job, "expire", "observer", OBSERVER, "b-expire", EXPIRES_AT)["job"]
        return _run(job, "refund", "observer", OBSERVER, "b-refund", EXPIRES_AT + 1)["job"]
    job = _run(job, "dispute", "client", CLIENT, "b-dispute", DISPUTE_AT, _payload("dispute"))["job"]
    if state == DISPUTED:
        return job
    if state == RESOLVED:
        return _run(
            job, "resolve", "evaluator", EVALUATOR, "b-resolve", RESOLVE_AT, _payload("resolve")
        )["job"]
    raise AssertionError("unknown state %r" % state)


def _actor_for(action: str) -> tuple[str, str]:
    if action in ("fund", "cancel"):
        return "client", CLIENT
    if action == "deliver":
        return "provider", PROVIDER
    if action in ("settle", "resolve"):
        return "evaluator", EVALUATOR
    if action == "dispute":
        return "client", CLIENT
    return "observer", OBSERVER


def _time_for(action: str) -> int:
    if action in ("fund", "cancel", "deliver"):
        return 150
    if action == "settle":
        return SETTLE_AT
    if action == "dispute":
        return DISPUTE_AT
    if action == "resolve":
        return RESOLVE_AT
    return EXPIRES_AT


def _command_for(state: str, action: str, key: str = "matrix-key") -> dict:
    role, actor_id = _actor_for(action)
    return _cmd(action, role, actor_id, key, _time_for(action), _payload(action))


class TestJobValidation(unittest.TestCase):
    def test_new_job_initial_document(self):
        job = _base_job()
        self.assertEqual(job["schema"], settlement_mod.JOB_SCHEMA)
        self.assertEqual(job["state"], CREATED)
        self.assertEqual(job["escrow"], 0)
        self.assertEqual(job["receipts"], [])
        self.assertEqual(job["idempotency"], {})
        self.assertTrue(verify_job(job)["ok"])

    def test_new_job_rejects_bad_fields(self):
        valid = dict(
            job_id="j",
            client=CLIENT,
            provider=PROVIDER,
            evaluator=EVALUATOR,
            amount=100,
            expires_at=1000,
            dispute_window_secs=10,
            at=100,
        )
        bad_updates = [
            {"job_id": ""},
            {"client": ""},
            {"provider": 7},
            {"evaluator": None},
            {"amount": 0},
            {"amount": -1},
            {"amount": True},
            {"amount": 1.5},
            {"expires_at": -1},
            {"dispute_window_secs": -1},
            {"at": -1},
            {"at": 1000},
            {"at": 2000},
            {"at": True},
        ]
        for update in bad_updates:
            with self.subTest(update=update):
                params = dict(valid, **update)
                with self.assertRaises(SettlementError) as caught:
                    new_job(**params)
                self.assertEqual(caught.exception.code, "INVALID_JOB")


class TestTransitionMatrix(unittest.TestCase):
    def test_valid_and_invalid_transition_matrix(self):
        for state in STATES:
            base = _job_in_state(state)
            for action in ACTIONS:
                with self.subTest(state=state, action=action):
                    job = copy.deepcopy(base)
                    expected = TRANSITIONS[state].get(action)
                    if expected is None:
                        with self.assertRaises(SettlementError) as caught:
                            step(job, _command_for(state, action))
                        self.assertEqual(caught.exception.code, "INVALID_TRANSITION")
                    else:
                        result = step(job, _command_for(state, action))
                        self.assertFalse(result["replayed"])
                        self.assertEqual(result["job"]["state"], expected[0])
                        self.assertEqual(result["receipt"]["from_state"], state)
                        self.assertEqual(result["receipt"]["to_state"], expected[0])
                        self.assertTrue(verify_job(result["job"])["ok"])

    def test_transition_table_covers_every_state(self):
        self.assertEqual(set(TRANSITIONS), set(STATES))
        for state in STATES:
            for action, (to_state, roles) in TRANSITIONS[state].items():
                with self.subTest(state=state, action=action):
                    self.assertIn(action, ACTIONS)
                    self.assertIn(to_state, STATES)
                    self.assertTrue(set(roles) <= set(ROLES))
                    self.assertTrue(roles)

    def test_lifecycle_paths(self):
        # completed path
        job = _base_job("settle")
        job = _run(job, "fund", "client", CLIENT, "k1", FUND_AT)["job"]
        job = _run(job, "deliver", "provider", PROVIDER, "k2", DELIVER_AT, _payload("deliver"))["job"]
        job = _run(job, "settle", "evaluator", EVALUATOR, "k3", SETTLE_AT, _payload("settle"))["job"]
        self.assertEqual(job["state"], SETTLED)
        self.assertEqual(job["escrow"], 0)
        self.assertEqual(job["resolution"], "provider")
        self.assertEqual(len(job["receipts"]), 3)

        # disputed and resolved to the client
        job = _job_in_state(DISPUTED, "resolve")
        result = _run(
            job,
            "resolve",
            "evaluator",
            EVALUATOR,
            "k-resolve",
            RESOLVE_AT,
            _payload("resolve", outcome="client"),
        )
        self.assertEqual(result["job"]["state"], RESOLVED)
        self.assertEqual(result["job"]["resolution"], "client")
        self.assertEqual(result["job"]["escrow"], 0)

        # expired -> refunded
        job = _job_in_state(EXPIRED, "expired")
        result = _run(job, "refund", "observer", OBSERVER, "k-refund", EXPIRES_AT, {})
        self.assertEqual(result["job"]["state"], REFUNDED)
        self.assertEqual(result["job"]["escrow"], 0)
        self.assertEqual(result["job"]["resolution"], "client")

        # cancelled
        result = _run(_base_job("cancel"), "cancel", "client", CLIENT, "k-cancel", FUND_AT)
        self.assertEqual(result["job"]["state"], CANCELLED)

        # unfunded expiry has nothing to refund
        expired_unfunded = _run(
            _base_job("unfunded"), "expire", "observer", OBSERVER, "k-expire", EXPIRES_AT
        )["job"]
        self.assertEqual(expired_unfunded["state"], EXPIRED)
        with self.assertRaises(SettlementError) as caught:
            _run(expired_unfunded, "refund", "observer", OBSERVER, "k-refund2", EXPIRES_AT, {})
        self.assertEqual(caught.exception.code, "GUARD_FAILED")

    def test_authorization_matrix(self):
        for state in STATES:
            base = _job_in_state(state)
            for action in TRANSITIONS[state]:
                with self.subTest(state=state, action=action):
                    role, actor_id = _actor_for(action)
                    allowed_roles = TRANSITIONS[state][action][1]
                    if action in ("expire", "refund"):
                        # Permissionless: every role and identity is accepted.
                        for other_role, other_id in (
                            ("client", CLIENT),
                            ("provider", PROVIDER),
                            ("evaluator", EVALUATOR),
                            ("observer", "mallory"),
                        ):
                            job = copy.deepcopy(base)
                            result = _run(
                                job, action, other_role, other_id, "perm-%s" % other_id,
                                _time_for(action), _payload(action),
                            )
                            self.assertEqual(result["job"]["state"], TRANSITIONS[state][action][0])
                        continue
                    # Wrong role is refused.
                    bad_roles = [r for r in ROLES if r not in allowed_roles]
                    for bad_role in bad_roles:
                        with self.assertRaises(SettlementError) as caught:
                            _run(
                                copy.deepcopy(base), action, bad_role, "someone", "bad-role",
                                _time_for(action), _payload(action),
                            )
                        self.assertEqual(caught.exception.code, "UNAUTHORIZED")
                    # Right role, wrong identity is refused.
                    with self.assertRaises(SettlementError) as caught:
                        _run(
                            copy.deepcopy(base), action, role, "impostor", "bad-id",
                            _time_for(action), _payload(action),
                        )
                    self.assertEqual(caught.exception.code, "UNAUTHORIZED")
                    # Allowed role list is honoured.
                    self.assertIn(role, allowed_roles)
                    if action == "dispute":
                        self.assertIn("evaluator", allowed_roles)
                        result = _run(
                            copy.deepcopy(base), "dispute", "evaluator", EVALUATOR, "eval-dispute",
                            DISPUTE_AT, _payload("dispute"),
                        )
                        self.assertEqual(result["job"]["state"], DISPUTED)

    def test_guard_conditions(self):
        cases = [
            (_base_job("g1"), "fund", "client", CLIENT, EXPIRES_AT, {}),
            (_base_job("g2"), "cancel", "client", CLIENT, EXPIRES_AT, {}),
            (_base_job("g3"), "expire", "observer", OBSERVER, EXPIRES_AT - 1, {}),
            (_job_in_state(FUNDED, "g4"), "deliver", "provider", PROVIDER, EXPIRES_AT, _payload("deliver")),
            (_job_in_state(FUNDED, "g5"), "expire", "observer", OBSERVER, EXPIRES_AT - 1, {}),
            (_job_in_state(FUNDED, "g6"), "refund", "observer", OBSERVER, EXPIRES_AT - 1, {}),
            (_job_in_state(DELIVERED, "g7"), "settle", "evaluator", EVALUATOR, DELIVER_AT + WINDOW - 1, _payload("settle")),
            (_job_in_state(DELIVERED, "g8"), "settle", "evaluator", EVALUATOR, EXPIRES_AT, _payload("settle")),
            (_job_in_state(DELIVERED, "g9"), "dispute", "client", CLIENT, DELIVER_AT + WINDOW, _payload("dispute")),
            (_job_in_state(DELIVERED, "g10"), "dispute", "client", CLIENT, EXPIRES_AT, _payload("dispute")),
            (_job_in_state(DELIVERED, "g11"), "expire", "observer", OBSERVER, EXPIRES_AT - 1, {}),
            (_job_in_state(DELIVERED, "g12"), "refund", "observer", OBSERVER, EXPIRES_AT - 1, {}),
            (_job_in_state(DISPUTED, "g13"), "resolve", "evaluator", EVALUATOR, EXPIRES_AT, _payload("resolve")),
            (_job_in_state(DISPUTED, "g14"), "expire", "observer", OBSERVER, EXPIRES_AT - 1, {}),
            (_job_in_state(DISPUTED, "g15"), "refund", "observer", OBSERVER, EXPIRES_AT - 1, {}),
            (_job_in_state(EXPIRED, "g16"), "refund", "observer", OBSERVER, EXPIRES_AT - 1, {}),
        ]
        for job, action, role, actor_id, at, payload in cases:
            with self.subTest(job=job["job_id"], action=action, at=at):
                with self.assertRaises(SettlementError) as caught:
                    _run(job, action, role, actor_id, "guard-key", at, payload)
                self.assertEqual(caught.exception.code, "GUARD_FAILED")

    def test_dispute_window_boundary(self):
        delivered = _job_in_state(DELIVERED, "boundary")
        with self.assertRaises(SettlementError) as caught:
            _run(delivered, "settle", "evaluator", EVALUATOR, "s-early", DELIVER_AT + WINDOW - 1, _payload("settle"))
        self.assertEqual(caught.exception.code, "GUARD_FAILED")
        # Last second inside the window belongs to dispute.
        disputed = _run(
            delivered, "dispute", "client", CLIENT, "d-last", DELIVER_AT + WINDOW - 1, _payload("dispute")
        )["job"]
        self.assertEqual(disputed["state"], DISPUTED)
        # First second after the window belongs to settle.
        settled = _run(
            delivered, "settle", "evaluator", EVALUATOR, "s-first", DELIVER_AT + WINDOW, _payload("settle")
        )["job"]
        self.assertEqual(settled["state"], SETTLED)

    def test_terminal_states_reject_every_action(self):
        for state in (SETTLED, RESOLVED, REFUNDED, CANCELLED):
            base = _job_in_state(state)
            for action in ACTIONS:
                with self.subTest(state=state, action=action):
                    job = copy.deepcopy(base)
                    with self.assertRaises(SettlementError):
                        step(job, _command_for(state, action, key="terminal-%s" % action))
                    self.assertEqual(job, base)
        # Unfunded expired is terminal for every action too.
        expired_unfunded = _run(
            _base_job("expired-unfunded"), "expire", "observer", OBSERVER, "e", EXPIRES_AT
        )["job"]
        for action in ACTIONS:
            with self.subTest(state=EXPIRED, action=action):
                with self.assertRaises(SettlementError):
                    step(expired_unfunded, _command_for(EXPIRED, action, key="exp-%s" % action))

    def test_payload_validation(self):
        funded = _job_in_state(FUNDED, "p1")
        delivered = _job_in_state(DELIVERED, "p2")
        disputed = _job_in_state(DISPUTED, "p3")
        bad = [
            (funded, "deliver", "provider", PROVIDER, DELIVER_AT, {}),
            (funded, "deliver", "provider", PROVIDER, DELIVER_AT, {"deliverable_digest": "short"}),
            (delivered, "settle", "evaluator", EVALUATOR, SETTLE_AT, {}),
            (delivered, "settle", "evaluator", EVALUATOR, SETTLE_AT, {"attestation_digest": "Z" * 64}),
            (delivered, "dispute", "client", CLIENT, DISPUTE_AT, {}),
            (delivered, "dispute", "client", CLIENT, DISPUTE_AT, {"reason": ""}),
            (
                delivered,
                "dispute",
                "client",
                CLIENT,
                DISPUTE_AT,
                {"reason": "why", "evidence_digest": "not-hex"},
            ),
            (disputed, "resolve", "evaluator", EVALUATOR, RESOLVE_AT, {"outcome": "provider"}),
            (
                disputed,
                "resolve",
                "evaluator",
                EVALUATOR,
                RESOLVE_AT,
                {"attestation_digest": D2, "outcome": "nobody"},
            ),
        ]
        for job, action, role, actor_id, at, payload in bad:
            with self.subTest(action=action, payload=payload):
                with self.assertRaises(SettlementError) as caught:
                    _run(job, action, role, actor_id, "payload-key", at, payload)
                self.assertEqual(caught.exception.code, "INVALID_PAYLOAD")

    def test_command_validation(self):
        job = _base_job("cmd")
        bad_commands = [
            "not-a-mapping",
            {"action": "unknown", "actor": {"id": CLIENT, "role": "client"}, "at": 1, "idempotency_key": "k"},
            {"action": "fund", "actor": "bad", "at": 1, "idempotency_key": "k"},
            {"action": "fund", "actor": {"id": "", "role": "client"}, "at": 1, "idempotency_key": "k"},
            {"action": "fund", "actor": {"id": CLIENT, "role": "admin"}, "at": 1, "idempotency_key": "k"},
            {"action": "fund", "actor": {"id": CLIENT, "role": "client"}, "at": -1, "idempotency_key": "k"},
            {"action": "fund", "actor": {"id": CLIENT, "role": "client"}, "at": True, "idempotency_key": "k"},
            {"action": "fund", "actor": {"id": CLIENT, "role": "client"}, "at": 1, "idempotency_key": ""},
            {"action": "fund", "actor": {"id": CLIENT, "role": "client"}, "at": 1, "idempotency_key": 5},
            {"action": "fund", "actor": {"id": CLIENT, "role": "client"}, "at": 1, "idempotency_key": "k", "payload": []},
            {"action": "fund", "actor": {"id": CLIENT, "role": "client"}, "at": 1, "idempotency_key": "k", "payload": {"x": 1.5}},
        ]
        for command in bad_commands:
            expected_code = (
                "INVALID_PAYLOAD"
                if isinstance(command, dict) and isinstance(command.get("payload"), dict)
                and any(isinstance(value, float) for value in command["payload"].values())
                else "INVALID_COMMAND"
            )
            with self.subTest(command=command):
                with self.assertRaises(SettlementError) as caught:
                    step(job, command)
                self.assertEqual(caught.exception.code, expected_code)


class TestIdempotencyAndReplay(unittest.TestCase):
    def test_same_key_same_command_is_idempotent(self):
        job = _base_job("idem")
        command = _cmd("fund", "client", CLIENT, "fund-key", FUND_AT)
        first = step(job, command)
        self.assertFalse(first["replayed"])
        self.assertEqual(len(first["job"]["receipts"]), 1)
        # Retry with a later timestamp is still the same request (the clock is
        # not part of the idempotency fingerprint).
        retry = step(first["job"], dict(command, at=FUND_AT + 5))
        self.assertTrue(retry["replayed"])
        self.assertEqual(retry["receipt"], first["receipt"])
        self.assertEqual(retry["job"], first["job"])
        self.assertEqual(len(retry["job"]["receipts"]), 1)

    def test_same_key_different_request_is_conflict(self):
        job = _base_job("conflict")
        first = step(job, _cmd("fund", "client", CLIENT, "key", FUND_AT))
        conflicts = [
            _cmd("fund", "client", CLIENT, "key", FUND_AT, {"memo": "different"}),
            _cmd("fund", "client", "another-client", "key", FUND_AT),
            _cmd("cancel", "client", CLIENT, "key", FUND_AT),
        ]
        for command in conflicts:
            with self.subTest(command=command):
                with self.assertRaises(SettlementError) as caught:
                    step(first["job"], command)
                self.assertEqual(caught.exception.code, "IDEMPOTENCY_CONFLICT")
        # Same key on a different job is a different fingerprint; the key map
        # is per job, so it is accepted here and conflict-checked on the job.
        other = _base_job("other")
        result = step(other, _cmd("fund", "client", CLIENT, "key", FUND_AT))
        self.assertEqual(result["job"]["state"], FUNDED)

    def test_replay_after_later_transitions_does_not_rewind(self):
        job = _base_job("rewind")
        fund_cmd = _cmd("fund", "client", CLIENT, "k-fund", FUND_AT)
        job = step(job, fund_cmd)["job"]
        job = _run(job, "deliver", "provider", PROVIDER, "k-deliver", DELIVER_AT, _payload("deliver"))["job"]
        replay = step(job, fund_cmd)
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["job"], job)
        self.assertEqual(replay["job"]["state"], DELIVERED)
        self.assertEqual(len(replay["job"]["receipts"]), 2)

    def test_double_settle_rejected(self):
        job = _job_in_state(DELIVERED, "double-settle")
        settle_cmd = _cmd("settle", "evaluator", EVALUATOR, "settle-1", SETTLE_AT, _payload("settle"))
        first = step(job, settle_cmd)
        self.assertEqual(first["job"]["state"], SETTLED)
        self.assertEqual(first["job"]["escrow"], 0)
        with self.assertRaises(SettlementError) as caught:
            step(
                first["job"],
                _cmd("settle", "evaluator", EVALUATOR, "settle-2", SETTLE_AT + 1, _payload("settle")),
            )
        self.assertEqual(caught.exception.code, "INVALID_TRANSITION")
        # Replaying the original key returns the original receipt, not a payout.
        replay = step(first["job"], settle_cmd)
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["receipt"]["receipt_digest"], first["receipt"]["receipt_digest"])
        self.assertEqual(len(replay["job"]["receipts"]), len(first["job"]["receipts"]))
        self.assertEqual(replay["job"]["escrow"], 0)

    def test_replayed_actions_with_new_keys_rejected(self):
        job = _base_job("replay-new-key")
        job = _run(job, "fund", "client", CLIENT, "f1", FUND_AT)["job"]
        with self.assertRaises(SettlementError) as caught:
            _run(job, "fund", "client", CLIENT, "f2", FUND_AT + 1)
        self.assertEqual(caught.exception.code, "INVALID_TRANSITION")
        job = _run(job, "deliver", "provider", PROVIDER, "d1", DELIVER_AT, _payload("deliver"))["job"]
        with self.assertRaises(SettlementError) as caught:
            _run(job, "deliver", "provider", PROVIDER, "d2", DELIVER_AT + 1, _payload("deliver"))
        self.assertEqual(caught.exception.code, "INVALID_TRANSITION")
        job = _run(job, "refund", "observer", OBSERVER, "r1", EXPIRES_AT, {})["job"]
        with self.assertRaises(SettlementError) as caught:
            _run(job, "refund", "observer", OBSERVER, "r2", EXPIRES_AT + 1, {})
        self.assertEqual(caught.exception.code, "INVALID_TRANSITION")
        replay = step(job, _cmd("refund", "observer", OBSERVER, "r1", EXPIRES_AT))
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["job"]["state"], REFUNDED)


class TestExpiryRefundUnblockable(unittest.TestCase):
    ESCROWED_STATES = (FUNDED, DELIVERED, DISPUTED, EXPIRED)

    def test_refund_succeeds_for_every_actor_time_and_escrowed_state(self):
        actors = [
            ("client", CLIENT),
            ("provider", PROVIDER),
            ("evaluator", EVALUATOR),
            ("observer", OBSERVER),
            ("client", "hostile-client"),
            ("provider", "hostile-provider"),
            ("evaluator", "hostile-evaluator"),
            ("observer", "anyone"),
        ]
        for state in self.ESCROWED_STATES:
            base = _job_in_state(state, "expiry-%s" % state)
            self.assertGreater(base["escrow"], 0)
            for role, actor_id in actors:
                for at in (EXPIRES_AT, EXPIRES_AT + 1, EXPIRES_AT + 10_000):
                    with self.subTest(state=state, role=role, actor=actor_id, at=at):
                        job = copy.deepcopy(base)
                        result = _run(
                            job, "refund", role, actor_id, "refund-%s-%d" % (actor_id, at), at, {}
                        )
                        self.assertFalse(result["replayed"])
                        self.assertEqual(result["job"]["state"], REFUNDED)
                        self.assertEqual(result["job"]["escrow"], 0)
                        self.assertEqual(result["receipt"]["from_state"], state)
                        self.assertEqual(result["receipt"]["to_state"], REFUNDED)
                        self.assertTrue(verify_job(result["job"])["ok"])

    def test_expire_keeps_escrow_refundable_and_no_action_blocks(self):
        for state in self.ESCROWED_STATES:
            base = _job_in_state(state, "block-%s" % state)
            for role, actor_id in (
                ("client", CLIENT),
                ("provider", PROVIDER),
                ("evaluator", EVALUATOR),
                ("observer", OBSERVER),
            ):
                for action in ACTIONS:
                    if action in ("expire", "refund"):
                        continue
                    with self.subTest(state=state, role=role, action=action):
                        job = copy.deepcopy(base)
                        with self.assertRaises(SettlementError):
                            _run(
                                job, action, role, actor_id, "blocked-%s" % action,
                                EXPIRES_AT + 7, _payload(action),
                            )
                        self.assertEqual(job, base)
            # expire is permissionless from every state before/at expiry and
            # leaves the escrow intact for a follow-up permissionless refund.
            if state != EXPIRED:
                for role, actor_id in (("client", CLIENT), ("provider", PROVIDER), ("observer", "mallory")):
                    with self.subTest(state=state, expire_actor=actor_id):
                        expired = _run(
                            copy.deepcopy(base), "expire", role, actor_id,
                            "expire-%s" % actor_id, EXPIRES_AT, {},
                        )["job"]
                        self.assertEqual(expired["state"], EXPIRED)
                        self.assertEqual(expired["escrow"], base["escrow"])
                        refunded = _run(
                            expired, "refund", "observer", "mallory",
                            "refund-after-expire", EXPIRES_AT + 1, {},
                        )["job"]
                        self.assertEqual(refunded["state"], REFUNDED)
                        self.assertEqual(refunded["escrow"], 0)
                        self.assertTrue(verify_job(refunded)["ok"])

    def test_created_expiry_is_permissionless_and_has_nothing_to_refund(self):
        base = _base_job("created-expiry")
        for role, actor_id in (
            ("client", CLIENT),
            ("provider", PROVIDER),
            ("evaluator", EVALUATOR),
            ("observer", "mallory"),
        ):
            with self.subTest(role=role, actor=actor_id):
                expired = _run(
                    copy.deepcopy(base), "expire", role, actor_id, "exp-%s" % actor_id, EXPIRES_AT, {}
                )["job"]
                self.assertEqual(expired["state"], EXPIRED)
                self.assertEqual(expired["escrow"], 0)
                with self.assertRaises(SettlementError) as caught:
                    _run(expired, "refund", role, actor_id, "ref-%s" % actor_id, EXPIRES_AT, {})
                self.assertEqual(caught.exception.code, "GUARD_FAILED")
        # No non-expiry action is accepted at or after expiry.
        for action in ACTIONS:
            if action == "expire":
                continue
            role, actor_id = _actor_for(action)
            command = _cmd(action, role, actor_id, "created-at-expiry-%s" % action, EXPIRES_AT, _payload(action))
            with self.subTest(action=action):
                with self.assertRaises(SettlementError):
                    step(base, command)

    def test_randomized_command_sequences_keep_expiry_refund_reachable(self):
        rng = random.Random(0x5E77_1E)
        for sequence in range(40):
            expires_at = rng.choice([50, 100, 200, 500])
            window = rng.choice([0, 1, 10, 60])
            job = new_job(
                job_id="fuzz-%d" % sequence,
                client=CLIENT,
                provider=PROVIDER,
                evaluator=EVALUATOR,
                amount=rng.choice([1, 10, 1000]),
                expires_at=expires_at,
                dispute_window_secs=window,
                at=rng.choice([0, 10, expires_at - 1]),
            )
            keys_used = []
            for index in range(25):
                action = rng.choice(ACTIONS)
                role, actor_id = _actor_for(action)
                if rng.random() < 0.25:
                    role = rng.choice(ROLES)
                    actor_id = rng.choice([CLIENT, PROVIDER, EVALUATOR, "outsider"])
                at = rng.choice(
                    [
                        0,
                        expires_at - 1,
                        expires_at,
                        expires_at + rng.randint(0, 50),
                        rng.randint(0, expires_at + 50),
                    ]
                )
                if rng.random() < 0.3 and keys_used:
                    key = rng.choice(keys_used)
                else:
                    key = "k-%d-%d" % (sequence, index)
                    keys_used.append(key)
                payload = _payload(action)
                if action == "resolve":
                    payload["outcome"] = rng.choice(["provider", "client"])
                before = copy.deepcopy(job)
                before_state = before["state"]
                before_escrow = before["escrow"]
                try:
                    result = step(job, _cmd(action, role, actor_id, key, at, payload))
                except SettlementError:
                    # Rejected commands never mutate the persisted document.
                    self.assertEqual(job, before)
                    continue
                job = result["job"]
                self.assertTrue(verify_job(job)["ok"])
                self.assertEqual(result["replayed"], result["job"] == before)
                if result["replayed"]:
                    self.assertEqual(job, before)
                else:
                    self.assertEqual(len(job["receipts"]), len(before["receipts"]) + 1)
                    if before_state in (SETTLED, RESOLVED, REFUNDED, CANCELLED):
                        self.fail("terminal state accepted an action")
                    if at >= expires_at and before_state != EXPIRED:
                        self.assertIn(action, ("expire", "refund"))
                    if action == "settle":
                        self.assertEqual(job["state"], SETTLED)
                        self.assertEqual(job["escrow"], 0)
                    if action == "resolve":
                        self.assertEqual(job["state"], RESOLVED)
                        self.assertEqual(job["escrow"], 0)
                    if action == "refund":
                        self.assertEqual(job["state"], REFUNDED)
                        self.assertEqual(job["escrow"], 0)
            # Property: at expiry, any remaining escrow is refundable by any
            # actor, and a terminal job accepts nothing.
            if job["state"] in (SETTLED, RESOLVED, REFUNDED, CANCELLED):
                for action in ACTIONS:
                    with self.assertRaises(SettlementError):
                        step(
                            job,
                            _cmd(
                                action, "observer", "anyone",
                                "final-%d-%s" % (sequence, action),
                                expires_at + 1000, _payload(action),
                            ),
                        )
            elif job["state"] == CREATED:
                expired = _run(
                    job, "expire", "observer", "anyone",
                    "final-expire-%d" % sequence, expires_at + 1000, {},
                )["job"]
                self.assertEqual(expired["state"], EXPIRED)
            elif job["state"] == EXPIRED and job["escrow"] == 0:
                with self.assertRaises(SettlementError) as caught:
                    _run(
                        job, "refund", "observer", "anyone",
                        "final-refund-%d" % sequence, expires_at + 1000, {},
                    )
                self.assertEqual(caught.exception.code, "GUARD_FAILED")
            else:
                self.assertGreater(job["escrow"], 0)
                refunded = _run(
                    job, "refund", "observer", "anyone",
                    "final-refund-%d" % sequence, expires_at + 1000, {},
                )["job"]
                self.assertEqual(refunded["state"], REFUNDED)
                self.assertEqual(refunded["escrow"], 0)


class TestAuditAndPersistence(unittest.TestCase):
    def test_receipt_chain_is_hash_linked(self):
        job = _job_in_state(DELIVERED, "chain")
        receipts = job["receipts"]
        self.assertEqual(len(receipts), 2)
        self.assertIsNone(receipts[0]["prev_receipt_digest"])
        self.assertEqual(receipts[1]["prev_receipt_digest"], receipts[0]["receipt_digest"])
        for index, receipt in enumerate(receipts):
            body = {key: value for key, value in receipt.items() if key != "receipt_digest"}
            self.assertEqual(receipt["receipt_digest"], blake3_hex(canonicalise(body)))
            self.assertEqual(receipt["seq"], index)
        summary = verify_job(job)
        self.assertEqual(summary["head_digest"], receipts[-1]["receipt_digest"])
        self.assertEqual(summary["state"], DELIVERED)

    def test_deterministic_documents_and_digests(self):
        first = _job_in_state(DISPUTED, "det")
        second = _job_in_state(DISPUTED, "det")
        self.assertEqual(first, second)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))
        self.assertEqual(
            [r["receipt_digest"] for r in first["receipts"]],
            [r["receipt_digest"] for r in second["receipts"]],
        )

    def test_tampering_is_detected(self):
        base = _job_in_state(DELIVERED, "tamper")
        mutations = []

        tampered = copy.deepcopy(base)
        tampered["state"] = FUNDED
        mutations.append(("state", tampered))

        tampered = copy.deepcopy(base)
        tampered["escrow"] = 0
        mutations.append(("escrow", tampered))

        tampered = copy.deepcopy(base)
        tampered["receipts"][0]["payload"]["memo"] = "edited"
        mutations.append(("receipt payload", tampered))

        tampered = copy.deepcopy(base)
        tampered["receipts"][1]["receipt_digest"] = "0" * 64
        mutations.append(("receipt digest", tampered))

        tampered = copy.deepcopy(base)
        tampered["receipts"][1]["prev_receipt_digest"] = "1" * 64
        mutations.append(("prev digest", tampered))

        tampered = copy.deepcopy(base)
        del tampered["receipts"][1]
        mutations.append(("missing receipt", tampered))

        tampered = copy.deepcopy(base)
        tampered["idempotency"]["b-fund"]["seq"] = 1
        mutations.append(("idempotency seq", tampered))

        tampered = copy.deepcopy(base)
        tampered["delivered_at"] = 201
        mutations.append(("delivered_at", tampered))

        for name, document in mutations:
            with self.subTest(name=name):
                with self.assertRaises(SettlementError) as caught:
                    verify_job(document)
                self.assertEqual(caught.exception.code, "CORRUPT_STORE")

    def test_rehashed_illegal_receipt_is_still_refused(self):
        # Forge a settle receipt signed (re-hashed) by the provider role; the
        # digest chain is internally consistent but the actor is unauthorized.
        job = _job_in_state(DELIVERED, "forged")
        previous = job["receipts"][-1]["receipt_digest"]
        actor = {"id": PROVIDER, "role": "provider"}
        payload = {"attestation_digest": D2}
        body = {
            "schema": settlement_mod.RECEIPT_SCHEMA,
            "job_id": job["job_id"],
            "seq": 2,
            "action": "settle",
            "actor": actor,
            "from_state": DELIVERED,
            "to_state": SETTLED,
            "at": SETTLE_AT,
            "idempotency_key": "forged-settle",
            "payload": payload,
            "escrow_before": job["escrow"],
            "escrow_after": 0,
            "prev_receipt_digest": previous,
        }
        receipt = dict(body)
        receipt["receipt_digest"] = blake3_hex(canonicalise(body))
        job["receipts"].append(receipt)
        job["idempotency"]["forged-settle"] = {
            "fingerprint": blake3_hex(
                canonicalise(
                    {"job_id": job["job_id"], "action": "settle", "actor": actor, "payload": payload}
                )
            ),
            "seq": 2,
            "receipt_digest": receipt["receipt_digest"],
        }
        job["state"] = SETTLED
        job["escrow"] = 0
        job["resolution"] = "provider"
        with self.assertRaises(SettlementError) as caught:
            verify_job(job)
        self.assertEqual(caught.exception.code, "CORRUPT_STORE")

    def test_store_persists_and_replays_idempotently(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "job.json"
            store = SettlementStore(path)
            with self.assertRaises(SettlementError) as caught:
                store.load()
            self.assertEqual(caught.exception.code, "JOB_NOT_FOUND")
            store.create(
                job_id="store-job",
                client=CLIENT,
                provider=PROVIDER,
                evaluator=EVALUATOR,
                amount=500,
                expires_at=EXPIRES_AT,
                dispute_window_secs=WINDOW,
                at=CREATE_AT,
            )
            with self.assertRaises(SettlementError) as caught:
                store.create(
                    job_id="store-job-2",
                    client=CLIENT,
                    provider=PROVIDER,
                    evaluator=EVALUATOR,
                    amount=500,
                    expires_at=EXPIRES_AT,
                    dispute_window_secs=WINDOW,
                    at=CREATE_AT,
                )
            self.assertEqual(caught.exception.code, "JOB_EXISTS")
            fund_cmd = _cmd("fund", "client", CLIENT, "store-fund", FUND_AT)
            first = store.apply(fund_cmd)
            self.assertEqual(first["job"]["state"], FUNDED)
            bytes_before = path.read_bytes()
            retry = store.apply(fund_cmd)
            self.assertTrue(retry["replayed"])
            self.assertEqual(path.read_bytes(), bytes_before)
            store.apply(_cmd("deliver", "provider", PROVIDER, "store-deliver", DELIVER_AT, _payload("deliver")))
            store.apply(_cmd("refund", "observer", "mallory", "store-refund", EXPIRES_AT, {}))
            loaded = store.load()
            self.assertEqual(loaded["state"], REFUNDED)
            self.assertEqual(loaded["escrow"], 0)
            self.assertTrue(store.verify()["ok"])
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])

    def test_store_rejects_corrupt_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "job.json"
            path.write_text("{not json", encoding="utf-8")
            store = SettlementStore(path)
            with self.assertRaises(SettlementError) as caught:
                store.load()
            self.assertEqual(caught.exception.code, "CORRUPT_STORE")
            path.write_text(json.dumps({"schema": "wrong"}), encoding="utf-8")
            with self.assertRaises(SettlementError) as caught:
                store.load()
            self.assertEqual(caught.exception.code, "CORRUPT_STORE")


class TestSettlementCLI(unittest.TestCase):
    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = settlement_mod.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_cli_create_apply_show_verify_and_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "job.json"
            code, out, _ = self._run_cli(
                [
                    "create",
                    "--file", str(path),
                    "--job-id", "cli-job",
                    "--client", CLIENT,
                    "--provider", PROVIDER,
                    "--evaluator", EVALUATOR,
                    "--amount", "250",
                    "--expires-at", str(EXPIRES_AT),
                    "--dispute-window", str(WINDOW),
                    "--at", str(CREATE_AT),
                ]
            )
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["state"], CREATED)

            def apply(action, actor_id, role, key, at, payload=None):
                argv = [
                    "apply",
                    "--file", str(path),
                    "--action", action,
                    "--actor-id", actor_id,
                    "--role", role,
                    "--idempotency-key", key,
                    "--at", str(at),
                ]
                if payload is not None:
                    argv += ["--payload", json.dumps(payload)]
                return self._run_cli(argv)

            code, out, _ = apply("fund", CLIENT, "client", "cli-fund", FUND_AT)
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["job"]["state"], FUNDED)
            # Replay the same key: accepted, marked replayed, state unchanged.
            code, out, _ = apply("fund", CLIENT, "client", "cli-fund", FUND_AT + 1)
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(out)["replayed"])
            # Expiry refund by an observer is accepted without counterparty input.
            code, out, _ = apply("refund", "mallory", "observer", "cli-refund", EXPIRES_AT)
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["job"]["state"], REFUNDED)

            code, out, _ = self._run_cli(["show", "--file", str(path)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["state"], REFUNDED)
            code, out, _ = self._run_cli(["verify", "--file", str(path)])
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(out)["ok"])

    def test_cli_refusals_and_usage_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "job.json"
            code, _, err = self._run_cli(
                [
                    "create",
                    "--file", str(path),
                    "--job-id", "cli-refuse",
                    "--client", CLIENT,
                    "--provider", PROVIDER,
                    "--evaluator", EVALUATOR,
                    "--amount", "250",
                    "--expires-at", str(EXPIRES_AT),
                    "--dispute-window", str(WINDOW),
                    "--at", str(CREATE_AT),
                ]
            )
            self.assertEqual(code, 0, err)
            code, _, err = self._run_cli(
                [
                    "apply",
                    "--file", str(path),
                    "--action", "fund",
                    "--actor-id", "impostor",
                    "--role", "client",
                    "--idempotency-key", "bad-1",
                    "--at", str(FUND_AT),
                ]
            )
            self.assertEqual(code, 3)
            self.assertIn("UNAUTHORIZED", err)
            code, _, err = self._run_cli(
                [
                    "apply",
                    "--file", str(path),
                    "--action", "fund",
                    "--actor-id", CLIENT,
                    "--role", "client",
                    "--idempotency-key", "bad-2",
                    "--at", str(FUND_AT),
                    "--payload", "{not json",
                ]
            )
            self.assertEqual(code, 2)
            self.assertIn("--payload", err)
            code, _, err = self._run_cli(["verify", "--file", str(Path(tmp) / "missing.json")])
            self.assertEqual(code, 3)
            self.assertIn("JOB_NOT_FOUND", err)


if __name__ == "__main__":
    unittest.main()
