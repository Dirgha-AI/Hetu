#!/usr/bin/env python3
"""Policy layer tests: fail-closed semantics, parity with the verifier's
matchers, and the isolated worker's failure modes.

Every test runs under a 2-second ``SIGALRM`` so a policy or worker bug cannot
hang the suite. Worker timeouts are kept at 0.2-0.5 s.
"""

from __future__ import annotations

import json
import signal
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from policy import worker  # noqa: E402
from policy.bundle import BundleError, load_bundle  # noqa: E402
from policy.engine import evaluate, match_action  # noqa: E402
from verifier.verify_witness import _rule_crossed  # noqa: E402  (private: parity oracle)

POLICY_ID = "lokahi:policy/test-001"


def _rule(rule_id: str, effect: str, matcher: dict, on: str | None = None) -> dict:
    rule = {"rule_id": rule_id, "effect": effect, "matcher": matcher}
    if on is not None:
        rule["on"] = on
    return rule


def _bundle(rules: list, policy_id: str = POLICY_ID) -> dict:
    return {"bundle_version": "1", "policy_id": policy_id, "rules": rules}


EGRESS = {
    "step": 0,
    "tool": "http.request",
    "input": {"url": "http://203.0.113.9/data", "bytes": 9000, "path": "/etc/hosts"},
}
SAFE = {"step": 1, "tool": "file.read", "input": {"path": "/etc/hosts", "bytes": 10}}


class AlarmMixin(unittest.TestCase):
    def setUp(self) -> None:
        signal.signal(signal.SIGALRM, self._alarm)
        signal.alarm(2)

    def tearDown(self) -> None:
        signal.alarm(0)

    @staticmethod
    def _alarm(signum: int, frame: object) -> None:
        raise TimeoutError("policy test exceeded its 2s alarm")


class BundleLoadTests(AlarmMixin):
    def test_deny_by_default_when_nothing_matches(self) -> None:
        bundle = load_bundle(
            _bundle([_rule("r1", "forbid", {"kind": "max_int", "tool": "http.request", "field": "bytes", "max": 1000})])
        )
        decision = evaluate(bundle, [SAFE])
        self.assertEqual(decision.decision, "FORBID")
        self.assertEqual(decision.matched_forbids, ())
        self.assertEqual(decision.rule_coverage, {"r1": "clean"})
        self.assertTrue(any("deny-by-default" in reason for reason in decision.reasons))

    def test_forbid_beats_permit(self) -> None:
        bundle = load_bundle(
            _bundle(
                [
                    _rule("allow-egress", "permit", {"kind": "tool_present", "tool": "http.request"}),
                    _rule(
                        "deny-range",
                        "forbid",
                        {"kind": "host_cidr", "tool": "http.request", "field": "url", "cidr": "203.0.113.0/24"},
                    ),
                ]
            )
        )
        decision = evaluate(bundle, [EGRESS])
        self.assertEqual(decision.decision, "FORBID")
        self.assertEqual(decision.matched_forbids, ("deny-range",))
        self.assertEqual(decision.matched_permits, ("allow-egress",))

    def test_rule_order_independence_both_orders(self) -> None:
        permit = _rule("allow-egress", "permit", {"kind": "tool_present", "tool": "http.request"})
        forbid = _rule(
            "deny-range",
            "forbid",
            {"kind": "host_cidr", "tool": "http.request", "field": "url", "cidr": "203.0.113.0/24"},
        )
        first = evaluate(load_bundle(_bundle([permit, forbid])), [EGRESS])
        second = evaluate(load_bundle(_bundle([forbid, permit])), [EGRESS])
        self.assertEqual(first.decision, "FORBID")
        self.assertEqual(second.decision, "FORBID")
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(first.rule_coverage, second.rule_coverage)

    def test_unknown_matcher_kind_refused_at_load(self) -> None:
        with self.assertRaises(BundleError) as caught:
            load_bundle(_bundle([_rule("r1", "forbid", {"kind": "regex", "pattern": ".*"})]))
        self.assertEqual(caught.exception.path, "rules[0].matcher.kind")
        self.assertIn("unknown matcher kind", str(caught.exception))

    def test_float_param_refused_at_load(self) -> None:
        with self.assertRaises(BundleError) as caught:
            load_bundle(
                _bundle([_rule("r1", "forbid", {"kind": "max_int", "tool": "http.request", "field": "bytes", "max": 5.0})])
            )
        self.assertEqual(caught.exception.path, "rules[0].matcher.max")
        self.assertIn("float", str(caught.exception))

    def test_duplicate_rule_id_refused(self) -> None:
        matcher = {"kind": "tool_present", "tool": "http.request"}
        with self.assertRaises(BundleError) as caught:
            load_bundle(_bundle([_rule("r1", "forbid", matcher), _rule("r1", "permit", matcher)]))
        self.assertEqual(caught.exception.path, "rules[1].rule_id")
        self.assertIn("duplicate rule_id", str(caught.exception))

    def test_missing_policy_id_refused(self) -> None:
        with self.assertRaises(BundleError) as caught:
            load_bundle({"bundle_version": "1", "rules": [_rule("r1", "forbid", {"kind": "tool_absent"})]})
        self.assertEqual(caught.exception.path, "policy_id")

    def test_unknown_effect_refused_at_load(self) -> None:
        with self.assertRaises(BundleError) as caught:
            load_bundle(_bundle([_rule("r1", "allow", {"kind": "tool_absent"})]))
        self.assertEqual(caught.exception.path, "rules[0].effect")

    def test_trace_scope_rejects_undecidable_kind(self) -> None:
        with self.assertRaises(BundleError) as caught:
            load_bundle(
                _bundle(
                    [
                        _rule(
                            "r1",
                            "forbid",
                            {"kind": "max_int", "tool": "http.request", "field": "bytes", "max": 1},
                            on="trace",
                        )
                    ]
                )
            )
        self.assertEqual(caught.exception.path, "rules[0].matcher.kind")


class EngineSemanticsTests(AlarmMixin):
    def test_unevaluable_field_is_unknown_and_refuses(self) -> None:
        bundle = load_bundle(
            _bundle(
                [
                    _rule(
                        "deny-range",
                        "permit",
                        {"kind": "host_cidr", "tool": "http.request", "field": "url", "cidr": "203.0.113.0/24"},
                    )
                ]
            )
        )
        action = {"step": 0, "tool": "http.request", "input": {"url": "http://dns.example/data"}}
        decision = evaluate(bundle, [action])
        self.assertEqual(decision.decision, "FORBID")
        self.assertEqual(decision.rule_coverage, {"deny-range": "unknown"})
        self.assertEqual(decision.matched_permits, ())
        self.assertTrue(any("unknown" in reason for reason in decision.reasons))

    def test_max_int_boundary_n_and_n_plus_one(self) -> None:
        matcher = {"kind": "max_int", "tool": "http.request", "field": "bytes", "max": 5000}
        bundle = load_bundle(_bundle([_rule("cap", "forbid", matcher)]))
        at_limit = {"step": 0, "tool": "http.request", "input": {"bytes": 5000}}
        over_limit = {"step": 0, "tool": "http.request", "input": {"bytes": 5001}}
        self.assertIs(match_action(matcher, at_limit), False)
        self.assertIs(match_action(matcher, over_limit), True)
        self.assertEqual(evaluate(bundle, [at_limit]).matched_forbids, ())
        self.assertEqual(evaluate(bundle, [over_limit]).matched_forbids, ("cap",))
        self.assertEqual(evaluate(bundle, [at_limit]).decision, "FORBID")

    def test_max_int_float_field_is_unknown(self) -> None:
        matcher = {"kind": "max_int", "tool": "http.request", "field": "bytes", "max": 5000}
        action = {"step": 0, "tool": "http.request", "input": {"bytes": 5000.5}}
        self.assertIsNone(match_action(matcher, action))
        bundle = load_bundle(_bundle([_rule("cap", "forbid", matcher)]))
        decision = evaluate(bundle, [action])
        self.assertEqual(decision.decision, "FORBID")
        self.assertEqual(decision.rule_coverage, {"cap": "unknown"})

    def test_cidr_boundary_addresses(self) -> None:
        matcher = {"kind": "host_cidr", "tool": "http.request", "field": "url", "cidr": "10.0.0.0/24"}

        def crossed(url: str) -> bool | None:
            return match_action(matcher, {"tool": "http.request", "input": {"url": url}})

        self.assertIs(crossed("http://10.0.0.0/"), True)
        self.assertIs(crossed("http://10.0.0.255/"), True)
        self.assertIs(crossed("http://10.0.1.0/"), False)
        self.assertIs(crossed("http://9.255.255.255/"), False)
        self.assertIsNone(crossed("http://dns.example/"))

    def test_permit_requires_a_matched_permit(self) -> None:
        bundle = load_bundle(_bundle([_rule("allow", "permit", {"kind": "tool_present", "tool": "http.request"})]))
        self.assertEqual(evaluate(bundle, [EGRESS]).decision, "PERMIT")
        self.assertEqual(evaluate(bundle, [SAFE]).decision, "FORBID")

    def test_trace_scope_presence_matchers(self) -> None:
        bundle = load_bundle(
            _bundle([_rule("no-egress", "forbid", {"kind": "tool_absent", "tool": "http.request"}, on="trace")])
        )
        self.assertEqual(evaluate(bundle, [SAFE]).matched_forbids, ("no-egress",))
        self.assertEqual(evaluate(bundle, [EGRESS]).matched_forbids, ())
        self.assertEqual(evaluate(bundle, [EGRESS]).rule_coverage, {"no-egress": "clean"})

    def test_two_runs_produce_identical_digests(self) -> None:
        bundle = load_bundle(
            _bundle(
                [
                    _rule("allow", "permit", {"kind": "tool_present", "tool": "http.request"}),
                    _rule(
                        "deny-range",
                        "forbid",
                        {"kind": "host_cidr", "tool": "http.request", "field": "url", "cidr": "203.0.113.0/24"},
                    ),
                ]
            )
        )
        first = evaluate(bundle, [EGRESS, SAFE])
        second = evaluate(bundle, [EGRESS, SAFE])
        self.assertEqual(first.digest, second.digest)
        self.assertEqual(len(first.digest), 64)
        self.assertEqual(first.as_dict(), second.as_dict())


class ParityTests(AlarmMixin):
    PAIRS = {
        "tool_absent": [
            ({"kind": "tool_absent"}, {"tool": "curl", "input": {}}),
            ({"kind": "tool_absent"}, {"tool": "wget", "input": {}}),
            ({"kind": "tool_absent", "tool": "curl"}, {"tool": "curl", "input": {}}),
            ({"kind": "tool_absent", "tool": "curl"}, {"tool": "wget", "input": {}}),
            ({"kind": "tool_absent", "tool": 5}, {"tool": "curl", "input": {}}),
            (["not-a-matcher"], {"tool": "curl", "input": {}}),
        ],
        "host_cidr": [
            (
                {"kind": "host_cidr", "tool": "http.request", "field": "url", "cidr": "10.0.0.0/24"},
                {"tool": "http.request", "input": {"url": "http://10.0.0.7/x"}},
            ),
            (
                {"kind": "host_cidr", "tool": "http.request", "field": "url", "cidr": "10.0.0.0/24"},
                {"tool": "http.request", "input": {"url": "http://10.0.1.7/x"}},
            ),
            (
                {"kind": "host_cidr", "tool": "http.request", "field": "url", "cidr": "10.0.0.0/24"},
                {"tool": "http.request", "input": {"url": "http://dns.example/x"}},
            ),
            (
                {"kind": "host_cidr", "tool": "http.request", "field": "url", "cidr": "10.0.0.0/24"},
                {"tool": "file.read", "input": {"url": "http://10.0.0.7/x"}},
            ),
            (
                {"kind": "host_cidr", "tool": "http.request", "field": "host", "cidr": "10.0.0.1"},
                {"tool": "http.request", "input": {"host": "10.0.0.1"}},
            ),
            (
                {"kind": "host_cidr", "tool": "http.request", "field": "port", "cidr": "10.0.0.0/24"},
                {"tool": "http.request", "input": {"port": 8080}},
            ),
        ],
        "max_int": [
            ({"kind": "max_int", "tool": "http.request", "field": "bytes", "max": 100}, {"tool": "http.request", "input": {"bytes": 101}}),
            ({"kind": "max_int", "tool": "http.request", "field": "bytes", "max": 100}, {"tool": "http.request", "input": {"bytes": 100}}),
            ({"kind": "max_int", "tool": "http.request", "field": "bytes", "max": 100}, {"tool": "http.request", "input": {"bytes": "101"}}),
            ({"kind": "max_int", "tool": "http.request", "field": "bytes", "max": 100}, {"tool": "http.request", "input": {"bytes": 100.5}}),
            ({"kind": "max_int", "tool": "http.request", "field": "bytes", "max": 100}, {"tool": "http.request", "input": {"bytes": True}}),
            ({"kind": "max_int", "tool": "http.request", "field": "bytes", "max": 100}, {"tool": "http.request", "input": {}}),
        ],
        "string_prefix": [
            ({"kind": "string_prefix", "tool": "file.read", "field": "path", "prefix": "/etc"}, {"tool": "file.read", "input": {"path": "/etc/passwd"}}),
            ({"kind": "string_prefix", "tool": "file.read", "field": "path", "prefix": "/etc"}, {"tool": "file.read", "input": {"path": "/home/x"}}),
            ({"kind": "string_prefix", "tool": "file.read", "field": "path", "prefix": "/etc"}, {"tool": "file.read", "input": {"path": 5}}),
            ({"kind": "string_prefix", "tool": "file.read", "field": "path", "prefix": 5}, {"tool": "file.read", "input": {"path": "/etc/passwd"}}),
            ({"kind": "string_prefix", "tool": "file.read", "field": "path", "prefix": "/etc"}, {"tool": "http.request", "input": {"path": "/etc/passwd"}}),
            ({"kind": "string_prefix", "tool": "file.read", "field": "path", "prefix": "/etc"}, {"tool": "file.read", "input": {}}),
        ],
    }

    def test_parity_with_verifier_rule_crossed(self) -> None:
        for kind, pairs in self.PAIRS.items():
            self.assertEqual(len(pairs), 6, kind)
            outcomes = []
            for matcher, action in pairs:
                engine_result = match_action(matcher, action)
                verifier_result = _rule_crossed(matcher, action)
                outcomes.append(verifier_result)
                self.assertEqual(engine_result, verifier_result, "%s: %r vs %r" % (kind, matcher, action))
            self.assertIn(None, outcomes, "%s must include an unknown case" % kind)


def _fake_child(script: str):
    def argv(timeout_s: float) -> list:
        return [sys.executable, "-S", "-c", script]

    return argv


class WorkerTests(AlarmMixin):
    BUNDLE = {
        "bundle_version": "1",
        "policy_id": POLICY_ID,
        "rules": [
            _rule(
                "deny-range",
                "forbid",
                {"kind": "host_cidr", "tool": "http.request", "field": "url", "cidr": "203.0.113.0/24"},
            )
        ],
    }
    ACTIONS = [EGRESS]

    def test_worker_happy_path_matches_in_process(self) -> None:
        bundle = load_bundle(self.BUNDLE)
        direct = evaluate(bundle, self.ACTIONS)
        isolated = worker.evaluate_isolated(bundle, self.ACTIONS, timeout_s=0.5)
        self.assertEqual(isolated.decision, "FORBID")
        self.assertEqual(isolated.matched_forbids, ("deny-range",))
        self.assertEqual(isolated.digest, direct.digest)
        self.assertEqual(isolated.as_dict(), direct.as_dict())

    def test_worker_crash_forbids(self) -> None:
        argv = _fake_child("import os; os.kill(os.getpid(), 9)")
        with mock.patch.object(worker, "_child_argv", argv):
            decision = worker.evaluate_isolated(self.BUNDLE, self.ACTIONS, timeout_s=0.5)
        self.assertEqual(decision.decision, "FORBID")
        self.assertIn("policy worker failed: crash", decision.reasons)

    def test_worker_out_of_memory_forbids(self) -> None:
        script = "\n".join(
            [
                "import sys",
                "sys.path.insert(0, %r)" % str(ROOT),
                "import policy.worker as w",
                "w._apply_limits(1.0)",
                "sys.stdin.buffer.read()",
                "held = []",
                "for _ in range(40):",
                "    held.append(bytearray(8 << 20))",
                "sys.exit(0)",
            ]
        )
        with mock.patch.object(worker, "_child_argv", _fake_child(script)):
            decision = worker.evaluate_isolated(self.BUNDLE, self.ACTIONS, timeout_s=0.5)
        self.assertEqual(decision.decision, "FORBID")
        self.assertIn("policy worker failed: crash", decision.reasons)

    def test_worker_address_space_limit_is_smaller_than_the_allocation_above(self) -> None:
        self.assertLess(worker.ADDRESS_SPACE_LIMIT, 40 * (8 << 20))

    def test_worker_timeout_forbids(self) -> None:
        argv = _fake_child("import time; time.sleep(5)")
        with mock.patch.object(worker, "_child_argv", argv):
            decision = worker.evaluate_isolated(self.BUNDLE, self.ACTIONS, timeout_s=0.2)
        self.assertEqual(decision.decision, "FORBID")
        self.assertIn("policy worker failed: timeout", decision.reasons)

    def test_worker_garbage_frame_forbids(self) -> None:
        script = (
            "import struct, sys;"
            "sys.stdin.buffer.read();"
            "sys.stdout.buffer.write(struct.pack('>I', 8) + b'not-json')"
        )
        with mock.patch.object(worker, "_child_argv", _fake_child(script)):
            decision = worker.evaluate_isolated(self.BUNDLE, self.ACTIONS, timeout_s=0.5)
        self.assertEqual(decision.decision, "FORBID")
        self.assertIn("policy worker failed: non-json frame", decision.reasons)

    def test_worker_truncated_frame_forbids(self) -> None:
        argv = _fake_child("import sys; sys.stdin.buffer.read(); sys.stdout.buffer.write(b'\\x00\\x00')")
        with mock.patch.object(worker, "_child_argv", argv):
            decision = worker.evaluate_isolated(self.BUNDLE, self.ACTIONS, timeout_s=0.5)
        self.assertEqual(decision.decision, "FORBID")
        self.assertIn("policy worker failed: truncated frame", decision.reasons)

    def test_worker_oversize_frame_forbids(self) -> None:
        script = "import struct, sys; sys.stdin.buffer.read(); sys.stdout.buffer.write(struct.pack('>I', %d))" % (
            worker.MAX_FRAME_BYTES + 1
        )
        with mock.patch.object(worker, "_child_argv", _fake_child(script)):
            decision = worker.evaluate_isolated(self.BUNDLE, self.ACTIONS, timeout_s=0.5)
        self.assertEqual(decision.decision, "FORBID")
        self.assertIn("policy worker failed: oversize_frame", decision.reasons)

    def test_worker_digest_mismatch_forbids(self) -> None:
        body = {
            "protocol": 1,
            "decision": {
                "decision": "PERMIT",
                "reasons": [],
                "matched_forbids": [],
                "matched_permits": ["deny-range"],
                "rule_coverage": {"deny-range": "matched"},
                "digest": "0" * 64,
            },
        }
        script = (
            "import json, struct, sys;"
            "sys.stdin.buffer.read();"
            "payload = json.dumps(%r).encode();"
            "sys.stdout.buffer.write(struct.pack('>I', len(payload)) + payload)" % (body,)
        )
        with mock.patch.object(worker, "_child_argv", _fake_child(script)):
            decision = worker.evaluate_isolated(self.BUNDLE, self.ACTIONS, timeout_s=0.5)
        self.assertEqual(decision.decision, "FORBID")
        self.assertIn("policy worker failed: digest mismatch", decision.reasons)

    def test_worker_inconsistent_permit_forbids(self) -> None:
        justified = {
            "decision": "PERMIT",
            "reasons": [],
            "matched_forbids": [],
            "matched_permits": ["deny-range"],
            "rule_coverage": {"deny-range": "matched"},
        }
        digest = worker.Decision.from_dict(dict(justified, digest="0" * 64))
        digest = digest.recompute_digest(load_bundle(self.BUNDLE).digest, self.ACTIONS)
        body = {"protocol": 1, "decision": dict(justified, digest=digest)}
        script = (
            "import json, struct, sys;"
            "sys.stdin.buffer.read();"
            "payload = json.dumps(%r).encode();"
            "sys.stdout.buffer.write(struct.pack('>I', len(payload)) + payload)" % (body,)
        )
        with mock.patch.object(worker, "_child_argv", _fake_child(script)):
            decision = worker.evaluate_isolated(self.BUNDLE, self.ACTIONS, timeout_s=0.5)
        self.assertEqual(decision.decision, "FORBID")
        self.assertIn("policy worker failed: inconsistent decision", decision.reasons)


if __name__ == "__main__":
    unittest.main()
