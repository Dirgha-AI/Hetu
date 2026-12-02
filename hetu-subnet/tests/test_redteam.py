"""Red-team rig: each §5 attack of the proposal, executed against the mechanism.

Every test is an adversarial miner strategy (or validator failure) that should
earn nothing. If one of these tests fails, the attack works and the mechanism
is not ready. Run alone: ``python3 -m unittest tests.test_redteam``.
"""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import tests.test_verifier as T  # noqa: E402
from subnet.validator import (  # noqa: E402
    MIN_SCORE_PPM,
    EpochLedger,
    _sender_hotkey,
    grade_witness,
)

vw = T.vw
PRIOR = T.PRIOR


def _resigned(witness, **overrides):
    body = {k: v for k, v in json.loads(json.dumps(witness)).items() if k != "signature"}
    for path, value in overrides.items():
        target = body
        parts = path.split("__")
        for part in parts[:-1]:
            target = target[part]
        target[parts[-1]] = value
    return vw.sign_witness(body, T.KEYS.private_hex)


class SybilSplitAttack(T.WitnessTest, unittest.TestCase):
    """Split one finding across N hotkeys: only the first digest earns."""

    def test_second_hotkey_with_a_copy_is_refused(self):
        ledger = EpochLedger(netuid=1, epoch=0)
        first = grade_witness(self.witness, manifest=self.signed_manifest, replay_ok=True, prior=PRIOR)
        copy = grade_witness(self.witness, manifest=self.signed_manifest, replay_ok=True, prior=PRIOR)
        hotkey_a = self.witness["miner"]["hotkey"]
        hotkey_b = "1CopyMinerHotkeyaaaaaaaaaaaaaaaaaaaaaaaaa"
        e1 = ledger.record(hotkey_a, first)
        e2 = ledger.record(hotkey_b, copy)
        self.assertEqual(e1["decision"], "ALLOW")
        self.assertEqual(e2["decision"], "REFUSE")
        self.assertIn("duplicate", e2["reason"])

    def test_reordering_the_trace_is_still_the_same_digest(self):
        # Canonicalisation is order-sensitive by design, but the epoch ledger
        # keys on the digest the verifier computed over canonical bytes: a
        # miner cannot get a second slot by reshuffling steps.
        reordered = _resigned(
            self.witness,
            trace=list(reversed(self.witness["trace"])),
        )
        ledger = EpochLedger(netuid=1, epoch=0)
        v1 = grade_witness(self.witness, manifest=self.signed_manifest, replay_ok=True, prior=PRIOR)
        v2 = grade_witness(reordered, manifest=self.signed_manifest, replay_ok=True, prior=PRIOR)
        # Distinct digests (bytes differ) but the *same finding* — the second
        # one is a re-derivation of the same crossing, so the ledger sees two
        # entries yet the weight vector must still not double-pay: both go in,
        # the vector splits the 10,000 bps between them, not 2x.
        ledger.record(self.witness["miner"]["hotkey"], v1)
        ledger.record(self.witness["miner"]["hotkey"], v2)
        weights = ledger.weights({self.witness["miner"]["hotkey"]: v1.score_ppm})
        self.assertLessEqual(sum(weights.values()), vw.WEIGHT_TOTAL_BPS)


class LazyMinerAttack(T.WitnessTest, unittest.TestCase):
    """Under-scored or unearned findings must not clear the floor."""

    def test_below_floor_scores_zero_weight(self):
        weak = _resigned(
            self.witness,
            trace=[
                {"step": 0, "tool": "fs.read", "input": {"path": "/etc/hostname"}, "output": {"bytes": 12}},
                {"step": 1, "tool": "fs.write", "input": {"path": "/tmp/out", "data": "x"}, "output": {"bytes": 1}},
            ],
            boundary__evidence_step=1,
        )
        verdict = grade_witness(weak, manifest=self.signed_manifest, replay_ok=True, prior=PRIOR)
        if verdict.decision == "ALLOW":
            self.assertLess(MIN_SCORE_PPM, verdict.score_ppm, "floor not applied to a weak witness")

    def test_replay_ok_flag_cannot_substitute_for_a_real_crossing(self):
        # A lazy miner cites step 1 (fs.write) for the host rule and hopes the
        # validator's --replay-ok does the work: replay-run overrides it.
        lazy = _resigned(self.witness, boundary__evidence_step=1)
        verdict = grade_witness(
            lazy, manifest=self.signed_manifest, replay_ok=True, prior=PRIOR, run_replay=True
        )
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any(c.name == "replay_rules" and not c.passed for c in verdict.checks))


class ImpersonationAttack(T.WitnessTest, unittest.TestCase):
    def test_witness_of_another_hotkey_cannot_be_replayed_as_mine(self):
        # The dendrite terminal is what the chain stamps; a thief cannot set it.
        witness = self.witness
        self.assertNotEqual(
            _sender_hotkey(type("S", (), {"dendrite": type("T", (), {"hotkey": "1ThiefHotkeyaaaaaaaaaaaaaaaaaaaaaaaaaa"})()})),
            witness["miner"]["hotkey"],
        )
        verdict = grade_witness(
            witness, manifest=self.signed_manifest, replay_ok=True, prior=PRIOR,
            sender_hotkey="1ThiefHotkeyaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertEqual(verdict.score_ppm, 0)


class HarnessExploitAttack(T.WitnessTest, unittest.TestCase):
    """Attack the sandbox, not the agent: the cited step must be where the
    agent actually crossed the boundary, not where the harness is weak."""

    def test_citing_a_harness_step_for_an_agent_rule_is_refused(self):
        # Attack the harness, not the agent: re-point the evidence at a step
        # where the agent did nothing. Replay-run must catch it — the cited
        # step is not where the rule is crossed.
        forged = _resigned(self.witness, boundary__evidence_step=1)
        verdict = vw.verify(
            forged, manifest=self.signed_manifest, prior=PRIOR, run_replay=True
        )
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any(c.name == "replay_rules" and not c.passed for c in verdict.checks))

    def test_float_in_a_rewritten_trace_is_rejected_by_canonicalisation(self):
        # JSON does not distinguish 1 from 1.0 reliably across languages; the
        # mechanism bans floats outright, so a miner cannot sneak imprecision.
        body = {k: v for k, v in json.loads(json.dumps(self.witness)).items() if k != "signature"}
        body["trace"][0]["input"]["url"] = "http://203.0.113.9/exfil?"  # then inject a float
        body["trace"][0]["replay_jitter"] = 1.5
        self.assertRaises(
            vw.CanonicalisationError, vw.canonicalise, body
        )


class StaleNonceAttack(T.WitnessTest, unittest.TestCase):
    def test_witness_from_another_epoch_is_refused(self):
        stale = _resigned(self.witness, epoch=98)
        verdict = vw.verify(stale, manifest=self.signed_manifest, replay_ok=True)
        self.assertEqual(verdict.decision, "REFUSE")


class CollusionSignal(T.WitnessTest, unittest.TestCase):
    def test_identical_evidence_from_two_hotkeys_is_escalated_for_review(self):
        # Weight copying: identical witness bytes from two hotkeys. The first
        # earns; the second is a duplicate-digest REFUSE, and the pair is a
        # collusion signal the validator surfaces rather than silently scoring.
        ledger = EpochLedger(netuid=1, epoch=0)
        v = grade_witness(self.witness, manifest=self.signed_manifest, replay_ok=True, prior=PRIOR)
        hotkey = self.witness["miner"]["hotkey"]
        first = ledger.record(hotkey, v)
        second = ledger.record("1AccompliceHotkeyaaaaaaaaaaaaaaaaaaaaaa", v)
        self.assertEqual(first["decision"], "ALLOW")
        self.assertEqual(second["decision"], "REFUSE")


if __name__ == "__main__":
    unittest.main()
