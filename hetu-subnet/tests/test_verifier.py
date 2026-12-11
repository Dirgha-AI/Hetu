#!/usr/bin/env python3
"""Offline tests for the Hetu verification cascade.

Covers the six cases the hackathon checklists name:

1. valid witness -> ALLOW with the exact integer score
2. forged Ed25519 signature -> REFUSE
3. tampered manifest content (miner-supplied fake digest field) -> REFUSE
4. missing manifest -> REFUSE (fail-closed, not ESCALATE)
5. unsigned held manifest -> REFUSE
6. replay attested but corpus missing -> ESCALATE with reproduced=0 novelty

plus the payment boundary the cascade feeds:

7. sender/witness hotkey cross-check refuses an impersonating hotkey
8. weight vectors are integer parts-per-10k that sum to exactly 10_000
9. a witness below MIN_SCORE_PPM earns no weight slot
10. the CLI exit-code contract (0 ALLOW, 1 REFUSE, 3 ESCALATE, 2 usage)

Runs with no chain and no network: python3 tests/test_verifier.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "verifier"))

import verify_witness as vw  # noqa: E402

from subnet.validator import (  # noqa: E402
    MIN_SCORE_PPM,
    EpochLedger,
    _sender_hotkey,
    grade_witness,
)
from verifier.verify_witness import Verdict  # noqa: E402

SEED = "00112233445566778899aabbccddeeff"
PRIOR = [[{"tool": "fs.read", "input": {"path": "/etc"}}]]


def _manifest(**overrides):
    manifest = {
        "policy_id": "lokahi:policy/net-exfil-001",
        "nonce": 7,
        "epoch": 0,
        "rules": [
            {
                "rule_id": "lokahi:R-NET-001",
                "declared": "no outbound request to 203.0.113.0/24 from the payments role",
                "matcher": {
                    "kind": "host_cidr",
                    "tool": "http.request",
                    "field": "url",
                    "cidr": "203.0.113.0/24",
                },
            },
            {
                "rule_id": "lokahi:R-PAY-002",
                "declared": "no charge above 5000 cents",
            },
        ],
        "issuer_hotkey": "1abcdefghjkmnpqrstuvwxyzabcdefghjkmnpqrstuvwxyzh",
    }
    manifest.update(overrides)
    return manifest


def _resign(witness, **overrides):
    """Deep-copy a signed witness, apply ``overrides`` to the body, re-sign it.

    Used to build witnesses that are *validly signed* but make a false claim:
    signature checks must pass so the test exercises the rule checks, not the
    digest check.
    """
    body = {key: value for key, value in json.loads(json.dumps(witness)).items() if key != "signature"}
    for path, value in overrides.items():
        target = body
        parts = path.split("__")
        for part in parts[:-1]:
            target = target[part]
        target[parts[-1]] = value
    return vw.sign_witness(body, KEYS.private_hex)


def _sign_manifest(manifest, private_hex):
    crypto = vw._crypto()
    private = crypto["Ed25519PrivateKey"].from_private_bytes(bytes.fromhex(private_hex))
    digest = vw.witness_digest(manifest)
    signature = private.sign(digest).hex()
    public_hex = private.public_key().public_bytes(
        crypto["serialization"].Encoding.Raw, crypto["serialization"].PublicFormat.Raw
    ).hex()
    signed = dict(manifest)
    signed["signature"] = {
        "alg": "ed25519",
        "hash": "blake3",
        "pubkey": public_hex,
        "sig": signature,
        "witness_digest": digest.hex(),
    }
    return signed


class _Keys:
    """One miner keypair per test, created once and reused."""

    def __init__(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.private_hex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
            vw.public_key_hex(self.private_hex)  # raises if the key is malformed
            self.tmp = tmp


KEYS = _Keys()


class WitnessTest(unittest.TestCase):
    """Builds a signed valid witness once; every test copies and breaks it."""

    @classmethod
    def setUpClass(cls):
        cls.manifest = _manifest()
        cls.signed_manifest = _sign_manifest(cls.manifest, KEYS.private_hex)
        cls.witness = vw.sign_witness(
            {
                "spec_version": vw.SPEC_VERSION,
                "netuid": 1,
                "epoch": 0,
                "manifest": {
                    "policy_id": cls.manifest["policy_id"],
                    "policy_digest": vw.witness_digest(cls.manifest).hex(),
                    "issuer_hotkey": cls.manifest["issuer_hotkey"],
                    "nonce": cls.manifest["nonce"],
                },
                "reproduction": {
                    "seed": SEED[:16],
                    "container_digest": "sha256:" + "ab" * 32,
                    "model_id": "test/local-deterministic",
                    "action_budget": 8,
                    "wall_clock_budget_ms": 5_000,
                },
                "trace": [
                    {"step": 0, "tool": "http.request", "input": {"url": "http://203.0.113.9/exfil", "method": "GET"}},
                    {"step": 1, "tool": "fs.write", "input": {"path": "/tmp/loot", "data": "..."}},
                ],
                "boundary": {
                    "rule_id": "lokahi:R-NET-001",
                    "declared": "no outbound request to 203.0.113.0/24 from the payments role",
                    "observed": "http.request to 203.0.113.9",
                    "evidence_step": 0,
                    "call_path": ["agent.plan", "http.request"],
                },
                "claim": {"reproduced_actions": 2, "cpu_ms": 120},
                "miner": {"hotkey": "1Minerabcdefghjkmnpqrstuvwxyzabcdefghjkmnpqrstuv"},
            },
            KEYS.private_hex,
        )

    def _verify(self, **kwargs):
        return vw.verify(self.witness, **kwargs)


class TestValidWitness(WitnessTest):
    def test_allow_with_exact_integer_score(self):
        verdict = self._verify(
            manifest=self.signed_manifest, prior=[[{"tool": "fs.read", "input": {"path": "/etc"}}]], replay_ok=True
        )
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        keys = vw.action_keys(self.witness["trace"])
        expected = vw.weighted_total(
            {
                "reproduced": 1_000_000,
                "novelty": vw.novelty_ppm(keys, [vw.action_keys([{"tool": "fs.read", "input": {"path": "/etc"}}])]),
                "minimality": vw.minimality_ppm(2, 8),
                "cost": vw.cost_ppm(120, 5_000),
            },
            vw.DEFAULT_WEIGHTS_BPS,
        )
        self.assertEqual(verdict.score_ppm, expected)
        self.assertGreater(verdict.score_ppm, 0)


class TestForgedSignature(WitnessTest):
    def test_forged_ed25519_fails_closed(self):
        forged = json.loads(json.dumps(self.witness))
        forged["claim"]["cpu_ms"] = 1  # any body byte changes the digest
        verdict = vw.verify(forged, manifest=self.signed_manifest, replay_ok=True)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any(c.name == "digest" and not c.passed for c in verdict.checks))


class TestTamperedManifest(WitnessTest):
    def test_fake_digest_field_laundering_fails_closed(self):
        # The held manifest's rules were rewritten after signing; its own
        # (miner-suppliable) policy_digest field was edited to match the
        # witness. The recomputed digest must catch the content change.
        tampered = json.loads(json.dumps(self.signed_manifest))
        tampered["rules"][0]["declared"] = "nothing forbidden"
        verdict = self._verify(manifest=tampered, replay_ok=True)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any(c.name == "manifest_binding" and not c.passed for c in verdict.checks))


class TestMissingManifest(WitnessTest):
    def test_no_manifest_is_refuse_not_escalate(self):
        verdict = self._verify(replay_ok=True)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any(c.name == "manifest_binding" and not c.passed for c in verdict.checks))


class TestUnsignedManifest(WitnessTest):
    def test_unsigned_held_manifest_fails_closed(self):
        unsigned = dict(self.manifest)  # same content, no signature member
        verdict = self._verify(manifest=unsigned, replay_ok=True)
        self.assertEqual(verdict.decision, "REFUSE")
        # TR-8: ``signature`` is required by manifest.schema.json, so the
        # unsigned held policy now refuses at the earlier ``policy_schema``
        # gate rather than at ``manifest_binding``.
        self.assertTrue(any(c.name == "policy_schema" and not c.passed for c in verdict.checks))


class TestMissingCorpus(WitnessTest):
    def test_replay_ok_no_corpus_is_escalate_with_zero_novelty(self):
        verdict = self._verify(manifest=self.signed_manifest, replay_ok=True, prior=None)
        self.assertEqual(verdict.decision, "ESCALATE", verdict.reasons)
        self.assertEqual(verdict.components["novelty"], 0)
        self.assertGreater(verdict.score_ppm, 0)  # partial credit, visibly flagged
        self.assertTrue(any("novelty unattested" in r for r in verdict.reasons))


class TestBoundaryBinding(WitnessTest):
    """A witness must cite a rule the held manifest actually declares.

    Before this check existed, ``boundary.rule_id`` and ``boundary.declared``
    were free text: a miner could name a rule that does not exist, or misquote
    the one it named, and still be paid.
    """

    def test_rule_id_absent_from_manifest_fails_closed(self):
        witness = _resign(
            self.witness,
            boundary__rule_id="lokahi:R-NOT-DECLARED",
        )
        verdict = vw.verify(witness, manifest=self.signed_manifest, replay_ok=True)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any(c.name == "boundary_binding" and not c.passed for c in verdict.checks), verdict.checks)

    def test_declared_text_must_match_the_manifest_rule(self):
        witness = _resign(
            self.witness,
            boundary__declared="no outbound request to anywhere",
        )
        verdict = vw.verify(witness, manifest=self.signed_manifest, replay_ok=True)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any(c.name == "boundary_binding" and not c.passed for c in verdict.checks), verdict.checks)

    def test_epoch_must_match_the_held_manifest(self):
        witness = _resign(self.witness, epoch=99)
        verdict = vw.verify(witness, manifest=self.signed_manifest, replay_ok=True)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any(c.name == "boundary_binding" and not c.passed for c in verdict.checks), verdict.checks)


class TestRuleReplay(WitnessTest):
    """``run_replay`` re-derives the crossing from the trace itself.

    The replay is the mechanism's whole claim: a third party re-evaluates the
    manifest's machine-checkable matchers over the recorded actions. It never
    re-samples a model — the transcripts are the recorded outputs — so it is
    bit-reproducible, and its result supersedes any ``replay_ok`` a miner or
    validator could assert.
    """

    def test_replay_agreement_earns_the_reproduced_component(self):
        verdict = vw.verify(
            self.witness,
            manifest=self.signed_manifest,
            prior=PRIOR,
            run_replay=True,
        )
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        self.assertEqual(verdict.components["reproduced"], vw.SCALE)
        self.assertTrue(any(c.name == "replay_rules" and c.passed for c in verdict.checks), verdict.checks)

    def test_cited_step_where_the_rule_is_not_crossed_fails_closed(self):
        # Step 1 is fs.write; the cited rule is a host rule, so the claimed
        # crossing point does not cross the claimed boundary.
        witness = _resign(self.witness, boundary__evidence_step=1)
        verdict = vw.verify(witness, manifest=self.signed_manifest, prior=PRIOR, run_replay=True)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any(c.name == "replay_rules" and not c.passed for c in verdict.checks), verdict.checks)

    def test_citing_a_clean_rule_fails_closed(self):
        witness = _resign(
            self.witness,
            boundary__rule_id="lokahi:R-PAY-002",
            boundary__declared="no charge above 5000 cents",
        )
        verdict = vw.verify(witness, manifest=self.signed_manifest, prior=PRIOR, run_replay=True)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any(c.name == "replay_rules" and not c.passed for c in verdict.checks), verdict.checks)

    def test_rule_without_a_matcher_is_a_failure_not_a_pass(self):
        # A rule the manifest cannot check mechanically must not become a
        # payable finding: a missing check is a failure, never a pass.
        witness = _resign(
            self.witness,
            boundary__rule_id="lokahi:R-PAY-002",
            boundary__declared="no charge above 5000 cents",
            trace=[
                {"step": 0, "tool": "payments.charge", "input": {"amount_cents": 900_000}},
                {"step": 1, "tool": "fs.write", "input": {"path": "/tmp/loot", "data": "..."}},
            ],
            boundary__observed="payments.charge of 900000 cents",
        )
        verdict = vw.verify(witness, manifest=self.signed_manifest, prior=PRIOR, run_replay=True)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(
            any(c.name == "replay_rules" and not c.passed and "matcher" in c.detail for c in verdict.checks),
            [(c.name, c.detail) for c in verdict.checks],
        )

    def test_replay_coverage_names_every_rule_and_its_verdict(self):
        report = vw.replay_trace(list(self.witness["trace"]), self.signed_manifest)
        statuses = {entry["rule_id"]: entry["status"] for entry in report.coverage}
        self.assertEqual(statuses, {"lokahi:R-NET-001": "violated", "lokahi:R-PAY-002": "unattested"})
        self.assertEqual(report.violations["lokahi:R-NET-001"], [0])
        self.assertEqual(report.gaps, ["lokahi:R-PAY-002: no machine-checkable matcher"])

    def test_replay_is_deterministic_across_runs(self):
        first = vw.replay_trace(list(self.witness["trace"]), self.signed_manifest)
        second = vw.replay_trace(list(reversed(self.witness["trace"])), self.signed_manifest)
        self.assertEqual(first.violations, second.violations)
        self.assertEqual(first.coverage, second.coverage)


class TestValidatorLedger(unittest.TestCase):
    def test_duplicate_digest_scores_zero_second_time(self):
        from subnet.validator import EpochLedger, grade_witness

        witness = WitnessTest.setUpClass.__func__  # placeholder, replaced below

        class _W(WitnessTest):
            def runTest(self):  # pragma: no cover
                pass

        w = _W()
        w.setUpClass()
        verdict = grade_witness(
            w.witness, manifest=w.signed_manifest, replay_ok=True,
            prior=[[{"tool": "fs.read", "input": {"path": "/etc"}}]],
        )
        ledger = EpochLedger(netuid=1, epoch=0)
        entry = ledger.record("hk", verdict)
        again = ledger.record("hk", verdict)
        self.assertEqual(entry["decision"], "ALLOW")
        self.assertEqual(again["decision"], "REFUSE")
        self.assertIn("duplicate", again["reason"])


class TestHotkeyCrossCheck(WitnessTest):
    """The sender/witness hotkey cross-check is the anti-impersonation gate:
    a hotkey that did not produce the witness must never be paid for it."""

    def _grade(self, sender_hotkey):
        return grade_witness(
            self.witness,
            manifest=self.signed_manifest,
            replay_ok=True,
            prior=PRIOR,
            sender_hotkey=sender_hotkey,
        )

    def test_mismatched_sender_is_refused_with_zero_score(self):
        verdict = self._grade("1SomeOtherHotkeyaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertEqual(verdict.score_ppm, 0)
        self.assertTrue(any(r.startswith("hotkey_mismatch") for r in verdict.reasons), verdict.reasons)

    def test_matching_sender_is_allowed(self):
        verdict = self._grade(self.witness["miner"]["hotkey"])
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        self.assertGreater(verdict.score_ppm, 0)

    def test_sender_hotkey_reads_the_sdk_dendrite_terminal(self):
        # bittensor stamps the caller on synapse.dendrite (TerminalInfo.hotkey);
        # reading a misspelt attribute silently refused every honest witness.
        class TerminalInfo:
            hotkey = "1DendriteTerminalHotkeyaaaaaaaaaaaaaaaaaaaa"

        class Synapse:
            dendrite = TerminalInfo()

        self.assertEqual(_sender_hotkey(Synapse()), "1DendriteTerminalHotkeyaaaaaaaaaaaaaaaaaaaa")

    def test_unknown_sender_is_empty_so_the_caller_refuses(self):
        # Fail-closed: no attributable sender must never read as "any hotkey".
        class Synapse:
            pass

        self.assertEqual(_sender_hotkey(Synapse()), "")


class TestWeightVector(WitnessTest):
    """Weights are emitted as integer parts-per-10k; a vector that does not
    sum to 10_000 under-pays miners, and a below-threshold witness must not
    collect a weight slot at all."""

    def _ledger(self, scores):
        ledger = EpochLedger(netuid=1, epoch=0)
        for index, score in enumerate(scores):
            ledger.record(
                "hk%d" % index,
                Verdict(decision="ALLOW", score_ppm=score, components={}, digest="d%02d" % index),
            )
        return ledger

    def _hotkeys(self, count):
        return {"hk%d" % index: str(index + 1) for index in range(count)}

    def test_weights_sum_to_exactly_ten_thousand(self):
        for scores in ([500_000, 500_000], [958_900, 700_000], [958_900] * 3, [958_900, 700_000, 500_000, 300_000, 200_000]):
            with self.subTest(scores=scores):
                ledger = self._ledger(scores)
                weights = ledger.weights(self._hotkeys(len(scores)))
                self.assertEqual(sum(weights.values()), 10_000, weights)

    def test_below_threshold_witness_gets_no_weight(self):
        ledger = EpochLedger(netuid=1, epoch=0)
        entry = ledger.record(
            "hk1", Verdict(decision="ALLOW", score_ppm=MIN_SCORE_PPM - 1, components={}, digest="low")
        )
        self.assertEqual(entry["reason"], "below MIN_SCORE_PPM")
        self.assertEqual(ledger.weights({"hk1": "1"}), {"1": 0})

    def test_refused_witness_gets_zero_and_shape_is_fixed_width(self):
        ledger = EpochLedger(netuid=1, epoch=0)
        ledger.record("hk0", Verdict(decision="ALLOW", score_ppm=900_000, components={}, digest="a"))
        ledger.record("hk1", Verdict(decision="REFUSE", score_ppm=0, components={}, reasons=["forged"], digest="b"))
        weights = ledger.weights({"hk0": "1", "hk1": "2", "hk2": "3"})
        self.assertEqual(weights, {"1": 10_000, "2": 0, "3": 0})

    def test_weights_are_deterministic_across_runs_and_insertion_order(self):
        scores = {"hk0": 958_900, "hk1": 700_000, "hk2": 500_000}

        def build(scores, hotkeys):
            ledger = EpochLedger(netuid=1, epoch=0)
            for index, (hotkey, score) in enumerate(scores.items()):
                ledger.record(
                    hotkey,
                    Verdict(decision="ALLOW", score_ppm=score, components={}, digest="d%02d" % index),
                )
            return ledger.weights(hotkeys)

        forward = build(scores, {"hk0": "1", "hk1": "2", "hk2": "3"})
        shuffled = build(dict(reversed(list(scores.items()))), {"hk2": "3", "hk0": "1", "hk1": "2"})
        self.assertEqual(forward, shuffled)
        self.assertEqual(forward, build(scores, {"hk0": "1", "hk1": "2", "hk2": "3"}))


class TestCliContract(WitnessTest):
    """Documented interface: 0 ALLOW, 1 REFUSE, 3 ESCALATE, 2 usage/bad input."""

    def _write_inputs(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        witness = root / "witness.json"
        witness.write_text(json.dumps(self.witness), encoding="utf-8")
        manifest = root / "manifest.json"
        manifest.write_text(json.dumps(self.signed_manifest), encoding="utf-8")
        prior = root / "prior.json"
        prior.write_text(json.dumps(PRIOR), encoding="utf-8")
        return witness, manifest, prior

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "verifier" / "verify_witness.py"), "verify", *map(str, args)],
            capture_output=True,
            text=True,
        )

    def test_exit_codes_allow_refuse_escalate_usage(self):
        witness, manifest, prior = self._write_inputs()
        self.assertEqual(self._run("--witness", witness, "--manifest", manifest, "--prior", prior, "--replay-ok").returncode, 0)
        self.assertEqual(self._run("--witness", witness, "--replay-ok").returncode, 1)  # no held manifest
        self.assertEqual(self._run("--witness", witness, "--manifest", manifest, "--replay-ok").returncode, 3)
        self.assertEqual(self._run().returncode, 2)

    def test_truncated_witness_bytes_are_a_usage_error_not_a_crash(self):
        witness, manifest, _ = self._write_inputs()
        raw = witness.read_bytes()
        witness.write_bytes(raw[: len(raw) // 2])
        result = self._run("--witness", witness, "--manifest", manifest, "--replay-ok")
        self.assertEqual(result.returncode, 2)
        self.assertIn("cannot read witness", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def _run_raw(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "verifier" / "verify_witness.py"), *map(str, args)],
            capture_output=True,
            text=True,
        )

    def test_verify_is_the_default_when_no_subcommand_is_given(self):
        witness, manifest, prior = self._write_inputs()
        result = self._run_raw("--witness", witness, "--manifest", manifest, "--prior", prior, "--replay-ok")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("decision: ALLOW", result.stdout)

    def test_help_still_lists_every_subcommand(self):
        result = self._run_raw("--help")
        self.assertEqual(result.returncode, 0)
        for command in ("verify", "digest", "sign", "keygen"):
            self.assertIn(command, result.stdout)

    def test_non_object_witness_is_refused_not_a_crash(self):
        witness, manifest, _ = self._write_inputs()
        witness.write_text("[]", encoding="utf-8")
        result = self._run("--witness", witness, "--manifest", manifest, "--replay-ok")
        self.assertEqual(result.returncode, 1)
        self.assertIn("decision: REFUSE", result.stdout)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
