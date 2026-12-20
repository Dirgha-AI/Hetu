#!/usr/bin/env python3
"""Tests for the H7 bonded challenge window, bisection and supersession chain."""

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

from verifier.verify_witness import public_key_hex  # noqa: E402

from ledger import challenge as challenge_mod  # noqa: E402
from ledger.anchor import build_anchor  # noqa: E402
from ledger.challenge import (  # noqa: E402
    BUNDLE_SCHEMA,
    ChallengeError,
    bisect_dispute,
    build_challenge_head,
    canonical_rules,
    normalise_verdict,
    open_challenge,
    resolve_challenge,
    supersession_from_resolution,
    validate_supersession,
    verdict_digest,
    verify_bisection,
    verify_bundle,
    verify_challenge,
    verify_resolution,
    verify_supersession_chain,
)
from ledger.head import head_digest  # noqa: E402

KEY = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
PUB = public_key_hex(KEY)
ISSUED = 1_700_000_000
WINDOW = 100
BOND = 500


def _rules(decisions: dict[str, str]) -> list[dict]:
    return [{"rule_id": rule_id, "decision": decision} for rule_id, decision in decisions.items()]


def _verdict(decisions: dict[str, str], *, issued_at: int = ISSUED, decision: str = "REFUSE") -> dict:
    return {
        "schema": "hetu-verdict/1",
        "decision": decision,
        "rules": _rules(decisions),
        "issued_at": issued_at,
    }


BASE_DECISIONS = {"r1": "ALLOW", "r2": "REFUSE", "r3": "ALLOW", "r4": "ALLOW", "r5": "ALLOW"}


def _opened(
    *,
    now: int = ISSUED + 10,
    bond: int = BOND,
    challenged: dict[str, str] | None = None,
) -> tuple[dict, dict]:
    verdict = _verdict(BASE_DECISIONS)
    if challenged is None:
        challenged = dict(BASE_DECISIONS, r2="ALLOW", r4="REFUSE")
    record = open_challenge(
        verdict,
        challenger="5Challenger",
        bond=bond,
        challenged_rules=_rules(challenged),
        now=now,
        window_secs=WINDOW,
    )
    return verdict, record


def _authoritative(rule_id: str, decision: str, *, decision_override: str = "ALLOW") -> dict:
    decisions = dict(BASE_DECISIONS)
    decisions[rule_id] = decision
    return _verdict(decisions, decision=decision_override)


class TestDeterministicBisection(unittest.TestCase):
    def test_resolves_to_one_rule_within_ceil_log2_bound(self):
        for size in range(1, 18):
            with self.subTest(size=size):
                ids = ["r%02d" % index for index in range(size)]
                original = {rule_id: "ALLOW" for rule_id in ids}
                challenged = dict(original)
                disputed_ids = [ids[index] for index in range(size) if index % 2 == 0]
                for rule_id in disputed_ids:
                    challenged[rule_id] = "REFUSE"
                result = bisect_dispute(_rules(original), _rules(challenged))
                bound = 0 if size <= 1 else (size - 1).bit_length()
                self.assertEqual(result["bound"], bound)
                self.assertLessEqual(result["step_count"], bound)
                self.assertEqual(result["step_count"], len(result["steps"]))
                self.assertEqual(result["rule_id"], disputed_ids[0])

    def test_tie_break_picks_lowest_canonical_rule_id(self):
        original = {"b": "ALLOW", "a": "ALLOW", "c": "ALLOW", "d": "ALLOW"}
        challenged = {"b": "REFUSE", "a": "REFUSE", "c": "ALLOW", "d": "REFUSE"}
        result = bisect_dispute(_rules(original), _rules(challenged))
        self.assertEqual(result["rule_id"], "a")
        self.assertEqual(result["original_rule"], {"rule_id": "a", "decision": "ALLOW"})
        self.assertEqual(result["challenged_rule"], {"rule_id": "a", "decision": "REFUSE"})

    def test_result_is_independent_of_input_order(self):
        original = _rules(BASE_DECISIONS)
        challenged = _rules(dict(BASE_DECISIONS, r2="ALLOW", r4="REFUSE"))
        baseline = bisect_dispute(original, challenged)
        rng = random.Random(1234)
        for _ in range(20):
            left = list(original)
            right = list(challenged)
            rng.shuffle(left)
            rng.shuffle(right)
            self.assertEqual(bisect_dispute(left, right), baseline)
        # Also identical after passing through canonical normalisation.
        self.assertEqual(
            bisect_dispute(canonical_rules(original), canonical_rules(challenged)),
            baseline,
        )

    def test_no_dispute_and_malformed_rules_rejected(self):
        rules = _rules(BASE_DECISIONS)
        with self.assertRaises(ChallengeError) as caught:
            bisect_dispute(rules, rules)
        self.assertIn("no disputed rule", str(caught.exception))
        with self.assertRaises(ChallengeError):
            canonical_rules([{"rule_id": "a", "decision": "ALLOW"}, {"rule_id": "a", "decision": "REFUSE"}])
        with self.assertRaises(ChallengeError):
            canonical_rules([{"rule_id": "", "decision": "ALLOW"}])
        with self.assertRaises(ChallengeError):
            canonical_rules([{"rule_id": "a"}])

    def test_verify_bisection_rejects_tampering(self):
        original = _rules(BASE_DECISIONS)
        challenged = _rules(dict(BASE_DECISIONS, r2="ALLOW"))
        result = bisect_dispute(original, challenged)
        verify_bisection(result, original, challenged)
        tampered = copy.deepcopy(result)
        tampered["rule_id"] = "r5"
        with self.assertRaises(ChallengeError):
            verify_bisection(tampered, original, challenged)


class TestBondedChallengeWindow(unittest.TestCase):
    def test_window_boundaries_accept_and_reject(self):
        verdict = _verdict(BASE_DECISIONS)
        challenged = _rules(dict(BASE_DECISIONS, r2="ALLOW"))
        for now in (ISSUED, ISSUED + 50, ISSUED + WINDOW):
            with self.subTest(now=now):
                record = open_challenge(
                    verdict,
                    challenger="5C",
                    bond=BOND,
                    challenged_rules=challenged,
                    now=now,
                    window_secs=WINDOW,
                )
                verify_challenge(record, verdict)
                self.assertEqual(record["deadline"], ISSUED + WINDOW)
        with self.assertRaises(ChallengeError) as early:
            open_challenge(
                verdict, challenger="5C", bond=BOND,
                challenged_rules=challenged, now=ISSUED - 1, window_secs=WINDOW,
            )
        self.assertIn("not open yet", str(early.exception))
        with self.assertRaises(ChallengeError) as late:
            open_challenge(
                verdict, challenger="5C", bond=BOND,
                challenged_rules=challenged, now=ISSUED + WINDOW + 1, window_secs=WINDOW,
            )
        self.assertIn("expired", str(late.exception))

    def test_bond_must_be_positive_integer(self):
        verdict = _verdict(BASE_DECISIONS)
        challenged = _rules(dict(BASE_DECISIONS, r2="ALLOW"))
        for bad in (0, -1, True, 1.5, "500"):
            with self.subTest(bond=bad):
                with self.assertRaises(ChallengeError):
                    open_challenge(
                        verdict, challenger="5C", bond=bad,
                        challenged_rules=challenged, now=ISSUED, window_secs=WINDOW,
                    )

    def test_tampered_challenge_rejected(self):
        verdict, record = _opened()
        verify_challenge(record, verdict)
        for field, value in (
            ("bond", BOND + 1),
            ("opened_at", ISSUED + 11),
            ("deadline", ISSUED + WINDOW + 1),
            ("target_verdict_digest", "00" * 32),
            ("challenged_rules", _rules(BASE_DECISIONS)),
        ):
            with self.subTest(field=field):
                tampered = copy.deepcopy(record)
                tampered[field] = value
                with self.assertRaises(ChallengeError):
                    verify_challenge(tampered, verdict)
        wrong_target = _verdict(dict(BASE_DECISIONS, r1="REFUSE"))
        with self.assertRaises(ChallengeError):
            verify_challenge(record, wrong_target)

    def test_expired_challenge_rejected_even_if_opened_at_tampered(self):
        verdict, record = _opened(now=ISSUED + WINDOW)
        tampered = copy.deepcopy(record)
        tampered["opened_at"] = ISSUED + WINDOW + 10
        tampered["challenge_digest"] = challenge_mod._digest(
            challenge_mod._body(tampered, "challenge_digest")
        )
        with self.assertRaises(ChallengeError) as caught:
            verify_challenge(tampered, verdict)
        self.assertIn("outside the window", str(caught.exception))

    def test_bond_returned_when_overturned_and_slashed_when_upheld(self):
        verdict, record = _opened()
        overturned = resolve_challenge(
            record, verdict, _authoritative("r2", "ALLOW"), now=ISSUED + 20
        )
        self.assertEqual(overturned["outcome"], "OVERTURNED")
        self.assertEqual(overturned["rule_id"], "r2")
        self.assertEqual(
            overturned["bond"],
            {"amount": BOND, "status": "returned", "returned": BOND, "slashed": 0},
        )
        self.assertEqual(overturned["superseded_verdict_digest"], verdict_digest(verdict))
        replacement = overturned["replacement_verdict"]
        self.assertEqual(replacement["supersedes"], verdict_digest(verdict))
        self.assertEqual(overturned["replacement_verdict_digest"], verdict_digest(replacement))
        verify_resolution(overturned, record, verdict)

        upheld = resolve_challenge(
            record, verdict, _authoritative("r2", "REFUSE"), now=ISSUED + 20
        )
        self.assertEqual(upheld["outcome"], "UPHELD")
        self.assertEqual(
            upheld["bond"],
            {"amount": BOND, "status": "slashed", "returned": 0, "slashed": BOND},
        )
        self.assertIsNone(upheld["replacement_verdict"])
        self.assertIsNone(upheld["superseded_verdict_digest"])
        verify_resolution(upheld, record, verdict)
        with self.assertRaises(ChallengeError):
            supersession_from_resolution(upheld, epoch=8)

    def test_authoritative_must_match_one_party(self):
        verdict, record = _opened()
        with self.assertRaises(ChallengeError) as caught:
            resolve_challenge(
                record, verdict, _authoritative("r2", "ESCALATE"), now=ISSUED + 20
            )
        self.assertIn("neither party", str(caught.exception))
        with self.assertRaises(ChallengeError):
            resolve_challenge(record, verdict, _authoritative("r2", "ALLOW"), now=ISSUED + 1)

    def test_tampered_resolution_rejected(self):
        verdict, record = _opened()
        resolution = resolve_challenge(
            record, verdict, _authoritative("r2", "ALLOW"), now=ISSUED + 20
        )
        for mutate in (
            lambda item: item.__setitem__("outcome", "UPHELD"),
            lambda item: item["bond"].__setitem__("returned", BOND + 1),
            lambda item: item.__setitem__("resolved_at", ISSUED + 21),
            lambda item: item["replacement_verdict"].__setitem__("decision", "REFUSE"),
        ):
            with self.subTest():
                tampered = copy.deepcopy(resolution)
                mutate(tampered)
                with self.assertRaises(ChallengeError):
                    verify_resolution(tampered, record, verdict)

    def test_deterministic_repeats(self):
        verdict = _verdict(BASE_DECISIONS)
        shuffled = _verdict(dict(reversed(list(BASE_DECISIONS.items()))))
        challenged = _rules(dict(BASE_DECISIONS, r2="ALLOW", r4="REFUSE"))
        first = open_challenge(
            verdict, challenger="5C", bond=BOND, challenged_rules=challenged,
            now=ISSUED + 10, window_secs=WINDOW,
        )
        second = open_challenge(
            shuffled, challenger="5C", bond=BOND, challenged_rules=list(reversed(challenged)),
            now=ISSUED + 10, window_secs=WINDOW,
        )
        self.assertEqual(first, second)
        self.assertEqual(verdict_digest(verdict), verdict_digest(shuffled))
        auth = _authoritative("r2", "ALLOW")
        r1 = resolve_challenge(first, verdict, auth, now=ISSUED + 20)
        r2 = resolve_challenge(second, shuffled, auth, now=ISSUED + 20)
        self.assertEqual(r1, r2)


class TestSupersessionAnchoring(unittest.TestCase):
    def _anchored_fixture(self) -> dict:
        verdict, record = _opened()
        resolution = resolve_challenge(
            record, verdict, _authoritative("r2", "ALLOW"), now=ISSUED + 20
        )
        replacement = resolution["replacement_verdict"]
        supersession = supersession_from_resolution(resolution, epoch=8)
        head7 = build_challenge_head(
            epoch=7,
            netuid=12,
            verdicts=[verdict],
            issued_at=ISSUED,
            private_key_hex=KEY,
        )
        head8 = build_challenge_head(
            epoch=8,
            netuid=12,
            verdicts=[replacement],
            supersessions=[supersession],
            issued_at=ISSUED + 30,
            private_key_hex=KEY,
            prev_head_digest=head_digest(head7),
        )
        anchor = build_anchor(head8)
        verdicts_by_epoch = {7: [verdict], 8: [replacement]}
        bundle = {
            "schema": BUNDLE_SCHEMA,
            "target_verdict": verdict,
            "challenge": record,
            "resolution": resolution,
            "supersession": supersession,
            "heads": [head7, head8],
            "verdicts_by_epoch": verdicts_by_epoch,
            "anchor": anchor,
        }
        return {
            "verdict": verdict,
            "challenge": record,
            "resolution": resolution,
            "replacement": replacement,
            "supersession": supersession,
            "head7": head7,
            "head8": head8,
            "anchor": anchor,
            "verdicts_by_epoch": verdicts_by_epoch,
            "bundle": bundle,
        }

    def test_superseded_verdict_is_referenced_and_anchored(self):
        fixture = self._anchored_fixture()
        resolution = fixture["resolution"]
        replacement = fixture["replacement"]
        supersession = fixture["supersession"]
        self.assertEqual(replacement["supersedes"], verdict_digest(fixture["verdict"]))
        self.assertEqual(
            supersession["superseded_verdict_digest"], verdict_digest(fixture["verdict"])
        )
        self.assertEqual(
            supersession["replacement_verdict_digest"], verdict_digest(replacement)
        )
        self.assertIn("supersessions", fixture["head8"])
        self.assertEqual(fixture["head8"]["supersessions"], [supersession])
        summary = verify_supersession_chain(
            [fixture["head7"], fixture["head8"]],
            fixture["verdicts_by_epoch"],
            head_key=PUB,
            anchor=fixture["anchor"],
        )
        self.assertTrue(summary["ok"])
        self.assertEqual(len(summary["supersessions"]), 1)
        self.assertEqual(summary["supersessions"][0], supersession)
        verified = verify_bundle(fixture["bundle"], head_key=PUB)
        self.assertTrue(verified["ok"])
        self.assertEqual(verified["outcome"], "OVERTURNED")
        self.assertEqual(verified["chain"]["supersessions"][0], supersession)

    def test_head_digest_and_anchor_commit_to_supersession(self):
        fixture = self._anchored_fixture()
        without = build_challenge_head(
            epoch=8,
            netuid=12,
            verdicts=[fixture["replacement"]],
            supersessions=[],
            issued_at=ISSUED + 30,
            private_key_hex=KEY,
            prev_head_digest=head_digest(fixture["head7"]),
        )
        self.assertNotEqual(head_digest(without), head_digest(fixture["head8"]))
        self.assertNotEqual(
            build_anchor(without)["head_digest"], fixture["anchor"]["head_digest"]
        )

    def test_tampered_supersession_chain_rejected(self):
        fixture = self._anchored_fixture()
        # A tampered supersession inside the signed head breaks the signature.
        head8 = copy.deepcopy(fixture["head8"])
        head8["supersessions"][0]["rule_id"] = "r5"
        with self.assertRaises(ChallengeError):
            verify_supersession_chain(
                [fixture["head7"], head8],
                fixture["verdicts_by_epoch"],
                head_key=PUB,
                anchor=fixture["anchor"],
            )
        # A tampered replacement verdict breaks the Merkle root.
        bad_verdicts = copy.deepcopy(fixture["verdicts_by_epoch"])
        bad_verdicts[8][0]["decision"] = "REFUSE"
        with self.assertRaises(ChallengeError):
            verify_supersession_chain(
                [fixture["head7"], fixture["head8"]],
                bad_verdicts,
                head_key=PUB,
            )
        # Missing the original epoch means the superseded digest is unanchored.
        with self.assertRaises(ChallengeError) as caught:
            verify_supersession_chain(
                [fixture["head8"]],
                {8: [fixture["replacement"]]},
                head_key=PUB,
            )
        self.assertIn("superseded verdict digest", str(caught.exception))
        # A supersession whose replacement is not in its epoch is refused.
        bogus = copy.deepcopy(fixture["supersession"])
        bogus["replacement_verdict_digest"] = "11" * 32
        bogus["supersession_digest"] = challenge_mod._digest(
            challenge_mod._body(bogus, "supersession_digest")
        )
        with self.assertRaises(ChallengeError):
            build_challenge_head(
                epoch=8,
                netuid=12,
                verdicts=[fixture["replacement"]],
                supersessions=[bogus],
                issued_at=ISSUED + 30,
                private_key_hex=KEY,
                prev_head_digest=head_digest(fixture["head7"]),
            )
        with self.assertRaises(ChallengeError):
            verify_supersession_chain(
                [fixture["head7"], fixture["head8"]],
                fixture["verdicts_by_epoch"],
                anchor={**fixture["anchor"], "head_digest": "22" * 32},
            )

    def test_tampered_bundle_rejected(self):
        fixture = self._anchored_fixture()
        tampered = copy.deepcopy(fixture["bundle"])
        tampered["resolution"]["bond"]["returned"] = BOND + 1
        with self.assertRaises(ChallengeError):
            verify_bundle(tampered, head_key=PUB)
        tampered = copy.deepcopy(fixture["bundle"])
        tampered["challenge"]["opened_at"] = ISSUED + 11
        with self.assertRaises(ChallengeError):
            verify_bundle(tampered, head_key=PUB)
        tampered = copy.deepcopy(fixture["bundle"])
        tampered["supersession"]["superseded_verdict_digest"] = "33" * 32
        with self.assertRaises(ChallengeError):
            verify_bundle(tampered, head_key=PUB)


class TestChallengeCli(unittest.TestCase):
    def _write(self, directory: Path, name: str, value) -> Path:
        path = directory / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def test_cli_open_resolve_anchor_verify_round_trip(self):
        verdict = _verdict(BASE_DECISIONS)
        challenged = _rules(dict(BASE_DECISIONS, r2="ALLOW"))
        authoritative = _authoritative("r2", "ALLOW")
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            verdict_path = self._write(directory, "verdict.json", verdict)
            challenged_path = self._write(directory, "challenged.json", challenged)
            auth_path = self._write(directory, "auth.json", authoritative)
            key_path = directory / "ed25519.key"
            key_path.write_text(KEY + "\n", encoding="utf-8")

            challenge_path = directory / "challenge.json"
            code = challenge_mod.main(
                [
                    "open", "--verdict", str(verdict_path),
                    "--challenged", str(challenged_path),
                    "--challenger", "5C", "--bond", str(BOND),
                    "--now", str(ISSUED + 10), "--window", str(WINDOW),
                    "--out", str(challenge_path),
                ]
            )
            self.assertEqual(code, 0)
            resolution_path = directory / "resolution.json"
            code = challenge_mod.main(
                [
                    "resolve", "--verdict", str(verdict_path),
                    "--challenge", str(challenge_path),
                    "--authoritative", str(auth_path),
                    "--now", str(ISSUED + 20), "--out", str(resolution_path),
                ]
            )
            self.assertEqual(code, 0)
            resolution = json.loads(resolution_path.read_text(encoding="utf-8"))
            self.assertEqual(resolution["outcome"], "OVERTURNED")
            supersession = supersession_from_resolution(resolution, epoch=8)

            head7_path = directory / "7.head.json"
            code = challenge_mod.main(
                [
                    "anchor", "--epoch", "7", "--netuid", "12",
                    "--verdicts", str(self._write(directory, "v7.json", [verdict])),
                    "--issued-at", str(ISSUED),
                    "--key-file", str(key_path), "--out", str(head7_path),
                ]
            )
            self.assertEqual(code, 0)
            head7 = json.loads(head7_path.read_text(encoding="utf-8"))

            head8_path = directory / "8.head.json"
            supersessions_path = self._write(directory, "supersessions.json", [supersession])
            code = challenge_mod.main(
                [
                    "anchor", "--epoch", "8", "--netuid", "12",
                    "--verdicts", str(self._write(directory, "v8.json", [resolution["replacement_verdict"]])),
                    "--supersessions", str(supersessions_path),
                    "--issued-at", str(ISSUED + 30),
                    "--key-file", str(key_path),
                    "--prev-digest", head_digest(head7),
                    "--out", str(head8_path),
                ]
            )
            self.assertEqual(code, 0)
            head8 = json.loads(head8_path.read_text(encoding="utf-8"))

            bundle = {
                "schema": BUNDLE_SCHEMA,
                "target_verdict": verdict,
                "challenge": json.loads(challenge_path.read_text(encoding="utf-8")),
                "resolution": resolution,
                "supersession": supersession,
                "heads": [head7, head8],
                "verdicts_by_epoch": {
                    "7": [verdict],
                    "8": [resolution["replacement_verdict"]],
                },
                "anchor": build_anchor(head8),
            }
            bundle_path = self._write(directory, "bundle.json", bundle)
            out = io.StringIO()
            with redirect_stdout(out):
                code = challenge_mod.main(
                    ["verify", "--bundle", str(bundle_path), "--head-key", PUB]
                )
            self.assertEqual(code, 0)
            summary = json.loads(out.getvalue())
            self.assertTrue(summary["ok"])
            self.assertEqual(summary["outcome"], "OVERTURNED")

            tampered = copy.deepcopy(bundle)
            tampered["resolution"]["outcome"] = "UPHELD"
            tampered_path = self._write(directory, "tampered.json", tampered)
            err = io.StringIO()
            with redirect_stderr(err):
                code = challenge_mod.main(
                    ["verify", "--bundle", str(tampered_path), "--head-key", PUB]
                )
            self.assertEqual(code, 3)
            self.assertIn("refused", err.getvalue())

    def test_cli_bisect_and_expired_open(self):
        verdict = _verdict(BASE_DECISIONS)
        challenged = _rules(dict(BASE_DECISIONS, r4="REFUSE"))
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            verdict_path = self._write(directory, "verdict.json", verdict)
            challenged_path = self._write(directory, "challenged.json", challenged)
            out = io.StringIO()
            with redirect_stdout(out):
                code = challenge_mod.main(
                    ["bisect", "--verdict", str(verdict_path), "--challenged", str(challenged_path)]
                )
            self.assertEqual(code, 0)
            result = json.loads(out.getvalue())
            self.assertEqual(result["rule_id"], "r4")
            self.assertLessEqual(result["step_count"], result["bound"])
            err = io.StringIO()
            with redirect_stderr(err):
                code = challenge_mod.main(
                    [
                        "open", "--verdict", str(verdict_path),
                        "--challenged", str(challenged_path),
                        "--challenger", "5C", "--bond", "10",
                        "--now", str(ISSUED + WINDOW + 1),
                        "--window", str(WINDOW),
                    ]
                )
            self.assertEqual(code, 3)
            self.assertIn("expired", err.getvalue())


if __name__ == "__main__":
    unittest.main()
