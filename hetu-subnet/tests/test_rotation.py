#!/usr/bin/env python3
"""Tests for the rotatable manifest trust root (hetu-policy/1 ``trust`` block).

The trust layer is pure JSON and hashing, so these run offline. Container mode
is not involved. Covers the trust file pin, the rotation floor, epoch windows,
the rotation chain and the CLI refusal path.

    python3 tests/test_rotation.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import tests.test_verifier as T  # noqa: E402
from verifier import verify_witness as vw  # noqa: E402

# Root keys are real Ed25519 public keys: ROOT_A is the public key of the
# signer _trusted() uses (T.KEYS), ROOT_B is a different real keypair's pubkey.
# (Previously these were arbitrary "aa.."/"bb.." strings, which encoded the
# CR-H06 bug: a root_key string nobody could sign with still "pinned".)
ROOT_A = vw.public_key_hex(T.KEYS.private_hex)
ROOT_B = vw.public_key_hex("bb" * 32)
FOREIGN_DIGEST = "c" * 64


def _trust(
    root_key: str = ROOT_A,
    from_epoch: int = 0,
    until_epoch: int = 9,
    previous: str | None = None,
    rotation: int = 0,
) -> dict:
    return {
        "root_key": root_key,
        "valid_from_epoch": from_epoch,
        "valid_until_epoch": until_epoch,
        "previous_manifest_digest": previous,
        "rotation_counter": rotation,
    }


def _trusted(trust: dict, epoch: int = 0) -> dict:
    return T._sign_manifest(T._manifest(epoch=epoch, trust=trust), T.KEYS.private_hex)


def _successor(previous: dict) -> dict:
    trust = previous["trust"]
    return _trusted(
        _trust(
            root_key=trust["root_key"],
            from_epoch=trust["valid_until_epoch"] + 1,
            until_epoch=trust["valid_until_epoch"] + 10,
            previous=vw.witness_digest(previous).hex(),
            rotation=trust["rotation_counter"] + 1,
        ),
        epoch=trust["valid_until_epoch"] + 1,
    )


def _witness_for(manifest: dict) -> dict:
    body = {
        key: value
        for key, value in json.loads(json.dumps(T.WitnessTest.witness)).items()
        if key != "signature"
    }
    body["epoch"] = manifest["epoch"]
    body["manifest"]["policy_digest"] = vw.witness_digest(manifest).hex()
    return vw.sign_witness(body, T.KEYS.private_hex)


class TrustRootTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        T.WitnessTest.setUpClass()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)

    def _trust_file(self, root_key: str = ROOT_A, min_rotation: int = 0) -> Path:
        path = self.root / ("trust-%s-%d.json" % (root_key[:4], min_rotation))
        path.write_text(
            json.dumps({"root_key": root_key, "min_rotation": min_rotation}),
            encoding="utf-8",
        )
        return path

    def test_matching_trust_file_pins_the_root_key(self):
        manifest = _trusted(_trust())
        self.assertIsNone(
            vw.verify_trust_root(manifest, self._trust_file(ROOT_A), epoch=0)
        )

    def test_mismatched_root_key_is_refused(self):
        manifest = _trusted(_trust())
        error = vw.verify_trust_root(manifest, self._trust_file(ROOT_B), epoch=0)
        self.assertIsNotNone(error)
        self.assertIn("pinned root key", error)

    def test_forged_manifest_signed_by_other_key_is_refused_under_pin(self):
        # CR-H05/H06 regression: attacker signs with their own key, embeds
        # their own pubkey, but copies the pinned victim root_key string
        # into trust.root_key. String pinning alone accepted this; the
        # signature must verify under the pinned root key bytes.
        attacker_seed = "22" * 32
        forged = T._sign_manifest(
            T._manifest(epoch=0, trust=_trust(root_key=ROOT_A)), attacker_seed
        )
        self.assertNotEqual(forged["signature"]["pubkey"], ROOT_A)
        error = vw.verify_trust_root(forged, self._trust_file(ROOT_A), epoch=0)
        self.assertIsNotNone(error)
        self.assertIn("does not verify under the pinned root key", error)
        # Full cascade refuses too, not just the standalone trust check.
        witness = _witness_for(forged)
        verdict = vw.verify(
            witness, manifest=forged, prior=T.PRIOR, replay_ok=True,
            trust=self._trust_file(ROOT_A),
        )
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertTrue(any(r.startswith("trust_root: ") for r in verdict.reasons))

    def test_min_rotation_floor_is_enforced(self):
        manifest = _trusted(_trust(previous=FOREIGN_DIGEST, rotation=1), epoch=1)
        self.assertIsNone(
            vw.verify_trust_root(manifest, self._trust_file(ROOT_A, 1), epoch=1)
        )
        error = vw.verify_trust_root(manifest, self._trust_file(ROOT_A, 2), epoch=1)
        self.assertIsNotNone(error)
        self.assertIn("below the trust floor", error)

    def test_epoch_below_the_window_is_refused(self):
        manifest = _trusted(_trust(from_epoch=5, until_epoch=9), epoch=4)
        error = vw.verify_trust_root(manifest, self._trust_file(), epoch=4)
        self.assertIsNotNone(error)
        self.assertIn("outside the trust window", error)

    def test_epoch_above_the_window_is_refused(self):
        manifest = _trusted(_trust(from_epoch=0, until_epoch=9), epoch=10)
        error = vw.verify_trust_root(manifest, self._trust_file(), epoch=10)
        self.assertIsNotNone(error)
        self.assertIn("outside the trust window", error)

    def test_self_referential_previous_digest_is_refused(self):
        # A manifest cannot contain its own digest, so reaching the branch needs
        # the digest function pinned to the cited value; this asserts the guard.
        manifest = _trusted(_trust(previous=FOREIGN_DIGEST, rotation=1), epoch=1)
        with mock.patch.object(
            vw, "witness_digest", return_value=bytes.fromhex(FOREIGN_DIGEST)
        ):
            error = vw.verify_trust_root(manifest)
        self.assertIsNotNone(error)
        self.assertIn("points at the manifest itself", error)

    def test_inverted_epoch_window_is_refused(self):
        manifest = _trusted(_trust(from_epoch=9, until_epoch=0), epoch=5)
        error = vw.verify_trust_root(manifest)
        self.assertIsNotNone(error)
        self.assertIn("inverted", error)

    def test_rotation_chain_one_two_three_is_valid(self):
        first = _trusted(_trust())
        second = _successor(first)
        third = _successor(second)
        self.assertEqual([second["trust"]["rotation_counter"], third["trust"]["rotation_counter"]], [1, 2])
        self.assertIsNone(vw.verify_rotation(first, second))
        self.assertIsNone(vw.verify_rotation(second, third))

    def test_skipped_rotation_counter_is_refused(self):
        first = _trusted(_trust())
        skipped = _trusted(
            _trust(
                from_epoch=10,
                until_epoch=19,
                previous=vw.witness_digest(first).hex(),
                rotation=2,
            ),
            epoch=10,
        )
        error = vw.verify_rotation(first, skipped)
        self.assertIsNotNone(error)
        self.assertIn("increase by exactly one", error)

    def test_root_key_change_without_rotation_increment_is_refused(self):
        first = _trusted(_trust())
        second = _successor(first)
        rotated = _trusted(
            _trust(
                root_key=ROOT_B,
                from_epoch=20,
                until_epoch=29,
                previous=vw.witness_digest(second).hex(),
                rotation=1,
            ),
            epoch=20,
        )
        error = vw.verify_rotation(second, rotated)
        self.assertIsNotNone(error)
        self.assertIn("root_key may change only", error)

    def test_overlapping_epoch_windows_are_refused(self):
        first = _trusted(_trust())
        overlapping = _trusted(
            _trust(
                from_epoch=9,
                until_epoch=19,
                previous=vw.witness_digest(first).hex(),
                rotation=1,
            ),
            epoch=9,
        )
        error = vw.verify_rotation(first, overlapping)
        self.assertIsNotNone(error)
        self.assertIn("windows overlap", error)

    def test_verify_wires_trust_root_into_the_cascade(self):
        manifest = _trusted(_trust())
        witness = _witness_for(manifest)
        accepted = vw.verify(
            witness,
            manifest=manifest,
            prior=T.PRIOR,
            replay_ok=True,
            trust=self._trust_file(ROOT_A),
        )
        self.assertEqual(accepted.decision, "ALLOW", accepted.reasons)
        self.assertTrue(
            any(c.name == "trust_root" and c.passed for c in accepted.checks)
        )
        refused = vw.verify(
            witness,
            manifest=manifest,
            prior=T.PRIOR,
            replay_ok=True,
            trust=self._trust_file(ROOT_B),
        )
        self.assertEqual(refused.decision, "REFUSE")
        self.assertTrue(any(reason.startswith("trust_root: ") for reason in refused.reasons))

    def test_verify_wires_rotation_chain_into_the_cascade(self):
        first = _trusted(_trust())
        second = _successor(first)
        witness = _witness_for(second)
        accepted = vw.verify(
            witness,
            manifest=second,
            prior=T.PRIOR,
            replay_ok=True,
            previous_manifest=first,
        )
        self.assertEqual(accepted.decision, "ALLOW", accepted.reasons)
        self.assertTrue(
            any(c.name == "rotation_chain" and c.passed for c in accepted.checks)
        )
        refused = vw.verify(
            witness,
            manifest=second,
            prior=T.PRIOR,
            replay_ok=True,
            previous_manifest=second,
        )
        self.assertEqual(refused.decision, "REFUSE")
        self.assertTrue(any(reason.startswith("rotation_chain: ") for reason in refused.reasons))

    def test_cli_trust_refusal_exit_code_and_reason(self):
        manifest = _trusted(_trust())
        witness = _witness_for(manifest)
        witness_path = self.root / "witness-cli.json"
        manifest_path = self.root / "manifest-cli.json"
        prior_path = self.root / "prior-cli.json"
        witness_path.write_text(json.dumps(witness), encoding="utf-8")
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        prior_path.write_text(json.dumps(T.PRIOR), encoding="utf-8")
        result = subprocess.run(
            [
                sys.executable, str(ROOT / "verifier" / "verify_witness.py"), "verify",
                "--witness", str(witness_path),
                "--manifest", str(manifest_path),
                "--prior", str(prior_path),
                "--trust", str(self._trust_file(ROOT_B)),
                "--replay-ok",
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["decision"], "REFUSE")
        self.assertTrue(any("trust_root" in reason for reason in payload["reasons"]))
        self.assertTrue(any("pinned root key" in reason for reason in payload["reasons"]))

    def test_legacy_manifest_without_trust_block_is_unchanged(self):
        default = vw.verify(
            T.WitnessTest.witness,
            manifest=T.WitnessTest.signed_manifest,
            prior=T.PRIOR,
            replay_ok=True,
        )
        explicit = vw.verify(
            T.WitnessTest.witness,
            manifest=T.WitnessTest.signed_manifest,
            prior=T.PRIOR,
            replay_ok=True,
            trust=None,
        )
        self.assertEqual(default.as_dict(), explicit.as_dict())
        self.assertFalse(any(c.name == "trust_root" for c in explicit.checks))
        self.assertEqual(explicit.decision, "ALLOW", explicit.reasons)

    def test_legacy_manifest_cannot_be_pinned_by_a_trust_file(self):
        error = vw.verify_trust_root(
            T.WitnessTest.signed_manifest, self._trust_file(ROOT_A)
        )
        self.assertIsNotNone(error)
        self.assertIn("no trust block", error)

    def test_trust_block_matches_the_manifest_schema(self):
        schema = json.loads((ROOT / "schemas" / "manifest.schema.json").read_text())
        vw.require_dependencies()
        validator = vw._jsonschema().Draft202012Validator(schema)
        manifest = _trusted(_trust())
        self.assertEqual(list(validator.iter_errors(manifest)), [])
        broken = _trusted(_trust(rotation="one"))
        self.assertNotEqual(list(validator.iter_errors(broken)), [])


class RotationFloorTest(unittest.TestCase):
    """TR-9: the min_rotation floor, single-file and monotonic across files.

    Single-file layer (always on when a trust file is supplied):
    rotation_counter must be >= the trust file's min_rotation, and a
    malformed/absent min_rotation inside a supplied trust file refuses.
    Monotonic layer (opt-in --rotation-floor-state): an operator state
    file records the highest trust floor / rotation counter previously
    accepted, so replaying an older trust file (or an older-rotation
    manifest) after a rotation has been accepted REFUSEs even in a fresh
    process. Absent the state file, behaviour is exactly the legacy
    single-file floor; absent any trust file, exactly the legacy TOFU
    path (TR-3 is a separate residual).
    """

    @classmethod
    def setUpClass(cls):
        T.WitnessTest.setUpClass()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)
        cls._seq = 0

    def _write(self, payload) -> Path:
        type(self)._seq += 1
        path = self.root / ("floor-%d.json" % type(self)._seq)
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def _trust_file(self, min_rotation=0, root_key=ROOT_A) -> Path:
        return self._write({"root_key": root_key, "min_rotation": min_rotation})

    def _manifest(self, rotation: int) -> dict:
        return _trusted(
            _trust(
                previous=FOREIGN_DIGEST if rotation > 0 else None,
                rotation=rotation,
            ),
            epoch=rotation,
        )

    def _verify(self, manifest, trust, **kw):
        return vw.verify(
            _witness_for(manifest),
            manifest=manifest,
            prior=T.PRIOR,
            replay_ok=True,
            trust=trust,
            **kw,
        )

    # --- single-file floor -------------------------------------------------

    def test_below_floor_rotation_refused_named(self):
        manifest = self._manifest(1)
        error = vw.verify_trust_root(manifest, self._trust_file(2), epoch=1)
        self.assertIsNotNone(error)
        self.assertIn("rotation_counter 1 is below the trust floor 2", error)
        verdict = self._verify(manifest, self._trust_file(2))
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertTrue(
            any(r.startswith("trust_root: ") and "below the trust floor" in r for r in verdict.reasons),
            verdict.reasons,
        )

    def test_at_and_above_floor_accepted(self):
        manifest = self._manifest(2)
        for floor in (2, 1, 0):
            self.assertIsNone(
                vw.verify_trust_root(manifest, self._trust_file(floor), epoch=2),
                "floor %d" % floor,
            )
        verdict = self._verify(manifest, self._trust_file(2))
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)

    def test_malformed_floor_in_trust_file_refused(self):
        payloads = [
            {"root_key": ROOT_A},
            {"root_key": ROOT_A, "min_rotation": "1"},
            {"root_key": ROOT_A, "min_rotation": -1},
            {"root_key": ROOT_A, "min_rotation": True},
            {"root_key": ROOT_A, "min_rotation": 1.5},
            {"root_key": ROOT_A, "min_rotation": None},
        ]
        manifest = self._manifest(0)
        for payload in payloads:
            with self.subTest(payload=payload):
                error = vw.verify_trust_root(manifest, self._write(payload), epoch=0)
                self.assertIsNotNone(error)
                self.assertIn("min_rotation", error)

    def test_absent_trust_floor_legacy_characterized(self):
        # No trust file at all: legacy TOFU/self-pinned path is preserved
        # exactly (no floor is enforced; TR-3 owns that gap). A trust
        # file *without* min_rotation is NOT legacy -- it refuses above.
        manifest = self._manifest(1)
        self.assertIsNone(vw.verify_trust_root(manifest, None, epoch=1))
        verdict = self._verify(manifest, None)
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        self.assertTrue(
            any(c.name == "trust_root" and "TOFU" in c.detail for c in verdict.checks),
            verdict.checks,
        )

    def test_forged_old_key_old_rotation_replay_refused(self):
        # Same root key, pre-rotation counter: signature verifies under
        # the pin, so only the floor catches this replay.
        old = self._manifest(0)
        error = vw.verify_trust_root(old, self._trust_file(1), epoch=0)
        self.assertIsNotNone(error)
        self.assertIn("below the trust floor", error)
        # Old (rotated-away) key entirely: refused at the pin.
        old_key = T._sign_manifest(
            T._manifest(epoch=0, trust=_trust(root_key=ROOT_B)), "bb" * 32
        )
        verdict = self._verify(old_key, self._trust_file(1))
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertTrue(
            any("pinned root key" in r or "below the trust floor" in r for r in verdict.reasons),
            verdict.reasons,
        )

    # --- monotonic floor state (across trust files / restarts) ------------

    def test_floor_state_bumps_and_refuses_trust_file_downgrade(self):
        state = self.root / "floor-state.json"
        current = self._manifest(2)
        self.assertIsNone(
            vw.verify_trust_root(current, self._trust_file(2), epoch=2, rotation_floor_state=state)
        )
        recorded = json.loads(state.read_text(encoding="utf-8"))
        self.assertEqual(recorded["highest_trust_floor"], 2)
        self.assertEqual(recorded["highest_rotation_seen"], 2)
        # Replay of the older (pre-rotation) trust file + old manifest.
        old = self._manifest(0)
        error = vw.verify_trust_root(old, self._trust_file(0), epoch=0, rotation_floor_state=state)
        self.assertIsNotNone(error)
        self.assertIn("below the previously seen trust floor 2", error)
        # Older trust file even with a current-rotation manifest: the
        # trust file itself is a downgrade (design TR-9 / R10).
        error = vw.verify_trust_root(current, self._trust_file(0), epoch=2, rotation_floor_state=state)
        self.assertIsNotNone(error)
        self.assertIn("below the previously seen trust floor 2", error)
        # Idempotent replay of the accepted combination still passes,
        # and a genuine further rotation bumps the floor again.
        self.assertIsNone(
            vw.verify_trust_root(current, self._trust_file(2), epoch=2, rotation_floor_state=state)
        )
        nxt = self._manifest(3)
        self.assertIsNone(
            vw.verify_trust_root(nxt, self._trust_file(3), epoch=3, rotation_floor_state=state)
        )
        recorded = json.loads(state.read_text(encoding="utf-8"))
        self.assertEqual(
            (recorded["highest_trust_floor"], recorded["highest_rotation_seen"]), (3, 3)
        )

    def test_floor_state_raises_effective_floor_above_trust_file(self):
        state = self.root / "floor-state2.json"
        accepted = self._manifest(3)
        self.assertIsNone(
            vw.verify_trust_root(accepted, self._trust_file(0), epoch=3, rotation_floor_state=state)
        )
        # The trust file still says floor 0, but rotation 2 was never
        # acceptable after rotation 3 was accepted.
        rolled_back = self._manifest(2)
        error = vw.verify_trust_root(rolled_back, self._trust_file(0), epoch=2, rotation_floor_state=state)
        self.assertIsNotNone(error)
        self.assertIn("rotation_counter 2 is below the trust floor 3", error)
        self.assertIn("previously seen", error)
        verdict = self._verify(rolled_back, self._trust_file(0), rotation_floor_state=state)
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)

    def test_floor_state_malformed_refused_and_not_overwritten(self):
        payloads = [
            {"highest_trust_floor": "2", "highest_rotation_seen": 2},
            {"highest_trust_floor": 2},
            {"highest_trust_floor": 2, "highest_rotation_seen": True},
            {"highest_trust_floor": -1, "highest_rotation_seen": 2},
            [2, 2],
        ]
        manifest = self._manifest(2)
        for payload in payloads:
            with self.subTest(payload=payload):
                type(self)._seq += 1
                state = self.root / ("bad-state-%d.json" % type(self)._seq)
                text = json.dumps(payload)
                state.write_text(text, encoding="utf-8")
                error = vw.verify_trust_root(
                    manifest, self._trust_file(0), epoch=2, rotation_floor_state=state
                )
                self.assertIsNotNone(error)
                self.assertIn("rotation floor state", error)
                self.assertEqual(state.read_text(encoding="utf-8"), text)

    def test_floor_state_requires_a_trust_file_and_writable_state(self):
        manifest = self._manifest(0)
        error = vw.verify_trust_root(manifest, None, rotation_floor_state=self.root / "s.json")
        self.assertIsNotNone(error)
        self.assertIn("rotation floor state requires a trust file", error)
        # A state path that cannot be created (missing parent) fails
        # closed at acceptance time instead of silently not bumping.
        missing = self.root / "no-such-dir" / "state.json"
        error = vw.verify_trust_root(
            manifest, self._trust_file(0), epoch=0, rotation_floor_state=missing
        )
        self.assertIsNotNone(error)
        self.assertIn("rotation floor state cannot be updated", error)

    def test_cli_floor_state_downgrade_across_processes(self):
        state = self.root / "cli-floor-state.json"

        def run(manifest, trust_path):
            witness_path = self.root / ("cli-w-%d.json" % type(self)._seq)
            manifest_path = self.root / ("cli-m-%d.json" % type(self)._seq)
            prior_path = self.root / "cli-prior.json"
            witness_path.write_text(json.dumps(_witness_for(manifest)), encoding="utf-8")
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            prior_path.write_text(json.dumps(T.PRIOR), encoding="utf-8")
            return subprocess.run(
                [
                    sys.executable, str(ROOT / "verifier" / "verify_witness.py"), "verify",
                    "--witness", str(witness_path),
                    "--manifest", str(manifest_path),
                    "--prior", str(prior_path),
                    "--trust", str(trust_path),
                    "--rotation-floor-state", str(state),
                    "--replay-ok", "--json",
                ],
                capture_output=True, text=True,
            )

        type(self)._seq += 1
        first = run(self._manifest(1), self._trust_file(1))
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        self.assertEqual(json.loads(first.stdout)["decision"], "ALLOW")
        type(self)._seq += 1
        replay = run(self._manifest(0), self._trust_file(0))
        self.assertEqual(replay.returncode, 1, replay.stdout + replay.stderr)
        payload = json.loads(replay.stdout)
        self.assertEqual(payload["decision"], "REFUSE")
        self.assertTrue(
            any("trust_root" in r and "previously seen" in r for r in payload["reasons"]),
            payload["reasons"],
        )

    def test_subnet_grade_witness_threads_floor_state(self):
        from subnet.validator import grade_witness

        manifest = self._manifest(0)
        witness = _witness_for(manifest)
        verdict = grade_witness(
            witness,
            manifest=manifest,
            replay_ok=True,
            prior=T.PRIOR,
            trust=self._trust_file(1),
            rotation_floor_state=self.root / "subnet-floor.json",
        )
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertTrue(any("trust_root" in r for r in verdict.reasons), verdict.reasons)


if __name__ == "__main__":
    unittest.main(verbosity=2)
