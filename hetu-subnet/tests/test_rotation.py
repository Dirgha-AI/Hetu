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


if __name__ == "__main__":
    unittest.main(verbosity=2)
