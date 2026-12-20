#!/usr/bin/env python3
"""Tests for signed epoch checkpoints and threshold witness policy (H3).

Runs fully offline: Ed25519 signing, BLAKE3 digests and RFC 8785
canonicalisation are deterministic, so the vector test pins exact digests
and signatures. Covers forged checkpoints, insufficient quorum, valid quorum,
duplicate/unknown witnesses, policy rotation, the publish gate and the
offline CLI.

    python3 tests/test_checkpoint.py
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from verifier.verify_witness import canonicalise, public_key_hex  # noqa: E402

from ledger.checkpoint import (  # noqa: E402
    POLICY_SCHEMA,
    CheckpointError,
    QuorumError,
    WitnessPolicyError,
    active_era,
    checkpoint_digest,
    cosign_checkpoint,
    era_digest,
    policy_digest,
    publish_checkpoint,
    rotate_policy,
    sign_checkpoint,
    validate_policy,
    verify_checkpoint,
)
from ledger.head import sign_head, verdicts_digest  # noqa: E402
from ledger.merkle import MerkleTree  # noqa: E402

# Fixed keys (seeds) for deterministic vectors; never used outside tests.
LOG_KEY = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
W1_KEY = "01" * 32
W2_KEY = "02" * 32
W3_KEY = "03" * 32
OUTSIDER_KEY = "04" * 32

LOG_PUB = public_key_hex(LOG_KEY)
W1_PUB = public_key_hex(W1_KEY)
W2_PUB = public_key_hex(W2_KEY)
W3_PUB = public_key_hex(W3_KEY)
OUTSIDER_PUB = public_key_hex(OUTSIDER_KEY)

VERDICTS = [
    {
        "hotkey": "5Hotkey000",
        "decision": "ALLOW",
        "score_ppm": 1_000_000,
        "reason": "rule 0",
    }
]


def _head(
    *,
    epoch: int = 7,
    private_hex: str = LOG_KEY,
    root_hex: str | None = None,
) -> dict:
    tree = MerkleTree.from_leaves([canonicalise(entry) for entry in VERDICTS])
    body = {
        "netuid": 12,
        "epoch": epoch,
        "tree_size": tree.tree_size,
        "root_hex": root_hex or tree.root_hex(),
        "prev_head_digest": None,
        "verdicts_digest": verdicts_digest(VERDICTS),
        "issued_at": 1_700_000_000 + epoch,
        "signer": public_key_hex(private_hex),
    }
    return sign_head(body, private_hex)


def _policy(
    *,
    threshold: int = 2,
    witnesses: list[str] | None = None,
    from_epoch: int = 0,
) -> dict:
    return {
        "schema": POLICY_SCHEMA,
        "eras": [
            {
                "from_epoch": from_epoch,
                "threshold": threshold,
                "witnesses": witnesses
                if witnesses is not None
                else [W1_PUB, W2_PUB, W3_PUB],
            }
        ],
    }


def _checkpoint(*keys: str, head: dict | None = None) -> dict:
    checkpoint = sign_checkpoint(head or _head(), LOG_KEY)
    for key in keys:
        checkpoint = cosign_checkpoint(checkpoint, key)
    return checkpoint


class TestDeterministicVectors(unittest.TestCase):
    def test_pinned_vector_digests_and_signatures(self):
        head = _head()
        checkpoint = sign_checkpoint(head, LOG_KEY)
        self.assertEqual(
            head["signature"]["head_digest"],
            "ea61287e1cef3ceffa349dd6f434fb41d1617e914d663d68e3d1f1f277fba8f5",
        )
        self.assertEqual(
            checkpoint_digest(checkpoint),
            "35f6b5a3571dc0c517038d147f9e4565b696dbb25fca47e7eab70c6ad75b4e75",
        )
        self.assertEqual(
            checkpoint["signature"]["sig"],
            "aba1f4294c9d37d3f1c40d6070215049dbe78a1ad792a55ace0752432b2bf4d3"
            "dbb06ef6519dca59ce35b7943a22e733302e76130c03f6a08233ff64348f1707",
        )
        checkpoint = cosign_checkpoint(checkpoint, W1_KEY)
        checkpoint = cosign_checkpoint(checkpoint, W2_KEY)
        self.assertEqual(
            checkpoint["witnesses"][0]["sig"],
            "5bd4ad223cce81fc569be5ed76c53199993672d7316aba2ee5962a967949e404"
            "148e99192a11297175a3498d3df2b0ec9dad3c85d80038fdaea6fb58596ecf04",
        )
        self.assertEqual(
            checkpoint["witnesses"][1]["sig"],
            "7ab8fd793d43ecfe012ba29c1903504774d10502cf1527e1471a6c0261abfd0e"
            "fc8e89070b83623e0837a2a8dd6a670d46c53d90b333cef46dcd934999576f04",
        )
        policy = _policy()
        self.assertEqual(
            era_digest(policy["eras"][0]),
            "92dfee07f7f7e5e42af5fc41c3717f1c811ad978c96cd46828a21956b3f7c9b7",
        )
        self.assertEqual(
            policy_digest(policy),
            "3c79ba5c4474fddeb09cb1c3109e1e6538314818104f56cd88082f99b320a019",
        )
        self.assertEqual(
            verify_checkpoint(checkpoint, policy, head=head)["checkpoint_digest"],
            "35f6b5a3571dc0c517038d147f9e4565b696dbb25fca47e7eab70c6ad75b4e75",
        )

    def test_signing_is_byte_deterministic(self):
        first = _checkpoint(W1_KEY, W2_KEY)
        second = _checkpoint(W1_KEY, W2_KEY)
        self.assertEqual(first, second)


class TestValidQuorum(unittest.TestCase):
    def test_valid_quorum_accepted_offline(self):
        policy = _policy()
        checkpoint = _checkpoint(W1_KEY, W2_KEY)
        summary = verify_checkpoint(checkpoint, policy, head=_head())
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["threshold"], 2)
        self.assertEqual(summary["witness_count"], 2)
        self.assertEqual(summary["witnesses"], sorted([W1_PUB, W2_PUB]))

    def test_head_key_pin_is_enforced(self):
        policy = _policy()
        checkpoint = _checkpoint(W1_KEY, W2_KEY)
        summary = verify_checkpoint(checkpoint, policy, head_key=LOG_PUB)
        self.assertTrue(summary["ok"])
        with self.assertRaises(CheckpointError) as caught:
            verify_checkpoint(checkpoint, policy, head_key=W3_PUB)
        self.assertIn("pinned head key", str(caught.exception))

    def test_three_of_three_quorum(self):
        policy = _policy(threshold=3)
        checkpoint = _checkpoint(W1_KEY, W2_KEY, W3_KEY)
        self.assertEqual(verify_checkpoint(checkpoint, policy)["witness_count"], 3)

    def test_publish_returns_copy_when_quorum_met(self):
        policy = _policy()
        checkpoint = _checkpoint(W1_KEY, W2_KEY)
        published = publish_checkpoint(checkpoint, policy, head=_head())
        self.assertEqual(published, checkpoint)
        published["epoch"] = 999
        self.assertEqual(checkpoint["epoch"], 7)


class TestForgedCheckpoints(unittest.TestCase):
    def test_tampered_body_rejected(self):
        policy = _policy()
        checkpoint = _checkpoint(W1_KEY, W2_KEY)
        for field, value in (
            ("root_hex", "00" * 32),
            ("epoch", 8),
            ("tree_size", 2),
            ("issued_at", 1_700_000_001),
        ):
            with self.subTest(field=field):
                tampered = copy.deepcopy(checkpoint)
                tampered[field] = value
                with self.assertRaises(CheckpointError):
                    verify_checkpoint(tampered, policy)

    def test_tampered_origin_signature_rejected(self):
        policy = _policy()
        checkpoint = _checkpoint(W1_KEY, W2_KEY)
        forged = copy.deepcopy(checkpoint)
        signature = forged["signature"]["sig"]
        forged["signature"]["sig"] = ("f" if signature[0] != "f" else "0") + signature[1:]
        with self.assertRaises(CheckpointError) as caught:
            verify_checkpoint(forged, policy)
        self.assertIn("signature does not verify", str(caught.exception))

    def test_checkpoint_signed_by_other_key_rejected_under_pin_and_head(self):
        honest_head = _head()
        attacker_head = _head(private_hex=OUTSIDER_KEY)
        checkpoint = sign_checkpoint(attacker_head, OUTSIDER_KEY)
        checkpoint = cosign_checkpoint(checkpoint, W1_KEY)
        checkpoint = cosign_checkpoint(checkpoint, W2_KEY)
        policy = _policy()
        with self.assertRaises(CheckpointError):
            verify_checkpoint(checkpoint, policy, head_key=LOG_PUB)
        with self.assertRaises(CheckpointError):
            verify_checkpoint(checkpoint, policy, head=honest_head)
        # The attacker's own head does not verify under the pinned log key.
        with self.assertRaises(CheckpointError):
            verify_checkpoint(
                checkpoint, policy, head=attacker_head, head_key=LOG_PUB
            )

    def test_checkpoint_does_not_bind_a_different_head(self):
        policy = _policy()
        checkpoint = _checkpoint(W1_KEY, W2_KEY)
        other_head = _head(root_hex="11" * 32)
        with self.assertRaises(CheckpointError) as caught:
            verify_checkpoint(checkpoint, policy, head=other_head)
        self.assertIn("does not bind this head", str(caught.exception))

    def test_sign_refuses_wrong_key_or_bad_head_signature(self):
        with self.assertRaises(CheckpointError):
            sign_checkpoint(_head(), W1_KEY)
        head = _head()
        head["signature"]["sig"] = "00" * 64
        with self.assertRaises(CheckpointError):
            sign_checkpoint(head, LOG_KEY)

    def test_malformed_checkpoint_rejected(self):
        policy = _policy()
        checkpoint = _checkpoint(W1_KEY, W2_KEY)
        cases = []
        missing = copy.deepcopy(checkpoint)
        del missing["witnesses"]
        cases.append(missing)
        unknown = copy.deepcopy(checkpoint)
        unknown["extra"] = 1
        cases.append(unknown)
        wrong_schema = copy.deepcopy(checkpoint)
        wrong_schema["schema"] = "hetu-checkpoint/2"
        cases.append(wrong_schema)
        bad_witness_alg = copy.deepcopy(checkpoint)
        bad_witness_alg["witnesses"][0]["alg"] = "rsa"
        cases.append(bad_witness_alg)
        for case in cases:
            with self.subTest(case=case):
                with self.assertRaises(CheckpointError):
                    verify_checkpoint(case, policy)


class TestWitnessFailures(unittest.TestCase):
    def test_insufficient_quorum_rejected(self):
        policy = _policy()
        checkpoint = _checkpoint(W1_KEY)
        with self.assertRaises(QuorumError) as caught:
            verify_checkpoint(checkpoint, policy)
        self.assertIn("insufficient witness quorum", str(caught.exception))
        with self.assertRaises(QuorumError):
            publish_checkpoint(checkpoint, policy)

    def test_no_cosignatures_rejected(self):
        policy = _policy()
        with self.assertRaises(QuorumError):
            verify_checkpoint(sign_checkpoint(_head(), LOG_KEY), policy)

    def test_duplicate_witness_not_counted_and_rejected(self):
        policy = _policy()
        checkpoint = _checkpoint(W1_KEY)
        duplicated = copy.deepcopy(checkpoint)
        duplicated["witnesses"].append(copy.deepcopy(duplicated["witnesses"][0]))
        with self.assertRaises(CheckpointError) as caught:
            verify_checkpoint(duplicated, policy)
        self.assertIn("duplicate witness", str(caught.exception))
        # Even with another valid witness present, the duplicate is refused.
        checkpoint = _checkpoint(W1_KEY, W2_KEY)
        duplicated = copy.deepcopy(checkpoint)
        duplicated["witnesses"].append(copy.deepcopy(duplicated["witnesses"][0]))
        with self.assertRaises(CheckpointError):
            verify_checkpoint(duplicated, policy)
        # The cosigner refuses to add the same key twice.
        with self.assertRaises(CheckpointError):
            cosign_checkpoint(_checkpoint(W1_KEY), W1_KEY)

    def test_unknown_witness_rejected(self):
        policy = _policy()
        checkpoint = _checkpoint(W1_KEY, OUTSIDER_KEY)
        with self.assertRaises(CheckpointError) as caught:
            verify_checkpoint(checkpoint, policy)
        self.assertIn("unknown witness", str(caught.exception))
        # An extra unknown cosignature is refused even when quorum is already met.
        checkpoint = _checkpoint(W1_KEY, W2_KEY, OUTSIDER_KEY)
        with self.assertRaises(CheckpointError):
            verify_checkpoint(checkpoint, policy)

    def test_forged_witness_signature_rejected(self):
        policy = _policy()
        checkpoint = _checkpoint(W1_KEY, W2_KEY)
        forged = copy.deepcopy(checkpoint)
        signature = forged["witnesses"][0]["sig"]
        forged["witnesses"][0]["sig"] = ("f" if signature[0] != "f" else "0") + signature[1:]
        with self.assertRaises(CheckpointError) as caught:
            verify_checkpoint(forged, policy)
        self.assertIn("witness signature does not verify", str(caught.exception))

    def test_witness_signature_is_domain_separated(self):
        # A witness signature must not verify as an origin checkpoint signature.
        policy = _policy()
        checkpoint = _checkpoint(W1_KEY, W2_KEY)
        forged = copy.deepcopy(checkpoint)
        forged["signature"]["sig"] = forged["witnesses"][0]["sig"]
        with self.assertRaises(CheckpointError):
            verify_checkpoint(forged, policy)


class TestWitnessPolicyRotation(unittest.TestCase):
    def test_policy_validation_rejects_malformed_configs(self):
        bad_policies = [
            {"schema": POLICY_SCHEMA, "eras": []},
            {"schema": "wrong", "eras": [{"from_epoch": 0, "threshold": 1, "witnesses": [W1_PUB]}]},
            {"schema": POLICY_SCHEMA, "eras": [{"from_epoch": 1, "threshold": 1, "witnesses": [W1_PUB]}]},
            {"schema": POLICY_SCHEMA, "eras": [{"from_epoch": 0, "threshold": 2, "witnesses": [W1_PUB]}]},
            {"schema": POLICY_SCHEMA, "eras": [{"from_epoch": 0, "threshold": 1, "witnesses": [W1_PUB, W1_PUB]}]},
            {"schema": POLICY_SCHEMA, "eras": [{"from_epoch": 0, "threshold": 1, "witnesses": ["nothex"]}]},
            {
                "schema": POLICY_SCHEMA,
                "eras": [{"from_epoch": 0, "threshold": 1, "witnesses": [W1_PUB], "extra": 1}],
            },
        ]
        for policy in bad_policies:
            with self.subTest(policy=policy):
                with self.assertRaises(WitnessPolicyError):
                    validate_policy(policy)

    def test_rotation_requires_previous_quorum_and_splits_epochs(self):
        old_policy = _policy(threshold=2)
        rotated = rotate_policy(
            old_policy,
            threshold=2,
            witnesses=[W2_PUB, W3_PUB],
            from_epoch=10,
            private_keys=[W1_KEY, W2_KEY],
        )
        validate_policy(rotated)
        self.assertEqual(active_era(rotated, 9)["from_epoch"], 0)
        self.assertEqual(active_era(rotated, 10)["from_epoch"], 10)

        old_checkpoint = _checkpoint(W1_KEY, W2_KEY, head=_head(epoch=9))
        self.assertTrue(verify_checkpoint(old_checkpoint, rotated)["ok"])

        new_checkpoint = _checkpoint(W2_KEY, W3_KEY, head=_head(epoch=10))
        summary = verify_checkpoint(new_checkpoint, rotated)
        self.assertEqual(summary["era_from_epoch"], 10)
        self.assertEqual(summary["witnesses"], sorted([W2_PUB, W3_PUB]))

        retired = _checkpoint(W1_KEY, W3_KEY, head=_head(epoch=10))
        with self.assertRaises(CheckpointError) as caught:
            verify_checkpoint(retired, rotated)
        self.assertIn("unknown witness", str(caught.exception))

    def test_rotation_without_old_quorum_refused(self):
        old_policy = _policy(threshold=2)
        with self.assertRaises(QuorumError):
            rotate_policy(
                old_policy,
                threshold=1,
                witnesses=[W3_PUB],
                from_epoch=10,
                private_keys=[W1_KEY],
            )
        # Duplicate keys do not fake a second distinct old witness.
        with self.assertRaises(QuorumError):
            rotate_policy(
                old_policy,
                threshold=1,
                witnesses=[W3_PUB],
                from_epoch=10,
                private_keys=[W1_KEY, W1_KEY],
            )
        with self.assertRaises(WitnessPolicyError):
            rotate_policy(
                old_policy,
                threshold=1,
                witnesses=[W3_PUB],
                from_epoch=10,
                private_keys=[W1_KEY, OUTSIDER_KEY],
            )

    def test_tampered_rotation_chain_rejected(self):
        rotated = rotate_policy(
            _policy(threshold=2),
            threshold=2,
            witnesses=[W2_PUB, W3_PUB],
            from_epoch=10,
            private_keys=[W1_KEY, W2_KEY],
        )
        # Wrong previous-policy digest breaks the era chain.
        broken = copy.deepcopy(rotated)
        broken["eras"][1]["previous_policy_digest"] = "00" * 32
        with self.assertRaises(WitnessPolicyError):
            validate_policy(broken)
        # Forged rotation signature rejected.
        forged = copy.deepcopy(rotated)
        signature = forged["eras"][1]["rotation_signatures"][0]["sig"]
        forged["eras"][1]["rotation_signatures"][0]["sig"] = (
            ("f" if signature[0] != "f" else "0") + signature[1:]
        )
        with self.assertRaises(WitnessPolicyError):
            validate_policy(forged)
        # Unknown rotation signer rejected.
        intruder = copy.deepcopy(rotated)
        intruder["eras"][1]["rotation_signatures"][0]["pubkey"] = OUTSIDER_PUB
        with self.assertRaises(WitnessPolicyError):
            validate_policy(intruder)
        # Non-monotonic era start rejected.
        early = copy.deepcopy(rotated)
        early["eras"][1]["from_epoch"] = 0
        with self.assertRaises(WitnessPolicyError):
            validate_policy(early)


class TestCheckpointCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.head = _head()
        self.policy = _policy()
        self.checkpoint = _checkpoint(W1_KEY, W2_KEY)
        self.head_path = self.dir / "head.json"
        self.policy_path = self.dir / "policy.json"
        self.checkpoint_path = self.dir / "checkpoint.json"
        self.head_path.write_text(json.dumps(self.head), encoding="utf-8")
        self.policy_path.write_text(json.dumps(self.policy), encoding="utf-8")
        self.checkpoint_path.write_text(json.dumps(self.checkpoint), encoding="utf-8")
        self.env = dict(os.environ)
        self.env["PYTHONPATH"] = os.pathsep.join(
            [str(ROOT)] + ([self.env["PYTHONPATH"]] if self.env.get("PYTHONPATH") else [])
        )

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(ROOT / "ledger" / "checkpoint.py"), *args],
            capture_output=True,
            text=True,
            env=self.env,
        )

    def test_offline_verify_cli_accepts_valid_quorum(self):
        result = self._run(
            "verify",
            "--checkpoint", str(self.checkpoint_path),
            "--policy", str(self.policy_path),
            "--head", str(self.head_path),
            "--head-key", LOG_PUB,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertTrue(summary["ok"])
        self.assertEqual(summary["witness_count"], 2)

    def test_offline_verify_cli_refuses_forged_checkpoint(self):
        forged = copy.deepcopy(self.checkpoint)
        forged["root_hex"] = "00" * 32
        path = self.dir / "forged.json"
        path.write_text(json.dumps(forged), encoding="utf-8")
        result = self._run(
            "verify", "--checkpoint", str(path), "--policy", str(self.policy_path)
        )
        self.assertEqual(result.returncode, 3)
        self.assertIn("checkpoint refused", result.stderr)

    def test_publish_cli_refuses_insufficient_quorum(self):
        thin = _checkpoint(W1_KEY)
        path = self.dir / "thin.json"
        path.write_text(json.dumps(thin), encoding="utf-8")
        out = self.dir / "published.json"
        result = self._run(
            "publish",
            "--checkpoint", str(path),
            "--policy", str(self.policy_path),
            "--out", str(out),
        )
        self.assertEqual(result.returncode, 3)
        self.assertFalse(out.exists())
        result = self._run(
            "publish",
            "--checkpoint", str(self.checkpoint_path),
            "--policy", str(self.policy_path),
            "--out", str(out),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(out.exists())

    def test_cli_sign_and_cosign_roundtrip(self):
        log_key = self.dir / "log.key"
        w1_key = self.dir / "w1.key"
        w2_key = self.dir / "w2.key"
        log_key.write_text(LOG_KEY + "\n", encoding="utf-8")
        w1_key.write_text(W1_KEY + "\n", encoding="utf-8")
        w2_key.write_text(W2_KEY + "\n", encoding="utf-8")
        signed_path = self.dir / "signed.json"
        cosigned_path = self.dir / "cosigned.json"
        result = self._run(
            "sign", "--head", str(self.head_path), "--key", str(log_key),
            "--out", str(signed_path),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self._run(
            "cosign", "--checkpoint", str(signed_path), "--key", str(w1_key),
            "--out", str(cosigned_path),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self._run(
            "cosign", "--checkpoint", str(cosigned_path), "--key", str(w2_key),
            "--out", str(cosigned_path),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self._run(
            "verify",
            "--checkpoint", str(cosigned_path),
            "--policy", str(self.policy_path),
            "--head", str(self.head_path),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(cosigned_path.read_text(encoding="utf-8")), self.checkpoint)

    def test_cli_missing_input_exits_2(self):
        result = self._run(
            "verify",
            "--checkpoint", str(self.dir / "absent.json"),
            "--policy", str(self.policy_path),
        )
        self.assertEqual(result.returncode, 2)

    def test_cli_rotate_policy(self):
        key_paths = []
        for name, key in (("w1", W1_KEY), ("w2", W2_KEY)):
            path = self.dir / ("%s.key" % name)
            path.write_text(key + "\n", encoding="utf-8")
            key_paths.append(str(path))
        out = self.dir / "rotated.json"
        result = self._run(
            "rotate-policy",
            "--policy", str(self.policy_path),
            "--threshold", "2",
            "--witnesses", W2_PUB, W3_PUB,
            "--from-epoch", "10",
            "--keys", *key_paths,
            "--out", str(out),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        rotated = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(len(rotated["eras"]), 2)
        self.assertEqual(active_era(rotated, 10)["threshold"], 2)
        digest = self._run("policy-digest", "--policy", str(out))
        self.assertEqual(digest.returncode, 0, digest.stderr)
        self.assertEqual(digest.stdout.strip(), policy_digest(rotated))


if __name__ == "__main__":
    unittest.main()
