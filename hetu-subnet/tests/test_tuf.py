#!/usr/bin/env python3
"""Tests for offline TUF v1.0 metadata verification."""

from __future__ import annotations

import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from attestation import (  # noqa: E402
    AttestationError,
    in_toto_key_object,
    in_toto_keyid,
    parse_root,
    parse_targets,
    sign_metadata,
    timestamp_to_unix,
    verify_root,
    verify_target_file,
    verify_tuf_chain,
)
from verifier.verify_witness import public_key_hex  # noqa: E402

KEY_A = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
KEY_B = "4c0883a69102937d6231471b5dbb672475a02f4a1b1ad9c9b0b8e8f5a6b3c4d1"
KEY_C = "36a1c6c41e14f4b2c1a2b2f5e9d0c3a7f8e6d5c4b3a291807f6e5d4c3b2a1908"
KEY_D = "b4c2f1a0d9e8c7b6a594837261504f3e2d1c0b9a887766554433221100ffeedd"
PUB = {name: public_key_hex(key) for name, key in (("A", KEY_A), ("B", KEY_B), ("C", KEY_C), ("D", KEY_D))}
KID = {name: in_toto_keyid(pub) for name, pub in PUB.items()}
NOW = timestamp_to_unix("2026-12-27T12:00:00Z")
FIXTURES = ROOT / "tests" / "fixtures" / "tuf"


def _key_object(name: str) -> dict:
    return in_toto_key_object(PUB[name])


def _root_body(version=1, expires="2027-01-01T00:00:00Z", root_keys=("A", "B", "C"), root_threshold=2, extra_keys=()):
    keys = {KID[name]: _key_object(name) for name in tuple(root_keys) + tuple(extra_keys)}
    return {
        "_type": "root",
        "spec_version": "1.0.31",
        "version": version,
        "expires": expires,
        "consistent_snapshot": True,
        "keys": keys,
        "roles": {
            "root": {"keyids": [KID[name] for name in root_keys], "threshold": root_threshold},
            "targets": {"keyids": [KID["A"]], "threshold": 1},
            "snapshot": {"keyids": [KID["B"]], "threshold": 1},
            "timestamp": {"keyids": [KID["C"]], "threshold": 1},
        },
    }


def _signed(body: dict, *names: str) -> dict:
    metadata = {"signatures": [], "signed": body}
    for name in names:
        signed = sign_metadata(body, {"A": KEY_A, "B": KEY_B, "C": KEY_C, "D": KEY_D}[name])
        metadata["signatures"].extend(signed["signatures"])
    return metadata


def _repo():
    payload = b'{"keys": []}'
    targets_body = {
        "_type": "targets",
        "spec_version": "1.0.31",
        "version": 1,
        "expires": "2027-01-01T00:00:00Z",
        "targets": {
            "keys.json": {
                "length": len(payload),
                "hashes": {"sha256": hashlib.sha256(payload).hexdigest()},
                "custom": {"role": "trusted-keys"},
            }
        },
    }
    targets_bytes = json.dumps(targets_body, indent=2, sort_keys=True).encode()
    snapshot_body = {
        "_type": "snapshot",
        "spec_version": "1.0.31",
        "version": 1,
        "expires": "2027-01-01T00:00:00Z",
        "meta": {
            "targets.json": {
                "version": 1,
                "length": len(targets_bytes),
                "hashes": {"sha256": hashlib.sha256(targets_bytes).hexdigest()},
            }
        },
    }
    snapshot_bytes = json.dumps(snapshot_body, indent=2, sort_keys=True).encode()
    timestamp_body = {
        "_type": "timestamp",
        "spec_version": "1.0.31",
        "version": 1,
        "expires": "2027-01-01T00:00:00Z",
        "meta": {
            "snapshot.json": {
                "version": 1,
                "length": len(snapshot_bytes),
                "hashes": {"sha256": hashlib.sha256(snapshot_bytes).hexdigest()},
            }
        },
    }
    root = _signed(_root_body(), "A", "B")
    targets = _signed(targets_body, "A")
    snapshot = _signed(snapshot_body, "B")
    timestamp = _signed(timestamp_body, "C")
    return {
        "root": root,
        "targets": targets,
        "snapshot": snapshot,
        "timestamp": timestamp,
        "targets_bytes": targets_bytes,
        "snapshot_bytes": snapshot_bytes,
        "payload": payload,
    }


class TufChainTest(unittest.TestCase):
    def test_full_chain_verifies(self):
        repo = _repo()
        result = verify_tuf_chain(
            repo["root"],
            targets=repo["targets"],
            snapshot=repo["snapshot"],
            timestamp=repo["timestamp"],
            now=NOW,
            raw={"targets": repo["targets_bytes"], "snapshot": repo["snapshot_bytes"]},
        )
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.root_version, 1)
        self.assertEqual(result.targets_version, 1)
        self.assertEqual(result.snapshot_version, 1)
        self.assertEqual(result.timestamp_version, 1)
        self.assertIn("keys.json", result.targets)
        self.assertEqual(result.targets["keys.json"].custom, {"role": "trusted-keys"})
        payload = result.as_dict()
        self.assertTrue(json.loads(json.dumps(payload))["ok"])

    def test_root_only_and_expiry(self):
        repo = _repo()
        root = verify_root(repo["root"], now=NOW)
        self.assertEqual(root.version, 1)
        self.assertTrue(root.consistent_snapshot)
        with self.assertRaises(AttestationError) as ctx:
            verify_root(repo["root"], now=timestamp_to_unix("2027-01-02T00:00:00Z"))
        self.assertEqual(ctx.exception.code, "tuf_expired")

    def test_root_threshold(self):
        body = _root_body()
        weak = _signed(body, "A")
        with self.assertRaises(AttestationError) as ctx:
            verify_root(weak, now=NOW)
        self.assertEqual(ctx.exception.code, "tuf_threshold")
        self.assertIn("threshold is 2", ctx.exception.detail)

    def test_root_rotation_requires_old_and_new_roles(self):
        v1 = _signed(_root_body(version=1), "A", "B")
        v2_body = _root_body(version=2, root_keys=("A", "D"), root_threshold=2, extra_keys=("B", "C"))
        v2 = _signed(v2_body, "A", "B", "D")
        root = verify_root(v2, trusted_root=v1, now=NOW)
        self.assertEqual(root.version, 2)

        only_new = _signed(v2_body, "A", "D")
        with self.assertRaises(AttestationError) as ctx:
            verify_root(only_new, trusted_root=v1, now=NOW)
        self.assertEqual(ctx.exception.code, "tuf_threshold")
        self.assertIn("previous root role", ctx.exception.detail)

        v3 = _signed(_root_body(version=3), "A", "B")
        with self.assertRaises(AttestationError) as ctx:
            verify_root(v3, trusted_root=v1, now=NOW)
        self.assertEqual(ctx.exception.code, "tuf_rollback")
        self.assertIn("jumps", ctx.exception.detail)

        with self.assertRaises(AttestationError) as ctx:
            verify_root(v1, trusted_root=v2, now=NOW)
        self.assertEqual(ctx.exception.code, "tuf_rollback")

        same_version_changed = copy.deepcopy(v1)
        same_version_changed["signed"]["expires"] = "2027-02-01T00:00:00Z"
        same_version_changed = _signed(same_version_changed["signed"], "A", "B")
        with self.assertRaises(AttestationError) as ctx:
            verify_root(same_version_changed, trusted_root=v1, now=NOW)
        self.assertEqual(ctx.exception.code, "tuf_rollback")
        self.assertIn("differs", ctx.exception.detail)

        self.assertEqual(verify_root(v1, trusted_root=v1, now=NOW).version, 1)

    def test_chain_consistency_checks(self):
        repo = _repo()
        bad_snapshot = copy.deepcopy(repo["snapshot"])
        bad_snapshot["signed"]["meta"]["targets.json"]["version"] = 2
        bad_snapshot = _signed(bad_snapshot["signed"], "B")
        with self.assertRaises(AttestationError) as ctx:
            verify_tuf_chain(repo["root"], targets=repo["targets"], snapshot=bad_snapshot, now=NOW)
        self.assertEqual(ctx.exception.code, "tuf_consistency")

        bad_timestamp = copy.deepcopy(repo["timestamp"])
        bad_timestamp["signed"]["meta"]["snapshot.json"]["version"] = 2
        bad_timestamp = _signed(bad_timestamp["signed"], "C")
        with self.assertRaises(AttestationError) as ctx:
            verify_tuf_chain(
                repo["root"], targets=repo["targets"], snapshot=repo["snapshot"], timestamp=bad_timestamp, now=NOW
            )
        self.assertEqual(ctx.exception.code, "tuf_consistency")

        with self.assertRaises(AttestationError) as ctx:
            verify_tuf_chain(
                repo["root"],
                targets=repo["targets"],
                snapshot=repo["snapshot"],
                now=NOW,
                raw={"targets": repo["targets_bytes"] + b" "},
            )
        self.assertEqual(ctx.exception.code, "tuf_consistency")

        with self.assertRaises(AttestationError) as ctx:
            verify_tuf_chain(
                repo["root"],
                targets=repo["targets"],
                snapshot=repo["snapshot"],
                timestamp=repo["timestamp"],
                now=NOW,
                raw={"snapshot": repo["snapshot_bytes"] + b" "},
            )
        self.assertEqual(ctx.exception.code, "tuf_consistency")

        with self.assertRaises(AttestationError) as ctx:
            verify_tuf_chain(repo["root"], timestamp=repo["timestamp"], now=NOW)
        self.assertEqual(ctx.exception.code, "tuf_consistency")
        with self.assertRaises(AttestationError) as ctx:
            verify_tuf_chain(repo["root"], snapshot=repo["snapshot"], now=NOW)
        self.assertEqual(ctx.exception.code, "tuf_consistency")

    def test_wrong_role_signer_and_expired_roles(self):
        repo = _repo()
        bad_targets = _signed(repo["targets"]["signed"], "B")
        with self.assertRaises(AttestationError) as ctx:
            verify_tuf_chain(repo["root"], targets=bad_targets, now=NOW)
        self.assertEqual(ctx.exception.code, "tuf_threshold")

        expired = copy.deepcopy(repo["targets"]["signed"])
        expired["expires"] = "2026-12-01T00:00:00Z"
        with self.assertRaises(AttestationError) as ctx:
            verify_tuf_chain(repo["root"], targets=_signed(expired, "A"), now=NOW)
        self.assertEqual(ctx.exception.code, "tuf_expired")

    def test_rollback_protection_across_runs(self):
        repo = _repo()
        result = verify_tuf_chain(
            repo["root"],
            targets=repo["targets"],
            snapshot=repo["snapshot"],
            timestamp=repo["timestamp"],
            now=NOW,
            trusted_versions={"targets": 2, "snapshot": 1, "timestamp": 1},
        )
        self.assertFalse(result.ok)
        self.assertTrue(any("tuf_rollback" in error and "targets" in error for error in result.errors))
        self.assertEqual(dict(result.targets), {})

    def test_target_file_verification(self):
        repo = _repo()
        result = verify_tuf_chain(repo["root"], targets=repo["targets"], now=NOW)
        target = result.targets["keys.json"]
        verify_target_file(target, repo["payload"])
        with self.assertRaises(AttestationError) as ctx:
            verify_target_file(target, repo["payload"] + b"x")
        self.assertEqual(ctx.exception.code, "tuf_target_mismatch")
        with self.assertRaises(AttestationError) as ctx:
            verify_target_file(target, b"{}")
        self.assertEqual(ctx.exception.code, "tuf_target_mismatch")

    def test_parse_errors(self):
        repo = _repo()
        bad = copy.deepcopy(repo["root"]["signed"])
        bad["_type"] = "targets"
        with self.assertRaises(AttestationError):
            parse_root(bad)
        bad = copy.deepcopy(repo["root"]["signed"])
        bad["spec_version"] = "2.0.0"
        with self.assertRaises(AttestationError):
            parse_root(bad)
        bad = copy.deepcopy(repo["root"]["signed"])
        bad["roles"]["root"]["threshold"] = 9
        with self.assertRaises(AttestationError):
            parse_root(bad)
        bad = copy.deepcopy(repo["root"]["signed"])
        bad["roles"]["root"]["keyids"] = ["f" * 64]
        with self.assertRaises(AttestationError):
            parse_root(bad)
        bad = copy.deepcopy(repo["root"]["signed"])
        bad["expires"] = "tomorrow"
        with self.assertRaises(AttestationError):
            parse_root(bad)
        bad = copy.deepcopy(repo["targets"]["signed"])
        bad["targets"]["keys.json"]["hashes"] = {"sha256": "zz"}
        with self.assertRaises(AttestationError):
            parse_targets(bad)


class SigstoreRootFixtureTest(unittest.TestCase):
    def _load(self, name: str) -> dict:
        return json.loads((FIXTURES / name).read_text(encoding="utf-8"))

    def test_real_sigstore_roots_self_verify(self):
        v1 = verify_root(self._load("sigstore-root-v1.json"))
        self.assertEqual(v1.version, 1)
        self.assertEqual(v1.roles["root"].threshold, 3)
        v15 = verify_root(self._load("sigstore-root-v15.json"))
        self.assertEqual(v15.version, 15)
        v16 = verify_root(self._load("sigstore-root-v16.json"))
        self.assertEqual(v16.version, 16)
        self.assertTrue(v16.consistent_snapshot)
        self.assertEqual(v16.roles["root"].threshold, 3)
        self.assertEqual(len(v16.keys), 6)

    def test_real_sigstore_v15_to_v16_rotation(self):
        v15 = self._load("sigstore-root-v15.json")
        v16 = self._load("sigstore-root-v16.json")
        root = verify_root(v16, trusted_root=v15, now=timestamp_to_unix("2026-12-27T12:00:00Z"))
        self.assertEqual(root.version, 16)
        with self.assertRaises(AttestationError) as ctx:
            verify_root(v16, trusted_root=self._load("sigstore-root-v1.json"))
        self.assertEqual(ctx.exception.code, "tuf_rollback")
        with self.assertRaises(AttestationError) as ctx:
            verify_root(v16, now=timestamp_to_unix("2027-05-01T00:00:00Z"))
        self.assertEqual(ctx.exception.code, "tuf_expired")

    def test_tampered_sigstore_root_fails(self):
        v16 = self._load("sigstore-root-v16.json")
        v16["signed"]["expires"] = "2028-01-01T00:00:00Z"
        with self.assertRaises(AttestationError) as ctx:
            verify_root(v16)
        self.assertEqual(ctx.exception.code, "tuf_threshold")


if __name__ == "__main__":
    unittest.main()
