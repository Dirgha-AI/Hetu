#!/usr/bin/env python3
"""Tests for TR-7 authenticated rotation ceremony records.

Design: ``/root/TR7-ROTATION-CEREMONY-DESIGN-2026-12-11.md`` ss1-ss2,
ss7 (T7-1..T7-16). A genesis-pinned trust file (Tier A) requires a
validator-held chain of ``hetu-rotation-ceremony/1`` records beside the
trust file: genesis -> each root change, signed by the previous root
(cross-signature, verified under the previous root's chain bytes) and
the new root, with the pinned head-signer as witness when pinned.
Absent a genesis pin the legacy behaviour is preserved exactly and
labelled -- never silently claimed as authenticated rotation.

    python3 tests/test_rotation_ceremony.py
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import tests.test_verifier as T  # noqa: E402
from verifier import verify_witness as vw  # noqa: E402

# Deterministic test seeds (32 bytes each). ROOT_A is the public key of
# the signer T.KEYS uses; the others are distinct real Ed25519 keypairs.
SEED_A = T.KEYS.private_hex
SEED_B = "bb" * 32
SEED_C = "22" * 32
SEED_HEAD = "33" * 32
SEED_STEWARD = "44" * 32
SEED_STEWARD2 = "55" * 32
SEED_RECOVERY = "66" * 32
SEED_ATTACKER = "77" * 32

ROOT_A = vw.public_key_hex(SEED_A)
ROOT_B = vw.public_key_hex(SEED_B)
ROOT_C = vw.public_key_hex(SEED_C)
HEAD_KEY = vw.public_key_hex(SEED_HEAD)
STEWARD_KEY = vw.public_key_hex(SEED_STEWARD)
STEWARD2_KEY = vw.public_key_hex(SEED_STEWARD2)
RECOVERY_KEY = vw.public_key_hex(SEED_RECOVERY)
ATTACKER_KEY = vw.public_key_hex(SEED_ATTACKER)

LEGACY_DETAIL = "legacy single-root (no genesis pin; rotation not authenticated)"
TOFU_TRUST_DETAIL = "self-pinned trust block (TOFU: no external trust file supplied)"


def _signed_manifest(trust_block: dict, epoch: int, seed: str, **overrides) -> dict:
    return T._sign_manifest(T._manifest(epoch=epoch, trust=trust_block, **overrides), seed)


def _trust_block(root_key, from_epoch, until_epoch, previous, rotation) -> dict:
    return {
        "root_key": root_key,
        "valid_from_epoch": from_epoch,
        "valid_until_epoch": until_epoch,
        "previous_manifest_digest": previous,
        "rotation_counter": rotation,
    }


def _genesis_manifest() -> dict:
    return _signed_manifest(_trust_block(ROOT_A, 0, 9, None, 0), 0, SEED_A)


def _successor(previous: dict, root_key: str, seed: str, counter: int,
               from_epoch: int, until_epoch: int) -> dict:
    return _signed_manifest(
        _trust_block(
            root_key, from_epoch, until_epoch,
            vw.witness_digest(previous).hex(), counter,
        ),
        from_epoch, seed,
    )


def _witness_for(manifest: dict) -> dict:
    body = {
        key: value
        for key, value in json.loads(json.dumps(T.WitnessTest.witness)).items()
        if key != "signature"
    }
    body["epoch"] = manifest["epoch"]
    body["manifest"]["policy_digest"] = vw.witness_digest(manifest).hex()
    body["manifest"]["nonce"] = manifest["nonce"]
    body["manifest"]["policy_id"] = manifest["policy_id"]
    return vw.sign_witness(body, T.KEYS.private_hex)


def _body(*, kind, successor, previous_record=None, previous_manifest=None,
          old_root_key, new_root_key, reason, issued_at,
          valid_from=None, valid_until=None, witnessed_head_digest=None,
          reason_detail=None) -> dict:
    block = successor["trust"]
    body = {
        "spec_version": vw.CEREMONY_SPEC_VERSION,
        "kind": kind,
        "policy_id": successor["policy_id"],
        "manifest_rotation_counter": block["rotation_counter"],
        "previous_record_digest": (
            vw.ceremony_digest(previous_record).hex() if previous_record is not None else None
        ),
        "previous_manifest_digest": (
            vw.witness_digest(previous_manifest).hex()
            if previous_manifest is not None else None
        ),
        "current_manifest_digest": vw.witness_digest(successor).hex(),
        "old_root_key": old_root_key,
        "new_root_key": new_root_key,
        "valid_from_epoch": block["valid_from_epoch"] if valid_from is None else valid_from,
        "valid_until_epoch": block["valid_until_epoch"] if valid_until is None else valid_until,
        "effective_epoch": block["valid_from_epoch"] if valid_from is None else valid_from,
        "issued_at": issued_at,
        "reason": reason,
    }
    if reason_detail is not None:
        body["reason_detail"] = reason_detail
    if witnessed_head_digest is not None:
        body["witnessed_head_digest"] = witnessed_head_digest
    return body


def _genesis_body(manifest: dict, issued_at: int = 1000) -> dict:
    return _body(kind="genesis", successor=manifest, old_root_key=None,
                 new_root_key=ROOT_A, reason="genesis", issued_at=issued_at)


def _genesis_record(manifest: dict, signers=None, issued_at: int = 1000) -> dict:
    if signers is None:
        signers = [("new_root", SEED_A), ("steward_witness", SEED_STEWARD)]
    return vw.sign_ceremony(_genesis_body(manifest, issued_at), signers)


def _rotation_record(genesis_record, previous_manifest, successor, signers,
                     issued_at: int = 2000, **kw) -> dict:
    body = _body(kind="rotation", successor=successor,
                 previous_record=genesis_record, previous_manifest=previous_manifest,
                 old_root_key=previous_manifest["trust"]["root_key"],
                 new_root_key=successor["trust"]["root_key"],
                 reason="scheduled-rotation", issued_at=issued_at, **kw)
    return vw.sign_ceremony(body, signers)


def _chain():
    """M0 (A, counter 0) -> M1 (B, counter 1) -> M2 (B, counter 2, same root)."""
    m0 = _genesis_manifest()
    m1 = _successor(m0, ROOT_B, SEED_B, 1, 10, 19)
    m2 = _successor(m1, ROOT_B, SEED_B, 2, 20, 29)
    genesis = _genesis_record(m0)
    rotation = _rotation_record(
        genesis, m0, m1,
        [("old_root", SEED_A), ("new_root", SEED_B),
         ("head_witness", SEED_HEAD)],
        witnessed_head_digest="d" * 64,
    )
    return m0, m1, m2, genesis, rotation


def _trust(root_key, min_rotation=0, **extra) -> dict:
    payload = {"root_key": root_key, "min_rotation": min_rotation}
    payload.update(extra)
    return payload


def _tier_a_trust(root_key, min_rotation=1, genesis_record=None, **extra) -> dict:
    payload = _trust(root_key, min_rotation,
                     genesis_root_key=ROOT_A, steward_keys=[STEWARD_KEY])
    payload.update(extra)
    if genesis_record is not None:
        payload["genesis_ceremony_digest"] = vw.ceremony_digest(genesis_record).hex()
    return payload


class RotationCeremonyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        T.WitnessTest.setUpClass()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.base = Path(cls.tmp.name)

    def _verify(self, manifest, trust, records=None, **kw):
        return vw.verify(
            _witness_for(manifest), manifest=manifest, prior=T.PRIOR,
            replay_ok=True, trust=trust, rotation_ceremonies=records, **kw,
        )

    def _assert_ceremony_refused(self, verdict, needle):
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertEqual(verdict.score_ppm, 0)
        self.assertTrue(
            any(r.startswith("rotation_ceremony: ") and needle in r for r in verdict.reasons),
            verdict.reasons,
        )
        self.assertTrue(
            any(c.name == "rotation_ceremony" and not c.passed for c in verdict.checks),
            [(c.name, c.passed, c.detail) for c in verdict.checks],
        )

    # --- T7-2 / T7-14: valid chain ALLOW -----------------------------------

    def test_valid_chain_allows_and_same_root_successor_needs_no_record(self):
        m0, m1, m2, genesis, rotation = _chain()
        trust = _tier_a_trust(ROOT_B, 1, genesis)
        verdict = self._verify(m2, trust, [genesis, rotation])
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        check = next(c for c in verdict.checks if c.name == "rotation_ceremony")
        self.assertTrue(check.passed, check)
        self.assertIn("length 2", check.detail)
        self.assertIn("tip rotation_counter 1", check.detail)
        self.assertIn("authenticated", check.detail)
        # Cascade order: after trust_root, before rotation_chain.
        names = [c.name for c in verdict.checks]
        self.assertLess(names.index("trust_root"), names.index("rotation_ceremony"))

    def test_valid_chain_at_rotation_successor_allows(self):
        m0, m1, m2, genesis, rotation = _chain()
        verdict = self._verify(m1, _tier_a_trust(ROOT_B, 1, genesis), [genesis, rotation])
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)

    def test_genesis_only_chain_allows_at_counter_zero(self):
        m0 = _genesis_manifest()
        genesis = _genesis_record(m0)
        trust = _tier_a_trust(ROOT_A, 0, genesis)
        verdict = self._verify(m0, trust, [genesis])
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)

    # --- T7-1: forged rotation ---------------------------------------------

    def test_forged_rotation_self_signed_only_refused(self):
        m0, m1, m2, genesis, rotation = _chain()
        # Control: the structural link-check passes this pair today (the gap).
        self.assertIsNone(vw.verify_rotation(m0, m1))
        forged = _rotation_record(genesis, m0, m1, [("new_root", SEED_B)])
        verdict = self._verify(m1, _tier_a_trust(ROOT_B, 1, genesis), [genesis, forged])
        self._assert_ceremony_refused(verdict, "old_root")

    def test_forged_rotation_old_sig_by_attacker_refused(self):
        m0, m1, m2, genesis, rotation = _chain()
        forged = _rotation_record(
            genesis, m0, m1,
            [("old_root", SEED_ATTACKER), ("new_root", SEED_B)],
        )
        verdict = self._verify(m1, _tier_a_trust(ROOT_B, 1, genesis), [genesis, forged])
        self._assert_ceremony_refused(verdict, "old_root")

    def test_missing_new_root_countersignature_refused(self):
        m0, m1, m2, genesis, rotation = _chain()
        forged = _rotation_record(genesis, m0, m1, [("old_root", SEED_A)])
        verdict = self._verify(m1, _tier_a_trust(ROOT_B, 1, genesis), [genesis, forged])
        self._assert_ceremony_refused(verdict, "new_root")

    def test_tampered_record_field_refused(self):
        m0, m1, m2, genesis, rotation = _chain()
        tampered = copy.deepcopy(rotation)
        tampered["reason"] = "operator-change"
        verdict = self._verify(m1, _tier_a_trust(ROOT_B, 1, genesis), [genesis, tampered])
        self._assert_ceremony_refused(verdict, "old_root")

    # --- T7-3: skipped generation ------------------------------------------

    def test_skipped_generation_linkage_refused(self):
        m0, m1, m2, genesis, rotation = _chain()
        m3 = _successor(m1, ROOT_C, SEED_C, 2, 20, 29)
        rotation2 = vw.sign_ceremony(
            _body(kind="rotation", successor=m3, previous_record=rotation,
                  previous_manifest=m1, old_root_key=ROOT_B, new_root_key=ROOT_C,
                  reason="scheduled-rotation", issued_at=3000),
            [("old_root", SEED_B), ("new_root", SEED_C)],
        )
        # Present genesis -> rotation2, omitting the rotation to B.
        verdict = self._verify(m3, _tier_a_trust(ROOT_C, 2, genesis), [genesis, rotation2])
        self._assert_ceremony_refused(verdict, "previous_record_digest")

    # --- T7-4: overlapping window ------------------------------------------

    def test_overlapping_window_ceremony_refused(self):
        m0, m1, m2, genesis, rotation = _chain()
        bad = _rotation_record(
            genesis, m0, m1, [("old_root", SEED_A), ("new_root", SEED_B)],
            valid_from=9,  # genesis window ends at 9: not disjoint
        )
        verdict = self._verify(m1, _tier_a_trust(ROOT_B, 1, genesis), [genesis, bad])
        self._assert_ceremony_refused(verdict, "window")

    # --- T7-6: below-floor signed ceremony ---------------------------------

    def test_below_floor_signed_ceremony_refused_floor_after_signatures(self):
        m0, m1, m2, genesis, rotation = _chain()
        trust = _tier_a_trust(ROOT_B, 2, genesis)
        # Walk-level: signatures are valid, so the refusal names the floor.
        error = vw.verify_rotation_ceremony(m1, [genesis, rotation], trust)
        self.assertIsNotNone(error)
        self.assertIn("below", error)
        self.assertIn("floor", error)
        # Order proof: a tampered record fails signatures before the floor.
        tampered = copy.deepcopy(rotation)
        tampered["reason"] = "operator-change"
        error = vw.verify_rotation_ceremony(m1, [genesis, tampered], trust)
        self.assertIsNotNone(error)
        self.assertNotIn("floor", error)
        # Full cascade: REFUSE, floor named.
        verdict = self._verify(m1, trust, [genesis, rotation])
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertTrue(
            any("below the trust floor" in r for r in verdict.reasons), verdict.reasons)

    # --- T7-8: transplant ----------------------------------------------------

    def test_transplanted_ceremony_refused(self):
        m0, m1, m2, genesis, rotation = _chain()
        # Same roots/counter/window/prev, different nonce -> different digest.
        clone = _signed_manifest(
            _trust_block(ROOT_B, 10, 19, vw.witness_digest(m0).hex(), 1),
            10, SEED_B, nonce=99,
        )
        self.assertNotEqual(vw.witness_digest(clone), vw.witness_digest(m1))
        verdict = self._verify(clone, _tier_a_trust(ROOT_B, 1, genesis), [genesis, rotation])
        self._assert_ceremony_refused(verdict, "current_manifest_digest")

    # --- T7-9 / T7-10: recovery + head witness -----------------------------

    def _recovery_chain(self, signers, with_head_digest=True):
        m0 = _genesis_manifest()
        genesis = _genesis_record(m0)
        m1 = _successor(m0, ROOT_C, SEED_C, 1, 10, 19)
        kw = {}
        if with_head_digest and any(role == "head_witness" for role, _ in signers):
            kw["witnessed_head_digest"] = "e" * 64
        body = _body(kind="recovery", successor=m1, previous_record=genesis,
                     previous_manifest=m0, old_root_key=ROOT_A, new_root_key=ROOT_C,
                     reason="key-compromise-confirmed", issued_at=2000, **kw)
        recovery = vw.sign_ceremony(body, signers)
        return m0, m1, genesis, recovery

    def test_recovery_valid_allows(self):
        m0, m1, genesis, recovery = self._recovery_chain(
            [("recovery_root", SEED_RECOVERY), ("new_root", SEED_C),
             ("head_witness", SEED_HEAD)])
        trust = _tier_a_trust(ROOT_C, 1, genesis,
                              recovery_root_key=RECOVERY_KEY, head_key=HEAD_KEY)
        verdict = self._verify(m1, trust, [genesis, recovery])
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)

    def test_recovery_without_pin_refused_categorically(self):
        m0, m1, genesis, recovery = self._recovery_chain(
            [("recovery_root", SEED_RECOVERY), ("new_root", SEED_C),
             ("head_witness", SEED_HEAD)])
        trust = _tier_a_trust(ROOT_C, 1, genesis, head_key=HEAD_KEY)
        verdict = self._verify(m1, trust, [genesis, recovery])
        self._assert_ceremony_refused(verdict, "recovery_root_key")

    def test_recovery_carrying_old_root_sig_refused(self):
        m0, m1, genesis, recovery = self._recovery_chain(
            [("old_root", SEED_A), ("recovery_root", SEED_RECOVERY),
             ("new_root", SEED_C), ("head_witness", SEED_HEAD)])
        trust = _tier_a_trust(ROOT_C, 1, genesis,
                              recovery_root_key=RECOVERY_KEY, head_key=HEAD_KEY)
        verdict = self._verify(m1, trust, [genesis, recovery])
        self._assert_ceremony_refused(verdict, "old_root")

    def test_recovery_missing_pinned_head_witness_refused(self):
        m0, m1, genesis, recovery = self._recovery_chain(
            [("recovery_root", SEED_RECOVERY), ("new_root", SEED_C)])
        trust = _tier_a_trust(ROOT_C, 1, genesis,
                              recovery_root_key=RECOVERY_KEY, head_key=HEAD_KEY)
        verdict = self._verify(m1, trust, [genesis, recovery])
        self._assert_ceremony_refused(verdict, "head_witness")

    def test_head_witness_mandatory_when_pinned_and_optional_when_not(self):
        m0, m1, m2, genesis, rotation = _chain()
        no_head = _rotation_record(
            genesis, m0, m1, [("old_root", SEED_A), ("new_root", SEED_B)])
        pinned = _tier_a_trust(ROOT_B, 1, genesis, head_key=HEAD_KEY)
        verdict = self._verify(m1, pinned, [genesis, no_head])
        self._assert_ceremony_refused(verdict, "head_witness")
        unpinned = _tier_a_trust(ROOT_B, 1, genesis)
        verdict = self._verify(m1, unpinned, [genesis, no_head])
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)

    def test_head_witness_wrong_key_refused(self):
        m0, m1, m2, genesis, rotation = _chain()
        wrong = _rotation_record(
            genesis, m0, m1,
            [("old_root", SEED_A), ("new_root", SEED_B),
             ("head_witness", SEED_ATTACKER)],
            witnessed_head_digest="d" * 64,
        )
        pinned = _tier_a_trust(ROOT_B, 1, genesis, head_key=HEAD_KEY)
        verdict = self._verify(m1, pinned, [genesis, wrong])
        self._assert_ceremony_refused(verdict, "head_witness")

    # --- T7-11: genesis anchors --------------------------------------------

    def test_wrong_genesis_pin_refused(self):
        m0, m1, m2, genesis, rotation = _chain()
        trust = _tier_a_trust(ROOT_B, 1, genesis, genesis_root_key=ROOT_B)
        verdict = self._verify(m1, trust, [genesis, rotation])
        self._assert_ceremony_refused(verdict, "genesis")

    def test_genesis_ceremony_digest_pin_refused_on_alternate_genesis(self):
        m0 = _genesis_manifest()
        genesis = _genesis_record(m0)
        alternate = _genesis_record(m0, issued_at=1001)
        trust = _tier_a_trust(ROOT_A, 0, genesis)
        verdict = self._verify(m0, trust, [alternate])
        self._assert_ceremony_refused(verdict, "genesis_ceremony_digest")

    def test_genesis_missing_steward_sig_refused(self):
        m0 = _genesis_manifest()
        genesis = _genesis_record(m0, signers=[("new_root", SEED_A)])
        verdict = self._verify(m0, _tier_a_trust(ROOT_A, 0, genesis), [genesis])
        self._assert_ceremony_refused(verdict, "steward")

    def test_genesis_steward_must_be_pinned_when_steward_keys_pinned(self):
        m0 = _genesis_manifest()
        genesis = _genesis_record(
            m0, signers=[("new_root", SEED_A), ("steward_witness", SEED_STEWARD2)])
        verdict = self._verify(m0, _tier_a_trust(ROOT_A, 0, genesis), [genesis])
        self._assert_ceremony_refused(verdict, "steward")

    def test_genesis_unpinned_steward_is_audit_only_and_labelled(self):
        # Chosen semantics (Salik decision point): with no steward_keys
        # pin, steward sigs verify under their hint (possession) but the
        # detail must say "unpinned steward" -- witnessed genesis is
        # never silently claimed.
        m0 = _genesis_manifest()
        genesis = _genesis_record(m0)
        trust = _trust(ROOT_A, 0, genesis_root_key=ROOT_A)
        verdict = self._verify(m0, trust, [genesis])
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        check = next(c for c in verdict.checks if c.name == "rotation_ceremony")
        self.assertIn("unpinned steward", check.detail)

    def test_genesis_builder_helper_emits_valid_record(self):
        m0 = _genesis_manifest()
        genesis = vw.genesis_ceremony_record(
            m0, genesis_private_hex=SEED_A,
            steward_private_hexes=[SEED_STEWARD], issued_at=1000)
        self.assertEqual(genesis["kind"], "genesis")
        verdict = self._verify(m0, _tier_a_trust(ROOT_A, 0, genesis), [genesis])
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)

    # --- T7-5: legacy characterisation -------------------------------------

    def test_legacy_no_genesis_pin_labelled_not_authenticated(self):
        m0 = _genesis_manifest()
        verdict = self._verify(m0, _trust(ROOT_A, 0), None)
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        check = next(c for c in verdict.checks if c.name == "rotation_ceremony")
        self.assertTrue(check.passed, check)
        self.assertEqual(check.detail, LEGACY_DETAIL)

    def test_tofu_trust_root_detail_unchanged_and_ceremony_labelled(self):
        m0 = _genesis_manifest()
        verdict = self._verify(m0, None, None)
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        trust_check = next(c for c in verdict.checks if c.name == "trust_root")
        self.assertEqual(trust_check.detail, TOFU_TRUST_DETAIL)
        ceremony = next(c for c in verdict.checks if c.name == "rotation_ceremony")
        self.assertIn("TOFU", ceremony.detail)
        self.assertIn("not authenticated", ceremony.detail)

    def test_genesis_pin_without_ceremonies_refused(self):
        m0, m1, m2, genesis, rotation = _chain()
        verdict = self._verify(m1, _tier_a_trust(ROOT_B, 1, genesis), None)
        self._assert_ceremony_refused(verdict, "required")

    def test_malformed_v2_trust_pins_refused_at_trust_root(self):
        m0 = _genesis_manifest()
        payloads = [
            ({"genesis_root_key": "zz"}, "genesis_root_key"),
            ({"genesis_ceremony_digest": "zz"}, "genesis_ceremony_digest"),
            ({"recovery_root_key": "zz"}, "recovery_root_key"),
            ({"ceremony_tip_digest": "zz"}, "ceremony_tip_digest"),
            ({"trust_version": 99}, "trust_version"),
            ({"trust_version": "2"}, "trust_version"),
            ({"steward_keys": ["zz"]}, "steward_keys"),
            ({"steward_keys": [STEWARD_KEY, STEWARD_KEY]}, "steward_keys"),
            ({"recovery_root_key": ROOT_A}, "recovery_root_key"),
            ({"genesis_root_key": ROOT_B, "recovery_root_key": ROOT_B},
             "recovery_root_key"),
        ]
        for extra, needle in payloads:
            with self.subTest(extra=extra):
                trust = _trust(ROOT_A, 0, **extra)
                verdict = self._verify(m0, trust, None)
                self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
                self.assertTrue(
                    any(r.startswith("trust_root: ") and needle in r
                        for r in verdict.reasons),
                    verdict.reasons,
                )

    def test_link_local_tier_b(self):
        m0, m1, m2, genesis, rotation = _chain()
        trust = _trust(ROOT_B, 1)  # no genesis pin
        verdict = self._verify(m1, trust, [rotation], previous_manifest=m0)
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        check = next(c for c in verdict.checks if c.name == "rotation_ceremony")
        self.assertIn("chain-internal only; genesis unpinned", check.detail)
        forged = _rotation_record(genesis, m0, m1, [("new_root", SEED_B)])
        verdict = self._verify(m1, trust, [forged], previous_manifest=m0)
        self._assert_ceremony_refused(verdict, "old_root")

    # --- T7-13: TR-9 interplay ---------------------------------------------

    def test_tr9_floor_bump_deferred_until_ceremony_passes(self):
        m0, m1, m2, genesis, rotation = _chain()
        state = self.base / "ceremony-floor-state.json"
        trust = _tier_a_trust(ROOT_B, 1, genesis)
        forged = _rotation_record(genesis, m0, m1, [("new_root", SEED_B)])
        verdict = self._verify(m1, trust, [genesis, forged],
                               rotation_floor_state=state)
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertFalse(state.exists(),
                         "forged ceremony must not bump the TR-9 floor state")
        verdict = self._verify(m1, trust, [genesis, rotation],
                               rotation_floor_state=state)
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        recorded = json.loads(state.read_text(encoding="utf-8"))
        self.assertEqual(recorded["highest_trust_floor"], 1)
        self.assertEqual(recorded["highest_rotation_seen"], 1)

    def test_tr9_legacy_bump_unchanged_without_genesis_pin(self):
        m0 = _genesis_manifest()
        state = self.base / "legacy-floor-state.json"
        verdict = self._verify(m0, _trust(ROOT_A, 0), None,
                               rotation_floor_state=state)
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        self.assertTrue(state.exists())

    # --- T7-15: CLI ----------------------------------------------------------

    def _cli_inputs(self, records):
        m0, m1, m2, genesis, rotation = _chain()
        trust = _tier_a_trust(ROOT_B, 1, genesis)
        paths = {}
        for name, payload in (
            ("witness", _witness_for(m1)),
            ("manifest", m1),
            ("prior", T.PRIOR),
            ("trust", trust),
        ):
            path = self.base / ("cli-%s.json" % name)
            path.write_text(json.dumps(payload), encoding="utf-8")
            paths[name] = path
        ceremonies = self.base / "cli-ceremonies.json"
        if records == "MALFORMED":
            ceremonies.write_text("{not json", encoding="utf-8")
        elif records is not None:
            ceremonies.write_text(json.dumps(records), encoding="utf-8")
        paths["ceremonies"] = ceremonies
        paths["genesis"] = genesis
        paths["m0"] = m0
        paths["m1"] = m1
        return paths

    def _run_cli(self, paths, ceremonies_path):
        return subprocess.run(
            [sys.executable, str(ROOT / "verifier" / "verify_witness.py"), "verify",
             "--witness", str(paths["witness"]),
             "--manifest", str(paths["manifest"]),
             "--prior", str(paths["prior"]),
             "--trust", str(paths["trust"]),
             "--replay-ok", "--json",
             *(["--ceremonies", str(ceremonies_path)] if ceremonies_path else [])],
            capture_output=True, text=True,
        )

    def test_cli_ceremonies_valid_forged_missing_malformed(self):
        m0, m1, m2, genesis, rotation = _chain()
        paths = self._cli_inputs([genesis, rotation])
        ok = self._run_cli(paths, paths["ceremonies"])
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertEqual(json.loads(ok.stdout)["decision"], "ALLOW")

        forged = _rotation_record(genesis, m0, m1, [("new_root", SEED_B)])
        paths = self._cli_inputs([genesis, forged])
        refused = self._run_cli(paths, paths["ceremonies"])
        self.assertEqual(refused.returncode, 1, refused.stdout + refused.stderr)
        payload = json.loads(refused.stdout)
        self.assertEqual(payload["decision"], "REFUSE")
        self.assertTrue(
            any("rotation_ceremony" in r for r in payload["reasons"]), payload["reasons"])

        paths = self._cli_inputs([genesis, rotation])
        missing = self._run_cli(paths, self.base / "no-such-ceremonies.json")
        self.assertEqual(missing.returncode, 2, missing.stdout + missing.stderr)

        paths = self._cli_inputs("MALFORMED")
        malformed = self._run_cli(paths, paths["ceremonies"])
        self.assertEqual(malformed.returncode, 2, malformed.stdout + malformed.stderr)

    # --- schema / subnet threading -------------------------------------------

    def test_ceremony_schema_accepts_valid_records(self):
        schema = json.loads(
            (ROOT / "schemas" / "rotation-ceremony.schema.json").read_text())
        vw.require_dependencies()
        validator = vw._jsonschema().Draft202012Validator(schema)
        m0, m1, m2, genesis, rotation = _chain()
        self.assertEqual(list(validator.iter_errors(genesis)), [])
        self.assertEqual(list(validator.iter_errors(rotation)), [])
        broken = copy.deepcopy(rotation)
        broken["surprise"] = 1
        self.assertNotEqual(list(validator.iter_errors(broken)), [])

    def test_subnet_grade_witness_threads_ceremonies(self):
        from subnet.validator import grade_witness

        m0, m1, m2, genesis, rotation = _chain()
        trust = _tier_a_trust(ROOT_B, 1, genesis)
        verdict = grade_witness(
            _witness_for(m1), manifest=m1, replay_ok=True, prior=T.PRIOR,
            trust=trust, rotation_ceremonies=[genesis, rotation])
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        forged = _rotation_record(genesis, m0, m1, [("new_root", SEED_B)])
        verdict = grade_witness(
            _witness_for(m1), manifest=m1, replay_ok=True, prior=T.PRIOR,
            trust=trust, rotation_ceremonies=[genesis, forged])
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertTrue(
            any(r.startswith("rotation_ceremony: ") for r in verdict.reasons),
            verdict.reasons)


if __name__ == "__main__":
    unittest.main(verbosity=2)
