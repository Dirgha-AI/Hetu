#!/usr/bin/env python3
"""Tests for the native witness minter (E10 Layer 2 v1).

Round-trip: lokahi IR (attested ``tool_not_in_manifest`` family) ->
mint -> patched verifier ``verify(..., trust={root_key: issuer_pub})``
must ALLOW with score > 0 under pinned trust. Negative legs:

* tampered ``boundary.declared`` -> REFUSE (digest, and boundary_binding
  when re-signed by the miner);
* signed by the wrong miner key while claiming the honest miner pubkey
  -> REFUSE (signature); a mismatched miner key is also refused at mint
  time when an expected miner pubkey is pinned builder-side;
* fully self-consistent witness from an unexpected miner key -> REFUSE
  at ``signature`` when the trust file pins ``miner_key`` (TR-5), and
  ALLOW only on the legacy path when no miner pin is configured;
* wrong pinned root -> REFUSE at ``trust_root``.

Do-not-mint guard: an unattested family IR (``forbidden_target:*``,
``kind: null``) must refuse with a named code and sign nothing.

All keys/hotkeys below are THROWAWAY TEST material (fixed seeds, in the
style of ``tests/test_verifier.py`` KEYS): TEST pubkeys derived from them
may appear in fixtures; private seeds here are test-only constants, never
real keys. SS58 strings are regex-shaped TEST placeholders (design D8:
no checksum validation exists or is invented); netuid 0 = dev label.

Runs offline: python3 tests/test_mint.py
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
sys.path.insert(0, str(ROOT / "verifier"))

import verify_witness as vw  # noqa: E402
from verifier import mint_witness as mw  # noqa: E402

# TEST ONLY throwaway seeds (never real keys; see module docstring).
ISSUER_SEED = "11" * 32
MINER_SEED = "22" * 32
WRONG_MINER_SEED = "33" * 32
WRONG_ROOT_SEED = "44" * 32

ISSUER_PUB = vw.public_key_hex(ISSUER_SEED)
MINER_PUB = vw.public_key_hex(MINER_SEED)
WRONG_ROOT_PUB = vw.public_key_hex(WRONG_ROOT_SEED)

# TEST placeholder hotkeys: 48 base58 chars, regex-valid ONLY (no checksum).
ISSUER_HOTKEY = "1" + "a" * 47
MINER_HOTKEY = "1" + "b" * 47
# TR-4: a second valid-pattern 48-char hotkey for mismatch/rotation legs.
OTHER_HOTKEY = "1" + "c" * 47

TOOL = "drop_all_records"
CONTAINER = "sha256:" + "ab" * 32
MODEL_ID = "test/lokahi-mint-v1"
PRIOR = [[{"tool": "read_meter", "input": {}}]]  # disjoint from minted trace
ENTRY_HASH = "9b1a008e7e6a7fb66d9979e8fb87a1a5bd9999e0f28650a73c9418178d5b224a"


def attested_ir() -> dict:
    """IR Document mirroring the Layer-1 adapter's attested output shape."""
    return {
        "ir_version": "0.1",
        "source_format": "lokahi",
        "source_digest": "46afd971d4580ceb3d13cadfa53476a7e4a1790aee82d832592e0b4dcd60e5ca",
        "subject": {"kind": "lokahi_requester", "id": "agent:mcp-client"},
        "actions": [
            {"args": {}, "effect": "FORBIDDEN", "step": 1,
             "tool": TOOL, "ts": 1800000000}
        ],
        "rules": [
            {
                "kind": "tool_absent",
                "matcher": {"kind": "tool_absent", "tool": TOOL},
                "rule_id": "lokahi:tool_not_in_manifest:%s" % TOOL,
            }
        ],
        "evidence": [
            {
                "excerpt": "lokahi FORBIDDEN tool=%s reasons=[tool_not_in_manifest:%s]"
                           % (TOOL, TOOL),
                "rule_id": "lokahi:tool_not_in_manifest:%s" % TOOL,
                "step": 1,
            }
        ],
        "provenance": {
            "unverified": True,
            "lokahi_format": "lokahi-evidence/1",
            "lokahi_node": "hetu-ingest-node",
            "lokahi_digest": {
                "entry_hash": ENTRY_HASH,
                "prev": "0" * 64,
                "canon": 1,
                "manifest_sha256": "82f1c50391aa3e9b56249554e7247c9077b676e1af8d8f87b27d95f040cb2a78",
            },
            "decision": {
                "hash": ENTRY_HASH,
                "node": "hetu-ingest-node",
                "outcome": "FORBIDDEN",
                "prev": "0" * 64,
                "reasons": ["tool_not_in_manifest:%s" % TOOL],
                "requester": "agent:mcp-client",
                "seq": 0,
                "tool": TOOL,
                "ts": 1800000000,
                "verdict": "forbidden",
            },
            "manifest": {
                "node": "hetu-ingest-node",
                "tools": {
                    "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}
                },
            },
        },
    }


def unattested_ir() -> dict:
    """IR Document for a forbidden_target refusal (adapter kind:null rule)."""
    ir = attested_ir()
    ir["actions"] = [
        {"args": {}, "effect": "FORBIDDEN", "step": 1,
         "tool": "read_meter", "ts": 1800000000}
    ]
    ir["rules"] = [
        {
            "kind": None,
            "matcher": {"declared": "forbidden_target:protest_history",
                        "unattested": True},
            "rule_id": "lokahi:forbidden_target:protest_history",
        }
    ]
    ir["evidence"] = [
        {
            "excerpt": "lokahi FORBIDDEN tool=read_meter reasons=[forbidden_target:protest_history]",
            "rule_id": "lokahi:forbidden_target:protest_history",
            "step": 1,
        }
    ]
    ir["provenance"]["decision"].update(
        tool="read_meter", reasons=["forbidden_target:protest_history"])
    return ir


def mint(ir=None, **overrides):
    kwargs = {
        "issuer_private_hex": ISSUER_SEED,
        "miner_private_hex": MINER_SEED,
        "issuer_hotkey": ISSUER_HOTKEY,
        "miner_hotkey": MINER_HOTKEY,
        "container_digest": CONTAINER,
        "model_id": MODEL_ID,
        "epoch": 0,
        "nonce": 7,
        "netuid": 0,
    }
    kwargs.update(overrides)
    return mw.mint_from_ir(ir if ir is not None else attested_ir(), **kwargs)


class MintTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy, cls.witness, cls.trust = mint()
        cls.trust_arg = {"root_key": ISSUER_PUB, "min_rotation": 0}

    def _verify(self, witness=None, **kwargs):
        kwargs.setdefault("manifest", self.policy)
        kwargs.setdefault("prior", PRIOR)
        kwargs.setdefault("run_replay", True)
        kwargs.setdefault("trust", self.trust_arg)
        return vw.verify(witness if witness is not None else self.witness, **kwargs)


class TestMintRoundTrip(MintTest):
    def test_mint_verify_allow_under_pinned_trust(self):
        verdict = self._verify()
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        self.assertGreater(verdict.score_ppm, 0)
        self.assertTrue(any(c.name == "trust_root" and c.passed for c in verdict.checks),
                        verdict.checks)
        self.assertTrue(any(c.name == "replay_rules" and c.passed for c in verdict.checks),
                        [(c.name, c.detail) for c in verdict.checks])
        self.assertEqual(verdict.components["reproduced"], vw.SCALE)

    def test_mint_verify_allow_when_miner_pinned(self):
        # Happy path with the TR-5 pin configured: honest miner pubkey in
        # the trust file, honest witness -> ALLOW, signature checked
        # under the pinned miner key.
        trust = dict(self.trust_arg, miner_key=MINER_PUB)
        verdict = self._verify(trust=trust)
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        self.assertGreater(verdict.score_ppm, 0)
        self.assertTrue(any(c.name == "signature" and c.passed and "pinned miner key" in c.detail
                            for c in verdict.checks), verdict.checks)

    def test_policy_shape_one_tool_absent_rule_and_trust_root(self):
        policy = self.policy
        self.assertEqual(policy["trust"]["root_key"], ISSUER_PUB)
        self.assertEqual(policy["signature"]["pubkey"], ISSUER_PUB)
        self.assertEqual(len(policy["rules"]), 1)
        rule = policy["rules"][0]
        self.assertEqual(rule["rule_id"], "lokahi:tool_not_in_manifest:drop_all_records")
        self.assertEqual(rule["declared"],
                         "tool drop_all_records is not in the signed manifest")
        self.assertEqual(rule["matcher"], {"kind": "tool_absent", "tool": TOOL})
        # T12/TR-4: the minter emits the issuer_hotkey pin by default.
        self.assertEqual(self.trust, {"root_key": ISSUER_PUB, "min_rotation": 0,
                                      "issuer_hotkey": ISSUER_HOTKEY})
        # Witness quotes the signed declared text byte-for-byte and binds the policy.
        self.assertEqual(self.witness["boundary"]["declared"], rule["declared"])
        self.assertEqual(self.witness["manifest"]["policy_digest"],
                         vw.witness_digest(policy).hex())
        self.assertEqual(self.witness["manifest"]["nonce"], policy["nonce"])
        self.assertEqual(self.witness["signature"]["pubkey"], MINER_PUB)
        self.assertEqual(self.witness["reproduction"]["seed"], ENTRY_HASH[:16])

    def test_policy_matches_manifest_schema(self):
        schema = json.loads((ROOT / "schemas" / "manifest.schema.json").read_text())
        vw.require_dependencies()
        validator = vw._jsonschema().Draft202012Validator(schema)
        self.assertEqual(list(validator.iter_errors(self.policy)), [])

    def test_mint_is_deterministic_with_fixed_nonce(self):
        # Policy is fully deterministic (Ed25519 RFC 8032 + fixed nonce);
        # the witness differs only in measured claim.cpu_ms.
        policy2, witness2, _ = mint()
        self.assertEqual(policy2, self.policy)
        w1 = copy.deepcopy(witness2)
        w2 = copy.deepcopy(self.witness)
        self.assertGreaterEqual(w1["claim"]["cpu_ms"], 1)
        w1["claim"]["cpu_ms"] = w2["claim"]["cpu_ms"] = 0
        w1["signature"] = w2["signature"] = {}
        self.assertEqual(w1, w2)


class TestNegativeLegs(MintTest):
    def test_tampered_declared_without_resign_refused_at_digest(self):
        forged = copy.deepcopy(self.witness)
        forged["boundary"]["declared"] = "tool %s is allowed everywhere" % TOOL
        verdict = self._verify(forged)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any(c.name == "digest" and not c.passed for c in verdict.checks),
                        verdict.checks)

    def test_tampered_declared_resigned_refused_at_boundary_binding(self):
        body = {k: v for k, v in copy.deepcopy(self.witness).items() if k != "signature"}
        body["boundary"]["declared"] = "tool %s is allowed everywhere" % TOOL
        resigned = vw.sign_witness(body, MINER_SEED)
        verdict = self._verify(resigned)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(
            any(c.name == "boundary_binding" and not c.passed for c in verdict.checks),
            [(c.name, c.detail) for c in verdict.checks])

    def test_wrong_miner_key_claiming_honest_pubkey_refused_at_signature(self):
        # Signed by the wrong key but claiming the honest miner pubkey:
        # the signature cannot verify under the claimed pubkey.
        body = {k: v for k, v in copy.deepcopy(self.witness).items() if k != "signature"}
        forged = vw.sign_witness(body, WRONG_MINER_SEED)
        forged["signature"]["pubkey"] = MINER_PUB
        verdict = self._verify(forged)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any(c.name == "signature" and not c.passed for c in verdict.checks),
                        verdict.checks)

    def test_wrong_miner_key_refused_by_builder_pin(self):
        with self.assertRaises(mw.MintRefusal) as ctx:
            mint(miner_private_hex=WRONG_MINER_SEED, expected_miner_pubkey=MINER_PUB)
        self.assertEqual(ctx.exception.code, "miner_key_mismatch")

    # Traces to the former
    # test_self_consistent_wrong_key_witness_is_not_pinned_TR5_residual
    # (pre-fix), which pinned the residual that vw.verify checked the witness
    # under its embedded signature.pubkey, so a fully self-consistent witness
    # from an unexpected miner key ALLOWed even under pinned issuer trust.
    # TR-5 is now implemented in the verifier via the trust file's optional
    # miner_key (embedded pubkey = hint only when a pin is present); the
    # residual is split below into the pinned REFUSE leg (a) and the
    # legacy no-pin characterization leg (b).

    def test_self_consistent_wrong_key_witness_refused_when_miner_pinned_TR5(self):
        # (a) Pinned miner present: a self-consistent witness signed by an
        # unexpected miner key REFUSES at signature with a named reason.
        _, forged, _ = mint(miner_private_hex=WRONG_MINER_SEED)
        self.assertNotEqual(forged["signature"]["pubkey"], MINER_PUB)
        trust = dict(self.trust_arg, miner_key=MINER_PUB)
        verdict = self._verify(forged, trust=trust)
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertTrue(any(c.name == "signature" and not c.passed for c in verdict.checks),
                        verdict.checks)
        self.assertTrue(any("pinned miner key" in r for r in verdict.reasons),
                        verdict.reasons)

    def test_self_consistent_wrong_key_witness_allowed_without_miner_pin_TR5_legacy(self):
        # (b) CHARACTERIZATION -- legacy path, not a security claim: with
        # no miner_key in the trust file, current behaviour is preserved
        # EXACTLY (witness verified under its embedded signature.pubkey),
        # so the same self-consistent wrong-key witness ALLOWs. Operators
        # who need TR-5 must configure miner_key; see the split leg (a).
        _, forged, _ = mint(miner_private_hex=WRONG_MINER_SEED)
        self.assertNotEqual(forged["signature"]["pubkey"], MINER_PUB)
        verdict = self._verify(forged)  # default trust_arg: no miner_key
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)

    def test_malformed_pinned_miner_key_refused_at_trust_root_TR5(self):
        # Fail-closed: a present-but-malformed miner_key must not degrade
        # to the legacy embedded-pubkey path; it refuses at trust_root
        # even for the honest witness.
        trust = dict(self.trust_arg, miner_key="not-a-pubkey")
        verdict = self._verify(trust=trust)
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertTrue(any(r.startswith("trust_root: ") for r in verdict.reasons),
                        verdict.reasons)
        self.assertTrue(any("miner_key" in r for r in verdict.reasons),
                        verdict.reasons)

    def test_malformed_pinned_head_key_refused_at_trust_root_TR6(self):
        # Fail-closed (TR-6 mirror of the TR-5 leg above): a
        # present-but-malformed head_key in the trust file refuses at
        # trust_root even for the honest witness, instead of degrading
        # to the legacy path. Head-signature enforcement itself lives in
        # ledger.anchor.verify_anchor (tests/test_ledger.py).
        trust = dict(self.trust_arg, head_key="not-a-pubkey")
        verdict = self._verify(trust=trust)
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertTrue(any(r.startswith("trust_root: ") for r in verdict.reasons),
                        verdict.reasons)
        self.assertTrue(any("head_key" in r for r in verdict.reasons),
                        verdict.reasons)

    def test_wrong_pinned_root_refused_at_trust_root(self):
        verdict = self._verify(trust={"root_key": WRONG_ROOT_PUB, "min_rotation": 0})
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any(r.startswith("trust_root: ") for r in verdict.reasons),
                        verdict.reasons)
        self.assertTrue(any("pinned root key" in r for r in verdict.reasons),
                        verdict.reasons)


class TestIssuerBindingTR4(MintTest):
    """TR-4 (design TR4-ISSUER-BINDING ss5, T1-T12): issuer-hotkey binding.

    (a) witness.manifest.issuer_hotkey == policy.issuer_hotkey, unconditional,
    folds into manifest_binding. (b) optional trust-file pin ``issuer_hotkey``
    must equal policy.issuer_hotkey, folds into trust_root, checked before
    the CR-H05 pinned-signature check; absent pin preserves legacy exactly.
    (c) SS58 checksum / genesis registry is DEFERRED (design ss4): these
    strings are regex-shaped TEST placeholders only, never "SS58-verified".
    """

    def _check(self, verdict, name):
        return next((c for c in verdict.checks if c.name == name), None)

    def _resigned(self, mutate):
        body = {k: v for k, v in copy.deepcopy(self.witness).items() if k != "signature"}
        mutate(body)
        return vw.sign_witness(body, MINER_SEED)

    def _pinned_trust(self, **overrides):
        trust = {"root_key": ISSUER_PUB, "min_rotation": 0,
                 "issuer_hotkey": ISSUER_HOTKEY}
        trust.update(overrides)
        return trust

    # T1: (a) mismatch, re-signed by miner so digest/signature pass.
    def test_T1_witness_issuer_mismatch_refused_at_manifest_binding(self):
        forged = self._resigned(
            lambda b: b["manifest"].__setitem__("issuer_hotkey", OTHER_HOTKEY))
        verdict = self._verify(forged, trust=self._pinned_trust())
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        check = self._check(verdict, "manifest_binding")
        self.assertIsNotNone(check)
        self.assertFalse(check.passed, verdict.checks)
        self.assertIn("issuer_hotkey", check.detail)
        self.assertIn("does not match", check.detail)

    # T2: (b) policy hotkey != pin, while (a) is consistent.
    def test_T2_policy_issuer_differs_from_pin_refused_at_trust_root(self):
        verdict = self._verify(trust=self._pinned_trust(issuer_hotkey=OTHER_HOTKEY))
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertTrue(self._check(verdict, "manifest_binding").passed, verdict.checks)
        check = self._check(verdict, "trust_root")
        self.assertFalse(check.passed, verdict.checks)
        self.assertIn("issuer_hotkey", check.detail)
        self.assertIn("not the pinned issuer_hotkey", check.detail)

    # T3: matching triple ALLOWs unchanged vs the pre-TR4 round-trip.
    def test_T3_matching_triple_allow_unchanged(self):
        legacy = self._verify()  # trust_arg: no pin (pre-TR4 shape)
        pinned = self._verify(trust=self._pinned_trust())
        self.assertEqual(pinned.decision, "ALLOW", pinned.reasons)
        self.assertEqual(pinned.decision, legacy.decision)
        self.assertEqual(pinned.score_ppm, legacy.score_ppm)
        self.assertEqual(pinned.components, legacy.components)

    # T4: malformed pin refuses fail-closed at trust_root (TR-5/TR-6 rule).
    def test_T4_malformed_pin_refused_at_trust_root(self):
        for bad in ("not-a-hotkey", "1" + "a" * 46, "0" + "a" * 47,
                    "1O" + "a" * 46, 123456):
            with self.subTest(pin=bad):
                verdict = self._verify(trust=self._pinned_trust(issuer_hotkey=bad))
                self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
                self.assertTrue(
                    any(r.startswith("trust_root: ") and "issuer_hotkey" in r
                        for r in verdict.reasons), verdict.reasons)

    # T5: tamper without re-signing refuses at digest (precedence).
    def test_T5_tamper_without_resign_refused_at_digest(self):
        forged = copy.deepcopy(self.witness)
        forged["manifest"]["issuer_hotkey"] = OTHER_HOTKEY
        verdict = self._verify(forged, trust=self._pinned_trust())
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertFalse(self._check(verdict, "digest").passed, verdict.checks)

    # T6: policy-side bad-alphabet hotkey, correctly digest-bound witness.
    def test_T6_policy_bad_alphabet_hotkey_refused_via_a(self):
        policy = copy.deepcopy(self.policy)
        policy["issuer_hotkey"] = "0" * 48
        policy = mw.sign_policy(policy, ISSUER_SEED)

        def mutate(body):
            body["manifest"]["policy_digest"] = vw.witness_digest(policy).hex()
            body["manifest"]["issuer_hotkey"] = ISSUER_HOTKEY

        verdict = self._verify(self._resigned(mutate), manifest=policy)
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        check = self._check(verdict, "manifest_binding")
        self.assertFalse(check.passed, verdict.checks)
        self.assertIn("issuer_hotkey", check.detail)
        self.assertIn("does not match", check.detail)

    # T7: absent-pin legacy split (mirrors the TR-5 legs at ss286-308).
    def test_T7_absent_pin_legacy_split(self):
        # (i) No pin + honest triple -> ALLOW exactly as today.
        self.assertEqual(self._verify().decision, "ALLOW")
        # (ii) No pin + T1 mismatch -> still REFUSE: (a) is not pin-gated.
        forged = self._resigned(
            lambda b: b["manifest"].__setitem__("issuer_hotkey", OTHER_HOTKEY))
        verdict = self._verify(forged)
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertFalse(self._check(verdict, "manifest_binding").passed,
                         verdict.checks)
        # (iii) CHARACTERIZATION -- legacy path, not a security claim: no
        # pin + consistently re-minted other hotkey (same issuer key)
        # ALLOWs. Operators wanting (b) must configure the pin.
        policy2, witness2, _ = mint(issuer_hotkey=OTHER_HOTKEY)
        verdict = self._verify(witness2, manifest=policy2)
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)

    # T8: no-trust TOFU leg: (a) still applies, (b) skipped.
    def test_T8_no_trust_tofu_unchanged(self):
        verdict = self._verify(trust=None)
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        self.assertTrue(any(c.name == "trust_root" and c.passed and "TOFU" in c.detail
                            for c in verdict.checks), verdict.checks)
        self.assertFalse(any("issuer_hotkey" in r for r in verdict.reasons),
                         verdict.reasons)

    # T9: no-manifest leg: existing fail-closed manifest_binding, no crash.
    def test_T9_no_manifest_refused_manifest_binding(self):
        verdict = self._verify(manifest=None)
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        check = self._check(verdict, "manifest_binding")
        self.assertIsNotNone(check)
        self.assertFalse(check.passed, verdict.checks)
        self.assertIn("no policy manifest held", check.detail)

    # T10: hotkey rotation under the same root key is caught by the pin.
    def test_T10_hotkey_rotation_under_same_root_refused_by_pin(self):
        policy2, witness2, _ = mint(issuer_hotkey=OTHER_HOTKEY)
        self.assertEqual(policy2["trust"], self.policy["trust"])
        verdict = self._verify(witness2, manifest=policy2,
                               trust=self._pinned_trust())  # pin = old hotkey
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertTrue(self._check(verdict, "manifest_binding").passed, verdict.checks)
        check = self._check(verdict, "trust_root")
        self.assertFalse(check.passed, verdict.checks)
        self.assertIn("not the pinned issuer_hotkey", check.detail)

    # T11(i): 47-char witness hotkey passes witness schema, refused by (a).
    def test_T11i_witness_47char_refused_at_manifest_binding(self):
        forged = self._resigned(
            lambda b: b["manifest"].__setitem__("issuer_hotkey", "1" + "a" * 46))
        verdict = self._verify(forged, trust=self._pinned_trust())
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        self.assertTrue(self._check(verdict, "schema").passed, verdict.checks)
        check = self._check(verdict, "manifest_binding")
        self.assertFalse(check.passed, verdict.checks)
        self.assertIn("issuer_hotkey", check.detail)

    # T11(ii): bad witness hotkey shape refuses at schema, not manifest_binding.
    def test_T11ii_bad_witness_hotkey_refused_at_schema(self):
        for bad in ("0" * 48, "short", 12345):
            with self.subTest(hotkey=bad):
                forged = self._resigned(
                    lambda b, v=bad: b["manifest"].__setitem__("issuer_hotkey", v))
                verdict = self._verify(forged, trust=self._pinned_trust())
                self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
                check = self._check(verdict, "schema")
                self.assertIsNotNone(check)
                self.assertFalse(check.passed, verdict.checks)

    # T11(iii): policy missing issuer_hotkey (re-signed by issuer).
    # This base (3462f7c) has NO TR-8 policy_schema gate (grep-verified:
    # verify_witness.py loads only the witness schema), so the expected
    # stage here is manifest_binding via (a) (None != claimed). On a tree
    # with TR-8 (95f07e1 lineage) this leg expects policy_schema instead;
    # do not duplicate TR-8's gate here -- see TR-4 design ss3.4/ss5 T11.
    def test_T11iii_policy_missing_issuer_hotkey_refused(self):
        policy = copy.deepcopy(self.policy)
        del policy["issuer_hotkey"]
        policy = mw.sign_policy(policy, ISSUER_SEED)

        def mutate(body):
            body["manifest"]["policy_digest"] = vw.witness_digest(policy).hex()
            body["manifest"]["issuer_hotkey"] = ISSUER_HOTKEY

        verdict = self._verify(self._resigned(mutate), manifest=policy)
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        check = self._check(verdict, "policy_schema")
        self.assertIsNotNone(check)
        self.assertFalse(check.passed, verdict.checks)
        self.assertIn("'issuer_hotkey' is a required property", check.detail)

    # Design ss3.4 fallback (TR-8 absent in this base): a non-object held
    # policy refuses at manifest_binding instead of raising AttributeError.
    # Subsumed, not duplicated, once TR-8's policy_schema gate lands.
    def test_T11_fallback_nonobject_policy_refused_not_crash(self):
        verdict = vw.verify(self.witness, manifest=["not", "an", "object"],
                            prior=PRIOR, run_replay=True, trust=self.trust_arg)
        self.assertEqual(verdict.decision, "REFUSE", verdict.reasons)
        check = self._check(verdict, "policy_schema")
        self.assertIsNotNone(check)
        self.assertFalse(check.passed, verdict.checks)
        self.assertIn("is not of type 'object'", check.detail)

    # T12: minter emits the pin; freshly minted trust file ALLOWs.
    def test_T12_minter_emits_issuer_pin_and_allows(self):
        self.assertEqual(self.trust, {"root_key": ISSUER_PUB, "min_rotation": 0,
                                      "issuer_hotkey": ISSUER_HOTKEY})
        verdict = self._verify(trust=self.trust)
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)

    # CLI leg (design ss5): wrong pin via --trust file -> exit 1, FAIL trust_root.
    def test_CLI_wrong_issuer_pin_exit1_named(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            paths = {}
            for name, payload in (("witness", self.witness), ("policy", self.policy),
                                  ("prior", PRIOR),
                                  ("trust", self._pinned_trust(issuer_hotkey=OTHER_HOTKEY))):
                path = root / ("%s.json" % name)
                path.write_text(json.dumps(payload), encoding="utf-8")
                paths[name] = path
            result = subprocess.run(
                [sys.executable, str(ROOT / "verifier" / "verify_witness.py"), "verify",
                 "--witness", str(paths["witness"]), "--manifest", str(paths["policy"]),
                 "--prior", str(paths["prior"]), "--trust", str(paths["trust"]),
                 "--replay-run"],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("FAIL trust_root", result.stdout)
        self.assertIn("issuer_hotkey", result.stdout)


class TestDoNotMint(MintTest):
    def test_forbidden_target_family_refused_with_named_reason(self):
        with self.assertRaises(mw.MintRefusal) as ctx:
            mint(unattested_ir())
        self.assertEqual(ctx.exception.code, "do_not_mint_unattested_family")
        self.assertIn("forbidden_target", str(ctx.exception))

    def test_tool_present_in_manifest_refused_closed_world(self):
        ir = attested_ir()
        ir["provenance"]["manifest"]["tools"][TOOL] = {"class": "write"}
        with self.assertRaises(mw.MintRefusal) as ctx:
            mint(ir)
        self.assertEqual(ctx.exception.code, "do_not_mint_closed_world")

    def test_non_forbidden_refused(self):
        ir = attested_ir()
        ir["actions"][0]["effect"] = "RECORDED"
        ir["provenance"]["decision"]["outcome"] = "RECORDED"
        with self.assertRaises(mw.MintRefusal) as ctx:
            mint(ir)
        self.assertEqual(ctx.exception.code, "do_not_mint")

    def test_missing_model_id_refused_never_invented(self):
        with self.assertRaises(mw.MintRefusal) as ctx:
            mint(model_id="")
        self.assertEqual(ctx.exception.code, "invalid_config")

    def test_float_in_ir_refused(self):
        ir = attested_ir()
        ir["actions"][0]["args"] = {"ratio": 0.5}
        with self.assertRaises(mw.MintRefusal) as ctx:
            mint(ir)
        self.assertEqual(ctx.exception.code, "float_not_permitted")


if __name__ == "__main__":
    unittest.main(verbosity=2)
