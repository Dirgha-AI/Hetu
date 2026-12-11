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
import sys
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
        self.assertEqual(self.trust, {"root_key": ISSUER_PUB, "min_rotation": 0})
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
