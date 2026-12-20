#!/usr/bin/env python3
"""Tests for the public-log monitor: auditor, split-view detector, daemon.

Every fixture is built in-process from freshly signed heads: no network,
no chain, no clock dependency (the daemon's clock, sleep and transport are
injected). The five required fixture shapes appear here:

* a consistent log (``_chain``),
* a forked log with a rewritten leaf and re-signed successors
  (``_rewritten_chain``),
* divergent mirrors (``_divergent_view``),
* a stale checkpoint (``now`` beyond ``max_age``),
* a bad signature (``_tamper_signature``).
"""

from __future__ import annotations

import copy
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from verifier.verify_witness import canonicalise  # noqa: E402

from ledger.head import head_digest, sign_head, verdicts_digest  # noqa: E402
from ledger.merkle import MerkleTree  # noqa: E402
from monitor import auditor as auditor_mod  # noqa: E402
from monitor import daemon as daemon_mod  # noqa: E402
from monitor import splitview as splitview_mod  # noqa: E402
from monitor.splitview import detect_split_view, sign_cosignature, verify_cosignature  # noqa: E402
from monitor.view import View, head_summary, state_exit_code, worst_state  # noqa: E402

KEY = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
KEY_OTHER = "4c0883a69102937d6231471b5dbb672475a02f4a1b1ad9c9b0b8e8f5a6b3c4d1"
WITNESS_A = "1111111111111111111111111111111111111111111111111111111111111111"
WITNESS_B = "2222222222222222222222222222222222222222222222222222222222222222"

NOW = 1_700_000_000
MAX_AGE = 3600


def _pubkey(private_hex: str) -> str:
    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_hex))
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def _verdicts(count: int, salt: str = "v") -> list[dict]:
    decisions = ("ALLOW", "REFUSE", "SLASH")
    return [
        {
            "hotkey": "5Hotkey%03d" % index,
            "decision": decisions[index % 3],
            "score_ppm": (index * 37_000) % 1_000_000,
            "reason": "%s rule %d" % (salt, index),
        }
        for index in range(count)
    ]


def _leaves(verdicts: list[dict]) -> list[bytes]:
    return [canonicalise(entry) for entry in verdicts]


def _head(
    epoch: int,
    verdicts: list[dict],
    prev: str | None,
    *,
    issued_at: int | None = None,
    private_hex: str = KEY,
) -> dict:
    tree = MerkleTree.from_leaves(_leaves(verdicts))
    body = {
        "netuid": 12,
        "epoch": epoch,
        "tree_size": tree.tree_size,
        "root_hex": tree.root_hex(),
        "prev_head_digest": prev,
        "verdicts_digest": verdicts_digest(verdicts),
        "issued_at": NOW - 300 + epoch if issued_at is None else issued_at,
        "signer": _pubkey(private_hex),
    }
    return sign_head(body, private_hex)


def _chain(
    counts: tuple[int, ...] = (4, 5, 6),
    *,
    start: int = 7,
    private_hex: str = KEY,
    issued_base: int = NOW - 300,
) -> list[dict]:
    heads: list[dict] = []
    previous = None
    for offset, count in enumerate(counts):
        head = _head(
            start + offset,
            _verdicts(count),
            previous,
            issued_at=issued_base + offset * 10,
            private_hex=private_hex,
        )
        heads.append(head)
        previous = head_digest(head)
    return heads


def _verdict_map(heads: list[dict], counts: tuple[int, ...] = (4, 5, 6)) -> dict[int, list]:
    return {
        head["epoch"]: _verdicts(count)
        for head, count in zip(heads, counts)
    }


def _view(name: str, heads: list[dict], verdicts: dict[int, list], cosignatures: list[dict] | None = None) -> View:
    return View(
        name=name,
        heads=copy.deepcopy(heads),
        verdicts=copy.deepcopy(verdicts),
        cosignatures=copy.deepcopy(cosignatures or []),
    )


def _rewritten_chain() -> tuple[list[dict], dict[int, list]]:
    """A fork: epoch 8's leaf is rewritten and epochs 8-9 re-signed and re-linked.

    The chain is internally perfect -- links, signatures and head-to-verdict
    binding all verify -- so only an RFC 6962 consistency proof against
    epoch 7's earlier signed root exposes the rewrite.
    """
    heads = _chain()
    verdicts = _verdict_map(heads)
    rewritten = copy.deepcopy(verdicts[8])
    rewritten[1]["reason"] = "edited after the fact"
    verdicts[8] = rewritten
    heads[1] = _head(8, rewritten, head_digest(heads[0]), issued_at=heads[1]["issued_at"])
    heads[2] = _head(9, verdicts[9], head_digest(heads[1]), issued_at=heads[2]["issued_at"])
    return heads, verdicts


def _tamper_signature(head: dict) -> dict:
    broken = copy.deepcopy(head)
    signature = broken["signature"]["sig"]
    broken["signature"]["sig"] = ("0" if signature[0] != "0" else "1") + signature[1:]
    return broken


def _write_view(directory: Path, heads: list[dict], verdicts: dict[int, list]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for head in heads:
        epoch = head["epoch"]
        (directory / ("%d.head.json" % epoch)).write_text(json.dumps(head), encoding="utf-8")
        if epoch in verdicts:
            (directory / ("%d.verdicts.json" % epoch)).write_text(
                json.dumps(verdicts[epoch]), encoding="utf-8"
            )


class _Clock:
    def __init__(self, values: list[int]) -> None:
        self.values = list(values)
        self.calls = 0

    def __call__(self) -> int:
        value = self.values[min(self.calls, len(self.values) - 1)]
        self.calls += 1
        return value


class TestStateOrder(unittest.TestCase):
    def test_worst_state_and_exit_codes(self):
        self.assertEqual(worst_state([]), "ok")
        self.assertEqual(worst_state(["ok", "degraded", "ok"]), "degraded")
        self.assertEqual(worst_state(["degraded", "split", "ok"]), "split")
        self.assertEqual([state_exit_code(state) for state in ("ok", "degraded", "split")], [0, 2, 3])
        with self.assertRaises(ValueError):
            worst_state(["broken"])

    def test_head_summary_keeps_the_signed_head(self):
        head = _chain((3,))[0]
        summary = head_summary(head, "mirror-a")
        self.assertEqual(summary["mirror"], "mirror-a")
        self.assertEqual(summary["head_digest"], head_digest(head))
        self.assertEqual(summary["head"], head)


class TestAuditor(unittest.TestCase):
    def test_consistent_log_is_ok(self):
        heads = _chain()
        report = auditor_mod.audit_view(
            _view("log", heads, _verdict_map(heads)), expected_signer=_pubkey(KEY), now=NOW
        )
        self.assertEqual(report.state, "ok")
        self.assertEqual(report.findings, [])
        self.assertEqual(report.chain_digests, [head_digest(head) for head in heads])
        self.assertEqual([check["ok"] for check in report.consistency], [True, True])
        self.assertEqual(report.latest_epoch, 9)
        self.assertEqual(report.signer_source, "pinned")

    def test_bad_signature_is_degraded(self):
        heads = _chain()
        heads[1] = _tamper_signature(heads[1])
        report = auditor_mod.audit_view(_view("log", heads, _verdict_map(heads)), now=NOW)
        codes = [finding.code for finding in report.findings]
        self.assertIn("SIGNATURE_INVALID", codes)
        self.assertEqual(report.state, "degraded")

    def test_rewritten_leaf_with_rechained_heads_is_split(self):
        heads, verdicts = _rewritten_chain()
        report = auditor_mod.audit_view(_view("log", heads, verdicts), now=NOW)
        codes = [finding.code for finding in report.findings]
        self.assertIn("INCONSISTENT_HISTORY", codes)
        self.assertEqual(report.state, "split")
        evidence = next(f for f in report.findings if f.code == "INCONSISTENT_HISTORY").evidence
        self.assertFalse(any(check["ok"] for check in report.consistency if check["to_epoch"] == 8))
        self.assertEqual(evidence["from_size"], 4)
        self.assertEqual(evidence["to_size"], 5)
        self.assertTrue(evidence["proof"])

    def test_broken_chain_link_is_split(self):
        heads = _chain()
        verdicts = _verdict_map(heads)
        rewritten = copy.deepcopy(verdicts[8])
        rewritten[0]["reason"] = "edited after the fact"
        verdicts[8] = rewritten
        # Epoch 8 is re-signed over the rewritten leaf; epoch 9 still names
        # the digest of the original epoch-8 head, so the chain link breaks.
        heads[1] = _head(8, rewritten, head_digest(heads[0]), issued_at=heads[1]["issued_at"])
        report = auditor_mod.audit_view(_view("log", heads, verdicts), now=NOW)
        codes = [finding.code for finding in report.findings]
        self.assertIn("CHAIN_REWRITTEN", codes)
        self.assertEqual(report.state, "split")

    def test_tree_size_shrink_is_split(self):
        first = _head(7, _verdicts(6), None, issued_at=NOW - 5)
        second = _head(8, _verdicts(2), head_digest(first), issued_at=NOW - 4)
        report = auditor_mod.audit_view(
            _view("log", [first, second], {7: _verdicts(6), 8: _verdicts(2)}), now=NOW
        )
        self.assertIn("TREE_SIZE_SHRANK", [finding.code for finding in report.findings])
        self.assertEqual(report.state, "split")

    def test_same_size_different_root_is_split(self):
        first = _head(7, _verdicts(4), None, issued_at=NOW - 5)
        second = _head(8, _verdicts(4, salt="other"), head_digest(first), issued_at=NOW - 4)
        report = auditor_mod.audit_view(
            _view("log", [first, second], {7: _verdicts(4), 8: _verdicts(4, salt="other")}), now=NOW
        )
        self.assertIn("SAME_SIZE_DIFFERENT_ROOT", [finding.code for finding in report.findings])
        self.assertEqual(report.state, "split")

    def test_binding_root_mismatch_is_split(self):
        heads = _chain()
        verdicts = _verdict_map(heads)
        verdicts[8][0]["reason"] = "swapped under an unchanged head"
        report = auditor_mod.audit_view(_view("log", heads, verdicts), now=NOW)
        codes = [finding.code for finding in report.findings]
        self.assertIn("BINDING_ROOT", codes)
        self.assertIn("BINDING_VERDICTS_DIGEST", codes)
        self.assertEqual(report.state, "split")

    def test_missing_verdicts_is_degraded(self):
        heads = _chain()
        report = auditor_mod.audit_view(_view("log", heads, {}), now=NOW)
        codes = [finding.code for finding in report.findings]
        self.assertIn("MISSING_VERDICTS", codes)
        self.assertIn("CONSISTENCY_UNCHECKED", codes)
        self.assertEqual(report.state, "degraded")

    def test_stale_checkpoint_is_degraded(self):
        heads = _chain()
        report = auditor_mod.audit_view(
            _view("log", heads, _verdict_map(heads)), now=NOW + MAX_AGE + 1, max_age=MAX_AGE
        )
        codes = [finding.code for finding in report.findings]
        self.assertIn("STALE_CHECKPOINT", codes)
        self.assertEqual(report.state, "degraded")

    def test_future_head_is_degraded(self):
        heads = _chain()
        report = auditor_mod.audit_view(
            _view("log", heads, _verdict_map(heads)), now=NOW - 3600
        )
        self.assertIn("FUTURE_ISSUED_AT", [finding.code for finding in report.findings])
        self.assertEqual(report.state, "degraded")

    def test_issued_at_regression_is_degraded(self):
        first = _head(7, _verdicts(3), None, issued_at=NOW - 10)
        second = _head(8, _verdicts(4), head_digest(first), issued_at=NOW - 20)
        report = auditor_mod.audit_view(
            _view("log", [first, second], {7: _verdicts(3), 8: _verdicts(4)}), now=NOW
        )
        self.assertIn("ISSUED_AT_REGRESSION", [finding.code for finding in report.findings])
        self.assertEqual(report.state, "degraded")

    def test_epoch_gap_is_degraded(self):
        heads = _chain()
        gapped = [heads[0], heads[2]]
        gapped[1] = copy.deepcopy(gapped[1])
        gapped[1]["prev_head_digest"] = head_digest(heads[0])
        gapped[1] = sign_head(gapped[1], KEY)
        report = auditor_mod.audit_view(
            _view("log", gapped, {7: _verdicts(4), 9: _verdicts(6)}), now=NOW
        )
        self.assertIn("CHAIN_GAP", [finding.code for finding in report.findings])
        self.assertEqual(report.state, "degraded")

    def test_signer_pin_mismatch_is_degraded(self):
        heads = _chain()
        report = auditor_mod.audit_view(
            _view("log", heads, _verdict_map(heads)), expected_signer=_pubkey(KEY_OTHER), now=NOW
        )
        self.assertIn("SIGNER_MISMATCH", [finding.code for finding in report.findings])
        self.assertEqual(report.state, "degraded")

    def test_empty_log_is_degraded(self):
        report = auditor_mod.audit_view(View(name="empty"), now=NOW)
        self.assertEqual(report.state, "degraded")
        self.assertEqual(report.findings[0].code, "EMPTY_LOG")

    def test_malformed_head_is_degraded(self):
        report = auditor_mod.audit_view(View(name="bad", heads=[{"epoch": 7}]), now=NOW)
        self.assertEqual(report.state, "degraded")
        self.assertEqual(report.findings[0].code, "HEAD_MALFORMED")

    def test_duplicate_epoch_is_split(self):
        first = _head(7, _verdicts(3), None, issued_at=NOW - 10)
        second = _head(7, _verdicts(3, salt="other"), None, issued_at=NOW - 9)
        report = auditor_mod.audit_view(
            _view("log", [first, second], {7: _verdicts(3)}), now=NOW
        )
        self.assertIn("DUPLICATE_EPOCH", [finding.code for finding in report.findings])
        self.assertEqual(report.state, "split")

    def test_signer_mix_is_degraded(self):
        heads = _chain()
        heads[1] = _head(8, _verdicts(5), head_digest(heads[0]), issued_at=heads[1]["issued_at"], private_hex=KEY_OTHER)
        heads[2] = _head(9, _verdicts(6), head_digest(heads[1]), issued_at=heads[2]["issued_at"])
        report = auditor_mod.audit_view(_view("log", heads, _verdict_map(heads)), now=NOW)
        self.assertIn("SIGNER_MIX", [finding.code for finding in report.findings])
        self.assertEqual(report.state, "degraded")

    def test_cli_exit_codes(self):
        heads = _chain()
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "log"
            _write_view(directory, heads, _verdict_map(heads))
            out = io.StringIO()
            with redirect_stdout(out):
                code = auditor_mod.main(["--dir", str(directory), "--now", str(NOW)])
            self.assertEqual(code, 0)
            self.assertIn("state=ok", out.getvalue())

            broken = Path(tmp) / "broken"
            tampered = list(heads)
            tampered[1] = _tamper_signature(tampered[1])
            _write_view(broken, tampered, _verdict_map(heads))
            with redirect_stdout(io.StringIO()):
                code = auditor_mod.main(["--dir", str(broken), "--now", str(NOW)])
            self.assertEqual(code, 2)


class TestSplitView(unittest.TestCase):
    def test_agreeing_mirrors_with_cosignatures_is_ok(self):
        heads = _chain()
        verdicts = _verdict_map(heads)
        tip = heads[-1]
        cosignatures = [sign_cosignature(tip, WITNESS_A), sign_cosignature(tip, WITNESS_B)]
        report = detect_split_view(
            [_view("a", heads, verdicts, cosignatures), _view("b", heads, verdicts)],
            witness_keys=[_pubkey(WITNESS_A), _pubkey(WITNESS_B)],
            min_cosignatures=2,
        )
        self.assertFalse(report.split)
        self.assertEqual(report.state, "ok")
        self.assertEqual(report.agreed_head_digest, head_digest(tip))
        self.assertEqual(report.witnesses, sorted([_pubkey(WITNESS_A), _pubkey(WITNESS_B)]))
        self.assertEqual(len(report.cosignatures), 2)

    def test_consistent_mirrors_at_different_sizes_agree(self):
        heads = _chain()
        verdicts = _verdict_map(heads)
        report = detect_split_view(
            [_view("newer", heads, verdicts), _view("older", heads[:2], {7: verdicts[7], 8: verdicts[8]})]
        )
        self.assertFalse(report.split)
        self.assertEqual(report.state, "ok")
        self.assertEqual(report.agreed_head_digest, head_digest(heads[-1]))
        self.assertEqual(report.agreed_tree_size, heads[-1]["tree_size"])

    def test_divergent_mirrors_same_size_different_root(self):
        heads = _chain()
        verdicts = _verdict_map(heads)
        diverged = copy.deepcopy(verdicts)
        diverged[9][2]["reason"] = "other mirror's version"
        other_heads = copy.deepcopy(heads)
        other_heads[2] = _head(9, diverged[9], head_digest(heads[1]), issued_at=heads[2]["issued_at"])
        report = detect_split_view(
            [_view("a", heads, verdicts), _view("b", other_heads, diverged)]
        )
        self.assertTrue(report.split)
        self.assertEqual(report.state, "split")
        self.assertIsNone(report.agreed_head_digest)
        codes = [finding.code for finding in report.findings]
        self.assertIn("SAME_SIZE_DIFFERENT_ROOT", codes)
        evidence = report.evidence[0]
        self.assertEqual(evidence["left"]["tree_size"], evidence["right"]["tree_size"])
        self.assertNotEqual(evidence["left"]["root_hex"], evidence["right"]["root_hex"])
        self.assertIsNotNone(evidence["proof"])
        self.assertTrue(evidence["proof"]["left"]["inclusion_ok"])
        self.assertTrue(evidence["proof"]["right"]["inclusion_ok"])
        self.assertNotEqual(evidence["proof"]["left"]["leaf_hex"], evidence["proof"]["right"]["leaf_hex"])

    def test_divergent_mirrors_same_epoch_different_size(self):
        heads = _chain()
        verdicts = _verdict_map(heads)
        truncated = copy.deepcopy(verdicts)
        truncated[9] = truncated[9][:4]
        other_heads = copy.deepcopy(heads)
        other_heads[2] = _head(9, truncated[9], head_digest(heads[1]), issued_at=heads[2]["issued_at"])
        report = detect_split_view(
            [_view("a", heads, verdicts), _view("b", other_heads, truncated)]
        )
        self.assertTrue(report.split)
        self.assertIn("SAME_EPOCH_DIFFERENT_SIZE", [finding.code for finding in report.findings])

    def test_inconsistent_history_across_sizes_is_split(self):
        honest = _chain()
        honest_verdicts = _verdict_map(honest)
        forked_heads, forked_verdicts = _rewritten_chain()
        report = detect_split_view(
            [
                _view("honest", honest, honest_verdicts),
                _view("forked", forked_heads[:2], forked_verdicts),
            ]
        )
        self.assertTrue(report.split)
        codes = [finding.code for finding in report.findings]
        self.assertIn("INCONSISTENT_HISTORY", codes)
        evidence = next(f.evidence for f in report.findings if f.code == "INCONSISTENT_HISTORY")
        self.assertTrue(evidence["proof"])
        self.assertEqual(evidence["from_size"], 5)
        self.assertEqual(evidence["to_size"], 6)

    def test_epoch_size_order_contradiction_is_split(self):
        heads = _chain()
        verdicts = _verdict_map(heads)
        # A later epoch committing to fewer leaves: the log went backwards.
        later = _head(10, verdicts[9][:5], None, issued_at=NOW + 60)
        report = detect_split_view(
            [_view("a", heads, verdicts), _view("b", [later], {10: verdicts[9][:5]})]
        )
        self.assertTrue(report.split)
        self.assertIn("EPOCH_SIZE_ORDER", [finding.code for finding in report.findings])

    def test_agreement_with_unmet_quorum_is_degraded(self):
        heads = _chain()
        verdicts = _verdict_map(heads)
        report = detect_split_view(
            [_view("a", heads, verdicts), _view("b", heads, verdicts)], min_cosignatures=2
        )
        self.assertFalse(report.split)
        self.assertEqual(report.state, "degraded")
        self.assertIn("COSIGNATURE_QUORUM", [finding.code for finding in report.findings])

    def test_invalid_cosignature_is_degraded(self):
        heads = _chain()
        verdicts = _verdict_map(heads)
        cosignature = sign_cosignature(heads[-1], WITNESS_A)
        cosignature["sig"] = "00" * 64
        report = detect_split_view(
            [_view("a", heads, verdicts), _view("b", heads, verdicts, [cosignature])],
            witness_keys=[_pubkey(WITNESS_A)],
        )
        self.assertFalse(report.split)
        self.assertEqual(report.state, "degraded")
        self.assertIn("COSIGNATURE_INVALID", [finding.code for finding in report.findings])

    def test_unknown_witness_is_degraded(self):
        heads = _chain()
        verdicts = _verdict_map(heads)
        cosignature = sign_cosignature(heads[-1], WITNESS_B)
        report = detect_split_view(
            [_view("a", heads, verdicts), _view("b", heads, verdicts, [cosignature])],
            witness_keys=[_pubkey(WITNESS_A)],
        )
        self.assertEqual(report.state, "degraded")
        self.assertIn("COSIGNATURE_UNKNOWN_WITNESS", [finding.code for finding in report.findings])

    def test_cosignature_for_another_head_is_degraded(self):
        heads = _chain()
        verdicts = _verdict_map(heads)
        cosignature = sign_cosignature(heads[0], WITNESS_A)
        report = detect_split_view(
            [_view("a", heads, verdicts), _view("b", heads, verdicts, [cosignature])],
            witness_keys=[_pubkey(WITNESS_A)],
        )
        self.assertEqual(report.state, "degraded")
        self.assertIn("COSIGNATURE_MISMATCH", [finding.code for finding in report.findings])

    def test_single_mirror_is_degraded(self):
        heads = _chain()
        report = detect_split_view([_view("only", heads, _verdict_map(heads))])
        self.assertFalse(report.split)
        self.assertEqual(report.state, "degraded")
        self.assertIn("INSUFFICIENT_MIRRORS", [finding.code for finding in report.findings])

    def test_cosignature_round_trip_and_rejections(self):
        head = _chain()[-1]
        cosignature = sign_cosignature(head, WITNESS_A)
        self.assertTrue(verify_cosignature(cosignature))
        self.assertTrue(
            verify_cosignature(
                cosignature, head_digest_hex=head_digest(head), witness_key=_pubkey(WITNESS_A)
            )
        )
        self.assertFalse(verify_cosignature(cosignature, head_digest_hex="00" * 32))
        self.assertFalse(verify_cosignature(cosignature, witness_key=_pubkey(WITNESS_B)))
        broken = dict(cosignature, sig="00" * 64)
        self.assertFalse(verify_cosignature(broken))
        with self.assertRaises(splitview_mod.SplitViewError):
            verify_cosignature({"alg": "ed25519"})
        with self.assertRaises(splitview_mod.SplitViewError):
            splitview_mod.cosignature_message("not-hex")


class TestMonitor(unittest.TestCase):
    def _views(self) -> dict[str, View]:
        heads = _chain()
        verdicts = _verdict_map(heads)
        return {"a": _view("a", heads, verdicts), "b": _view("b", heads, verdicts)}

    def test_loop_appends_records_and_paces_cycles(self):
        views = self._views()
        clock = _Clock([NOW, NOW + 60, NOW + 120])
        sleeps: list[float] = []
        with tempfile.TemporaryDirectory() as tmp:
            log = daemon_mod.MonitorLog(Path(tmp) / "monitor.jsonl")
            monitor = daemon_mod.Monitor(
                ["a", "b"],
                lambda source: views[source],
                log,
                clock=clock,
                sleep=sleeps.append,
                interval=60,
            )
            records = monitor.run(cycles=3)
            stored = log.read()
        self.assertEqual(len(records), 3)
        self.assertEqual([record["state"] for record in records], ["ok", "ok", "ok"])
        self.assertEqual([record["seq"] for record in stored], [0, 1, 2])
        self.assertEqual([record["observed_at"] for record in stored], [NOW, NOW + 60, NOW + 120])
        self.assertEqual(stored[1]["prev_record_digest"], stored[0]["record_digest"])
        self.assertEqual(stored[2]["prev_record_digest"], stored[1]["record_digest"])
        self.assertEqual(sleeps, [60, 60])

    def test_states_and_exit_codes(self):
        heads = _chain()
        verdicts = _verdict_map(heads)
        broken = list(heads)
        broken[1] = _tamper_signature(broken[1])
        diverged = copy.deepcopy(verdicts)
        diverged[9][0]["reason"] = "other"
        other_heads = copy.deepcopy(heads)
        other_heads[2] = _head(9, diverged[9], head_digest(heads[1]), issued_at=heads[2]["issued_at"])
        cases = [
            ("ok", {"a": _view("a", heads, verdicts), "b": _view("b", heads, verdicts)}, 0),
            ("degraded", {"a": _view("a", broken, verdicts), "b": _view("b", broken, verdicts)}, 2),
            (
                "split",
                {"a": _view("a", heads, verdicts), "b": _view("b", other_heads, diverged)},
                3,
            ),
        ]
        for expected_state, views, expected_code in cases:
            with self.subTest(state=expected_state), tempfile.TemporaryDirectory() as tmp:
                log = daemon_mod.MonitorLog(Path(tmp) / "monitor.jsonl")
                monitor = daemon_mod.Monitor(
                    ["a", "b"], lambda source: views[source], log, clock=lambda: NOW
                )
                record = monitor.check_once()
                self.assertEqual(record["state"], expected_state)
                self.assertEqual(record["exit_code"], expected_code)
                self.assertEqual(log.read()[-1]["record_digest"], record["record_digest"])

    def test_transport_failure_is_degraded_not_a_crash(self):
        views = self._views()

        def transport(source):
            if source == "b":
                raise OSError("mirror unreachable")
            return views[source]

        with tempfile.TemporaryDirectory() as tmp:
            log = daemon_mod.MonitorLog(Path(tmp) / "monitor.jsonl")
            record = daemon_mod.Monitor(["a", "b"], transport, log, clock=lambda: NOW).check_once()
        self.assertEqual(record["state"], "degraded")
        self.assertIn("SOURCE_UNAVAILABLE", [finding["code"] for finding in record["findings"]])

    def test_log_detects_tampering_and_continues_after_reopen(self):
        views = self._views()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "monitor.jsonl"
            first = daemon_mod.MonitorLog(path)
            monitor = daemon_mod.Monitor(["a", "b"], lambda source: views[source], first, clock=lambda: NOW)
            monitor.check_once()
            second = daemon_mod.MonitorLog(path)
            daemon_mod.Monitor(["a", "b"], lambda source: views[source], second, clock=lambda: NOW).check_once()
            self.assertEqual([record["seq"] for record in second.read()], [0, 1])

            lines = path.read_text(encoding="utf-8").splitlines()
            record = json.loads(lines[0])
            record["state"] = "ok" if record["state"] != "ok" else "split"
            lines[0] = json.dumps(record, sort_keys=True)
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            with self.assertRaises(daemon_mod.MonitorLogError):
                second.read()

    def test_daemon_cli_runs_one_cycle(self):
        heads = _chain()
        verdicts = _verdict_map(heads)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            _write_view(tmp / "a", heads, verdicts)
            _write_view(tmp / "b", heads, verdicts)
            log_path = tmp / "monitor.jsonl"
            out = io.StringIO()
            with redirect_stdout(out):
                code = daemon_mod.main(
                    [
                        "--source", "a=%s" % (tmp / "a"),
                        "--source", "b=%s" % (tmp / "b"),
                        "--log", str(log_path),
                        "--now", str(NOW),
                    ]
                )
            self.assertEqual(code, 0)
            self.assertIn("state=ok", out.getvalue())
            self.assertEqual(len(daemon_mod.MonitorLog(log_path).read()), 1)

    def test_daemon_cli_split_exit_code(self):
        heads = _chain()
        verdicts = _verdict_map(heads)
        diverged = copy.deepcopy(verdicts)
        diverged[9][0]["reason"] = "other"
        other_heads = copy.deepcopy(heads)
        other_heads[2] = _head(9, diverged[9], head_digest(heads[1]), issued_at=heads[2]["issued_at"])
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            _write_view(tmp / "a", heads, verdicts)
            _write_view(tmp / "b", other_heads, diverged)
            with redirect_stdout(io.StringIO()):
                code = daemon_mod.main(
                    [
                        "--source", str(tmp / "a"),
                        "--source", str(tmp / "b"),
                        "--log", str(tmp / "monitor.jsonl"),
                        "--now", str(NOW),
                    ]
                )
            self.assertEqual(code, 3)


if __name__ == "__main__":
    unittest.main()
