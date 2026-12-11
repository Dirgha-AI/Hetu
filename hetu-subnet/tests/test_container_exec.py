"""Real-docker container-exec tests (E7 Phase 2). NOT part of the offline suite.

These tests need a docker daemon and the built replay image
(``hetu-replay:verify`` by default, override with ``HETU_REPLAY_IMAGE``).
Without both they skip cleanly -- never fake-pass. The authoritative gate
is ``.github/workflows/hetu-container.yml``, which builds the pinned image,
runs this module, and fails on any skip or mismatch (mirroring the
zero-skip rule in hetu-ci.yml for the offline suite).

Covered, against the fixed fixtures from tests/test_verifier.py:
``run_container_replay`` end-to-end with a bare ``repo@sha256:...`` ref
(no tag, no ``--pin``), Phase-1 report parity container-vs-host, and the
W1-W5 verdict set (W5 signed by ``--mode container`` itself).
"""

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import tests.test_verifier as T  # noqa: E402
from runner import run_replay as rr  # noqa: E402

IMAGE = os.environ.get("HETU_REPLAY_IMAGE", "hetu-replay:verify")


def _image_id() -> str | None:
    if shutil.which("docker") is None:
        return None
    try:
        result = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", IMAGE],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    image_id = result.stdout.strip() if result.returncode == 0 else ""
    return image_id if image_id.startswith("sha256:") else None


IMAGE_ID = _image_id()


def _bare_ref() -> str:
    """Digest-qualified ref with no tag: ``repo@sha256:<IMAGE_ID>``."""
    if "@sha256:" in IMAGE:
        return IMAGE
    base = IMAGE.split("@", 1)[0]
    slash, colon = base.rfind("/"), base.rfind(":")
    if colon > slash:
        base = base[:colon]
    return "%s@%s" % (base, IMAGE_ID)


@unittest.skipUnless(
    IMAGE_ID,
    "requires docker daemon + built image %r; run via hetu-container.yml" % IMAGE,
)
class TestContainerExec(unittest.TestCase):
    """Container-vs-host parity on a real daemon; fails loud, never skips here."""

    @classmethod
    def setUpClass(cls):
        T.WitnessTest.setUpClass()
        cls.signed = T.WitnessTest.signed_manifest
        cls.witness = T.WitnessTest.witness
        cls.bare_ref = _bare_ref()
        cls.tmp = Path(tempfile.mkdtemp(prefix="hetu-container-exec-"))
        scenario = {
            "manifest": dict(
                cls.signed,
                policy_digest=T.vw.witness_digest(T.WitnessTest.manifest).hex(),
            ),
            "reproduction": {
                "seed": T.SEED[:16],
                "container_digest": "sha256:" + "ab" * 32,
                "model_id": "test/local-deterministic",
                "action_budget": 8,
                "wall_clock_budget_ms": 5_000,
            },
            "trace": list(cls.witness["trace"]),
            "boundary": dict(cls.witness["boundary"]),
            "claim": {"reproduced_actions": 2, "cpu_ms": 120},
        }
        cls.scenario_path = cls.tmp / "scenario.json"
        cls.scenario_path.write_text(json.dumps(scenario, sort_keys=True))
        cls.key_path = cls.tmp / "miner.key"
        cls.key_path.write_text(T.KEYS.private_hex)
        cls.hotkey = cls.witness["miner"]["hotkey"]
        cls.host_report = rr.run_host_replay(scenario["manifest"], list(scenario["trace"]))
        # One real container run, reused by every parity assertion below.
        cls.container_report = rr.run_container_replay(
            cls.scenario_path, cls.bare_ref, None
        )

    @staticmethod
    def _triple(report):
        return {k: report[k] for k in ("violations", "coverage", "gaps")}

    def test_bare_repo_with_digest_end_to_end(self):
        # repo@sha256:<id> with no --pin: resolved == parsed is asserted in
        # code, and docker run receives the digest-qualified ref (Phase-1
        # bug: bare repo resolved to :latest and failed).
        self.assertEqual(self.container_report["mode"], "container")
        self.assertEqual(self.container_report["image_digest"], IMAGE_ID)
        self.assertEqual(
            self._triple(self.container_report), self._triple(self.host_report)
        )
        self.assertEqual(
            self.container_report["violations"]["lokahi:R-NET-001"], [0]
        )

    def _verdict(self, side_report, witness, prior, boundary):
        replay_ok = rr._claim_confirmed(side_report, boundary) is None
        verdict = T.vw.verify(
            witness, manifest=self.signed, prior=prior, replay_ok=replay_ok
        )
        return verdict.decision, verdict.score_ppm

    def test_w1_to_w4_container_verdicts_match_host(self):
        forged = copy.deepcopy(self.witness)
        forged["claim"]["cpu_ms"] = 1
        resigned_wrong_step = T._resign(
            self.witness, boundary__evidence_step=1
        )
        rows = [
            ("W1", self.witness, T.PRIOR, self.witness["boundary"], "ALLOW"),
            ("W2", forged, T.PRIOR, self.witness["boundary"], "REFUSE"),
            (
                "W3",
                resigned_wrong_step,
                T.PRIOR,
                resigned_wrong_step["boundary"],
                "REFUSE",
            ),
            ("W4", self.witness, None, self.witness["boundary"], "ESCALATE"),
        ]
        for name, witness, prior, boundary, expected in rows:
            with self.subTest(witness=name):
                host = self._verdict(self.host_report, witness, prior, boundary)
                container = self._verdict(
                    self.container_report, witness, prior, boundary
                )
                self.assertEqual(container, host)
                self.assertEqual(container[0], expected)

    def _runner_main(self, scenario_path, out_path):
        return rr.main(
            [
                "--scenario", str(scenario_path),
                "--key", str(self.key_path),
                "--out", str(out_path),
                "--epoch", "0",
                "--hotkey", self.hotkey,
                "--mode", "container",
                "--image", self.bare_ref,
            ]
        )

    def test_w5_container_signed_witness(self):
        out_path = self.tmp / "witness-container.json"
        self.assertEqual(self._runner_main(self.scenario_path, out_path), rr.EXIT_OK)
        witness = json.loads(out_path.read_text())
        verdict = T.vw.verify(witness, manifest=self.signed, replay_ok=True)
        self.assertEqual(verdict.decision, "ESCALATE", verdict.reasons)
        self.assertEqual(verdict.components["reproduced"], T.vw.SCALE)
        report = json.loads(Path(str(out_path) + ".replay.json").read_text())
        self.assertEqual(self._triple(report), self._triple(self.host_report))

    def test_w3_runner_container_refuses_to_sign(self):
        scenario = json.loads(self.scenario_path.read_text())
        scenario["boundary"]["evidence_step"] = 1
        bad_path = self.tmp / "scenario-w3.json"
        bad_path.write_text(json.dumps(scenario, sort_keys=True))
        out_path = self.tmp / "witness-w3.json"
        self.assertEqual(
            self._runner_main(bad_path, out_path), rr.EXIT_REFUSED
        )
        self.assertFalse(out_path.exists())


if __name__ == "__main__":
    unittest.main()
