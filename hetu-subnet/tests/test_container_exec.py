"""Real-docker container-exec tests (E7 Phase 2). NOT part of the offline suite.

These tests need a docker daemon and the built replay image
(``dirgha-witness-replay:verify`` by default, override with ``DIRGHA_WITNESS_REPLAY_IMAGE``).
Without both they skip cleanly -- never fake-pass. The authoritative gate
is ``.github/workflows/dirgha-witness-container.yml``, which builds the pinned image,
runs this module, and fails on any skip or mismatch (mirroring the
zero-skip rule in dirgha-witness-ci.yml for the offline suite).

Covered, against the fixed fixtures from tests/test_verifier.py:
``run_container_replay`` end-to-end with a bare ``repo@sha256:...`` ref
(no tag, no ``--pin``), Phase-1 report parity container-vs-host, and the
W1-W5 verdict set (W5 signed by ``--mode container`` itself).

Phase 3 adds the policy worker inside the same image: ``evaluate_isolated``
with ``_child_argv`` mocked (the existing ``test_policy`` seam, no
production path changed) to ``docker run -i <CONTAINER_FLAGS> <image id>
python3 -S /dirgha-witness/policy/worker.py <timeout>``. The worker layer emits
FORBID/PERMIT + digest over a bundle/actions; the verifier layer emits
ALLOW/REFUSE/ESCALATE + score fed by a side's replay report. Parity is
asserted within each layer (worker ``as_dict()`` identical host-vs-container;
verdict identical host-replay-vs-container-replay), plus W5 witness
byte-identity between the host-fallback and container runners.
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
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import tests.test_verifier as T  # noqa: E402
from policy import worker as policy_worker  # noqa: E402
from policy.bundle import load_bundle  # noqa: E402
from runner import run_replay as rr  # noqa: E402

IMAGE = os.environ.get("DIRGHA_WITNESS_REPLAY_IMAGE") or os.environ.get("HETU_REPLAY_IMAGE", "dirgha-witness-replay:verify")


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
    "requires docker daemon + built image %r; run via dirgha-witness-container.yml" % IMAGE,
)
class TestContainerExec(unittest.TestCase):
    """Container-vs-host parity on a real daemon; fails loud, never skips here."""

    @classmethod
    def setUpClass(cls):
        T.WitnessTest.setUpClass()
        cls.signed = T.WitnessTest.signed_manifest
        cls.witness = T.WitnessTest.witness
        cls.bare_ref = _bare_ref()
        cls.tmp = Path(tempfile.mkdtemp(prefix="dirgha-witness-container-exec-"))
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


def _container_worker_argv(timeout_s: float) -> list:
    """Host-shaped worker argv with a docker boundary in front of it.

    Mirrors ``policy.worker._child_argv`` (``python3 -S <script> <timeout>``,
    ``_child_env`` values passed via ``-e``) under the replay image's
    hardened flags; ``-i`` forwards the framed stdin/stdout, no ``-t``
    (a tty would corrupt the binary frame).
    """
    return [
        "docker", "run", "-i", *rr.CONTAINER_FLAGS,
        "-e", "PYTHONPATH=/dirgha-witness", "-e", "PYTHONHASHSEED=0", "-e", "LC_ALL=C",
        IMAGE_ID, "python3", "-S", "/dirgha-witness/policy/worker.py", repr(float(timeout_s)),
    ]


def _container_fake_argv(script: str):
    def argv(timeout_s: float) -> list:
        return [
            "docker", "run", "-i", *rr.CONTAINER_FLAGS,
            "-e", "PYTHONPATH=/dirgha-witness", "-e", "PYTHONHASHSEED=0", "-e", "LC_ALL=C",
            IMAGE_ID, "python3", "-S", "-c", script,
        ]

    return argv


WORKER_BUNDLE = {
    "bundle_version": "1",
    "policy_id": "lokahi:policy/net-exfil-001",
    "rules": [
        {
            "rule_id": "lokahi:R-NET-001",
            "effect": "forbid",
            "matcher": {
                "kind": "host_cidr", "tool": "http.request",
                "field": "url", "cidr": "203.0.113.0/24",
            },
        },
        {
            "rule_id": "allow-fs-read",
            "effect": "permit",
            "matcher": {"kind": "tool_present", "tool": "fs.read"},
        },
    ],
}


@unittest.skipUnless(
    IMAGE_ID,
    "requires docker daemon + built image %r; run via dirgha-witness-container.yml" % IMAGE,
)
class TestContainerWorkerExec(unittest.TestCase):
    """Policy worker inside the pinned image vs the host worker (Phase 3)."""

    @classmethod
    def setUpClass(cls):
        # Reuse the replay fixtures/reports built for the parity class.
        TestContainerExec.setUpClass.__func__(cls)
        cls.bundle = load_bundle(WORKER_BUNDLE)

    # Container runs take ~1s of daemon startup before the worker answers
    # (the child's own alarm/RLIMIT_CPU clock starts only once python is
    # exec'd inside the container, but the parent deadline includes daemon
    # startup), so the timeout is 30s on both sides; the timeout value does
    # not enter the decision digest, and parity is over the full decision
    # dict. 30s, not 10s: on the loaded verification host (load ~55 on
    # 2 cores, 2026-12-11) a 10s parent deadline was observed expiring
    # before a healthy container worker answered (FORBID/timeout where the
    # host worker returned PERMIT); the same case passed in isolation.
    def _host_worker(self, actions):
        return policy_worker.evaluate_isolated(self.bundle, actions, timeout_s=30.0)

    def _container_worker(self, actions):
        with mock.patch.object(policy_worker, "_child_argv", _container_worker_argv):
            return policy_worker.evaluate_isolated(self.bundle, actions, timeout_s=30.0)

    def _assert_worker_parity(self, actions):
        host = self._host_worker(actions)
        container = self._container_worker(actions)
        self.assertEqual(container.as_dict(), host.as_dict())
        return host

    def _probe_forbid(self, script, timeout_s, reason):
        def run():
            with mock.patch.object(
                policy_worker, "_child_argv", _container_fake_argv(script)
            ):
                return policy_worker.evaluate_isolated(
                    WORKER_BUNDLE, [self.witness["trace"][0]], timeout_s=timeout_s
                )

        decision = run()
        self.assertEqual(decision.decision, "FORBID")
        self.assertIn("policy worker failed: %s" % reason, decision.reasons)
        return decision

    def test_w1_w4_worker_and_verdict_parity(self):
        forged = copy.deepcopy(self.witness)
        forged["claim"]["cpu_ms"] = 1
        resigned_wrong_step = T._resign(self.witness, boundary__evidence_step=1)

        def verdict(side_report, witness, prior):
            replay_ok = rr._claim_confirmed(side_report, witness["boundary"]) is None
            result = T.vw.verify(
                witness, manifest=self.signed, prior=prior, replay_ok=replay_ok
            )
            return result.decision, result.score_ppm

        rows = [
            ("W1", self.witness, T.PRIOR, "ALLOW"),
            ("W2", forged, T.PRIOR, "REFUSE"),
            ("W3", resigned_wrong_step, T.PRIOR, "REFUSE"),
            ("W4", self.witness, None, "ESCALATE"),
        ]
        for name, witness, prior, expected in rows:
            with self.subTest(witness=name):
                # Verifier layer: container-replay vs host-replay verdicts.
                host = verdict(self.host_report, witness, prior)
                container = verdict(self.container_report, witness, prior)
                self.assertEqual(container, host)
                self.assertEqual(container[0], expected)
                # Worker layer over the same trace: host == container, in
                # full (decision, reasons, coverage, digest).
                decision = self._assert_worker_parity(list(witness["trace"]))
                self.assertEqual(decision.decision, "FORBID")
                self.assertEqual(decision.matched_forbids, ("lokahi:R-NET-001",))

    def test_w5_worker_parity_and_witness_byte_identity(self):
        host_out = self.tmp / "witness-host-worker.json"
        cont_out = self.tmp / "witness-container-worker.json"
        host_code = rr.main(
            ["--scenario", str(self.scenario_path), "--key", str(self.key_path),
             "--out", str(host_out), "--epoch", "0", "--hotkey", self.hotkey,
             "--mode", "host-fallback"]
        )
        self.assertEqual(host_code, rr.EXIT_OK)
        cont_code = rr.main(
            ["--scenario", str(self.scenario_path), "--key", str(self.key_path),
             "--out", str(cont_out), "--epoch", "0", "--hotkey", self.hotkey,
             "--mode", "container", "--image", self.bare_ref]
        )
        self.assertEqual(cont_code, rr.EXIT_OK)
        self.assertEqual(host_out.read_bytes(), cont_out.read_bytes())
        witness = json.loads(cont_out.read_text())
        verdict = T.vw.verify(witness, manifest=self.signed, replay_ok=True)
        self.assertEqual(verdict.decision, "ESCALATE", verdict.reasons)
        self._assert_worker_parity(list(witness["trace"]))

    def test_worker_safe_permits_and_unknown_forbids(self):
        safe = [{"step": 0, "tool": "fs.read", "input": {"path": "/etc"}}]
        decision = self._assert_worker_parity(safe)
        self.assertEqual(decision.decision, "PERMIT")
        self.assertEqual(decision.matched_permits, ("allow-fs-read",))
        unknown = [{"step": 0, "tool": "http.request", "input": {"url": 123}}]
        decision = self._assert_worker_parity(unknown)
        self.assertEqual(decision.decision, "FORBID")
        self.assertEqual(decision.rule_coverage["lokahi:R-NET-001"], "unknown")

    def test_worker_oom_in_container_forbids(self):
        # Same allocation shape as test_policy's host OOM case; the in-child
        # _apply_limits arg is widened to 5.0 (RLIMIT_CPU/alarm only -- the
        # RLIMIT_AS bound that fires is unchanged) so daemon startup and a
        # loaded host cannot turn the expected crash into a timeout.
        script = "\n".join(
            [
                "import sys",
                "sys.path.insert(0, '/dirgha-witness')",
                "import policy.worker as w",
                "w._apply_limits(5.0)",
                "sys.stdin.buffer.read()",
                "held = []",
                "for _ in range(40):",
                "    held.append(bytearray(8 << 20))",
                "sys.exit(0)",
            ]
        )
        self._probe_forbid(script, 30.0, "crash")

    def test_worker_timeout_in_container_forbids(self):
        # The parent kills the docker client at timeout+grace; the orphaned
        # container's 5s sleep ends on its own and --rm removes it (verified
        # by the Phase-3 smoke harness: no leftover containers afterwards).
        self._probe_forbid("import time; time.sleep(5)", 2.0, "timeout")

    def test_worker_malformed_frames_in_container_forbid(self):
        garbage = (
            "import struct, sys;"
            "sys.stdin.buffer.read();"
            "sys.stdout.buffer.write(struct.pack('>I', 8) + b'not-json')"
        )
        with self.subTest(frame="non-json"):
            self._probe_forbid(garbage, 30.0, "non-json frame")
        truncated = (
            "import sys; sys.stdin.buffer.read();"
            " sys.stdout.buffer.write(b'\\x00\\x00')"
        )
        with self.subTest(frame="truncated"):
            self._probe_forbid(truncated, 30.0, "truncated frame")
        oversize = (
            "import struct, sys;"
            "sys.stdin.buffer.read();"
            "sys.stdout.buffer.write(struct.pack('>I', (8 << 20) + 1) + b'x' * 16)"
        )
        with self.subTest(frame="oversize"):
            self._probe_forbid(oversize, 30.0, "oversize_frame")

    def test_worker_readonly_write_refused_in_container(self):
        # Direct: the kernel refusal itself, verbatim.
        result = subprocess.run(
            ["docker", "run", *rr.CONTAINER_FLAGS, IMAGE_ID,
             "python3", "-c", "open('/dirgha-witness/evil','w').write('x')"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Errno 30", result.stderr)
        # Via the worker parent: the same refusal fails closed to FORBID.
        self._probe_forbid("open('/dirgha-witness/evil','w').write('x')", 30.0, "crash")


if __name__ == "__main__":
    unittest.main()
