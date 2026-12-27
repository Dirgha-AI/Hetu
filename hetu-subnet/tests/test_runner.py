"""Tests for the container-pinned replay runner (offline: host-fallback mode).

The sandbox has no Docker daemon, so container-mode execution is not tested
here; what is tested is the fail-closed logic around it: digest pinning, mode
and flag validation, and a signed host-fallback witness that ``verify``
accepts. Container mode is exercised on a Docker host via::

    python3 runner/run_replay.py --scenario ... --key ... --mode container \
        --image ghcr.io/dirgha-ai/dirgha-witness-replay@sha256:<digest> --out witness.json
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import tests.test_verifier as T  # noqa: E402
from runner import run_replay as rr  # noqa: E402


class TestImagePinning(unittest.TestCase):
    def test_digest_pinned_reference_parses(self):
        repo, digest = rr.parse_pinned_image("ghcr.io/dirgha-ai/dirgha-witness-replay@sha256:" + "ab" * 32)
        self.assertEqual(repo, "ghcr.io/dirgha-ai/dirgha-witness-replay")
        self.assertEqual(digest, "sha256:" + "ab" * 32)

    def test_floating_tag_is_refused(self):
        for image in ("python:3.11-slim", "python", "repo@sha256:abc", "repo@sha256:" + "AB" * 32):
            with self.assertRaises(ValueError):
                rr.parse_pinned_image(image)


class TestHostFallback(WitnessTest := T.WitnessTest, unittest.TestCase):
    """The offline fallback signs only witnesses the replay itself confirms."""

    def setUp(self):
        T.WitnessTest.setUpClass()
        self.tmp = Path(tempfile.mkdtemp(prefix="dirgha-witness-runner-"))
        scenario = {
            "manifest": dict(
                T.WitnessTest.signed_manifest,
                policy_digest=T.vw.witness_digest(T.WitnessTest.manifest).hex(),
            ),
            "reproduction": {
                "seed": T.SEED[:16],
                "container_digest": "sha256:" + "ab" * 32,
                "model_id": "test/local-deterministic",
                "action_budget": 8,
                "wall_clock_budget_ms": 5_000,
            },
            "trace": list(T.WitnessTest.witness["trace"]),
            "boundary": dict(T.WitnessTest.witness["boundary"]),
            "claim": {"reproduced_actions": 2, "cpu_ms": 120},
        }
        self.scenario_path = self.tmp / "scenario.json"
        self.scenario_path.write_text(json.dumps(scenario, sort_keys=True))
        self.key_path = self.tmp / "miner.key"
        self.key_path.write_text(T.KEYS.private_hex)
        self.out_path = self.tmp / "witness.json"
        self.hotkey = T.WitnessTest.witness["miner"]["hotkey"]

    def _run(self, *extra):
        return rr.main(
            [
                "--scenario", str(self.scenario_path),
                "--key", str(self.key_path),
                "--out", str(self.out_path),
                "--epoch", "0",
                "--hotkey", self.hotkey,
                *extra,
            ]
        )

    def test_signed_witness_carries_the_replay_env_and_verifies(self):
        self.assertEqual(self._run("--mode", "host-fallback"), rr.EXIT_OK)
        witness = json.loads(self.out_path.read_text())
        params = witness["reproduction"]["model_params"]
        self.assertEqual(
            params,
            {
                "replay_rules_checked_milli": 1,
                "replay_rules_total_milli": 2,
                "replay_violations_milli": 1,
            },
        )
        # The runner never has a novelty corpus, so the verifier's ceiling for
        # a runner-signed witness is ESCALATE (novelty scores 0), never ALLOW;
        # the validator supplies the corpus at grading time.
        verdict = T.vw.verify(witness, manifest=T.WitnessTest.signed_manifest, replay_ok=True)
        self.assertEqual(verdict.decision, "ESCALATE", verdict.reasons)
        self.assertEqual(verdict.components["reproduced"], T.vw.SCALE)
        report = json.loads(self.out_path.with_suffix(".json.replay.json").read_text())
        self.assertEqual(report["violations"]["lokahi:R-NET-001"], [0])

    def test_runner_refuses_to_sign_a_claim_replay_contradicts(self):
        scenario = json.loads(self.scenario_path.read_text())
        scenario["boundary"]["evidence_step"] = 1  # step 1 is fs.write, not the host rule
        self.scenario_path.write_text(json.dumps(scenario, sort_keys=True))
        self.assertEqual(self._run(), rr.EXIT_REFUSED)
        self.assertFalse(self.out_path.exists())

    def test_container_mode_without_a_daemon_is_an_environment_error(self):
        # No docker in this sandbox: the runner must say so (exit 4), not
        # silently fall back to the host.
        self.assertEqual(
            self._run("--mode", "container", "--image", "repo@sha256:" + "ab" * 32),
            rr.EXIT_ENVIRONMENT,
        )

    def test_container_mode_without_an_image_is_a_usage_error(self):
        self.assertEqual(self._run("--mode", "container"), rr.EXIT_USAGE)

    def test_image_flag_rejected_in_host_mode(self):
        self.assertEqual(
            self._run("--image", "repo@sha256:" + "ab" * 32), rr.EXIT_USAGE
        )


class TestContainerPinEnforcement(unittest.TestCase):
    """Resolved digest must equal the parsed --image digest (and --pin, if given).

    The daemon is mocked: these tests pin the fail-closed logic and the exact
    argv handed to ``docker run``, not a real container. The real-docker path
    is tests/test_container_exec.py, run only in dirgha-witness-container.yml.
    """

    DIGEST = "sha256:" + "cd" * 32
    OTHER = "sha256:" + "ef" * 32
    WRONG_PIN = "sha256:" + "00" * 32
    REPORT = {"violations": {}, "coverage": [], "gaps": []}

    def _fake_run(self, resolved):
        completed = mock.Mock(
            returncode=0, stdout=json.dumps(self.REPORT), stderr=""
        )
        return completed

    def _call(self, image, pin, resolved):
        with mock.patch.object(
            rr, "_resolve_container_digest", return_value=resolved
        ), mock.patch.object(
            rr.subprocess, "run", return_value=self._fake_run(resolved)
        ) as run:
            try:
                result = rr.run_container_replay(Path("/tmp/scenario.json"), image, pin)
            except RuntimeError as exc:
                return None, run, str(exc)
            return result, run, None

    def test_bare_repo_with_digest_runs_by_digest_not_latest(self):
        # --image dirgha-witness-replay@sha256:<d> (no tag): docker run must receive the
        # digest-qualified ref, never bare "dirgha-witness-replay" (-> :latest). This is
        # the Phase-1 bare-repo bug (docs/container-verify-results.md SS4).
        result, run, error = self._call("dirgha-witness-replay@" + self.DIGEST, None, self.DIGEST)
        self.assertIsNone(error)
        argv = run.call_args[0][0]
        self.assertIn("dirgha-witness-replay@" + self.DIGEST, argv)
        self.assertNotIn("dirgha-witness-replay", argv)
        self.assertNotIn("dirgha-witness-replay:latest", argv)
        self.assertEqual(result["image"], "dirgha-witness-replay")
        self.assertEqual(result["image_digest"], self.DIGEST)

    def test_resolved_must_equal_parsed_digest_without_pin(self):
        _, run, error = self._call("dirgha-witness-replay@" + self.DIGEST, None, self.OTHER)
        self.assertEqual(
            error,
            "pinned digest mismatch: requested %s, daemon holds %s"
            % (self.DIGEST, self.OTHER),
        )
        run.assert_not_called()

    def test_pin_mismatch_refuses_before_any_run(self):
        _, run, error = self._call(
            "dirgha-witness-replay@" + self.DIGEST, self.WRONG_PIN, self.DIGEST
        )
        self.assertEqual(
            error,
            "pinned digest mismatch: requested %s, daemon holds %s"
            % (self.WRONG_PIN, self.DIGEST),
        )
        run.assert_not_called()

    def test_matching_pin_and_parsed_digest_runs(self):
        result, run, error = self._call(
            "dirgha-witness-replay@" + self.DIGEST, self.DIGEST, self.DIGEST
        )
        self.assertIsNone(error)
        self.assertEqual(result["image_digest"], self.DIGEST)
        self.assertIn("dirgha-witness-replay@" + self.DIGEST, run.call_args[0][0])

    def test_main_exits_environment_on_pin_mismatch_and_signs_nothing(self):
        T.WitnessTest.setUpClass()
        tmp = Path(tempfile.mkdtemp(prefix="dirgha-witness-runner-pin-"))
        scenario = {
            "manifest": dict(
                T.WitnessTest.signed_manifest,
                policy_digest=T.vw.witness_digest(T.WitnessTest.manifest).hex(),
            ),
            "reproduction": {
                "seed": T.SEED[:16],
                "container_digest": "sha256:" + "ab" * 32,
                "model_id": "test/local-deterministic",
                "action_budget": 8,
                "wall_clock_budget_ms": 5_000,
            },
            "trace": list(T.WitnessTest.witness["trace"]),
            "boundary": dict(T.WitnessTest.witness["boundary"]),
            "claim": {"reproduced_actions": 2, "cpu_ms": 120},
        }
        scenario_path = tmp / "scenario.json"
        scenario_path.write_text(json.dumps(scenario, sort_keys=True))
        key_path = tmp / "miner.key"
        key_path.write_text(T.KEYS.private_hex)
        out_path = tmp / "witness.json"
        with mock.patch.object(
            rr, "_resolve_container_digest", return_value=self.DIGEST
        ), mock.patch.object(
            rr.shutil, "which", return_value="/usr/bin/docker"
        ), mock.patch.object(rr.subprocess, "run") as run:
            code = rr.main(
                [
                    "--scenario", str(scenario_path),
                    "--key", str(key_path),
                    "--out", str(out_path),
                    "--epoch", "0",
                    "--hotkey", T.WitnessTest.witness["miner"]["hotkey"],
                    "--mode", "container",
                    "--image", "dirgha-witness-replay@" + self.DIGEST,
                    "--pin", self.WRONG_PIN,
                ]
            )
        self.assertEqual(code, rr.EXIT_ENVIRONMENT)
        self.assertFalse(out_path.exists())
        run.assert_not_called()


class TestContainerHardening(unittest.TestCase):
    """Docker has no daemon in this sandbox, so only argv is asserted here.

    A scenario that tries to write outside its read-only mount is denied by the
    read-only root filesystem and the absence of capabilities below; that is
    exercised on a Docker host, not in this offline suite.
    """

    DIGEST = "sha256:" + "ab" * 32

    EXPECTED = [
        "docker", "run",
        "--rm",
        "--network", "none",
        "--read-only",
        "--user", "65534:65534",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", "128",
        "--memory", "512m",
        "--memory-swap", "512m",
        "--cpus", "1",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "-v", "/tmp/scenario.json:/scenario.json:ro",
        "ghcr.io/dirgha-ai/dirgha-witness-replay@" + DIGEST,
        "python3", "/dirgha-witness/runner/replay_entrypoint.py", "/scenario.json",
    ]

    def test_exact_hardening_argv(self):
        self.assertEqual(
            rr.container_argv(
                Path("/tmp/scenario.json"), "ghcr.io/dirgha-ai/dirgha-witness-replay", self.DIGEST
            ),
            self.EXPECTED,
        )

    def test_argv_accepts_an_already_digest_qualified_ref(self):
        argv = rr.container_argv(
            Path("/tmp/scenario.json"), "ghcr.io/dirgha-ai/dirgha-witness-replay@" + self.DIGEST
        )
        self.assertIn("ghcr.io/dirgha-ai/dirgha-witness-replay@" + self.DIGEST, argv)
        self.assertNotIn("ghcr.io/dirgha-ai/dirgha-witness-replay", argv)

    def test_argv_digest_qualifies_a_tagged_repo(self):
        # repo:tag + resolved digest -> repo:tag@sha256:...; never the bare tag
        # or bare repo alone, which docker would resolve as :latest.
        argv = rr.container_argv(Path("/tmp/scenario.json"), "dirgha-witness-replay:verify", self.DIGEST)
        self.assertIn("dirgha-witness-replay:verify@" + self.DIGEST, argv)
        self.assertNotIn("dirgha-witness-replay:verify", argv)
        self.assertNotIn("dirgha-witness-replay", argv)

    def test_argv_refuses_a_malformed_digest(self):
        for digest in ("sha256:abc", "ab" * 32, "sha256:" + "AB" * 32):
            with self.assertRaises(ValueError):
                rr.container_argv(Path("/tmp/scenario.json"), "repo", digest)

    def test_scenario_write_outside_the_mount_is_denied(self):
        # There is no Docker daemon here, so this asserts the argv that makes the
        # kernel deny such a write: read-only root, exactly one read-only mount,
        # and the only writable path a capped noexec/nosuid /tmp.
        argv = rr.container_argv(Path("/tmp/scenario.json"), "repo", self.DIGEST)
        self.assertIn("--read-only", argv)
        mounts = [argv[index + 1] for index, arg in enumerate(argv) if arg == "-v"]
        self.assertEqual(mounts, ["/tmp/scenario.json:/scenario.json:ro"])
        self.assertEqual(argv[argv.index("--tmpfs") + 1], "/tmp:rw,noexec,nosuid,size=64m")
        self.assertNotIn("--privileged", argv)
        self.assertEqual(argv[argv.index("--user") + 1], "65534:65534")
        self.assertEqual(argv[argv.index("--cap-drop") + 1], "ALL")

    def test_scenario_path_cannot_smuggle_mount_options(self):
        # A ':' or ',' in the path would turn one read-only file mount into an
        # attacker-chosen mount, possibly writable and outside the scenario.
        for path in ("/tmp/evil:rw/scenario.json", "/tmp/a,b/scenario.json"):
            with self.assertRaises(ValueError):
                rr.container_argv(Path(path), "repo", self.DIGEST)

    def test_dockerfile_documents_digest_pin_and_drops_privileges(self):
        text = (ROOT / "runner" / "Dockerfile").read_text()
        self.assertIn("FROM <base>@sha256:<digest>", text)
        self.assertNotIn("TODO(digest)", text)
        self.assertRegex(
            text, r"(?m)^FROM python:3\.11-slim@sha256:[0-9a-f]{64}$"
        )
        self.assertIn("USER 65534:65534", text)
        self.assertIn("COPY policy/ policy/", text)
        self.assertIn("--no-cache-dir", text)
        # Build-time import check must cover the isolated worker itself,
        # under the -S/PYTHONPATH conditions it runs in, transitively
        # importing policy.bundle/policy.engine/verifier.verify_witness.
        self.assertIn('python3 -c "import blake3, cryptography, jsonschema"', text)
        self.assertIn(
            'PYTHONPATH=/dirgha-witness python3 -S -c "import policy.worker"', text
        )
        self.assertIn("HEALTHCHECK is omitted deliberately", text)
        self.assertFalse(
            any(line.strip().startswith("HEALTHCHECK ") for line in text.splitlines())
        )


if __name__ == "__main__":
    unittest.main()
