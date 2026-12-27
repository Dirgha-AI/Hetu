#!/usr/bin/env python3
"""Supply-chain gate: locks are pinned, hashed and installable without an index."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.lock_requirements import (  # noqa: E402
    check_lock_file,
    check_lock_text,
    parse_lock_file,
)
from tools.sbom import build_sbom  # noqa: E402

import re


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


CORE = ROOT / "requirements.txt"
SUBNET = ROOT / "requirements-subnet.txt"
REQUIRE_HASHES = "--require-hashes"
FORBIDDEN = (">=", "~=", "*", "git+", "file:")


def _body(path: Path) -> str:
    return "\n".join(
        line for line in path.read_text().splitlines() if not line.strip().startswith("#")
    )


class TestCoreLock(unittest.TestCase):
    def test_core_lock_lints_clean(self):
        self.assertEqual(check_lock_file(CORE), [])

    def test_core_lock_requires_hashes(self):
        self.assertIn(REQUIRE_HASHES, CORE.read_text())

    def test_every_pin_has_one_sha256(self):
        lock = parse_lock_file(CORE)
        self.assertGreaterEqual(len(lock.requirements), 3)
        for name, req in lock.requirements.items():
            self.assertEqual(canonical(req.name), canonical(name))
            self.assertTrue(req.hashes, name)
            for digest in req.hashes:
                self.assertRegex(digest, r"^[0-9a-f]{64}$")

    def test_no_ranges_or_direct_urls(self):
        body = _body(CORE)
        for token in FORBIDDEN:
            self.assertNotIn(token, body)

    def test_core_lock_excludes_the_sdk(self):
        self.assertNotIn("bittensor", parse_lock_file(CORE).requirements)


class TestCheckerRejects(unittest.TestCase):
    def test_unpinned_requirement_is_reported(self):
        problems = check_lock_text("blake3>=1.0\n", "crafted")
        self.assertTrue(any("not pinned" in p for p in problems), problems)

    def test_missing_require_hashes_is_reported(self):
        problems = check_lock_text("blake3>=1.0\n", "crafted")
        self.assertTrue(any(REQUIRE_HASHES in p for p in problems), problems)

    def test_hashless_pin_is_reported(self):
        problems = check_lock_text("blake3==1.0.11\n", "crafted")
        self.assertTrue(any("no --hash" in p for p in problems), problems)

    def test_non_sha256_hash_is_reported(self):
        text = "%s\nblake3==1.0.11 --hash=md5:%s\n" % (REQUIRE_HASHES, "a" * 32)
        problems = check_lock_text(text, "crafted")
        self.assertTrue(problems)


class TestSbom(unittest.TestCase):
    def test_components_match_the_lock(self):
        document = build_sbom(CORE)
        self.assertEqual(document["bomFormat"], "CycloneDX")
        self.assertEqual(document["specVersion"], "1.5")
        locked = {canonical(k): v.version for k, v in parse_lock_file(CORE).requirements.items()}
        components = {canonical(c["name"]): c["version"] for c in document["components"]}
        self.assertEqual(components, locked)

    def test_components_carry_purls_and_hashes(self):
        document = build_sbom(CORE)
        for component in document["components"]:
            self.assertTrue(component["purl"].startswith("pkg:pypi/"))
            self.assertTrue(component["hashes"])

    def test_output_is_deterministic(self):
        first = json.dumps(build_sbom(CORE), sort_keys=True)
        second = json.dumps(build_sbom(CORE), sort_keys=True)
        self.assertEqual(first, second)


class TestSubnetLock(unittest.TestCase):
    def test_subnet_lock_lints_clean(self):
        self.assertEqual(check_lock_file(SUBNET), [])

    def test_bittensor_is_pinned_exactly_once(self):
        text = _body(SUBNET)
        pins = [line for line in text.splitlines() if line.startswith("bittensor==")]
        self.assertEqual(len(pins), 1, pins)
        self.assertTrue(pins[0].startswith("bittensor==11.3.7"), pins[0])


CI = ROOT.parent / ".github" / "workflows" / "dirgha-witness-ci.yml"


class TestCiGate(unittest.TestCase):
    """A green job must mean a green suite, not a green tee."""

    def _step(self, needle: str) -> str:
        steps = [s for s in CI.read_text().split("\n      - ") if needle in s]
        self.assertEqual(len(steps), 1, "expected exactly one step running %r" % needle)
        return steps[0]

    def test_unit_test_step_fails_when_the_suite_fails(self):
        step = self._step("python -m unittest $modules")
        self.assertIn("set -o pipefail", step)
        # $modules is every tests/test_*.py except the docker-gated module,
        # which runs (fail-on-skip) in dirgha-witness-container.yml. The exclusion must
        # stay explicit here, never a silent filename trick.
        self.assertIn("tests/test_container_exec.py", step)

    def test_no_step_pipes_on_a_single_line_run(self):
        block_markers = {"|", ">", "|-", ">-", "|+", ">+"}
        for step in CI.read_text().split("\n      - "):
            for line in step.splitlines():
                stripped = line.strip()
                if stripped.startswith("run:"):
                    command = stripped[len("run:") :].strip()
                    if command and command not in block_markers:
                        self.assertNotIn("|", command, "single-line run pipes without pipefail: %r" % stripped)


if __name__ == "__main__":
    unittest.main(verbosity=2)
