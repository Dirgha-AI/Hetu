#!/usr/bin/env python3
"""Packaging and documentation contract tests for the dirgha-witness distribution."""

from __future__ import annotations

import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import cli  # noqa: E402


class PackagingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pyproject = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))

    def test_project_metadata(self):
        project = self.pyproject["project"]
        self.assertEqual(project["name"], "dirgha-witness")
        self.assertEqual(project["version"], cli.__version__)
        self.assertEqual(project["requires-python"], ">=3.11")
        self.assertEqual(project["license"], "Apache-2.0")
        self.assertEqual(project["scripts"]["dirgha-witness"], "cli.main:main")
        for dependency in ("blake3", "cryptography", "jsonschema"):
            self.assertTrue(any(item.startswith(dependency) for item in project["dependencies"]))

    def test_packages_and_data_files(self):
        tool = self.pyproject["tool"]["setuptools"]
        self.assertEqual(tool["package-dir"], {"": "hetu-subnet"})
        for package in ("attestation", "cli", "conformance", "ir", "ledger", "monitor", "policy", "schemas", "verdict", "verifier"):
            self.assertIn(package, tool["packages"])
        self.assertIn("*.json", tool["package-data"]["schemas"])
        self.assertIn("attestation_vectors/*.json", tool["package-data"]["conformance"])
        self.assertTrue((ROOT / "schemas" / "__init__.py").is_file())
        self.assertTrue((ROOT / "schemas" / "witness.schema.json").is_file())
        self.assertTrue((ROOT / "conformance" / "attestation_vectors").is_dir())

    def test_readme_points_to_lokahi(self):
        readme = (REPO / "README.md").read_text(encoding="utf-8")
        self.assertIn("28 December 2026", readme)
        self.assertIn("Version 0.1.0", readme)
        self.assertIn("Dirgha-AI/lokahi", readme)
        self.assertIn("lokahi.witness", readme)
        self.assertIn("tools/witness/", readme)
        self.assertIn('pip install "lokahi[witness]"', readme)
        self.assertIn("from lokahi.witness.verifier.verify_witness import verify", readme)
        self.assertIn("hetu-witness/1", readme)

    def test_docs_and_security_policy_exist(self):
        attestations = (REPO / "docs" / "attestations.md").read_text(encoding="utf-8")
        for needle in (
            "https://in-toto.io/Statement/v1",
            "DSSEv1",
            "dirgha-attestation-policy/1",
            "https://slsa.dev/provenance/v1",
            "https://slsa.dev/verification_summary/v1",
            "https://in-toto.io/attestation/svr/v0.2",
        ):
            self.assertIn(needle, attestations)
        cli_doc = (REPO / "docs" / "cli.md").read_text(encoding="utf-8")
        for verb in ("dirgha-witness verify", "dirgha-witness attest", "dirgha-witness inspect", "dirgha-witness conformance"):
            self.assertIn(verb, cli_doc)
        limits = (REPO / "docs" / "known-limits.md").read_text(encoding="utf-8")
        self.assertIn("Sigstore", limits)
        security = (REPO / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("hello@dirgha.ai", security)
        changelog = (REPO / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("in-toto", changelog)


if __name__ == "__main__":
    unittest.main()
