#!/usr/bin/env python3
"""Tests for the producer CLI verbs: layout, run, record, sign."""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import cli.main as cli  # noqa: E402
from attestation import (  # noqa: E402
    LAYOUT_TYPE,
    LINK_TYPE,
    PREDICATE_LINK_V03,
    in_toto_key_object,
    in_toto_keyid,
    parse_envelope,
    timestamp_to_unix,
    validate_statement,
)
from verifier.verify_witness import public_key_hex  # noqa: E402

KEY_A = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
KEY_B = "4c0883a69102937d6231471b5dbb672475a02f4a1b1ad9c9b0b8e8f5a6b3c4d1"
KEY_C = "36a1c6c41e14f4b2c1a2b2f5e9d0c3a7f8e6d5c4b3a291807f6e5d4c3b2a1908"
PUB = {name: public_key_hex(key) for name, key in (("A", KEY_A), ("B", KEY_B), ("C", KEY_C))}
KID = {name: in_toto_keyid(pub) for name, pub in PUB.items()}
DIGEST = "a" * 64
SRC_DIGEST = "b" * 64
NOW = timestamp_to_unix("2026-12-27T12:00:00Z")


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


def _layout_body():
    return {
        "_type": LAYOUT_TYPE,
        "expires": "2027-01-01T00:00:00Z",
        "readme": "cli layout",
        "keys": {KID[n]: in_toto_key_object(PUB[n]) for n in ("A", "B", "C")},
        "steps": [
            {
                "_type": "step",
                "name": "build",
                "threshold": 1,
                "pubkeys": [KID["B"]],
                "expected_materials": [["ALLOW", "*"]],
                "expected_products": [["CREATE", "app.tar.gz"], ["DISALLOW", "*"]],
                "expected_command": ["make", "dist"],
            },
            {
                "_type": "step",
                "name": "package",
                "threshold": 1,
                "pubkeys": [KID["C"]],
                "expected_materials": [
                    ["MATCH", "app.tar.gz", "WITH", "PRODUCTS", "FROM", "build"],
                    ["DISALLOW", "*"],
                ],
                "expected_products": [["ALLOW", "*"]],
                "expected_command": [],
            },
        ],
        "inspect": [],
    }


def _build_link_body():
    return {
        "_type": LINK_TYPE,
        "name": "build",
        "materials": {"src/main.c": {"sha256": SRC_DIGEST}},
        "products": {"app.tar.gz": {"sha256": DIGEST}},
        "command": ["make", "dist"],
        "byproducts": {},
        "environment": {},
    }


def _package_link_body():
    return {
        "_type": LINK_TYPE,
        "name": "package",
        "materials": {"app.tar.gz": {"sha256": DIGEST}},
        "products": {"app.tar.gz": {"sha256": DIGEST}, "app.tar.gz.sig": {"sha256": "c" * 64}},
        "command": [],
        "byproducts": {},
        "environment": {},
    }


class LayoutCliTest(unittest.TestCase):
    def _write(self, root: Path, name: str, payload) -> Path:
        path = root / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_layout_sign_and_verify_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            body = self._write(root, "layout.body.json", _layout_body())
            layout = root / "layout.json"
            code, out, err = _run(["layout", "sign", str(body), "--key", KEY_A, "--out", str(layout), "--json"])
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["kind"], "layout")
            self.assertEqual(json.loads(out)["keyid"], KID["A"])

            build_body = self._write(root, "build.body.json", _build_link_body())
            package_body = self._write(root, "package.body.json", _package_link_body())
            build = root / "build.link.json"
            package = root / "package.link.json"
            self.assertEqual(_run(["layout", "sign", str(build_body), "--key", KEY_B, "--out", str(build)])[0], 0)
            self.assertEqual(_run(["layout", "sign", str(package_body), "--key", KEY_C, "--out", str(package)])[0], 0)

            code, out, err = _run(
                [
                    "layout",
                    "verify",
                    str(layout),
                    "--link",
                    str(build),
                    "--link",
                    str(package),
                    "--owner-key",
                    PUB["A"],
                    "--now",
                    str(NOW),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertEqual([step["name"] for step in payload["steps"]], ["build", "package"])

            code, out, err = _run(
                ["layout", "verify", str(layout), "--link", str(build), "--link", str(package), "--owner-key", PUB["B"], "--now", str(NOW)]
            )
            self.assertEqual(code, 1)
            self.assertIn("refused", err)

            code, out, err = _run(
                [
                    "layout",
                    "verify",
                    str(layout),
                    "--link",
                    str(build),
                    "--link",
                    str(package),
                    "--owner-key",
                    PUB["A"],
                    "--now",
                    str(timestamp_to_unix("2027-01-02T00:00:00Z")),
                ]
            )
            self.assertEqual(code, 1)
            self.assertIn("layout_expired", out)

            code, out, err = _run(["layout", "verify", str(layout), "--link", str(build), "--owner-key", PUB["A"], "--now", str(NOW)])
            self.assertEqual(code, 1)
            self.assertIn("package", out)

            code, out, err = _run(["layout", "verify", str(layout), "--link", str(build), "--now", str(NOW)])
            self.assertEqual(code, 2)
            self.assertIn("--owner-key", err)

    def test_layout_verify_accepts_json_array_and_jsonl_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            body = self._write(root, "layout.body.json", _layout_body())
            layout = root / "layout.json"
            _run(["layout", "sign", str(body), "--key", KEY_A, "--out", str(layout)])
            build_body = self._write(root, "build.body.json", _build_link_body())
            package_body = self._write(root, "package.body.json", _package_link_body())
            build = root / "build.link.json"
            package = root / "package.link.json"
            _run(["layout", "sign", str(build_body), "--key", KEY_B, "--out", str(build)])
            _run(["layout", "sign", str(package_body), "--key", KEY_C, "--out", str(package)])
            array = root / "links.json"
            array.write_text(json.dumps([json.loads(build.read_text()), json.loads(package.read_text())]), encoding="utf-8")
            code, out, err = _run(["layout", "verify", str(layout), "--link", str(array), "--owner-key", PUB["A"], "--now", str(NOW), "--json"])
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(out)["ok"])

            jsonl = root / "links.jsonl"
            jsonl.write_text(
                json.dumps(json.loads(build.read_text())) + "\n" + json.dumps(json.loads(package.read_text())) + "\n",
                encoding="utf-8",
            )
            code, out, err = _run(["layout", "verify", str(layout), "--link", str(jsonl), "--owner-key", PUB["A"], "--now", str(NOW), "--json"])
            self.assertEqual(code, 0, err)
            self.assertTrue(json.loads(out)["ok"])

    def test_layout_sign_refuses_unknown_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            body = self._write(root, "bad.json", {"_type": "nope"})
            code, out, err = _run(["layout", "sign", str(body), "--key", KEY_A])
            self.assertEqual(code, 2)
            self.assertIn("_type", err)


class RunCliTest(unittest.TestCase):
    def test_run_records_link_v03_envelope(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "main.c").write_bytes(b"int main() { return 0; }\n")
            (root / "app.tar.gz").write_bytes(b"artifact")
            out = root / "build.env.json"
            code, stdout, err = _run(
                [
                    "run",
                    "--step",
                    "build",
                    "--key",
                    KEY_B,
                    "--material",
                    str(root / "src" / "main.c"),
                    "--product",
                    str(root / "app.tar.gz"),
                    "--out",
                    str(out),
                    "--json",
                    "--command",
                    "make",
                    "dist",
                ]
            )
            self.assertEqual(code, 0, err)
            summary = json.loads(stdout)
            self.assertEqual(summary["step"], "build")
            self.assertEqual(summary["predicate_type"], PREDICATE_LINK_V03)
            self.assertEqual(summary["command"], ["make", "dist"])
            envelope = json.loads(out.read_text(encoding="utf-8"))
            parsed = parse_envelope(envelope)
            statement = validate_statement(parsed.payload_json())
            self.assertEqual(statement.predicate_type, PREDICATE_LINK_V03)
            self.assertEqual(statement.predicate["name"], "build")
            self.assertEqual(statement.predicate["command"], ["make", "dist"])
            material = statement.predicate["materials"][0]
            self.assertEqual(material["digest"]["sha256"], hashlib.sha256(b"int main() { return 0; }\n").hexdigest())
            self.assertEqual(statement.subject[0].digest["sha256"], hashlib.sha256(b"artifact").hexdigest())

    def test_run_execute_and_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "in.txt").write_bytes(b"in")
            out = root / "step.env.json"
            code, stdout, err = _run(
                [
                    "run",
                    "--step",
                    "gen",
                    "--key",
                    KEY_B,
                    "--material",
                    str(root / "in.txt"),
                    "--product",
                    str(root / "out.txt"),
                    "--out",
                    str(out),
                    "--json",
                    "--execute",
                    "--command",
                    sys.executable,
                    "-c",
                    "import pathlib, sys; pathlib.Path(sys.argv[1]).write_text('out')",
                    str(root / "out.txt"),
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(stdout)["products"], [str(root / "out.txt")])

            code, stdout, err = _run(
                [
                    "run",
                    "--step",
                    "gen",
                    "--key",
                    KEY_B,
                    "--execute",
                    "--command",
                    sys.executable,
                    "-c",
                    "import sys; sys.exit(4)",
                ]
            )
            self.assertEqual(code, 1)
            self.assertIn("exited 4", err)

            code, stdout, err = _run(["run", "--step", "gen", "--key", KEY_B, "--material", str(root / "missing.txt")])
            self.assertEqual(code, 2)
            self.assertIn("no such file", err)

    def test_run_output_feeds_layout_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "main.c").write_bytes(b"src")
            (root / "app.tar.gz").write_bytes(b"artifact")
            build_env = root / "build.env.json"
            code, _, err = _run(
                [
                    "run",
                    "--step",
                    "build",
                    "--key",
                    KEY_B,
                    "--material",
                    str(root / "src" / "main.c"),
                    "--product",
                    str(root / "app.tar.gz"),
                    "--out",
                    str(build_env),
                    "--command",
                    "make",
                    "dist",
                ]
            )
            self.assertEqual(code, 0, err)
            # The material path is absolute in the link; build a layout whose rules accept it.
            layout_body = _layout_body()
            layout_body["steps"][0]["expected_materials"] = [["ALLOW", "*"]]
            layout_body["steps"][0]["expected_products"] = [["ALLOW", "*"]]
            layout_body["steps"][1]["expected_materials"] = [["ALLOW", "*"]]
            body_path = root / "layout.body.json"
            body_path.write_text(json.dumps(layout_body), encoding="utf-8")
            layout_path = root / "layout.json"
            self.assertEqual(_run(["layout", "sign", str(body_path), "--key", KEY_A, "--out", str(layout_path)])[0], 0)
            package_body = root / "package.body.json"
            package_body.write_text(
                json.dumps(
                    {
                        "_type": LINK_TYPE,
                        "name": "package",
                        "materials": {str(root / "app.tar.gz"): {"sha256": hashlib.sha256(b"artifact").hexdigest()}},
                        "products": {},
                        "command": [],
                        "byproducts": {},
                        "environment": {},
                    }
                ),
                encoding="utf-8",
            )
            package_path = root / "package.link.json"
            self.assertEqual(_run(["layout", "sign", str(package_body), "--key", KEY_C, "--out", str(package_path)])[0], 0)
            code, out, err = _run(
                [
                    "layout",
                    "verify",
                    str(layout_path),
                    "--link",
                    str(build_env),
                    "--link",
                    str(package_path),
                    "--owner-key",
                    PUB["A"],
                    "--now",
                    str(NOW),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err + out)
            self.assertTrue(json.loads(out)["ok"])


class RecordCliTest(unittest.TestCase):
    def test_record_start_stop_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src.c").write_bytes(b"source")
            (root / "app.bin").write_bytes(b"binary")
            unfinished = root / "unfinished.json"
            code, out, err = _run(
                [
                    "record",
                    "start",
                    "--step",
                    "build",
                    "--key",
                    KEY_B,
                    "--material",
                    str(root / "src.c"),
                    "--out",
                    str(unfinished),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["materials"], [str(root / "src.c")])
            metadata = json.loads(unfinished.read_text(encoding="utf-8"))
            self.assertEqual(metadata["signed"]["_type"], LINK_TYPE)
            self.assertEqual(metadata["signed"]["products"], {})

            final = root / "build.env.json"
            code, out, err = _run(
                [
                    "record",
                    "stop",
                    "--step",
                    "build",
                    "--key",
                    KEY_B,
                    "--product",
                    str(root / "app.bin"),
                    "--unfinished",
                    str(unfinished),
                    "--out",
                    str(final),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["predicate_type"], PREDICATE_LINK_V03)
            self.assertEqual(summary["materials"], [str(root / "src.c")])
            self.assertEqual(summary["products"], [str(root / "app.bin")])
            envelope = json.loads(final.read_text(encoding="utf-8"))
            statement = validate_statement(parse_envelope(envelope).payload_json())
            self.assertEqual(statement.predicate["materials"][0]["digest"]["sha256"], hashlib.sha256(b"source").hexdigest())
            self.assertEqual(statement.subject[0].digest["sha256"], hashlib.sha256(b"binary").hexdigest())

            code, out, err = _run(
                [
                    "record",
                    "stop",
                    "--step",
                    "build",
                    "--key",
                    KEY_C,
                    "--product",
                    str(root / "app.bin"),
                    "--unfinished",
                    str(unfinished),
                ]
            )
            self.assertEqual(code, 2)
            self.assertIn("signature does not verify", err)


class SignCliTest(unittest.TestCase):
    def test_sign_adds_signature_and_verify_checks_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            body = root / "layout.body.json"
            body.write_text(json.dumps(_layout_body()), encoding="utf-8")
            metadata = root / "layout.json"
            self.assertEqual(_run(["layout", "sign", str(body), "--key", KEY_A, "--out", str(metadata)])[0], 0)

            code, out, err = _run(["sign", str(metadata), "--key", KEY_B, "--json"])
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["keyids"], [KID["A"], KID["B"]])

            code, out, err = _run(["sign", str(metadata), "--verify", "--key", PUB["A"], "--key", PUB["B"], "--json"])
            self.assertEqual(code, 0, err)
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["valid_keyids"], sorted([KID["A"], KID["B"]]))

            code, out, err = _run(["sign", str(metadata), "--verify", "--key", PUB["C"], "--json"])
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["missing_keyids"], [KID["C"]])

            bad = root / "bad.json"
            bad.write_text(json.dumps({"signed": "nope"}), encoding="utf-8")
            code, out, err = _run(["sign", str(bad), "--key", KEY_A])
            self.assertEqual(code, 2)


class TrustCliTest(unittest.TestCase):
    FIXTURES = ROOT / "tests" / "fixtures" / "tuf"

    def test_trust_tuf_verifies_real_sigstore_roots(self):
        v16 = self.FIXTURES / "sigstore-root-v16.json"
        v15 = self.FIXTURES / "sigstore-root-v15.json"
        v1 = self.FIXTURES / "sigstore-root-v1.json"
        code, out, err = _run(["trust", "tuf", "--root", str(v16), "--now", str(NOW), "--json"])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["root_version"], 16)

        code, out, err = _run(
            ["trust", "tuf", "--root", str(v16), "--trusted-root", str(v15), "--now", str(NOW), "--json"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["root_version"], 16)

        code, out, err = _run(["trust", "tuf", "--root", str(v16), "--trusted-root", str(v1), "--now", str(NOW)])
        self.assertEqual(code, 1)
        self.assertIn("refused", err)
        self.assertIn("jumps", err)

        code, out, err = _run(
            ["trust", "tuf", "--root", str(v16), "--now", str(timestamp_to_unix("2027-05-01T00:00:00Z"))]
        )
        self.assertEqual(code, 1)
        self.assertIn("expired", err)

        code, out, err = _run(["trust", "tuf", "--root", str(v16), "--now", str(NOW), "--target-file", "missing=x"])
        self.assertEqual(code, 2)
        self.assertIn("not listed", err)

    def test_trust_tuf_rollback_refuses_and_withholds_targets(self):
        from tests.test_tuf import _repo

        repo = _repo()
        with tempfile.TemporaryDirectory() as tmp:
            root_dir = Path(tmp)
            paths = {}
            for name in ("root", "targets", "snapshot", "timestamp"):
                path = root_dir / (name + ".json")
                path.write_text(json.dumps(repo[name]), encoding="utf-8")
                paths[name] = path
            target_file = root_dir / "keys.json"
            target_file.write_bytes(repo["payload"])
            code, out, err = _run(
                [
                    "trust",
                    "tuf",
                    "--root",
                    str(paths["root"]),
                    "--targets",
                    str(paths["targets"]),
                    "--snapshot",
                    str(paths["snapshot"]),
                    "--timestamp",
                    str(paths["timestamp"]),
                    "--trusted-version",
                    "targets=2",
                    "--target-file",
                    "keys.json=" + str(target_file),
                    "--now",
                    str(NOW),
                    "--json",
                ]
            )
            self.assertEqual(code, 1, err)
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["targets"], {})
            self.assertEqual(payload["checked_targets"], [])
            self.assertTrue(any("tuf_rollback" in error for error in payload["errors"]))

    def test_trust_sigstore_verifies_real_pypi_provenance(self):
        fixtures = ROOT / "tests" / "fixtures" / "sigstore"
        document = fixtures / "pypi-pip-25.0-provenance.json"
        root = fixtures / "sigstore-trusted-root.json"
        identity = "https://github.com/pypa/pip/.github/workflows/release.yml@refs/tags/25.0"
        issuer = "https://token.actions.githubusercontent.com"
        code, out, err = _run(
            [
                "trust",
                "sigstore",
                str(document),
                "--trusted-root",
                str(root),
                "--identity",
                identity,
                "--issuer",
                issuer,
                "--json",
            ]
        )
        self.assertEqual(code, 0, err + out)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        result = payload["results"][0]
        self.assertEqual(result["publisher"]["repository"], "pypa/pip")
        self.assertTrue(result["entries"][0]["inclusion_verified"])
        self.assertEqual(result["statement"]["predicateType"], "https://docs.pypi.org/attestations/publish/v1")

        code, out, err = _run(
            ["trust", "sigstore", str(document), "--trusted-root", str(root), "--identity", "https://github.com/other/repo"]
        )
        self.assertEqual(code, 1)
        self.assertIn("REFUSED", out)
        self.assertIn("does not match the required identity", out)


if __name__ == "__main__":
    unittest.main()
