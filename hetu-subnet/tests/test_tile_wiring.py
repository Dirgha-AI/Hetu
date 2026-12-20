#!/usr/bin/env python3
"""Wiring tests: the tile store behind the proof CLI and the report (HET-03).

The equivalence test is a property over seeded random tree sizes: for every
size the CLI's tile-backed root, inclusion bundle and consistency bundle are
compared with the full-leaf output, and the bundles are re-verified against
the tile-derived root. The fail-closed tests delete and corrupt exactly one
tile and require a non-zero exit, never a shorter proof. A separate test runs
the reader in a fresh interpreter with the leaf file removed, so reuse of the
persisted tiles across a process restart is what makes it pass.
"""

from __future__ import annotations

import io
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ledger import merkle as merkle_mod  # noqa: E402
from ledger import tile_wiring  # noqa: E402
from ledger.merkle import MerkleTree, verify_consistency, verify_inclusion  # noqa: E402
from ledger.tile_proofs import TiledMerkleTree  # noqa: E402
from ledger.tiles import TileMissingError, TileStore  # noqa: E402
from ledger.transparency import (  # noqa: E402
    TransparencyError,
    build_report,
    validate_report,
)
from tests.test_ledger import _write_fixture  # noqa: E402

SEED = 20261220
MAX_TREE = 24


def _leaves(rng: random.Random, size: int) -> list[bytes]:
    return [bytes([rng.randrange(256)]) * rng.randrange(1, 9) for _ in range(size)]


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def _run(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = merkle_mod.main(argv)
        return code, out.getvalue(), err.getvalue()

    def _write_leaves(self, leaves: list[bytes], name: str = "leaves.json") -> Path:
        path = self.root / name
        path.write_text(json.dumps([leaf.hex() for leaf in leaves]), encoding="utf-8")
        return path


class TileCliEquivalenceTests(_Base):
    def test_tile_proofs_equal_full_leaf_proofs_property(self) -> None:
        rng = random.Random(SEED)
        for size in range(0, MAX_TREE + 1):
            leaves = _leaves(rng, size)
            leaves_path = self._write_leaves(leaves)
            tiles = self.root / ("tiles-%d" % size)
            full = MerkleTree(leaves)

            code, plain, _ = self._run(["root", "--leaves", str(leaves_path)])
            self.assertEqual(code, 0, "plain root at size %d" % size)
            self.assertEqual(json.loads(plain), {"tree_size": size, "root_hex": full.root_hex()})

            code, out, _ = self._run(["root", "--leaves", str(leaves_path), "--tiles", str(tiles)])
            self.assertEqual(code, 0, "tiled root at size %d" % size)
            tiled_root = json.loads(out)
            self.assertEqual(tiled_root["root_hex"], full.root_hex(), "root at size %d" % size)
            self.assertEqual(tiled_root["tree_size"], size)
            self.assertEqual(tiled_root["tiles"]["leaf_fallback_ranges"], [])
            self.assertGreater(tiled_root["tiles"]["tile_count"], 0 if size else -1)

            for index in sorted({0, size // 2, size - 1}) if size else []:
                _, plain_out, _ = self._run(
                    ["inclusion", "--leaves", str(leaves_path), "--index", str(index)]
                )
                code, tiled_out, _ = self._run(
                    ["inclusion", "--leaves", str(leaves_path), "--index", str(index),
                     "--tiles", str(tiles)]
                )
                self.assertEqual(code, 0, "tiled inclusion size %d index %d" % (size, index))
                plain_bundle = json.loads(plain_out)
                tiled_bundle = json.loads(tiled_out)
                report = tiled_bundle.pop("tiles")
                self.assertEqual(plain_bundle, tiled_bundle, "inclusion bundle %d/%d" % (size, index))
                self.assertEqual(report["leaf_fallback_ranges"], [])
                self.assertTrue(
                    verify_inclusion(
                        leaves[index], index, size,
                        [bytes.fromhex(node) for node in tiled_bundle["proof"]],
                        tiled_root["root_hex"],
                    ),
                    "tiled proof verifies at %d/%d" % (size, index),
                )

            targets = sorted({1, size // 2, size} & set(range(1, size + 1)))
            for m in targets:
                _, plain_out, _ = self._run(
                    ["consistency", "--leaves", str(leaves_path), "--first-size", str(m)]
                )
                code, tiled_out, _ = self._run(
                    ["consistency", "--leaves", str(leaves_path), "--first-size", str(m),
                     "--tiles", str(tiles)]
                )
                self.assertEqual(code, 0, "tiled consistency size %d m %d" % (size, m))
                plain_bundle = json.loads(plain_out)
                tiled_bundle = json.loads(tiled_out)
                tiled_bundle.pop("tiles")
                self.assertEqual(plain_bundle, tiled_bundle, "consistency bundle %d/%d" % (size, m))
                self.assertTrue(
                    verify_consistency(
                        m, size,
                        [bytes.fromhex(node) for node in tiled_bundle["proof"]],
                        plain_bundle["first_root_hex"], plain_bundle["second_root_hex"],
                    )
                )

    def test_verify_against_the_tile_derived_root(self) -> None:
        rng = random.Random(SEED + 1)
        leaves = _leaves(rng, 13)
        leaves_path = self._write_leaves(leaves)
        tiles = self.root / "tiles"
        code, out, _ = self._run(
            ["inclusion", "--leaves", str(leaves_path), "--index", "6", "--tiles", str(tiles)]
        )
        self.assertEqual(code, 0)
        bundle = json.loads(out)
        bundle_path = self.root / "bundle.json"
        bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

        code, out, _ = self._run(["verify", "--bundle", str(bundle_path), "--tiles", str(tiles)])
        self.assertEqual(code, 0)
        self.assertIn("proof verified against the tile-derived root", out)
        self.assertIn(MerkleTree(leaves).root_hex(), out)

        bundle["root_hex"] = "00" * 32
        bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
        code, _, err = self._run(["verify", "--bundle", str(bundle_path), "--tiles", str(tiles)])
        self.assertEqual(code, 3)
        self.assertIn("proof refused", err)

    def test_verify_refuses_when_the_store_covers_another_size(self) -> None:
        rng = random.Random(SEED + 2)
        leaves = _leaves(rng, 9)
        leaves_path = self._write_leaves(leaves)
        tiles = self.root / "tiles"
        code, out, _ = self._run(
            ["inclusion", "--leaves", str(leaves_path), "--index", "0", "--tiles", str(tiles)]
        )
        self.assertEqual(code, 0)
        bundle = json.loads(out)
        bundle["tree_size"] = 17
        bundle_path = self.root / "other.json"
        bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
        code, _, err = self._run(["verify", "--bundle", str(bundle_path), "--tiles", str(tiles)])
        self.assertEqual(code, 3)
        self.assertIn("tree size", err)


class TileFailClosedCliTests(_Base):
    def _populate(self, leaves: list[bytes]) -> Path:
        leaves_path = self._write_leaves(leaves)
        tiles = self.root / "tiles"
        code, _, _ = self._run(
            ["populate", "--leaves", str(leaves_path), "--tiles", str(tiles)]
        )
        self.assertEqual(code, 0)
        return tiles

    def test_missing_tile_exits_nonzero(self) -> None:
        leaves = [b"leaf-%d" % index for index in range(9)]
        tiles = self._populate(leaves)
        leaves_path = self.root / "leaves.json"
        # 9 leaves: the top tile [0, 8) is inside the populated prefix
        (tiles / "3" / "0").unlink()
        code, out, err = self._run(
            ["inclusion", "--leaves", str(leaves_path), "--index", "0", "--tiles", str(tiles)]
        )
        self.assertEqual(code, 3)
        self.assertIn("missing", err)
        self.assertNotIn("proof", out)
        self.assertFalse(list(tiles.glob("3/0")), "a verify run must not rewrite the deleted tile")

    def test_corrupt_tile_exits_nonzero(self) -> None:
        leaves = [b"leaf-%d" % index for index in range(9)]
        tiles = self._populate(leaves)
        leaves_path = self.root / "leaves.json"
        path = tiles / "3" / "0"
        path.write_bytes(path.read_bytes()[:-5])
        code, _, err = self._run(
            ["root", "--leaves", str(leaves_path), "--tiles", str(tiles)]
        )
        self.assertEqual(code, 3)
        self.assertIn("tile", err)

    def test_corrupt_tile_in_the_prefix_is_not_repaired_by_populate(self) -> None:
        leaves = [b"leaf-%d" % index for index in range(9)]
        tiles = self._populate(leaves)
        leaves_path = self.root / "leaves.json"
        path = tiles / "3" / "0"
        path.write_bytes(path.read_bytes()[:-3])
        code, _, err = self._run(
            ["populate", "--leaves", str(leaves_path), "--tiles", str(tiles)]
        )
        self.assertEqual(code, 3)
        self.assertIn("tile", err)

    def test_populate_without_a_root_is_refused(self) -> None:
        leaves_path = self._write_leaves([b"a", b"b"])
        code, _, err = self._run(["populate", "--leaves", str(leaves_path)])
        self.assertEqual(code, 2)
        self.assertIn("--tiles", err)

    def test_missing_manifest_exits_two(self) -> None:
        # a store directory with tiles but no manifest cannot be trusted
        store = TileStore(self.root / "orphan")
        store.put(0, 0, b"\x11" * 32)
        bundle = {
            "kind": "inclusion", "tree_size": 1, "index": 0,
            "leaf_hex": "61", "root_hex": "00" * 32, "proof": [],
        }
        bundle_path = self.root / "bundle.json"
        bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
        code, _, err = self._run(
            ["verify", "--bundle", str(bundle_path), "--tiles", str(self.root / "orphan")]
        )
        self.assertEqual(code, 2)
        self.assertIn("manifest", err)


class NoTileRootTests(_Base):
    def test_no_tile_root_output_is_unchanged(self) -> None:
        rng = random.Random(SEED + 3)
        leaves = _leaves(rng, 11)
        leaves_path = self._write_leaves(leaves)
        full = MerkleTree(leaves)
        code, out, _ = self._run(["root", "--leaves", str(leaves_path)])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), {"tree_size": 11, "root_hex": full.root_hex()})
        code, out, _ = self._run(["inclusion", "--leaves", str(leaves_path), "--index", "4"])
        self.assertEqual(code, 0)
        self.assertEqual(
            set(json.loads(out)), {"kind", "tree_size", "index", "leaf_hex", "root_hex", "proof"}
        )

    def test_env_root_is_used_and_no_tiles_overrides_it(self) -> None:
        leaves_path = self._write_leaves([b"a", b"b", b"c"])
        tiles = self.root / "env-tiles"
        with mock.patch.dict(os.environ, {tile_wiring.TILE_ROOT_ENV: str(tiles)}):
            code, out, _ = self._run(["root", "--leaves", str(leaves_path)])
            self.assertEqual(code, 0)
            self.assertIn("tiles", json.loads(out))
            self.assertTrue((tiles / tile_wiring.MANIFEST_NAME).is_file())
            code, out, _ = self._run(["root", "--leaves", str(leaves_path), "--no-tiles"])
            self.assertEqual(code, 0)
            self.assertNotIn("tiles", json.loads(out))

    def test_resolve_tile_root_has_no_default(self) -> None:
        self.assertIsNone(tile_wiring.resolve_tile_root(None, environ={}))
        self.assertIsNone(tile_wiring.resolve_tile_root(None, environ={tile_wiring.TILE_ROOT_ENV: " "}))
        self.assertEqual(
            tile_wiring.resolve_tile_root(None, environ={tile_wiring.TILE_ROOT_ENV: "/srv/tiles"}),
            Path("/srv/tiles"),
        )
        self.assertEqual(
            tile_wiring.resolve_tile_root("/explicit", environ={tile_wiring.TILE_ROOT_ENV: "/env"}),
            Path("/explicit"),
        )
        self.assertIsNone(
            tile_wiring.resolve_tile_root(None, environ={tile_wiring.TILE_ROOT_ENV: "/env"}, disabled=True)
        )


class PopulateResumeTests(_Base):
    def test_populate_is_idempotent_and_resumable(self) -> None:
        rng = random.Random(SEED + 4)
        leaves = _leaves(rng, 20)
        leaves_path = self._write_leaves(leaves)
        tiles = self.root / "tiles"
        full = MerkleTree(leaves)

        code, first, _ = self._run(["populate", "--leaves", str(leaves_path), "--tiles", str(tiles)])
        self.assertEqual(code, 0)
        first = json.loads(first)
        self.assertEqual(first["root_hex"], full.root_hex())
        self.assertGreater(first["written"], 0)
        self.assertFalse(first["reused"])

        code, second, _ = self._run(["populate", "--leaves", str(leaves_path), "--tiles", str(tiles)])
        self.assertEqual(code, 0)
        second = json.loads(second)
        self.assertEqual(second["written"], 0)
        self.assertTrue(second["reused"])
        self.assertEqual(second["tile_count"], first["tile_count"])

        # resume after a crash: no manifest and three tiles gone
        (tiles / tile_wiring.MANIFEST_NAME).unlink()
        removed = 0
        for level, index in ((0, 3), (0, 17), (2, 2)):
            path = tiles / str(level) / str(index)
            if path.exists():
                path.unlink()
                removed += 1
        code, resumed, _ = self._run(["populate", "--leaves", str(leaves_path), "--tiles", str(tiles)])
        self.assertEqual(code, 0)
        resumed = json.loads(resumed)
        self.assertEqual(resumed["written"], removed)
        self.assertEqual(resumed["root_hex"], full.root_hex())
        self.assertEqual(resumed["tile_count"], first["tile_count"])

    def test_interrupted_prefix_reports_leaf_fallback_and_resumes(self) -> None:
        rng = random.Random(SEED + 5)
        leaves = _leaves(rng, 13)
        tiles = self.root / "tiles"
        store = TileStore(tiles, durable=False)
        # only the first eight leaves were ever persisted: the store is valid
        # but its populated prefix stops at 8
        TiledMerkleTree.from_leaves(leaves[:8], store).populate()
        log = tile_wiring.TileLog(tiles)
        full_root = MerkleTree(leaves).root_hex()
        log.write_manifest(13, 8, full_root)

        tree = log.view(leaves=leaves)
        self.assertEqual(tree.root_hex(), full_root)
        self.assertTrue(tree.fallback_ranges)
        self.assertTrue(all(lo >= 8 for lo, _ in tree.fallback_ranges), tree.fallback_ranges)

        # a missing tile inside the prefix is an error, not a fallback
        (tiles / "3" / "0").unlink()
        with self.assertRaises(TileMissingError):
            log.view(leaves=leaves)

        # ensure resumes an interrupted populate by writing only the tail
        tail = self.root / "tail"
        tail_store = TileStore(tail, durable=False)
        TiledMerkleTree.from_leaves(leaves[:8], tail_store).populate()
        tail_log = tile_wiring.TileLog(tail)
        tail_log.write_manifest(13, 8, full_root)
        sync = tail_log.ensure(leaves)
        self.assertEqual(sync.populated_size, 13)
        self.assertGreater(sync.written, 0)
        resumed = tail_log.view(leaves=leaves, fallback_to_leaves=False)
        self.assertEqual(resumed.root_hex(), full_root)
        self.assertEqual(resumed.fallback_ranges, [])


class RestartTests(_Base):
    def test_subprocess_restart_reuses_the_persisted_tiles(self) -> None:
        rng = random.Random(SEED + 6)
        leaves = _leaves(rng, 17)
        full = MerkleTree(leaves)
        leaves_path = self._write_leaves(leaves)
        tiles = self.root / "tiles"

        def run(argv: list[str]) -> subprocess.CompletedProcess:
            return subprocess.run(
                [sys.executable, "-m", "ledger.merkle", *argv],
                cwd=str(ROOT),
                check=True,
                capture_output=True,
                text=True,
            )

        populated = json.loads(
            run(["populate", "--leaves", str(leaves_path), "--tiles", str(tiles)]).stdout
        )
        self.assertGreater(populated["written"], 0)
        bundle = json.loads(
            run(["inclusion", "--leaves", str(leaves_path), "--index", "11", "--tiles", str(tiles)]).stdout
        )
        bundle_path = self.root / "bundle.json"
        bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

        # the restart must not need the leaves: remove them before verifying
        leaves_path.unlink()
        result = run(["verify", "--bundle", str(bundle_path), "--tiles", str(tiles)])
        self.assertIn("proof verified against the tile-derived root", result.stdout)
        self.assertIn(full.root_hex(), result.stdout)
        self.assertEqual(bundle["proof"], [node.hex() for node in full.inclusion_proof(11)])

        again = json.loads(
            run(["populate", "--leaves", str(self._write_leaves(leaves, "again.json")),
                 "--tiles", str(tiles)]).stdout
        )
        self.assertEqual(again["written"], 0)
        self.assertTrue(again["reused"])


class TransparencyTileTests(_Base):
    def test_tile_backed_report_equals_leaf_report_and_validates(self) -> None:
        with tempfile.TemporaryDirectory() as plain_tmp:
            plain_dir = Path(plain_tmp)
            _write_fixture(plain_dir)
            legacy = build_report(plain_dir, generated_at=1)

        directory = self.root / "log"
        directory.mkdir()
        _write_fixture(directory)
        tiles = self.root / "tiles"
        tiled = build_report(directory, generated_at=1, tile_root=tiles)

        self.assertEqual(tiled["chain"], legacy["chain"])
        self.assertEqual(tiled["totals"], legacy["totals"])
        for plain_epoch, tiled_epoch in zip(legacy["epochs"], tiled["epochs"]):
            report = tiled_epoch.pop("tiles")
            self.assertEqual(tiled_epoch, plain_epoch)
            self.assertEqual(report["leaf_fallback_ranges"], [])
            self.assertGreater(report["tile_count"], 0)
            self.assertTrue((tiles / str(plain_epoch["epoch"]) / tile_wiring.MANIFEST_NAME).is_file())

        validate_report(tiled, tile_root=tiles)
        for epoch in tiled["epochs"]:
            self.assertNotIn("tiles", legacy["epochs"][0])

    def test_corrupt_and_missing_tiles_fail_the_report(self) -> None:
        for damage in ("corrupt", "missing"):
            with self.subTest(damage=damage):
                directory = self.root / ("log-" + damage)
                directory.mkdir()
                _write_fixture(directory)
                tiles = self.root / ("tiles-" + damage)
                build_report(directory, generated_at=1, tile_root=tiles)
                epoch = sorted(int(path.name) for path in tiles.iterdir() if path.name.isdigit())[0]
                path = tiles / str(epoch) / "2" / "0"
                if damage == "missing":
                    path.unlink()
                else:
                    path.write_bytes(path.read_bytes()[:-4])
                with self.assertRaises(TransparencyError) as caught:
                    build_report(directory, generated_at=1, tile_root=tiles)
                self.assertIn("tile", str(caught.exception))

    def test_report_without_a_tile_root_is_unchanged(self) -> None:
        directory = self.root / "log"
        directory.mkdir()
        _write_fixture(directory)
        report = build_report(directory, generated_at=1)
        for epoch in report["epochs"]:
            self.assertNotIn("tiles", epoch)
        validate_report(report)


if __name__ == "__main__":
    unittest.main()
