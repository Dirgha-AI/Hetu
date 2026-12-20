#!/usr/bin/env python3
"""Tests for compact-range/tile storage and tile-backed proofs (HET-03).

The equivalence test is a property test over a fixed seed: random tree sizes,
random leaves and every range of each tree, asserting that the tile-only view
emits byte-identical roots, inclusion proofs and consistency proofs to the
full-leaf tree. Seeding keeps it deterministic while still covering every
split shape from one leaf to the largest size sampled.
"""

from __future__ import annotations

import json
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ledger.merkle import (  # noqa: E402
    MerkleIndexError,
    MerkleTree,
    consistency_proof,
    verify_consistency,
    verify_inclusion,
)
from ledger.tile_proofs import TileProofError, TiledMerkleTree  # noqa: E402
from ledger.tiles import (  # noqa: E402
    TileCorruptError,
    TileError,
    TileMissingError,
    TileRangeError,
    TileStore,
    compact_range,
    tile_location,
)

SEED = 20261220
MAX_TREE = 40


def _leaves(rng: random.Random, size: int) -> list[bytes]:
    return [bytes([rng.randrange(256)]) * rng.randrange(1, 9) for _ in range(size)]


class TileStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.store = TileStore(self.root)

    def test_put_and_get_round_trip_uses_level_index_layout(self) -> None:
        digest = bytes(range(32))
        path = self.store.put(2, 3, digest)
        self.assertEqual(path, self.root / "2" / "3")
        self.assertTrue(path.is_file())
        self.assertEqual(self.store.get(2, 3), digest)

    def test_store_and_retrieve_a_range(self) -> None:
        rng = random.Random(SEED)
        leaves = _leaves(rng, 13)
        tree = TiledMerkleTree.from_leaves(leaves, self.store)
        # [4, 8) is an aligned subtree of four leaves: one compact block.
        ref = tree.store_range(4, 8)
        self.assertEqual((ref.level, ref.index, ref.start), (2, 1, 4))
        self.assertEqual(self.store.get(ref.level, ref.index), tree.hash_range(4, 8))
        self.assertEqual(compact_range(4, 8), [ref])

    def test_unaligned_range_is_refused(self) -> None:
        tree = TiledMerkleTree.from_leaves([b"a", b"b", b"c"], self.store)
        with self.assertRaises(TileRangeError):
            tree.store_range(1, 4)
        with self.assertRaises(TileRangeError):
            tile_location(3, 5)

    def test_missing_tile_raises(self) -> None:
        with self.assertRaises(TileMissingError):
            self.store.get(0, 0)
        self.assertIsNone(self.store.try_get(0, 0))
        self.assertFalse(self.store.has(0, 0))

    def test_corrupt_digest_is_detected(self) -> None:
        path = self.store.put(1, 0, b"\x11" * 32)
        path.write_bytes(path.read_bytes().replace(b"11" * 32, b"22" * 32, 1))
        with self.assertRaises(TileCorruptError):
            self.store.get(1, 0)

    def test_truncated_tile_is_detected(self) -> None:
        path = self.store.put(1, 0, b"\x11" * 32)
        path.write_bytes(path.read_bytes()[:-4])
        with self.assertRaises(TileCorruptError):
            self.store.get(1, 0)

    def test_tile_moved_to_another_slot_is_detected(self) -> None:
        self.store.put(1, 0, b"\x11" * 32)
        payload = (self.root / "1" / "0").read_bytes()
        (self.root / "1" / "1").write_bytes(payload)
        with self.assertRaises(TileCorruptError):
            self.store.get(1, 1)

    def test_levels_and_indices_are_reported_sorted(self) -> None:
        for level, index in ((0, 2), (0, 1), (1, 0)):
            self.store.put(level, index, b"\x33" * 32)
        self.assertEqual(self.store.levels(), [0, 1])
        self.assertEqual(self.store.indices(0), [1, 2])
        self.assertEqual(self.store.tile_count(), 3)

    def test_digest_size_is_enforced(self) -> None:
        with self.assertRaises(TileError):
            self.store.put(0, 0, b"short")
        with self.assertRaises(TileError):
            self.store.put(-1, 0, b"\x00" * 32)


class TileProofEquivalenceTests(unittest.TestCase):
    """Property test: tile-only proofs equal full-leaf proofs for every range."""

    def test_root_and_proofs_are_byte_identical_to_full_leaves(self) -> None:
        rng = random.Random(SEED)
        with tempfile.TemporaryDirectory() as directory:
            for size in range(0, MAX_TREE + 1):
                # one store per tree: a directory describes one log, and
                # populate refuses to overwrite tiles that belong to another
                store = TileStore(Path(directory) / str(size), durable=False)
                leaves = _leaves(rng, size)
                full = MerkleTree(leaves)
                TiledMerkleTree.from_leaves(leaves, store).populate()
                tiled = TiledMerkleTree(size, store=store, fallback_to_leaves=False)

                self.assertEqual(tiled.root_hex(), full.root_hex(), "root at size %d" % size)
                for index in range(size):
                    self.assertEqual(
                        tiled.inclusion_proof(index),
                        full.inclusion_proof(index),
                        "inclusion at size %d index %d" % (size, index),
                    )
                    self.assertEqual(
                        tiled.leaf_hash_hex(index), full.leaf_hash_hex(index)
                    )
                for m in range(1, size + 1):
                    self.assertEqual(
                        tiled.consistency_proof(m),
                        full.consistency_proof(m),
                        "consistency at size %d m %d" % (size, m),
                    )
                # the same proofs also verify against the tile-derived root
                root = tiled.root_hex()
                for index in range(size):
                    self.assertTrue(
                        verify_inclusion(
                            leaves[index], index, size, tiled.inclusion_proof(index), root
                        )
                    )
                for m in range(1, size + 1):
                    self.assertTrue(
                        verify_consistency(
                            m,
                            size,
                            tiled.consistency_proof(m),
                            MerkleTree(leaves[:m]).root_hex(),
                            root,
                        )
                    )

    def test_compact_ranges_partition_the_tree(self) -> None:
        rng = random.Random(SEED + 1)
        for size in range(1, 33):
            leaves = _leaves(rng, size)
            tiled = TiledMerkleTree.from_leaves(leaves)
            blocks = tiled.compact_ranges()
            self.assertEqual([b.start for b in blocks][0], 0)
            self.assertEqual(blocks[-1].stop, size)
            for previous, following in zip(blocks, blocks[1:]):
                self.assertEqual(previous.stop, following.start)
            # folding the block hashes from the right re-derives the root
            acc = tiled.hash_range(blocks[-1].start, blocks[-1].stop)
            from ledger.merkle import node_hash

            for block in reversed(blocks[:-1]):
                acc = node_hash(tiled.hash_range(block.start, block.stop), acc)
            self.assertEqual(acc, MerkleTree(leaves).root())

    def test_leaf_fallback_matches_tiles_when_store_is_empty(self) -> None:
        rng = random.Random(SEED + 2)
        leaves = _leaves(rng, 17)
        with tempfile.TemporaryDirectory() as directory:
            tiled = TiledMerkleTree.from_leaves(leaves, TileStore(directory))
            self.assertEqual(tiled.root_hex(), MerkleTree(leaves).root_hex())
            for index in range(17):
                self.assertEqual(
                    tiled.inclusion_proof(index), MerkleTree(leaves).inclusion_proof(index)
                )


class TileFailClosedTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = TileStore(Path(self._tmp.name))
        self.leaves = [b"leaf-%d" % index for index in range(9)]
        TiledMerkleTree.from_leaves(self.leaves, self.store).populate()

    def test_missing_tile_fails_closed_rather_than_returning_short_proof(self) -> None:
        # 9 leaves: the root reads the [0, 8) tile at level 3 and leaf 8.
        (self.store.root / "3" / "0").unlink()
        tiled = TiledMerkleTree(len(self.leaves), store=self.store, fallback_to_leaves=False)
        with self.assertRaises(TileMissingError):
            tiled.root()
        # the audit path for leaf 0 needs the [2, 4) tile, not the top tile
        (self.store.root / "1" / "1").unlink()
        with self.assertRaises(TileMissingError):
            tiled.inclusion_proof(0)

    def test_corrupt_tile_fails_closed_even_with_leaves_available(self) -> None:
        path = self.store.root / "3" / "0"
        path.write_bytes(path.read_bytes()[:-3])
        tiled = TiledMerkleTree.from_leaves(self.leaves, self.store, fallback_to_leaves=True)
        with self.assertRaises(TileCorruptError):
            tiled.root()

    def test_absent_store_tile_with_leaves_still_computes(self) -> None:
        (self.store.root / "0" / "9").unlink(missing_ok=True)
        tiled = TiledMerkleTree.from_leaves(self.leaves, self.store)
        self.assertEqual(tiled.root_hex(), MerkleTree(self.leaves).root_hex())

    def test_tree_without_source_is_refused(self) -> None:
        with self.assertRaises(TileProofError):
            TiledMerkleTree(4)
        with self.assertRaises(TileProofError):
            TiledMerkleTree(4, store=self.store, leaves=[b"only-one"])

    def test_out_of_range_index_rejected(self) -> None:
        tiled = TiledMerkleTree.from_leaves(self.leaves)
        with self.assertRaises(MerkleIndexError):
            tiled.inclusion_proof(9)
        with self.assertRaises(MerkleIndexError):
            tiled.consistency_proof(0)


class TilePersistenceTests(unittest.TestCase):
    """Tiles written by this process are usable by a fresh interpreter."""

    READER = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
from ledger.tiles import TileStore
from ledger.tile_proofs import TiledMerkleTree
store = TileStore(sys.argv[2])
size = int(sys.argv[3])
index = int(sys.argv[4])
tree = TiledMerkleTree(size, store=store, fallback_to_leaves=False)
print(json.dumps({
    "root": tree.root_hex(),
    "proof": [node.hex() for node in tree.inclusion_proof(index)],
    "leaf": tree.leaf_hash_hex(index),
    "tiles": store.tile_count(),
}))
"""

    def test_tiles_survive_a_process_restart(self) -> None:
        rng = random.Random(SEED + 3)
        leaves = _leaves(rng, 21)
        full = MerkleTree(leaves)
        with tempfile.TemporaryDirectory() as directory:
            store = TileStore(directory)
            TiledMerkleTree.from_leaves(leaves, store).populate()
            result = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    self.READER,
                    str(ROOT),
                    directory,
                    "21",
                    "17",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            observed = json.loads(result.stdout)
            self.assertEqual(observed["root"], full.root_hex())
            self.assertEqual(
                observed["proof"], [node.hex() for node in full.inclusion_proof(17)]
            )
            self.assertEqual(observed["leaf"], full.leaf_hash_hex(17))
            self.assertGreater(observed["tiles"], 0)


if __name__ == "__main__":
    unittest.main()
