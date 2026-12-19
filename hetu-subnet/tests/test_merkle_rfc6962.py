#!/usr/bin/env python3
"""RFC 6962 Merkle proof vectors, malformed-proof rejection and 10k-leaf timing.

The known-answer vectors below are the standard RFC 6962 SHA-256 tree over
the eight-byte-leaf sample sequence: leaf hashes, roots for sizes 1..8,
inclusion paths and canonical consistency proofs. They are independent of
``ledger.merkle`` and catch deviations in the split rule, domain separation,
inclusion path order, and consistency-proof node omission.
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ledger import merkle as merkle_mod  # noqa: E402
from ledger.merkle import (  # noqa: E402
    EMPTY_ROOT_HEX,
    MerkleIndexError,
    MerkleTree,
    ProofError,
    inclusion_proof,
    verify_consistency,
    verify_inclusion,
)

LEAVES_HEX = [
    "",
    "00",
    "10",
    "2021",
    "3031",
    "40414243",
    "5051525354555657",
    "606162636465666768696a6b6c6d6e6f",
]
LEAVES = [bytes.fromhex(value) for value in LEAVES_HEX]
LEAF_HASHES = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
    "0298d122906dcfc10892cb53a73992fc5b9f493ea4c9badb27b791b4127a7fe7",
    "07506a85fd9dd2f120eb694f86011e5bb4662e5c415a62917033d4a9624487e7",
    "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
    "4271a26be0d8a84f0bd54c8c302e7cb3a3b5d1fa6780a40bcce2873477dab658",
    "b08693ec2e721597130641e8211e7eedccb4c26413963eee6c1e2ed16ffb1a5f",
    "46f6ffadd3d06a09ff3c5860d2755c8b9819db7df44251788c7d8e3180de8eb1",
]
ROOTS = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]
INCLUSION_VECTORS = [
    (1, 0, []),
    (2, 0, ["96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"]),
    (2, 1, ["6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"]),
    (3, 2, ["fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125"]),
    (
        5,
        1,
        [
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
        ],
    ),
    (
        8,
        0,
        [
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
        ],
    ),
    (
        8,
        5,
        [
            "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
            "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
            "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        ],
    ),
]
CONSISTENCY_VECTORS = [
    (1, 1, []),
    (
        1,
        2,
        ["96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"],
    ),
    (
        1,
        8,
        [
            "96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
        ],
    ),
    (
        2,
        4,
        ["5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e"],
    ),
    (
        2,
        5,
        [
            "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
            "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
        ],
    ),
    (
        4,
        8,
        ["6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4"],
    ),
    (
        6,
        8,
        [
            "0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a",
            "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
            "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        ],
    ),
]


class TestRFC6962Vectors(unittest.TestCase):
    def test_empty_tree_root(self):
        self.assertEqual(EMPTY_ROOT_HEX, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(MerkleTree.from_leaves([]).root_hex(), EMPTY_ROOT_HEX)

    def test_leaf_hashes_match_vectors(self):
        tree = MerkleTree.from_leaves(LEAVES)
        for index, expected in enumerate(LEAF_HASHES):
            with self.subTest(index=index):
                self.assertEqual(tree.leaf_hash_hex(index), expected)

    def test_roots_match_vectors_for_sizes_one_to_eight(self):
        for size in range(1, 9):
            with self.subTest(size=size):
                tree = MerkleTree.from_leaves(LEAVES[:size])
                self.assertEqual(tree.root_hex(), ROOTS[size - 1])

    def test_inclusion_proofs_match_vectors(self):
        for size, index, expected in INCLUSION_VECTORS:
            with self.subTest(size=size, index=index):
                tree = MerkleTree.from_leaves(LEAVES[:size])
                proof = tree.inclusion_proof(index)
                self.assertEqual([node.hex() for node in proof], expected)
                self.assertEqual(inclusion_proof(tree, index), proof)
                self.assertTrue(
                    verify_inclusion(LEAVES[index], index, size, proof, ROOTS[size - 1])
                )

    def test_consistency_proofs_match_vectors(self):
        for m, n, expected in CONSISTENCY_VECTORS:
            with self.subTest(m=m, n=n):
                tree = MerkleTree.from_leaves(LEAVES[:n])
                proof = tree.consistency_proof(m)
                self.assertEqual([node.hex() for node in proof], expected)
                self.assertEqual(merkle_mod.consistency_proof(tree, m), proof)
                self.assertTrue(
                    verify_consistency(m, n, proof, ROOTS[m - 1], ROOTS[n - 1])
                )


class TestProofRejection(unittest.TestCase):
    def test_inclusion_rejects_tampered_elements_leaf_and_root(self):
        for size, index, expected in INCLUSION_VECTORS:
            if not expected:
                continue
            with self.subTest(size=size, index=index):
                tree = MerkleTree.from_leaves(LEAVES[:size])
                proof = tree.inclusion_proof(index)
                root = ROOTS[size - 1]
                for position in range(len(proof)):
                    broken = list(proof)
                    broken[position] = bytes([broken[position][0] ^ 0x01]) + broken[position][1:]
                    self.assertFalse(verify_inclusion(LEAVES[index], index, size, broken, root))
                self.assertFalse(verify_inclusion(LEAVES[index] + b"!", index, size, proof, root))
                self.assertFalse(verify_inclusion(LEAVES[index], index, size, proof, "00" * 32))

    def test_inclusion_rejects_malformed_proofs_and_wrong_sizes(self):
        tree = MerkleTree.from_leaves(LEAVES)
        proof = tree.inclusion_proof(5)
        root = tree.root_hex()
        with self.assertRaises(ProofError):
            verify_inclusion(LEAVES[5], 5, 8, proof[:-1], root)
        with self.assertRaises(ProofError):
            verify_inclusion(LEAVES[5], 5, 8, proof + [proof[0]], root)
        with self.assertRaises(ProofError):
            verify_inclusion(LEAVES[5], 5, 8, [b"\x00" * 31], root)
        with self.assertRaises(ProofError):
            verify_inclusion(LEAVES[5], 5, 8, ["not-bytes"], root)
        with self.assertRaises(ProofError):
            verify_inclusion("not-bytes", 5, 8, proof, root)
        with self.assertRaises(ProofError):
            verify_inclusion(LEAVES[5], 5, 8, proof, "not-a-root")
        with self.assertRaises(MerkleIndexError):
            verify_inclusion(LEAVES[5], 8, 8, proof, root)
        with self.assertRaises(MerkleIndexError):
            verify_inclusion(LEAVES[5], -1, 8, proof, root)
        # Wrong tree sizes must not verify against that size's own root.
        self.assertFalse(verify_inclusion(LEAVES[5], 5, 7, proof, ROOTS[6]))
        self.assertFalse(verify_inclusion(LEAVES[5], 5, 8, proof, ROOTS[6]))
        # A shorter tree needs fewer path nodes, so the extra node is malformed.
        with self.assertRaises(ProofError):
            verify_inclusion(LEAVES[0], 0, 3, tree.inclusion_proof(0), ROOTS[2])

    def test_consistency_rejects_tampered_elements_and_roots(self):
        for m, n, expected in CONSISTENCY_VECTORS:
            if not expected:
                continue
            with self.subTest(m=m, n=n):
                tree = MerkleTree.from_leaves(LEAVES[:n])
                proof = tree.consistency_proof(m)
                first_root, second_root = ROOTS[m - 1], ROOTS[n - 1]
                for position in range(len(proof)):
                    broken = list(proof)
                    broken[position] = bytes([broken[position][0] ^ 0x80]) + broken[position][1:]
                    self.assertFalse(verify_consistency(m, n, broken, first_root, second_root))
                self.assertFalse(verify_consistency(m, n, proof, "00" * 32, second_root))
                self.assertFalse(verify_consistency(m, n, proof, first_root, "00" * 32))

    def test_consistency_rejects_malformed_proofs_and_wrong_sizes(self):
        proof = MerkleTree.from_leaves(LEAVES).consistency_proof(6)
        first_root, second_root = ROOTS[5], ROOTS[7]
        self.assertTrue(verify_consistency(6, 8, proof, first_root, second_root))
        with self.assertRaises(ProofError):
            verify_consistency(6, 8, proof[:-1], first_root, second_root)
        with self.assertRaises(ProofError):
            verify_consistency(6, 8, proof + [proof[0]], first_root, second_root)
        with self.assertRaises(ProofError):
            verify_consistency(6, 8, [b"\x00" * 31], first_root, second_root)
        with self.assertRaises(ProofError):
            verify_consistency(6, 8, ["not-bytes"], first_root, second_root)
        with self.assertRaises(ProofError):
            verify_consistency(6, 8, proof, "not-a-root", second_root)
        with self.assertRaises(MerkleIndexError):
            verify_consistency(9, 8, proof, first_root, second_root)
        with self.assertRaises(MerkleIndexError):
            verify_consistency(-1, 8, proof, first_root, second_root)
        # Wrong prefix size: either the proof shape no longer fits or the
        # reconstructed root disagrees; neither may verify.
        with self.assertRaises(ProofError):
            verify_consistency(5, 8, proof, ROOTS[4], second_root)
        proof_3_8 = MerkleTree.from_leaves(LEAVES).consistency_proof(3)
        self.assertFalse(verify_consistency(5, 8, proof_3_8, ROOTS[2], second_root))
        self.assertFalse(verify_consistency(6, 8, proof, first_root, ROOTS[6]))

    def test_consistency_edge_sizes(self):
        root4 = ROOTS[3]
        self.assertTrue(verify_consistency(4, 4, [], root4, root4))
        self.assertFalse(verify_consistency(4, 4, [], root4, "00" * 32))
        with self.assertRaises(ProofError):
            verify_consistency(4, 4, [b"\x00" * 32], root4, root4)
        self.assertTrue(verify_consistency(0, 8, [], EMPTY_ROOT_HEX, ROOTS[7]))
        self.assertFalse(verify_consistency(0, 8, [], "00" * 32, ROOTS[7]))
        with self.assertRaises(ProofError):
            verify_consistency(0, 8, [b"\x00" * 32], EMPTY_ROOT_HEX, ROOTS[7])
        with self.assertRaises(ProofError):
            verify_consistency(1, 8, [], ROOTS[0], ROOTS[7])

    def test_tree_proof_generation_bounds(self):
        tree = MerkleTree.from_leaves(LEAVES)
        with self.assertRaises(MerkleIndexError):
            tree.inclusion_proof(-1)
        with self.assertRaises(MerkleIndexError):
            tree.inclusion_proof(8)
        with self.assertRaises(MerkleIndexError):
            tree.leaf_hash_hex(8)
        with self.assertRaises(MerkleIndexError):
            tree.consistency_proof(0)
        with self.assertRaises(MerkleIndexError):
            tree.consistency_proof(9)
        self.assertEqual(tree.consistency_proof(8), [])


class TestMerkleCLI(unittest.TestCase):
    def _leaves_file(self, directory: Path) -> Path:
        path = directory / "leaves.json"
        path.write_text(json.dumps(LEAVES_HEX), encoding="utf-8")
        return path

    def _run(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = merkle_mod.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_root_inclusion_and_verify_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            leaves = self._leaves_file(directory)
            code, out, _ = self._run(["root", "--leaves", str(leaves)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out), {"tree_size": 8, "root_hex": ROOTS[7]})

            code, out, _ = self._run(["inclusion", "--leaves", str(leaves), "--index", "5"])
            self.assertEqual(code, 0)
            bundle = json.loads(out)
            self.assertEqual(bundle["kind"], "inclusion")
            self.assertEqual(bundle["tree_size"], 8)
            self.assertEqual(bundle["index"], 5)
            self.assertEqual(bundle["leaf_hex"], LEAVES_HEX[5])
            self.assertEqual(bundle["root_hex"], ROOTS[7])
            self.assertEqual(bundle["proof"], INCLUSION_VECTORS[-1][2])

            bundle_path = directory / "inclusion.json"
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
            code, out, _ = self._run(
                ["verify", "--bundle", str(bundle_path), "--root", ROOTS[7]]
            )
            self.assertEqual(code, 0)
            self.assertIn("proof verified", out)

            code, _, err = self._run(
                ["verify", "--bundle", str(bundle_path), "--root", "00" * 32]
            )
            self.assertEqual(code, 3)
            self.assertIn("proof refused", err)

            bundle["proof"][0] = "00" * 32
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
            code, _, err = self._run(["verify", "--bundle", str(bundle_path)])
            self.assertEqual(code, 3)
            self.assertIn("proof refused", err)

    def test_consistency_bundle_and_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            leaves = self._leaves_file(directory)
            code, out, _ = self._run(
                ["consistency", "--leaves", str(leaves), "--first-size", "6"]
            )
            self.assertEqual(code, 0)
            bundle = json.loads(out)
            self.assertEqual(bundle["kind"], "consistency")
            self.assertEqual(bundle["first_size"], 6)
            self.assertEqual(bundle["second_size"], 8)
            self.assertEqual(bundle["first_root_hex"], ROOTS[5])
            self.assertEqual(bundle["second_root_hex"], ROOTS[7])
            self.assertEqual(bundle["proof"], CONSISTENCY_VECTORS[-1][2])

            bundle_path = directory / "consistency.json"
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
            code, out, _ = self._run(
                [
                    "verify",
                    "--bundle",
                    str(bundle_path),
                    "--first-root",
                    ROOTS[5],
                    "--second-root",
                    ROOTS[7],
                ]
            )
            self.assertEqual(code, 0)
            self.assertIn("proof verified", out)

            bundle["proof"] = bundle["proof"][:-1]
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
            code, _, err = self._run(["verify", "--bundle", str(bundle_path)])
            self.assertEqual(code, 3)
            self.assertIn("proof refused", err)

    def test_malformed_inputs_exit_two_or_three(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            bad_json = directory / "bad.json"
            bad_json.write_text("{", encoding="utf-8")
            code, _, err = self._run(["root", "--leaves", str(bad_json)])
            self.assertEqual(code, 2)
            self.assertIn("cannot read input", err)

            leaves = self._leaves_file(directory)
            code, _, err = self._run(["inclusion", "--leaves", str(leaves), "--index", "8"])
            self.assertEqual(code, 3)
            self.assertIn("proof refused", err)

            bad_bundle = directory / "bad-bundle.json"
            bad_bundle.write_text(json.dumps({"kind": "inclusion", "proof": ["zz"]}), encoding="utf-8")
            code, _, err = self._run(["verify", "--bundle", str(bad_bundle)])
            self.assertEqual(code, 3)
            self.assertIn("proof refused", err)


class TestTenThousandLeaves(unittest.TestCase):
    def test_ten_thousand_leaf_tree_proofs_verify_quickly(self):
        leaves = [("leaf-%d" % index).encode() for index in range(10_000)]
        start = time.perf_counter()
        tree = MerkleTree.from_leaves(leaves)
        root = tree.root_hex()
        self.assertEqual(tree.tree_size, 10_000)

        for index in (0, 1, 4095, 4096, 5000, 9999):
            proof = tree.inclusion_proof(index)
            self.assertTrue(verify_inclusion(leaves[index], index, 10_000, proof, root))
            self.assertFalse(verify_inclusion(leaves[index] + b"!", index, 10_000, proof, root))

        for m in (1, 2, 4096, 5000, 9999):
            proof = tree.consistency_proof(m)
            first_root = MerkleTree.from_leaves(leaves[:m]).root_hex()
            self.assertTrue(verify_consistency(m, 10_000, proof, first_root, root))

        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 5.0, "10k-leaf proof build/verify took %.3fs" % elapsed)


if __name__ == "__main__":
    unittest.main()
