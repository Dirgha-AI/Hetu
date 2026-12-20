# Epoch Merkle proofs (RFC 6962)

Hetu commits to each epoch's ordered verdicts with an RFC 6962 Merkle tree.
This document covers the proof surface: hashing, inclusion proofs,
consistency proofs, the Python API, the offline CLI and the test vectors.

## Hashing and tree shape

```
leaf hash  = SHA256(0x00 || leaf_bytes)
node hash  = SHA256(0x01 || left || right)
empty tree = SHA256(b"")
```

The tree splits at `k`, the largest power of two strictly below `n`, as
required by RFC 6962 section 2.1. An unbalanced tree therefore hashes the
same way in every implementation. Epoch leaves are the canonical (RFC 8785)
JSON bytes of the epoch's verdict entries, so the epoch head's `root_hex`
matches `MerkleTree.from_leaves(leaves).root_hex()`.

## Proof formats

* **Inclusion proof** for `index` in a tree of `size` leaves is the list of
  sibling hashes from leaf to root (`PATH(index, D[size])`). The verifier
  starts from `SHA256(0x00 || leaf)` and combines each proof node with
  `SHA256(0x01 || left || right)`, using the same split rule. A single-leaf
  tree has an empty proof.
* **Consistency proof** between tree sizes `m <= n` is the canonical RFC 6962
  `PROOF(m, D[n]) = SUBPROOF(m, D[n], true)` list. When `m` is a power of two
  the known first root is omitted from the list, and `verify_consistency`
  re-inserts it before running the RFC 6962 bitwise consistency algorithm.
  Both the reconstructed first root and second root must match the supplied
  pair. Equal sizes require an empty proof and identical roots; the empty
  tree (`m = 0`) requires an empty proof and the empty-tree root.

Malformed proofs (wrong element length, non-bytes, wrong length for the
stated tree size, malformed root hex) raise `ProofError`; an index outside
the tree or an impossible prefix relation raises `MerkleIndexError`; a
structurally valid proof that reconstructs a different root returns `False`.

## Python API

`ledger.merkle` (also re-exported from `ledger`) exposes:

```python
from ledger import (
    EMPTY_ROOT_HEX,
    MerkleTree,
    MerkleError,
    MerkleIndexError,
    ProofError,
    consistency_proof,
    inclusion_proof,
    verify_consistency,
    verify_inclusion,
)

tree = MerkleTree.from_leaves([b"a", b"b", b"c"])
root = tree.root_hex()
proof = tree.inclusion_proof(1)
assert verify_inclusion(b"b", 1, tree.tree_size, proof, root)

proof = tree.consistency_proof(2)
first_root = MerkleTree.from_leaves([b"a", b"b"]).root_hex()
assert verify_consistency(2, 3, proof, first_root, root)
```

The tree caches subtree hashes while building, so proof generation is
O(log n) hashes after an O(n) build and verification is O(log n) hashes.

## Offline CLI

```bash
# leaves.json is a JSON array of hex-encoded leaf byte strings
python3 -m ledger.merkle root --leaves leaves.json
python3 -m ledger.merkle inclusion --leaves leaves.json --index 5 > inclusion.json
python3 -m ledger.merkle consistency --leaves leaves.json --first-size 2 > consistency.json
python3 -m ledger.merkle verify --bundle inclusion.json --root <expected_root_hex>
python3 -m ledger.merkle verify --bundle consistency.json \
    --first-root <old_root_hex> --second-root <new_root_hex>
```

Proof bundles are JSON objects:

* inclusion: `{"kind": "inclusion", "tree_size", "index", "leaf_hex",
  "root_hex", "proof": [hex, ...]}`
* consistency: `{"kind": "consistency", "first_size", "second_size",
  "first_root_hex", "second_root_hex", "proof": [hex, ...]}`

`verify` uses the bundle's roots when no pin is supplied; pass `--root` or
`--first-root`/`--second-root` to pin the expected roots from a signed epoch
head. Exit codes: `0` built/verified, `2` unreadable or malformed input,
`3` proof refused.

## Test vectors and 10k-leaf benchmark

`tests/test_merkle_rfc6962.py` checks the standard RFC 6962 SHA-256 tree
vectors over the eight sample leaves (empty, `00`, `10`, `2021`, `3031`,
`40414243`, `5051525354555657`, `606162636465666768696a6b6c6d6e6f`): leaf
hashes, roots for sizes 1..8, inclusion paths and canonical consistency
proofs (including the power-of-two omission cases `2 -> 4` and `4 -> 8`).
It also tests tampered/malformed proofs, wrong tree sizes, malformed roots,
and the CLI round-trip.

The same module includes a 10,000-leaf test that builds the tree, verifies
inclusion proofs at indices `0, 1, 4095, 4096, 5000, 9999` and consistency
proofs for `m in {1, 2, 4096, 5000, 9999}`, with a 5-second budget. A
recorded run on the 2-core test host (2026-12-19) took ~0.15 s to build and
root the 10k-leaf tree, ~0.0003 s for the six inclusion proofs plus
verification, and ~0.18 s for the five consistency proofs plus prefix roots
and verification (~0.32 s total).
