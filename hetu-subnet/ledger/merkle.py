#!/usr/bin/env python3
"""RFC 6962-style Merkle tree over the epoch's verdicts.

The leaf and node preimages are domain-separated exactly as in the
Certificate Transparency specification (RFC 6962 section 2.1), so a root
computed here can be cross-checked by any independent implementation:

    leaf hash  = SHA256(0x00 || leaf_bytes)
    node hash  = SHA256(0x01 || left || right)
    empty tree = SHA256(b"")

The tree is split at the largest power of two strictly below ``n`` (the
RFC 6962 ``k`` rule), not at ``n // 2``, so unbalanced trees hash the same
way in every implementation. An empty tree has the root ``SHA256(b"")``,
which keeps a zero-verdict epoch auditable instead of special-cased.

Consistency proofs follow the RFC 6962 ``SUBPROOF`` recursion with the
subtree hash always emitted at the base case, so ``verify_consistency``
re-derives both roots and compares them against the supplied pair instead of
trusting the first root.
"""

from __future__ import annotations

import hashlib
from typing import Sequence

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


class MerkleError(ValueError):
    """Base class for Merkle-tree failures."""


class MerkleIndexError(MerkleError):
    """An index is outside the tree, or a proof shape does not fit the size."""


class ProofError(MerkleError):
    """A proof is structurally malformed (length, hex or element size)."""


def _leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + data).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def _split_index(n: int) -> int:
    """Largest power of two strictly below ``n`` (RFC 6962 splits)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _mth(leaves: Sequence[bytes]) -> bytes:
    """Merkle tree hash of a leaf range in the RFC 6962 recursive form."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return _leaf_hash(leaves[0])
    k = _split_index(len(leaves))
    return _node_hash(_mth(leaves[:k]), _mth(leaves[k:]))


class MerkleTree:
    """An immutable RFC 6962 tree over ordered leaf bytes."""

    def __init__(self, leaves: Sequence[bytes]) -> None:
        self._leaves = list(leaves)
        self._hashes = [_leaf_hash(leaf) for leaf in self._leaves]

    @classmethod
    def from_leaves(cls, leaves: Sequence[bytes]) -> "MerkleTree":
        return cls(leaves)

    @property
    def tree_size(self) -> int:
        return len(self._leaves)

    def root(self) -> bytes:
        return _mth(self._leaves)

    def root_hex(self) -> str:
        return self.root().hex()

    def leaf_hash_hex(self, index: int) -> str:
        if index < 0 or index >= len(self._hashes):
            raise MerkleIndexError(
                "leaf index %d out of range for tree size %d" % (index, len(self._hashes))
            )
        return self._hashes[index].hex()

    def inclusion_proof(self, index: int) -> list[bytes]:
        """Audit path for ``index``: sibling hashes from leaf to root."""
        if index < 0 or index >= len(self._leaves):
            raise MerkleIndexError(
                "leaf index %d out of range for tree size %d" % (index, len(self._leaves))
            )
        return self._path(self._leaves, index)

    def consistency_proof(self, m: int) -> list[bytes]:
        """Consistency proof between the tree of size ``m`` and this tree."""
        n = len(self._leaves)
        if m < 1 or m > n:
            raise MerkleIndexError(
                "consistency target %d outside 1..%d" % (m, n)
            )
        if m == n:
            return []
        return self._subproof(m, n, self._leaves)

    def _path(self, leaves: list[bytes], index: int) -> list[bytes]:
        if len(leaves) == 1:
            return []
        k = _split_index(len(leaves))
        if index < k:
            return self._path(leaves[:k], index) + [_mth(leaves[k:])]
        return self._path(leaves[k:], index - k) + [_mth(leaves[:k])]

    def _subproof(self, m: int, n: int, leaves: list[bytes]) -> list[bytes]:
        if m == n:
            return [_mth(leaves)]
        k = _split_index(n)
        if m <= k:
            return self._subproof(m, k, leaves[:k]) + [_mth(leaves[k:])]
        return self._subproof(m - k, n - k, leaves[k:]) + [_mth(leaves[:k])]


def verify_inclusion(
    leaf: bytes,
    index: int,
    size: int,
    proof: Sequence[bytes],
    root_hex: str,
) -> bool:
    """Verify ``leaf`` is the ``index``-th of ``size`` leaves under ``root_hex``.

    Returns ``False`` when the proof reconstructs a different root. Raises
    ``MerkleIndexError`` for an out-of-range index and ``ProofError`` when the
    proof's shape cannot be right for ``size`` — those are malformations, not
    evidence of forgery.
    """
    if index < 0 or index >= size:
        raise MerkleIndexError(
            "leaf index %d out of range for tree size %d" % (index, size)
        )
    proof = _proof_bytes(proof)
    nodes = iter(proof)
    consumed = [0]

    def walk(index: int, size: int) -> bytes:
        if size == 1:
            return _leaf_hash(leaf)
        k = _split_index(size)
        if index < k:
            left = walk(index, k)
            right = _take(nodes, consumed, len(proof))
            return _node_hash(left, right)
        right = walk(index - k, size - k)
        left = _take(nodes, consumed, len(proof))
        return _node_hash(left, right)

    computed = walk(index, size)
    if consumed[0] != len(proof):
        raise ProofError(
            "proof has %d elements, expected %d" % (len(proof), consumed[0])
        )
    return computed.hex() == root_hex


def _take(nodes, consumed: list[int], total: int) -> bytes:
    try:
        element = next(nodes)
    except StopIteration:
        raise ProofError(
            "proof has %d elements, needs more to reach the root" % total
        ) from None
    consumed[0] += 1
    return element


def _proof_bytes(proof: Sequence[bytes]) -> list[bytes]:
    out = []
    for element in proof:
        if not isinstance(element, (bytes, bytearray)):
            raise ProofError("proof elements must be bytes, got %s" % type(element).__name__)
        if len(element) != hashlib.sha256().digest_size:
            raise ProofError("proof elements must be digest-sized, got %d" % len(element))
        out.append(bytes(element))
    return out


EMPTY_ROOT_HEX = hashlib.sha256(b"").hexdigest()


def consistency_proof(tree: MerkleTree, m: int) -> list[bytes]:
    """Module-level form of ``MerkleTree.consistency_proof``."""
    return tree.consistency_proof(m)


def verify_consistency(
    m: int,
    n: int,
    proof: Sequence[bytes],
    first_root_hex: str,
    second_root_hex: str,
) -> bool:
    """Verify a consistency proof between tree sizes ``m`` and ``n`` (``m <= n``).

    Returns ``False`` when the proof reconstructs different roots. Raises
    ``MerkleIndexError`` when ``m``/``n`` cannot describe a prefix relation and
    ``ProofError`` when the proof cannot have the right shape.
    """
    if m < 0 or n < 0:
        raise MerkleIndexError("tree sizes must be non-negative, got %d and %d" % (m, n))
    if m > n:
        raise MerkleIndexError("first tree size %d exceeds second %d" % (m, n))
    proof = _proof_bytes(proof)
    if m == n:
        if proof:
            raise ProofError("a proof between equal sizes must be empty")
        return first_root_hex == second_root_hex
    if m == 0:
        if proof:
            raise ProofError("a proof from the empty tree must be empty")
        return first_root_hex == EMPTY_ROOT_HEX
    nodes = iter(proof)
    consumed = [0]

    def walk(first: int, second: int) -> tuple[bytes, bytes]:
        if first == second:
            node = _take(nodes, consumed, len(proof))
            return node, node
        k = _split_index(second)
        if first <= k:
            frontier, subtree = walk(first, k)
            right = _take(nodes, consumed, len(proof))
            return frontier, _node_hash(subtree, right)
        first_right, subtree_right = walk(first - k, second - k)
        left = _take(nodes, consumed, len(proof))
        return _node_hash(left, first_right), _node_hash(left, subtree_right)

    first_root, second_root = walk(m, n)
    if consumed[0] != len(proof):
        raise ProofError(
            "proof has %d elements, expected %d" % (len(proof), consumed[0])
        )
    return first_root.hex() == first_root_hex and second_root.hex() == second_root_hex
