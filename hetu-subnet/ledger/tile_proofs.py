#!/usr/bin/env python3
"""Proofs over an epoch tree that read tiles instead of every leaf.

``TiledMerkleTree`` is the tile-backed sibling of ``ledger.merkle.MerkleTree``:
it mirrors the RFC 6962 recursion exactly, but wherever ``MerkleTree`` would
need the hash of a whole subtree it looks for that subtree's tile first and
only computes from leaves when the caller supplied them.

Two properties are non-negotiable and are covered by tests:

* equivalence - for the same leaves, the root, inclusion proof and
  consistency proof produced from tiles are byte-identical to the ones
  produced from the full leaf set. The recursion is shared, so there is no
  second tree shape that could drift;
* fail-closed - a tile that is absent and has no leaf fallback raises
  ``TileMissingError`` rather than yielding a short proof, and a tile whose
  file is corrupt raises ``TileCorruptError`` even when leaves are available,
  because corruption is evidence that must surface, not be papered over.

Callers that know how much of the tree has been persisted pass ``coverage``:
a missing tile inside that prefix is an error even when leaves are available,
because the tile should have been there. Leaves may stand in only for ranges
past the prefix, and every such range is appended to ``fallback_ranges`` so a
caller can report that the answer was partly leaf-derived.

The store and the leaf source are both injected; nothing here opens a network
connection or picks a default directory.
"""

from __future__ import annotations

from typing import Sequence

from ledger.merkle import (
    EMPTY_ROOT,
    EMPTY_ROOT_HEX,
    MerkleIndexError,
    leaf_hash,
    merkle_hash,
    node_hash,
    split_index,
)
from ledger.tiles import (
    TileError,
    TileMissingError,
    TileRangeError,
    TileRef,
    TileStore,
    compact_range,
    tile_location,
)


class TileProofError(TileError):
    """A proof cannot be built from the inputs the caller supplied."""


class TiledMerkleTree:
    """An RFC 6962 tree view backed by a tile store.

    ``leaves`` may be omitted entirely; then every hash must come from the
    store and a gap fails closed. When leaves are supplied they are the
    fallback for tiles that are not on disk, and ``populate`` writes the tiles
    this tree needs.

    ``coverage`` is the number of leaves the store is expected to cover. The
    default of zero asserts nothing, which keeps a bare ``from_leaves`` view
    lenient; a caller that owns the store passes the populated prefix so a
    missing tile inside it is an error instead of a fallback.
    """

    def __init__(
        self,
        tree_size: int,
        store: TileStore | None = None,
        leaves: Sequence[bytes] | None = None,
        *,
        fallback_to_leaves: bool = True,
        coverage: int = 0,
    ) -> None:
        if not isinstance(tree_size, int) or isinstance(tree_size, bool) or tree_size < 0:
            raise TileProofError("tree_size must be a non-negative integer, got %r" % (tree_size,))
        if not isinstance(coverage, int) or isinstance(coverage, bool) or not 0 <= coverage <= tree_size:
            raise TileProofError(
                "coverage must be an integer in 0..%d, got %r" % (tree_size, coverage)
            )
        self._tree_size = tree_size
        self._store = store
        self._leaves = list(leaves) if leaves is not None else None
        if self._leaves is not None and len(self._leaves) != tree_size:
            raise TileProofError(
                "leaf count %d does not match tree_size %d" % (len(self._leaves), tree_size)
            )
        if self._leaves is None and store is None:
            raise TileProofError("a tiled tree needs either leaves or a tile store")
        self._fallback = fallback_to_leaves
        self._coverage = coverage
        self._fallback_ranges: list[tuple[int, int]] = []

    @classmethod
    def from_leaves(
        cls,
        leaves: Sequence[bytes],
        store: TileStore | None = None,
        *,
        fallback_to_leaves: bool = True,
        coverage: int = 0,
    ) -> "TiledMerkleTree":
        return cls(
            len(leaves),
            store=store,
            leaves=leaves,
            fallback_to_leaves=fallback_to_leaves,
            coverage=coverage,
        )

    @property
    def coverage(self) -> int:
        return self._coverage

    @property
    def fallback_ranges(self) -> list[tuple[int, int]]:
        """Leaf ranges served from leaves, ascending and de-duplicated."""
        return sorted(set(self._fallback_ranges))

    @property
    def tree_size(self) -> int:
        return self._tree_size

    @property
    def store(self) -> TileStore | None:
        return self._store

    def populate(self, *, verify_existing: bool = True, required_prefix: int = 0) -> int:
        """Write every missing aligned subtree tile; returns how many it wrote.

        Tiles are built bottom-up from the leaf hashes, so an epoch of ``n``
        leaves costs ``O(n)`` hashing and at most ``2n`` small files, never a
        second pass over the verdict bytes.

        Running it twice writes nothing the second time, and an interrupted
        run resumes: tiles already on disk are left alone because each write
        is an atomic rename. With ``verify_existing`` an existing tile is
        decoded and compared with the hash the leaves imply, so a store reused
        for another log or edited in place raises instead of being overwritten.

        ``required_prefix`` is the part of the tree the caller says is already
        covered. A tile missing inside it raises ``TileMissingError`` rather
        than being written back, which is what keeps a deletion visible to a
        verification run.
        """
        if self._leaves is None:
            raise TileProofError("populate needs the leaves; this view is tile-only")
        if self._store is None:
            raise TileProofError("populate needs a tile store")
        if not isinstance(required_prefix, int) or isinstance(required_prefix, bool):
            raise TileProofError("required_prefix must be an integer, got %r" % (required_prefix,))
        if not 0 <= required_prefix <= self._tree_size:
            raise TileProofError(
                "required_prefix %r is outside tree size %d" % (required_prefix, self._tree_size)
            )
        if not self._tree_size:
            return 0
        written = 0
        layer = [leaf_hash(leaf) for leaf in self._leaves]
        level = 0
        while layer:
            for index, digest in enumerate(layer):
                if self._store.has(level, index):
                    if verify_existing:
                        existing = self._store.get(level, index)
                        if existing != digest:
                            raise TileProofError(
                                "tile level=%d index=%d holds %s but the leaves fold to %s"
                                % (level, index, existing.hex(), digest.hex())
                            )
                    continue
                if (index + 1) << level <= required_prefix:
                    raise TileMissingError(
                        "tile level=%d index=%d is missing inside the populated prefix 0..%d"
                        % (level, index, required_prefix)
                    )
                self._store.put(level, index, digest)
                written += 1
            level += 1
            layer = [
                node_hash(layer[2 * index], layer[2 * index + 1])
                for index in range(len(layer) // 2)
            ]
        return written

    def store_range(self, lo: int, hi: int) -> TileRef:
        """Persist one compact range as a tile and return where it was written.

        The range must be an aligned power-of-two subtree - a compact range
        with a single block - because only those have one hash to store.
        """
        if self._store is None:
            raise TileProofError("store_range needs a tile store")
        if self._leaves is None:
            raise TileProofError("store_range needs the leaves; this view is tile-only")
        ref = tile_location(lo, hi)
        if ref.stop > self._tree_size:
            raise TileRangeError(
                "tile range [%d,%d) ends past tree size %d" % (lo, hi, self._tree_size)
            )
        self._store.put(ref.level, ref.index, merkle_hash(self._leaves[lo:hi]))
        return ref

    def compact_ranges(self) -> list[TileRef]:
        """The tiles that fold into this tree's root, left to right."""
        return compact_range(0, self._tree_size)

    def root(self) -> bytes:
        if not self._tree_size:
            return EMPTY_ROOT
        return self._hash_range(0, self._tree_size)

    def root_hex(self) -> str:
        if not self._tree_size:
            return EMPTY_ROOT_HEX
        return self.root().hex()

    def leaf_hash_hex(self, index: int) -> str:
        self._check_index(index, self._tree_size)
        return self._leaf_digest(index).hex()

    def inclusion_proof(self, index: int) -> list[bytes]:
        """Audit path for ``index``, identical to ``MerkleTree.inclusion_proof``."""
        self._check_index(index, self._tree_size)
        return self._path(0, self._tree_size, index)

    def consistency_proof(self, m: int) -> list[bytes]:
        """Consistency proof between size ``m`` and this tree, RFC 6962 shape."""
        n = self._tree_size
        if m < 1 or m > n:
            raise MerkleIndexError("consistency target %d outside 1..%d" % (m, n))
        if m == n:
            return []
        return self._subproof(m, 0, n, True)

    def hash_range(self, lo: int, hi: int) -> bytes:
        """The RFC 6962 tree hash of ``[lo, hi)``, served from tiles if possible."""
        if lo < 0 or hi > self._tree_size or hi <= lo:
            raise TileRangeError(
                "range [%d,%d) is outside tree size %d" % (lo, hi, self._tree_size)
            )
        return self._hash_range(lo, hi)

    # -- recursion ---------------------------------------------------------

    def _path(self, lo: int, hi: int, index: int) -> list[bytes]:
        if hi - lo == 1:
            return []
        mid = lo + split_index(hi - lo)
        if index < mid:
            return self._path(lo, mid, index) + [self._hash_range(mid, hi)]
        return self._path(mid, hi, index) + [self._hash_range(lo, mid)]

    def _subproof(self, m: int, lo: int, hi: int, complete: bool) -> list[bytes]:
        size = hi - lo
        if m == size:
            if complete:
                return []
            return [self._hash_range(lo, hi)]
        mid = lo + split_index(size)
        if m <= mid - lo:
            return self._subproof(m, lo, mid, complete) + [self._hash_range(mid, hi)]
        return self._subproof(m - (mid - lo), mid, hi, False) + [self._hash_range(lo, mid)]

    def _hash_range(self, lo: int, hi: int) -> bytes:
        size = hi - lo
        if size & (size - 1) == 0 and lo % size == 0:
            return self._tile_or_leaves(lo, hi)
        mid = lo + split_index(size)
        return node_hash(self._hash_range(lo, mid), self._hash_range(mid, hi))

    def _tile_or_leaves(self, lo: int, hi: int) -> bytes:
        ref = tile_location(lo, hi)
        if self._store is not None:
            digest = self._store.try_get(ref.level, ref.index)
            if digest is not None:
                return digest
        if hi <= self._coverage:
            raise TileMissingError(
                "tile level=%d index=%d for range [%d,%d) is missing inside the populated prefix 0..%d"
                % (ref.level, ref.index, lo, hi, self._coverage)
            )
        if self._leaves is not None and self._fallback:
            self._fallback_ranges.append((lo, hi))
            return merkle_hash(self._leaves[lo:hi])
        raise TileMissingError(
            "tile level=%d index=%d for range [%d,%d) is missing and no leaf fallback is enabled"
            % (ref.level, ref.index, lo, hi)
        )

    def _leaf_digest(self, index: int) -> bytes:
        if self._store is not None:
            digest = self._store.try_get(0, index)
            if digest is not None:
                return digest
        if index < self._coverage:
            raise TileMissingError(
                "leaf tile index=%d is missing inside the populated prefix 0..%d"
                % (index, self._coverage)
            )
        if self._leaves is not None:
            self._fallback_ranges.append((index, index + 1))
            return leaf_hash(self._leaves[index])
        raise TileMissingError(
            "leaf tile index=%d is missing and no leaves were supplied" % (index,)
        )

    @staticmethod
    def _check_index(index: int, size: int) -> None:
        if not isinstance(index, int) or isinstance(index, bool) or index < 0 or index >= size:
            raise MerkleIndexError("leaf index %r out of range for tree size %d" % (index, size))
