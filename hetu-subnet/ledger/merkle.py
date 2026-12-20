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

Inclusion proofs follow RFC 6962 ``PATH`` (leaf-to-root sibling hashes).
Consistency proofs follow the canonical RFC 6962 ``PROOF``/``SUBPROOF``
recursion, including the ``b`` flag that omits the first tree's root when the
verifier already knows it. ``verify_consistency`` follows the RFC 6962
bitwise consistency algorithm and re-derives both roots instead of trusting
the supplied pair.

The module also has a small offline CLI (``python3 -m ledger.merkle``) that
builds JSON proof bundles from a JSON array of hex-encoded leaf bytes and
verifies them with optional pinned roots.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
EMPTY_ROOT = hashlib.sha256(b"").digest()
EMPTY_ROOT_HEX = EMPTY_ROOT.hex()


class MerkleError(ValueError):
    """Base class for Merkle-tree failures."""


class MerkleIndexError(MerkleError):
    """An index is outside the tree, or a proof shape does not fit the size."""


class ProofError(MerkleError):
    """A proof is structurally malformed (length, hex or element size)."""


class _InputError(Exception):
    """A CLI input file cannot be read or does not have the expected shape."""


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


def leaf_hash(data: bytes) -> bytes:
    """Public leaf hash, so tile code shares one domain-separated definition."""
    return _leaf_hash(data)


def node_hash(left: bytes, right: bytes) -> bytes:
    """Public interior node hash, so tile code shares one definition."""
    return _node_hash(left, right)


def split_index(size: int) -> int:
    """Public form of the RFC 6962 split: largest power of two below ``size``."""
    return _split_index(size)


def merkle_hash(leaves: Sequence[bytes]) -> bytes:
    """The RFC 6962 tree hash of a leaf sequence, without building a tree."""
    if not leaves:
        return EMPTY_ROOT
    if len(leaves) == 1:
        return _leaf_hash(leaves[0])
    k = _split_index(len(leaves))
    return _node_hash(merkle_hash(leaves[:k]), merkle_hash(leaves[k:]))


def _root_bytes(root_hex: Any, name: str) -> bytes:
    if not isinstance(root_hex, str) or len(root_hex) != 64:
        raise ProofError("%s must be 32 bytes hex, got %r" % (name, root_hex))
    try:
        raw = bytes.fromhex(root_hex)
    except ValueError:
        raise ProofError("%s is not hex: %r" % (name, root_hex)) from None
    if len(raw) != hashlib.sha256().digest_size:
        raise ProofError("%s must be 32 bytes hex, got %d bytes" % (name, len(raw)))
    return raw


class MerkleTree:
    """An immutable RFC 6962 tree over ordered leaf bytes."""

    def __init__(self, leaves: Sequence[bytes]) -> None:
        self._leaves = list(leaves)
        self._hashes = [_leaf_hash(leaf) for leaf in self._leaves]
        self._nodes: dict[tuple[int, int], bytes] = {}
        self._root = self._build(0, len(self._leaves))

    @classmethod
    def from_leaves(cls, leaves: Sequence[bytes]) -> "MerkleTree":
        return cls(leaves)

    def _build(self, lo: int, hi: int) -> bytes:
        size = hi - lo
        if size == 0:
            return EMPTY_ROOT
        if size == 1:
            return self._hashes[lo]
        k = _split_index(size)
        mid = lo + k
        node = _node_hash(self._build(lo, mid), self._build(mid, hi))
        self._nodes[(lo, hi)] = node
        return node

    def _subtree_hash(self, lo: int, hi: int) -> bytes:
        if hi - lo == 1:
            return self._hashes[lo]
        return self._nodes[(lo, hi)]

    @property
    def tree_size(self) -> int:
        return len(self._leaves)

    def root(self) -> bytes:
        return self._root

    def root_hex(self) -> str:
        return self._root.hex()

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
        return self._path(0, len(self._leaves), index)

    def consistency_proof(self, m: int) -> list[bytes]:
        """Canonical RFC 6962 consistency proof between size ``m`` and this tree."""
        n = len(self._leaves)
        if m < 1 or m > n:
            raise MerkleIndexError(
                "consistency target %d outside 1..%d" % (m, n)
            )
        if m == n:
            return []
        return self._subproof(m, 0, n, True)

    def _path(self, lo: int, hi: int, index: int) -> list[bytes]:
        if hi - lo == 1:
            return []
        k = _split_index(hi - lo)
        mid = lo + k
        if index < mid:
            return self._path(lo, mid, index) + [self._subtree_hash(mid, hi)]
        return self._path(mid, hi, index) + [self._subtree_hash(lo, mid)]

    def _subproof(self, m: int, lo: int, hi: int, complete: bool) -> list[bytes]:
        size = hi - lo
        if m == size:
            if complete:
                return []
            return [self._subtree_hash(lo, hi)]
        k = _split_index(size)
        mid = lo + k
        if m <= k:
            return self._subproof(m, lo, mid, complete) + [self._subtree_hash(mid, hi)]
        return self._subproof(m - k, mid, hi, False) + [self._subtree_hash(lo, mid)]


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
    if not isinstance(leaf, (bytes, bytearray)):
        raise ProofError("leaf must be bytes, got %s" % type(leaf).__name__)
    if index < 0 or index >= size:
        raise MerkleIndexError(
            "leaf index %d out of range for tree size %d" % (index, size)
        )
    root = _root_bytes(root_hex, "root_hex")
    leaf_bytes = bytes(leaf)
    proof = _proof_bytes(proof)
    nodes = iter(proof)
    consumed = [0]

    def walk(index: int, size: int) -> bytes:
        if size == 1:
            return _leaf_hash(leaf_bytes)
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
    return computed == root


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


def inclusion_proof(tree: MerkleTree, index: int) -> list[bytes]:
    """Module-level form of ``MerkleTree.inclusion_proof``."""
    return tree.inclusion_proof(index)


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
    first_root = _root_bytes(first_root_hex, "first_root_hex")
    second_root = _root_bytes(second_root_hex, "second_root_hex")
    proof = _proof_bytes(proof)
    if m == n:
        if proof:
            raise ProofError("a proof between equal sizes must be empty")
        return first_root == second_root
    if m == 0:
        if proof:
            raise ProofError("a proof from the empty tree must be empty")
        return first_root == EMPTY_ROOT
    if not proof:
        raise ProofError("a consistency proof between distinct sizes cannot be empty")

    nodes = list(proof)
    if m & (m - 1) == 0:
        nodes.insert(0, first_root)
    fn = m - 1
    sn = n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    frontier = nodes[0]
    subtree = nodes[0]
    for node in nodes[1:]:
        if sn == 0:
            raise ProofError("proof has extra elements after reaching the root")
        if (fn & 1) or fn == sn:
            frontier = _node_hash(node, frontier)
            subtree = _node_hash(node, subtree)
            while not (fn & 1) and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            subtree = _node_hash(subtree, node)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ProofError("proof has too few elements to reach the root")
    return frontier == first_root and subtree == second_root


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise _InputError("cannot read %s: %s" % (path, exc)) from exc
    except json.JSONDecodeError as exc:
        raise _InputError("cannot parse %s: %s" % (path, exc)) from exc


def _read_leaves(path: Path) -> list[bytes]:
    data = _load_json(path)
    if not isinstance(data, list):
        raise _InputError("%s must be a JSON array of hex-encoded leaf byte strings" % path)
    leaves: list[bytes] = []
    for position, item in enumerate(data):
        if not isinstance(item, str):
            raise _InputError("leaf %d must be a hex string, got %s" % (position, type(item).__name__))
        try:
            leaves.append(bytes.fromhex(item))
        except ValueError as exc:
            raise _InputError("leaf %d is not valid hex: %s" % (position, exc)) from exc
    return leaves


def _hex_bytes(value: Any, name: str) -> bytes:
    if not isinstance(value, str) or len(value) != 64:
        raise ProofError("%s must be 32 bytes hex, got %r" % (name, value))
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise ProofError("%s is not hex: %r" % (name, value)) from None
    if len(raw) != hashlib.sha256().digest_size:
        raise ProofError("%s must be 32 bytes hex, got %d bytes" % (name, len(raw)))
    return raw


def _parse_proof_list(value: Any, name: str = "proof") -> list[bytes]:
    if not isinstance(value, list):
        raise ProofError("%s must be a JSON array of hex strings" % name)
    return [_hex_bytes(item, "%s[%d]" % (name, position)) for position, item in enumerate(value)]


def _bundle_int(bundle: Mapping[str, Any], name: str) -> int:
    value = bundle.get(name)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ProofError("%s must be a non-negative integer, got %r" % (name, value))
    return value


def _pinned_root(bundle_root: Any, pinned: str | None, name: str, flag: str) -> Any:
    if not isinstance(bundle_root, str):
        raise ProofError("bundle %s must be a string" % name)
    if pinned is not None:
        if _root_bytes(bundle_root, "bundle " + name) != _root_bytes(pinned, flag):
            raise ProofError("bundle %s does not match the pinned %s" % (name, flag))
        return pinned
    return bundle_root


def _verify_bundle(
    bundle: Any,
    *,
    root: str | None = None,
    first_root: str | None = None,
    second_root: str | None = None,
) -> bool:
    if not isinstance(bundle, Mapping):
        raise ProofError("proof bundle must be a JSON object")
    kind = bundle.get("kind")
    if kind == "inclusion":
        leaf_hex = bundle.get("leaf_hex")
        if not isinstance(leaf_hex, str):
            raise ProofError("inclusion bundle leaf_hex must be a hex string")
        try:
            leaf = bytes.fromhex(leaf_hex)
        except ValueError as exc:
            raise ProofError("inclusion bundle leaf_hex is not hex: %s" % exc) from exc
        index = _bundle_int(bundle, "index")
        tree_size = _bundle_int(bundle, "tree_size")
        expected_root = _pinned_root(bundle.get("root_hex"), root, "root_hex", "--root")
        proof = _parse_proof_list(bundle.get("proof"))
        return verify_inclusion(leaf, index, tree_size, proof, expected_root)
    if kind == "consistency":
        first_size = _bundle_int(bundle, "first_size")
        second_size = _bundle_int(bundle, "second_size")
        expected_first = _pinned_root(bundle.get("first_root_hex"), first_root, "first_root_hex", "--first-root")
        expected_second = _pinned_root(bundle.get("second_root_hex"), second_root, "second_root_hex", "--second-root")
        proof = _parse_proof_list(bundle.get("proof"))
        return verify_consistency(
            first_size, second_size, proof, expected_first, expected_second
        )
    raise ProofError("unknown proof bundle kind %r" % (kind,))


def _tile_root(args, tile_wiring):
    """Explicit ``--tiles`` first, then ``HETU_TILE_ROOT``; never a default."""
    return tile_wiring.resolve_tile_root(
        getattr(args, "tiles", None),
        disabled=getattr(args, "no_tiles", False),
    )


def _tile_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--tiles",
        type=Path,
        default=None,
        help="tile store root; overrides HETU_TILE_ROOT. No default: unset means full-leaf proofs",
    )
    parser.add_argument(
        "--no-tiles",
        action="store_true",
        help="ignore HETU_TILE_ROOT and build proofs from full leaves",
    )
    parser.add_argument(
        "--tiles-durable",
        action="store_true",
        help="fsync every tile written (slow; atomic rename is the default guarantee)",
    )


def _tiled_tree(tile_wiring, log, leaves: list[bytes]):
    """Populate/reuse the store, then return a tree whose root is the leaf root."""
    sync = log.ensure(leaves)
    tree = log.view(leaves=leaves)
    if tree.root_hex() != MerkleTree(leaves).root_hex():
        from ledger.tile_proofs import TileProofError

        raise TileProofError(
            "tile-derived root %s does not match the leaf root %s"
            % (tree.root_hex(), MerkleTree(leaves).root_hex())
        )
    return tree, sync


def _tile_report(sync, tree) -> dict:
    return sync.as_json(tree.fallback_ranges)


def _verify_from_tiles(tile_wiring, log, bundle) -> dict:
    """Derive the roots from persisted tiles and pin them into the bundle check."""
    kind = bundle.get("kind") if isinstance(bundle, Mapping) else None
    size_name = "tree_size" if kind == "inclusion" else "second_size"
    stated = bundle.get(size_name) if isinstance(bundle, Mapping) else None
    tree = log.view(
        tree_size=stated if isinstance(stated, int) and not isinstance(stated, bool) else None,
        fallback_to_leaves=False,
    )
    tile_root = tree.root_hex()
    report = {"derived_root_hex": tile_root, "tile_count": log.store().tile_count()}
    if kind == "consistency":
        first_size = bundle.get("first_size")
        if not isinstance(first_size, int) or isinstance(first_size, bool):
            raise ProofError("first_size must be a non-negative integer, got %r" % (first_size,))
        first_root = tree.hash_range(0, first_size).hex()
        report["derived_first_root_hex"] = first_root
        return {"first_root": first_root, "second_root": tile_root, "tiles": report}
    return {"root": tile_root, "tiles": report}


def main(argv: list[str] | None = None) -> int:
    from ledger import tile_wiring

    parser = argparse.ArgumentParser(
        prog="merkle",
        description="Build and verify RFC 6962 inclusion and consistency proof bundles.",
        epilog=(
            "exit codes: 0 proof built or verified, 2 unreadable or malformed input, "
            "3 proof refused. A configured tile store (--tiles or HETU_TILE_ROOT) is "
            "populated on first use and every proof is then served from its tiles"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    root_parser = sub.add_parser("root", help="print the tree size and root for a leaf file")
    root_parser.add_argument("--leaves", required=True, type=Path, help="JSON array of hex-encoded leaf byte strings")
    _tile_flags(root_parser)

    inclusion_parser = sub.add_parser("inclusion", help="print an inclusion proof bundle for one leaf")
    inclusion_parser.add_argument("--leaves", required=True, type=Path, help="JSON array of hex-encoded leaf byte strings")
    inclusion_parser.add_argument("--index", required=True, type=int, help="zero-based leaf index")
    _tile_flags(inclusion_parser)

    consistency_parser = sub.add_parser("consistency", help="print a consistency proof bundle between two sizes")
    consistency_parser.add_argument("--leaves", required=True, type=Path, help="JSON array of hex-encoded leaf byte strings")
    consistency_parser.add_argument("--first-size", required=True, type=int, help="older tree size m (1 <= m <= tree size)")
    _tile_flags(consistency_parser)

    verify_parser = sub.add_parser("verify", help="verify an inclusion or consistency proof bundle")
    verify_parser.add_argument("--bundle", required=True, type=Path, help="JSON proof bundle")
    verify_parser.add_argument("--root", default=None, help="expected root for an inclusion bundle")
    verify_parser.add_argument("--first-root", default=None, help="expected first root for a consistency bundle")
    verify_parser.add_argument("--second-root", default=None, help="expected second root for a consistency bundle")
    _tile_flags(verify_parser)

    populate_parser = sub.add_parser(
        "populate", help="create or resume the tile store for a leaf file (no proof is printed)"
    )
    populate_parser.add_argument("--leaves", required=True, type=Path, help="JSON array of hex-encoded leaf byte strings")
    _tile_flags(populate_parser)

    args = parser.parse_args(argv)

    try:
        if args.command == "root":
            leaves = _read_leaves(args.leaves)
            tile_root = _tile_root(args, tile_wiring)
            if tile_root is None:
                tree = MerkleTree.from_leaves(leaves)
                print(json.dumps({"tree_size": tree.tree_size, "root_hex": tree.root_hex()}, indent=2, sort_keys=True))
                return 0
            log = tile_wiring.TileLog(tile_root, durable=args.tiles_durable)
            tree, sync = _tiled_tree(tile_wiring, log, leaves)
            print(json.dumps({
                "tree_size": tree.tree_size,
                "root_hex": tree.root_hex(),
                "tiles": _tile_report(sync, tree),
            }, indent=2, sort_keys=True))
            return 0
        if args.command == "populate":
            leaves = _read_leaves(args.leaves)
            tile_root = _tile_root(args, tile_wiring)
            if tile_root is None:
                print(
                    "cannot populate: set --tiles or HETU_TILE_ROOT",
                    file=sys.stderr,
                )
                return 2
            log = tile_wiring.TileLog(tile_root, durable=args.tiles_durable)
            sync = log.ensure(leaves)
            # read the store back: a corrupt tile or one deleted inside the
            # populated prefix must fail the populate run, not be papered over
            log.view(leaves=leaves)
            print(json.dumps(sync.as_json([]), indent=2, sort_keys=True))
            return 0
        if args.command == "inclusion":
            leaves = _read_leaves(args.leaves)
            tile_root = _tile_root(args, tile_wiring)
            if tile_root is None:
                tree = MerkleTree.from_leaves(leaves)
                proof = tree.inclusion_proof(args.index)
                bundle = {
                    "kind": "inclusion",
                    "tree_size": tree.tree_size,
                    "index": args.index,
                    "leaf_hex": bytes(leaves[args.index]).hex(),
                    "root_hex": tree.root_hex(),
                    "proof": [node.hex() for node in proof],
                }
                print(json.dumps(bundle, indent=2, sort_keys=True))
                return 0
            log = tile_wiring.TileLog(tile_root, durable=args.tiles_durable)
            tree, sync = _tiled_tree(tile_wiring, log, leaves)
            proof = tree.inclusion_proof(args.index)
            bundle = {
                "kind": "inclusion",
                "tree_size": tree.tree_size,
                "index": args.index,
                "leaf_hex": bytes(leaves[args.index]).hex(),
                "root_hex": tree.root_hex(),
                "proof": [node.hex() for node in proof],
                "tiles": _tile_report(sync, tree),
            }
            print(json.dumps(bundle, indent=2, sort_keys=True))
            return 0
        if args.command == "consistency":
            leaves = _read_leaves(args.leaves)
            tile_root = _tile_root(args, tile_wiring)
            if tile_root is None:
                tree = MerkleTree.from_leaves(leaves)
                proof = tree.consistency_proof(args.first_size)
                first_root = MerkleTree.from_leaves(leaves[: args.first_size]).root_hex()
                bundle = {
                    "kind": "consistency",
                    "first_size": args.first_size,
                    "second_size": tree.tree_size,
                    "first_root_hex": first_root,
                    "second_root_hex": tree.root_hex(),
                    "proof": [node.hex() for node in proof],
                }
                print(json.dumps(bundle, indent=2, sort_keys=True))
                return 0
            log = tile_wiring.TileLog(tile_root, durable=args.tiles_durable)
            tree, sync = _tiled_tree(tile_wiring, log, leaves)
            proof = tree.consistency_proof(args.first_size)
            bundle = {
                "kind": "consistency",
                "first_size": args.first_size,
                "second_size": tree.tree_size,
                "first_root_hex": tree.hash_range(0, args.first_size).hex(),
                "second_root_hex": tree.root_hex(),
                "proof": [node.hex() for node in proof],
                "tiles": _tile_report(sync, tree),
            }
            print(json.dumps(bundle, indent=2, sort_keys=True))
            return 0
        bundle = _load_json(args.bundle)
        tile_root = _tile_root(args, tile_wiring)
        if tile_root is not None:
            log = tile_wiring.TileLog(tile_root, durable=args.tiles_durable)
            pinned = _verify_from_tiles(tile_wiring, log, bundle)
            tiles = pinned.pop("tiles")
            verified = _verify_bundle(
                bundle,
                root=pinned.get("root", args.root),
                first_root=pinned.get("first_root", args.first_root),
                second_root=pinned.get("second_root", args.second_root),
            )
            if not verified:
                print("proof refused: proof does not reconstruct the tile-derived root(s)", file=sys.stderr)
                return 3
            print("proof verified against the tile-derived root %s (%d tiles)" % (tiles["derived_root_hex"], tiles["tile_count"]))
            return 0
        verified = _verify_bundle(
            bundle,
            root=args.root,
            first_root=args.first_root,
            second_root=args.second_root,
        )
        if not verified:
            print("proof refused: proof does not reconstruct the stated root(s)", file=sys.stderr)
            return 3
        print("proof verified")
        return 0
    except _InputError as exc:
        print("cannot read input: %s" % exc, file=sys.stderr)
        return 2
    except tile_wiring.TileManifestError as exc:
        print("cannot read input: %s" % exc, file=sys.stderr)
        return 2
    except tile_wiring.TileError as exc:
        print("proof refused: %s" % exc, file=sys.stderr)
        return 3
    except (ProofError, MerkleIndexError) as exc:
        print("proof refused: %s" % exc, file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
