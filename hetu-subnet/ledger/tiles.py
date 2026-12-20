#!/usr/bin/env python3
"""Compact-range and tile storage for the epoch Merkle tree.

An RFC 6962 tree over ``n`` leaves only ever needs subtree hashes whose leaf
range is a perfect, aligned block: ``[i*2^k, (i+1)*2^k)``. Those blocks are
called tiles. A tile of level ``k`` is the Merkle hash of exactly ``2^k``
leaves starting at a multiple of ``2^k``, so a level-0 tile is one leaf hash
and the top tile is the root of a power-of-two tree.

A compact range ``[lo, hi)`` is the left-greedy partition of that range into
such tiles: the largest aligned block that fits at the left edge, then the
same rule on the remainder. It mirrors the RFC 6962 split exactly, so folding
the block hashes from the right reproduces the tree hash of the range without
holding every leaf. Tiles therefore let an auditor answer proofs for a large
epoch from a small on-disk set instead of the full verdict log.

On-disk layout (one file per tile, no index database):

    <root>/<level>/<index>

Each file is a self-describing record::

    hetu-tile/1
    level <k>
    index <i>
    digest <64 hex characters>
    sha256 <checksum of the four lines above>

The header is redundant with the path on purpose: a tile copied to the wrong
slot, truncated, or edited in place is detected rather than trusted. The
reader is fail-closed - an absent file raises ``TileMissingError`` and a bad
header or checksum raises ``TileCorruptError``; no call ever returns a
default or short hash.

This module holds only storage and range maths; hashing lives in
``ledger.tile_proofs`` so the two concerns stay independently testable.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

MAGIC = b"hetu-tile/1\n"
DIGEST_BYTES = hashlib.sha256().digest_size
_HEADER_LINES = 4  # magic, level, index, digest


class TileError(ValueError):
    """Base class for tile-storage failures."""


class TileMissingError(TileError):
    """The tile is not in the store and no fallback source was supplied."""


class TileCorruptError(TileError):
    """A tile file exists but its header or checksum does not match."""


class TileRangeError(TileError):
    """A leaf range cannot be described as an aligned power-of-two subtree."""


@dataclass(frozen=True)
class TileRef:
    """Location of an aligned subtree: ``level`` and its index at that level."""

    level: int
    index: int
    start: int

    @property
    def size(self) -> int:
        return 1 << self.level

    @property
    def stop(self) -> int:
        return self.start + self.size


def tile_location(lo: int, hi: int) -> TileRef:
    """Return the tile reference for ``[lo, hi)``.

    Raises ``TileRangeError`` unless the range length is a power of two and
    ``lo`` is aligned to that length - those are the only ranges that are a
    single RFC 6962 subtree.
    """
    size = hi - lo
    if lo < 0 or size <= 0:
        raise TileRangeError("tile range [%d,%d) is empty or negative" % (lo, hi))
    if size & (size - 1):
        raise TileRangeError(
            "tile range [%d,%d) has length %d, not a power of two" % (lo, hi, size)
        )
    if lo % size:
        raise TileRangeError(
            "tile range [%d,%d) is not aligned to its length %d" % (lo, hi, size)
        )
    level = size.bit_length() - 1
    return TileRef(level=level, index=lo >> level, start=lo)


def compact_range(lo: int, hi: int) -> list[TileRef]:
    """Partition ``[lo, hi)`` into aligned power-of-two tiles, left to right.

    The first block is the largest aligned subtree that fits and each later
    block is the largest that fits in what remains, which is the same split
    RFC 6962 uses going down the right-hand side of the tree.
    """
    if lo < 0 or hi < lo:
        raise TileRangeError("compact range [%d,%d) is not a valid range" % (lo, hi))
    blocks: list[TileRef] = []
    cursor = lo
    while cursor < hi:
        level = (hi - cursor).bit_length() - 1
        while cursor % (1 << level):
            level -= 1
        blocks.append(TileRef(level=level, index=cursor >> level, start=cursor))
        cursor += 1 << level
    return blocks


def _record(level: int, index: int, digest: bytes) -> bytes:
    body = MAGIC + b"level %d\n" % level + b"index %d\n" % index
    body += b"digest " + digest.hex().encode("ascii") + b"\n"
    return body + b"sha256 " + hashlib.sha256(body).hexdigest().encode("ascii") + b"\n"


def encode_tile(level: int, index: int, digest: bytes) -> bytes:
    """Serialise one tile record; validates the arguments before writing."""
    _check_location(level, index)
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != DIGEST_BYTES:
        raise TileError("tile digest must be %d bytes, got %r" % (DIGEST_BYTES, digest))
    return _record(level, index, bytes(digest))


def decode_tile(level: int, index: int, payload: bytes) -> bytes:
    """Parse a tile record, verifying magic, location and checksum.

    The expected location is rebuilt and compared instead of trusting the
    file, because a tile moved to another path would otherwise be accepted
    for a subtree it does not describe.
    """
    _check_location(level, index)
    prefix = MAGIC + b"level %d\n" % level + b"index %d\n" % index + b"digest "
    if not payload.startswith(prefix):
        raise TileCorruptError(
            "tile %d/%d header does not name that location" % (level, index)
        )
    rest = payload[len(prefix) :]
    hex_digest, _, tail = rest.partition(b"\n")
    if len(hex_digest) != DIGEST_BYTES * 2:
        raise TileCorruptError("tile %d/%d digest is not 32 bytes hex" % (level, index))
    try:
        digest = bytes.fromhex(hex_digest.decode("ascii"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise TileCorruptError("tile %d/%d digest is not hex: %s" % (level, index, exc)) from None
    body = prefix + hex_digest + b"\n"
    try:
        checksum = bytes.fromhex(tail.split(b"sha256 ", 1)[1].strip().decode("ascii"))
    except (IndexError, ValueError, UnicodeDecodeError) as exc:
        raise TileCorruptError("tile %d/%d lacks a readable checksum: %s" % (level, index, exc)) from None
    if checksum != hashlib.sha256(body).digest():
        raise TileCorruptError("tile %d/%d checksum does not match its contents" % (level, index))
    return digest


def _check_location(level: int, index: int) -> None:
    for name, value in (("level", level), ("index", index)):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise TileError("tile %s must be a non-negative integer, got %r" % (name, value))


class TileStore:
    """Filesystem-backed store of tiles under ``root/<level>/<index>``.

    The root is injected so tests and callers choose where state lives; the
    class never looks at a default location or a global.
    """

    def __init__(self, root: Path | str, *, durable: bool = True) -> None:
        self._root = Path(root)
        # fsync per tile is the durability guarantee an epoch store wants, but
        # it costs ~30ms per file; bulk loading and tests may trade it for the
        # atomic rename alone, which is what keeps a reader from seeing a
        # half-written tile.
        self._durable = durable

    @property
    def root(self) -> Path:
        return self._root

    def path_for(self, level: int, index: int) -> Path:
        _check_location(level, index)
        return self._root / str(level) / str(index)

    def __contains__(self, ref: object) -> bool:
        if not isinstance(ref, TileRef):
            return False
        return self.has(ref.level, ref.index)

    def has(self, level: int, index: int) -> bool:
        return self.path_for(level, index).is_file()

    def put(self, level: int, index: int, digest: bytes) -> Path:
        """Write one tile atomically; returns the path it landed at."""
        payload = encode_tile(level, index, digest)
        path = self.path_for(level, index)
        path.parent.mkdir(parents=True, exist_ok=True)
        handle = tempfile.NamedTemporaryFile(
            dir=str(path.parent), prefix=".tile-", delete=False
        )
        try:
            with handle:
                handle.write(payload)
                handle.flush()
                if self._durable:
                    os.fsync(handle.fileno())
            os.chmod(handle.name, 0o644)
            os.replace(handle.name, path)
        except BaseException:
            try:
                os.unlink(handle.name)
            except OSError:
                pass
            raise
        return path

    def get(self, level: int, index: int) -> bytes:
        """Return the tile digest, or raise ``TileMissingError``/``TileCorruptError``."""
        path = self.path_for(level, index)
        try:
            payload = path.read_bytes()
        except FileNotFoundError:
            raise TileMissingError(
                "tile level=%d index=%d is missing at %s" % (level, index, path)
            ) from None
        except OSError as exc:
            raise TileError("cannot read tile level=%d index=%d: %s" % (level, index, exc)) from exc
        return decode_tile(level, index, payload)

    def try_get(self, level: int, index: int) -> bytes | None:
        """Return the digest, ``None`` when absent; corruption still raises."""
        try:
            return self.get(level, index)
        except TileMissingError:
            return None

    def levels(self) -> list[int]:
        """Levels present on disk, ascending; non-numeric entries are ignored."""
        if not self._root.is_dir():
            return []
        found = []
        for entry in self._root.iterdir():
            if entry.is_dir() and entry.name.isdigit():
                found.append(int(entry.name))
        return sorted(found)

    def indices(self, level: int) -> list[int]:
        """Tile indices present at ``level``, ascending."""
        directory = self._root / str(level)
        if not directory.is_dir():
            return []
        return sorted(int(entry.name) for entry in directory.iterdir() if entry.name.isdigit())

    def tile_count(self) -> int:
        return sum(len(self.indices(level)) for level in self.levels())
