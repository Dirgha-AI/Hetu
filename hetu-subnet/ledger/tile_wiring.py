#!/usr/bin/env python3
"""Wire the tile store into proof generation, verification and the report.

``ledger.tiles`` stores tiles and ``ledger.tile_proofs`` serves proofs from
them, but neither knows which log a directory belongs to, how much of it has
been persisted, or where the directory comes from. This module supplies
exactly that glue and nothing else:

* a tile root is resolved from an explicit argument or ``HETU_TILE_ROOT``.
  There is no default path: when neither is set, tiles are off and callers
  keep the full-leaf behaviour;
* ``TileLog`` owns one directory per tree. ``manifest.json`` records the tree
  size, how much of it has been populated, and the root those tiles fold to,
  under a sha256 checksum of its own body;
* ``ensure`` populates on first use, resumes an interrupted populate, and
  extends the store when the log grows. It never rewrites a tile that is
  already inside the populated prefix, so a deleted or edited tile stays
  visible to the reader instead of being silently repaired;
* ``view`` refuses to hand back a tree whose tiles do not fold to the
  manifest's root.

Fail-closed rules, all enforced below and in ``ledger.tile_proofs``:

* a tile missing inside the populated prefix raises ``TileMissingError``;
* a corrupt tile raises ``TileCorruptError`` even when leaves are available;
* leaves may only stand in for ranges past the populated prefix, and every
  such range is recorded in ``TiledMerkleTree.fallback_ranges`` so a caller
  can print it. A proof is never quietly assembled from the wrong source.

Everything here is local filesystem work; no network, no default directories.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from ledger.merkle import MerkleTree
from ledger.tile_proofs import TiledMerkleTree
from ledger.tiles import TileError, TileStore

TILE_ROOT_ENV = "HETU_TILE_ROOT"
MANIFEST_SCHEMA = "hetu-tile-log/1"
MANIFEST_NAME = "manifest.json"


class TileManifestError(TileError):
    """No usable manifest: absent, unreadable, or failing its own checksum."""


def resolve_tile_root(
    explicit: str | Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    disabled: bool = False,
) -> Path | None:
    """Return the configured tile root, or ``None`` when tiles are off.

    Precedence is explicit argument, then ``HETU_TILE_ROOT``, then off. There
    is deliberately no default directory: a caller that forgets to configure
    one gets the leaf-only behaviour it had before, never a stray store.
    """
    if disabled:
        return None
    if explicit is not None:
        text = str(explicit).strip()
        if text:
            return Path(text)
    environ = os.environ if environ is None else environ
    value = environ.get(TILE_ROOT_ENV)
    if value is None:
        return None
    value = value.strip()
    return Path(value) if value else None


def epoch_log(root: str | Path, epoch: int, *, durable: bool = False) -> "TileLog":
    """The tile store for one epoch tree, at ``<root>/<epoch>``."""
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 0:
        raise TileError("epoch must be a non-negative integer, got %r" % (epoch,))
    return TileLog(Path(root) / str(epoch), durable=durable)


def _manifest_body(payload: Mapping[str, Any]) -> bytes:
    body = {
        "schema": payload["schema"],
        "tree_size": payload["tree_size"],
        "populated_size": payload["populated_size"],
        "root_hex": payload["root_hex"],
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _tile_int(value: Any, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise TileManifestError("manifest %s must be a non-negative integer, got %r" % (name, value))
    return value


def _root_hex(value: Any) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise TileManifestError("manifest root_hex must be 32 bytes hex, got %r" % (value,))
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise TileManifestError("manifest root_hex is not hex: %r" % (value,)) from None
    if len(raw) != hashlib.sha256().digest_size:
        raise TileManifestError("manifest root_hex is not 32 bytes")
    return value


@dataclass(frozen=True)
class TileSync:
    """What ``ensure`` did, and what the store holds afterwards."""

    store: str
    tree_size: int
    populated_size: int
    root_hex: str
    written: int
    reused: bool
    tile_count: int

    def as_json(self, fallback_ranges: Sequence[Sequence[int]] = ()) -> dict:
        return {
            "store": self.store,
            "tree_size": self.tree_size,
            "populated_size": self.populated_size,
            "root_hex": self.root_hex,
            "written": self.written,
            "reused": self.reused,
            "tile_count": self.tile_count,
            "leaf_fallback_ranges": [[int(lo), int(hi)] for lo, hi in fallback_ranges],
        }


class TileLog:
    """One tile directory plus its manifest; the unit a caller configures.

    ``durable`` asks ``TileStore`` to fsync every tile. The default trades
    that for the atomic rename alone, which already keeps a reader from seeing
    a half-written tile; a lost rename surfaces as a missing tile and fails
    closed rather than as a short proof.
    """

    def __init__(self, directory: str | Path, *, durable: bool = False) -> None:
        self._directory = Path(directory)
        self._durable = durable

    @property
    def directory(self) -> Path:
        return self._directory

    @property
    def manifest_path(self) -> Path:
        return self._directory / MANIFEST_NAME

    def store(self) -> TileStore:
        return TileStore(self._directory, durable=self._durable)

    def read_manifest(self) -> dict | None:
        """Return the verified manifest, or ``None`` when the store is new.

        A file that exists but cannot be parsed, names another schema, carries
        the wrong field types or fails its own checksum raises
        ``TileManifestError``; it is never treated as "no manifest".
        """
        path = self.manifest_path
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise TileManifestError("cannot read %s: %s" % (path, exc)) from exc
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TileManifestError("cannot parse %s: %s" % (path, exc)) from exc
        if not isinstance(payload, Mapping):
            raise TileManifestError("%s is not a manifest object" % path)
        if payload.get("schema") != MANIFEST_SCHEMA:
            raise TileManifestError(
                "manifest schema %r is not %s" % (payload.get("schema"), MANIFEST_SCHEMA)
            )
        tree_size = _tile_int(payload.get("tree_size"), "tree_size")
        populated = _tile_int(payload.get("populated_size"), "populated_size")
        if populated > tree_size:
            raise TileManifestError(
                "manifest populated_size %d exceeds tree_size %d" % (populated, tree_size)
            )
        root_hex = _root_hex(payload.get("root_hex"))
        expected = hashlib.sha256(_manifest_body(payload)).hexdigest()
        if payload.get("sha256") != expected:
            raise TileManifestError("manifest checksum does not match its contents")
        return {
            "schema": MANIFEST_SCHEMA,
            "tree_size": tree_size,
            "populated_size": populated,
            "root_hex": root_hex,
        }

    def write_manifest(self, tree_size: int, populated_size: int, root_hex: str) -> Path:
        """Atomically write the manifest; it is only readable once complete."""
        payload = {
            "schema": MANIFEST_SCHEMA,
            "tree_size": _tile_int(tree_size, "tree_size"),
            "populated_size": _tile_int(populated_size, "populated_size"),
            "root_hex": _root_hex(root_hex),
        }
        if payload["populated_size"] > payload["tree_size"]:
            raise TileManifestError(
                "populated_size %d exceeds tree_size %d"
                % (payload["populated_size"], payload["tree_size"])
            )
        payload["sha256"] = hashlib.sha256(_manifest_body(payload)).hexdigest()
        self._directory.mkdir(parents=True, exist_ok=True)
        handle = tempfile.NamedTemporaryFile(
            dir=str(self._directory), prefix=".manifest-", delete=False
        )
        try:
            with handle:
                handle.write(json.dumps(payload, indent=2, sort_keys=True).encode("utf-8"))
                handle.flush()
                if self._durable:
                    os.fsync(handle.fileno())
            os.chmod(handle.name, 0o644)
            os.replace(handle.name, self.manifest_path)
        except BaseException:
            try:
                os.unlink(handle.name)
            except OSError:
                pass
            raise
        return self.manifest_path

    def ensure(self, leaves: Sequence[bytes]) -> TileSync:
        """Populate or extend the store for ``leaves``; idempotent and resumable.

        A new store is populated in full and given a manifest. An existing
        store is reused untouched when the manifest already covers this exact
        tree, so a later deletion of a tile is an error at read time rather
        than something a verify run would quietly rewrite. A grown log, or a
        populate that stopped early, only adds the tiles that are missing
        beyond the covered prefix and refuses to alter tiles inside it.
        """
        leaves = list(leaves)
        size = len(leaves)
        root_hex = MerkleTree(leaves).root_hex()
        manifest = self.read_manifest()
        if manifest is None:
            written = self._populate(leaves, required_prefix=0)
            self.write_manifest(size, size, root_hex)
            return self._sync(size, size, root_hex, written, reused=False)
        known = manifest["tree_size"]
        if known > size:
            raise TileError(
                "tile store %s was populated for %d leaves and cannot describe a tree of %d"
                % (self._directory, known, size)
            )
        if known == size and manifest["root_hex"] != root_hex:
            raise TileError(
                "tile store %s folds to %s but the leaves fold to %s; it belongs to another log"
                % (self._directory, manifest["root_hex"], root_hex)
            )
        if known == size and manifest["populated_size"] == size:
            return self._sync(size, size, root_hex, 0, reused=True)
        written = self._populate(leaves, required_prefix=manifest["populated_size"])
        self.write_manifest(size, size, root_hex)
        return self._sync(size, size, root_hex, written, reused=True)

    def view(
        self,
        *,
        tree_size: int | None = None,
        leaves: Sequence[bytes] | None = None,
        fallback_to_leaves: bool = True,
    ) -> TiledMerkleTree:
        """A tree backed by the persisted tiles, checked against the manifest.

        ``coverage`` is the populated prefix: a tile missing inside it raises,
        while ranges past it may use ``leaves`` and are recorded on the tree.
        The computed root must equal the manifest's root before the view is
        handed out, so a manifest rewritten to describe other tiles fails here
        instead of producing a plausible-looking proof.
        """
        manifest = self.read_manifest()
        if manifest is None:
            raise TileManifestError(
                "no tile manifest at %s; populate the store first" % self.manifest_path
            )
        size = manifest["tree_size"]
        if tree_size is not None and tree_size != size:
            raise TileError(
                "tile store %s describes tree size %d, not %d"
                % (self._directory, size, tree_size)
            )
        if leaves is not None:
            leaves = list(leaves)
            if len(leaves) != size:
                raise TileError(
                    "tile store %s describes tree size %d, not %d leaves"
                    % (self._directory, size, len(leaves))
                )
        tree = TiledMerkleTree(
            size,
            store=self.store(),
            leaves=leaves,
            fallback_to_leaves=fallback_to_leaves,
            coverage=manifest["populated_size"],
        )
        folded = tree.root_hex()
        if folded != manifest["root_hex"]:
            raise TileManifestError(
                "tile store %s folds to %s but its manifest states %s"
                % (self._directory, folded, manifest["root_hex"])
            )
        return tree

    def _populate(self, leaves: Sequence[bytes], *, required_prefix: int) -> int:
        return TiledMerkleTree.from_leaves(leaves, self.store()).populate(
            verify_existing=True, required_prefix=required_prefix
        )

    def _sync(
        self, tree_size: int, populated_size: int, root_hex: str, written: int, *, reused: bool
    ) -> TileSync:
        return TileSync(
            store=str(self._directory),
            tree_size=tree_size,
            populated_size=populated_size,
            root_hex=root_hex,
            written=written,
            reused=reused,
            tile_count=self.store().tile_count(),
        )
