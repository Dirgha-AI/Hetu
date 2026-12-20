# ledger — settlement layer

Purpose: RFC 6962 Merkle tree, signed epoch heads, anchors, transparency page,
and (HET-03) tile-backed epoch storage.

Entry points:
- `merkle.py` — `MerkleTree`, `verify_inclusion`, `verify_consistency`, plus
  `leaf_hash`/`node_hash`/`split_index`/`merkle_hash` public primitives.
- `tiles.py` — `TileStore` (`<root>/<level>/<index>`), `compact_range`,
  `tile_location`; storage and range maths only.
- `tile_proofs.py` — `TiledMerkleTree`, tile-first proofs with leaf fallback,
  a `coverage` prefix that makes a missing tile an error, and reported
  `fallback_ranges` for leaves used past that prefix.
- `tile_wiring.py` — `TileLog`/`TileSync` and `resolve_tile_root`: one store
  per tree with a self-checksummed manifest, populate-on-first-use, and the
  `--tiles`/`HETU_TILE_ROOT` resolution used by both CLIs. No default path.
- `head.py`, `anchor.py`, `transparency.py` — signed heads, anchor payloads,
  static report.

Invariants:
- A proof from tiles must be byte-identical to one from full leaves.
- Missing tile with no leaf source raises `TileMissingError`; corrupt tile
  raises `TileCorruptError` even when leaves exist. Never a short proof.
- A tile missing inside the populated prefix is an error even when leaves are
  available, and no verify run rewrites or repairs it. Leaves are a fallback
  only past that prefix, and every such range is reported.
- Tile files carry their own level/index header and sha256 checksum, so a
  moved or edited file is detected instead of trusted.

Tests: `cd hetu-subnet && python -m unittest tests.test_tiles -v`
