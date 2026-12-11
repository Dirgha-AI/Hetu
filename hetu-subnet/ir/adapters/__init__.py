"""Foreign-format adapters registered with :mod:`ir.ingest`.

Each adapter exposes ``FORMAT``, ``detect(document) -> bool`` and
``parse(document, *, source_digest) -> Document``. Adapters import only the
standard library and :mod:`ir.model`; they never verify, decrypt or replay.
"""

from __future__ import annotations

from . import hetu, lokahi, tracekit, vaara

__all__ = ["hetu", "lokahi", "tracekit", "vaara"]
