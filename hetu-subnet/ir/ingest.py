"""Ingest entry point for IR v0: bytes or JSON in, one frozen Document out.

``parse`` dispatches on an explicit ``fmt`` or on a shape sniff, and every
failure is a typed :class:`IngestError` carrying ``fmt``, ``path`` and
``reason``. It never returns a partial Document and never lets a ``KeyError``,
``TypeError`` or validator exception escape as itself.

The source digest is BLAKE3-256 over the RFC 8785 canonical form of the parsed
source object, so wire formatting and key order do not change it. Floats are
refused anywhere in the source for the same reason the trust core refuses them:
two machines must produce identical bytes.

Registering a fourth adapter is one line::

    register(myfmt.FORMAT, myfmt.detect, myfmt.parse)
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Callable

from verifier.verify_witness import CanonicalisationError, blake3_hex, canonicalise

from .adapters import hetu, lokahi, tracekit, vaara
from .model import Document, IngestError, IRModelError

__all__ = ["Adapter", "IngestError", "parse", "register", "registered"]


@dataclass(frozen=True)
class Adapter:
    fmt: str
    detect: Callable[[Any], bool]
    parse: Callable[..., Document]


_REGISTRY: dict[str, Adapter] = {}


def register(
    fmt: str,
    detect: Callable[[Any], bool],
    parse: Callable[..., Document],
) -> None:
    """Add an adapter to the process-wide registry."""
    if not isinstance(fmt, str) or not fmt:
        raise ValueError("format name must be a non-empty string")
    if fmt in _REGISTRY:
        raise ValueError("format %r is already registered" % fmt)
    _REGISTRY[fmt] = Adapter(fmt=fmt, detect=detect, parse=parse)


def registered() -> tuple[str, ...]:
    return tuple(_REGISTRY)


def parse(document: Any, fmt: str | None = None) -> Document:
    """Lower one foreign document into IR v0.

    ``document`` may be a parsed JSON object (a mapping), UTF-8 JSON ``str`` or
    UTF-8 ``bytes``. ``fmt`` forces an adapter; otherwise the registered
    adapters are sniffed in registration order.
    """
    if fmt is not None:
        if not isinstance(fmt, str) or fmt not in _REGISTRY:
            raise IngestError(
                fmt if isinstance(fmt, str) else None,
                "$",
                "unknown format; registered formats: %s" % ", ".join(registered()),
            )
    raw = _load(document, fmt)
    chosen = fmt or _sniff(raw)

    try:
        source_digest = blake3_hex(canonicalise(raw))
    except CanonicalisationError as exc:
        raise IngestError(chosen, "$", "source is not canonicalisable: %s" % exc) from None

    adapter = _REGISTRY[chosen]
    try:
        return adapter.parse(raw, source_digest=source_digest)
    except IngestError:
        raise
    except IRModelError as exc:
        raise IngestError(chosen, exc.path, exc.reason) from None
    except (KeyError, TypeError, IndexError, ValueError) as exc:
        raise IngestError(chosen, "$", "malformed %s document: %s" % (chosen, exc)) from None


def _load(document: Any, fmt: str | None) -> Mapping[str, Any]:
    if isinstance(document, Mapping):
        return document
    if isinstance(document, bytes):
        try:
            document = document.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise IngestError(fmt, "$", "input is not valid UTF-8: %s" % exc) from None
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except json.JSONDecodeError as exc:
            raise IngestError(
                fmt, "$", "input is not valid JSON: %s at line %d column %d" % (exc.msg, exc.lineno, exc.colno)
            ) from None
    if not isinstance(document, Mapping):
        raise IngestError(
            fmt, "$", "document must be a JSON object, got %s" % type(document).__name__
        )
    return document


def _sniff(raw: Mapping[str, Any]) -> str:
    for fmt, adapter in _REGISTRY.items():
        try:
            matched = adapter.detect(raw)
        except Exception as exc:  # a broken detector is a broken adapter, not miner input
            raise IngestError(fmt, "$", "adapter detector failed: %s" % exc) from None
        if matched:
            return fmt
    raise IngestError(
        None,
        "$",
        "unrecognised document shape (registered formats: %s); pass fmt= to force an adapter"
        % ", ".join(registered()),
    )


register(hetu.FORMAT, hetu.detect, hetu.parse)
register(lokahi.FORMAT, lokahi.detect, lokahi.parse)
register(tracekit.FORMAT, tracekit.detect, tracekit.parse)
register(vaara.FORMAT, vaara.detect, vaara.parse)
