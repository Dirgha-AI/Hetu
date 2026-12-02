"""Ingest-only intermediate representation (IR v0) for foreign receipts.

Public surface::

    from ir import Document, IngestError, parse
    doc = parse(foreign_document)          # shape sniffed
    doc = parse(foreign_document, "vaara")  # adapter forced
    doc.to_json()                           # canonical, key-sorted dict
    doc.digest()                            # BLAKE3-256, lowercase hex

The IR decrypts nothing and verifies nothing. Adapters lower foreign formats
into data; the trust core decides what the data is worth.
"""

from __future__ import annotations

from .ingest import Adapter, IngestError, parse, register, registered
from .model import (
    IR_VERSION,
    Action,
    Document,
    Evidence,
    IRModelError,
    Rule,
)

__all__ = [
    "IR_VERSION",
    "Action",
    "Adapter",
    "Document",
    "Evidence",
    "IRModelError",
    "IngestError",
    "Rule",
    "parse",
    "register",
    "registered",
]
