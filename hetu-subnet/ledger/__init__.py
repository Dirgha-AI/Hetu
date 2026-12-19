#!/usr/bin/env python3
"""Settlement layer: Merkle roots, signed epoch heads, anchors, transparency.

Public surface:

* ``ledger.merkle`` — RFC 6962 tree, inclusion and consistency proofs.
* ``ledger.head`` — signed epoch heads and the ``prev_head_digest`` chain.
* ``ledger.anchor`` — the 76-byte ``H1`` anchor payload for subtensor calls.
* ``ledger.transparency`` — static HTML/JSON transparency report.
* ``ledger.receipts`` — signed receipt ingestion, revocable trust store,
  idempotent application log and replay/conflict rejection.

Nothing in this package contacts a chain; broadcasting belongs to ``subnet``.
"""

from __future__ import annotations

from ledger.anchor import (
    ANCHOR_MAX_BYTES,
    ANCHOR_PAYLOAD_BYTES,
    AnchorError,
    anchor_payload_bytes,
    anchor_payload_hex,
    build_anchor,
    parse_anchor,
    verify_anchor,
)
from ledger.head import (
    ChainError,
    HeadError,
    chain_heads,
    head_digest,
    sign_head,
    validate_head,
    verdicts_digest,
    verify_head,
)
from ledger.merkle import (
    MerkleError,
    MerkleIndexError,
    MerkleTree,
    ProofError,
    consistency_proof,
    verify_consistency,
    verify_inclusion,
)
from ledger.receipts import (
    RECEIPT_SCHEMA,
    REASONS,
    STORE_SCHEMA,
    TRUST_SCHEMA,
    IngestResult,
    ReceiptError,
    ReceiptStore,
    TrustStore,
    TrustedKey,
    ingest_receipt,
    load_trust_store,
    parse_receipt,
    receipt_digest,
    sign_receipt,
    validate_receipt,
    verify_receipt,
    verify_receipt_document,
)
from ledger.transparency import (
    TransparencyError,
    build_report,
    render_html,
    validate_report,
    write_transparency,
)

__all__ = [
    "ANCHOR_MAX_BYTES",
    "ANCHOR_PAYLOAD_BYTES",
    "AnchorError",
    "ChainError",
    "HeadError",
    "IngestResult",
    "MerkleError",
    "MerkleIndexError",
    "MerkleTree",
    "ProofError",
    "REASONS",
    "RECEIPT_SCHEMA",
    "ReceiptError",
    "ReceiptStore",
    "STORE_SCHEMA",
    "TRUST_SCHEMA",
    "TransparencyError",
    "TrustStore",
    "TrustedKey",
    "anchor_payload_bytes",
    "anchor_payload_hex",
    "build_anchor",
    "build_report",
    "chain_heads",
    "consistency_proof",
    "head_digest",
    "ingest_receipt",
    "load_trust_store",
    "parse_anchor",
    "parse_receipt",
    "receipt_digest",
    "render_html",
    "sign_head",
    "sign_receipt",
    "validate_head",
    "validate_receipt",
    "validate_report",
    "verdicts_digest",
    "verify_anchor",
    "verify_consistency",
    "verify_head",
    "verify_inclusion",
    "verify_receipt",
    "verify_receipt_document",
    "write_transparency",
]
