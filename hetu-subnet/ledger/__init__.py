#!/usr/bin/env python3
"""Settlement layer: Merkle roots, signed epoch heads, anchors, transparency.

Public surface:

* ``ledger.merkle`` — RFC 6962 tree, inclusion and consistency proofs.
* ``ledger.head`` — signed epoch heads and the ``prev_head_digest`` chain.
* ``ledger.anchor`` — the 76-byte ``H1`` anchor payload for subtensor calls.
* ``ledger.external`` — pluggable external anchor adapters, independent proof
  verification, and the persisted pending/submitted/complete/failed lifecycle.
* ``ledger.transparency`` — static HTML/JSON transparency report.

Nothing in this package contacts a chain or the network; broadcasting belongs
to ``subnet`` and external transports are injected (recorded fixtures offline).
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
from ledger.external import (
    ANCHOR_HASH_BYTES,
    DEFAULT_MAX_ATTEMPTS,
    LIFECYCLE_SCHEMA,
    LIFECYCLE_STATES,
    SCHEMES,
    TIMESTAMP_SCHEME,
    TRANSPARENCY_LOG_SCHEME,
    AnchorLifecycleStore,
    AnchorPendingError,
    AnchorRejectedError,
    AnchorStoreError,
    AnchorTransport,
    AnchorTransportError,
    AnchorVerificationError,
    AnchoringError,
    ExternalAnchorAdapter,
    ReplayTransport,
    TimestampAnchorAdapter,
    TransparencyLogAnchorAdapter,
    anchor_hash,
    anchor_hash_for_head,
    anchor_record_id,
    build_adapter,
    timestamp_block_hash,
    timestamp_leaf_data,
    verify_external_proof,
    verify_timestamp_proof,
    verify_transparency_log_proof,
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
from ledger.transparency import (
    TransparencyError,
    build_report,
    render_html,
    validate_report,
    write_transparency,
)

__all__ = [
    "ANCHOR_HASH_BYTES",
    "ANCHOR_MAX_BYTES",
    "ANCHOR_PAYLOAD_BYTES",
    "DEFAULT_MAX_ATTEMPTS",
    "LIFECYCLE_SCHEMA",
    "LIFECYCLE_STATES",
    "SCHEMES",
    "TIMESTAMP_SCHEME",
    "TRANSPARENCY_LOG_SCHEME",
    "AnchorError",
    "AnchorLifecycleStore",
    "AnchorPendingError",
    "AnchorRejectedError",
    "AnchorStoreError",
    "AnchorTransport",
    "AnchorTransportError",
    "AnchorVerificationError",
    "AnchoringError",
    "ChainError",
    "ExternalAnchorAdapter",
    "HeadError",
    "MerkleError",
    "MerkleIndexError",
    "MerkleTree",
    "ProofError",
    "ReplayTransport",
    "TimestampAnchorAdapter",
    "TransparencyLogAnchorAdapter",
    "TransparencyError",
    "anchor_hash",
    "anchor_hash_for_head",
    "anchor_payload_bytes",
    "anchor_payload_hex",
    "anchor_record_id",
    "build_adapter",
    "build_anchor",
    "build_report",
    "chain_heads",
    "consistency_proof",
    "head_digest",
    "parse_anchor",
    "render_html",
    "sign_head",
    "timestamp_block_hash",
    "timestamp_leaf_data",
    "validate_head",
    "validate_report",
    "verdicts_digest",
    "verify_anchor",
    "verify_consistency",
    "verify_external_proof",
    "verify_head",
    "verify_inclusion",
    "verify_timestamp_proof",
    "verify_transparency_log_proof",
    "write_transparency",
]
