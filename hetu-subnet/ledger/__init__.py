#!/usr/bin/env python3
"""Settlement layer: Merkle roots, signed epoch heads, anchors, transparency.

Public surface:

* ``ledger.merkle`` — RFC 6962 tree, inclusion and consistency proofs.
* ``ledger.head`` — signed epoch heads and the ``prev_head_digest`` chain.
* ``ledger.anchor`` — the 76-byte ``H1`` anchor payload for subtensor calls.
* ``ledger.transparency`` — static HTML/JSON transparency report.
* ``ledger.settlement`` — deterministic settlement state machine with
  hash-chained receipts and an unblockable expiry refund.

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
from ledger.settlement import (
    ACTIONS,
    CANCELLED,
    CREATED,
    DELIVERED,
    DISPUTED,
    EXPIRED,
    FUNDED,
    REFUNDED,
    RESOLVED,
    ROLES,
    SETTLED,
    STATES,
    SettlementError,
    SettlementStore,
    TRANSITIONS,
    new_job,
    step,
    verify_job,
)
from ledger.transparency import (
    TransparencyError,
    build_report,
    render_html,
    validate_report,
    write_transparency,
)

__all__ = [
    "ACTIONS",
    "ANCHOR_MAX_BYTES",
    "ANCHOR_PAYLOAD_BYTES",
    "AnchorError",
    "CANCELLED",
    "CREATED",
    "ChainError",
    "DELIVERED",
    "DISPUTED",
    "EXPIRED",
    "FUNDED",
    "HeadError",
    "MerkleError",
    "MerkleIndexError",
    "MerkleTree",
    "ProofError",
    "REFUNDED",
    "RESOLVED",
    "ROLES",
    "SETTLED",
    "STATES",
    "SettlementError",
    "SettlementStore",
    "TRANSITIONS",
    "TransparencyError",
    "anchor_payload_bytes",
    "anchor_payload_hex",
    "build_anchor",
    "build_report",
    "chain_heads",
    "consistency_proof",
    "head_digest",
    "new_job",
    "parse_anchor",
    "render_html",
    "sign_head",
    "step",
    "validate_head",
    "validate_report",
    "verdicts_digest",
    "verify_anchor",
    "verify_consistency",
    "verify_head",
    "verify_inclusion",
    "verify_job",
    "write_transparency",
]
