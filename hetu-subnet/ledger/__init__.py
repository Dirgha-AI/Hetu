#!/usr/bin/env python3
"""Settlement layer: Merkle roots, signed epoch heads, anchors, transparency.

Public surface:

* ``ledger.merkle`` — RFC 6962 tree, inclusion and consistency proofs.
* ``ledger.head`` — signed epoch heads and the ``prev_head_digest`` chain.
* ``ledger.anchor`` — the 76-byte ``H1`` anchor payload for subtensor calls.
* ``ledger.transparency`` — static HTML/JSON transparency report.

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
    EMPTY_ROOT_HEX,
    MerkleError,
    MerkleIndexError,
    MerkleTree,
    ProofError,
    consistency_proof,
    inclusion_proof,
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
    "ANCHOR_MAX_BYTES",
    "ANCHOR_PAYLOAD_BYTES",
    "AnchorError",
    "ChainError",
    "EMPTY_ROOT_HEX",
    "HeadError",
    "MerkleError",
    "MerkleIndexError",
    "MerkleTree",
    "ProofError",
    "TransparencyError",
    "anchor_payload_bytes",
    "anchor_payload_hex",
    "build_anchor",
    "build_report",
    "chain_heads",
    "consistency_proof",
    "head_digest",
    "inclusion_proof",
    "parse_anchor",
    "render_html",
    "sign_head",
    "validate_head",
    "validate_report",
    "verdicts_digest",
    "verify_anchor",
    "verify_consistency",
    "verify_head",
    "verify_inclusion",
    "write_transparency",
]
