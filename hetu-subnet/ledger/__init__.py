#!/usr/bin/env python3
"""Settlement layer: Merkle roots, signed epoch heads, anchors, transparency.

Public surface:

* ``ledger.merkle`` — RFC 6962 tree, inclusion and consistency proofs.
* ``ledger.head`` — signed epoch heads and the ``prev_head_digest`` chain.
* ``ledger.anchor`` — the 76-byte ``H1`` anchor payload for subtensor calls.
* ``ledger.challenge`` — bonded challenge window, deterministic bisection,
  and supersession anchoring in epoch heads.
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
from ledger.challenge import (
    BUNDLE_SCHEMA,
    CHALLENGE_SCHEMA,
    RESOLUTION_SCHEMA,
    SUPERSESSION_SCHEMA,
    ChallengeError,
    bisect_dispute,
    build_challenge_head,
    canonical_rules,
    normalise_verdict,
    open_challenge,
    resolve_challenge,
    rules_digest,
    supersession_from_resolution,
    validate_supersession,
    verdict_digest,
    verify_bisection,
    verify_bundle,
    verify_challenge,
    verify_resolution,
    verify_supersession_chain,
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
    "ANCHOR_MAX_BYTES",
    "ANCHOR_PAYLOAD_BYTES",
    "AnchorError",
    "BUNDLE_SCHEMA",
    "CHALLENGE_SCHEMA",
    "ChainError",
    "ChallengeError",
    "HeadError",
    "MerkleError",
    "MerkleIndexError",
    "MerkleTree",
    "ProofError",
    "RESOLUTION_SCHEMA",
    "SUPERSESSION_SCHEMA",
    "TransparencyError",
    "anchor_payload_bytes",
    "anchor_payload_hex",
    "bisect_dispute",
    "build_anchor",
    "build_challenge_head",
    "build_report",
    "canonical_rules",
    "chain_heads",
    "consistency_proof",
    "head_digest",
    "normalise_verdict",
    "open_challenge",
    "parse_anchor",
    "render_html",
    "resolve_challenge",
    "rules_digest",
    "sign_head",
    "supersession_from_resolution",
    "validate_head",
    "validate_report",
    "validate_supersession",
    "verdict_digest",
    "verdicts_digest",
    "verify_anchor",
    "verify_bisection",
    "verify_bundle",
    "verify_challenge",
    "verify_consistency",
    "verify_head",
    "verify_inclusion",
    "verify_resolution",
    "verify_supersession_chain",
    "write_transparency",
]
