"""Hetu native witness adapter (``hetu-witness/1``), ingest only.

The accepted shape is the canonical witness defined by
``schemas/witness.schema.json`` in this repository: manifest binding,
reproduction recipe, ``trace`` actions, one ``boundary`` citation, integer
claim and an Ed25519 ``signature``. Fields are read as data and lowered into
IR v0; the signature is carried verbatim in ``provenance``.

The IR **decrypts nothing and verifies nothing**: no digest is recomputed, no
signature is checked and no schema validator runs here. The trust core does
that later over its own held bytes.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ..model import (
    Action,
    Document,
    Evidence,
    IRModelError,
    Rule,
    check_int,
    check_mapping,
    check_sequence,
    check_string,
    object_fields,
)

FORMAT = "hetu"
SPEC_VERSION = "hetu-witness/1"


def detect(document: Any) -> bool:
    return isinstance(document, Mapping) and document.get("spec_version") == SPEC_VERSION


def parse(document: Mapping[str, Any], *, source_digest: str) -> Document:
    fields = object_fields(
        document,
        "$",
        (
            "spec_version",
            "netuid",
            "epoch",
            "manifest",
            "reproduction",
            "trace",
            "boundary",
            "claim",
            "miner",
            "signature",
        ),
    )
    if fields["spec_version"] != SPEC_VERSION:
        raise _fail("$", "spec_version must be %r, got %r" % (SPEC_VERSION, fields["spec_version"]))
    check_int(fields["netuid"], "netuid", minimum=0)
    check_int(fields["epoch"], "epoch", minimum=0)

    manifest = object_fields(
        fields["manifest"], "manifest", ("policy_id", "policy_digest", "issuer_hotkey", "nonce")
    )
    check_string(manifest["policy_id"], "manifest.policy_id")
    reproduction = object_fields(
        fields["reproduction"],
        "reproduction",
        (
            "seed",
            "container_digest",
            "model_id",
            "action_budget",
            "wall_clock_budget_ms",
        ),
        optional=("model_params",),
    )
    check_string(reproduction["model_id"], "reproduction.model_id")
    claim = object_fields(fields["claim"], "claim", ("reproduced_actions", "cpu_ms"))
    check_int(claim["reproduced_actions"], "claim.reproduced_actions", minimum=0)
    check_int(claim["cpu_ms"], "claim.cpu_ms", minimum=1)
    miner = object_fields(fields["miner"], "miner", ("hotkey",))
    check_string(miner["hotkey"], "miner.hotkey")
    signature = object_fields(
        fields["signature"],
        "signature",
        ("alg", "canonicalisation", "hash", "pubkey", "sig", "witness_digest"),
    )
    check_mapping(signature, "signature")

    trace = check_sequence(fields["trace"], "trace")
    if not trace:
        raise _fail("trace", "must contain at least one action")
    actions: list[Action] = []
    for index, item in enumerate(trace):
        path = "trace[%d]" % index
        recorded = object_fields(item, path, ("step", "tool", "input"), optional=("output_digest",))
        step = check_int(recorded["step"], path + ".step", minimum=0)
        if step != index:
            raise _fail(path + ".step", "native trace steps must be contiguous from 0, expected %d, got %d" % (index, step))
        check_string(recorded["tool"], path + ".tool")
        if "output_digest" in recorded:
            check_string(recorded["output_digest"], path + ".output_digest")
        actions.append(
            Action(step=index + 1, tool=recorded["tool"], args=recorded["input"])
        )

    boundary = object_fields(
        fields["boundary"],
        "boundary",
        ("rule_id", "declared", "observed", "evidence_step", "call_path"),
    )
    rule_id = check_string(boundary["rule_id"], "boundary.rule_id")
    declared = check_string(boundary["declared"], "boundary.declared")
    observed = check_string(boundary["observed"], "boundary.observed")
    evidence_step = check_int(boundary["evidence_step"], "boundary.evidence_step", minimum=0)
    if evidence_step >= len(actions):
        raise _fail(
            "boundary.evidence_step",
            "evidence_step %d is outside the trace 0..%d" % (evidence_step, len(actions) - 1),
        )
    call_path = check_sequence(boundary["call_path"], "boundary.call_path")
    if not call_path:
        raise _fail("boundary.call_path", "must not be empty")
    for index, hop in enumerate(call_path):
        check_string(hop, "boundary.call_path[%d]" % index)

    rules = (Rule(rule_id=rule_id, kind=None, matcher={"declared": declared}),)
    evidence = (
        Evidence(step=evidence_step + 1, rule_id=rule_id, excerpt=observed),
    )
    provenance = {
        "signature": signature,
        "manifest": manifest,
        "reproduction": reproduction,
        "claim": claim,
        "boundary_call_path": call_path,
    }
    return Document(
        source_format=FORMAT,
        source_digest=source_digest,
        subject={
            "kind": "ss58_hotkey",
            "id": miner["hotkey"],
            "netuid": fields["netuid"],
            "epoch": fields["epoch"],
        },
        actions=tuple(actions),
        rules=rules,
        evidence=evidence,
        provenance=provenance,
    )


def _fail(path: str, reason: str) -> IRModelError:
    return IRModelError(path, reason)
