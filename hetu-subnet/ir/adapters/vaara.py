"""Vaara ``vaara.receipt/v1`` adapter, ingest only.

The accepted shape follows the published ``vaara.receipt/v1`` draft receipt:
an issuer block, a subject, a list of claims, a list of evidence references,
the recorded actions those references point at, and a data-integrity proof.
The shape is written from the draft specification; no Vaara package is
imported or executed and every member is treated as untrusted data.

The IR **decrypts nothing and verifies nothing**. ``issuer``, ``receipt_id``,
``issued_at`` and the receipt ``proof`` are carried verbatim in ``provenance``.
Each claim becomes a :class:`Rule` (``claim_id`` -> ``rule_id``): a claim with a
``predicate`` supplies the matcher kind and body, while a claim without one is
unattested and its ``statement`` is carried in the matcher. Each evidence
reference becomes :class:`Evidence`, binding a 1-based action ``step`` to the
claim it witnesses.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ..model import (
    Action,
    Document,
    Evidence,
    IRModelError,
    MATCHER_KINDS,
    Rule,
    check_int,
    check_sequence,
    check_string,
    object_fields,
)

FORMAT = "vaara"
SCHEMA = "vaara.receipt/v1"


def detect(document: Any) -> bool:
    return isinstance(document, Mapping) and document.get("schema") == SCHEMA


def parse(document: Mapping[str, Any], *, source_digest: str) -> Document:
    fields = object_fields(
        document,
        "$",
        (
            "schema",
            "receipt_id",
            "issued_at",
            "issuer",
            "subject",
            "claims",
            "evidence",
            "actions",
            "proof",
        ),
    )
    if fields["schema"] != SCHEMA:
        raise IRModelError("$", "schema must be %r, got %r" % (SCHEMA, fields["schema"]))
    check_string(fields["receipt_id"], "receipt_id")
    check_string(fields["issued_at"], "issued_at")

    issuer = object_fields(fields["issuer"], "issuer", ("id",), optional=("name",))
    check_string(issuer["id"], "issuer.id")
    subject = object_fields(fields["subject"], "subject", ("id",), optional=("kind",))
    check_string(subject["id"], "subject.id")
    subject_kind = subject.get("kind", "agent")
    check_string(subject_kind, "subject.kind")

    actions: list[Action] = []
    for position, item in enumerate(check_sequence(fields["actions"], "actions")):
        path = "actions[%d]" % position
        recorded = object_fields(item, path, ("step", "tool", "args"), optional=("ts", "effect"))
        step = check_int(recorded["step"], path + ".step", minimum=1)
        if step != position + 1:
            raise IRModelError(
                path + ".step",
                "vaara action steps must be contiguous from 1, expected %d, got %d"
                % (position + 1, step),
            )
        check_string(recorded["tool"], path + ".tool")
        actions.append(
            Action(
                step=step,
                tool=recorded["tool"],
                args=recorded["args"],
                ts=recorded.get("ts"),
                effect=recorded.get("effect"),
            )
        )
    if not actions:
        raise IRModelError("actions", "must contain at least one action")

    rules: list[Rule] = []
    for position, item in enumerate(check_sequence(fields["claims"], "claims")):
        path = "claims[%d]" % position
        claim = object_fields(item, path, ("claim_id",), optional=("statement", "predicate"))
        claim_id = check_string(claim["claim_id"], path + ".claim_id")
        predicate = claim.get("predicate")
        if predicate is None:
            statement = claim.get("statement")
            matcher: Mapping[str, Any] = {"statement": statement} if statement is not None else {}
            check_string(matcher["statement"], path + ".statement")
            rules.append(Rule(rule_id=claim_id, kind=None, matcher=matcher))
            continue
        if not isinstance(predicate, Mapping):
            raise IRModelError(path + ".predicate", "must be a JSON object")
        kind = predicate.get("kind")
        if kind is None:
            raise IRModelError(path + ".predicate.kind", "is required when a predicate is present")
        if kind not in MATCHER_KINDS:
            raise IRModelError(
                path + ".predicate.kind",
                "must be one of %s, got %r" % (", ".join(MATCHER_KINDS), kind),
            )
        rules.append(Rule(rule_id=claim_id, kind=kind, matcher=predicate))

    rule_ids = {rule.rule_id for rule in rules}
    evidence: list[Evidence] = []
    for position, item in enumerate(check_sequence(fields["evidence"], "evidence")):
        path = "evidence[%d]" % position
        ref = object_fields(item, path, ("ref", "claim_id", "step", "excerpt"))
        check_string(ref["ref"], path + ".ref")
        claim_id = check_string(ref["claim_id"], path + ".claim_id")
        if claim_id not in rule_ids:
            raise IRModelError(
                path + ".claim_id", "evidence references unknown claim %r" % claim_id
            )
        step = check_int(ref["step"], path + ".step", minimum=1)
        check_string(ref["excerpt"], path + ".excerpt")
        evidence.append(Evidence(step=step, rule_id=claim_id, excerpt=ref["excerpt"]))

    proof = object_fields(fields["proof"], "proof", ("type", "cryptosuite", "proofValue"))
    for name in ("type", "cryptosuite", "proofValue"):
        check_string(proof[name], "proof.%s" % name)

    provenance = {
        "receipt_id": fields["receipt_id"],
        "issued_at": fields["issued_at"],
        "issuer": issuer,
        "proof": proof,
    }
    return Document(
        source_format=FORMAT,
        source_digest=source_digest,
        subject={"kind": subject_kind, "id": subject["id"]},
        actions=tuple(actions),
        rules=tuple(rules),
        evidence=tuple(evidence),
        provenance=provenance,
    )
