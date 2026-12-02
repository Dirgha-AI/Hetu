"""TraceKit ``.tkb`` receipt adapter, ingest only.

The accepted envelope is derived from the published TraceKit receipt
specification (``tkb/1``): an Ed25519 signature over the RFC 8785 canonical
JSON body, an RFC 6962 Merkle inclusion proof and a C2SP signed note. No
TraceKit package is imported, vendored or executed; the shape below is written
from the specification and every field is read as data.

The IR **decrypts nothing and verifies nothing**. The receipt's own signature,
Merkle proof and signed note are copied verbatim into ``provenance`` (with
``proof_present`` recording that a proof accompanied the receipt); IR never
interprets them. ``seq`` is 0-based on the TraceKit wire and becomes the IR's
1-based ``step``.

Envelope shape (all members required)::

    tkb_version  "tkb/1"
    log          {origin, index, tree_size}
    subject      {kind, id}
    actions      [{seq, op, params, at_ms, outcome}]
    proof        {leaf_hash, root_hash, audit_path}
    note         C2SP signed note text
    signature    {alg: "ed25519", key_id, sig}
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ..model import (
    Action,
    Document,
    IRModelError,
    check_int,
    check_sequence,
    check_string,
    object_fields,
)

FORMAT = "tracekit"
TKB_VERSION = "tkb/1"


def detect(document: Any) -> bool:
    return isinstance(document, Mapping) and document.get("tkb_version") == TKB_VERSION


def parse(document: Mapping[str, Any], *, source_digest: str) -> Document:
    fields = object_fields(
        document,
        "$",
        ("tkb_version", "log", "subject", "actions", "proof", "note", "signature"),
    )
    if fields["tkb_version"] != TKB_VERSION:
        raise IRModelError("$", "tkb_version must be %r, got %r" % (TKB_VERSION, fields["tkb_version"]))

    log = object_fields(fields["log"], "log", ("origin", "index", "tree_size"))
    check_string(log["origin"], "log.origin")
    index = check_int(log["index"], "log.index", minimum=0)
    tree_size = check_int(log["tree_size"], "log.tree_size", minimum=1)
    if index >= tree_size:
        raise IRModelError(
            "log.index", "index %d is outside tree_size %d" % (index, tree_size)
        )

    subject = object_fields(fields["subject"], "subject", ("kind", "id"))
    check_string(subject["kind"], "subject.kind")
    check_string(subject["id"], "subject.id")

    actions: list[Action] = []
    for position, item in enumerate(check_sequence(fields["actions"], "actions")):
        path = "actions[%d]" % position
        recorded = object_fields(item, path, ("seq", "op", "params", "at_ms", "outcome"))
        seq = check_int(recorded["seq"], path + ".seq", minimum=0)
        if seq != position:
            raise IRModelError(
                path + ".seq",
                "tracekit seq must be contiguous from 0, expected %d, got %d" % (position, seq),
            )
        check_string(recorded["op"], path + ".op")
        check_int(recorded["at_ms"], path + ".at_ms", minimum=0)
        check_string(recorded["outcome"], path + ".outcome")
        actions.append(
            Action(
                step=seq + 1,
                tool=recorded["op"],
                args=recorded["params"],
                ts=recorded["at_ms"],
                effect=recorded["outcome"],
            )
        )
    if not actions:
        raise IRModelError("actions", "must contain at least one action")

    proof = object_fields(fields["proof"], "proof", ("leaf_hash", "root_hash", "audit_path"))
    check_string(proof["leaf_hash"], "proof.leaf_hash")
    check_string(proof["root_hash"], "proof.root_hash")
    audit_path = check_sequence(proof["audit_path"], "proof.audit_path")
    for position, node in enumerate(audit_path):
        check_string(node, "proof.audit_path[%d]" % position)

    note = check_string(fields["note"], "note")
    signature = object_fields(fields["signature"], "signature", ("alg", "key_id", "sig"))
    if signature["alg"] != "ed25519":
        raise IRModelError("signature.alg", "must be 'ed25519', got %r" % (signature["alg"],))
    check_string(signature["key_id"], "signature.key_id")
    check_string(signature["sig"], "signature.sig")

    provenance = {
        "log": log,
        "inclusion_proof": proof,
        "proof_present": True,
        "receipt_signature": signature,
        "note": note,
    }
    return Document(
        source_format=FORMAT,
        source_digest=source_digest,
        subject={"kind": subject["kind"], "id": subject["id"]},
        actions=tuple(actions),
        provenance=provenance,
    )
