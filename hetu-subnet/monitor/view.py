#!/usr/bin/env python3
"""Shared value types for the monitor: findings, log views and state order.

A **view** is one mirror's or witness's snapshot of the public log: the
signed epoch heads it serves and, when published, the verdict array each
head commits to. The auditor and the split-view detector both consume
views; neither fetches anything itself.

States are ordered ``ok < degraded < split``. ``degraded`` means the log
could not be fully checked (a missing file, a stale checkpoint, a broken
signature); ``split`` means two signed heads contradict each other.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ledger.head import HeadError, head_digest, validate_head  # noqa: E402
from ledger.transparency import load_epochs  # noqa: E402

STATES = ("ok", "degraded", "split")
_RANK = {"ok": 0, "degraded": 1, "split": 2}


class MonitorError(ValueError):
    """Base class for monitor failures."""


def worst_state(states: Sequence[str]) -> str:
    """The highest-ranked state in ``states`` (``ok`` for an empty input)."""
    worst = "ok"
    for state in states:
        if state not in _RANK:
            raise MonitorError("unknown monitor state %r" % (state,))
        if _RANK[state] > _RANK[worst]:
            worst = state
    return worst


def state_exit_code(state: str) -> int:
    """Process exit code for a state: 0 ok, 2 degraded, 3 split."""
    if state not in _RANK:
        raise MonitorError("unknown monitor state %r" % (state,))
    return {"ok": 0, "degraded": 2, "split": 3}[state]


@dataclass(frozen=True)
class Finding:
    """One invariant failure, with enough context to act on it.

    ``severity`` is ``degraded`` (cannot check) or ``split`` (contradiction).
    ``evidence`` is JSON-ready and carries the conflicting signed artefacts
    or proof fragments when the finding is a split.
    """

    code: str
    severity: str
    detail: str
    epoch: int | None = None
    evidence: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if self.severity not in ("degraded", "split"):
            raise MonitorError("finding severity must be degraded or split, got %r" % (self.severity,))

    def to_dict(self) -> dict:
        out: dict[str, Any] = {
            "code": self.code,
            "severity": self.severity,
            "detail": self.detail,
        }
        if self.epoch is not None:
            out["epoch"] = self.epoch
        if self.evidence is not None:
            out["evidence"] = dict(self.evidence)
        return out


def head_summary(head: Mapping[str, Any], mirror: str | None = None) -> dict:
    """JSON-ready summary of one signed head, including the head itself."""
    try:
        validate_head(head)
        digest = head_digest(head)
    except HeadError:
        digest = None
    summary = {
        "epoch": head.get("epoch"),
        "tree_size": head.get("tree_size"),
        "root_hex": head.get("root_hex"),
        "head_digest": digest,
        "issued_at": head.get("issued_at"),
        "signer": head.get("signer"),
        "head": dict(head),
    }
    if mirror is not None:
        summary["mirror"] = mirror
    return summary


def signer_findings(
    heads: Sequence[Mapping[str, Any]], allowed: Sequence[str], scope: str = ""
) -> list[Finding]:
    """Heads whose signer is outside the pinned set, as degraded findings."""
    allowed_set = {key.lower() for key in allowed}
    findings: list[Finding] = []
    for head in heads:
        signer = head.get("signer") if isinstance(head, Mapping) else None
        if isinstance(signer, str) and signer.lower() not in allowed_set:
            findings.append(
                Finding(
                    "SIGNER_MISMATCH",
                    "degraded",
                    "%shead signed by %s, not in the pinned set" % (scope, signer),
                    head.get("epoch"),
                )
            )
    return findings


def _order_key(head: Any) -> tuple[int, int]:
    if not isinstance(head, Mapping):
        return (-1, -1)
    epoch = head.get("epoch")
    size = head.get("tree_size")
    return (
        epoch if isinstance(epoch, int) and not isinstance(epoch, bool) else -1,
        size if isinstance(size, int) and not isinstance(size, bool) else -1,
    )


@dataclass
class View:
    """One source's snapshot of the public log."""

    name: str
    heads: list[dict] = field(default_factory=list)
    verdicts: dict[int, list] = field(default_factory=dict)
    cosignatures: list[dict] = field(default_factory=list)

    def ordered_heads(self) -> list[dict]:
        """Heads sorted by (epoch, tree_size); malformed heads sort first."""
        return sorted(self.heads, key=_order_key)

    def latest_head(self) -> dict | None:
        ordered = self.ordered_heads()
        return ordered[-1] if ordered else None

    def verdicts_for(self, epoch: Any) -> list | None:
        if not isinstance(epoch, int) or isinstance(epoch, bool):
            return None
        return self.verdicts.get(epoch)

    @classmethod
    def from_directory(cls, directory: Path | str, name: str | None = None) -> "View":
        """Load a view from the transparency layout.

        ``<dir>/<epoch>.head.json`` plus ``<epoch>.verdicts.json`` (or a
        ``heads/`` subdirectory holding the heads, as the validator writes
        them). Raises ``TransparencyError`` when the directory is unusable.
        """
        records = load_epochs(directory)
        return cls(
            name=name or Path(directory).name,
            heads=[dict(record.head) for record in records],
            verdicts={record.head["epoch"]: list(record.verdicts) for record in records},
        )
