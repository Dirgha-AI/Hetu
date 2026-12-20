#!/usr/bin/env python3
"""Offline auditor for the public epoch log.

The auditor is the read-only half of the monitor. It takes one view of the
public log -- signed epoch heads plus, when published, the verdict array
each head commits to -- and checks every invariant a transparency log must
keep no matter who operates it:

* **signature validity** -- every head verifies under its own signer and,
  when a head key is pinned, under that key;
* **append-only** -- epochs advance by one, the tree never shrinks, and each
  head names its predecessor's digest, so no history can be rewritten
  without breaking the chain;
* **checkpoint monotonicity** -- a head at an unchanged tree size must carry
  the unchanged root, and issuance time never moves backwards;
* **consistency** -- a later tree really extends the earlier one: the
  RFC 6962 consistency proof is re-derived from the published leaves and
  verified against both signed roots;
* **binding** -- ``tree_size``, ``root_hex`` and ``verdicts_digest`` match
  the verdict array the head claims to commit to, and spot inclusion proofs
  re-derive the root;
* **issuance timing** -- no head is from the future and the newest head is
  not older than ``max_age``.

A contradiction between two signed artefacts (a rewritten chain link, a
root that does not match its leaves, a failed consistency proof) is a
``split`` finding: the log has forked. Anything that merely prevents a
check (missing verdicts, a bad signature, a stale head) is ``degraded``.
The audit state is the worst severity found. Nothing here touches the
network.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from verifier.verify_witness import canonicalise  # noqa: E402

from ledger.head import HeadError, head_digest, validate_head, verify_head, verdicts_digest  # noqa: E402
from ledger.merkle import (  # noqa: E402
    EMPTY_ROOT_HEX,
    MerkleTree,
    ProofError,
    verify_consistency,
    verify_inclusion,
)
from monitor.view import (  # noqa: E402
    Finding,
    View,
    head_summary,
    signer_findings,
    state_exit_code,
    worst_state,
)

DEFAULT_MAX_AGE = 86400
DEFAULT_FUTURE_SKEW = 300
INCLUSION_SPOTS = 3


@dataclass
class AuditReport:
    """Result of auditing one view."""

    view: str
    state: str
    findings: list[Finding] = field(default_factory=list)
    signer: str | None = None
    signer_source: str = "tofu"
    heads: int = 0
    latest_epoch: int | None = None
    latest_tree_size: int | None = None
    chain_digests: list[str] = field(default_factory=list)
    consistency: list[dict] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.state == "ok"

    def to_dict(self) -> dict:
        return {
            "view": self.view,
            "state": self.state,
            "ok": self.ok,
            "signer": self.signer,
            "signer_source": self.signer_source,
            "heads": self.heads,
            "latest_epoch": self.latest_epoch,
            "latest_tree_size": self.latest_tree_size,
            "chain_digests": list(self.chain_digests),
            "consistency": [dict(check) for check in self.consistency],
            "findings": [finding.to_dict() for finding in self.findings],
        }


def _finding(
    code: str,
    severity: str,
    detail: str,
    epoch: Any = None,
    evidence: Mapping[str, Any] | None = None,
) -> Finding:
    return Finding(
        code=code,
        severity=severity,
        detail=detail,
        epoch=epoch if isinstance(epoch, int) and not isinstance(epoch, bool) else None,
        evidence=evidence,
    )


def _leaves(verdicts: Sequence[Mapping[str, Any]]) -> list[bytes]:
    return [canonicalise(entry) for entry in verdicts]


def _binding_findings(view: View, head: Mapping[str, Any]) -> list[Finding]:
    """Head-to-verdict binding: size, Merkle root, verdict digest, inclusion."""
    epoch = head["epoch"]
    verdicts = view.verdicts_for(epoch)
    if verdicts is None:
        return [
            _finding(
                "MISSING_VERDICTS",
                "degraded",
                "epoch %d: no published verdicts; head binding and consistency cannot be checked" % epoch,
                epoch,
            )
        ]
    findings: list[Finding] = []
    if head["tree_size"] != len(verdicts):
        findings.append(
            _finding(
                "BINDING_SIZE",
                "degraded",
                "epoch %d: head commits to %d verdicts, %d published"
                % (epoch, head["tree_size"], len(verdicts)),
                epoch,
                {"head_tree_size": head["tree_size"], "published": len(verdicts)},
            )
        )
    leaves = _leaves(verdicts)
    tree = MerkleTree.from_leaves(leaves)
    root = tree.root_hex()
    if root != head["root_hex"]:
        findings.append(
            _finding(
                "BINDING_ROOT",
                "split",
                "epoch %d: signed root %s does not commit to the published verdicts (recomputed %s)"
                % (epoch, head["root_hex"], root),
                epoch,
                {"signed_root_hex": head["root_hex"], "recomputed_root_hex": root, "tree_size": len(verdicts)},
            )
        )
    digest = verdicts_digest(verdicts)
    if digest != head["verdicts_digest"]:
        findings.append(
            _finding(
                "BINDING_VERDICTS_DIGEST",
                "split",
                "epoch %d: signed verdicts_digest does not match the published verdicts" % epoch,
                epoch,
                {"signed_verdicts_digest": head["verdicts_digest"], "recomputed": digest},
            )
        )
    for index in _inclusion_spots(len(verdicts)):
        try:
            proof = tree.inclusion_proof(index)
            ok = verify_inclusion(leaves[index], index, len(verdicts), proof, head["root_hex"])
        except ProofError as exc:
            findings.append(
                _finding("INCLUSION_MALFORMED", "degraded", "epoch %d: %s" % (epoch, exc), epoch)
            )
            continue
        if not ok:
            findings.append(
                _finding(
                    "INCLUSION_FAILED",
                    "split",
                    "epoch %d: inclusion proof for leaf %d does not re-derive the signed root"
                    % (epoch, index),
                    epoch,
                    {
                        "index": index,
                        "leaf_hex": leaves[index].hex(),
                        "proof": [element.hex() for element in proof],
                        "signed_root_hex": head["root_hex"],
                    },
                )
            )
    return findings


def _inclusion_spots(size: int) -> list[int]:
    if size <= 0:
        return []
    spots = {0, size // 2, size - 1}
    return sorted(spots)[:INCLUSION_SPOTS]


def _consistency_check(
    view: View,
    previous: Mapping[str, Any],
    current: Mapping[str, Any],
) -> tuple[dict | None, Finding | None]:
    """Re-derive a consistency proof from the current epoch's published leaves."""
    m = previous["tree_size"]
    n = current["tree_size"]
    if m == 0:
        if previous["root_hex"] != EMPTY_ROOT_HEX:
            return None, _finding(
                "INCONSISTENT_EMPTY_ROOT",
                "split",
                "epoch %d: empty tree has root %s, expected %s"
                % (previous["epoch"], previous["root_hex"], EMPTY_ROOT_HEX),
                previous["epoch"],
            )
        return None, None
    if m >= n:
        return None, None
    verdicts = view.verdicts_for(current["epoch"])
    if verdicts is None:
        return None, _finding(
            "CONSISTENCY_UNCHECKED",
            "degraded",
            "epoch %d -> %d: no published verdicts for the newer head, consistency unproven"
            % (previous["epoch"], current["epoch"]),
            current["epoch"],
        )
    tree = MerkleTree.from_leaves(_leaves(verdicts))
    if tree.tree_size != n:
        # The binding check already reports the size mismatch; a proof over
        # the published tree would prove the wrong statement.
        return None, None
    proof = tree.consistency_proof(m)
    check = {
        "from_epoch": previous["epoch"],
        "to_epoch": current["epoch"],
        "from_size": m,
        "to_size": n,
        "from_root_hex": previous["root_hex"],
        "to_root_hex": current["root_hex"],
        "proof": [element.hex() for element in proof],
    }
    try:
        ok = verify_consistency(m, n, proof, previous["root_hex"], current["root_hex"])
    except ProofError as exc:
        check["ok"] = False
        return check, _finding(
            "CONSISTENCY_MALFORMED",
            "degraded",
            "epoch %d -> %d: %s" % (previous["epoch"], current["epoch"], exc),
            current["epoch"],
        )
    check["ok"] = ok
    if not ok:
        return check, _finding(
            "INCONSISTENT_HISTORY",
            "split",
            "epoch %d -> %d: signed roots are not append-only (consistency proof failed)"
            % (previous["epoch"], current["epoch"]),
            current["epoch"],
            {
                "from_head": head_summary(previous),
                "to_head": head_summary(current),
                "from_root_hex": previous["root_hex"],
                "to_root_hex": current["root_hex"],
                "from_size": m,
                "to_size": n,
                "proof": [element.hex() for element in proof],
            },
        )
    return check, None


def audit_view(
    view: View,
    *,
    expected_signer: str | None = None,
    now: int | None = None,
    max_age: int = DEFAULT_MAX_AGE,
    future_skew: int = DEFAULT_FUTURE_SKEW,
) -> AuditReport:
    """Check every invariant of one view; never raises on a bad log."""
    findings: list[Finding] = []
    heads = view.ordered_heads()
    report = AuditReport(view=view.name, state="ok", heads=len(heads))

    if not heads:
        findings.append(_finding("EMPTY_LOG", "degraded", "view %r publishes no epoch heads" % view.name))
        report.findings = findings
        report.state = worst_state(finding.severity for finding in findings)
        return report

    signers: set[str] = set()
    digests: list[str] = []
    previous: Mapping[str, Any] | None = None
    previous_digest: str | None = None

    for index, head in enumerate(heads):
        epoch = head.get("epoch") if isinstance(head, Mapping) else None
        try:
            validate_head(head)
        except HeadError as exc:
            findings.append(_finding("HEAD_MALFORMED", "degraded", "head %d: %s" % (index, exc), epoch))
            previous = None
            previous_digest = None
            continue

        try:
            signature_ok = verify_head(head)
        except HeadError as exc:
            findings.append(
                _finding("SIGNATURE_MALFORMED", "degraded", "epoch %d: %s" % (head["epoch"], exc), epoch)
            )
            signature_ok = False
        if not signature_ok:
            findings.append(
                _finding(
                    "SIGNATURE_INVALID",
                    "degraded",
                    "epoch %d: head signature does not verify" % head["epoch"],
                    epoch,
                )
            )
        if expected_signer is not None and head["signer"].lower() != expected_signer.lower():
            findings.append(
                _finding(
                    "SIGNER_MISMATCH",
                    "degraded",
                    "epoch %d: head signed by %s, pinned %s"
                    % (head["epoch"], head["signer"], expected_signer),
                    epoch,
                    {"signer": head["signer"], "pinned": expected_signer},
                )
            )
        signers.add(head["signer"])
        digest = head_digest(head)

        findings.extend(_binding_findings(view, head))

        if previous is not None:
            if head["epoch"] == previous["epoch"]:
                if digest != previous_digest:
                    findings.append(
                        _finding(
                            "DUPLICATE_EPOCH",
                            "split",
                            "epoch %d is published as two different signed heads" % head["epoch"],
                            epoch,
                            {"left": head_summary(previous), "right": head_summary(head)},
                        )
                    )
            elif head["epoch"] != previous["epoch"] + 1:
                findings.append(
                    _finding(
                        "CHAIN_GAP",
                        "degraded",
                        "epoch %d does not follow epoch %d" % (head["epoch"], previous["epoch"]),
                        epoch,
                    )
                )
            if head["tree_size"] < previous["tree_size"]:
                findings.append(
                    _finding(
                        "TREE_SIZE_SHRANK",
                        "split",
                        "epoch %d: tree size fell from %d to %d"
                        % (head["epoch"], previous["tree_size"], head["tree_size"]),
                        epoch,
                        {"left": head_summary(previous), "right": head_summary(head)},
                    )
                )
            if head["tree_size"] == previous["tree_size"] and head["root_hex"] != previous["root_hex"]:
                findings.append(
                    _finding(
                        "SAME_SIZE_DIFFERENT_ROOT",
                        "split",
                        "epoch %d: tree size stayed at %d but the signed root changed"
                        % (head["epoch"], head["tree_size"]),
                        epoch,
                        {"left": head_summary(previous), "right": head_summary(head)},
                    )
                )
            if previous_digest is not None and head["prev_head_digest"] != previous_digest:
                findings.append(
                    _finding(
                        "CHAIN_REWRITTEN",
                        "split",
                        "epoch %d: prev_head_digest does not name the previous signed head"
                        % head["epoch"],
                        epoch,
                        {
                            "left": head_summary(previous),
                            "right": head_summary(head),
                            "previous_head_digest": previous_digest,
                        },
                    )
                )
            if head["issued_at"] < previous["issued_at"]:
                findings.append(
                    _finding(
                        "ISSUED_AT_REGRESSION",
                        "degraded",
                        "epoch %d: issued_at %d precedes epoch %d's %d"
                        % (head["epoch"], head["issued_at"], previous["epoch"], previous["issued_at"]),
                        epoch,
                    )
                )
            check, finding = _consistency_check(view, previous, head)
            if check is not None:
                report.consistency.append(check)
            if finding is not None:
                findings.append(finding)

        digests.append(digest)
        previous = head
        previous_digest = digest

    latest = previous if previous is not None else None
    if latest is not None:
        report.latest_epoch = latest["epoch"]
        report.latest_tree_size = latest["tree_size"]
        reference_now = int(time.time()) if now is None else int(now)
        if latest["issued_at"] > reference_now + future_skew:
            findings.append(
                _finding(
                    "FUTURE_ISSUED_AT",
                    "degraded",
                    "epoch %d: issued_at %d is %d seconds in the future"
                    % (latest["epoch"], latest["issued_at"], latest["issued_at"] - reference_now),
                    latest["epoch"],
                )
            )
        if reference_now - latest["issued_at"] > max_age:
            findings.append(
                _finding(
                    "STALE_CHECKPOINT",
                    "degraded",
                    "epoch %d: newest head is %d seconds old (max %d)"
                    % (latest["epoch"], reference_now - latest["issued_at"], max_age),
                    latest["epoch"],
                    {"issued_at": latest["issued_at"], "now": reference_now, "max_age": max_age},
                )
            )

    if expected_signer is not None:
        report.signer = expected_signer.lower()
        report.signer_source = "pinned"
    elif signers:
        report.signer = sorted(signers)[0]
        report.signer_source = "tofu"
    if len(signers) > 1:
        findings.append(
            _finding(
                "SIGNER_MIX",
                "degraded",
                "heads are signed by %d different keys: %s" % (len(signers), ", ".join(sorted(signers))),
                evidence={"signers": sorted(signers)},
            )
        )

    report.chain_digests = digests
    report.findings = findings
    report.state = worst_state(finding.severity for finding in findings)
    return report


def audit_views(
    views: Sequence[View],
    *,
    expected_signer: str | None = None,
    now: int | None = None,
    max_age: int = DEFAULT_MAX_AGE,
    future_skew: int = DEFAULT_FUTURE_SKEW,
) -> list[AuditReport]:
    return [
        audit_view(view, expected_signer=expected_signer, now=now, max_age=max_age, future_skew=future_skew)
        for view in views
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="auditor",
        description="Audit one or more offline views of the public epoch log.",
        epilog="exit codes: 0 all views ok, 2 degraded, 3 split (fork or contradiction)",
    )
    parser.add_argument("--dir", action="append", required=True, type=Path, help="log view directory (repeatable)")
    parser.add_argument("--name", action="append", default=[], help="name for the matching --dir (optional)")
    parser.add_argument("--head-key", action="append", default=[], help="pinned epoch-head signer hex (repeatable)")
    parser.add_argument("--now", type=int, default=None, help="fixed clock for reproducible timing checks")
    parser.add_argument(
        "--max-age", type=int, default=DEFAULT_MAX_AGE, help="maximum age of the newest head in seconds"
    )
    parser.add_argument("--json", type=Path, default=None, help="write the reports to this file")
    args = parser.parse_args(argv)

    views = []
    for index, directory in enumerate(args.dir):
        name = args.name[index] if index < len(args.name) else None
        try:
            views.append(View.from_directory(directory, name=name))
        except (OSError, ValueError) as exc:
            print("cannot load view %s: %s" % (directory, exc), file=sys.stderr)
            return 2

    reports = []
    pins = [key.lower() for key in args.head_key]
    for view in views:
        report = audit_view(
            view,
            expected_signer=pins[0] if len(pins) == 1 else None,
            now=args.now,
            max_age=args.max_age,
        )
        if len(pins) > 1:
            # Several acceptable keys: audit unpinned, then require every
            # head signer to be in the set.
            report.findings.extend(signer_findings(view.heads, pins))
            report.state = worst_state(finding.severity for finding in report.findings)
            report.signer = None
            report.signer_source = "pinned"
        reports.append(report)
        _print_report(report)

    if args.json is not None:
        args.json.write_text(
            json.dumps([report.to_dict() for report in reports], indent=2, sort_keys=True),
            encoding="utf-8",
        )
    return state_exit_code(worst_state(report.state for report in reports))


def _print_report(report: AuditReport) -> None:
    print(
        "view=%s state=%s heads=%d latest_epoch=%s latest_tree_size=%s signer=%s (%s)"
        % (
            report.view,
            report.state,
            report.heads,
            report.latest_epoch,
            report.latest_tree_size,
            report.signer,
            report.signer_source,
        )
    )
    for finding in report.findings:
        print("  %s [%s] %s" % (finding.code, finding.severity, finding.detail))
    for check in report.consistency:
        print(
            "  consistency %d->%d: %s"
            % (check["from_epoch"], check["to_epoch"], "ok" if check["ok"] else "FAILED")
        )


if __name__ == "__main__":
    raise SystemExit(main())
