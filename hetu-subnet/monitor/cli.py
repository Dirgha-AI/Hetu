#!/usr/bin/env python3
"""``dirgha-witness monitor`` -- watch a public log's signed checkpoints, offline.

This is the operator-facing half of HET-08:

    dirgha-witness monitor --log DIR --once
    dirgha-witness monitor --log DIR --mirror b=DIR-B --interval 60

Each run loads the log view(s), runs the auditor's per-view invariants, the
pairwise split-view comparison across mirrors, and the persisted-state
checks (rollback, same-size root contradiction, epoch rollback), then
writes the small state file and exits.

Exit codes are the published contract:

===  =====================================================================
0    clean: every invariant held and the tip advanced monotonically
1    integrity finding: split view, equivocation, rollback, or a log that
     could not be fully checked (fail closed)
2    operational error: unreadable log, corrupt state, bad arguments,
     unwritable state
===  =====================================================================

``--json`` prints exactly one JSON report object on stdout.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from monitor.auditor import DEFAULT_FUTURE_SKEW, DEFAULT_MAX_AGE, audit_view  # noqa: E402
from monitor.splitview import SplitReport, detect_split_view  # noqa: E402
from monitor.state import AuditState, StateError  # noqa: E402
from monitor.view import Finding, View, head_summary, state_exit_code, worst_state  # noqa: E402

REPORT_SCHEMA = "hetu-monitor-report/1"


class MonitorCliError(RuntimeError):
    """An operational failure that must exit 2."""


def exit_code_for(state: str) -> int:
    """Published CLI contract: 0 clean, 1 integrity finding."""
    return state_exit_code(state) if state == "ok" else 1


def _load_view(path: Path, name: str | None) -> View:
    try:
        return View.from_directory(path, name=name)
    except (OSError, ValueError) as exc:
        raise MonitorCliError("cannot load log %s: %s" % (path, exc)) from exc


def _parse_mirror(argument: str) -> tuple[str, Path]:
    if "=" in argument:
        name, _, path = argument.partition("=")
        if not name or not path:
            raise argparse.ArgumentTypeError("mirror must be NAME=PATH or PATH: %r" % argument)
        return name, Path(path)
    return Path(argument).name, Path(argument)


def audit_once(
    *,
    log: Path | str,
    mirrors: Sequence[str] = (),
    state_path: Path | str | None = None,
    now: int | None = None,
    head_keys: Sequence[str] = (),
    witness_keys: Sequence[str] = (),
    min_cosignatures: int = 0,
    max_age: int = DEFAULT_MAX_AGE,
    future_skew: int = DEFAULT_FUTURE_SKEW,
    persist: bool = True,
) -> dict[str, Any]:
    """Run one check; return the JSON-ready report (raises on operational error)."""
    log = Path(log)
    state_path = Path(state_path) if state_path is not None else Path("dirgha-witness-monitor-state.json")
    reference_now = int(time.time()) if now is None else int(now)

    primary = _load_view(log, log.name)
    views = [primary]
    for argument in mirrors:
        try:
            name, path = _parse_mirror(argument)
        except argparse.ArgumentTypeError as exc:
            raise MonitorCliError(str(exc)) from exc
        views.append(_load_view(path, name))

    try:
        state = AuditState.load(state_path, log=str(log.resolve()))
    except StateError as exc:
        raise MonitorCliError("state is corrupt: %s" % exc) from exc

    pins = [key.lower() for key in head_keys]
    expected_signer = pins[0] if pins else None

    audits = [
        audit_view(
            view,
            expected_signer=expected_signer,
            now=reference_now,
            max_age=max_age,
            future_skew=future_skew,
        )
        for view in views
    ]
    findings: list[Finding] = []
    for audit in audits:
        findings.extend(audit.findings)

    if len(views) > 1:
        split = detect_split_view(
            views,
            expected_signer=expected_signer,
            witness_keys=witness_keys,
            min_cosignatures=min_cosignatures,
        )
        findings.extend(split.findings)
    else:
        split = SplitReport()
        latest = views[0].latest_head()
        split.mirrors[views[0].name] = head_summary(latest)["head_digest"] if latest else None

    findings.extend(state.observe_all(views, reference_now))

    state_name = worst_state([audit.state for audit in audits] + [split.state])
    state_name = worst_state([state_name] + [finding.severity for finding in findings])
    code = exit_code_for(state_name)

    if persist and code == 0:
        state.log = state.log or str(log.resolve())
        try:
            state.save(state_path)
        except StateError as exc:
            raise MonitorCliError(str(exc)) from exc

    return {
        "schema": REPORT_SCHEMA,
        "log": str(log),
        "state_file": str(state_path),
        "observed_at": reference_now,
        "state": state_name,
        "exit_code": code,
        "findings": [finding.to_dict() for finding in findings],
        "audits": [audit.to_dict() for audit in audits],
        "split": split.to_dict(),
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dirgha-witness monitor",
        description="Watch a public log's signed checkpoints for equivocation, split view and rollback.",
        epilog="exit codes: 0 clean, 1 integrity finding (split/equivocation/degraded), 2 error",
    )
    parser.add_argument("--log", required=True, type=Path, help="log view directory to watch (transparency layout)")
    parser.add_argument(
        "--mirror",
        action="append",
        default=[],
        metavar="[NAME=]PATH",
        help="additional mirror to compare against (repeatable)",
    )
    parser.add_argument(
        "--state",
        type=Path,
        default=Path("dirgha-witness-monitor-state.json"),
        help="local audit state file (default: ./dirgha-witness-monitor-state.json)",
    )
    parser.add_argument("--once", action="store_true", help="run exactly one check and exit")
    parser.add_argument("--interval", type=float, default=None, help="seconds between checks (loops)")
    parser.add_argument("--cycles", type=int, default=0, help="with --interval: checks to run (0 = forever)")
    parser.add_argument("--json", action="store_true", help="print one JSON report object on stdout")
    parser.add_argument("--head-key", action="append", default=[], help="pinned epoch-head signer hex (repeatable)")
    parser.add_argument("--witness-key", action="append", default=[], help="pinned witness cosigner hex (repeatable)")
    parser.add_argument("--min-cosignatures", type=int, default=0, help="distinct witness cosignatures required")
    parser.add_argument("--max-age", type=int, default=DEFAULT_MAX_AGE, help="maximum age of the newest head (s)")
    parser.add_argument("--now", type=int, default=None, help="fixed clock (Unix seconds) for reproducible runs")
    return parser


def _print_human(report: Mapping[str, Any]) -> None:
    print(
        "log=%s state=%s exit=%d findings=%d"
        % (report["log"], report["state"], report["exit_code"], len(report["findings"]))
    )
    for finding in report["findings"]:
        print("  %s [%s] %s" % (finding["code"], finding["severity"], finding["detail"]))


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "monitor":
        argv = argv[1:]
    parser = _parser()
    args = parser.parse_args(argv)
    if args.once and args.interval is not None:
        parser.error("--once and --interval are mutually exclusive")
    if not args.once and args.interval is None:
        parser.error("one of --once or --interval is required")
    if args.interval is not None and args.interval < 0:
        parser.error("--interval must be non-negative")

    def check() -> dict[str, Any]:
        return audit_once(
            log=args.log,
            mirrors=args.mirror,
            state_path=args.state,
            now=args.now,
            head_keys=args.head_key,
            witness_keys=args.witness_key,
            min_cosignatures=args.min_cosignatures,
            max_age=args.max_age,
        )

    cycles = 1 if args.once else args.cycles
    completed = 0
    last: dict[str, Any] | None = None
    try:
        while cycles == 0 or completed < cycles:
            report = check()
            last = report
            if args.json:
                print(json.dumps(report, sort_keys=True))
            else:
                _print_human(report)
            completed += 1
            if report["exit_code"] != 0:
                return report["exit_code"]
            if cycles == 0 or completed < cycles:
                assert args.interval is not None
                time.sleep(args.interval)
    except MonitorCliError as exc:
        print("dirgha-witness monitor: %s" % exc, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("dirgha-witness monitor: interrupted", file=sys.stderr)
        return 2
    return last["exit_code"] if last else 0


if __name__ == "__main__":
    raise SystemExit(main())
