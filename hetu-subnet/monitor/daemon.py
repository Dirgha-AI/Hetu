#!/usr/bin/env python3
"""Periodic monitor loop over the public log, with an append-only result log.

The monitor is the daemon-shaped half of the audit role:

    transport -> views -> auditor (per view) + split-view detector (across views)
              -> one record appended to the monitor log

Every dependency that touches the outside world is injected:

* ``transport(source) -> View`` -- fetches one source's heads and verdicts;
  a directory reader is provided, and a failure is a ``degraded`` finding,
  never a crash;
* ``clock() -> seconds`` -- timestamps every record and drives the
  issuance-timing checks;
* ``sleep(seconds)`` -- pacing between cycles.

The monitor log is JSON Lines. Each record carries ``seq``, the previous
record's digest (``prev_record_digest``) and its own BLAKE3
``record_digest`` over the RFC 8785 canonical form, so the log is
append-only in the verifiable sense: editing, reordering or deleting a
record breaks every later record's chain. (Truncating the tail is only
detectable against an externally kept tip digest.) A single writer is
assumed.

Alert states and exit codes: ``ok`` 0, ``degraded`` 2, ``split`` 3.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from verifier.verify_witness import blake3_hex, canonicalise  # noqa: E402

from monitor.auditor import DEFAULT_FUTURE_SKEW, DEFAULT_MAX_AGE, audit_view  # noqa: E402
from monitor.splitview import detect_split_view  # noqa: E402
from monitor.view import (  # noqa: E402
    Finding,
    MonitorError,
    View,
    signer_findings,
    state_exit_code,
    worst_state,
)

MONITOR_SCHEMA = "hetu-monitor/1"


class MonitorLogError(ValueError):
    """The monitor log is malformed or its append-only chain is broken."""


def record_digest(record: Mapping[str, Any]) -> str:
    """BLAKE3 over the canonical record without its own digest member."""
    body = {key: value for key, value in record.items() if key != "record_digest"}
    return blake3_hex(canonicalise(body))


class MonitorLog:
    """Append-only JSONL log of monitor records, chained by digest."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)

    def read(self) -> list[dict]:
        """Parse and verify the whole log; raise on any break."""
        if not self.path.exists():
            return []
        records: list[dict] = []
        previous: str | None = None
        text = self.path.read_text(encoding="utf-8")
        for line_number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise MonitorLogError("line %d is not JSON: %s" % (line_number, exc)) from exc
            if not isinstance(record, dict):
                raise MonitorLogError("line %d is not a record object" % line_number)
            if record.get("seq") != len(records):
                raise MonitorLogError(
                    "line %d has seq %r, expected %d" % (line_number, record.get("seq"), len(records))
                )
            if record.get("prev_record_digest") != previous:
                raise MonitorLogError("line %d does not chain to its predecessor" % line_number)
            if record.get("record_digest") != record_digest(record):
                raise MonitorLogError("line %d digest does not match its contents" % line_number)
            previous = record["record_digest"]
            records.append(record)
        return records

    def append(self, record: Mapping[str, Any]) -> dict:
        """Normalise, chain and durably append one record; return it."""
        existing = self.read()
        body = dict(record)
        body.pop("record_digest", None)
        body.pop("seq", None)
        body.pop("prev_record_digest", None)
        body.update(
            {
                "schema": MONITOR_SCHEMA,
                "seq": len(existing),
                "prev_record_digest": existing[-1]["record_digest"] if existing else None,
            }
        )
        # Digest the JSON round-trip so a re-read recomputes the same bytes.
        body = json.loads(json.dumps(body, sort_keys=True, allow_nan=False))
        body["record_digest"] = record_digest(body)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(body, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        return body


def directory_transport(paths: Mapping[str, Path]) -> Callable[[str], View]:
    """A transport serving each named source from a transparency-layout dir."""
    mapping = {name: Path(path) for name, path in paths.items()}

    def transport(source: str) -> View:
        if source not in mapping:
            raise MonitorError("unknown source %r" % (source,))
        return View.from_directory(mapping[source], name=source)

    return transport


class Monitor:
    """One periodic check: fetch views, audit them, compare them, log a record."""

    def __init__(
        self,
        sources: Sequence[str],
        transport: Callable[[str], View],
        log: MonitorLog,
        *,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        interval: float = 60.0,
        head_keys: Sequence[str] = (),
        witness_keys: Sequence[str] = (),
        min_cosignatures: int = 0,
        max_age: int = DEFAULT_MAX_AGE,
        future_skew: int = DEFAULT_FUTURE_SKEW,
    ) -> None:
        self.sources = list(sources)
        self.transport = transport
        self.log = log
        self.clock = clock
        self.sleep = sleep
        self.interval = interval
        self.head_keys = [key.lower() for key in head_keys]
        self.witness_keys = [key.lower() for key in witness_keys]
        self.min_cosignatures = min_cosignatures
        self.max_age = max_age
        self.future_skew = future_skew

    def _pinned_signer(self) -> str | None:
        return self.head_keys[0] if len(self.head_keys) == 1 else None

    def check_once(self) -> dict:
        """Run one cycle and append its record; never raises for a bad log."""
        now = int(self.clock())
        views: list[View] = []
        findings: list[Finding] = []
        for source in self.sources:
            try:
                view = self.transport(source)
            except Exception as exc:  # a source failure is data, not a crash
                findings.append(
                    Finding("SOURCE_UNAVAILABLE", "degraded", "%s: %s" % (source, exc))
                )
                continue
            if not isinstance(view, View):
                raise MonitorError(
                    "transport returned %s for %r, expected View" % (type(view).__name__, source)
                )
            if self.head_keys:
                findings.extend(signer_findings(view.heads, self.head_keys, scope=source + ": "))
            views.append(view)

        audits = [
            audit_view(
                view,
                expected_signer=self._pinned_signer(),
                now=now,
                max_age=self.max_age,
                future_skew=self.future_skew,
            )
            for view in views
        ]
        split = detect_split_view(
            views,
            expected_signer=self._pinned_signer(),
            witness_keys=self.witness_keys,
            min_cosignatures=self.min_cosignatures,
        )
        findings.extend(split.findings)
        state = worst_state([audit.state for audit in audits] + [split.state])
        record = {
            "observed_at": now,
            "state": state,
            "exit_code": state_exit_code(state),
            "findings": [finding.to_dict() for finding in findings],
            "audits": [audit.to_dict() for audit in audits],
            "split": split.to_dict(),
        }
        return self.log.append(record)

    def run(self, cycles: int | None = None) -> list[dict]:
        """Run ``cycles`` checks (``None`` = forever), sleeping between them."""
        records: list[dict] = []
        completed = 0
        while cycles is None or completed < cycles:
            records.append(self.check_once())
            completed += 1
            if cycles is None or completed < cycles:
                self.sleep(self.interval)
        return records


def _parse_source(argument: str) -> tuple[str, Path]:
    if "=" in argument:
        name, _, path = argument.partition("=")
        if not name or not path:
            raise argparse.ArgumentTypeError("source must be NAME=PATH or PATH: %r" % argument)
        return name, Path(path)
    return Path(argument).name, Path(argument)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="monitor",
        description="Run the public-log monitor loop against offline directory views.",
        epilog="exit codes: 0 ok, 2 degraded, 3 split (worst state observed)",
    )
    parser.add_argument(
        "--source",
        action="append",
        required=True,
        metavar="[NAME=]PATH",
        help="mirror directory in the transparency layout (repeatable)",
    )
    parser.add_argument("--log", required=True, type=Path, help="append-only JSONL monitor log")
    parser.add_argument("--cycles", type=int, default=1, help="checks to run (0 = until interrupted)")
    parser.add_argument("--interval", type=float, default=60.0, help="seconds between checks")
    parser.add_argument("--head-key", action="append", default=[], help="pinned epoch-head signer hex (repeatable)")
    parser.add_argument("--witness-key", action="append", default=[], help="pinned witness cosigner hex (repeatable)")
    parser.add_argument("--min-cosignatures", type=int, default=0, help="distinct witness cosignatures required")
    parser.add_argument(
        "--max-age", type=int, default=DEFAULT_MAX_AGE, help="maximum age of the newest head in seconds"
    )
    parser.add_argument("--now", type=int, default=None, help="fixed clock (Unix seconds) for reproducible runs")
    args = parser.parse_args(argv)

    paths: dict[str, Path] = {}
    for argument in args.source:
        try:
            name, path = _parse_source(argument)
        except argparse.ArgumentTypeError as exc:
            parser.error(str(exc))
        if name in paths:
            parser.error("duplicate source name %r" % name)
        paths[name] = path

    log = MonitorLog(args.log)
    try:
        log.read()
    except MonitorLogError as exc:
        print("monitor log is not append-only: %s" % exc, file=sys.stderr)
        return 2

    monitor = Monitor(
        list(paths),
        directory_transport(paths),
        log,
        clock=(lambda: args.now) if args.now is not None else time.time,
        interval=args.interval,
        head_keys=args.head_key,
        witness_keys=args.witness_key,
        min_cosignatures=args.min_cosignatures,
        max_age=args.max_age,
    )
    try:
        records = monitor.run(cycles=None if args.cycles == 0 else args.cycles)
    except KeyboardInterrupt:
        print("monitor interrupted", file=sys.stderr)
        return 2
    for record in records:
        print(
            "seq=%d observed_at=%d state=%s exit=%d"
            % (record["seq"], record["observed_at"], record["state"], record["exit_code"])
        )
        for finding in record["findings"]:
            print("  %s [%s] %s" % (finding["code"], finding["severity"], finding["detail"]))
    return state_exit_code(worst_state(record["state"] for record in records))


if __name__ == "__main__":
    raise SystemExit(main())
