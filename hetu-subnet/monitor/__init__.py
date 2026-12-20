#!/usr/bin/env python3
"""Monitor and auditor for the public epoch log.

Public surface:

* ``monitor.view`` -- findings, log views and the ``ok < degraded < split``
  state order shared by the rest of the package.
* ``monitor.auditor`` -- offline invariant checks over one view: signature
  validity, append-only chain, checkpoint monotonicity, RFC 6962
  consistency, head-to-verdict binding and issuance timing.
* ``monitor.splitview`` -- pairwise comparison of mirrors and witness
  cosignature verification; explicit split evidence or an honest
  agreement result.
* ``monitor.daemon`` -- the periodic loop with an injectable clock,
  transport and sleep, writing an append-only, digest-chained JSONL log.

Nothing in this package contacts the network; transports are supplied by
the caller.
"""

from __future__ import annotations

from monitor.auditor import AuditReport, audit_view, audit_views
from monitor.daemon import Monitor, MonitorLog, MonitorLogError, directory_transport, record_digest
from monitor.splitview import (
    COSIGNATURE_DOMAIN,
    SplitReport,
    SplitViewError,
    cosignature_message,
    detect_split_view,
    sign_cosignature,
    verify_cosignature,
)
from monitor.cli import REPORT_SCHEMA, audit_once, exit_code_for
from monitor.state import STATE_SCHEMA, AuditState, StateError
from monitor.view import Finding, MonitorError, View, head_summary, state_exit_code, worst_state

__all__ = [
    "REPORT_SCHEMA",
    "STATE_SCHEMA",
    "AuditReport",
    "AuditState",
    "StateError",
    "audit_once",
    "exit_code_for",
    "COSIGNATURE_DOMAIN",
    "Finding",
    "Monitor",
    "MonitorError",
    "MonitorLog",
    "MonitorLogError",
    "SplitReport",
    "SplitViewError",
    "View",
    "audit_view",
    "audit_views",
    "cosignature_message",
    "detect_split_view",
    "directory_transport",
    "head_summary",
    "record_digest",
    "sign_cosignature",
    "state_exit_code",
    "verify_cosignature",
    "worst_state",
]
