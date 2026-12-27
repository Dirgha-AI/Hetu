"""Rego policy evaluation through the OPA CLI.

in-toto/witness embeds OPA to evaluate Rego policies over attestations. This
module integrates with the ``opa`` binary (``opa eval``) instead of embedding
an interpreter: when a policy carries a ``rego`` block, verification shells out
to OPA with the verification context as ``input``. When ``opa`` is not
installed the verification fails closed with ``rego_unavailable``.

The query must evaluate to a boolean (``true`` allows), an object with an
``allow`` boolean or a ``deny`` array (empty allows), or a set/array (empty
allows).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import AttestationError

DEFAULT_QUERY = "data.dirgha.allow"
OPA_ENV = "DIRGHA_WITNESS_OPA"


def opa_path() -> str | None:
    """Return the OPA binary path from DIRGHA_WITNESS_OPA or PATH."""
    override = os.environ.get(OPA_ENV)
    if override:
        return override if Path(override).is_file() else None
    return shutil.which("opa")


@dataclass(frozen=True)
class RegoResult:
    allow: bool
    value: Any
    query: str
    raw: Mapping[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {"allow": self.allow, "query": self.query, "value": self.value}


def _interpret(value: Any, query: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, Mapping):
        allow = value.get("allow")
        if isinstance(allow, bool):
            return allow
        deny = value.get("deny")
        if isinstance(deny, list):
            return len(deny) == 0
    if isinstance(value, list):
        return len(value) == 0
    raise AttestationError(
        "rego_result",
        query,
        "query must evaluate to a boolean, an object with allow/deny, or a set",
    )


def evaluate_rego(
    policy_source: str,
    query: str,
    input_document: Any,
    *,
    opa: str | None = None,
    timeout: int = 30,
) -> RegoResult:
    """Evaluate a Rego module with ``opa eval`` and interpret the query result."""
    binary = opa or opa_path()
    if not binary:
        raise AttestationError(
            "rego_unavailable",
            "opa",
            "the opa binary is required to evaluate rego policies (set %s or install opa)" % OPA_ENV,
        )
    if not isinstance(policy_source, str) or not policy_source.strip():
        raise AttestationError("invalid_rego", "policy", "must be a non-empty Rego module")
    if not isinstance(query, str) or not query.strip():
        raise AttestationError("invalid_rego", "query", "must be a non-empty query")
    with tempfile.TemporaryDirectory(prefix="dirgha-witness-rego-") as tmp:
        module = Path(tmp) / "policy.rego"
        module.write_text(policy_source, encoding="utf-8")
        try:
            completed = subprocess.run(
                [binary, "eval", "--format", "json", "--stdin-input", "--data", str(module), query],
                input=json.dumps(input_document),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise AttestationError("rego_unavailable", "opa", "cannot run opa: %s" % exc) from None
    if completed.returncode != 0:
        lines = (completed.stderr or completed.stdout or "").strip().splitlines()
        detail = lines[-1] if lines else "exit %d" % completed.returncode
        raise AttestationError("invalid_rego", query, "opa eval failed: %s" % detail)
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise AttestationError("rego_result", query, "opa returned invalid JSON: %s" % exc) from None
    results = payload.get("result") if isinstance(payload, Mapping) else None
    if not isinstance(results, list) or not results:
        raise AttestationError("rego_result", query, "query produced no result (undefined)")
    expressions = results[0].get("expressions") if isinstance(results[0], Mapping) else None
    if not isinstance(expressions, list) or not expressions or not isinstance(expressions[0], Mapping):
        raise AttestationError("rego_result", query, "query result carries no expression")
    value = expressions[0].get("value")
    return RegoResult(allow=_interpret(value, query), value=value, query=query, raw=payload)
