"""OLPC canonical JSON, the canonicalisation TUF and in-toto sign over.

Matches ``securesystemslib.formats.encode_canonical``: keys sorted, no
whitespace, integers only, and only backslash and double quote are escaped
(control characters such as newlines inside PEM strings stay literal).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .errors import AttestationError


def _olpc_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _olpc(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _olpc_string(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        raise AttestationError("invalid_layout", "$", "floats are not permitted in signed metadata")
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_olpc(item) for item in value) + "]"
    if isinstance(value, Mapping):
        for key in value:
            if not isinstance(key, str):
                raise AttestationError("invalid_layout", "$", "object keys must be strings")
        return "{" + ",".join(_olpc_string(key) + ":" + _olpc(value[key]) for key in sorted(value)) + "}"
    raise AttestationError("invalid_layout", "$", "unsupported type %s" % type(value).__name__)


def canonical_json_olpc(value: Any) -> bytes:
    """OLPC canonical JSON bytes (securesystemslib compatible)."""
    return _olpc(value).encode("utf-8")
