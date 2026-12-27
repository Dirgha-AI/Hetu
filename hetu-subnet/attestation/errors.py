"""Typed refusals for the attestation layer.

Every refusal carries a stable ``code`` (machine-readable), a ``path`` (where
in the document the refusal happened) and a ``detail`` (human-readable). The
attestation layer never lets a bare ``KeyError``, ``TypeError`` or
``binascii.Error`` escape: a malformed envelope, statement, predicate, bundle
or policy is always an :class:`AttestationError`.
"""

from __future__ import annotations

from typing import Any


class AttestationError(ValueError):
    """A document, signature, predicate or policy was refused."""

    def __init__(self, code: str, path: str, detail: str) -> None:
        self.code = code
        self.path = path
        self.detail = detail
        super().__init__("%s at %s: %s" % (code, path, detail))

    def as_dict(self) -> dict[str, Any]:
        return {"code": self.code, "path": self.path, "detail": self.detail}
