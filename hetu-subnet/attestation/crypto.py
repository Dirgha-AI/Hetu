"""Lazy access to the cryptography primitives used by TUF, X.509 and Sigstore."""

from __future__ import annotations

from typing import Any

from .errors import AttestationError

_MODULES: dict[str, Any] = {}


def crypto() -> dict[str, Any]:
    if "lib" not in _MODULES:
        try:
            from cryptography import x509
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils
        except ModuleNotFoundError as exc:  # pragma: no cover - environment dependent
            raise AttestationError(
                "missing_dependency", "cryptography", "cryptography is required: %s" % exc
            ) from None
        _MODULES["lib"] = {
            "x509": x509,
            "InvalidSignature": InvalidSignature,
            "hashes": hashes,
            "serialization": serialization,
            "ec": ec,
            "ed25519": ed25519,
            "padding": padding,
            "rsa": rsa,
            "utils": utils,
        }
    return _MODULES["lib"]
