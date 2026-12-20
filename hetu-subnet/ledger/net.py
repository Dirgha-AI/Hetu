#!/usr/bin/env python3
"""Injectable HTTP transport and the shared failure vocabulary.

External anchoring is a network operation, but every network call in this
package goes through one injected callable::

    Transport = Callable[[HttpRequest], HttpResponse]

Production wires in :class:`UrllibTransport` (stdlib ``urllib`` + ``ssl``);
tests pass a fake and never touch a socket.  There is no fallback from an
injected transport to the network, and no retry at this layer: a mutating
submit is attempted exactly once, because a retry without an idempotency key
can create a second, unrelated entry at the remote service.

Every failure is a typed :class:`AnchorClientError`.  The classes exist so a
caller can tell "the network failed" from "the service answered but the
answer is not trustworthy"; the second group is always fail-closed.
"""

from __future__ import annotations

import base64
import http.client
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Mapping

MAX_BODY_BYTES = 1 << 20
"""Hard cap on a reply body; anything larger is refused, not truncated."""

DEFAULT_TIMEOUT = 15.0


class AnchorClientError(Exception):
    """Base class for every refusal raised by the external anchor client."""


class TransportError(AnchorClientError):
    """The request could not be delivered or a reply could not be read."""


class TransportTimeoutError(TransportError):
    """The transport hit its deadline.  Nothing may be assumed about the submit."""


class ProtocolError(AnchorClientError):
    """The service answered, but the answer is not acceptable (fail closed)."""


class HttpStatusError(ProtocolError):
    """A non-200 HTTP status."""

    def __init__(self, status: int, url: str, body: bytes = b"") -> None:
        self.status = status
        self.url = url
        self.body = body
        preview = body[:200].decode("utf-8", "replace") if body else ""
        super().__init__("HTTP %d from %s%s" % (status, url, (": " + preview) if preview else ""))


class ContentTypeError(ProtocolError):
    """The reply's Content-Type is not the one the protocol requires."""


class MalformedReplyError(ProtocolError):
    """The reply body is not structurally valid for the protocol."""


class DigestMismatchError(ProtocolError):
    """The reply commits to a different hash than the one submitted."""


class NonceMismatchError(ProtocolError):
    """The reply's nonce does not match the request (replay protection)."""


class VerificationError(ProtocolError):
    """A signature, certificate or checkpoint could not be verified."""


class UnsupportedAlgorithmError(VerificationError):
    """The reply uses a signature algorithm this client refuses to guess at."""


def _normalise_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {str(name).lower(): str(value) for name, value in headers.items()}


@dataclass(frozen=True)
class HttpRequest:
    """One HTTP request.  ``body`` is bytes so the caller sees exactly what is sent."""

    method: str
    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", _normalise_headers(self.headers))

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())

    def to_dict(self) -> dict:
        """JSON-ready description used by ``--dry-run`` (body is base64)."""
        return {
            "method": self.method,
            "url": self.url,
            "headers": dict(sorted(self.headers.items())),
            "body_base64": base64.b64encode(self.body).decode("ascii"),
            "body_length": len(self.body),
        }


@dataclass(frozen=True)
class HttpResponse:
    """One HTTP response with lower-cased header names."""

    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""

    def __post_init__(self) -> None:
        object.__setattr__(self, "headers", _normalise_headers(self.headers))

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())


Transport = Callable[[HttpRequest], HttpResponse]


def content_type_of(response: HttpResponse) -> str:
    """The media type without parameters, lower-cased (``""`` when absent)."""
    raw = response.header("content-type") or ""
    return raw.split(";", 1)[0].strip().lower()


def require_status(response: HttpResponse, url: str) -> None:
    if response.status != 200:
        raise HttpStatusError(response.status, url, response.body)


def require_content_type(response: HttpResponse, expected: str) -> None:
    actual = content_type_of(response)
    if actual != expected:
        raise ContentTypeError(
            "expected Content-Type %s, got %r" % (expected, actual or "<missing>")
        )


def require_body(response: HttpResponse) -> bytes:
    if len(response.body) > MAX_BODY_BYTES:
        raise MalformedReplyError(
            "reply body is %d bytes, over the %d-byte limit"
            % (len(response.body), MAX_BODY_BYTES)
        )
    if not response.body:
        raise MalformedReplyError("reply body is empty")
    return response.body


class UrllibTransport:
    """Stdlib transport.  TLS verification is on unless a context says otherwise.

    ``urllib`` raises for 4xx/5xx; those are converted back into an
    :class:`HttpResponse` so the protocol layer can raise
    :class:`HttpStatusError` with the same body preview as any other status.
    """

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT,
        *,
        ssl_context: ssl.SSLContext | None = None,
        max_body_bytes: int = MAX_BODY_BYTES,
    ) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.timeout = float(timeout)
        self.ssl_context = ssl_context if ssl_context is not None else ssl.create_default_context()
        self.max_body_bytes = int(max_body_bytes)

    def __call__(self, request: HttpRequest) -> HttpResponse:
        url = request.url
        if not url.lower().startswith(("https://", "http://")):
            raise TransportError("unsupported URL scheme: %r" % url)
        http_request = urllib.request.Request(
            url,
            data=request.body if request.body else None,
            headers=dict(request.headers),
            method=request.method,
        )
        try:
            with urllib.request.urlopen(
                http_request, timeout=self.timeout, context=self.ssl_context
            ) as response:
                return HttpResponse(
                    status=int(response.status),
                    headers=dict(response.headers.items()),
                    body=response.read(self.max_body_bytes + 1),
                )
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(self.max_body_bytes + 1)
            except OSError:
                body = b""
            return HttpResponse(
                status=int(exc.code),
                headers=dict(exc.headers.items()) if exc.headers else {},
                body=body,
            )
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, (socket.timeout, TimeoutError)):
                raise TransportTimeoutError(
                    "request to %s timed out after %.1fs" % (url, self.timeout)
                ) from exc
            raise TransportError("request to %s failed: %s" % (url, reason)) from exc
        except (socket.timeout, TimeoutError) as exc:
            raise TransportTimeoutError(
                "request to %s timed out after %.1fs" % (url, self.timeout)
            ) from exc
        except (OSError, http.client.HTTPException) as exc:
            raise TransportError("request to %s failed: %s" % (url, exc)) from exc
