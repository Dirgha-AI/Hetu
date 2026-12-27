"""in-toto attestation bundles (``.intoto.jsonl``).

Implements the Bundle layer of the in-toto Attestation Framework v1.2
(``spec/v1/bundle.md``): JSON Lines where each line is a DSSE envelope. The
bundle itself is not authenticated; each envelope is verified individually.
Consumers MUST ignore unrecognized lines and MUST NOT depend on line order.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .dsse import Envelope, parse_envelope
from .errors import AttestationError

BUNDLE_SUFFIX = ".intoto.jsonl"
BUNDLE_MEDIA_TYPE = "application/vnd.in-toto.bundle"


@dataclass(frozen=True)
class Bundle:
    envelopes: tuple[Envelope, ...]
    ignored_lines: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "envelopes": [envelope.to_json() for envelope in self.envelopes],
            "ignored_lines": self.ignored_lines,
        }


def parse_bundle(document: str | bytes) -> Bundle:
    """Parse JSON Lines into envelopes; unrecognized lines are counted and ignored."""
    if isinstance(document, bytes):
        try:
            document = document.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AttestationError("invalid_bundle", "$", "bundle is not valid UTF-8: %s" % exc) from None
    if not isinstance(document, str):
        raise AttestationError("invalid_bundle", "$", "bundle must be JSON Lines text or bytes")
    envelopes: list[Envelope] = []
    ignored = 0
    for line_number, line in enumerate(document.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            ignored += 1
            continue
        if not isinstance(parsed, Mapping) or not {"payloadType", "payload", "signatures"} <= set(parsed):
            ignored += 1
            continue
        try:
            envelopes.append(parse_envelope(parsed))
        except AttestationError as exc:
            raise AttestationError(
                "invalid_bundle",
                "line %d" % line_number,
                "envelope refused: %s" % exc,
            ) from None
    if not envelopes:
        raise AttestationError("invalid_bundle", "$", "bundle contains no envelopes")
    return Bundle(envelopes=tuple(envelopes), ignored_lines=ignored)


def bundle_to_jsonl(envelopes: Sequence[Envelope | Mapping[str, Any]]) -> str:
    """Serialize envelopes as a JSON Lines bundle (one compact envelope per line)."""
    if not envelopes:
        raise AttestationError("invalid_bundle", "$", "bundle must contain at least one envelope")
    lines: list[str] = []
    for index, envelope in enumerate(envelopes):
        env = envelope if isinstance(envelope, Envelope) else parse_envelope(envelope)
        lines.append(json.dumps(env.to_json(), sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    return "\n".join(lines) + "\n"


def load_bundle_file(path: str | Path) -> Bundle:
    """Read a ``.intoto.jsonl`` bundle from disk."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AttestationError("invalid_bundle", str(path), "cannot read bundle: %s" % exc) from None
    return parse_bundle(text)


def load_envelopes_file(path: str | Path) -> tuple[Envelope, ...]:
    """Load envelopes from either a JSON Lines bundle or a single envelope JSON file."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AttestationError("invalid_bundle", str(path), "cannot read attestation file: %s" % exc) from None
    stripped = text.strip()
    if not stripped:
        raise AttestationError("invalid_bundle", str(path), "file is empty")
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return parse_bundle(text).envelopes
    if isinstance(parsed, Mapping) and {"payloadType", "payload", "signatures"} <= set(parsed):
        return (parse_envelope(parsed),)
    if isinstance(parsed, list):
        if not parsed:
            raise AttestationError("invalid_bundle", str(path), "envelope array is empty")
        return tuple(parse_envelope(item) for item in parsed)
    return parse_bundle(text).envelopes
