#!/usr/bin/env python3
"""Offline builder and verifier for the on-chain epoch anchor.

The subtensor extrinsic that anchors an epoch carries one short byte string.
A JSON blob with two hex-encoded 32-byte hashes does not fit a remark, so the
anchor is compacted into this fixed layout (``H1`` scheme, version 1):

    offset  size  field
    0       2     magic b"H1" (anchor format version 1)
    2       2     netuid, unsigned big-endian u16
    4       8     epoch, unsigned big-endian u64
    12      32    Merkle root, raw bytes (from root_hex)
    44      32    head digest, raw BLAKE3 bytes (from head_digest)
    total   76 bytes

``ANCHOR_MAX_BYTES = 96`` bounds the binary payload carried by the extrinsic;
the 76-byte v1 layout leaves 20 bytes of headroom for a future version. The
same bytes render as a 152-character hex string for logs and block explorers.
Nothing here contacts a chain: building, parsing and verifying are pure local
operations, and broadcasting belongs to the subnet transport layer.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Mapping

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ledger.head import HeadError, head_digest, validate_head, verify_head  # noqa: E402
from verifier.verify_witness import _is_hex64, _read_trust_file  # noqa: E402

ANCHOR_VERSION = 1
ANCHOR_MAGIC = b"H1"
ANCHOR_MAX_BYTES = 96
NETUID_MAX = 0xFFFF
EPOCH_MAX = 2**64 - 1
ANCHOR_PAYLOAD_BYTES = 2 + 2 + 8 + 32 + 32
assert ANCHOR_PAYLOAD_BYTES == 76 <= ANCHOR_MAX_BYTES


class AnchorError(ValueError):
    """The anchor cannot be built, parsed or matched to a head."""


def _hex32(value: Any, name: str) -> bytes:
    if not isinstance(value, str) or len(value) != 64:
        raise AnchorError("%s must be 32 bytes hex, got %r" % (name, value))
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise AnchorError("%s is not hex: %r" % (name, value)) from exc
    if len(raw) != 32:
        raise AnchorError("%s must be 32 bytes hex, got %d bytes" % (name, len(raw)))
    return raw


def _ranges(anchor: Mapping[str, Any]) -> tuple[int, int]:
    if anchor.get("v") != ANCHOR_VERSION:
        raise AnchorError("unsupported anchor version %r" % (anchor.get("v"),))
    netuid = anchor.get("netuid")
    epoch = anchor.get("epoch")
    if not isinstance(netuid, int) or isinstance(netuid, bool) or not 0 <= netuid <= NETUID_MAX:
        raise AnchorError("netuid %r does not fit an unsigned 16-bit integer" % (netuid,))
    if not isinstance(epoch, int) or isinstance(epoch, bool) or not 0 <= epoch <= EPOCH_MAX:
        raise AnchorError("epoch %r does not fit an unsigned 64-bit integer" % (epoch,))
    return netuid, epoch


def build_anchor(head: Mapping[str, Any]) -> dict:
    """Build the anchor dict (``v``, ``netuid``, ``epoch``, ``root_hex``, ``head_digest``)."""
    validate_head(head)
    anchor = {
        "v": ANCHOR_VERSION,
        "netuid": head["netuid"],
        "epoch": head["epoch"],
        "root_hex": head["root_hex"],
        "head_digest": head_digest(head),
    }
    anchor_payload_bytes(anchor)
    return anchor


def anchor_payload_bytes(anchor: Mapping[str, Any]) -> bytes:
    """Encode the anchor dict as the exact byte string a chain call carries."""
    if not isinstance(anchor, Mapping):
        raise AnchorError("anchor must be a mapping, got %s" % type(anchor).__name__)
    netuid, epoch = _ranges(anchor)
    root = _hex32(anchor.get("root_hex"), "root_hex")
    digest = _hex32(anchor.get("head_digest"), "head_digest")
    payload = (
        ANCHOR_MAGIC
        + netuid.to_bytes(2, "big")
        + epoch.to_bytes(8, "big")
        + root
        + digest
    )
    if len(payload) > ANCHOR_MAX_BYTES:
        raise AnchorError(
            "anchor payload is %d bytes, over the %d-byte limit"
            % (len(payload), ANCHOR_MAX_BYTES)
        )
    return payload


def anchor_payload_hex(anchor: Mapping[str, Any]) -> str:
    """The 152-character hex display form of the anchor payload."""
    return anchor_payload_bytes(anchor).hex()


def parse_anchor(payload: bytes) -> dict:
    """Decode a payload read back from a chain call into an anchor dict."""
    if not isinstance(payload, (bytes, bytearray)):
        raise AnchorError("payload must be bytes, got %s" % type(payload).__name__)
    raw = bytes(payload)
    if len(raw) > ANCHOR_MAX_BYTES:
        raise AnchorError("payload is %d bytes, over the %d-byte limit" % (len(raw), ANCHOR_MAX_BYTES))
    if len(raw) != ANCHOR_PAYLOAD_BYTES:
        raise AnchorError("payload is %d bytes, expected %d" % (len(raw), ANCHOR_PAYLOAD_BYTES))
    if raw[:2] != ANCHOR_MAGIC:
        raise AnchorError("payload does not start with the %r magic" % (ANCHOR_MAGIC,))
    anchor = {
        "v": ANCHOR_VERSION,
        "netuid": int.from_bytes(raw[2:4], "big"),
        "epoch": int.from_bytes(raw[4:12], "big"),
        "root_hex": raw[12:44].hex(),
        "head_digest": raw[44:76].hex(),
    }
    # Round-trip guards against any drift between parser and encoder.
    if anchor_payload_bytes(anchor) != raw:
        raise AnchorError("payload does not re-encode byte-identically")
    return anchor


def _pinned_head_key(
    trust: Mapping[str, Any] | str | Path | None,
    head_key: str | None,
) -> str | None:
    """Resolve the TR-6 head-signer pin, or None for the legacy path.

    An explicit ``head_key`` pin wins; otherwise the pin is read from the
    operator trust file/mapping (``_read_trust_file`` validates it as 64
    lowercase hex). Absent pin (no trust, or no ``head_key`` in it) returns
    None and the caller keeps the legacy structural-only behaviour exactly.
    A supplied-but-malformed pin raises ``AnchorError`` (fail-closed): it
    must never silently degrade to that legacy path.
    """
    if head_key is not None:
        if not _is_hex64(head_key):
            raise AnchorError(
                "pinned head key must be 64 lowercase hex digits, got %r" % (head_key,)
            )
        return head_key
    if trust is None:
        return None
    loaded, error = _read_trust_file(trust)
    if error or loaded is None:
        raise AnchorError(error or "trust file head_key cannot be read")
    return loaded.get("head_key")


def verify_anchor(
    anchor: Mapping[str, Any],
    head: Mapping[str, Any],
    trust: Mapping[str, Any] | str | Path | None = None,
    *,
    head_key: str | None = None,
) -> None:
    """Recompute the binding and raise ``AnchorError`` on any mismatch.

    TR-6: when a head-signer pin is configured -- ``head_key`` directly, or
    ``head_key`` inside the operator trust file given as ``trust`` -- the
    head signature must additionally verify under the PINNED key bytes
    (``verify_head(head, pin)``); the embedded ``signer`` /
    ``signature.pubkey`` are then hints only. Structural ``validate_head``
    alone (the legacy behaviour, preserved exactly when no pin is
    configured) is NOT signature verification: a self-consistent head
    signed by the wrong key anchors cleanly without a pin and REFUSEs
    under one, as ``AnchorError`` naming the pinned head key.
    """
    validate_head(head)
    if not isinstance(anchor, Mapping):
        raise AnchorError("anchor must be a mapping, got %s" % type(anchor).__name__)
    expected = build_anchor(head)
    for field in ("v", "netuid", "epoch", "root_hex", "head_digest"):
        if anchor.get(field) != expected[field]:
            raise AnchorError(
                "anchor %s does not bind this head: %r != %r"
                % (field, anchor.get(field), expected[field])
            )
    pin = _pinned_head_key(trust, head_key)
    if pin is not None:
        try:
            verified = verify_head(head, pin)
        except HeadError as exc:
            raise AnchorError(
                "head signature is not the pinned head key: %s" % exc
            ) from exc
        if not verified:
            raise AnchorError(
                "head signature does not verify under the pinned head key %s "
                "(embedded signer is not trusted)" % pin
            )
    anchor_payload_bytes(anchor)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="anchor",
        description="Build and verify the offline epoch anchor payload.",
        epilog=(
            "exit codes: 0 payload built, 2 usage or unreadable head, "
            "3 anchor refused (over the length limit or unencodable)"
        ),
    )
    parser.add_argument("--head", required=True, type=Path, help="signed epoch head JSON file")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the exact payload bytes and length instead of the anchor JSON",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="also verify the anchor against the head after building",
    )
    parser.add_argument(
        "--trust",
        type=Path,
        default=None,
        help=(
            "operator trust file {\"root_key\": hex, \"min_rotation\": int, "
            "\"head_key\": hex (optional)}; given, also verify (TR-6): when "
            "head_key is present the head signature must verify under that "
            "pinned key (embedded signer is a hint only); absent, the legacy "
            "structural-only check runs"
        ),
    )
    args = parser.parse_args(argv)

    try:
        head = json.loads(args.head.read_text(encoding="utf-8"))
        anchor = build_anchor(head)
        payload = anchor_payload_bytes(anchor)
        if args.verify or args.trust is not None:
            verify_anchor(anchor, head, trust=args.trust)
    except AnchorError as exc:
        print("anchor refused: %s" % exc, file=sys.stderr)
        return 3
    except (OSError, json.JSONDecodeError, HeadError) as exc:
        print("cannot build anchor: %s" % exc, file=sys.stderr)
        return 2

    if args.dry_run:
        print("hex: %s" % payload.hex())
        print("length: %d" % len(payload))
        print("limit: %d" % ANCHOR_MAX_BYTES)
        return 0
    print(json.dumps(anchor, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
