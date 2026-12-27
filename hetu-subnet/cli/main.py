#!/usr/bin/env python3
"""``dirgha-witness anchor`` -- submit an anchor hash to an external timestamp/log.

    dirgha-witness anchor timestamp --url https://tsa.example/ --head 7.head.json
    dirgha-witness anchor timestamp --url https://tsa.example/ --digest <64 hex> --dry-run
    dirgha-witness anchor log --url https://log.example/submit --head 7.head.json --json

``--dry-run`` prints the exact method, URL, headers, base64 body and parsed
fields without constructing a transport, so nothing can be sent by accident.

Exit codes: 0 verified, 1 the service answered but the proof was refused
(fail closed), 2 usage, unreadable input, transport or operational failure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ledger.anchor import AnchorError, anchor_payload_bytes, build_anchor  # noqa: E402
from ledger.log_client import TransparencyLogClient  # noqa: E402
from ledger.net import (  # noqa: E402
    AnchorClientError,
    HttpRequest,
    ProtocolError,
    Transport,
    TransportError,
    UrllibTransport,
)
from ledger.rfc3161 import TimestampClient  # noqa: E402

EXIT_OK = 0
EXIT_REFUSED = 1
EXIT_USAGE = 2


class CliError(RuntimeError):
    """Bad input or an operational failure (exit 2)."""


def _digest_for(args: argparse.Namespace) -> str:
    if args.digest is not None:
        value = args.digest.lower()
        if len(value) != 64:
            raise CliError("--digest must be 64 hex digits")
        try:
            bytes.fromhex(value)
        except ValueError as exc:
            raise CliError("--digest is not hex") from exc
        return value
    try:
        import blake3
    except ImportError as exc:  # pragma: no cover - requirements pin blake3
        raise CliError("blake3 is required to hash a head (install requirements)") from exc
    try:
        head = json.loads(Path(args.head).read_text(encoding="utf-8"))
        payload = anchor_payload_bytes(build_anchor(head))
    except (OSError, json.JSONDecodeError, AnchorError, ValueError) as exc:
        raise CliError("cannot read head %s: %s" % (args.head, exc)) from exc
    return blake3.blake3(payload).hexdigest()


def _print_dry_run(verb: str, digest: str, request: HttpRequest, parsed: Mapping[str, Any]) -> None:
    print(
        json.dumps(
            {
                "dry_run": True,
                "verb": verb,
                "anchor_hash": digest,
                "parsed": parsed,
                "request": request.to_dict(),
            },
            indent=2,
            sort_keys=True,
        )
    )


def _print_human(verb: str, proof: Mapping[str, Any]) -> None:
    print("%s: verified" % verb)
    for key in sorted(proof):
        if key in ("token_b64",):
            continue
        print("  %s: %s" % (key, proof[key]))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dirgha-witness anchor", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="verb", required=True)

    def common(name: str, help_text: str) -> argparse.ArgumentParser:
        child = sub.add_parser(name, help=help_text)
        child.add_argument("--url", required=True, help="backend endpoint URL")
        source = child.add_mutually_exclusive_group(required=True)
        source.add_argument("--head", type=Path, help="signed epoch head JSON; hashes its H1 payload with BLAKE3")
        source.add_argument("--digest", help="already-computed 32-byte BLAKE3/SHA-256 hash, hex")
        child.add_argument("--dry-run", action="store_true", help="print the request and send nothing")
        child.add_argument("--json", action="store_true", help="print one JSON object on stdout")
        child.add_argument("--timeout", type=float, default=15.0, help="transport timeout in seconds")
        return child

    timestamp = common("timestamp", "RFC 3161 timestamp over the anchor hash")
    timestamp.add_argument("--nonce", type=int, default=None, help="fixed nonce (tests); random by default")
    timestamp.add_argument(
        "--tsa-cert-sha256",
        action="append",
        default=[],
        help="pin the TSA certificate SHA-256 fingerprint (repeatable)",
    )

    log = common("log", "append-only transparency log submit")
    log.add_argument("--log-key", action="append", default=[], help="LOG_ID=ED25519_PUBKEY_HEX pin (repeatable)")
    log.add_argument("--idempotency-key", default=None, help="sent in body and Idempotency-Key header")
    return parser


def _log_keys(values: Sequence[str]) -> dict[str, str]:
    keys: dict[str, str] = {}
    for value in values:
        log_id, separator, key = value.partition("=")
        if not separator or not log_id or len(key) != 64:
            raise CliError("--log-key must be LOG_ID=64-hex-pubkey")
        keys[log_id] = key.lower()
    return keys


def main(argv: list[str] | None = None, *, transport: Transport | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "anchor":
        argv = argv[1:]
    args = _parser().parse_args(argv)
    try:
        digest = _digest_for(args)
        if args.verb == "timestamp":
            client = TimestampClient(
                args.url,
                transport=transport,
                timeout=args.timeout,
                trusted_cert_sha256=args.tsa_cert_sha256,
            )
            if args.dry_run:
                request, nonce = client.dry_run(bytes.fromhex(digest), args.nonce)
                _print_dry_run(
                    "timestamp",
                    digest,
                    request,
                    {"digest": digest, "nonce": nonce, "content_type": request.header("content-type")},
                )
                return EXIT_OK
            proof = client.submit(bytes.fromhex(digest), args.nonce)
        else:
            client = TransparencyLogClient(
                args.url,
                transport=transport,
                timeout=args.timeout,
                trusted_log_keys=_log_keys(args.log_key),
            )
            if args.dry_run:
                request = client.dry_run(digest, idempotency_key=args.idempotency_key)
                _print_dry_run(
                    "log",
                    digest,
                    request,
                    {"anchor_hash": digest, "content_type": request.header("content-type")},
                )
                return EXIT_OK
            proof = client.submit(digest, idempotency_key=args.idempotency_key)
        rendered = proof.to_dict()
        if args.json:
            print(json.dumps(rendered, indent=2, sort_keys=True))
        else:
            _print_human(args.verb, rendered)
        return EXIT_OK
    except ProtocolError as exc:
        sys.stderr.write("anchor refused: %s\n" % exc)
        return EXIT_REFUSED
    except TransportError as exc:
        sys.stderr.write("anchor transport failed: %s\n" % exc)
        return EXIT_USAGE
    except (CliError, AnchorClientError, OSError, ValueError) as exc:
        sys.stderr.write("anchor error: %s\n" % exc)
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
