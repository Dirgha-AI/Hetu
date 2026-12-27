#!/usr/bin/env python3
"""``dirgha-witness`` -- anchor, attest, verify, inspect and conformance.

    dirgha-witness anchor timestamp --url https://tsa.example/ --head 7.head.json
    dirgha-witness anchor log --url https://log.example/submit --head 7.head.json --json
    dirgha-witness attest receipt --receipt receipt.json --key <64-hex> --out receipt.intoto.json
    dirgha-witness attest verdict --verdict verdict.json --key <64-hex> --out verdict.intoto.json
    dirgha-witness attest svr --result result.json --key <64-hex> --out svr.intoto.json
    dirgha-witness verify --bundle bundle.intoto.jsonl --policy policy.json --now 1798761600 --json
    dirgha-witness inspect bundle.intoto.jsonl --keys trusted.json --json
    dirgha-witness conformance --json
    dirgha-witness version --json

Exit codes: 0 verified / accepted, 1 the input was refused (fail closed),
2 usage, unreadable input, transport or operational failure.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cli import __version__  # noqa: E402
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

DEFAULT_VERIFIER_ID = "https://dirgha.ai/witness/attestation-verifier/v1"


class CliError(RuntimeError):
    """Bad input or an operational failure (exit 2)."""


# --------------------------------------------------------------------------- #
# anchor
# --------------------------------------------------------------------------- #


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


def _anchor_parser() -> argparse.ArgumentParser:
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


def _anchor_main(argv: list[str], *, transport: Transport | None = None) -> int:
    args = _anchor_parser().parse_args(argv)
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


# --------------------------------------------------------------------------- #
# verify
# --------------------------------------------------------------------------- #


def _verify_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dirgha-witness verify",
        description="Verify an in-toto attestation bundle against a Dirgha attestation policy.",
    )
    parser.add_argument("--bundle", required=True, type=Path, help=".intoto.jsonl bundle or single DSSE envelope JSON")
    parser.add_argument("--policy", required=True, type=Path, help="policy JSON or DSSE-signed policy envelope")
    parser.add_argument("--now", type=int, default=None, help="evaluation time in Unix seconds (default: now)")
    parser.add_argument(
        "--policy-key",
        action="append",
        default=[],
        help="trusted Ed25519 public key (64 hex) for a signed policy envelope (repeatable)",
    )
    parser.add_argument("--out", type=Path, default=None, help="write the JSON verification result to this path")
    parser.add_argument("--json", action="store_true", help="print one JSON object on stdout")
    return parser


def _verify_main(argv: list[str]) -> int:
    from attestation import AttestationError, load_envelopes_file, load_policy_file, verify_attestations

    args = _verify_parser().parse_args(argv)
    now = int(time.time()) if args.now is None else args.now
    try:
        envelopes = load_envelopes_file(args.bundle)
        policy, policy_info = load_policy_file(args.policy, trusted_policy_keys=args.policy_key or None)
        result = verify_attestations(envelopes, policy, now=now)
    except AttestationError as exc:
        if exc.code == "bad_signature":
            sys.stderr.write("verify refused: %s\n" % exc)
            return EXIT_REFUSED
        sys.stderr.write("verify error: %s\n" % exc)
        return EXIT_USAGE
    except (CliError, OSError, ValueError) as exc:
        sys.stderr.write("verify error: %s\n" % exc)
        return EXIT_USAGE
    rendered = result.as_dict()
    rendered["policy_envelope"] = policy_info
    if args.out is not None:
        try:
            args.out.write_text(json.dumps(rendered, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        except OSError as exc:
            sys.stderr.write("verify error: cannot write %s: %s\n" % (args.out, exc))
            return EXIT_USAGE
    if args.json:
        print(json.dumps(rendered, indent=2, sort_keys=True))
    else:
        if result.ok:
            print("verify: PASS")
        elif result.error:
            print("verify: FAIL (%s)" % result.error)
        else:
            print("verify: FAIL")
        for item in result.requirements:
            print(
                "  requirement %s: %s (%s)%s"
                % (
                    item.requirement_id,
                    "satisfied" if item.ok else "failed",
                    item.reason,
                    " - " + item.detail if item.detail else "",
                )
            )
        print("  policy_digest: %s" % result.policy_digest)
        print("  result_digest: %s" % result.result_digest)
    return EXIT_OK if result.ok else EXIT_REFUSED


# --------------------------------------------------------------------------- #
# attest
# --------------------------------------------------------------------------- #


def _attest_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dirgha-witness attest",
        description="Wrap a Dirgha receipt, verdict or verification result in a signed in-toto attestation.",
    )
    sub = parser.add_subparsers(dest="verb", required=True)

    def common(child: argparse.ArgumentParser) -> None:
        child.add_argument("--key", required=True, help="Ed25519 private key, 64 hex characters")
        child.add_argument("--keyid", default=None, help="keyid (must equal sha256(pubkey) when given)")
        child.add_argument("--out", type=Path, default=None, help="write the DSSE envelope JSON to this path")
        child.add_argument("--json", action="store_true", help="print a JSON summary instead of the envelope")

    receipt = sub.add_parser("receipt", help="wrap a hetu-receipt/1 envelope")
    receipt.add_argument("--receipt", required=True, type=Path, help="receipt JSON file")
    common(receipt)

    verdict = sub.add_parser("verdict", help="wrap a hetu-verdict/1 document")
    verdict.add_argument("--verdict", required=True, type=Path, help="verdict JSON file")
    common(verdict)

    svr = sub.add_parser("svr", help="emit a Simple Verification Result v0.2 from a verify result")
    svr.add_argument("--result", required=True, type=Path, help="verify --json result file")
    svr.add_argument("--verifier-id", default=DEFAULT_VERIFIER_ID, help="verifier TypeURI")
    svr.add_argument("--subject", action="append", default=[], help="NAME=ALG:HEX (repeatable)")
    svr.add_argument("--policy-descriptor", type=Path, default=None, help="ResourceDescriptor JSON for the policy")
    svr.add_argument("--time-created", default=None, help="RFC 3339 UTC timestamp (default: --now or current time)")
    svr.add_argument("--now", type=int, default=None, help="Unix seconds used when --time-created is omitted")
    common(svr)

    statement = sub.add_parser("statement", help="wrap an arbitrary predicate in a Statement")
    statement.add_argument("--predicate-type", required=True, help="predicateType TypeURI")
    statement.add_argument("--predicate", required=True, type=Path, help="predicate JSON file")
    statement.add_argument("--subject", action="append", required=True, help="NAME=ALG:HEX (repeatable)")
    common(statement)
    return parser


def _read_json(path: Path, what: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CliError("cannot read %s %s: %s" % (what, path, exc)) from exc


def _parse_subjects(values: Sequence[str]) -> list[dict[str, Any]]:
    subjects: list[dict[str, Any]] = []
    for value in values:
        name, separator, rest = value.partition("=")
        algorithm, colon, digest = rest.partition(":")
        if not separator or not name or not colon or not algorithm or not digest:
            raise CliError("--subject must be NAME=ALG:HEX, got %r" % (value,))
        subjects.append({"name": name, "digest": {algorithm: digest}})
    return subjects


def _emit_envelope(
    envelope: dict[str, Any],
    *,
    out: Path | None,
    as_json: bool,
    summary: Mapping[str, Any],
) -> int:
    text = json.dumps(envelope, indent=2, sort_keys=True) + "\n"
    if out is not None:
        try:
            out.write_text(text, encoding="utf-8")
        except OSError as exc:
            raise CliError("cannot write %s: %s" % (out, exc)) from exc
        if as_json:
            print(json.dumps(summary, indent=2, sort_keys=True))
        else:
            print("attest: wrote %s (%s)" % (out, summary.get("predicate_type", "")))
        return EXIT_OK
    if as_json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        sys.stdout.write(text)
    return EXIT_OK


def _attest_main(argv: list[str]) -> int:
    from attestation import (
        AttestationError,
        PAYLOAD_TYPE_GENERIC,
        parse_envelope,
        receipt_statement,
        sign_envelope,
        svr_from_verification,
        unix_to_timestamp,
        validate_predicate,
        validate_statement,
        verdict_statement,
    )
    from verifier.verify_witness import canonicalise

    args = _attest_parser().parse_args(argv)
    try:
        if args.verb == "receipt":
            receipt = _read_json(args.receipt, "receipt")
            statement = receipt_statement(receipt)
        elif args.verb == "verdict":
            verdict = _read_json(args.verdict, "verdict")
            statement = verdict_statement(verdict)
        elif args.verb == "svr":
            result = _read_json(args.result, "verification result")
            subjects = _parse_subjects(args.subject) if args.subject else None
            descriptor = (
                _read_json(args.policy_descriptor, "policy descriptor") if args.policy_descriptor else None
            )
            if args.time_created is not None:
                time_created = args.time_created
            else:
                now = int(time.time()) if args.now is None else args.now
                time_created = unix_to_timestamp(now)
            statement = svr_from_verification(
                result,
                verifier_id=args.verifier_id,
                time_created=time_created,
                policy_descriptor=descriptor,
                subjects=subjects,
            )
        else:
            predicate = _read_json(args.predicate, "predicate")
            statement = {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": _parse_subjects(args.subject),
                "predicateType": args.predicate_type,
                "predicate": predicate,
            }
            validate_statement(statement)
        validated = validate_statement(statement)
        validate_predicate(validated.predicate_type, validated.predicate)
        payload = canonicalise(statement)
        envelope = sign_envelope(PAYLOAD_TYPE_GENERIC, payload, args.key, keyid=args.keyid)
        parsed = parse_envelope(envelope)
        summary = {
            "ok": True,
            "predicate_type": validated.predicate_type,
            "subjects": [item.to_json() for item in validated.subject],
            "keyid": parsed.signatures[0].keyid,
            "envelope_sha256": parsed.digest_sha256(),
            "out": str(args.out) if args.out is not None else None,
        }
        return _emit_envelope(envelope, out=args.out, as_json=args.json, summary=summary)
    except AttestationError as exc:
        sys.stderr.write("attest refused: %s\n" % exc)
        return EXIT_REFUSED
    except (CliError, OSError, ValueError) as exc:
        sys.stderr.write("attest error: %s\n" % exc)
        return EXIT_USAGE


# --------------------------------------------------------------------------- #
# inspect
# --------------------------------------------------------------------------- #


def _inspect_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dirgha-witness inspect",
        description="Summarize an in-toto Statement, DSSE envelope or .intoto.jsonl bundle.",
    )
    parser.add_argument("path", type=Path, help="Statement, envelope or bundle file")
    parser.add_argument("--keys", type=Path, default=None, help="JSON file of trusted pubkeys (mapping or array)")
    parser.add_argument("--key", action="append", default=[], help="trusted Ed25519 public key, 64 hex (repeatable)")
    parser.add_argument("--json", action="store_true", help="print one JSON object on stdout")
    return parser


def _load_trusted_keys(path: Path | None, inline: Sequence[str]) -> dict[str, str] | None:
    from attestation import keyid_for_pubkey

    if path is None and not inline:
        return None
    keys: dict[str, str] = {}
    if path is not None:
        raw = _read_json(path, "keys file")
        if isinstance(raw, Mapping) and "keys" in raw and isinstance(raw["keys"], Mapping):
            raw = raw["keys"]
        if isinstance(raw, Mapping):
            for keyid, pubkey in raw.items():
                if not isinstance(keyid, str) or not isinstance(pubkey, str):
                    raise CliError("--keys mapping must map keyid to 64-hex pubkey")
                keys[keyid] = pubkey
        elif isinstance(raw, list):
            for pubkey in raw:
                if not isinstance(pubkey, str):
                    raise CliError("--keys array must contain 64-hex pubkeys")
                keys[keyid_for_pubkey(pubkey)] = pubkey
        else:
            raise CliError("--keys file must be a JSON object or array")
    for pubkey in inline:
        keys[keyid_for_pubkey(pubkey)] = pubkey
    return keys


def _inspect_main(argv: list[str]) -> int:
    from attestation import AttestationError, inspect_document

    args = _inspect_parser().parse_args(argv)
    try:
        trusted = _load_trusted_keys(args.keys, args.key)
        try:
            text = args.path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise CliError("cannot read %s: %s" % (args.path, exc)) from exc
        summary = inspect_document(text, trusted_keys=trusted)
    except AttestationError as exc:
        sys.stderr.write("inspect refused: %s\n" % exc)
        return EXIT_REFUSED
    except (CliError, OSError, ValueError) as exc:
        sys.stderr.write("inspect error: %s\n" % exc)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        _print_inspect(summary)
    return EXIT_OK


def _print_inspect(summary: Mapping[str, Any]) -> None:
    kind = summary.get("kind")
    if kind == "bundle":
        print("bundle: %d envelope(s), %d ignored line(s)" % (len(summary["envelopes"]), summary["ignored_lines"]))
        for index, item in enumerate(summary["envelopes"]):
            print("  [%d] %s" % (index, _inspect_line(item)))
        return
    print(_inspect_line(summary))


def _inspect_line(item: Mapping[str, Any]) -> str:
    predicate = item.get("predicate_type") or item.get("statement_error") or "?"
    subjects = item.get("subjects") or []
    digest = ""
    if subjects and subjects[0].get("digest"):
        first = subjects[0]["digest"]
        algorithm = sorted(first)[0]
        digest = " %s:%s" % (algorithm, first[algorithm][:16] + "...")
    valid = item.get("valid")
    validity = "" if valid is None else (" valid" if valid else " INVALID")
    return "%s%s%s" % (predicate, digest, validity)


# --------------------------------------------------------------------------- #
# conformance
# --------------------------------------------------------------------------- #


def _conformance_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dirgha-witness conformance",
        description="Run the IR v0 and in-toto attestation conformance suites.",
    )
    parser.add_argument("--vectors", type=Path, default=None, help="IR v0 vectors directory")
    parser.add_argument("--attestation-vectors", type=Path, default=None, help="attestation vectors directory")
    parser.add_argument("--json", action="store_true", help="print one JSON object on stdout")
    return parser


def _conformance_main(argv: list[str]) -> int:
    from conformance.run import run_suite as run_ir
    from conformance.run_attestations import run_suite as run_attestations

    args = _conformance_parser().parse_args(argv)
    ir_dir = args.vectors or (ROOT / "conformance" / "vectors")
    att_dir = args.attestation_vectors or (ROOT / "conformance" / "attestation_vectors")
    try:
        ir_result = run_ir(ir_dir)
        att_result = run_attestations(att_dir)
    except NotADirectoryError as exc:
        sys.stderr.write("conformance error: %s\n" % exc)
        return EXIT_USAGE
    if ir_result.total == 0 or att_result.total == 0:
        sys.stderr.write("conformance error: a vectors directory is empty\n")
        return EXIT_USAGE
    payload = {
        "ok": ir_result.ok and att_result.ok,
        "ir": ir_result.as_dict(),
        "attestation": att_result.as_dict(),
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print("IR v0 conformance: %d/%d passed" % (ir_result.passed, ir_result.total))
        print("attestation conformance: %d/%d passed" % (att_result.passed, att_result.total))
        for row in att_result.results:
            if not row.ok:
                print("  FAIL %s: %s" % (row.vector_id, row.detail))
        for row in ir_result.results:
            if not row.ok:
                print("  FAIL %s: %s" % (row.vector_id, row.detail))
    return EXIT_OK if payload["ok"] else EXIT_REFUSED


# --------------------------------------------------------------------------- #
# version and dispatch
# --------------------------------------------------------------------------- #


def _version_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="dirgha-witness version", description="Print the Dirgha Witness version.")
    parser.add_argument("--json", action="store_true", help="print one JSON object on stdout")
    args = parser.parse_args(argv)
    if args.json:
        print(json.dumps({"name": "dirgha-witness", "version": __version__}, sort_keys=True))
    else:
        print("dirgha-witness %s" % __version__)
    return EXIT_OK


_VERBS = ("anchor", "attest", "verify", "inspect", "conformance", "version")


def _print_help() -> None:
    print(
        "usage: dirgha-witness <verb> [options]\n\n"
        "verbs:\n"
        "  anchor       submit an epoch anchor hash to an RFC 3161 TSA or transparency log\n"
        "  attest       wrap a receipt, verdict or verification result in a signed in-toto attestation\n"
        "  verify       verify an in-toto attestation bundle against a Dirgha attestation policy\n"
        "  inspect      summarize a Statement, DSSE envelope or .intoto.jsonl bundle\n"
        "  conformance  run the IR v0 and in-toto attestation conformance suites\n"
        "  version      print the Dirgha Witness version\n\n"
        "exit codes: 0 verified/accepted, 1 refused, 2 usage or unreadable input"
    )


def main(argv: list[str] | None = None, *, transport: Transport | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        _print_help()
        return EXIT_USAGE
    verb = argv[0]
    if verb in ("-h", "--help", "help"):
        _print_help()
        return EXIT_OK
    if verb == "anchor":
        return _anchor_main(argv[1:], transport=transport)
    if verb in ("timestamp", "log"):
        return _anchor_main(argv, transport=transport)
    if verb == "verify":
        return _verify_main(argv[1:])
    if verb == "attest":
        return _attest_main(argv[1:])
    if verb == "inspect":
        return _inspect_main(argv[1:])
    if verb == "conformance":
        return _conformance_main(argv[1:])
    if verb == "version":
        return _version_main(argv[1:])
    sys.stderr.write("unknown verb %r; expected one of %s\n" % (verb, ", ".join(_VERBS)))
    return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
